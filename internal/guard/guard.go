// Package guard orchestrates the probe -> state transition -> sync -> notify lifecycle.
package guard

import (
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/prober"
	"github.com/jeblove/egress_guard/internal/state"
	"github.com/jeblove/egress_guard/internal/syncer"
)

// RunOptions controls a single guard execution cycle.
type RunOptions struct {
	DryRun        bool
	ForceSync     bool
	ProbeExcluded bool
	Limit         int
}

// Deps allows injecting external side effects for testing.
type Deps struct {
	FetchYAML  func(cfg *config.Config) ([]common.Proxy, string, error)
	NewSidecar func(binaryPath, workDir string, proxies []common.Proxy, mixedPort, controllerPort, concurrency int, startupTimeout time.Duration) prober.Sidecar
	Probe      func(proxyURL string, timeout time.Duration, blockedRegions map[string]struct{}) state.ProbeOutcome
	Sync       func(cfg *config.Config, blockedKeys map[string]struct{}, allProxies []common.Proxy) error
	SendGotify func(cfg *config.Config, title, message string, priority int) bool
}

// DefaultDeps returns production dependencies.
func DefaultDeps() Deps {
	return Deps{
		FetchYAML: syncer.FetchSourceYAML,
		NewSidecar: func(binaryPath, workDir string, proxies []common.Proxy, mixedPort, controllerPort, concurrency int, startupTimeout time.Duration) prober.Sidecar {
			return prober.NewMihomoSidecar(binaryPath, workDir, proxies, mixedPort, controllerPort, concurrency, startupTimeout)
		},
		Probe:      prober.ProbeViaProxy,
		Sync:       syncer.SyncAll,
		SendGotify: common.SendGotify,
	}
}

type nodeEvent struct {
	key    string
	name   string
	reason string
}

type activeNode struct {
	key  string
	name string
}

// RunGuard executes one full probe -> state transition -> sync cycle and returns an exit code.
func RunGuard(cfg *config.Config, opts RunOptions, deps *Deps) (int, error) {
	d := DefaultDeps()
	if deps != nil {
		if deps.FetchYAML != nil {
			d.FetchYAML = deps.FetchYAML
		}
		if deps.NewSidecar != nil {
			d.NewSidecar = deps.NewSidecar
		}
		if deps.Probe != nil {
			d.Probe = deps.Probe
		}
		if deps.Sync != nil {
			d.Sync = deps.Sync
		}
		if deps.SendGotify != nil {
			d.SendGotify = deps.SendGotify
		}
	}

	dbPath := config.ResolvePath(cfg.BaseDir, cfg.Database.Path)
	store, err := state.NewStore(dbPath)
	if err != nil {
		return 1, err
	}
	defer store.Close()

	allProxies, _, err := d.FetchYAML(cfg)
	if err != nil {
		return 1, err
	}

	includePattern := cfg.Probe.IncludePattern
	if includePattern == "" {
		includePattern = "(?i)(AI专用|AI风控排除)"
	}
	pattern, err := regexp.Compile(includePattern)
	if err != nil {
		return 1, fmt.Errorf("compile include_pattern %q: %w", includePattern, err)
	}

	var candidates []common.Proxy
	for _, p := range allProxies {
		if pattern.MatchString(common.ProxyName(p)) {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		log.Printf("[WARNING] No candidate AI proxies matched pattern; aborting")
		return 1, nil
	}

	for _, p := range candidates {
		if _, err := store.UpsertNodeMetadata(p); err != nil {
			return 1, err
		}
	}

	recoveryHours := cfg.Probe.RecoveryIntervalHours
	if recoveryHours <= 0 {
		recoveryHours = 6
	}
	confirmCount := cfg.Probe.ConfirmBlockedCount
	if confirmCount <= 0 {
		confirmCount = 2
	}
	recoveryOKCount := cfg.Probe.RecoveryOKCount
	if recoveryOKCount <= 0 {
		recoveryOKCount = 2
	}
	timeoutSec := cfg.Probe.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 10
	}
	probeTimeout := time.Duration(timeoutSec * float64(time.Second))

	blockedRegions := make(map[string]struct{}, len(cfg.Probe.BlockedRegions))
	for _, r := range cfg.Probe.BlockedRegions {
		if upper := strings.ToUpper(strings.TrimSpace(r)); upper != "" {
			blockedRegions[upper] = struct{}{}
		}
	}

	currentExcluded, err := store.GetExcludedKeys()
	if err != nil {
		return 1, err
	}

	var toProbe []common.Proxy
	for _, p := range candidates {
		key := common.NodeKeyFromProxy(p)
		if _, excluded := currentExcluded[key]; excluded && !opts.ProbeExcluded {
			due, err := store.ShouldProbeExcluded(key, recoveryHours)
			if err != nil {
				return 1, err
			}
			if !due {
				continue
			}
		}
		toProbe = append(toProbe, p)
	}

	if opts.Limit > 0 && opts.Limit < len(toProbe) {
		toProbe = toProbe[:opts.Limit]
	}

	concurrency := cfg.Probe.Concurrency
	if concurrency <= 0 {
		concurrency = 8
	}

	log.Printf(
		"[INFO] Candidates: %d total, %d excluded, %d scheduled for probing (concurrency=%d)",
		len(candidates), len(currentExcluded), len(toProbe), concurrency,
	)

	excludeCandidates := make(map[string]nodeEvent)
	var restoredNodes []nodeEvent
	blockedExitIPs := make(map[string]struct{})
	activeExitIPs := make(map[string][]activeNode)

	if len(toProbe) > 0 {
		if concurrency > len(toProbe) {
			concurrency = len(toProbe)
		}

		mixedPort := cfg.Mihomo.MixedPort
		if mixedPort <= 0 {
			mixedPort = 17890
		}
		controllerPort := cfg.Mihomo.ControllerPort
		if controllerPort <= 0 {
			controllerPort = 19090
		}
		startupSec := cfg.Mihomo.StartupTimeoutSeconds
		if startupSec <= 0 {
			startupSec = 15
		}

		sidecar := d.NewSidecar(
			config.ResolvePath(cfg.BaseDir, cfg.Mihomo.Binary),
			config.ResolvePath(cfg.BaseDir, cfg.Mihomo.WorkDir),
			candidates,
			mixedPort,
			controllerPort,
			concurrency,
			time.Duration(startupSec*float64(time.Second)),
		)
		// Start if the sidecar implements Start() (MihomoSidecar does).
		if starter, ok := sidecar.(interface{ Start() error }); ok {
			if err := starter.Start(); err != nil {
				return 1, err
			}
		}
		defer func() {
			_ = sidecar.Stop()
		}()

		type probeJob struct {
			idx   int
			proxy common.Proxy
		}
		jobs := make(chan probeJob, len(toProbe))
		for idx, proxy := range toProbe {
			jobs <- probeJob{idx: idx + 1, proxy: proxy}
		}
		close(jobs)

		var mu sync.Mutex
		var wg sync.WaitGroup
		var firstErr error

		slots := sidecar.SlotCount()
		if slots < 1 {
			slots = 1
		}

		for slot := 0; slot < slots; slot++ {
			wg.Add(1)
			go func(slot int) {
				defer wg.Done()
				proxyURL := sidecar.SlotProxyURL(slot)
				for job := range jobs {
					mu.Lock()
					hasErr := firstErr != nil
					mu.Unlock()
					if hasErr {
						return
					}

					name := common.ProxyName(job.proxy)
					key := common.NodeKeyFromProxy(job.proxy)
					if err := sidecar.SelectProxy(slot, name); err != nil {
						mu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						mu.Unlock()
						return
					}

					outcome := d.Probe(proxyURL, probeTimeout, blockedRegions)

					mu.Lock()
					trans, err := store.RecordProbe(job.proxy, outcome, confirmCount, recoveryOKCount, cfg.Probe.MaxLatencyMS)
					mu.Unlock()
					if err != nil {
						mu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						mu.Unlock()
						return
					}

					if trans.Action == "suspect" && confirmCount > 1 {
						log.Printf("[INFO] [%d/%d] %s suspect (%s), re-probing...", job.idx, len(toProbe), name, outcome.Reason)
						outcome = d.Probe(proxyURL, probeTimeout, blockedRegions)
						mu.Lock()
						trans, err = store.RecordProbe(job.proxy, outcome, confirmCount, recoveryOKCount, cfg.Probe.MaxLatencyMS)
						mu.Unlock()
						if err != nil {
							mu.Lock()
							if firstErr == nil {
								firstErr = err
							}
							mu.Unlock()
							return
						}
					}

					ipStr := outcome.ExitIP
					if ipStr == "" {
						ipStr = "-"
					}
					locStr := outcome.CFLoc
					if locStr == "" {
						locStr = "-"
					}
					latencyStr := ""
					if outcome.LatencyMS > 0 {
						latencyStr = fmt.Sprintf(" latency=%dms", outcome.LatencyMS)
					}
					log.Printf(
						"[INFO] [%d/%d] %s (%s) -> %s ip=%s loc=%s%s %s",
						job.idx, len(toProbe), name, key, outcome.Result, ipStr, locStr, latencyStr, outcome.Reason,
					)

					mu.Lock()
					switch trans.Action {
					case "exclude_candidate":
						excludeCandidates[key] = nodeEvent{key: key, name: name, reason: trans.Reason}
						if outcome.ExitIP != "" {
							blockedExitIPs[outcome.ExitIP] = struct{}{}
						}
					case "restored":
						restoredNodes = append(restoredNodes, nodeEvent{key: key, name: name, reason: trans.Reason})
					default:
						if outcome.Result == "OK" && outcome.ExitIP != "" {
							if _, excluded := currentExcluded[key]; !excluded {
								activeExitIPs[outcome.ExitIP] = append(activeExitIPs[outcome.ExitIP], activeNode{key: key, name: name})
							}
						}
					}
					mu.Unlock()
				}
			}(slot)
		}

		wg.Wait()
		if firstErr != nil {
			return 1, firstErr
		}
	}

	// Propagate confirmed blocked exit_ips to other active nodes sharing the same exit IP.
	for ip := range blockedExitIPs {
		for _, node := range activeExitIPs[ip] {
			if _, exists := excludeCandidates[node.key]; !exists {
				excludeCandidates[node.key] = nodeEvent{
					key:    node.key,
					name:   node.name,
					reason: "shared_blocked_exit_ip:" + ip,
				}
			}
		}
	}

	// Apply exclusions with circuit breaker protection.
	minHealthy := cfg.CircuitBreaker.MinHealthyNodes
	if minHealthy <= 0 {
		minHealthy = 2
	}

	newExcluded, err := store.GetExcludedKeys()
	if err != nil {
		return 1, err
	}
	var newlyExcluded []nodeEvent
	circuitBreakerHit := false

	for key, ev := range excludeCandidates {
		if _, already := newExcluded[key]; already {
			continue
		}
		remainingHealthy := len(candidates) - (len(newExcluded) + 1)
		if remainingHealthy < minHealthy {
			circuitBreakerHit = true
			log.Printf(
				"[ERROR] Circuit breaker triggered: excluding %s would leave %d < %d healthy nodes",
				ev.name, remainingHealthy, minHealthy,
			)
			break
		}
		if !opts.DryRun {
			if err := store.SetExcluded(key, true); err != nil {
				return 1, err
			}
		}
		newExcluded[key] = struct{}{}
		newlyExcluded = append(newlyExcluded, ev)
	}

	changed := !mapsEqual(newExcluded, currentExcluded) || len(restoredNodes) > 0 || len(newlyExcluded) > 0
	if opts.DryRun {
		log.Printf(
			"[INFO] Dry-run enabled; skipping Sub-Store/OpenClash sync (would exclude=%d, restored=%d)",
			len(newlyExcluded), len(restoredNodes),
		)
		return 0, nil
	}

	if changed || opts.ForceSync {
		if err := d.Sync(cfg, newExcluded, allProxies); err != nil {
			return 1, err
		}
	} else {
		log.Printf("[INFO] No exclusion changes; Sub-Store/OpenClash sync not needed")
	}

	if len(newlyExcluded) > 0 || len(restoredNodes) > 0 || circuitBreakerHit {
		var lines []string
		lines = append(lines, "时间: "+common.NowUTC8Str())
		if len(newlyExcluded) > 0 {
			lines = append(lines, fmt.Sprintf("新增排除 (%d):", len(newlyExcluded)))
			for _, ev := range newlyExcluded {
				lines = append(lines, fmt.Sprintf("- %s (%s) [%s]", ev.name, ev.key, ev.reason))
			}
		}
		if len(restoredNodes) > 0 {
			lines = append(lines, fmt.Sprintf("恢复可用 (%d):", len(restoredNodes)))
			for _, ev := range restoredNodes {
				lines = append(lines, fmt.Sprintf("- %s (%s) [%s]", ev.name, ev.key, ev.reason))
			}
		}
		if circuitBreakerHit {
			lines = append(lines, fmt.Sprintf("熔断触发: 为保留至少 %d 个可用节点，已停止继续排除。", minHealthy))
		}
		lines = append(lines, fmt.Sprintf("当前已排除总数: %d/%d", len(newExcluded), len(candidates)))

		title := "ai-node-guard 节点变更"
		if circuitBreakerHit {
			title = "ai-node-guard 熔断告警"
		}
		priority := 5
		if circuitBreakerHit {
			priority = 8
		}
		d.SendGotify(cfg, title, strings.Join(lines, "\n"), priority)
	}

	return 0, nil
}

func mapsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

// PrintStatus prints the tracked node statuses from SQLite.
func PrintStatus(cfg *config.Config) error {
	dbPath := config.ResolvePath(cfg.BaseDir, cfg.Database.Path)
	store, err := state.NewStore(dbPath)
	if err != nil {
		return err
	}
	defer store.Close()

	rows, err := store.GetAllNodes()
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		fmt.Println("No nodes tracked yet.")
		return nil
	}
	for _, r := range rows {
		flag := "OK"
		if r.Excluded != 0 {
			flag = "EXCLUDED"
		} else if r.Status != "OK" {
			flag = r.Status
		}
		ip := r.ExitIP
		if ip == "" {
			ip = "-"
		}
		loc := r.CFLoc
		if loc == "" {
			loc = "-"
		}
		last := r.LastProbeAt
		if last == "" {
			last = "-"
		}
		fmt.Printf(
			"%-10s | %-42s | %-28s | ip=%-15s | loc=%-2s | last=%s | %s\n",
			flag, r.Name, r.NodeKey, ip, loc, last, r.BlockedReason,
		)
	}
	return nil
}
