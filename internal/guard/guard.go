// Package guard orchestrates the probe -> state transition -> ranking -> sync -> controller hot-switch lifecycle.
package guard

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/controller"
	"github.com/jeblove/egress_guard/internal/prober"
	"github.com/jeblove/egress_guard/internal/selector"
	"github.com/jeblove/egress_guard/internal/state"
	"github.com/jeblove/egress_guard/internal/syncer"
)

// RunOptions controls a single guard or daemon execution cycle.
type RunOptions struct {
	DryRun              bool
	ForceSync           bool
	ForceDiscovery      bool
	ProbeExcluded       bool
	Limit               int
	PoolRefreshInterval time.Duration // optional override for daemon pool loop
	WatchdogInterval    time.Duration // optional override for daemon watchdog loop
}

// Deps allows injecting external side effects for testing.
type Deps struct {
	FetchYAML           func(cfg *config.Config) ([]common.Proxy, string, error)
	NewSidecar          func(binaryPath, workDir string, proxies []common.Proxy, mixedPort, controllerPort, concurrency int, startupTimeout time.Duration) prober.Sidecar
	Probe               func(proxyURL string, timeout time.Duration, blockedRegions map[string]struct{}) state.ProbeOutcome
	ProbeWithCfg        func(proxyURL string, opts prober.ProbeOptions) state.ProbeOutcome
	Sync                func(cfg *config.Config, blockedKeys map[string]struct{}, allProxies []common.Proxy) error
	SyncWithOpts        func(cfg *config.Config, allProxies []common.Proxy, opts syncer.OperatorRenderOptions) error
	SendGotify          func(cfg *config.Config, title, message string, priority int) bool
	NewControllerClient func(target config.ControllerTargetConfig) controller.Client
}

// DefaultDeps returns production dependencies.
func DefaultDeps() Deps {
	return Deps{
		FetchYAML: syncer.FetchSourceYAML,
		NewSidecar: func(binaryPath, workDir string, proxies []common.Proxy, mixedPort, controllerPort, concurrency int, startupTimeout time.Duration) prober.Sidecar {
			return prober.NewMihomoSidecar(binaryPath, workDir, proxies, mixedPort, controllerPort, concurrency, startupTimeout)
		},
		Probe:        prober.ProbeViaProxy,
		ProbeWithCfg: prober.ProbeViaProxyWithConfig,
		Sync:         syncer.SyncAll,
		SyncWithOpts: syncer.SyncAllWithOptions,
		SendGotify:   common.SendGotify,
		NewControllerClient: func(target config.ControllerTargetConfig) controller.Client {
			timeout := time.Duration(target.TimeoutSeconds * float64(time.Second))
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			return controller.NewHTTPClient(target.APIURL, target.Secret, timeout)
		},
	}
}

func resolveDeps(deps *Deps) Deps {
	d := DefaultDeps()
	if deps == nil {
		return d
	}
	if deps.FetchYAML != nil {
		d.FetchYAML = deps.FetchYAML
	}
	if deps.NewSidecar != nil {
		d.NewSidecar = deps.NewSidecar
	}
	if deps.Probe != nil {
		d.Probe = deps.Probe
		// Preserve legacy test mocks that only inject Deps.Probe.
		if deps.ProbeWithCfg == nil {
			probeLegacy := deps.Probe
			d.ProbeWithCfg = func(proxyURL string, opts prober.ProbeOptions) state.ProbeOutcome {
				return probeLegacy(proxyURL, opts.Timeout, opts.BlockedRegions)
			}
		}
	}
	if deps.ProbeWithCfg != nil {
		d.ProbeWithCfg = deps.ProbeWithCfg
	}
	if deps.Sync != nil {
		d.Sync = deps.Sync
		if deps.SyncWithOpts == nil {
			syncLegacy := deps.Sync
			d.SyncWithOpts = func(cfg *config.Config, allProxies []common.Proxy, opts syncer.OperatorRenderOptions) error {
				return syncLegacy(cfg, opts.BlockedKeys, allProxies)
			}
		}
	}
	if deps.SyncWithOpts != nil {
		d.SyncWithOpts = deps.SyncWithOpts
	}
	if deps.SendGotify != nil {
		d.SendGotify = deps.SendGotify
	}
	if deps.NewControllerClient != nil {
		d.NewControllerClient = deps.NewControllerClient
	}
	return d
}

type nodeEvent struct {
	key         string
	name        string
	reason      string
	excludeKind string
}

type activeNode struct {
	key  string
	name string
}

func probeSettings(cfg *config.Config) (probeOpts prober.ProbeOptions, recordOpts state.RecordProbeOptions, recoveryHours, tempRecoveryHours float64, concurrency int) {
	recoveryHours = cfg.Probe.RecoveryIntervalHours
	if recoveryHours <= 0 {
		recoveryHours = 6
	}
	tempRecoveryHours = cfg.Probe.TempErrorRecoveryHours
	if tempRecoveryHours <= 0 {
		tempRecoveryHours = 1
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

	blockedRegions := cfg.EffectiveBlockedRegions()

	probeOpts = prober.ProbeOptionsFromConfig(cfg, probeTimeout, blockedRegions)
	if cfg.Probe.AICode.Enabled {
		tokenFile := strings.TrimSpace(cfg.Probe.AICode.TokenFile)
		if tokenFile == "" {
			log.Printf("[WARN] probe.aicode.enabled=true but aicode.token_file is empty; authenticated location probe disabled")
		} else if tok, err := prober.LoadAICodeTokenWithRefresh(prober.AICodeTokenOptions{
			TokenFile:    tokenFile,
			ClientID:     strings.TrimSpace(cfg.Probe.AICode.ClientID),
			ClientSecret: strings.TrimSpace(cfg.Probe.AICode.ClientSecret),
			OAuthURL:     strings.TrimSpace(cfg.Probe.AICode.OAuthURL),
			OAuthProxy:   strings.TrimSpace(cfg.Probe.AICode.OAuthProxy),
		}); err != nil {
			log.Printf("[WARN] aicode probe token unavailable: %v", err)
		} else {
			probeOpts.CheckAICode = true
			probeOpts.AICodeToken = tok
			probeOpts.AICodeURL = strings.TrimSpace(cfg.Probe.AICode.URL)
		}
	}
	recordOpts = state.RecordProbeOptions{
		ConfirmBlockedCount:  confirmCount,
		RecoveryOKCount:      recoveryOKCount,
		MaxLatencyMS:         cfg.Probe.MaxLatencyMS,
		TempErrorDemoteCount: cfg.Probe.TempErrorDemoteCount,
	}
	concurrency = cfg.Probe.Concurrency
	if concurrency <= 0 {
		concurrency = 8
	}
	return
}

func compileIncludePattern(cfg *config.Config) (*regexp.Regexp, error) {
	p := cfg.Probe.IncludePattern
	if p == "" {
		p = "(?i)(AI专用|AI风控排除)"
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, fmt.Errorf("compile include_pattern %q: %w", p, err)
	}
	return re, nil
}

func filterDiscoveryScope(cfg *config.Config, allProxies []common.Proxy) ([]common.Proxy, error) {
	scope := strings.ToLower(strings.TrimSpace(cfg.Discovery.Scope))
	if scope == "pattern" {
		pattern, err := compileIncludePattern(cfg)
		if err != nil {
			return nil, err
		}
		var out []common.Proxy
		for _, p := range allProxies {
			if pattern.MatchString(common.ProxyName(p)) {
				out = append(out, p)
			}
		}
		return out, nil
	}

	exclRaw := strings.TrimSpace(cfg.Discovery.ExcludeNamePattern)
	if exclRaw == "" {
		exclRaw = config.DefaultExcludeNamePattern
	}
	exclRe, err := regexp.Compile(exclRaw)
	if err != nil {
		return nil, fmt.Errorf("compile discovery.exclude_name_pattern %q: %w", exclRaw, err)
	}
	blockedRegions := cfg.EffectiveBlockedRegions()
	var out []common.Proxy
	for _, p := range allProxies {
		name := common.ProxyName(p)
		if strings.TrimSpace(name) == "" {
			continue
		}
		if exclRe.MatchString(name) {
			continue
		}
		if reg := common.InferRegionFromName(name); reg != "" {
			if _, isBlocked := blockedRegions[reg]; isBlocked {
				continue
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func collectProtectedActiveKeys(store *state.Store, poolTag string, ranked []selector.ScoredNode) map[string]struct{} {
	if store == nil || len(ranked) == 0 {
		return nil
	}
	states, err := store.ListGroupStates()
	if err != nil || len(states) == 0 {
		return nil
	}
	rows := make([]state.NodeRow, 0, len(ranked))
	for _, s := range ranked {
		rows = append(rows, s.Row)
	}
	lookup := buildNodeKeyLookup(poolTag, rows)
	out := make(map[string]struct{})
	for _, gs := range states {
		if gs.ActiveNode == "" {
			continue
		}
		if key, ok := lookup(gs.ActiveNode); ok {
			out[key] = struct{}{}
		}
	}
	return out
}

func evaluatePoolDegradation(cfg *config.Config, rows []state.NodeRow, scopedKeys map[string]struct{}, now time.Time) (existingPool map[string]struct{}, degradedReason string) {
	existingPool = make(map[string]struct{})
	healthyPoolCount := 0
	tier1PoolCount := 0
	topScore := 0.0

	rlCooldownMin := cfg.Probe.RateLimitCooldownMinutes
	if rlCooldownMin <= 0 {
		rlCooldownMin = 60
	}
	rlCutoff := now.Add(-time.Duration(rlCooldownMin) * time.Minute)
	maxLat := cfg.Probe.MaxLatencyMS

	for _, r := range rows {
		if _, inScope := scopedKeys[r.NodeKey]; !inScope {
			continue
		}
		if r.InPool == 0 {
			continue
		}
		existingPool[r.NodeKey] = struct{}{}
		if r.Excluded != 0 || r.Status != "OK" {
			continue
		}
		healthyPoolCount++
		if r.QualityScore > topScore {
			topScore = r.QualityScore
		}
		inCooldown := false
		if r.LastRateLimitedAt != "" {
			if rlAt, err := time.ParseInLocation(common.TimeLayout, r.LastRateLimitedAt, common.UTC8); err == nil && rlAt.After(rlCutoff) {
				inCooldown = true
			}
		}
		latOK := maxLat <= 0 || r.LatencyMS <= 0 || r.LatencyMS <= maxLat
		if !inCooldown && latOK {
			tier1PoolCount++
		}
	}

	minHealthy := cfg.Discovery.MinPoolHealthy
	if minHealthy <= 0 {
		minHealthy = 4
	}
	if healthyPoolCount < minHealthy {
		return existingPool, fmt.Sprintf("healthy_pool=%d<%d", healthyPoolCount, minHealthy)
	}
	if minQuality := cfg.Discovery.EffectiveMinQualityNodes(); minQuality > 0 && tier1PoolCount < minQuality {
		return existingPool, fmt.Sprintf("tier1_pool=%d<%d", tier1PoolCount, minQuality)
	}
	if cfg.Discovery.MinTopScore > 0 && topScore < cfg.Discovery.MinTopScore {
		return existingPool, fmt.Sprintf("top_score=%.1f<%.1f", topScore, cfg.Discovery.MinTopScore)
	}
	return existingPool, ""
}

func loadRecentEmergencyRuns(store *state.Store, now time.Time, windowHours float64) ([]string, error) {
	raw, err := store.GetMeta("emergency_discovery_runs")
	if err != nil || raw == "" {
		return nil, err
	}
	var items []string
	if err := json.Unmarshal([]byte(raw), &items); err != nil {
		return nil, nil
	}
	cutoff := now.Add(-time.Duration(windowHours * float64(time.Hour)))
	recent := make([]string, 0, len(items))
	for _, ts := range items {
		if dt, err := time.ParseInLocation(common.TimeLayout, ts, common.UTC8); err == nil && !dt.Before(cutoff) {
			recent = append(recent, ts)
		}
	}
	return recent, nil
}

func recordEmergencyRun(store *state.Store, now time.Time, windowHours float64) error {
	recent, err := loadRecentEmergencyRuns(store, now, windowHours)
	if err != nil {
		return err
	}
	recent = append(recent, now.Format(common.TimeLayout))
	raw, err := json.Marshal(recent)
	if err != nil {
		return err
	}
	return store.SetMeta("emergency_discovery_runs", string(raw))
}

func shouldRunDiscovery(cfg *config.Config, store *state.Store, scoped []common.Proxy, force bool, dryRun bool, d Deps) (full bool, emergency bool, existingPool map[string]struct{}, err error) {
	rows, err := store.GetAllNodes()
	if err != nil {
		return false, false, nil, err
	}
	scopedKeys := make(map[string]struct{}, len(scoped))
	for _, p := range scoped {
		scopedKeys[common.NodeKeyFromProxy(p)] = struct{}{}
	}

	now := common.NowUTC8()
	existingPool, degradedReason := evaluatePoolDegradation(cfg, rows, scopedKeys, now)

	if force || len(existingPool) == 0 {
		return true, false, existingPool, nil
	}

	if degradedReason != "" {
		maxRuns := cfg.Discovery.EffectiveEmergencyMaxRuns()
		windowHours := cfg.Discovery.EffectiveEmergencyWindowHours()
		if maxRuns > 0 {
			recent, rErr := loadRecentEmergencyRuns(store, now, windowHours)
			if rErr != nil {
				return false, false, existingPool, rErr
			}
			if len(recent) >= maxRuns {
				log.Printf("[WARNING] Emergency full discovery budget exhausted (%d/%d in %.1fh): %s", len(recent), maxRuns, windowHours, degradedReason)
				if !dryRun && d.SendGotify != nil {
					alertStr, _ := store.GetMeta("emergency_exhausted_alert_at")
					shouldAlert := alertStr == ""
					if !shouldAlert {
						if alertDT, parseErr := time.ParseInLocation(common.TimeLayout, alertStr, common.UTC8); parseErr != nil || now.Sub(alertDT) >= time.Duration(windowHours*float64(time.Hour)) {
							shouldAlert = true
						}
					}
					if shouldAlert {
						msg := fmt.Sprintf(
							"最近 %.1f 小时内已触发 %d 次应急全量重筛（上限 %d 次），当前节点池仍未达标（%s）。\n已暂停继续全量重筛，请检查上游订阅或节点可用性。",
							windowHours, len(recent), maxRuns, degradedReason,
						)
						d.SendGotify(cfg, "ai-node-guard 节点池质量告急", msg, 7)
						_ = store.SetMeta("emergency_exhausted_alert_at", now.Format(common.TimeLayout))
					}
				}
			} else {
				log.Printf("[WARNING] Discovery pool degraded (%s); triggering emergency full discovery (%d/%d in %.1fh)", degradedReason, len(recent)+1, maxRuns, windowHours)
				return true, true, existingPool, nil
			}
		} else {
			log.Printf("[WARNING] Discovery pool degraded (%s); triggering emergency full discovery", degradedReason)
			return true, true, existingPool, nil
		}
	}

	lastStr, err := store.GetMeta("last_discovery_at")
	if err != nil {
		return false, false, existingPool, err
	}
	if lastStr == "" {
		return true, false, existingPool, nil
	}
	lastDT, parseErr := time.ParseInLocation(common.TimeLayout, lastStr, common.UTC8)
	if parseErr != nil {
		return true, false, existingPool, nil
	}
	refreshHours := cfg.Discovery.RefreshIntervalHours
	if refreshHours <= 0 {
		refreshHours = 24
	}
	if now.Sub(lastDT) >= time.Duration(refreshHours*float64(time.Hour)) {
		return true, false, existingPool, nil
	}
	return false, false, existingPool, nil
}

type cycleStats struct {
	candidates          []common.Proxy
	candidateKeys       map[string]struct{}
	currentExcluded     map[string]struct{}
	newExcluded         map[string]struct{}
	newlyExcluded       []nodeEvent
	restoredNodes       []nodeEvent
	rateLimitedExitIPs  map[string]struct{}
	circuitBreakerHit   bool
	minHealthy          int
	ranked              []selector.ScoredNode
	rankedKeys          []string
	poolKeys            map[string]struct{}
	ranFullDiscovery    bool
	emergencyDiscovery  bool
	synced              bool
}

func startSidecarForProxies(cfg *config.Config, d Deps, proxies []common.Proxy, concurrency int) (prober.Sidecar, error) {
	if concurrency > len(proxies) && len(proxies) > 0 {
		concurrency = len(proxies)
	}
	if concurrency < 1 {
		concurrency = 1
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
		proxies,
		mixedPort,
		controllerPort,
		concurrency,
		time.Duration(startupSec*float64(time.Second)),
	)
	if starter, ok := sidecar.(interface{ Start() error }); ok {
		if err := starter.Start(); err != nil {
			return nil, err
		}
	}
	return sidecar, nil
}

func probeCandidatesConcurrent(
	store *state.Store,
	sidecar prober.Sidecar,
	slotLocks []sync.Mutex,
	toProbe []common.Proxy,
	currentExcluded map[string]struct{},
	probeOpts prober.ProbeOptions,
	recordOpts state.RecordProbeOptions,
	probeFn func(string, prober.ProbeOptions) state.ProbeOutcome,
) (
	excludeCandidates map[string]nodeEvent,
	restoredNodes []nodeEvent,
	blockedExitIPs map[string]struct{},
	rateLimitedExitIPs map[string]struct{},
	activeExitIPs map[string][]activeNode,
	err error,
) {
	excludeCandidates = make(map[string]nodeEvent)
	blockedExitIPs = make(map[string]struct{})
	rateLimitedExitIPs = make(map[string]struct{})
	activeExitIPs = make(map[string][]activeNode)

	if len(toProbe) == 0 {
		return excludeCandidates, restoredNodes, blockedExitIPs, rateLimitedExitIPs, activeExitIPs, nil
	}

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

				if slot < len(slotLocks) {
					slotLocks[slot].Lock()
				}
				selErr := sidecar.SelectProxy(slot, name)
				var outcome state.ProbeOutcome
				if selErr == nil {
					outcome = probeFn(proxyURL, probeOpts)
				}
				if slot < len(slotLocks) {
					slotLocks[slot].Unlock()
				}
				if selErr != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = selErr
					}
					mu.Unlock()
					return
				}

				trans, recErr := store.RecordProbeWithOpts(job.proxy, outcome, recordOpts)
				if recErr != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = recErr
					}
					mu.Unlock()
					return
				}

				if trans.Action == "suspect" && recordOpts.ConfirmBlockedCount > 1 {
					log.Printf("[INFO] [%d/%d] %s suspect (%s), re-probing...", job.idx, len(toProbe), name, outcome.Reason)
					if slot < len(slotLocks) {
						slotLocks[slot].Lock()
					}
					if err := sidecar.SelectProxy(slot, name); err == nil {
						reOutcome := probeFn(proxyURL, probeOpts)
						// A transient network error must not erase a deterministic verdict such as
						// aicode_location:CN (the IP's Google-side location does not change between
						// two back-to-back probes). Keep the first BLOCKED_GEO verdict so the
						// confirmation count can still complete.
						if reOutcome.Result == "TEMP_ERROR" && outcome.Result == "BLOCKED_GEO" {
							log.Printf("[INFO] [%d/%d] %s re-probe transient (%s), keeping first verdict %s", job.idx, len(toProbe), name, reOutcome.Reason, outcome.Result)
						} else {
							outcome = reOutcome
						}
					}
					if slot < len(slotLocks) {
						slotLocks[slot].Unlock()
					}
					trans, recErr = store.RecordProbeWithOpts(job.proxy, outcome, recordOpts)
					if recErr != nil {
						mu.Lock()
						if firstErr == nil {
							firstErr = recErr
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
				if outcome.TargetLatencyMS > 0 {
					latencyStr += fmt.Sprintf("/%dms", outcome.TargetLatencyMS)
				}
				log.Printf(
					"[INFO] [%d/%d] %s (%s) -> %s ip=%s loc=%s%s %s",
					job.idx, len(toProbe), name, key, outcome.Result, ipStr, locStr, latencyStr, outcome.Reason,
				)

				mu.Lock()
				switch trans.Action {
				case "exclude_candidate":
					excludeCandidates[key] = nodeEvent{key: key, name: name, reason: trans.Reason, excludeKind: trans.ExcludeKind}
					if trans.ExcludeKind == "BLOCKED_GEO" && outcome.ExitIP != "" {
						blockedExitIPs[outcome.ExitIP] = struct{}{}
					}
				case "rate_limited":
					if outcome.ExitIP != "" {
						rateLimitedExitIPs[outcome.ExitIP] = struct{}{}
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
	return excludeCandidates, restoredNodes, blockedExitIPs, rateLimitedExitIPs, activeExitIPs, firstErr
}

type ensureSidecarFn func(candidates []common.Proxy) (prober.Sidecar, []sync.Mutex, func(), error)

func runPoolCycleWithSidecar(
	cfg *config.Config,
	store *state.Store,
	opts RunOptions,
	d Deps,
	ensureSidecar ensureSidecarFn,
) (cycleStats, prober.Sidecar, []sync.Mutex, error) {
	var stats cycleStats

	allProxies, _, err := d.FetchYAML(cfg)
	if err != nil {
		return stats, nil, nil, err
	}

	discoveryEnabled := cfg.DiscoveryEnabled()
	var candidates []common.Proxy
	var existingPool map[string]struct{}

	if discoveryEnabled {
		candidates, err = filterDiscoveryScope(cfg, allProxies)
		if err != nil {
			return stats, nil, nil, err
		}
		full, emerg, prevPool, discErr := shouldRunDiscovery(cfg, store, candidates, opts.ForceDiscovery, opts.DryRun, d)
		if discErr != nil {
			return stats, nil, nil, discErr
		}
		stats.ranFullDiscovery = full
		stats.emergencyDiscovery = emerg
		existingPool = prevPool
	} else {
		pattern, patErr := compileIncludePattern(cfg)
		if patErr != nil {
			return stats, nil, nil, patErr
		}
		for _, p := range allProxies {
			if pattern.MatchString(common.ProxyName(p)) {
				candidates = append(candidates, p)
			}
		}
	}

	if len(candidates) == 0 {
		log.Printf("[WARNING] No candidate AI proxies matched filter; aborting")
		return stats, nil, nil, fmt.Errorf("no candidate AI proxies matched")
	}

	stats.candidates = candidates
	stats.candidateKeys = make(map[string]struct{}, len(candidates))
	for _, p := range candidates {
		k, upErr := store.UpsertNodeMetadata(p)
		if upErr != nil {
			return stats, nil, nil, upErr
		}
		stats.candidateKeys[k] = struct{}{}
	}

	probeOpts, recordOpts, recoveryHours, tempRecoveryHours, concurrency := probeSettings(cfg)

	currentExcluded, err := store.GetExcludedKeys()
	if err != nil {
		return stats, nil, nil, err
	}
	stats.currentExcluded = currentExcluded

	var toProbe []common.Proxy
	seenProbeKeys := make(map[string]struct{}, len(candidates))
	dupSkipped := 0
	for _, p := range candidates {
		key := common.NodeKeyFromProxy(p)
		if _, dup := seenProbeKeys[key]; dup {
			dupSkipped++
			continue
		}
		if discoveryEnabled && !stats.ranFullDiscovery {
			if _, inPool := existingPool[key]; !inPool {
				continue
			}
		}
		if _, excluded := currentExcluded[key]; excluded && !opts.ProbeExcluded {
			due, err := store.ShouldProbeExcludedWithInterval(key, recoveryHours, tempRecoveryHours)
			if err != nil {
				return stats, nil, nil, err
			}
			if !due {
				continue
			}
		}
		seenProbeKeys[key] = struct{}{}
		toProbe = append(toProbe, p)
	}

	if opts.Limit > 0 && opts.Limit < len(toProbe) {
		toProbe = toProbe[:opts.Limit]
	}

	log.Printf(
		"[INFO] Candidates: %d total, %d excluded, %d scheduled for probing (concurrency=%d, discovery=%v full=%v)",
		len(candidates), len(currentExcluded), len(toProbe), concurrency, discoveryEnabled, stats.ranFullDiscovery,
	)
	if dupSkipped > 0 {
		log.Printf("[INFO] Skipped %d duplicate candidate(s) sharing an existing node_key", dupSkipped)
	}

	var sidecar prober.Sidecar
	var slotLocks []sync.Mutex
	if len(toProbe) > 0 && ensureSidecar != nil {
		sc, locks, release, startErr := ensureSidecar(candidates)
		if startErr != nil {
			return stats, nil, nil, startErr
		}
		if release != nil {
			defer release()
		}
		sidecar = sc
		slotLocks = locks
	}

	excludeCandidates, restoredNodes, blockedExitIPs, rateLimitedExitIPs, activeExitIPs, err := probeCandidatesConcurrent(
		store, sidecar, slotLocks, toProbe, currentExcluded, probeOpts, recordOpts, d.ProbeWithCfg,
	)
	if err != nil {
		return stats, sidecar, slotLocks, err
	}
	stats.restoredNodes = restoredNodes
	stats.rateLimitedExitIPs = rateLimitedExitIPs
	warnIfDoubleProxied(store, toProbe)

	// Propagate confirmed BLOCKED_GEO exit_ips to other active nodes sharing the same exit IP.
	// Note: RATE_LIMITED and HIGH_LATENCY/TEMP_ERROR do NOT trigger shared-IP blocking.
	for ip := range blockedExitIPs {
		for _, node := range activeExitIPs[ip] {
			if _, exists := excludeCandidates[node.key]; !exists {
				excludeCandidates[node.key] = nodeEvent{
					key:         node.key,
					name:        node.name,
					reason:      "shared_blocked_exit_ip:" + ip,
					excludeKind: "BLOCKED_GEO",
				}
			}
		}
	}

	minHealthy := cfg.CircuitBreaker.MinHealthyNodes
	if minHealthy <= 0 {
		minHealthy = 2
	}
	stats.minHealthy = minHealthy

	newExcluded, err := store.GetExcludedKeys()
	if err != nil {
		return stats, sidecar, slotLocks, err
	}

	for key, ev := range excludeCandidates {
		if _, already := newExcluded[key]; already {
			continue
		}
		remainingHealthy := len(candidates) - (len(newExcluded) + 1)
		if remainingHealthy < minHealthy {
			stats.circuitBreakerHit = true
			log.Printf(
				"[ERROR] Circuit breaker triggered: excluding %s would leave %d < %d healthy nodes",
				ev.name, remainingHealthy, minHealthy,
			)
			break
		}
		if !opts.DryRun {
			reason := ev.excludeKind
			if reason == "" {
				reason = "BLOCKED_GEO"
			}
			if err := store.SetExcludedWithReason(key, true, reason); err != nil {
				return stats, sidecar, slotLocks, err
			}
		}
		newExcluded[key] = struct{}{}
		stats.newlyExcluded = append(stats.newlyExcluded, ev)
	}
	stats.newExcluded = newExcluded

	// Compute weighted ranking & optional discovery pool planning.
	rankingActive := cfg.RankingEnabled() || discoveryEnabled
	if rankingActive {
		allRows, err := store.GetAllNodes()
		if err != nil {
			return stats, sidecar, slotLocks, err
		}
		scopedRows := make([]state.NodeRow, 0, len(stats.candidateKeys))
		for _, r := range allRows {
			if _, ok := stats.candidateKeys[r.NodeKey]; ok {
				if opts.DryRun {
					if _, ex := newExcluded[r.NodeKey]; ex {
						r.Excluded = 1
					}
				}
				scopedRows = append(scopedRows, r)
			}
		}
		stats.ranked = selector.RankNodes(scopedRows, selector.ScoreOptions{
			Profile:                  cfg.ResolveProfile(""),
			BlockedRegions:           cfg.EffectiveBlockedRegions(),
			ResidentialPattern:       cfg.Ranking.ResidentialPattern,
			NativePattern:            cfg.Ranking.NativePattern,
			RateLimitCooldownMinutes: cfg.Probe.RateLimitCooldownMinutes,
			RateLimitedExitIPs:       rateLimitedExitIPs,
		})
		stats.rankedKeys = make([]string, 0, len(stats.ranked))
		for _, s := range stats.ranked {
			stats.rankedKeys = append(stats.rankedKeys, s.NodeKey)
		}

		if discoveryEnabled {
			protectedKeys := collectProtectedActiveKeys(store, cfg.Discovery.PoolTag, stats.ranked)
			pool := selector.SelectDiscoveryPoolWithStickiness(stats.ranked, cfg.Discovery.PoolSize, selector.PoolStickinessOptions{
				ExistingPoolKeys:  existingPool,
				ProtectedKeys:     protectedKeys,
				ReplaceScoreDelta: cfg.Discovery.EffectivePoolReplaceScoreDelta(),
			})
			if len(pool) > 0 {
				stats.poolKeys = make(map[string]struct{}, len(pool))
				for _, p := range pool {
					stats.poolKeys[p.NodeKey] = struct{}{}
				}
			} else if len(existingPool) > 0 {
				// Avoid wiping the existing pool to empty when all probes transiently fail.
				stats.poolKeys = existingPool
			}
		}

		if !opts.DryRun {
			updates := selector.BuildPoolUpdates(stats.ranked, stats.poolKeys)
			if err := store.UpdateNodeScoresAndPool(updates); err != nil {
				return stats, sidecar, slotLocks, err
			}
			if stats.ranFullDiscovery {
				nowDT := common.NowUTC8()
				_ = store.SetMeta("last_discovery_at", nowDT.Format(common.TimeLayout))
				if stats.emergencyDiscovery {
					_ = recordEmergencyRun(store, nowDT, cfg.Discovery.EffectiveEmergencyWindowHours())
				}
			}
		}
	}

	exclusionsChanged := !mapsEqual(newExcluded, currentExcluded) || len(stats.restoredNodes) > 0 || len(stats.newlyExcluded) > 0
	topN := cfg.Ranking.TopNSyncWindow
	if topN <= 0 {
		topN = 5
	}
	rankSig := syncer.ComputeRankSignature(newExcluded, stats.poolKeys, stats.rankedKeys, topN)
	prevSig, _ := store.GetMeta("last_synced_rank_sig")

	needSync := opts.ForceSync || exclusionsChanged
	if !needSync && rankingActive {
		if discoveryEnabled {
			switch strings.ToLower(strings.TrimSpace(cfg.Discovery.SyncTrigger)) {
			case "always":
				needSync = rankSig != prevSig || stats.ranFullDiscovery
			case "emergency_only":
				needSync = stats.emergencyDiscovery || exclusionsChanged
			default: // on_material_change
				needSync = !mapsEqual(stats.poolKeys, existingPool) || (cfg.RankingEnabled() && rankSig != prevSig)
			}
		} else if cfg.RankingEnabled() {
			needSync = rankSig != prevSig
		}
	}

	if opts.DryRun {
		log.Printf(
			"[INFO] Dry-run enabled; skipping Sub-Store/OpenClash sync (would exclude=%d, restored=%d, needSync=%v)",
			len(stats.newlyExcluded), len(stats.restoredNodes), needSync,
		)
		return stats, sidecar, slotLocks, nil
	}

	if needSync {
		renderOpts := syncer.OperatorRenderOptions{
			BlockedKeys: newExcluded,
		}
		if cfg.RankingEnabled() {
			renderOpts.RankedKeys = stats.rankedKeys
		}
		if discoveryEnabled {
			renderOpts.PoolKeys = stats.poolKeys
			renderOpts.PoolTag = cfg.Discovery.PoolTag
		}
		if err := d.SyncWithOpts(cfg, allProxies, renderOpts); err != nil {
			return stats, sidecar, slotLocks, err
		}
		stats.synced = true
		if rankingActive {
			_ = store.SetMeta("last_synced_rank_sig", rankSig)
		}

		// Zero-restart provider refresh on configured Mihomo controllers after sync.
		if cfg.ControllerEnabled() {
			for _, target := range cfg.Controller.Targets {
				if strings.TrimSpace(target.RefreshProvider) != "" && strings.TrimSpace(target.APIURL) != "" {
					client := d.NewControllerClient(target)
					if err := client.RefreshProvider(target.RefreshProvider); err != nil {
						log.Printf("[WARNING] Failed to refresh provider %q on %s: %v", target.RefreshProvider, target.Name, err)
					} else {
						log.Printf("[INFO] Triggered zero-restart provider refresh %q on %s", target.RefreshProvider, target.Name)
					}
				}
			}
		}
	} else {
		log.Printf("[INFO] No material changes; Sub-Store/OpenClash sync skipped")
	}

	if len(stats.newlyExcluded) > 0 || len(stats.restoredNodes) > 0 || stats.circuitBreakerHit {
		var lines []string
		lines = append(lines, "时间: "+common.NowUTC8Str())
		if len(stats.newlyExcluded) > 0 {
			lines = append(lines, fmt.Sprintf("新增排除 (%d):", len(stats.newlyExcluded)))
			for _, ev := range stats.newlyExcluded {
				lines = append(lines, fmt.Sprintf("- %s (%s) [%s]", ev.name, ev.key, ev.reason))
			}
		}
		if len(stats.restoredNodes) > 0 {
			lines = append(lines, fmt.Sprintf("恢复可用 (%d):", len(stats.restoredNodes)))
			for _, ev := range stats.restoredNodes {
				lines = append(lines, fmt.Sprintf("- %s (%s) [%s]", ev.name, ev.key, ev.reason))
			}
		}
		if stats.circuitBreakerHit {
			lines = append(lines, fmt.Sprintf("熔断触发: 为保留至少 %d 个可用节点，已停止继续排除。", minHealthy))
		}
		lines = append(lines, fmt.Sprintf("当前已排除总数: %d/%d", len(newExcluded), len(candidates)))

		title := "ai-node-guard 节点变更"
		if stats.circuitBreakerHit {
			title = "ai-node-guard 熔断告警"
		}
		priority := 5
		if stats.circuitBreakerHit {
			priority = 8
		}
		d.SendGotify(cfg, title, strings.Join(lines, "\n"), priority)
	}

	pruneRetention(cfg, store)
	return stats, sidecar, slotLocks, nil
}

func pruneRetention(cfg *config.Config, store *state.Store) {
	if cfg == nil || store == nil {
		return
	}
	now := common.NowUTC8()
	if logDays := cfg.Database.EffectiveProbeLogRetentionDays(); logDays > 0 {
		before := now.Add(-time.Duration(logDays) * 24 * time.Hour)
		if n, err := store.PruneProbeLogs(before); err != nil {
			log.Printf("[WARNING] Failed to prune probe_logs older than %d days: %v", logDays, err)
		} else if n > 0 {
			log.Printf("[INFO] Pruned %d probe_logs row(s) older than %d days", n, logDays)
		}
	}
	if staleDays := cfg.Database.EffectiveStaleNodeDays(); staleDays > 0 {
		before := now.Add(-time.Duration(staleDays) * 24 * time.Hour)
		if n, err := store.PruneStaleNodes(before); err != nil {
			log.Printf("[WARNING] Failed to prune stale nodes unseen for %d days: %v", staleDays, err)
		} else if n > 0 {
			log.Printf("[INFO] Pruned %d stale node(s) unseen for %d days", n, staleDays)
		}
	}
}

func defaultTCPHandshake(addr string, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	elapsed := time.Since(start)
	if err != nil {
		return elapsed, err
	}
	_ = conn.Close()
	return elapsed, nil
}

// detectTransparentProxy samples up to 3 distinct proxy server endpoints and flags suspiciously
// fast (<10ms) TCP handshakes, which usually indicate a local transparent proxy or exit-node loop.
func detectTransparentProxy(proxies []common.Proxy, dialFn func(addr string, timeout time.Duration) (time.Duration, error)) (string, bool) {
	if dialFn == nil {
		return "", false
	}
	seen := make(map[string]struct{}, 3)
	fastCount := 0
	sampled := 0
	var minRTT time.Duration
	for _, p := range proxies {
		if sampled >= 3 {
			break
		}
		server := strings.TrimSpace(fmt.Sprint(p["server"]))
		port := strings.TrimSpace(fmt.Sprint(p["port"]))
		if server == "" || server == "<nil>" || port == "" || port == "<nil>" || port == "0" {
			continue
		}
		addr := net.JoinHostPort(server, port)
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		sampled++
		rtt, err := dialFn(addr, 2*time.Second)
		if err != nil {
			continue
		}
		if rtt < 10*time.Millisecond {
			fastCount++
			if minRTT == 0 || rtt < minRTT {
				minRTT = rtt
			}
		}
	}
	if fastCount >= 2 {
		return fmt.Sprintf("possible double-proxy/transparent proxy detected: %d/%d proxy TCP handshakes completed in <10ms (min=%s); ensure egress-guard bypasses OpenClash/exit-node", fastCount, sampled, minRTT.Round(time.Millisecond)), true
	}
	return "", false
}

func warnIfDoubleProxied(store *state.Store, toProbe []common.Proxy) {
	if len(toProbe) < 4 {
		return
	}
	tempErr := 0
	for _, p := range toProbe {
		row, err := store.GetNode(common.NodeKeyFromProxy(p))
		if err == nil && row != nil && row.Status == "TEMP_ERROR" {
			tempErr++
		}
	}
	if tempErr*10 < len(toProbe)*8 {
		return
	}
	if hint, suspicious := detectTransparentProxy(toProbe, defaultTCPHandshake); suspicious {
		log.Printf("[WARNING] %d/%d probed nodes returned TEMP_ERROR; %s", tempErr, len(toProbe), hint)
		return
	}
	log.Printf("[WARNING] %d/%d probed nodes returned TEMP_ERROR; check host default gateway, transparent proxy, or Tailscale exit-node routing", tempErr, len(toProbe))
}

func makeSingleReprobeFn(
	cfg *config.Config,
	store *state.Store,
	d Deps,
	sidecar prober.Sidecar,
	slotLocks []sync.Mutex,
	proxiesByKey map[string]common.Proxy,
) func(nodeKey string) (state.NodeRow, error) {
	if sidecar == nil {
		return nil
	}
	probeOpts, recordOpts, _, _, _ := probeSettings(cfg)
	return func(nodeKey string) (state.NodeRow, error) {
		proxy, ok := proxiesByKey[nodeKey]
		if !ok {
			row, err := store.GetNode(nodeKey)
			if err != nil || row == nil {
				return state.NodeRow{}, fmt.Errorf("unknown node %s for reprobe", nodeKey)
			}
			proxy = common.Proxy{
				"name":   row.Name,
				"server": row.Server,
				"port":   row.Port,
			}
			if row.WSHost != "" {
				proxy["ws-opts"] = map[string]any{"headers": map[string]any{"Host": row.WSHost}}
			}
		}

		slot := 0
		if len(slotLocks) > 0 {
			slotLocks[slot].Lock()
			defer slotLocks[slot].Unlock()
		}
		if err := sidecar.SelectProxy(slot, common.ProxyName(proxy)); err != nil {
			return state.NodeRow{}, err
		}
		outcome := d.ProbeWithCfg(sidecar.SlotProxyURL(slot), probeOpts)
		if _, err := store.RecordProbeWithOpts(proxy, outcome, recordOpts); err != nil {
			return state.NodeRow{}, err
		}
		fresh, err := store.GetNode(nodeKey)
		if err != nil || fresh == nil {
			return state.NodeRow{}, fmt.Errorf("load node %s after reprobe: %w", nodeKey, err)
		}
		return *fresh, nil
	}
}

func evaluateControllers(
	cfg *config.Config,
	store *state.Store,
	d Deps,
	dryRun bool,
	candidates []common.Proxy,
	rateLimitedExitIPs map[string]struct{},
	sidecar prober.Sidecar,
	slotLocks []sync.Mutex,
) {
	if !cfg.ControllerEnabled() || len(cfg.Controller.Targets) == 0 {
		return
	}

	rows, err := store.GetAllNodes()
	if err != nil {
		log.Printf("[ERROR] Failed to read nodes for controller evaluation: %v", err)
		return
	}
	proxiesByKey := make(map[string]common.Proxy, len(candidates))
	for _, p := range candidates {
		proxiesByKey[common.NodeKeyFromProxy(p)] = p
	}
	reprobeFn := makeSingleReprobeFn(cfg, store, d, sidecar, slotLocks, proxiesByKey)

	for _, target := range cfg.Controller.Targets {
		if strings.TrimSpace(target.APIURL) == "" {
			continue
		}
		client := d.NewControllerClient(target)
		for _, grp := range target.Groups {
			res, evalErr := controller.EvaluateGroup(controller.EvaluateGroupParams{
				Target:             target,
				Group:              grp,
				Cfg:                cfg,
				Client:             client,
				Store:              store,
				Rows:               rows,
				RateLimitedExitIPs: rateLimitedExitIPs,
				DryRun:             dryRun,
				ReprobeFn:          reprobeFn,
			})
			if evalErr != nil {
				log.Printf("[WARNING] Controller %s/%s evaluation error: %v", target.Name, grp.Name, evalErr)
				continue
			}
			for _, w := range res.AuditWarnings {
				log.Printf("[WARNING] [Audit %s/%s] %s", target.Name, grp.Name, w)
			}

			prefix := "[INFO]"
			if dryRun {
				prefix = "[DRY-RUN]"
			}
			log.Printf(
				"%s [Controller %s/%s] action=%s now=%q -> target=%q reason=%s closed_conns=%d standby=%s",
				prefix, target.Name, grp.Name, res.Action, res.PreviousNode, res.TargetNode,
				res.Reason, res.ClosedConnections, formatStandbyBrief(res.StandbyList),
			)

			if !dryRun && (res.Action == "SWITCH" || res.Action == "FAIL_CLOSED" || res.Action == "FAIL_CLOSED_ERROR") {
				sendControllerGotify(cfg, d, res)
			}
		}
	}
}

func formatStandbyBrief(list []controller.StandbyCandidate) string {
	if len(list) == 0 {
		return "-"
	}
	parts := make([]string, 0, len(list))
	for _, s := range list {
		parts = append(parts, fmt.Sprintf("%s(%.0f,%dms,%s)", s.RouterName, s.Score, s.LatencyMS, s.Region))
	}
	return strings.Join(parts, " | ")
}

func sendControllerGotify(cfg *config.Config, d Deps, res controller.SwitchResult) {
	title := fmt.Sprintf("ai-node-guard 热切换 [%s/%s]", res.TargetName, res.GroupName)
	priority := 6
	switch res.Action {
	case "FAIL_CLOSED":
		title = fmt.Sprintf("ai-node-guard 防泄露阻断 [%s/%s]", res.TargetName, res.GroupName)
		priority = 9
	case "FAIL_CLOSED_ERROR":
		title = fmt.Sprintf("ai-node-guard 防泄露配置告警 [%s/%s]", res.TargetName, res.GroupName)
		priority = 9
	}

	var lines []string
	lines = append(lines, "时间: "+common.NowUTC8Str())
	lines = append(lines, fmt.Sprintf("策略组: %s (%s)", res.GroupName, res.TargetName))
	lines = append(lines, fmt.Sprintf("动作: %s", res.Action))
	lines = append(lines, fmt.Sprintf("切换: %s -> %s", res.PreviousNode, res.TargetNode))
	lines = append(lines, fmt.Sprintf("原因: %s", res.Reason))
	if res.TargetNodeRow != nil {
		lat := res.TargetNodeRow.LatencyMS
		if res.TargetScored != nil && res.TargetScored.EffectiveLatencyMS > 0 {
			lat = res.TargetScored.EffectiveLatencyMS
		}
		scoreVal := res.TargetNodeRow.QualityScore
		if res.TargetScored != nil {
			scoreVal = res.TargetScored.Score
		}
		lines = append(lines, fmt.Sprintf("新节点状态: ip=%s loc=%s lat=%dms score=%.1f",
			res.TargetNodeRow.ExitIP, res.TargetNodeRow.CFLoc, lat, scoreVal))
	}
	if res.ClosedConnections > 0 {
		lines = append(lines, fmt.Sprintf("已清理旧连接: %d 条", res.ClosedConnections))
	}
	if len(res.StandbyList) > 0 {
		lines = append(lines, "热备顺位: "+formatStandbyBrief(res.StandbyList))
	}
	d.SendGotify(cfg, title, strings.Join(lines, "\n"), priority)
}

func logDryRunRankingSummary(stats cycleStats) {
	if len(stats.ranked) == 0 {
		return
	}
	limit := 10
	if len(stats.ranked) < limit {
		limit = len(stats.ranked)
	}
	log.Printf("[DRY-RUN] Ranked Top %d / %d:", limit, len(stats.ranked))
	for i := 0; i < limit; i++ {
		s := stats.ranked[i]
		poolMark := ""
		if _, ok := stats.poolKeys[s.NodeKey]; ok {
			poolMark = " [POOL]"
		}
		log.Printf(
			"[DRY-RUN]  #%d tier=%d score=%.1f %s (%s, %s, %dms, ip=%s)%s [%s]",
			i+1, s.Tier, s.Score, s.Name, s.Region, s.IPType, s.EffectiveLatencyMS, s.Row.ExitIP, poolMark, s.Breakdown.Summary(),
		)
	}
}

// RunGuard executes one full probe -> state transition -> ranking -> sync -> controller cycle and returns an exit code.
func RunGuard(cfg *config.Config, opts RunOptions, deps *Deps) (int, error) {
	d := resolveDeps(deps)

	dbPath := config.ResolvePath(cfg.BaseDir, cfg.Database.Path)
	store, err := state.NewStore(dbPath)
	if err != nil {
		return 1, err
	}
	defer store.Close()

	var sidecar prober.Sidecar
	defer func() {
		if sidecar != nil {
			_ = sidecar.Stop()
		}
	}()

	_, _, _, _, concurrency := probeSettings(cfg)
	ensureOneShot := func(candidates []common.Proxy) (prober.Sidecar, []sync.Mutex, func(), error) {
		sc, startErr := startSidecarForProxies(cfg, d, candidates, concurrency)
		if startErr != nil {
			return nil, nil, nil, startErr
		}
		slots := sc.SlotCount()
		if slots < 1 {
			slots = 1
		}
		return sc, make([]sync.Mutex, slots), nil, nil
	}

	stats, activeSidecar, slotLocks, err := runPoolCycleWithSidecar(cfg, store, opts, d, ensureOneShot)
	sidecar = activeSidecar
	if err != nil {
		if len(stats.candidates) == 0 && strings.Contains(err.Error(), "no candidate AI proxies matched") {
			return 1, nil
		}
		return 1, err
	}

	if opts.DryRun {
		logDryRunRankingSummary(stats)
	}

	evaluateControllers(cfg, store, d, opts.DryRun, stats.candidates, stats.rateLimitedExitIPs, sidecar, slotLocks)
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

	resRe, _ := regexp.Compile(firstNonEmpty(cfg.Ranking.ResidentialPattern, config.DefaultResidentialPattern))
	natRe, _ := regexp.Compile(firstNonEmpty(cfg.Ranking.NativePattern, config.DefaultNativePattern))

	for _, r := range rows {
		flag := "OK"
		if r.Excluded != 0 {
			flag = "EXCLUDED"
		} else if r.Status != "OK" {
			flag = r.Status
		}
		ip := firstNonEmpty(r.ExitIP, "-")
		loc := firstNonEmpty(selector.RegionForRow(r), "-")
		ipType := selector.EffectiveIPType(r, resRe, natRe)
		poolMark := " "
		if r.InPool != 0 {
			poolMark = "P"
		}
		lat := r.LatencyMS
		if r.TargetLatencyMS > 0 && lat > 0 {
			lat = (lat + r.TargetLatencyMS) / 2
		}
		reason := r.BlockedReason
		if r.RateLimitReason != "" {
			reason = r.RateLimitReason
		}
		last := firstNonEmpty(r.LastProbeAt, "-")
		fmt.Printf(
			"[%s] %-12s | %5.1f | %4dms | %-10s | %-40s | ip=%-15s | loc=%-2s | last=%s | %s\n",
			poolMark, flag, r.QualityScore, lat, ipType, r.Name, ip, loc, last, reason,
		)
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
