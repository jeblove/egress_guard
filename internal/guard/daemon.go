package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/controller"
	"github.com/jeblove/egress_guard/internal/prober"
	"github.com/jeblove/egress_guard/internal/state"
)

var daemonTagStripRe = regexp.MustCompile(`(?i)\s*(\[?\s*AI专用\s*\]?|\[?\s*AI风控排除\s*\]?)\s*`)

type sidecarHolder struct {
	rwMu          sync.RWMutex
	sidecar       prober.Sidecar
	slotLocks     []sync.Mutex
	candidateHash string
	candidates    []common.Proxy
}

func hashCandidates(proxies []common.Proxy) string {
	h := sha256.New()
	for _, p := range proxies {
		_, _ = h.Write([]byte(common.NodeKeyFromProxy(p)))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(common.ProxyName(p)))
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

type livenessChecker interface {
	Alive() bool
}

func isSidecarAlive(sc prober.Sidecar) bool {
	if sc == nil {
		return false
	}
	if lc, ok := sc.(livenessChecker); ok {
		return lc.Alive()
	}
	return true
}

func (h *sidecarHolder) ensureAndPin(cfg *config.Config, d Deps, candidates []common.Proxy, concurrency int) (prober.Sidecar, []sync.Mutex, func(), error) {
	newHash := hashCandidates(candidates)

	h.rwMu.RLock()
	if h.sidecar != nil && h.candidateHash == newHash && isSidecarAlive(h.sidecar) {
		return h.sidecar, h.slotLocks, h.rwMu.RUnlock, nil
	}
	h.rwMu.RUnlock()

	h.rwMu.Lock()
	alive := isSidecarAlive(h.sidecar)
	if h.sidecar == nil || h.candidateHash != newHash || !alive {
		if h.sidecar != nil {
			if h.candidateHash == newHash && !alive {
				log.Printf("[WARNING] mihomo sidecar exited unexpectedly; restarting")
			}
			_ = h.sidecar.Stop()
			h.sidecar = nil
			h.slotLocks = nil
		}
		sc, err := startSidecarForProxies(cfg, d, candidates, concurrency)
		if err != nil {
			h.rwMu.Unlock()
			return nil, nil, nil, err
		}
		slots := sc.SlotCount()
		if slots < 1 {
			slots = 1
		}
		h.sidecar = sc
		h.slotLocks = make([]sync.Mutex, slots)
		h.candidateHash = newHash
		h.candidates = append([]common.Proxy(nil), candidates...)
	}
	h.rwMu.Unlock()

	h.rwMu.RLock()
	if h.sidecar == nil {
		h.rwMu.RUnlock()
		return nil, nil, nil, fmt.Errorf("sidecar unavailable after concurrent update")
	}
	return h.sidecar, h.slotLocks, h.rwMu.RUnlock, nil
}

func (h *sidecarHolder) stop() {
	h.rwMu.Lock()
	defer h.rwMu.Unlock()
	if h.sidecar != nil {
		_ = h.sidecar.Stop()
		h.sidecar = nil
	}
}

func acquireAnySlot(slotLocks []sync.Mutex) int {
	if len(slotLocks) == 0 {
		return 0
	}
	for i := len(slotLocks) - 1; i >= 0; i-- {
		if slotLocks[i].TryLock() {
			return i
		}
	}
	slotLocks[0].Lock()
	return 0
}

func makeDaemonReprobeFn(
	cfg *config.Config,
	store *state.Store,
	d Deps,
	sc prober.Sidecar,
	slotLocks []sync.Mutex,
	proxiesByKey map[string]common.Proxy,
) func(nodeKey string) (state.NodeRow, error) {
	if sc == nil {
		return nil
	}
	probeOpts, recordOpts, _, _, _ := probeSettings(cfg)
	return func(nodeKey string) (state.NodeRow, error) {
		proxy, ok := proxiesByKey[nodeKey]
		if !ok {
			row, err := store.GetNode(nodeKey)
			if err != nil || row == nil {
				return state.NodeRow{}, err
			}
			proxy = common.Proxy{"name": row.Name, "server": row.Server, "port": row.Port}
			if row.WSHost != "" {
				proxy["ws-opts"] = map[string]any{"headers": map[string]any{"Host": row.WSHost}}
			}
		}

		slot := acquireAnySlot(slotLocks)
		var selErr error
		var outcome state.ProbeOutcome
		if len(slotLocks) > 0 {
			selErr = sc.SelectProxy(slot, common.ProxyName(proxy))
			if selErr == nil {
				outcome = d.ProbeWithCfg(sc.SlotProxyURL(slot), probeOpts)
			}
			slotLocks[slot].Unlock()
		} else {
			selErr = sc.SelectProxy(slot, common.ProxyName(proxy))
			if selErr == nil {
				outcome = d.ProbeWithCfg(sc.SlotProxyURL(slot), probeOpts)
			}
		}
		if selErr != nil {
			return state.NodeRow{}, selErr
		}
		if _, err := store.RecordProbeWithOpts(proxy, outcome, recordOpts); err != nil {
			return state.NodeRow{}, err
		}
		fresh, err := store.GetNode(nodeKey)
		if err != nil || fresh == nil {
			return state.NodeRow{}, err
		}
		return *fresh, nil
	}
}

func stripDaemonTags(name, poolTag string) string {
	out := daemonTagStripRe.ReplaceAllString(name, " ")
	if trimmedTag := strings.TrimSpace(poolTag); trimmedTag != "" {
		re := regexp.MustCompile(`(?i)\s*` + regexp.QuoteMeta(trimmedTag) + `\s*`)
		out = re.ReplaceAllString(out, " ")
	}
	return strings.TrimSpace(strings.Join(strings.Fields(out), " "))
}

func buildNodeKeyLookup(poolTag string, rows []state.NodeRow) func(string) (string, bool) {
	byExact := make(map[string]string, len(rows))
	byStripped := make(map[string]string, len(rows))
	ambiguous := make(map[string]bool)
	for _, r := range rows {
		if r.Name == "" {
			continue
		}
		byExact[r.Name] = r.NodeKey
		stripped := stripDaemonTags(r.Name, poolTag)
		if stripped != "" {
			if prev, exists := byStripped[stripped]; exists && prev != r.NodeKey {
				ambiguous[stripped] = true
				delete(byStripped, stripped)
			} else if !ambiguous[stripped] {
				byStripped[stripped] = r.NodeKey
			}
		}
	}

	return func(name string) (string, bool) {
		if k, ok := byExact[name]; ok {
			return k, true
		}
		s := stripDaemonTags(name, poolTag)
		if s != "" && !ambiguous[s] {
			if k, ok := byStripped[s]; ok {
				return k, true
			}
		}
		return "", false
	}
}

func findActiveNodeKey(client controller.Client, groupName, poolTag string, rows []state.NodeRow) string {
	info, err := client.GetProxy(groupName)
	if err != nil || info == nil {
		return ""
	}

	lookup := buildNodeKeyLookup(poolTag, rows)

	cur := info.Now
	visited := map[string]bool{groupName: true}
	for hop := 0; hop < 3; hop++ {
		if cur == "" || strings.EqualFold(cur, "DIRECT") || strings.EqualFold(cur, "REJECT") || strings.EqualFold(cur, "REJECT-DROP") {
			return ""
		}
		if key, ok := lookup(cur); ok {
			return key
		}
		if visited[cur] {
			return ""
		}
		visited[cur] = true
		sub, subErr := client.GetProxy(cur)
		if subErr != nil || sub == nil || len(sub.All) == 0 || sub.Now == "" {
			break
		}
		cur = sub.Now
	}
	key, _ := lookup(cur)
	return key
}

// RunDaemon runs asynchronous dual-loop standby pool collection and active-node hot-switching until ctx is canceled.
func RunDaemon(ctx context.Context, cfg *config.Config, opts RunOptions, deps *Deps) error {
	d := resolveDeps(deps)

	dbPath := config.ResolvePath(cfg.BaseDir, cfg.Database.Path)
	store, err := state.NewStore(dbPath)
	if err != nil {
		return err
	}
	defer store.Close()

	holder := &sidecarHolder{}
	defer holder.stop()

	_, _, _, _, concurrency := probeSettings(cfg)

	poolInterval := opts.PoolRefreshInterval
	if poolInterval <= 0 {
		mins := cfg.Daemon.PoolRefreshIntervalMinutes
		if mins <= 0 {
			mins = 20
		}
		poolInterval = time.Duration(mins) * time.Minute
	}
	watchdogInterval := opts.WatchdogInterval
	if watchdogInterval <= 0 {
		secs := cfg.Daemon.WatchdogIntervalSeconds
		if secs <= 0 {
			secs = 60
		}
		watchdogInterval = time.Duration(secs) * time.Second
	}

	log.Printf("[INFO] Starting daemon mode (pool_refresh=%v, watchdog=%v, controller=%v, dry_run=%v)",
		poolInterval, watchdogInterval, cfg.ControllerEnabled(), opts.DryRun)

	runPoolStep := func(firstRun bool) {
		ensureFn := func(candidates []common.Proxy) (prober.Sidecar, []sync.Mutex, func(), error) {
			return holder.ensureAndPin(cfg, d, candidates, concurrency)
		}
		runOpts := opts
		if !firstRun {
			runOpts.ForceDiscovery = false
		}

		stats, _, _, cycleErr := runPoolCycleWithSidecar(cfg, store, runOpts, d, ensureFn)
		handlePoolRefreshResult(cfg, store, d, opts.DryRun, cycleErr, common.NowUTC8())
		if cycleErr != nil {
			log.Printf("[ERROR] Daemon pool refresh cycle failed: %v", cycleErr)
			return
		}
		if opts.DryRun {
			logDryRunRankingSummary(stats)
		}

		holder.rwMu.RLock()
		evaluateControllers(cfg, store, d, opts.DryRun, stats.candidates, stats.rateLimitedExitIPs, holder.sidecar, holder.slotLocks)
		holder.rwMu.RUnlock()
	}

	runWatchdogStep := func() {
		if !cfg.ControllerEnabled() || len(cfg.Controller.Targets) == 0 {
			return
		}
		holder.rwMu.RLock()
		sc := holder.sidecar
		slotLocks := holder.slotLocks
		var release func()
		if sc != nil && isSidecarAlive(sc) {
			release = holder.rwMu.RUnlock
		} else {
			candidates := append([]common.Proxy(nil), holder.candidates...)
			holder.rwMu.RUnlock()
			if sc == nil && len(candidates) == 0 {
				return
			}
			var err error
			sc, slotLocks, release, err = holder.ensureAndPin(cfg, d, candidates, concurrency)
			if err != nil {
				log.Printf("[WARNING] Watchdog failed to restart mihomo sidecar: %v", err)
				return
			}
		}
		defer release()

		rows, err := store.GetAllNodes()
		if err != nil {
			log.Printf("[ERROR] Watchdog failed to read nodes: %v", err)
			return
		}
		proxiesByKey := make(map[string]common.Proxy, len(holder.candidates))
		for _, p := range holder.candidates {
			proxiesByKey[common.NodeKeyFromProxy(p)] = p
		}
		reprobeFn := makeDaemonReprobeFn(cfg, store, d, sc, slotLocks, proxiesByKey)

		for _, target := range cfg.Controller.Targets {
			if strings.TrimSpace(target.APIURL) == "" {
				continue
			}
			client := d.NewControllerClient(target)
			for _, grp := range target.Groups {
				var rlExitIPs map[string]struct{}
				if activeKey := findActiveNodeKey(client, grp.Name, cfg.Discovery.PoolTag, rows); activeKey != "" {
					fresh, probeErr := reprobeFn(activeKey)
					if probeErr != nil {
						log.Printf("[WARNING] Watchdog probe of active node %s failed: %v", activeKey, probeErr)
					} else {
						if fresh.Status == "RATE_LIMITED" && fresh.ExitIP != "" {
							rlExitIPs = map[string]struct{}{fresh.ExitIP: {}}
						}
						if updatedRows, rErr := store.GetAllNodes(); rErr == nil {
							rows = updatedRows
						}
					}
				}

				res, evalErr := controller.EvaluateGroup(controller.EvaluateGroupParams{
					Target:             target,
					Group:              grp,
					Cfg:                cfg,
					Client:             client,
					Store:              store,
					Rows:               rows,
					RateLimitedExitIPs: rlExitIPs,
					DryRun:             opts.DryRun,
					ReprobeFn:          reprobeFn,
				})
				if evalErr != nil {
					log.Printf("[WARNING] Watchdog controller %s/%s error: %v", target.Name, grp.Name, evalErr)
					continue
				}
				if res.Action != "KEEP" {
					prefix := "[INFO]"
					if opts.DryRun {
						prefix = "[DRY-RUN]"
					}
					log.Printf(
						"%s [Watchdog %s/%s] action=%s %q -> %q reason=%s closed_conns=%d",
						prefix, target.Name, grp.Name, res.Action, res.PreviousNode, res.TargetNode, res.Reason, res.ClosedConnections,
					)
					if !opts.DryRun && (res.Action == "SWITCH" || res.Action == "FAIL_CLOSED" || res.Action == "FAIL_CLOSED_ERROR") {
						sendControllerGotify(cfg, d, res)
					}
				}
			}
		}
	}

	// Warm up standby pool synchronously on startup before launching async loops.
	runPoolStep(true)

	var wg sync.WaitGroup
	wg.Add(2)

	// Background standby pool refresh loop.
	go func() {
		defer wg.Done()
		poolTicker := time.NewTicker(poolInterval)
		defer poolTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-poolTicker.C:
				runPoolStep(false)
			}
		}
	}()

	// Independent active-node watchdog loop (keeps firing even during background pool refresh).
	go func() {
		defer wg.Done()
		watchdogTicker := time.NewTicker(watchdogInterval)
		defer watchdogTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-watchdogTicker.C:
				runWatchdogStep()
			}
		}
	}()

	<-ctx.Done()
	log.Printf("[INFO] Daemon shutting down gracefully...")
	wg.Wait()
	return nil
}

// handlePoolRefreshResult tracks consecutive pool refresh failures in SQLite meta
// and sends a cooldown-deduplicated Gotify alert once the failure streak reaches threshold.
func handlePoolRefreshResult(cfg *config.Config, store *state.Store, d Deps, dryRun bool, cycleErr error, now time.Time) {
	if store == nil {
		return
	}
	if cycleErr == nil {
		if prev, _ := store.GetMeta("pool_fail_streak"); prev != "" && prev != "0" {
			_ = store.SetMeta("pool_fail_streak", "0")
		}
		if prevAlert, _ := store.GetMeta("pool_fail_alert_at"); prevAlert != "" {
			_ = store.SetMeta("pool_fail_alert_at", "")
		}
		return
	}

	streak := 0
	if raw, _ := store.GetMeta("pool_fail_streak"); raw != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil && n > 0 {
			streak = n
		}
	}
	streak++
	_ = store.SetMeta("pool_fail_streak", strconv.Itoa(streak))

	threshold := 3
	cooldownMins := 360
	if cfg != nil {
		if cfg.Daemon.PoolFailAlertThreshold > 0 {
			threshold = cfg.Daemon.PoolFailAlertThreshold
		}
		if cfg.Daemon.PoolFailAlertCooldownMinutes > 0 {
			cooldownMins = cfg.Daemon.PoolFailAlertCooldownMinutes
		}
	}

	if dryRun || d.SendGotify == nil || streak < threshold {
		return
	}

	cooldown := time.Duration(cooldownMins) * time.Minute
	alertStr, _ := store.GetMeta("pool_fail_alert_at")
	shouldAlert := alertStr == ""
	if !shouldAlert {
		if alertDT, parseErr := time.ParseInLocation(common.TimeLayout, alertStr, common.UTC8); parseErr != nil || now.Sub(alertDT) >= cooldown {
			shouldAlert = true
		}
	}
	if !shouldAlert {
		return
	}

	msg := fmt.Sprintf("连续失败次数: %d\n最近错误: %v", streak, cycleErr)
	d.SendGotify(cfg, "ai-node-guard 订阅/节点池刷新连续失败", msg, 7)
	_ = store.SetMeta("pool_fail_alert_at", now.Format(common.TimeLayout))
}
