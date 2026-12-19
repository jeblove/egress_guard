package guard

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/controller"
	"github.com/jeblove/egress_guard/internal/prober"
	"github.com/jeblove/egress_guard/internal/state"
	"github.com/jeblove/egress_guard/internal/syncer"
)

type fakeSidecar struct {
	slots int
}

func (f fakeSidecar) SlotCount() int {
	if f.slots < 1 {
		return 1
	}
	return f.slots
}
func (f fakeSidecar) SlotProxyURL(slot int) string     { return fmt.Sprintf("http://127.0.0.1:%d", 17890+slot) }
func (f fakeSidecar) SelectProxy(int, string) error    { return nil }
func (f fakeSidecar) Stop() error                      { return nil }

func TestCircuitBreakerStopsExclusion(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "[AI专用] Node-1", "server": "n1.test", "port": 443},
		{"name": "[AI专用] Node-2", "server": "n2.test", "port": 443},
		{"name": "[AI专用] Node-3", "server": "n3.test", "port": 443},
	}

	cfg := &config.Config{
		BaseDir:  t.TempDir(),
		SyncMode: "substore_only",
		Database: config.DatabaseConfig{Path: "state.db"},
		Mihomo:   config.MihomoConfig{Binary: "mihomo", WorkDir: "mihomo_wd"},
		Probe: config.ProbeConfig{
			IncludePattern:        "(?i)(AI专用|AI风控排除)",
			ConfirmBlockedCount:   1,
			RecoveryOKCount:       2,
			RecoveryIntervalHours: 6,
			TimeoutSeconds:        5,
			BlockedRegions:        []string{"CN", "HK"},
		},
		CircuitBreaker: config.CircuitBreakerConfig{MinHealthyNodes: 2},
		Gotify:         config.GotifyConfig{Enabled: false},
	}

	var syncedKeys map[string]struct{}
	var gotifyTitle string
	syncCalls := 0
	gotifyCalls := 0

	deps := &Deps{
		FetchYAML: func(*config.Config) ([]common.Proxy, string, error) {
			return proxies, "", nil
		},
		NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
			return fakeSidecar{slots: concurrency}
		},
		Probe: func(string, time.Duration, map[string]struct{}) state.ProbeOutcome {
			return state.ProbeOutcome{Result: "BLOCKED_GEO", ExitIP: "1.1.1.1", CFLoc: "HK", Reason: "cf_trace_loc:HK"}
		},
		Sync: func(_ *config.Config, blockedKeys map[string]struct{}, _ []common.Proxy) error {
			syncCalls++
			syncedKeys = blockedKeys
			return nil
		},
		SendGotify: func(_ *config.Config, title, _ string, _ int) bool {
			gotifyCalls++
			gotifyTitle = title
			return true
		},
	}

	rc, err := RunGuard(cfg, RunOptions{}, deps)
	if err != nil {
		t.Fatalf("RunGuard returned error: %v", err)
	}
	if rc != 0 {
		t.Fatalf("RunGuard rc = %d, want 0", rc)
	}
	if syncCalls != 1 {
		t.Fatalf("Sync calls = %d, want 1", syncCalls)
	}
	if len(syncedKeys) != 1 {
		t.Fatalf("len(syncedKeys) = %d, want 1 (3 total, min_healthy_nodes=2)", len(syncedKeys))
	}
	if gotifyCalls != 1 || !strings.Contains(gotifyTitle, "熔断告警") {
		t.Fatalf("gotifyCalls=%d, title=%q, want 1 call with 熔断告警", gotifyCalls, gotifyTitle)
	}
}

func TestConcurrentProbingRunsInParallel(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "[AI专用] Node-1", "server": "n1.test", "port": 443},
		{"name": "[AI专用] Node-2", "server": "n2.test", "port": 443},
		{"name": "[AI专用] Node-3", "server": "n3.test", "port": 443},
		{"name": "[AI专用] Node-4", "server": "n4.test", "port": 443},
	}

	cfg := &config.Config{
		BaseDir:  t.TempDir(),
		SyncMode: "substore_only",
		Database: config.DatabaseConfig{Path: "state.db"},
		Mihomo:   config.MihomoConfig{Binary: "mihomo", WorkDir: "mihomo_wd"},
		Probe: config.ProbeConfig{
			IncludePattern:        "(?i)(AI专用|AI风控排除)",
			ConfirmBlockedCount:   2,
			RecoveryOKCount:       2,
			RecoveryIntervalHours: 6,
			TimeoutSeconds:        5,
			Concurrency:           4,
		},
		CircuitBreaker: config.CircuitBreakerConfig{MinHealthyNodes: 2},
	}

	var active atomic.Int32
	var maxActive atomic.Int32

	deps := &Deps{
		FetchYAML: func(*config.Config) ([]common.Proxy, string, error) {
			return proxies, "", nil
		},
		NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
			return fakeSidecar{slots: concurrency}
		},
		Probe: func(string, time.Duration, map[string]struct{}) state.ProbeOutcome {
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(50 * time.Millisecond)
			active.Add(-1)
			return state.ProbeOutcome{Result: "OK", ExitIP: "8.8.8.8", CFLoc: "US"}
		},
		Sync: func(*config.Config, map[string]struct{}, []common.Proxy) error {
			return nil
		},
	}

	rc, err := RunGuard(cfg, RunOptions{}, deps)
	if err != nil || rc != 0 {
		t.Fatalf("RunGuard rc=%d err=%v", rc, err)
	}
	if maxActive.Load() < 2 {
		t.Fatalf("expected concurrent probes >= 2, got maxActive=%d", maxActive.Load())
	}
}

type mockSidecarWithTracker struct {
	mu       sync.Mutex
	selected map[int]string
	slots    int
}

func newMockSidecar(slots int) *mockSidecarWithTracker {
	if slots < 1 {
		slots = 1
	}
	return &mockSidecarWithTracker{
		selected: make(map[int]string),
		slots:    slots,
	}
}

func (m *mockSidecarWithTracker) SlotCount() int { return m.slots }
func (m *mockSidecarWithTracker) SlotProxyURL(slot int) string {
	return fmt.Sprintf("http://127.0.0.1:%d#%d", 17890+slot, slot)
}
func (m *mockSidecarWithTracker) SelectProxy(slot int, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.selected[slot] = name
	return nil
}
func (m *mockSidecarWithTracker) CurrentProxy(slot int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.selected[slot]
}
func (m *mockSidecarWithTracker) Stop() error { return nil }

func slotFromURL(proxyURL string) int {
	idx := strings.LastIndex(proxyURL, "#")
	if idx < 0 {
		return 0
	}
	var s int
	_, _ = fmt.Sscanf(proxyURL[idx+1:], "%d", &s)
	return s
}

type mockController struct {
	mu           sync.Mutex
	proxies      map[string]*controller.ProxyInfo
	selectCalls  [][2]string
	refreshCalls []string
}

func newMockController() *mockController {
	return &mockController{proxies: make(map[string]*controller.ProxyInfo)}
}

func (m *mockController) GetProxy(name string) (*controller.ProxyInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.proxies[name]
	if !ok {
		return nil, http.ErrMissingFile
	}
	cp := *p
	cp.All = append([]string(nil), p.All...)
	return &cp, nil
}

func (m *mockController) GetRules() ([]controller.RuleInfo, error) {
	return nil, nil
}

func (m *mockController) SelectProxy(groupName, proxyName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.selectCalls = append(m.selectCalls, [2]string{groupName, proxyName})
	if g, ok := m.proxies[groupName]; ok {
		g.Now = proxyName
	}
	return nil
}

func (m *mockController) GetConnections() ([]controller.ConnectionInfo, error) { return nil, nil }
func (m *mockController) CloseConnection(string) error                         { return nil }
func (m *mockController) RefreshProvider(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refreshCalls = append(m.refreshCalls, name)
	return nil
}
func (m *mockController) CurrentNow(group string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if g, ok := m.proxies[group]; ok {
		return g.Now
	}
	return ""
}

func TestRateLimitNonBlockingAndHighLatencyNoSharedIPContagion(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "[AI专用] RL-1", "server": "rl1.test", "port": 443},
		{"name": "[AI专用] RLSibling-1", "server": "rlsib.test", "port": 443},
		{"name": "[AI专用] Slow-1", "server": "slow1.test", "port": 443},
		{"name": "[AI专用] HealthyShared-1", "server": "ok1.test", "port": 443},
		{"name": "[AI专用] HealthyDedicated-2", "server": "ok2.test", "port": 443},
	}

	cfg := &config.Config{
		BaseDir:   t.TempDir(),
		GuardMode: "smart_rank",
		SyncMode:  "substore_only",
		Database:  config.DatabaseConfig{Path: "state.db"},
		Mihomo:    config.MihomoConfig{Binary: "mihomo", WorkDir: "wd"},
		Probe: config.ProbeConfig{
			IncludePattern:      "(?i)(AI专用|AI风控排除)",
			ConfirmBlockedCount: 1,
			RecoveryOKCount:     1,
			MaxLatencyMS:        1000,
			Concurrency:         1,
		},
		Ranking:        config.RankingConfig{Profiles: config.DefaultProfiles()},
		CircuitBreaker: config.CircuitBreakerConfig{MinHealthyNodes: 1},
	}

	sc := newMockSidecar(1)
	var syncedOpts syncer.OperatorRenderOptions
	deps := &Deps{
		FetchYAML: func(*config.Config) ([]common.Proxy, string, error) { return proxies, "", nil },
		NewSidecar: func(string, string, []common.Proxy, int, int, int, time.Duration) prober.Sidecar {
			return sc
		},
		ProbeWithCfg: func(proxyURL string, _ prober.ProbeOptions) state.ProbeOutcome {
			switch sc.CurrentProxy(slotFromURL(proxyURL)) {
			case "[AI专用] RL-1":
				return state.ProbeOutcome{Result: "RATE_LIMITED", ExitIP: "50.7.21.90", CFLoc: "SG", LatencyMS: 90, RateLimitReason: "rate_limited:google_jetski:HTTP503"}
			case "[AI专用] RLSibling-1":
				return state.ProbeOutcome{Result: "OK", ExitIP: "50.7.21.90", CFLoc: "SG", LatencyMS: 80}
			case "[AI专用] Slow-1":
				return state.ProbeOutcome{Result: "OK", ExitIP: "9.9.9.9", CFLoc: "US", LatencyMS: 2500}
			case "[AI专用] HealthyShared-1":
				// Shares 9.9.9.9 with Slow-1: MUST NOT be excluded by shared_blocked_exit_ip!
				return state.ProbeOutcome{Result: "OK", ExitIP: "9.9.9.9", CFLoc: "US", LatencyMS: 120}
			default:
				return state.ProbeOutcome{Result: "OK", ExitIP: "8.8.8.8", CFLoc: "US", LatencyMS: 100}
			}
		},
		SyncWithOpts: func(_ *config.Config, _ []common.Proxy, opts syncer.OperatorRenderOptions) error {
			syncedOpts = opts
			return nil
		},
	}

	rc, err := RunGuard(cfg, RunOptions{}, deps)
	if err != nil || rc != 0 {
		t.Fatalf("RunGuard rc=%d err=%v", rc, err)
	}
	if _, excluded := syncedOpts.BlockedKeys["rl1.test:443"]; excluded {
		t.Fatal("RATE_LIMITED node must not be in BlockedKeys")
	}
	if _, excluded := syncedOpts.BlockedKeys["rlsib.test:443"]; excluded {
		t.Fatal("sibling sharing IP with RATE_LIMITED node must not be in BlockedKeys")
	}
	if _, excluded := syncedOpts.BlockedKeys["ok1.test:443"]; excluded {
		t.Fatal("healthy sibling sharing IP with HIGH_LATENCY node must NOT be excluded")
	}
	if _, excluded := syncedOpts.BlockedKeys["slow1.test:443"]; !excluded {
		t.Fatal("expected HIGH_LATENCY node Slow-1 to be excluded")
	}
	if len(syncedOpts.RankedKeys) < 3 || syncedOpts.RankedKeys[0] != "ok2.test:443" {
		t.Fatalf("expected dedicated HealthyDedicated-2 ranked #1, got %v", syncedOpts.RankedKeys)
	}
}

func TestSmartSwitchAndDryRun(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "[AI专用] SG-RL", "server": "sgrl.test", "port": 443},
		{"name": "[AI专用] US-OK", "server": "usok.test", "port": 443},
		{"name": "[AI专用] JP-Temp", "server": "jptemp.test", "port": 443},
	}

	cfg := &config.Config{
		BaseDir:   t.TempDir(),
		GuardMode: "smart_switch",
		SyncMode:  "substore_only",
		Database:  config.DatabaseConfig{Path: "state.db"},
		Mihomo:    config.MihomoConfig{Binary: "mihomo", WorkDir: "wd"},
		Probe: config.ProbeConfig{
			IncludePattern:      "(?i)(AI专用|AI风控排除)",
			ConfirmBlockedCount: 2,
			Concurrency:         1,
		},
		Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()},
		Controller: config.ControllerConfig{
			Targets: []config.ControllerTargetConfig{
				{
					Name:            "home",
					APIURL:          "http://127.0.0.1:9090",
					RefreshProvider: "substore",
					Groups: []config.ControllerGroupConfig{
						{
							Name:                   "AI",
							Profile:                "balanced",
							RateLimitFailThreshold: 1,
						},
					},
				},
			},
		},
		CircuitBreaker: config.CircuitBreakerConfig{MinHealthyNodes: 1},
	}

	sc := newMockSidecar(1)
	mc := newMockController()
	mc.proxies["AI"] = &controller.ProxyInfo{
		Name: "AI",
		Type: "Selector",
		Now:  "[AI专用] SG-RL",
		All:  []string{"[AI专用] SG-RL", "[AI专用] US-OK", "[AI专用] JP-Temp"},
	}

	syncCount := 0
	gotifyCount := 0
	deps := &Deps{
		FetchYAML: func(*config.Config) ([]common.Proxy, string, error) { return proxies, "", nil },
		NewSidecar: func(string, string, []common.Proxy, int, int, int, time.Duration) prober.Sidecar {
			return sc
		},
		ProbeWithCfg: func(proxyURL string, _ prober.ProbeOptions) state.ProbeOutcome {
			switch sc.CurrentProxy(slotFromURL(proxyURL)) {
			case "[AI专用] SG-RL":
				return state.ProbeOutcome{Result: "RATE_LIMITED", ExitIP: "50.7.21.90", CFLoc: "SG", LatencyMS: 90, RateLimitReason: "rate_limited:google_jetski:HTTP503"}
			case "[AI专用] US-OK":
				return state.ProbeOutcome{Result: "OK", ExitIP: "8.8.8.8", CFLoc: "US", LatencyMS: 110}
			default:
				return state.ProbeOutcome{Result: "TEMP_ERROR", Reason: "network_error:Timeout"}
			}
		},
		SyncWithOpts: func(_ *config.Config, _ []common.Proxy, _ syncer.OperatorRenderOptions) error {
			syncCount++
			return nil
		},
		SendGotify: func(_ *config.Config, _ string, _ string, _ int) bool {
			gotifyCount++
			return true
		},
		NewControllerClient: func(config.ControllerTargetConfig) controller.Client { return mc },
	}

	// 1. Dry-run must perform zero mutations.
	rc, err := RunGuard(cfg, RunOptions{DryRun: true}, deps)
	if err != nil || rc != 0 {
		t.Fatalf("DryRun RunGuard rc=%d err=%v", rc, err)
	}
	if syncCount != 0 || len(mc.selectCalls) != 0 || len(mc.refreshCalls) != 0 || gotifyCount != 0 {
		t.Fatalf("dry-run performed mutations: sync=%d select=%v refresh=%v gotify=%d", syncCount, mc.selectCalls, mc.refreshCalls, gotifyCount)
	}

	// 2. Live run syncs ranking, refreshes provider, hot-switches SG-RL -> US-OK, and notifies Gotify.
	rc, err = RunGuard(cfg, RunOptions{}, deps)
	if err != nil || rc != 0 {
		t.Fatalf("Live RunGuard rc=%d err=%v", rc, err)
	}
	if syncCount != 1 || len(mc.refreshCalls) != 1 || mc.CurrentNow("AI") != "[AI专用] US-OK" || gotifyCount != 1 {
		t.Fatalf("unexpected live run side effects: sync=%d refresh=%v now=%q gotify=%d", syncCount, mc.refreshCalls, mc.CurrentNow("AI"), gotifyCount)
	}
}

func TestDiscoveryFullPoolPlanning(t *testing.T) {
	enabled := true
	proxies := []common.Proxy{
		{"name": "官网到期通知", "server": "info.test", "port": 443},
		{"name": "🇭🇰HK-01", "server": "hk.test", "port": 443},
		{"name": "🇨🇳 上海 01", "server": "sh.test", "port": 443},
		{"name": "🇨🇳TW01 / Hinet🏠", "server": "tw.test", "port": 443},
		{"name": "🇺🇸US-Fast", "server": "usfast.test", "port": 443},
		{"name": "🇯🇵JP-Good", "server": "jpgood.test", "port": 443},
		{"name": "🇸🇬SG-Slow", "server": "sgslow.test", "port": 443},
	}

	cfg := &config.Config{
		BaseDir:   t.TempDir(),
		GuardMode: "smart_rank",
		SyncMode:  "substore_only",
		Database:  config.DatabaseConfig{Path: "state.db"},
		Mihomo:    config.MihomoConfig{Binary: "mihomo", WorkDir: "wd"},
		Discovery: config.DiscoveryConfig{
			Enabled:            &enabled,
			Scope:              "all",
			ExcludeNamePattern: config.DefaultExcludeNamePattern,
			PoolTag:            "[AI专用]",
			PoolSize:           3,
			MinPoolHealthy:     1,
		},
		Probe: config.ProbeConfig{
			ConfirmBlockedCount: 2,
			Concurrency:         1,
		},
		Ranking:        config.RankingConfig{Profiles: config.DefaultProfiles()},
		CircuitBreaker: config.CircuitBreakerConfig{MinHealthyNodes: 1},
	}

	sc := newMockSidecar(1)
	var syncedOpts syncer.OperatorRenderOptions
	probedNames := make(map[string]bool)

	deps := &Deps{
		FetchYAML: func(*config.Config) ([]common.Proxy, string, error) { return proxies, "", nil },
		NewSidecar: func(string, string, []common.Proxy, int, int, int, time.Duration) prober.Sidecar {
			return sc
		},
		ProbeWithCfg: func(proxyURL string, _ prober.ProbeOptions) state.ProbeOutcome {
			name := sc.CurrentProxy(slotFromURL(proxyURL))
			probedNames[name] = true
			switch name {
			case "🇺🇸US-Fast":
				return state.ProbeOutcome{Result: "OK", ExitIP: "8.8.8.8", CFLoc: "US", LatencyMS: 90}
			case "🇨🇳TW01 / Hinet🏠":
				return state.ProbeOutcome{Result: "OK", ExitIP: "61.224.1.1", CFLoc: "TW", LatencyMS: 70}
			case "🇯🇵JP-Good":
				return state.ProbeOutcome{Result: "OK", ExitIP: "43.1.1.1", CFLoc: "JP", LatencyMS: 120}
			default:
				return state.ProbeOutcome{Result: "OK", ExitIP: "50.1.1.1", CFLoc: "SG", LatencyMS: 800}
			}
		},
		SyncWithOpts: func(_ *config.Config, _ []common.Proxy, opts syncer.OperatorRenderOptions) error {
			syncedOpts = opts
			return nil
		},
	}

	rc, err := RunGuard(cfg, RunOptions{}, deps)
	if err != nil || rc != 0 {
		t.Fatalf("Discovery RunGuard rc=%d err=%v", rc, err)
	}
	if probedNames["官网到期通知"] || probedNames["🇭🇰HK-01"] || probedNames["🇨🇳 上海 01"] {
		t.Fatalf("expected excluded info/HK/CN proxies to be skipped in discovery scope: %+v", probedNames)
	}
	if !probedNames["🇨🇳TW01 / Hinet🏠"] {
		t.Fatalf("expected 🇨🇳TW01 to be kept (resolved to TW, not CN): %+v", probedNames)
	}
	if len(syncedOpts.PoolKeys) != 3 {
		t.Fatalf("expected PoolSize=3, got %+v", syncedOpts.PoolKeys)
	}
	if _, ok := syncedOpts.PoolKeys["tw.test:443"]; !ok {
		t.Fatalf("expected TW01 in PoolKeys, got %+v", syncedOpts.PoolKeys)
	}
	if _, ok := syncedOpts.PoolKeys["usfast.test:443"]; !ok {
		t.Fatalf("expected US-Fast in PoolKeys, got %+v", syncedOpts.PoolKeys)
	}
	if _, ok := syncedOpts.PoolKeys["jpgood.test:443"]; !ok {
		t.Fatalf("expected JP-Good in PoolKeys, got %+v", syncedOpts.PoolKeys)
	}
}

func TestRunDaemonAsyncWatchdogFailover(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "[AI专用] Node-1", "server": "n1.test", "port": 443},
		{"name": "[AI专用] Node-2", "server": "n2.test", "port": 443},
	}

	cfg := &config.Config{
		BaseDir:   t.TempDir(),
		GuardMode: "smart_switch",
		SyncMode:  "substore_only",
		Database:  config.DatabaseConfig{Path: "state.db"},
		Mihomo:    config.MihomoConfig{Binary: "mihomo", WorkDir: "wd"},
		Probe: config.ProbeConfig{
			IncludePattern:      "(?i)(AI专用|AI风控排除)",
			ConfirmBlockedCount: 2,
			Concurrency:         2,
		},
		Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()},
		Controller: config.ControllerConfig{
			Targets: []config.ControllerTargetConfig{
				{
					Name:   "home",
					APIURL: "http://127.0.0.1:9090",
					Groups: []config.ControllerGroupConfig{
						{
							Name:                   "AI",
							Profile:                "balanced",
							RateLimitFailThreshold: 1,
						},
					},
				},
			},
		},
		CircuitBreaker: config.CircuitBreakerConfig{MinHealthyNodes: 1},
	}

	sc := newMockSidecar(2)
	mc := newMockController()
	mc.proxies["AI"] = &controller.ProxyInfo{
		Name: "AI",
		Type: "Selector",
		Now:  "[AI专用] Node-1",
		All:  []string{"[AI专用] Node-1", "[AI专用] Node-2"},
	}

	var node1Broken atomic.Bool
	var gotifyCalls atomic.Int32
	var initialSyncs atomic.Int32

	deps := &Deps{
		FetchYAML: func(*config.Config) ([]common.Proxy, string, error) { return proxies, "", nil },
		NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
			return sc
		},
		ProbeWithCfg: func(proxyURL string, _ prober.ProbeOptions) state.ProbeOutcome {
			name := sc.CurrentProxy(slotFromURL(proxyURL))
			if name == "[AI专用] Node-1" && node1Broken.Load() {
				return state.ProbeOutcome{Result: "RATE_LIMITED", ExitIP: "1.1.1.1", CFLoc: "US", LatencyMS: 90, RateLimitReason: "rate_limited:google_jetski:HTTP503"}
			}
			if name == "[AI专用] Node-1" {
				return state.ProbeOutcome{Result: "OK", ExitIP: "1.1.1.1", CFLoc: "US", LatencyMS: 80}
			}
			return state.ProbeOutcome{Result: "OK", ExitIP: "2.2.2.2", CFLoc: "JP", LatencyMS: 100}
		},
		SyncWithOpts: func(*config.Config, []common.Proxy, syncer.OperatorRenderOptions) error {
			initialSyncs.Add(1)
			return nil
		},
		SendGotify: func(*config.Config, string, string, int) bool {
			gotifyCalls.Add(1)
			return true
		},
		NewControllerClient: func(config.ControllerTargetConfig) controller.Client { return mc },
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunDaemon(ctx, cfg, RunOptions{
			PoolRefreshInterval: 500 * time.Millisecond,
			WatchdogInterval:    30 * time.Millisecond,
		}, deps)
	}()

	// Wait until initial warm-up pool cycle finishes while Node-1 is still healthy.
	warmDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(warmDeadline) && initialSyncs.Load() < 1 {
		time.Sleep(20 * time.Millisecond)
	}
	if initialSyncs.Load() < 1 {
		t.Fatal("daemon did not complete initial pool warm-up in time")
	}
	if mc.CurrentNow("AI") != "[AI专用] Node-1" {
		t.Fatalf("expected Node-1 kept after healthy warm-up, got %q", mc.CurrentNow("AI"))
	}

	// Now break Node-1 so the async watchdog detects it and switches to pre-warmed Node-2.
	node1Broken.Store(true)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if mc.CurrentNow("AI") == "[AI专用] Node-2" && gotifyCalls.Load() >= 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if mc.CurrentNow("AI") != "[AI专用] Node-2" {
		t.Fatalf("watchdog failed to fail over to standby Node-2; current=%q", mc.CurrentNow("AI"))
	}
	if gotifyCalls.Load() < 1 {
		t.Fatalf("expected Gotify notification on watchdog failover, got %d", gotifyCalls.Load())
	}

	cancel()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("RunDaemon returned error on shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunDaemon did not exit cleanly after context cancel")
	}
}

func TestShouldRunDiscoveryQualityAndBudget(t *testing.T) {
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	defer store.Close()

	now := common.NowUTC8()
	nowStr := now.Format(common.TimeLayout)
	_ = store.SetMeta("last_discovery_at", nowStr)

	// 4 healthy nodes in pool, but all have high latency (> max_latency_ms 500) -> tier1_pool=0 < min_quality_nodes(2).
	scoped := make([]common.Proxy, 0, 4)
	for i := 1; i <= 4; i++ {
		p := common.Proxy{
			"name":   fmt.Sprintf("Node-%d", i),
			"server": fmt.Sprintf("1.1.1.%d", i),
			"port":   443,
		}
		scoped = append(scoped, p)
		key := common.NodeKeyFromProxy(p)
		if _, err := store.RecordProbe(p, state.ProbeOutcome{
			Result:    "OK",
			LatencyMS: 900,
			ExitIP:    fmt.Sprintf("1.1.1.%d", i),
			CFLoc:     "SG",
		}, 2, 2); err != nil {
			t.Fatalf("seed node %d: %v", i, err)
		}
		if err := store.UpdateNodeScoresAndPool([]state.NodeScoreUpdate{{NodeKey: key, QualityScore: 60, InPool: 1}}); err != nil {
			t.Fatalf("seed pool %d: %v", i, err)
		}
	}

	minQual := 2
	maxRuns := 2
	cfg := &config.Config{
		Discovery: config.DiscoveryConfig{
			MinPoolHealthy:       4,
			MinQualityNodes:      &minQual,
			EmergencyWindowHours: 6,
			EmergencyMaxRuns:     &maxRuns,
			RefreshIntervalHours: 24,
		},
		Probe: config.ProbeConfig{
			MaxLatencyMS: 500,
		},
	}

	var gotifyAlerts int
	deps := Deps{
		SendGotify: func(_ *config.Config, title, message string, priority int) bool {
			gotifyAlerts++
			return true
		},
	}

	// Run 1 & 2: allowed by emergency budget
	for run := 1; run <= 2; run++ {
		full, emerg, _, err := shouldRunDiscovery(cfg, store, scoped, false, false, deps)
		if err != nil {
			t.Fatalf("run %d err: %v", run, err)
		}
		if !full || !emerg {
			t.Fatalf("run %d expected full=true emerg=true, got full=%v emerg=%v", run, full, emerg)
		}
		if err := recordEmergencyRun(store, common.NowUTC8(), 6); err != nil {
			t.Fatalf("record run %d: %v", run, err)
		}
	}

	// Run 3: budget exhausted -> skips full discovery and sends 1 Gotify alert
	full3, emerg3, _, err := shouldRunDiscovery(cfg, store, scoped, false, false, deps)
	if err != nil {
		t.Fatalf("run 3 err: %v", err)
	}
	if full3 || emerg3 {
		t.Fatalf("run 3 expected full=false emerg=false when budget exhausted, got full=%v emerg=%v", full3, emerg3)
	}
	if gotifyAlerts != 1 {
		t.Fatalf("expected 1 Gotify alert on budget exhaustion, got %d", gotifyAlerts)
	}

	// Run 4: still exhausted, should NOT spam duplicate Gotify alert
	full4, _, _, err := shouldRunDiscovery(cfg, store, scoped, false, false, deps)
	if err != nil {
		t.Fatalf("run 4 err: %v", err)
	}
	if full4 {
		t.Fatalf("run 4 expected full=false")
	}
	if gotifyAlerts != 1 {
		t.Fatalf("expected deduplicated Gotify alert count=1, got %d", gotifyAlerts)
	}
}

func TestHandlePoolRefreshResultAlertCooldownAndReset(t *testing.T) {
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	defer store.Close()

	cfg := &config.Config{
		Daemon: config.DaemonConfig{
			PoolFailAlertThreshold:       3,
			PoolFailAlertCooldownMinutes: 360,
		},
	}

	var alerts int
	deps := Deps{
		SendGotify: func(_ *config.Config, title, message string, priority int) bool {
			alerts++
			return true
		},
	}

	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, common.UTC8)
	sampleErr := fmt.Errorf("substore 500")

	// Failures 1 & 2: below threshold -> no alert.
	handlePoolRefreshResult(cfg, store, deps, false, sampleErr, t0)
	handlePoolRefreshResult(cfg, store, deps, false, sampleErr, t0.Add(20*time.Minute))
	if alerts != 0 {
		t.Fatalf("expected 0 alerts before threshold, got %d", alerts)
	}

	// Failure 3: reaches threshold -> 1st alert.
	handlePoolRefreshResult(cfg, store, deps, false, sampleErr, t0.Add(40*time.Minute))
	if alerts != 1 {
		t.Fatalf("expected 1 alert at threshold, got %d", alerts)
	}

	// Failure 4 within 6h cooldown -> deduplicated, still 1.
	handlePoolRefreshResult(cfg, store, deps, false, sampleErr, t0.Add(60*time.Minute))
	if alerts != 1 {
		t.Fatalf("expected deduplicated alert count=1 within cooldown, got %d", alerts)
	}

	// Failure after 6h cooldown -> 2nd alert.
	handlePoolRefreshResult(cfg, store, deps, false, sampleErr, t0.Add(401*time.Minute))
	if alerts != 2 {
		t.Fatalf("expected 2nd alert after cooldown, got %d", alerts)
	}

	// Success resets streak and alert timestamp.
	handlePoolRefreshResult(cfg, store, deps, false, nil, t0.Add(420*time.Minute))
	if streak, _ := store.GetMeta("pool_fail_streak"); streak != "0" {
		t.Fatalf("expected streak reset to 0, got %q", streak)
	}

	// New outage requires 3 consecutive failures again before alerting.
	handlePoolRefreshResult(cfg, store, deps, false, sampleErr, t0.Add(440*time.Minute))
	handlePoolRefreshResult(cfg, store, deps, false, sampleErr, t0.Add(460*time.Minute))
	if alerts != 2 {
		t.Fatalf("expected still 2 alerts before new streak reaches 3, got %d", alerts)
	}
	handlePoolRefreshResult(cfg, store, deps, false, sampleErr, t0.Add(480*time.Minute))
	if alerts != 3 {
		t.Fatalf("expected 3rd alert on new outage reaching threshold, got %d", alerts)
	}
}

func TestToProbeDeduplicatesByNodeKey(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "[AI专用] SG-1", "server": "sg1.test", "port": 443},
		{"name": "[AI专用] SG-1", "server": "sg1.test", "port": 443},
		{"name": "[AI专用] KR-1", "server": "kr1.test", "port": 443},
	}

	cfg := &config.Config{
		BaseDir:  t.TempDir(),
		SyncMode: "substore_only",
		Database: config.DatabaseConfig{Path: "state.db"},
		Mihomo:   config.MihomoConfig{Binary: "mihomo", WorkDir: "mihomo_wd"},
		Probe: config.ProbeConfig{
			IncludePattern:        "(?i)(AI专用|AI风控排除)",
			ConfirmBlockedCount:   2,
			RecoveryOKCount:       2,
			RecoveryIntervalHours: 6,
			TimeoutSeconds:        5,
			Concurrency:           2,
		},
		CircuitBreaker: config.CircuitBreakerConfig{MinHealthyNodes: 1},
	}

	var calls atomic.Int32
	deps := &Deps{
		FetchYAML: func(*config.Config) ([]common.Proxy, string, error) {
			return proxies, "", nil
		},
		NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
			return fakeSidecar{slots: concurrency}
		},
		Probe: func(string, time.Duration, map[string]struct{}) state.ProbeOutcome {
			calls.Add(1)
			return state.ProbeOutcome{Result: "OK", ExitIP: "8.8.8.8", CFLoc: "US"}
		},
		Sync: func(*config.Config, map[string]struct{}, []common.Proxy) error {
			return nil
		},
	}

	rc, err := RunGuard(cfg, RunOptions{}, deps)
	if err != nil || rc != 0 {
		t.Fatalf("RunGuard rc=%d err=%v", rc, err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 unique probes (deduped by node_key), got %d", got)
	}

	store, err := state.NewStore(filepath.Join(cfg.BaseDir, "state.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	row, err := store.GetNode("sg1.test:443")
	if err != nil || row == nil {
		t.Fatalf("get node sg1.test:443: row=%v err=%v", row, err)
	}
	if row.ConsecutiveOK != 1 {
		t.Fatalf("duplicate node in single round must only record once, got consecutive_ok=%d", row.ConsecutiveOK)
	}
}

func TestDetectTransparentProxy(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "p1", "server": "s1.test", "port": 443},
		{"name": "p2", "server": "s2.test", "port": 6009},
		{"name": "p3", "server": "s3.test", "port": 8443},
	}

	// Fast (<10ms) handshakes to multiple proxy endpoints -> flag possible double-proxy.
	msg, ok := detectTransparentProxy(proxies, func(string, time.Duration) (time.Duration, error) {
		return 2 * time.Millisecond, nil
	})
	if !ok || !strings.Contains(msg, "double-proxy") {
		t.Fatalf("expected double-proxy warning, got ok=%v msg=%q", ok, msg)
	}

	// Normal WAN RTT -> no warning.
	if msg, ok := detectTransparentProxy(proxies, func(string, time.Duration) (time.Duration, error) {
		return 65 * time.Millisecond, nil
	}); ok {
		t.Fatalf("unexpected warning for normal RTT: %s", msg)
	}

	// Single fast endpoint (<2) -> no warning.
	var n int
	if msg, ok := detectTransparentProxy(proxies, func(string, time.Duration) (time.Duration, error) {
		n++
		if n == 1 {
			return 2 * time.Millisecond, nil
		}
		return 80 * time.Millisecond, nil
	}); ok {
		t.Fatalf("unexpected warning for single fast endpoint: %s", msg)
	}
}
