package guard

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/prober"
	"github.com/jeblove/egress_guard/internal/state"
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
