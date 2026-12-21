package guard

import (
	"context"
	"errors"
	"fmt"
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

type livenessFakeSidecar struct {
	slots    int
	alive    atomic.Bool
	stopped  atomic.Bool
	startErr error

	mu       sync.Mutex
	selected map[int]string
}

func newLivenessFakeSidecar(slots int) *livenessFakeSidecar {
	if slots < 1 {
		slots = 1
	}
	sc := &livenessFakeSidecar{
		slots:    slots,
		selected: make(map[int]string),
	}
	sc.alive.Store(true)
	return sc
}

func (f *livenessFakeSidecar) Start() error {
	if f.startErr != nil {
		f.alive.Store(false)
		return f.startErr
	}
	f.alive.Store(true)
	return nil
}

func (f *livenessFakeSidecar) Alive() bool {
	return f.alive.Load()
}

func (f *livenessFakeSidecar) Kill() {
	f.alive.Store(false)
}

func (f *livenessFakeSidecar) SlotCount() int { return f.slots }

func (f *livenessFakeSidecar) SlotProxyURL(slot int) string {
	return fmt.Sprintf("http://127.0.0.1:%d#%d", 17890+slot, slot)
}

func (f *livenessFakeSidecar) SelectProxy(slot int, name string) error {
	if !f.alive.Load() {
		return errors.New("sidecar is dead")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.selected[slot] = name
	return nil
}

func (f *livenessFakeSidecar) CurrentProxy(slot int) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.selected[slot]
}

func (f *livenessFakeSidecar) Stop() error {
	f.alive.Store(false)
	f.stopped.Store(true)
	return nil
}

func TestSidecarHolderEnsureAndPinRestartsDeadSidecar(t *testing.T) {
	candidates := []common.Proxy{
		{"name": "[AI专用] Node-1", "server": "n1.test", "port": 443},
		{"name": "[AI专用] Node-2", "server": "n2.test", "port": 443},
	}
	cfg := &config.Config{
		BaseDir: t.TempDir(),
		Mihomo:  config.MihomoConfig{Binary: "mihomo", WorkDir: "wd"},
	}

	var mu sync.Mutex
	var created []*livenessFakeSidecar
	var starts atomic.Int32

	d := resolveDeps(&Deps{
		NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
			starts.Add(1)
			sc := newLivenessFakeSidecar(concurrency)
			mu.Lock()
			created = append(created, sc)
			mu.Unlock()
			return sc
		},
	})

	holder := &sidecarHolder{}
	defer holder.stop()

	// 1. Initial start.
	sc1, locks1, rel1, err := holder.ensureAndPin(cfg, d, candidates, 2)
	if err != nil {
		t.Fatalf("initial ensureAndPin failed: %v", err)
	}
	if starts.Load() != 1 {
		t.Fatalf("expected 1 start, got %d", starts.Load())
	}
	if len(locks1) != 2 {
		t.Fatalf("expected 2 slotLocks, got %d", len(locks1))
	}
	rel1()

	// 2. Same candidates while live -> keeps existing sidecar.
	sc2, locks2, rel2, err := holder.ensureAndPin(cfg, d, candidates, 2)
	if err != nil {
		t.Fatalf("second ensureAndPin failed: %v", err)
	}
	if starts.Load() != 1 {
		t.Fatalf("expected live sidecar to be reused (starts=%d)", starts.Load())
	}
	if sc2 != sc1 || &locks2[0] != &locks1[0] {
		t.Fatal("expected same sidecar and slotLocks when alive")
	}
	rel2()

	// 3. Mark sidecar dead with unchanged candidates -> restarts and allocates new slotLocks.
	created[0].Kill()
	sc3, locks3, rel3, err := holder.ensureAndPin(cfg, d, candidates, 2)
	if err != nil {
		t.Fatalf("restart ensureAndPin failed: %v", err)
	}
	if starts.Load() != 2 {
		t.Fatalf("expected dead sidecar to trigger restart (starts=%d)", starts.Load())
	}
	if !created[0].stopped.Load() {
		t.Fatal("expected Stop() to be called on dead sidecar before restart")
	}
	if sc3 == sc1 {
		t.Fatal("expected new sidecar instance after restart")
	}
	if !created[1].Alive() {
		t.Fatal("expected restarted sidecar to be alive")
	}
	if &locks3[0] == &locks1[0] {
		t.Fatal("expected new slotLocks slice after restart")
	}
	rel3()
}

func TestSidecarHolderTreatsNonLivenessFakeAsAlive(t *testing.T) {
	candidates := []common.Proxy{
		{"name": "[AI专用] Node-1", "server": "n1.test", "port": 443},
	}
	cfg := &config.Config{
		BaseDir: t.TempDir(),
		Mihomo:  config.MihomoConfig{Binary: "mihomo", WorkDir: "wd"},
	}

	var starts atomic.Int32
	d := resolveDeps(&Deps{
		NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
			starts.Add(1)
			return fakeSidecar{slots: concurrency}
		},
	})

	holder := &sidecarHolder{}
	defer holder.stop()

	sc1, _, rel1, err := holder.ensureAndPin(cfg, d, candidates, 1)
	if err != nil {
		t.Fatalf("first ensureAndPin: %v", err)
	}
	rel1()

	sc2, _, rel2, err := holder.ensureAndPin(cfg, d, candidates, 1)
	if err != nil {
		t.Fatalf("second ensureAndPin: %v", err)
	}
	rel2()

	if starts.Load() != 1 || sc1 != sc2 {
		t.Fatalf("expected non-liveness Sidecar fake to be treated as alive (starts=%d)", starts.Load())
	}
}

func TestSidecarHolderRestartFailureThenRecovery(t *testing.T) {
	candidates := []common.Proxy{
		{"name": "[AI专用] Node-1", "server": "n1.test", "port": 443},
	}
	cfg := &config.Config{
		BaseDir: t.TempDir(),
		Mihomo:  config.MihomoConfig{Binary: "mihomo", WorkDir: "wd"},
	}

	var failStart atomic.Bool
	var starts atomic.Int32
	var mu sync.Mutex
	var created []*livenessFakeSidecar

	d := resolveDeps(&Deps{
		NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
			starts.Add(1)
			sc := newLivenessFakeSidecar(concurrency)
			if failStart.Load() {
				sc.startErr = errors.New("boom")
			}
			mu.Lock()
			created = append(created, sc)
			mu.Unlock()
			return sc
		},
	})

	holder := &sidecarHolder{}
	defer holder.stop()

	_, _, rel1, err := holder.ensureAndPin(cfg, d, candidates, 1)
	if err != nil {
		t.Fatalf("initial ensureAndPin: %v", err)
	}
	rel1()

	// Kill sc1 and make next Start fail.
	created[0].Kill()
	failStart.Store(true)
	if _, _, _, err := holder.ensureAndPin(cfg, d, candidates, 1); err == nil {
		t.Fatal("expected error when restart Start fails")
	}

	// Subsequent call succeeds once Start recovers.
	failStart.Store(false)
	_, _, rel3, err := holder.ensureAndPin(cfg, d, candidates, 1)
	if err != nil {
		t.Fatalf("recovery ensureAndPin failed: %v", err)
	}
	rel3()
	if starts.Load() != 3 {
		t.Fatalf("expected 3 starts total, got %d", starts.Load())
	}
}

func TestRunDaemonWatchdogRecoversDeadSidecar(t *testing.T) {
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

	mc := newMockController()
	mc.proxies["AI"] = &controller.ProxyInfo{
		Name: "AI",
		Type: "Selector",
		Now:  "[AI专用] Node-1",
		All:  []string{"[AI专用] Node-1", "[AI专用] Node-2"},
	}

	var mu sync.Mutex
	var sidecars []*livenessFakeSidecar
	var starts atomic.Int32
	var node1Broken atomic.Bool
	var initialSyncs atomic.Int32

	latestSidecar := func() *livenessFakeSidecar {
		mu.Lock()
		defer mu.Unlock()
		if len(sidecars) == 0 {
			return nil
		}
		return sidecars[len(sidecars)-1]
	}

	deps := &Deps{
		FetchYAML: func(*config.Config) ([]common.Proxy, string, error) { return proxies, "", nil },
		NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
			starts.Add(1)
			sc := newLivenessFakeSidecar(concurrency)
			mu.Lock()
			sidecars = append(sidecars, sc)
			mu.Unlock()
			return sc
		},
		ProbeWithCfg: func(proxyURL string, _ prober.ProbeOptions) state.ProbeOutcome {
			sc := latestSidecar()
			if sc == nil || !sc.Alive() {
				return state.ProbeOutcome{Result: "TEMP_ERROR", Reason: "sidecar_dead"}
			}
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
		SendGotify:          func(*config.Config, string, string, int) bool { return true },
		NewControllerClient: func(config.ControllerTargetConfig) controller.Client { return mc },
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunDaemon(ctx, cfg, RunOptions{
			PoolRefreshInterval: 10 * time.Second,
			WatchdogInterval:    25 * time.Millisecond,
		}, deps)
	}()

	warmDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(warmDeadline) && initialSyncs.Load() < 1 {
		time.Sleep(15 * time.Millisecond)
	}
	if initialSyncs.Load() < 1 {
		t.Fatal("daemon did not complete initial pool warm-up in time")
	}
	if starts.Load() != 1 {
		t.Fatalf("expected 1 sidecar start after warm-up, got %d", starts.Load())
	}

	// Simulate unexpected mihomo crash and Node-1 rate-limit; watchdog must restart the
	// sidecar and fail over to Node-2 without waiting for the 10s pool refresh cycle.
	mu.Lock()
	sc0 := sidecars[0]
	mu.Unlock()
	sc0.Kill()
	node1Broken.Store(true)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if starts.Load() >= 2 && mc.CurrentNow("AI") == "[AI专用] Node-2" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if starts.Load() != 2 {
		t.Fatalf("expected watchdog to restart dead sidecar exactly once (starts=%d)", starts.Load())
	}
	if mc.CurrentNow("AI") != "[AI专用] Node-2" {
		t.Fatalf("expected watchdog to fail over to Node-2 after sidecar recovery, got %q", mc.CurrentNow("AI"))
	}

	// Let several more watchdog ticks run to ensure the healthy restarted sidecar is not restarted again.
	time.Sleep(100 * time.Millisecond)
	if starts.Load() != 2 {
		t.Fatalf("expected healthy restarted sidecar to stay at starts=2, got %d", starts.Load())
	}

	cancel()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("RunDaemon returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunDaemon did not exit cleanly after context cancel")
	}
}
