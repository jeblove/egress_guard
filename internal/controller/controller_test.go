package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/state"
)

func boolPtr(b bool) *bool { return &b }

type fakeController struct {
	proxies     map[string]*ProxyInfo
	connections []ConnectionInfo
	rules       []RuleInfo
	selectCalls [][2]string
	closedIDs   []string
	refreshed   []string
}

func newFakeController() *fakeController {
	return &fakeController{
		proxies: make(map[string]*ProxyInfo),
	}
}

func (f *fakeController) GetProxy(name string) (*ProxyInfo, error) {
	p, ok := f.proxies[name]
	if !ok {
		return nil, http.ErrMissingFile
	}
	cp := *p
	cp.All = append([]string(nil), p.All...)
	return &cp, nil
}

func (f *fakeController) SelectProxy(groupName, proxyName string) error {
	f.selectCalls = append(f.selectCalls, [2]string{groupName, proxyName})
	if g, ok := f.proxies[groupName]; ok {
		g.Now = proxyName
	}
	return nil
}

func (f *fakeController) GetConnections() ([]ConnectionInfo, error) {
	return append([]ConnectionInfo(nil), f.connections...), nil
}

func (f *fakeController) CloseConnection(id string) error {
	f.closedIDs = append(f.closedIDs, id)
	return nil
}

func (f *fakeController) RefreshProvider(name string) error {
	f.refreshed = append(f.refreshed, name)
	return nil
}

func (f *fakeController) GetRules() ([]RuleInfo, error) {
	return append([]RuleInfo(nil), f.rules...), nil
}

func TestHTTPClientAPI(t *testing.T) {
	var authHeader, lastMethod, lastPath string
	var selectBody map[string]string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader = r.Header.Get("Authorization")
		lastMethod = r.Method
		lastPath = r.URL.EscapedPath()

		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/proxies/"):
			_ = json.NewEncoder(w).Encode(ProxyInfo{Name: "AI", Type: "Selector", Now: "US-1", All: []string{"US-1", "JP-1"}})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/proxies/"):
			_ = json.NewDecoder(r.Body).Decode(&selectBody)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"connections": []ConnectionInfo{{ID: "c1", Chains: []string{"US-1", "AI"}}},
			})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/connections/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/providers/proxies/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := NewHTTPClient(srv.URL, "secret-token", 3*time.Second)
	info, err := c.GetProxy("AI")
	if err != nil || info.Now != "US-1" || authHeader != "Bearer secret-token" {
		t.Fatalf("GetProxy: info=%+v auth=%q err=%v", info, authHeader, err)
	}
	if err := c.SelectProxy("AI", "JP-1"); err != nil || selectBody["name"] != "JP-1" || lastMethod != http.MethodPut {
		t.Fatalf("SelectProxy: body=%+v err=%v", selectBody, err)
	}
	conns, err := c.GetConnections()
	if err != nil || len(conns) != 1 || conns[0].ID != "c1" {
		t.Fatalf("GetConnections: %+v err=%v", conns, err)
	}
	if err := c.CloseConnection("c1"); err != nil || lastMethod != http.MethodDelete || lastPath != "/connections/c1" {
		t.Fatalf("CloseConnection: method=%s path=%s err=%v", lastMethod, lastPath, err)
	}
	if err := c.RefreshProvider("substore"); err != nil || lastPath != "/providers/proxies/substore" {
		t.Fatalf("RefreshProvider: path=%s err=%v", lastPath, err)
	}
}

func TestZeroDisconnectStickinessAndRateLimitAvoidance(t *testing.T) {
	now := common.NowUTC8()
	nowStr := now.Format(common.TimeLayout)

	cfg := &config.Config{
		Ranking: config.RankingConfig{
			Profiles: config.DefaultProfiles(),
		},
	}

	rows := []state.NodeRow{
		{NodeKey: "sg1:443", Name: "[AI专用] SG-1", Status: "OK", ExitIP: "50.7.21.90", CFLoc: "SG", LatencyMS: 600, LastProbeAt: nowStr},
		{NodeKey: "sg2:443", Name: "[AI专用] SG-2", Status: "OK", ExitIP: "50.7.21.90", CFLoc: "SG", LatencyMS: 90, LastProbeAt: nowStr},
		{NodeKey: "jp1:443", Name: "[AI专用] JP-1", Status: "OK", ExitIP: "43.207.1.1", CFLoc: "JP", LatencyMS: 110, LastProbeAt: nowStr},
	}

	fc := newFakeController()
	fc.proxies["AI"] = &ProxyInfo{Name: "AI", Type: "Selector", Now: "[AI专用] SG-1", All: []string{"[AI专用] SG-1", "[AI专用] SG-2", "[AI专用] JP-1"}}

	grp := config.ControllerGroupConfig{
		Name:                        "AI",
		Profile:                     "balanced",
		SwitchLatencyThresholdMS:    1500,
		FailThreshold:               2,
		RateLimitFailThreshold:      1,
		StandbyPrecheckMaxAgeSeconds: 180,
	}

	// 1. Current SG-1 is OK (600ms <= 1500ms): MUST NOT switch to faster JP-1 or SG-2!
	res1, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  grp,
		Cfg:    cfg,
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil || res1.Action != "KEEP" || len(fc.selectCalls) != 0 {
		t.Fatalf("expected KEEP without switching, got %+v calls=%+v err=%v", res1, fc.selectCalls, err)
	}

	// 2. SG-1 hits RATE_LIMITED -> immediate switch (threshold=1), avoids SG-2 (same IP 50.7.21.90), picks JP-1!
	rows[0].Status = "RATE_LIMITED"
	rows[0].RateLimitReason = "rate_limited:google_jetski:HTTP503"
	res2, err := EvaluateGroup(EvaluateGroupParams{
		Target:             config.ControllerTargetConfig{Name: "r1"},
		Group:              grp,
		Cfg:                cfg,
		Client:             fc,
		Rows:               rows,
		RateLimitedExitIPs: map[string]struct{}{"50.7.21.90": {}},
		Now:                now,
	})
	if err != nil || res2.Action != "SWITCH" || res2.TargetNode != "[AI专用] JP-1" {
		t.Fatalf("expected SWITCH to JP-1 avoiding shared IP, got %+v err=%v", res2, err)
	}
}

func TestHysteresisReprobeAndPrecheckFallback(t *testing.T) {
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	now := common.NowUTC8()
	freshTS := now.Format(common.TimeLayout)
	staleTS := now.Add(-10 * time.Minute).Format(common.TimeLayout)

	cfg := &config.Config{Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()}}
	rows := []state.NodeRow{
		{NodeKey: "cur:443", Name: "[AI专用] Cur", Status: "TEMP_ERROR", ExitIP: "1.1.1.1", CFLoc: "US", LastProbeAt: freshTS},
		{NodeKey: "b1:443", Name: "[AI专用] Backup-1", Status: "OK", ExitIP: "2.2.2.2", CFLoc: "US", LatencyMS: 90, LastProbeAt: staleTS},
		{NodeKey: "b2:443", Name: "[AI专用] Backup-2", Status: "OK", ExitIP: "3.3.3.3", CFLoc: "JP", LatencyMS: 120, LastProbeAt: freshTS},
	}

	fc := newFakeController()
	fc.proxies["AI"] = &ProxyInfo{Name: "AI", Type: "Selector", Now: "[AI专用] Cur", All: []string{"[AI专用] Cur", "[AI专用] Backup-1", "[AI专用] Backup-2"}}

	grp := config.ControllerGroupConfig{
		Name:                         "AI",
		FailThreshold:                2,
		ConfirmDelaySeconds:          0,
		CooldownSeconds:              180,
		StandbyPrecheckMaxAgeSeconds: 180,
	}

	// Reprobe confirms Cur still TEMP_ERROR, then precheck finds stale Backup-1 is down -> switches to Backup-2!
	res, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  grp,
		Cfg:    cfg,
		Client: fc,
		Store:  store,
		Rows:   rows,
		Now:    now,
		ReprobeFn: func(nodeKey string) (state.NodeRow, error) {
			if nodeKey == "cur:443" {
				return state.NodeRow{NodeKey: "cur:443", Name: "[AI专用] Cur", Status: "TEMP_ERROR", LastProbeAt: freshTS}, nil
			}
			if nodeKey == "b1:443" {
				return state.NodeRow{NodeKey: "b1:443", Name: "[AI专用] Backup-1", Status: "TEMP_ERROR", LastProbeAt: freshTS}, nil
			}
			return state.NodeRow{}, nil
		},
	})
	if err != nil || res.Action != "SWITCH" || res.TargetNode != "[AI专用] Backup-2" {
		t.Fatalf("expected failover to Backup-2 after Backup-1 precheck fail, got %+v err=%v", res, err)
	}
}

func TestNestedGroupUnwrapIgnoreAndManualSkip(t *testing.T) {
	now := common.NowUTC8()
	nowStr := now.Format(common.TimeLayout)
	cfg := &config.Config{Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()}}
	rows := []state.NodeRow{
		{NodeKey: "bad:443", Name: "[AI专用] Bad", Status: "BLOCKED_GEO", Excluded: 1, ExitIP: "9.9.9.9", CFLoc: "HK", LastProbeAt: nowStr},
		{NodeKey: "good:443", Name: "[AI专用] Good", Status: "OK", ExitIP: "8.8.8.8", CFLoc: "US", LatencyMS: 100, LastProbeAt: nowStr},
	}

	fc := newFakeController()
	fc.proxies["AI"] = &ProxyInfo{Name: "AI", Type: "Selector", Now: "AI-Auto", All: []string{"AI-Auto", "[AI专用] Bad", "[AI专用] Good"}}
	fc.proxies["AI-Auto"] = &ProxyInfo{Name: "AI-Auto", Type: "Fallback", Now: "[AI专用] Bad", All: []string{"[AI专用] Bad", "[AI专用] Good"}}

	// 1. ignore mode skips nested auto group
	resIgn, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  config.ControllerGroupConfig{Name: "AI", NestedGroupMode: "ignore"},
		Cfg:    cfg,
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil || resIgn.Action != "KEEP" || !strings.HasPrefix(resIgn.Reason, "nested_group_ignored") {
		t.Fatalf("expected nested_group_ignored, got %+v err=%v", resIgn, err)
	}

	// 2. unwrap mode inspects underlying Bad node and switches AI to Good
	resUnwrap, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  config.ControllerGroupConfig{Name: "AI", NestedGroupMode: "unwrap"},
		Cfg:    cfg,
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil || resUnwrap.Action != "SWITCH" || resUnwrap.TargetNode != "[AI专用] Good" {
		t.Fatalf("expected unwrap switch to Good, got %+v err=%v", resUnwrap, err)
	}

	// 3. manual non-managed selection is respected when forbid_direct is disabled
	fc.proxies["AI"].Now = "Manual-HK"
	resManual, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  config.ControllerGroupConfig{Name: "AI", OnlySwitchManagedNodes: boolPtr(true)},
		Cfg:    cfg,
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil || resManual.Action != "KEEP" || !strings.HasPrefix(resManual.Reason, "unmanaged_manual_selection") {
		t.Fatalf("expected manual selection respected, got %+v err=%v", resManual, err)
	}
}

func TestFailClosedDirectGuardBlockAndRecovery(t *testing.T) {
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	now := common.NowUTC8()
	nowStr := now.Format(common.TimeLayout)
	cfg := &config.Config{
		Ranking: config.RankingConfig{
			Profiles: map[string]config.ScoreProfileConfig{
				"claude": {ResidentialWeight: 60, RequireResidential: true},
			},
		},
	}

	fc := newFakeController()
	fc.proxies["AI-Claude"] = &ProxyInfo{
		Name: "AI-Claude",
		Type: "Selector",
		Now:  "DIRECT",
		All:  []string{"DIRECT", "REJECT-DROP", "[AI专用] DC-1", "[AI专用] Res-1 🏠"},
	}
	fc.connections = []ConnectionInfo{
		{ID: "leak-conn", Chains: []string{"DIRECT", "AI-Claude"}},
		{ID: "other-conn", Chains: []string{"DIRECT", "Normal"}},
	}

	grp := config.ControllerGroupConfig{
		Name:    "AI-Claude",
		Profile: "claude",
		FailClosed: config.FailClosedConfig{
			Enabled:                  boolPtr(true),
			RejectProxy:              "REJECT-DROP",
			ForbidDirect:             boolPtr(true),
			CloseConnectionsOnSwitch: "blocked_only",
		},
	}

	// 1. Dry-run when on DIRECT and no residential healthy -> WOULD_FAIL_CLOSED without touching router
	rows := []state.NodeRow{
		{NodeKey: "dc:443", Name: "[AI专用] DC-1", Status: "OK", ExitIP: "1.1.1.1", CFLoc: "US", LatencyMS: 80, LastProbeAt: nowStr},
		{NodeKey: "res:443", Name: "[AI专用] Res-1 🏠", Status: "BLOCKED_GEO", Excluded: 1, ExitIP: "2.2.2.2", CFLoc: "CN", LastProbeAt: nowStr},
	}
	resDry, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  grp,
		Cfg:    cfg,
		Client: fc,
		Store:  store,
		Rows:   rows,
		DryRun: true,
		Now:    now,
	})
	if err != nil || resDry.Action != "WOULD_FAIL_CLOSED" || resDry.TargetNode != "REJECT-DROP" || len(fc.selectCalls) != 0 {
		t.Fatalf("expected WOULD_FAIL_CLOSED with zero mutations, got %+v calls=%+v err=%v", resDry, fc.selectCalls, err)
	}
	if len(resDry.AuditWarnings) == 0 {
		t.Fatal("expected audit warning when DIRECT is present in fail_closed group.all")
	}

	// 2. Live fail_closed blocks DIRECT -> switches to REJECT-DROP and closes only AI-Claude DIRECT conn
	resFC, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  grp,
		Cfg:    cfg,
		Client: fc,
		Store:  store,
		Rows:   rows,
		Now:    now,
	})
	if err != nil || resFC.Action != "FAIL_CLOSED" || resFC.TargetNode != "REJECT-DROP" || resFC.ClosedConnections != 1 {
		t.Fatalf("expected FAIL_CLOSED with 1 closed conn, got %+v err=%v", resFC, err)
	}
	if len(fc.closedIDs) != 1 || fc.closedIDs[0] != "leak-conn" {
		t.Fatalf("closed wrong connections: %+v", fc.closedIDs)
	}

	// 3. Residential node recovers -> auto-recovers from REJECT-DROP to Res-1
	rows[1].Status = "OK"
	rows[1].Excluded = 0
	rows[1].CFLoc = "US"
	rows[1].LatencyMS = 110
	resRec, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  grp,
		Cfg:    cfg,
		Client: fc,
		Store:  store,
		Rows:   rows,
		Now:    now.Add(10 * time.Second),
	})
	if err != nil || resRec.Action != "SWITCH" || resRec.TargetNode != "[AI专用] Res-1 🏠" || resRec.Reason != "fail_closed_recovered" {
		t.Fatalf("expected automatic recovery from REJECT-DROP, got %+v err=%v", resRec, err)
	}
}

func TestControllerRejectsCNRegionEvenIfMarkedOK(t *testing.T) {
	now := common.NowUTC8()
	nowStr := now.Format(common.TimeLayout)

	cfg := &config.Config{
		Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()},
	}

	rows := []state.NodeRow{
		{NodeKey: "cn1:443", Name: "[AI专用] 🇨🇳 上海 01", Status: "OK", ExitIP: "114.114.114.114", CFLoc: "CN", LatencyMS: 15, LastProbeAt: nowStr},
		{NodeKey: "cn2:443", Name: "[AI专用] 🇨🇳 北京 02", Status: "OK", ExitIP: "223.5.5.5", CFLoc: "CN", LatencyMS: 20, LastProbeAt: nowStr},
		{NodeKey: "us1:443", Name: "[AI专用] 🇺🇸 US-1", Status: "OK", ExitIP: "8.8.8.8", CFLoc: "US", LatencyMS: 140, LastProbeAt: nowStr},
	}

	fc := newFakeController()
	fc.proxies["AI"] = &ProxyInfo{
		Name: "AI",
		Type: "Selector",
		Now:  "[AI专用] 🇨🇳 上海 01",
		All:  []string{"[AI专用] 🇨🇳 上海 01", "[AI专用] 🇨🇳 北京 02", "[AI专用] 🇺🇸 US-1"},
	}

	res, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "r1"},
		Group:  config.ControllerGroupConfig{Name: "AI", FailThreshold: 3, CooldownSeconds: 180},
		Cfg:    cfg,
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil || res.Action != "SWITCH" || res.TargetNode != "[AI专用] 🇺🇸 US-1" {
		t.Fatalf("expected immediate switch off CN node to US-1, got %+v err=%v", res, err)
	}
}

func TestEvaluateGroupIdleUpgrade(t *testing.T) {
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	defer store.Close()

	now := time.Date(2026, 12, 2, 12, 20, 0, 0, common.UTC8)
	nowStr := now.Format(common.TimeLayout)

	rows := []state.NodeRow{
		{
			NodeKey:     "sg-shared|1",
			Name:        "[AI专用] 新加坡共享 01",
			Status:      "OK",
			ExitIP:      "50.7.21.90",
			CFLoc:       "SG",
			LatencyMS:   950,
			LastProbeAt: nowStr,
		},
		{
			NodeKey:     "sg-shared|2",
			Name:        "[AI专用] 新加坡共享 02",
			Status:      "OK",
			ExitIP:      "50.7.21.90",
			CFLoc:       "SG",
			LatencyMS:   450,
			LastProbeAt: nowStr,
		},
		{
			NodeKey:     "tw-hinet|1",
			Name:        "[AI专用]🇨🇳TW01 / 0.5x / Hinet🏠",
			Status:      "OK",
			ExitIP:      "111.248.145.155",
			CFLoc:       "TW",
			LatencyMS:   260,
			LastProbeAt: nowStr,
		},
	}

	cfg := &config.Config{
		Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()},
	}
	fc := newFakeController()
	fc.proxies["🤖 AI出口"] = &ProxyInfo{
		Name: "🤖 AI出口",
		Type: "Selector",
		Now:  "[AI专用] 新加坡共享 01",
		All:  []string{"[AI专用] 新加坡共享 01", "[AI专用] 新加坡共享 02", "[AI专用]🇨🇳TW01 / 0.5x / Hinet🏠"},
	}
	// Active AI connection present -> must NOT switch even though Hinet🏠 scores higher.
	fc.connections = []ConnectionInfo{
		{ID: "c1", Chains: []string{"[AI专用] 新加坡共享 01", "🤖 AI出口"}},
	}

	groupCfg := config.ControllerGroupConfig{
		Name:               "🤖 AI出口",
		UpgradeOnIdle:      true,
		UpgradeScoreDelta:  25,
		IdleMaxConnections: 0,
		IdleConfirmChecks:  2,
		CooldownSeconds:    180,
	}

	resBusy, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  groupCfg,
		Cfg:    cfg,
		Store:  store,
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil || resBusy.Action != "KEEP" || !strings.HasPrefix(resBusy.Reason, "idle_upgrade_busy:") {
		t.Fatalf("expected KEEP idle_upgrade_busy when active conn exists, got %+v err=%v", resBusy, err)
	}

	// Connections drop to 0 -> first idle check waits (1/2).
	fc.connections = nil
	resWait, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  groupCfg,
		Cfg:    cfg,
		Store:  store,
		Client: fc,
		Rows:   rows,
		Now:    now.Add(1 * time.Minute),
	})
	if err != nil || resWait.Action != "KEEP" || !strings.HasPrefix(resWait.Reason, "idle_upgrade_wait:1/2:") {
		t.Fatalf("expected KEEP idle_upgrade_wait:1/2, got %+v err=%v", resWait, err)
	}

	// Second consecutive idle check -> upgrades to TW01 Hinet🏠.
	resUp, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  groupCfg,
		Cfg:    cfg,
		Store:  store,
		Client: fc,
		Rows:   rows,
		Now:    now.Add(2 * time.Minute),
	})
	if err != nil || resUp.Action != "SWITCH" || resUp.TargetNode != "[AI专用]🇨🇳TW01 / 0.5x / Hinet🏠" || !strings.HasPrefix(resUp.Reason, "idle_upgrade:") {
		t.Fatalf("expected SWITCH idle_upgrade to TW01 Hinet🏠, got %+v err=%v", resUp, err)
	}
}

func TestEvaluateGroupRuleAudit(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 20, 0, 0, common.UTC8)
	nowStr := now.Format(common.TimeLayout)
	rows := []state.NodeRow{
		{
			NodeKey:     "tw|1",
			Name:        "[AI专用]🇨🇳TW01",
			Status:      "OK",
			ExitIP:      "1.1.1.1",
			CFLoc:       "TW",
			LatencyMS:   200,
			LastProbeAt: nowStr,
		},
	}

	fc := newFakeController()
	fc.proxies["🤖 AI出口"] = &ProxyInfo{
		Name: "🤖 AI出口",
		Type: "Selector",
		Now:  "[AI专用]🇨🇳TW01",
		All:  []string{"[AI专用]🇨🇳TW01"},
	}
	fc.rules = []RuleInfo{
		{Type: "DomainSuffix", Payload: "claude.ai", Proxy: "DIRECT"},
		{Type: "RuleSet", Payload: "google-gemini", Proxy: "🤖 AI出口"},
	}

	res, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  config.ControllerGroupConfig{Name: "🤖 AI出口"},
		Cfg:    &config.Config{Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()}},
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil {
		t.Fatalf("evaluate group: %v", err)
	}
	if len(res.AuditWarnings) < 2 {
		t.Fatalf("expected leak risk + missing claude rule warnings, got %+v", res.AuditWarnings)
	}
}

func TestEvaluateGroupManualOverrideLock(t *testing.T) {
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	defer store.Close()

	now := time.Date(2026, 12, 2, 22, 0, 0, 0, common.UTC8)
	nowStr := now.Format(common.TimeLayout)

	// Pretend the daemon previously tracked node A, and the user manually switched to node B (even if node B looks blocked).
	if err := store.SaveGroupState(state.GroupState{
		TargetName: "home",
		GroupName:  "🤖 AI出口",
		ActiveNode: "[AI专用]🇸🇬SG01",
		UpdatedAt:  nowStr,
	}); err != nil {
		t.Fatalf("save initial group state: %v", err)
	}

	rows := []state.NodeRow{
		{
			NodeKey:     "1.1.1.1:443",
			Name:        "[AI专用]🇸🇬SG01",
			InPool:      1,
			Status:      "OK",
			LatencyMS:   120,
			LastProbeAt: nowStr,
			ExitIP:      "1.1.1.1",
			CFLoc:       "SG",
		},
		{
			NodeKey:     "2.2.2.2:443",
			Name:        "[AI专用]🇨🇳TW01",
			InPool:      1,
			Status:      "BLOCKED_GEO",
			LatencyMS:   180,
			LastProbeAt: nowStr,
			ExitIP:      "2.2.2.2",
			CFLoc:       "TW",
		},
	}

	fc := newFakeController()
	fc.proxies["🤖 AI出口"] = &ProxyInfo{
		Name: "🤖 AI出口",
		Type: "Selector",
		Now:  "[AI专用]🇨🇳TW01",
		All:  []string{"[AI专用]🇸🇬SG01", "[AI专用]🇨🇳TW01"},
	}

	// 1. First run after manual switch -> locks for 30m and does NOT overwrite user selection.
	res1, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  config.ControllerGroupConfig{Name: "🤖 AI出口"},
		Cfg:    &config.Config{Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()}},
		Client: fc,
		Store:  store,
		Rows:   rows,
		Now:    now,
	})
	if err != nil {
		t.Fatalf("evaluate group 1: %v", err)
	}
	if res1.Action != "KEEP" || !strings.HasPrefix(res1.Reason, "manual_override_locked:30m") {
		t.Fatalf("expected manual_override_locked:30m, got action=%s reason=%s", res1.Action, res1.Reason)
	}
	if len(fc.selectCalls) != 0 {
		t.Fatalf("expected no SelectProxy calls during manual lock, got %+v", fc.selectCalls)
	}

	// 2. 10 minutes later -> still locked.
	res2, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  config.ControllerGroupConfig{Name: "🤖 AI出口"},
		Cfg:    &config.Config{Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()}},
		Client: fc,
		Store:  store,
		Rows:   rows,
		Now:    now.Add(10 * time.Minute),
	})
	if err != nil {
		t.Fatalf("evaluate group 2: %v", err)
	}
	if res2.Action != "KEEP" || !strings.Contains(res2.Reason, "manual_override_locked:") {
		t.Fatalf("expected remaining manual lock, got action=%s reason=%s", res2.Action, res2.Reason)
	}
	if len(fc.selectCalls) != 0 {
		t.Fatalf("expected no SelectProxy calls while lock active, got %+v", fc.selectCalls)
	}

	// 3. 31 minutes later -> lock expired, switches back to healthy SG01.
	res3, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  config.ControllerGroupConfig{Name: "🤖 AI出口"},
		Cfg:    &config.Config{Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()}},
		Client: fc,
		Store:  store,
		Rows:   rows,
		Now:    now.Add(31 * time.Minute),
	})
	if err != nil {
		t.Fatalf("evaluate group 3: %v", err)
	}
	if res3.Action != "SWITCH" || res3.TargetNode != "[AI专用]🇸🇬SG01" {
		t.Fatalf("expected SWITCH to SG01 after lock expiry, got action=%s target=%s reason=%s", res3.Action, res3.TargetNode, res3.Reason)
	}
}

func TestEvaluateGroupManualOverrideIgnoresTagDrift(t *testing.T) {
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	defer store.Close()

	now := time.Date(2026, 12, 13, 10, 18, 0, 0, common.UTC8)
	nowStr := now.Format(common.TimeLayout)

	// Tracked name still carries the old tag; the router group already shows the renamed proxy.
	if err := store.SaveGroupState(state.GroupState{
		TargetName: "home",
		GroupName:  "🤖 AI出口",
		ActiveNode: "[AI专用]🇺🇸US15 / 0.01x / ⏬",
		UpdatedAt:  nowStr,
	}); err != nil {
		t.Fatalf("save initial group state: %v", err)
	}

	rows := []state.NodeRow{
		{
			NodeKey:     "direct-us-download-01.inetsnode.de:443",
			Name:        "[AI风控排除]🇺🇸US15 / 0.01x / ⏬",
			InPool:      1,
			Status:      "OK",
			LatencyMS:   900,
			LastProbeAt: nowStr,
			ExitIP:      "204.197.163.239",
			CFLoc:       "US",
		},
	}

	fc := newFakeController()
	fc.proxies["🤖 AI出口"] = &ProxyInfo{
		Name: "🤖 AI出口",
		Type: "Selector",
		Now:  "[AI风控排除]🇺🇸US15 / 0.01x / ⏬",
		All:  []string{"[AI风控排除]🇺🇸US15 / 0.01x / ⏬"},
	}

	res, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  config.ControllerGroupConfig{Name: "🤖 AI出口"},
		Cfg:    &config.Config{Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()}},
		Client: fc,
		Store:  store,
		Rows:   rows,
		Now:    now,
	})
	if err != nil {
		t.Fatalf("evaluate group: %v", err)
	}
	if strings.Contains(res.Reason, "manual_override_locked") {
		t.Fatalf("tag drift must not fake a manual override, got action=%s reason=%s", res.Action, res.Reason)
	}
	if res.Action != "KEEP" {
		t.Fatalf("expected KEEP for healthy tracked node, got action=%s reason=%s", res.Action, res.Reason)
	}
	gs, err := store.GetGroupState("home", "🤖 AI出口")
	if err != nil || gs == nil {
		t.Fatalf("get group state: %v", err)
	}
	if gs.ManualOverrideUntil != "" {
		t.Fatalf("expected no manual override lock, got %q", gs.ManualOverrideUntil)
	}
}

func TestEvaluateGroupClaudeProfileAudit(t *testing.T) {
	now := time.Date(2026, 12, 2, 22, 0, 0, 0, common.UTC8)
	nowStr := now.Format(common.TimeLayout)

	rows := []state.NodeRow{
		{
			NodeKey:     "us-res:443",
			Name:        "[AI专用] US-Res 🏠",
			Status:      "OK",
			ExitIP:      "66.1.2.3",
			CFLoc:       "US",
			LatencyMS:   100,
			LastProbeAt: nowStr,
		},
	}

	fc := newFakeController()
	fc.proxies["Claude专用"] = &ProxyInfo{
		Name: "Claude专用",
		Type: "Selector",
		Now:  "[AI专用] US-Res 🏠",
		All:  []string{"[AI专用] US-Res 🏠", "REJECT-DROP"},
	}
	fc.rules = []RuleInfo{
		{Type: "DomainSuffix", Payload: "claude.com", Proxy: "DIRECT"},
		{Type: "RuleSet", Payload: "anthropic", Proxy: "Claude专用"},
	}

	res, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group: config.ControllerGroupConfig{
			Name:          "Claude专用",
			Profile:       "claude",
			UpgradeOnIdle: true,
		},
		Cfg:    &config.Config{Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()}},
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil {
		t.Fatalf("evaluate group: %v", err)
	}

	joined := strings.Join(res.AuditWarnings, "\n")
	for _, want := range []string{
		"claude.com -> DIRECT precedes group rules",
		"fail_closed disabled",
		"upgrade_on_idle enabled",
		"probe.services.claude is disabled",
		"no UDP/443 QUIC REJECT rule detected",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected audit warning containing %q, got:\n%s", want, joined)
		}
	}
}

func TestEvaluateGroupIdleUpgradeCooldownAndReprobeAbort(t *testing.T) {
	store, err := state.NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()
	now := time.Date(2026, 12, 2, 14, 0, 0, 0, common.UTC8)
	nowStr := now.Format(common.TimeLayout)

	rows := []state.NodeRow{
		{
			NodeKey:     "sg1|1",
			Name:        "[AI专用] 新加坡共享 01",
			Status:      "OK",
			ExitIP:      "10.0.0.1",
			CFLoc:       "SG",
			LatencyMS:   1400, // transient high latency (still < 1500ms) -> lower score
			LastProbeAt: nowStr,
		},
		{
			NodeKey:     "tw1|1",
			Name:        "[AI专用]🇨🇳TW01 / Hinet🏠",
			Status:      "OK",
			ExitIP:      "10.0.0.2",
			CFLoc:       "TW",
			LatencyMS:   200,
			LastProbeAt: nowStr,
		},
	}

	cfg := &config.Config{
		Ranking: config.RankingConfig{Profiles: config.DefaultProfiles()},
	}
	fc := newFakeController()
	fc.proxies["🤖 AI出口"] = &ProxyInfo{
		Name: "🤖 AI出口",
		Type: "Selector",
		Now:  "[AI专用] 新加坡共享 01",
		All:  []string{"[AI专用] 新加坡共享 01", "[AI专用]🇨🇳TW01 / Hinet🏠"},
	}

	groupCfg := config.ControllerGroupConfig{
		Name:                   "🤖 AI出口",
		UpgradeOnIdle:          true,
		UpgradeScoreDelta:      25,
		UpgradeCooldownSeconds: 3600,
		CooldownSeconds:        180,
		IdleMaxConnections:     0,
		IdleConfirmChecks:      1,
	}

	// 1. Switched 10 minutes ago -> fault cooldown (180s) has passed, but upgrade_cooldown_seconds (3600s) blocks idle upgrade.
	if err := store.SaveGroupState(state.GroupState{
		TargetName:   "home",
		GroupName:    "🤖 AI出口",
		ActiveNode:   "[AI专用] 新加坡共享 01",
		LastSwitchAt: now.Add(-10 * time.Minute).Format(common.TimeLayout),
		UpdatedAt:    nowStr,
	}); err != nil {
		t.Fatalf("save group state: %v", err)
	}

	resCooldown, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  groupCfg,
		Cfg:    cfg,
		Store:  store,
		Client: fc,
		Rows:   rows,
		Now:    now,
	})
	if err != nil || resCooldown.Action != "KEEP" || !strings.HasPrefix(resCooldown.Reason, "idle_upgrade_cooldown:") {
		t.Fatalf("expected KEEP idle_upgrade_cooldown, got %+v err=%v", resCooldown, err)
	}

	// 2. After upgrade_cooldown_seconds (2h later), ReprobeFn shows current node's latency is actually 100ms,
	//    shrinking score delta below 25 -> aborts upgrade.
	resAbort, err := EvaluateGroup(EvaluateGroupParams{
		Target: config.ControllerTargetConfig{Name: "home"},
		Group:  groupCfg,
		Cfg:    cfg,
		Store:  store,
		Client: fc,
		Rows:   rows,
		Now:    now.Add(2 * time.Hour),
		ReprobeFn: func(nodeKey string) (state.NodeRow, error) {
			if nodeKey == "sg1|1" {
				return state.NodeRow{
					NodeKey:       "sg1|1",
					Name:          "[AI专用] 新加坡共享 01",
					Status:        "OK",
					ExitIP:        "10.0.0.1",
					CFLoc:         "SG",
					LatencyMS:     100, // fresh probe is fast -> delta drops from ~60 to ~45 (< 50)
					ConsecutiveOK: 10,
					LastProbeAt:   now.Add(2 * time.Hour).Format(common.TimeLayout),
				}, nil
			}
			return rows[1], nil
		},
	})
	if err != nil || resAbort.Action != "KEEP" || !strings.HasPrefix(resAbort.Reason, "idle_upgrade_aborted_after_reprobe:") {
		t.Fatalf("expected KEEP idle_upgrade_aborted_after_reprobe, got %+v err=%v", resAbort, err)
	}
}
