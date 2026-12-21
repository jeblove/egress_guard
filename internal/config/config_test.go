package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGuardModeDefaultsAndOverrides(t *testing.T) {
	tmp := t.TempDir()

	// 1. Backward-compatible minimal config (omitted guard_mode -> exclude_only)
	legacyPath := filepath.Join(tmp, "legacy.yaml")
	if err := os.WriteFile(legacyPath, []byte("sync_mode: substore_only\n"), 0o644); err != nil {
		t.Fatalf("write legacy.yaml: %v", err)
	}
	legacyCfg, err := Load(legacyPath)
	if err != nil {
		t.Fatalf("Load legacy.yaml: %v", err)
	}
	if legacyCfg.GuardModeNormalized() != "exclude_only" {
		t.Fatalf("GuardModeNormalized = %q, want exclude_only", legacyCfg.GuardModeNormalized())
	}
	if legacyCfg.RankingEnabled() || legacyCfg.ControllerEnabled() || legacyCfg.DiscoveryEnabled() {
		t.Fatalf("expected ranking/controller/discovery disabled in exclude_only")
	}
	if !legacyCfg.CheckGeminiEnabled() || legacyCfg.CheckOpenAIEnabled() || legacyCfg.CheckClaudeEnabled() {
		t.Fatalf("unexpected default service flags: gemini=%v openai=%v claude=%v",
			legacyCfg.CheckGeminiEnabled(), legacyCfg.CheckOpenAIEnabled(), legacyCfg.CheckClaudeEnabled())
	}

	// 2. smart_rank defaults ranking=true, controller=false
	rankPath := filepath.Join(tmp, "rank.yaml")
	if err := os.WriteFile(rankPath, []byte("guard_mode: smart_rank\n"), 0o644); err != nil {
		t.Fatalf("write rank.yaml: %v", err)
	}
	rankCfg, err := Load(rankPath)
	if err != nil {
		t.Fatalf("Load rank.yaml: %v", err)
	}
	if !rankCfg.RankingEnabled() || rankCfg.ControllerEnabled() || rankCfg.DiscoveryEnabled() {
		t.Fatalf("unexpected smart_rank flags: ranking=%v controller=%v discovery=%v",
			rankCfg.RankingEnabled(), rankCfg.ControllerEnabled(), rankCfg.DiscoveryEnabled())
	}

	// 3. smart_switch with explicit overrides
	switchPath := filepath.Join(tmp, "switch.yaml")
	switchYAML := `
guard_mode: smart_switch
discovery:
  enabled: true
ranking:
  enabled: false
  profiles:
    claude:
      require_residential: true
    custom_us:
      same_region_weight: 42
controller:
  targets:
    - name: router-a
      api_url: http://127.0.0.1:9090
      groups:
        - name: AI
          confirm_delay_seconds: 0
          fail_closed:
            enabled: true
`
	if err := os.WriteFile(switchPath, []byte(switchYAML), 0o644); err != nil {
		t.Fatalf("write switch.yaml: %v", err)
	}
	switchCfg, err := Load(switchPath)
	if err != nil {
		t.Fatalf("Load switch.yaml: %v", err)
	}
	if switchCfg.RankingEnabled() {
		t.Fatal("expected explicit ranking.enabled=false to override smart_switch default")
	}
	if !switchCfg.ControllerEnabled() {
		t.Fatal("expected controller enabled in smart_switch")
	}
	if !switchCfg.DiscoveryEnabled() {
		t.Fatal("expected discovery enabled via explicit override")
	}

	claude := switchCfg.ResolveProfile("claude")
	if !claude.RequireResidential || claude.ResidentialWeight != 60 {
		t.Fatalf("expected partial claude profile patch to preserve residential_weight=60, got %+v", claude)
	}
	customUS := switchCfg.ResolveProfile("custom_us")
	if customUS.SameRegionWeight != 42 || customUS.ResidentialWeight != 35 {
		t.Fatalf("expected custom profile to inherit balanced base + override, got %+v", customUS)
	}

	grp := switchCfg.Controller.Targets[0].Groups[0]
	if grp.EffectiveConfirmDelay() != 0 {
		t.Fatalf("expected explicit confirm_delay_seconds=0 to be preserved, got %v", grp.EffectiveConfirmDelay())
	}
	if grp.EffectiveFailThreshold() != 2 || grp.EffectiveCooldownSeconds() != 180 {
		t.Fatalf("unexpected group defaults: fail=%d cooldown=%d", grp.EffectiveFailThreshold(), grp.EffectiveCooldownSeconds())
	}
	if !grp.FailClosed.IsEnabled() || grp.FailClosed.EffectiveRejectProxy() != "REJECT-DROP" || !grp.FailClosed.IsForbidDirect() {
		t.Fatalf("unexpected fail_closed defaults: %+v", grp.FailClosed)
	}
}

func TestEndpointCheckDefaults(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "ep.yaml")
	raw := `
probe:
  endpoint_checks:
    - name: google_jetski
      url: https://example.com/check
`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatalf("write ep.yaml: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load ep.yaml: %v", err)
	}
	if len(cfg.Probe.EndpointChecks) != 1 {
		t.Fatalf("EndpointChecks len = %d, want 1", len(cfg.Probe.EndpointChecks))
	}
	ep := cfg.Probe.EndpointChecks[0]
	if ep.Method != "GET" || !ep.IsEnabled() || len(ep.RateLimitStatuses) != 2 {
		t.Fatalf("unexpected endpoint check defaults: %+v", ep)
	}
	// Default confirm delay on group struct parsed with omitted confirm_delay_seconds
	gPath := filepath.Join(tmp, "grp.yaml")
	if err := os.WriteFile(gPath, []byte("controller:\n  targets:\n    - name: r\n      groups:\n        - name: g\n"), 0o644); err != nil {
		t.Fatalf("write grp.yaml: %v", err)
	}
	gCfg, err := Load(gPath)
	if err != nil {
		t.Fatalf("Load grp.yaml: %v", err)
	}
	if got := gCfg.Controller.Targets[0].Groups[0].EffectiveConfirmDelay(); got != 5*time.Second {
		t.Fatalf("EffectiveConfirmDelay = %v, want 5s", got)
	}
}

func TestInvalidGuardModeReturnsError(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "bad.yaml")
	if err := os.WriteFile(path, []byte("guard_mode: bogus\n"), 0o644); err != nil {
		t.Fatalf("write bad.yaml: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for invalid guard_mode")
	}
}

func TestEffectiveBlockedRegionsAndProfileRegionLists(t *testing.T) {
	var nilCfg *Config
	def := nilCfg.EffectiveBlockedRegions()
	if _, ok := def["CN"]; !ok {
		t.Fatal("expected CN in default blocked regions")
	}
	if _, ok := def["HK"]; !ok {
		t.Fatal("expected HK in default blocked regions")
	}

	tmp := t.TempDir()
	path := filepath.Join(tmp, "reg.yaml")
	raw := `
guard_mode: smart_switch
ranking:
  profiles:
    claude:
      excluded_regions: ["sg", "tw"]
      allowed_regions: ["us", "jp"]
`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatalf("write reg.yaml: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load reg.yaml: %v", err)
	}
	if _, ok := cfg.EffectiveBlockedRegions()["CN"]; !ok {
		t.Fatal("expected CN in EffectiveBlockedRegions when probe.blocked_regions is omitted")
	}
	p := cfg.ResolveProfile("claude")
	if len(p.ExcludedRegions) != 2 || p.ExcludedRegions[0] != "SG" || p.ExcludedRegions[1] != "TW" {
		t.Fatalf("unexpected ExcludedRegions: %+v", p.ExcludedRegions)
	}
	if len(p.AllowedRegions) != 2 || p.AllowedRegions[0] != "US" || p.AllowedRegions[1] != "JP" {
		t.Fatalf("unexpected AllowedRegions: %+v", p.AllowedRegions)
	}
}

func TestStickinessAndUpgradeCooldownDefaults(t *testing.T) {
	tmp := t.TempDir()
	path := filepath.Join(tmp, "stickiness.yaml")
	raw := `
guard_mode: smart_switch
controller:
  targets:
    - name: home
      api_url: http://127.0.0.1:9090
      groups:
        - name: "AI"
`
	if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
		t.Fatalf("write stickiness.yaml: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load stickiness.yaml: %v", err)
	}
	if got := cfg.Discovery.EffectivePoolReplaceScoreDelta(); got != 15 {
		t.Fatalf("expected default PoolReplaceScoreDelta 15, got %v", got)
	}
	if got := cfg.Controller.Targets[0].Groups[0].EffectiveUpgradeCooldownSeconds(); got != 3600 {
		t.Fatalf("expected default UpgradeCooldownSeconds 3600, got %d", got)
	}

	// Explicit 0 disables pool_replace_score_delta.
	pathZero := filepath.Join(tmp, "zero.yaml")
	rawZero := `
guard_mode: smart_switch
discovery:
  pool_replace_score_delta: 0
controller:
  targets:
    - name: home
      api_url: http://127.0.0.1:9090
      groups:
        - name: "AI"
          upgrade_cooldown_seconds: 7200
`
	if err := os.WriteFile(pathZero, []byte(rawZero), 0o644); err != nil {
		t.Fatalf("write zero.yaml: %v", err)
	}
	cfgZero, err := Load(pathZero)
	if err != nil {
		t.Fatalf("Load zero.yaml: %v", err)
	}
	if got := cfgZero.Discovery.EffectivePoolReplaceScoreDelta(); got != 0 {
		t.Fatalf("expected explicit PoolReplaceScoreDelta 0, got %v", got)
	}
	if got := cfgZero.Controller.Targets[0].Groups[0].EffectiveUpgradeCooldownSeconds(); got != 7200 {
		t.Fatalf("expected explicit UpgradeCooldownSeconds 7200, got %d", got)
	}
}

func TestDatabaseRetentionDefaultsAndZero(t *testing.T) {
	tmp := t.TempDir()

	// 1. Omitted fields -> defaults (14 and 30).
	defPath := filepath.Join(tmp, "default.yaml")
	if err := os.WriteFile(defPath, []byte("database:\n  path: data/state.db\n"), 0o644); err != nil {
		t.Fatalf("write default.yaml: %v", err)
	}
	defCfg, err := Load(defPath)
	if err != nil {
		t.Fatalf("Load default.yaml: %v", err)
	}
	if got := defCfg.Database.EffectiveProbeLogRetentionDays(); got != 14 {
		t.Fatalf("EffectiveProbeLogRetentionDays = %d, want 14", got)
	}
	if got := defCfg.Database.EffectiveStaleNodeDays(); got != 30 {
		t.Fatalf("EffectiveStaleNodeDays = %d, want 30", got)
	}

	// 2. Explicit 0 disables pruning (must not fall back to defaults).
	zeroPath := filepath.Join(tmp, "zero.yaml")
	zeroYAML := `
database:
  path: data/state.db
  probe_log_retention_days: 0
  stale_node_days: 0
`
	if err := os.WriteFile(zeroPath, []byte(zeroYAML), 0o644); err != nil {
		t.Fatalf("write zero.yaml: %v", err)
	}
	zeroCfg, err := Load(zeroPath)
	if err != nil {
		t.Fatalf("Load zero.yaml: %v", err)
	}
	if got := zeroCfg.Database.EffectiveProbeLogRetentionDays(); got != 0 {
		t.Fatalf("explicit probe_log_retention_days=0 got %d, want 0", got)
	}
	if got := zeroCfg.Database.EffectiveStaleNodeDays(); got != 0 {
		t.Fatalf("explicit stale_node_days=0 got %d, want 0", got)
	}

	// 3. Custom positive values and negative clamping.
	customPath := filepath.Join(tmp, "custom.yaml")
	customYAML := `
database:
  path: data/state.db
  probe_log_retention_days: 7
  stale_node_days: -5
`
	if err := os.WriteFile(customPath, []byte(customYAML), 0o644); err != nil {
		t.Fatalf("write custom.yaml: %v", err)
	}
	customCfg, err := Load(customPath)
	if err != nil {
		t.Fatalf("Load custom.yaml: %v", err)
	}
	if got := customCfg.Database.EffectiveProbeLogRetentionDays(); got != 7 {
		t.Fatalf("EffectiveProbeLogRetentionDays = %d, want 7", got)
	}
	if got := customCfg.Database.EffectiveStaleNodeDays(); got != 0 {
		t.Fatalf("negative stale_node_days should clamp to 0, got %d", got)
	}
}
