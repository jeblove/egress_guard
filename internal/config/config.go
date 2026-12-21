// Package config loads and resolves YAML configuration for egress-guard.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// DefaultExcludeNamePattern filters out obvious info/blocked-region entries during full discovery.
	DefaultExcludeNamePattern = "(?i)(到期|剩余|官网|流量|重置|套餐|回国|直连|DIRECT|大陆|CN|中国|香港|HK|澳门|MO|俄罗斯|RU)"
	// DefaultResidentialPattern identifies residential/ISP nodes from proxy names.
	DefaultResidentialPattern = "(?i)(🏠|住宅|家宽|ISP|Residential|Hinet|SeedNet|HKT|AT&T|Comcast|Verizon|Charter|Starlink|星链)"
	// DefaultNativePattern identifies native-IP nodes from proxy names.
	DefaultNativePattern = "(?i)(原生|Native)"
)

// DefaultBlockedRegions lists ISO-2 region codes blocked by default when probe.blocked_regions is omitted.
var DefaultBlockedRegions = []string{"CN", "HK", "MO", "RU", "BY", "CU", "IR", "KP", "SY"}

// DefaultBlockedRegionsSet returns a fresh set copy of DefaultBlockedRegions.
func DefaultBlockedRegionsSet() map[string]struct{} {
	out := make(map[string]struct{}, len(DefaultBlockedRegions))
	for _, r := range DefaultBlockedRegions {
		out[r] = struct{}{}
	}
	return out
}

// Config represents the top-level application configuration.
type Config struct {
	BaseDir        string               `yaml:"-"`
	GuardMode      string               `yaml:"guard_mode"` // exclude_only (default) | smart_rank | smart_switch
	SyncMode       string               `yaml:"sync_mode"`
	Source         SourceConfig         `yaml:"source"`
	Output         OutputConfig         `yaml:"output"`
	Database       DatabaseConfig       `yaml:"database"`
	Mihomo         MihomoConfig         `yaml:"mihomo"`
	SubStore       SubStoreConfig       `yaml:"substore"`
	Discovery      DiscoveryConfig      `yaml:"discovery"`
	Probe          ProbeConfig          `yaml:"probe"`
	Ranking        RankingConfig        `yaml:"ranking"`
	Controller     ControllerConfig     `yaml:"controller"`
	Daemon         DaemonConfig         `yaml:"daemon"`
	CircuitBreaker CircuitBreakerConfig `yaml:"circuit_breaker"`
	Gotify         GotifyConfig         `yaml:"gotify"`
	OpenClash      OpenClashConfig      `yaml:"openclash"`
}

// SourceConfig configures where candidate ClashMeta proxies are loaded from.
type SourceConfig struct {
	Type           string  `yaml:"type"` // substore (default) | file | url
	Path           string  `yaml:"path"`
	URL            string  `yaml:"url"`
	TimeoutSeconds float64 `yaml:"timeout_seconds"`
}

// OutputConfig configures optional direct proxy-provider YAML export.
type OutputConfig struct {
	ProviderPath string `yaml:"provider_path"`
	Action       string `yaml:"action"`      // rename (default) | drop
	RenameFrom   string `yaml:"rename_from"` // regex, defaults to (?i)AI专用
	RenameTo     string `yaml:"rename_to"`   // defaults to AI风控排除
}

// DatabaseConfig configures SQLite state storage.
type DatabaseConfig struct {
	Path                  string `yaml:"path"`
	ProbeLogRetentionDays *int   `yaml:"probe_log_retention_days"`
	StaleNodeDays         *int   `yaml:"stale_node_days"`
}

// EffectiveProbeLogRetentionDays returns the number of days to retain probe_logs (default 14, 0 disables pruning).
func (d DatabaseConfig) EffectiveProbeLogRetentionDays() int {
	if d.ProbeLogRetentionDays == nil {
		return 14
	}
	if *d.ProbeLogRetentionDays < 0 {
		return 0
	}
	return *d.ProbeLogRetentionDays
}

// EffectiveStaleNodeDays returns after how many days unseen nodes are pruned (default 30, 0 disables pruning).
func (d DatabaseConfig) EffectiveStaleNodeDays() int {
	if d.StaleNodeDays == nil {
		return 30
	}
	if *d.StaleNodeDays < 0 {
		return 0
	}
	return *d.StaleNodeDays
}

// MihomoConfig configures the isolated mihomo sidecar process.
type MihomoConfig struct {
	Binary                string  `yaml:"binary"`
	WorkDir               string  `yaml:"work_dir"`
	MixedPort             int     `yaml:"mixed_port"`
	ControllerPort        int     `yaml:"controller_port"`
	StartupTimeoutSeconds float64 `yaml:"startup_timeout_seconds"`
}

// SubStoreConfig configures Sub-Store API access and operator identity.
type SubStoreConfig struct {
	BaseURL        string  `yaml:"base_url"`
	BackendPath    string  `yaml:"backend_path"`
	Collection     string  `yaml:"collection"`
	OperatorID     string  `yaml:"operator_id"`
	OperatorName   string  `yaml:"operator_name"`
	TimeoutSeconds float64 `yaml:"timeout_seconds"`
}

// DiscoveryConfig configures optional automatic AI node pool planning across all proxies.
type DiscoveryConfig struct {
	Enabled              *bool   `yaml:"enabled"`
	Scope                string  `yaml:"scope"` // all (default) | pattern
	ExcludeNamePattern   string  `yaml:"exclude_name_pattern"`
	PoolTag              string  `yaml:"pool_tag"`
	PoolSize             int     `yaml:"pool_size"`
	MinPoolHealthy       int     `yaml:"min_pool_healthy"`
	MinQualityNodes      *int    `yaml:"min_quality_nodes"`
	MinTopScore          float64 `yaml:"min_top_score"`
	EmergencyWindowHours float64 `yaml:"emergency_window_hours"`
	EmergencyMaxRuns     *int    `yaml:"emergency_max_runs"`
	RefreshIntervalHours  float64  `yaml:"refresh_interval_hours"`
	SyncTrigger           string   `yaml:"sync_trigger"` // on_material_change (default) | emergency_only | always
	PoolReplaceScoreDelta *float64 `yaml:"pool_replace_score_delta"`
}

// ProbeServicesConfig toggles per-AI service probes.
type ProbeServicesConfig struct {
	Gemini *bool `yaml:"gemini"` // default true
	OpenAI *bool `yaml:"openai"` // default false
	Claude *bool `yaml:"claude"` // default false
}

// IPIntelConfig configures optional ASN/ISP verification for real exit IPs.
type IPIntelConfig struct {
	Enabled        bool    `yaml:"enabled"`         // default false
	URL            string  `yaml:"url"`             // default https://ipwho.is/%s
	TimeoutSeconds float64 `yaml:"timeout_seconds"` // default 5
}

// AICodeProbeConfig configures the authenticated Antigravity (AI Code) location probe.
//
// Anonymous Google endpoints cannot detect this block: they always answer 401 before the
// location check, while an authenticated fetchConfig call returns
// LOCATION_NOT_ELIGIBLE with the detected country (e.g. "Detected location: CN").
type AICodeProbeConfig struct {
	Enabled        bool    `yaml:"enabled"`         // default false
	TokenFile      string  `yaml:"token_file"`      // agy OAuth token JSON (read-only)
	URL            string  `yaml:"url"`             // default https://aicode.googleapis.com/v1alpha:fetchConfig
	TimeoutSeconds float64 `yaml:"timeout_seconds"` // reserved for future per-check timeout
	// Optional refresh credentials (from the agy binary's OAuth client). When the access
	// token has expired the guard refreshes it in memory; the agy token file is never written.
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	OAuthURL     string `yaml:"oauth_url"`   // default https://oauth2.googleapis.com/token
	OAuthProxy   string `yaml:"oauth_proxy"` // optional HTTP proxy for the refresh call
}

// EndpointCheckConfig defines an extra HTTP endpoint check for rate limits or blocks.
type EndpointCheckConfig struct {
	Name              string   `yaml:"name"`
	URL               string   `yaml:"url"`
	Method            string   `yaml:"method"`
	RateLimitStatuses []int    `yaml:"rate_limit_statuses"`
	BlockedStatuses   []int    `yaml:"blocked_statuses"`
	BodyBlockMarkers  []string `yaml:"body_block_markers"`
	Enabled           *bool    `yaml:"enabled"`
}

// UnmarshalYAML applies per-item defaults before unmarshaling EndpointCheckConfig.
func (e *EndpointCheckConfig) UnmarshalYAML(value *yaml.Node) error {
	type rawEndpointCheck EndpointCheckConfig
	raw := rawEndpointCheck{
		Method:            "GET",
		RateLimitStatuses: []int{429, 503},
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw.Method) == "" {
		raw.Method = "GET"
	}
	if len(raw.RateLimitStatuses) == 0 {
		raw.RateLimitStatuses = []int{429, 503}
	}
	*e = EndpointCheckConfig(raw)
	return nil
}

// IsEnabled returns whether this endpoint check is active (defaults to true).
func (e EndpointCheckConfig) IsEnabled() bool {
	if e.Enabled == nil {
		return true
	}
	return *e.Enabled
}

// ProbeConfig configures candidate filtering, thresholds, and geo-block/rate-limit rules.
type ProbeConfig struct {
	IncludePattern           string                `yaml:"include_pattern"`
	ConfirmBlockedCount      int                   `yaml:"confirm_blocked_count"`
	RecoveryOKCount          int                   `yaml:"recovery_ok_count"`
	RecoveryIntervalHours    float64               `yaml:"recovery_interval_hours"`
	TempErrorDemoteCount     int                   `yaml:"temp_error_demote_count"`
	TempErrorRecoveryHours   float64               `yaml:"temp_error_recovery_hours"`
	RateLimitCooldownMinutes int                   `yaml:"rate_limit_cooldown_minutes"`
	TimeoutSeconds           float64               `yaml:"timeout_seconds"`
	Concurrency              int                   `yaml:"concurrency"`
	MaxLatencyMS             int                   `yaml:"max_latency_ms"`
	BlockedRegions           []string              `yaml:"blocked_regions"`
	Services                 ProbeServicesConfig   `yaml:"services"`
	IPIntel                  IPIntelConfig         `yaml:"ip_intel"`
	EndpointChecks           []EndpointCheckConfig `yaml:"endpoint_checks"`
	AICode                   AICodeProbeConfig     `yaml:"aicode"`
}

// ScoreProfileConfig defines weighted scoring preferences for a routing profile.
type ScoreProfileConfig struct {
	RequiredServices   []string           `yaml:"required_services"`
	ExcludedRegions    []string           `yaml:"excluded_regions"`
	AllowedRegions     []string           `yaml:"allowed_regions"`
	ResidentialWeight  float64            `yaml:"residential_weight"`
	NativeWeight       float64            `yaml:"native_weight"`
	SameRegionWeight   float64            `yaml:"same_region_weight"`
	SharedIPPenalty      float64            `yaml:"shared_ip_penalty"`
	MaxSharedIPPenalty   float64            `yaml:"max_shared_ip_penalty"`
	LowMultiplierPenalty float64            `yaml:"low_multiplier_penalty"`
	PreferredRegions     map[string]float64 `yaml:"preferred_regions"`
	SoftLatencyMS      int                `yaml:"soft_latency_ms"`
	RequireResidential bool               `yaml:"require_residential"`
}

type scoreProfilePatch struct {
	RequiredServices   []string           `yaml:"required_services"`
	ExcludedRegions    []string           `yaml:"excluded_regions"`
	AllowedRegions     []string           `yaml:"allowed_regions"`
	ResidentialWeight  *float64           `yaml:"residential_weight"`
	NativeWeight       *float64           `yaml:"native_weight"`
	SameRegionWeight   *float64           `yaml:"same_region_weight"`
	SharedIPPenalty      *float64           `yaml:"shared_ip_penalty"`
	MaxSharedIPPenalty   *float64           `yaml:"max_shared_ip_penalty"`
	LowMultiplierPenalty *float64           `yaml:"low_multiplier_penalty"`
	PreferredRegions     map[string]float64 `yaml:"preferred_regions"`
	SoftLatencyMS      *int               `yaml:"soft_latency_ms"`
	RequireResidential *bool              `yaml:"require_residential"`
}

// RankingConfig configures weighted node scoring and output sorting.
type RankingConfig struct {
	Enabled            *bool                         `yaml:"enabled"`
	ResidentialPattern string                        `yaml:"residential_pattern"`
	NativePattern      string                        `yaml:"native_pattern"`
	DefaultProfile     string                        `yaml:"default_profile"`
	TopNSyncWindow     int                           `yaml:"top_n_sync_window"`
	Profiles           map[string]ScoreProfileConfig `yaml:"profiles"`
}

// FailClosedConfig configures anti-leakage blocking when no compliant proxy is available.
type FailClosedConfig struct {
	Enabled                  *bool  `yaml:"enabled"`
	RejectProxy              string `yaml:"reject_proxy"`
	ForbidDirect             *bool  `yaml:"forbid_direct"`
	CloseConnectionsOnSwitch string `yaml:"close_connections_on_switch"` // never | blocked_only (default) | always
}

// IsEnabled returns whether fail-closed mode is enabled (default false).
func (f FailClosedConfig) IsEnabled() bool {
	return f.Enabled != nil && *f.Enabled
}

// EffectiveRejectProxy returns the configured reject proxy name (default REJECT-DROP).
func (f FailClosedConfig) EffectiveRejectProxy() string {
	if strings.TrimSpace(f.RejectProxy) != "" {
		return strings.TrimSpace(f.RejectProxy)
	}
	return "REJECT-DROP"
}

// IsForbidDirect returns whether DIRECT should be guarded against (default true when fail_closed is enabled).
func (f FailClosedConfig) IsForbidDirect() bool {
	if f.ForbidDirect == nil {
		return true
	}
	return *f.ForbidDirect
}

// EffectiveCloseConnectionsMode returns "never", "blocked_only", or "always".
func (f FailClosedConfig) EffectiveCloseConnectionsMode() string {
	mode := strings.ToLower(strings.TrimSpace(f.CloseConnectionsOnSwitch))
	switch mode {
	case "never", "blocked_only", "always":
		return mode
	default:
		return "blocked_only"
	}
}

// ControllerGroupConfig configures hot-switching behavior for a single Mihomo policy group.
type ControllerGroupConfig struct {
	Name                         string           `yaml:"name"`
	Profile                      string           `yaml:"profile"`
	NestedGroupMode              string           `yaml:"nested_group_mode"` // unwrap (default) | ignore
	OnlySwitchManagedNodes       *bool            `yaml:"only_switch_managed_nodes"`
	SwitchLatencyThresholdMS     int              `yaml:"switch_latency_threshold_ms"`
	FailThreshold                int              `yaml:"fail_threshold"`
	RateLimitFailThreshold       int              `yaml:"rate_limit_fail_threshold"`
	ConfirmDelaySeconds          float64          `yaml:"confirm_delay_seconds"`
	CooldownSeconds              int              `yaml:"cooldown_seconds"`
	StandbyPrecheckMaxAgeSeconds int              `yaml:"standby_precheck_max_age_seconds"`
	ManualOverrideLockMinutes    *int             `yaml:"manual_override_lock_minutes"`
	UpgradeOnIdle                bool             `yaml:"upgrade_on_idle"`
	UpgradeScoreDelta            float64          `yaml:"upgrade_score_delta"`
	UpgradeCooldownSeconds       int              `yaml:"upgrade_cooldown_seconds"`
	IdleMaxConnections           int              `yaml:"idle_max_connections"`
	IdleConfirmChecks            int              `yaml:"idle_confirm_checks"`
	AuditRules                   *bool            `yaml:"audit_rules"`
	FailClosed                   FailClosedConfig `yaml:"fail_closed"`
}

// UnmarshalYAML applies defaults to omitted fields while honoring explicit zero values.
func (g *ControllerGroupConfig) UnmarshalYAML(value *yaml.Node) error {
	type rawGroup ControllerGroupConfig
	raw := rawGroup{
		NestedGroupMode:              "unwrap",
		SwitchLatencyThresholdMS:     1500,
		FailThreshold:                2,
		RateLimitFailThreshold:       1,
		ConfirmDelaySeconds:          5,
		CooldownSeconds:              180,
		StandbyPrecheckMaxAgeSeconds: 180,
		UpgradeScoreDelta:            25,
		UpgradeCooldownSeconds:       3600,
		IdleConfirmChecks:            2,
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*g = ControllerGroupConfig(raw)
	return nil
}

// OnlyManagedNodes returns whether manual non-managed proxies should be left untouched (default true).
func (g ControllerGroupConfig) OnlyManagedNodes() bool {
	if g.OnlySwitchManagedNodes == nil {
		return true
	}
	return *g.OnlySwitchManagedNodes
}

// EffectiveNestedGroupMode returns "unwrap" or "ignore".
func (g ControllerGroupConfig) EffectiveNestedGroupMode() string {
	mode := strings.ToLower(strings.TrimSpace(g.NestedGroupMode))
	if mode == "ignore" {
		return "ignore"
	}
	return "unwrap"
}

// EffectiveSwitchLatencyThresholdMS returns the latency threshold above which a node is considered degraded.
func (g ControllerGroupConfig) EffectiveSwitchLatencyThresholdMS() int {
	if g.SwitchLatencyThresholdMS <= 0 {
		return 1500
	}
	return g.SwitchLatencyThresholdMS
}

// EffectiveFailThreshold returns the consecutive failure count required before switching.
func (g ControllerGroupConfig) EffectiveFailThreshold() int {
	if g.FailThreshold <= 0 {
		return 2
	}
	return g.FailThreshold
}

// EffectiveRateLimitFailThreshold returns the consecutive rate-limit count required before switching.
func (g ControllerGroupConfig) EffectiveRateLimitFailThreshold() int {
	if g.RateLimitFailThreshold <= 0 {
		return 1
	}
	return g.RateLimitFailThreshold
}

// EffectiveCooldownSeconds returns the minimum cooldown between non-critical switches.
func (g ControllerGroupConfig) EffectiveCooldownSeconds() int {
	if g.CooldownSeconds <= 0 {
		return 180
	}
	return g.CooldownSeconds
}

// EffectiveManualOverrideLockMinutes returns how long a detected manual router switch is respected (default 30 minutes, 0 disables).
func (g ControllerGroupConfig) EffectiveManualOverrideLockMinutes() int {
	if g.ManualOverrideLockMinutes == nil {
		return 30
	}
	if *g.ManualOverrideLockMinutes < 0 {
		return 0
	}
	return *g.ManualOverrideLockMinutes
}

// EffectivePrecheckMaxAgeSeconds returns the max probe age before prechecking a standby candidate.
func (g ControllerGroupConfig) EffectivePrecheckMaxAgeSeconds() int {
	if g.StandbyPrecheckMaxAgeSeconds <= 0 {
		return 180
	}
	return g.StandbyPrecheckMaxAgeSeconds
}

// EffectiveConfirmDelay returns the delay before performing an in-place confirmation re-probe.
func (g ControllerGroupConfig) EffectiveConfirmDelay() time.Duration {
	if g.ConfirmDelaySeconds <= 0 {
		return 0
	}
	return time.Duration(g.ConfirmDelaySeconds * float64(time.Second))
}

// EffectiveUpgradeScoreDelta returns the minimum score advantage required to queue an idle-window upgrade.
func (g ControllerGroupConfig) EffectiveUpgradeScoreDelta() float64 {
	if g.UpgradeScoreDelta <= 0 {
		return 25
	}
	return g.UpgradeScoreDelta
}

// EffectiveUpgradeCooldownSeconds returns the minimum cooldown between idle-window upgrades (default 3600s).
func (g ControllerGroupConfig) EffectiveUpgradeCooldownSeconds() int {
	if g.UpgradeCooldownSeconds <= 0 {
		return 3600
	}
	return g.UpgradeCooldownSeconds
}

// EffectiveIdleMaxConnections returns the maximum active group connections considered idle (default 0).
func (g ControllerGroupConfig) EffectiveIdleMaxConnections() int {
	if g.IdleMaxConnections < 0 {
		return 0
	}
	return g.IdleMaxConnections
}

// EffectiveIdleConfirmChecks returns the consecutive idle checks required before upgrading.
func (g ControllerGroupConfig) EffectiveIdleConfirmChecks() int {
	if g.IdleConfirmChecks <= 0 {
		return 2
	}
	return g.IdleConfirmChecks
}

// AuditRulesEnabled returns whether non-intrusive router rule auditing is enabled (default true).
func (g ControllerGroupConfig) AuditRulesEnabled() bool {
	if g.AuditRules == nil {
		return true
	}
	return *g.AuditRules
}

// ControllerTargetConfig configures a single Mihomo REST controller endpoint and its managed groups.
type ControllerTargetConfig struct {
	Name            string                  `yaml:"name"`
	APIURL          string                  `yaml:"api_url"`
	Secret          string                  `yaml:"secret"`
	TimeoutSeconds  float64                 `yaml:"timeout_seconds"`
	RefreshProvider string                  `yaml:"refresh_provider"`
	Groups          []ControllerGroupConfig `yaml:"groups"`
}

// UnmarshalYAML applies defaults to ControllerTargetConfig.
func (t *ControllerTargetConfig) UnmarshalYAML(value *yaml.Node) error {
	type rawTarget ControllerTargetConfig
	raw := rawTarget{
		TimeoutSeconds: 5,
	}
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*t = ControllerTargetConfig(raw)
	return nil
}

// ControllerConfig configures Mihomo REST controller integration.
type ControllerConfig struct {
	Enabled *bool                    `yaml:"enabled"`
	Targets []ControllerTargetConfig `yaml:"targets"`
}

// DaemonConfig configures asynchronous dual-loop daemon intervals and pool refresh alerts.
type DaemonConfig struct {
	PoolRefreshIntervalMinutes   int `yaml:"pool_refresh_interval_minutes"`
	WatchdogIntervalSeconds      int `yaml:"watchdog_interval_seconds"`
	PoolFailAlertThreshold       int `yaml:"pool_fail_alert_threshold"`
	PoolFailAlertCooldownMinutes int `yaml:"pool_fail_alert_cooldown_minutes"`
}

// CircuitBreakerConfig protects against mass node exclusion.
type CircuitBreakerConfig struct {
	MinHealthyNodes int `yaml:"min_healthy_nodes"`
}

// GotifyConfig configures Gotify push notifications.
type GotifyConfig struct {
	Enabled        bool    `yaml:"enabled"`
	URL            string  `yaml:"url"`
	Token          string  `yaml:"token"`
	TimeoutSeconds float64 `yaml:"timeout_seconds"`
}

// OpenClashConfig configures optional direct OpenClash host synchronization.
type OpenClashConfig struct {
	RollbackDelaySeconds int                 `yaml:"rollback_delay_seconds"`
	Hosts                []OpenClashHostSpec `yaml:"hosts"`
}

// OpenClashHostSpec describes a single OpenClash router target.
type OpenClashHostSpec struct {
	Name         string   `yaml:"name"`
	SSHHost      string   `yaml:"ssh_host"`
	SSHOptions   []string `yaml:"ssh_options"`
	JumpHost     string   `yaml:"jump_host"`
	JumpOptions  []string `yaml:"jump_options"`
	ProviderPath string   `yaml:"provider_path"`
	ConfigPath   string   `yaml:"config_path"`
	ClashBin     string   `yaml:"clash_bin"`
	ClashDir     string   `yaml:"clash_dir"`
}

// DefaultProfiles returns built-in scoring profiles for balanced, claude, gemini, and gpt.
func DefaultProfiles() map[string]ScoreProfileConfig {
	return map[string]ScoreProfileConfig{
		"balanced": {
			ResidentialWeight:    35,
			NativeWeight:         15,
			SameRegionWeight:     25,
			SharedIPPenalty:      12,
			MaxSharedIPPenalty:   36,
			LowMultiplierPenalty: 12,
			PreferredRegions:     map[string]float64{"US": 15, "JP": 10, "SG": 10, "TW": 5},
			SoftLatencyMS:        1000,
		},
		"claude": {
			ResidentialWeight:    60,
			NativeWeight:         20,
			SameRegionWeight:     15,
			SharedIPPenalty:      15,
			MaxSharedIPPenalty:   45,
			LowMultiplierPenalty: 15,
			PreferredRegions:     map[string]float64{"US": 15, "TW": 8, "JP": 8, "SG": 6},
			SoftLatencyMS:        1200,
		},
		"gemini": {
			ResidentialWeight:    25,
			NativeWeight:         15,
			SameRegionWeight:     35,
			SharedIPPenalty:      15,
			MaxSharedIPPenalty:   45,
			LowMultiplierPenalty: 12,
			PreferredRegions:     map[string]float64{"US": 15, "JP": 12, "SG": 10, "TW": 8},
			SoftLatencyMS:        1000,
		},
		"gpt": {
			ResidentialWeight:    20,
			NativeWeight:         10,
			SameRegionWeight:     25,
			SharedIPPenalty:      12,
			MaxSharedIPPenalty:   36,
			LowMultiplierPenalty: 10,
			PreferredRegions:     map[string]float64{"US": 12, "JP": 12, "SG": 10, "TW": 6},
			SoftLatencyMS:        1000,
		},
	}
}

func normalizeUpperSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if u := strings.ToUpper(strings.TrimSpace(s)); u != "" {
			out = append(out, u)
		}
	}
	return out
}

func cloneProfile(src ScoreProfileConfig) ScoreProfileConfig {
	out := src
	if len(src.RequiredServices) > 0 {
		out.RequiredServices = append([]string(nil), src.RequiredServices...)
	}
	if len(src.ExcludedRegions) > 0 {
		out.ExcludedRegions = append([]string(nil), src.ExcludedRegions...)
	}
	if len(src.AllowedRegions) > 0 {
		out.AllowedRegions = append([]string(nil), src.AllowedRegions...)
	}
	if len(src.PreferredRegions) > 0 {
		out.PreferredRegions = make(map[string]float64, len(src.PreferredRegions))
		for k, v := range src.PreferredRegions {
			out.PreferredRegions[k] = v
		}
	}
	return out
}

func applyProfilePatch(base ScoreProfileConfig, patch scoreProfilePatch) ScoreProfileConfig {
	out := cloneProfile(base)
	if patch.RequiredServices != nil {
		out.RequiredServices = append([]string(nil), patch.RequiredServices...)
	}
	if patch.ExcludedRegions != nil {
		out.ExcludedRegions = normalizeUpperSlice(patch.ExcludedRegions)
	}
	if patch.AllowedRegions != nil {
		out.AllowedRegions = normalizeUpperSlice(patch.AllowedRegions)
	}
	if patch.ResidentialWeight != nil {
		out.ResidentialWeight = *patch.ResidentialWeight
	}
	if patch.NativeWeight != nil {
		out.NativeWeight = *patch.NativeWeight
	}
	if patch.SameRegionWeight != nil {
		out.SameRegionWeight = *patch.SameRegionWeight
	}
	if patch.SharedIPPenalty != nil {
		out.SharedIPPenalty = *patch.SharedIPPenalty
	}
	if patch.MaxSharedIPPenalty != nil {
		out.MaxSharedIPPenalty = *patch.MaxSharedIPPenalty
	}
	if patch.LowMultiplierPenalty != nil {
		out.LowMultiplierPenalty = *patch.LowMultiplierPenalty
	}
	if patch.PreferredRegions != nil {
		out.PreferredRegions = make(map[string]float64, len(patch.PreferredRegions))
		for k, v := range patch.PreferredRegions {
			out.PreferredRegions[strings.ToUpper(strings.TrimSpace(k))] = v
		}
	}
	if patch.SoftLatencyMS != nil {
		out.SoftLatencyMS = *patch.SoftLatencyMS
	}
	if patch.RequireResidential != nil {
		out.RequireResidential = *patch.RequireResidential
	}
	return out
}

// EffectivePoolReplaceScoreDelta returns the score advantage required for a challenger to displace an existing healthy pool member (default 15, 0 disables).
func (d DiscoveryConfig) EffectivePoolReplaceScoreDelta() float64 {
	if d.PoolReplaceScoreDelta == nil {
		return 15
	}
	if *d.PoolReplaceScoreDelta < 0 {
		return 0
	}
	return *d.PoolReplaceScoreDelta
}

// GuardModeNormalized returns the normalized guard_mode (defaults to exclude_only).
func (c *Config) GuardModeNormalized() string {
	if c == nil {
		return "exclude_only"
	}
	mode := strings.ToLower(strings.TrimSpace(c.GuardMode))
	if mode == "" {
		return "exclude_only"
	}
	return mode
}

// DiscoveryEnabled returns whether full-pool automatic discovery is active.
func (c *Config) DiscoveryEnabled() bool {
	if c == nil {
		return false
	}
	if c.Discovery.Enabled != nil {
		return *c.Discovery.Enabled
	}
	return false
}

// EffectiveMinQualityNodes returns the minimum Tier-1 healthy nodes required in the discovery pool (default 2, 0 disables).
func (d DiscoveryConfig) EffectiveMinQualityNodes() int {
	if d.MinQualityNodes == nil {
		return 2
	}
	if *d.MinQualityNodes < 0 {
		return 0
	}
	return *d.MinQualityNodes
}

// EffectiveEmergencyWindowHours returns the rolling window for emergency full-discovery budget (default 6h).
func (d DiscoveryConfig) EffectiveEmergencyWindowHours() float64 {
	if d.EmergencyWindowHours <= 0 {
		return 6
	}
	return d.EmergencyWindowHours
}

// EffectiveEmergencyMaxRuns returns the max emergency full-discovery runs per window (default 2, 0 = unlimited).
func (d DiscoveryConfig) EffectiveEmergencyMaxRuns() int {
	if d.EmergencyMaxRuns == nil {
		return 2
	}
	if *d.EmergencyMaxRuns < 0 {
		return 0
	}
	return *d.EmergencyMaxRuns
}

// RankingEnabled returns whether weighted node scoring and output ranking are active.
func (c *Config) RankingEnabled() bool {
	if c == nil {
		return false
	}
	if c.Ranking.Enabled != nil {
		return *c.Ranking.Enabled
	}
	mode := c.GuardModeNormalized()
	return mode == "smart_rank" || mode == "smart_switch"
}

// ControllerEnabled returns whether Mihomo controller hot-switching is active.
func (c *Config) ControllerEnabled() bool {
	if c == nil {
		return false
	}
	if c.Controller.Enabled != nil {
		return *c.Controller.Enabled
	}
	return c.GuardModeNormalized() == "smart_switch"
}

// CheckGeminiEnabled returns whether Gemini/Google geo-block checks are enabled (default true).
func (c *Config) CheckGeminiEnabled() bool {
	if c == nil || c.Probe.Services.Gemini == nil {
		return true
	}
	return *c.Probe.Services.Gemini
}

// CheckOpenAIEnabled returns whether optional OpenAI passive endpoint checks are enabled (default false).
func (c *Config) CheckOpenAIEnabled() bool {
	if c == nil || c.Probe.Services.OpenAI == nil {
		return false
	}
	return *c.Probe.Services.OpenAI
}

// CheckClaudeEnabled returns whether optional Claude passive endpoint checks are enabled (default false).
func (c *Config) CheckClaudeEnabled() bool {
	if c == nil || c.Probe.Services.Claude == nil {
		return false
	}
	return *c.Probe.Services.Claude
}

// CheckIPIntelEnabled returns whether optional ASN/ISP verification is enabled (default false).
func (c *Config) CheckIPIntelEnabled() bool {
	return c != nil && c.Probe.IPIntel.Enabled
}

// EffectiveIPIntelURL returns the configured IP intelligence lookup template URL.
func (c *Config) EffectiveIPIntelURL() string {
	if c != nil && strings.TrimSpace(c.Probe.IPIntel.URL) != "" {
		return strings.TrimSpace(c.Probe.IPIntel.URL)
	}
	return "https://ipwho.is/%s"
}

// EffectiveIPIntelTimeout returns the timeout for IP intelligence lookups.
func (c *Config) EffectiveIPIntelTimeout() time.Duration {
	if c != nil && c.Probe.IPIntel.TimeoutSeconds > 0 {
		return time.Duration(c.Probe.IPIntel.TimeoutSeconds * float64(time.Second))
	}
	return 5 * time.Second
}

// EffectiveBlockedRegions returns configured blocked regions, falling back to DefaultBlockedRegionsSet when omitted.
func (c *Config) EffectiveBlockedRegions() map[string]struct{} {
	if c == nil || len(c.Probe.BlockedRegions) == 0 {
		return DefaultBlockedRegionsSet()
	}
	out := make(map[string]struct{}, len(c.Probe.BlockedRegions))
	for _, r := range c.Probe.BlockedRegions {
		if u := strings.ToUpper(strings.TrimSpace(r)); u != "" {
			out[u] = struct{}{}
		}
	}
	if len(out) == 0 {
		return DefaultBlockedRegionsSet()
	}
	return out
}

// ResolveProfile resolves a named scoring profile, falling back to default_profile and built-in presets.
func (c *Config) ResolveProfile(name string) ScoreProfileConfig {
	defaults := DefaultProfiles()
	target := strings.ToLower(strings.TrimSpace(name))
	if target == "" && c != nil {
		target = strings.ToLower(strings.TrimSpace(c.Ranking.DefaultProfile))
	}
	if target == "" {
		target = "balanced"
	}
	if c != nil && c.Ranking.Profiles != nil {
		if p, ok := c.Ranking.Profiles[target]; ok {
			return cloneProfile(p)
		}
		for k, p := range c.Ranking.Profiles {
			if strings.EqualFold(k, target) {
				return cloneProfile(p)
			}
		}
	}
	if p, ok := defaults[target]; ok {
		return p
	}
	return defaults["balanced"]
}

// Load reads and parses a YAML config file, applying defaults and resolving BaseDir.
func Load(configPath string) (*Config, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", configPath, err)
	}

	cfg := &Config{
		GuardMode: "exclude_only",
		SyncMode:  "substore_only",
		Source: SourceConfig{
			Type:           "substore",
			TimeoutSeconds: 15,
		},
		Output: OutputConfig{
			Action:     "rename",
			RenameFrom: "(?i)AI专用",
			RenameTo:   "AI风控排除",
		},
		Mihomo: MihomoConfig{
			MixedPort:             17890,
			ControllerPort:        19090,
			StartupTimeoutSeconds: 15,
		},
		SubStore: SubStoreConfig{
			OperatorID:     "ai-node-guard-filter",
			OperatorName:   "ai-node-guard",
			TimeoutSeconds: 15,
		},
		Discovery: DiscoveryConfig{
			Scope:                "all",
			ExcludeNamePattern:   DefaultExcludeNamePattern,
			PoolTag:              "[AI专用]",
			PoolSize:             20,
			MinPoolHealthy:       4,
			RefreshIntervalHours: 24,
			SyncTrigger:          "on_material_change",
		},
		Probe: ProbeConfig{
			IncludePattern:           "(?i)(AI专用|AI风控排除)",
			ConfirmBlockedCount:      2,
			RecoveryOKCount:          2,
			RecoveryIntervalHours:    6,
			TempErrorDemoteCount:     0,
			TempErrorRecoveryHours:   1,
			RateLimitCooldownMinutes: 60,
			TimeoutSeconds:           10,
			Concurrency:              8,
		},
		Ranking: RankingConfig{
			ResidentialPattern: DefaultResidentialPattern,
			NativePattern:      DefaultNativePattern,
			DefaultProfile:     "balanced",
			TopNSyncWindow:     5,
		},
		Daemon: DaemonConfig{
			PoolRefreshIntervalMinutes:   20,
			WatchdogIntervalSeconds:      60,
			PoolFailAlertThreshold:       3,
			PoolFailAlertCooldownMinutes: 360,
		},
		CircuitBreaker: CircuitBreakerConfig{
			MinHealthyNodes: 2,
		},
		Gotify: GotifyConfig{
			TimeoutSeconds: 10,
		},
		OpenClash: OpenClashConfig{
			RollbackDelaySeconds: 120,
		},
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", configPath, err)
	}

	switch cfg.GuardModeNormalized() {
	case "exclude_only", "smart_rank", "smart_switch":
	default:
		return nil, fmt.Errorf("unsupported guard_mode: %s", cfg.GuardMode)
	}

	// Merge ranking profiles cleanly onto built-in presets so partial YAML overrides preserve preset weights.
	var rawPatch struct {
		Ranking struct {
			Profiles map[string]scoreProfilePatch `yaml:"profiles"`
		} `yaml:"ranking"`
	}
	if err := yaml.Unmarshal(data, &rawPatch); err != nil {
		return nil, fmt.Errorf("parse ranking profiles %s: %w", configPath, err)
	}

	mergedProfiles := DefaultProfiles()
	for rawName, patch := range rawPatch.Ranking.Profiles {
		name := strings.ToLower(strings.TrimSpace(rawName))
		if name == "" {
			continue
		}
		base, ok := mergedProfiles[name]
		if !ok {
			base = mergedProfiles["balanced"]
		}
		mergedProfiles[name] = applyProfilePatch(base, patch)
	}
	cfg.Ranking.Profiles = mergedProfiles

	absPath, err := filepath.Abs(configPath)
	if err != nil {
		return nil, fmt.Errorf("resolve config path %s: %w", configPath, err)
	}
	cfg.BaseDir = filepath.Dir(absPath)
	return cfg, nil
}

// ResolvePath resolves rawPath relative to baseDir if it is not already absolute.
func ResolvePath(baseDir, rawPath string) string {
	if filepath.IsAbs(rawPath) {
		return rawPath
	}
	return filepath.Join(baseDir, rawPath)
}
