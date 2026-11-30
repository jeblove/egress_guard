// Package config loads and resolves YAML configuration for egress-guard.
package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Config represents the top-level application configuration.
type Config struct {
	BaseDir        string               `yaml:"-"`
	SyncMode       string               `yaml:"sync_mode"`
	Source         SourceConfig         `yaml:"source"`
	Output         OutputConfig         `yaml:"output"`
	Database       DatabaseConfig       `yaml:"database"`
	Mihomo         MihomoConfig         `yaml:"mihomo"`
	SubStore       SubStoreConfig       `yaml:"substore"`
	Probe          ProbeConfig          `yaml:"probe"`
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
	Path string `yaml:"path"`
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

// ProbeConfig configures candidate filtering, thresholds, and geo-block rules.
type ProbeConfig struct {
	IncludePattern        string   `yaml:"include_pattern"`
	ConfirmBlockedCount   int      `yaml:"confirm_blocked_count"`
	RecoveryOKCount       int      `yaml:"recovery_ok_count"`
	RecoveryIntervalHours float64  `yaml:"recovery_interval_hours"`
	TimeoutSeconds        float64  `yaml:"timeout_seconds"`
	Concurrency           int      `yaml:"concurrency"`
	MaxLatencyMS          int      `yaml:"max_latency_ms"`
	BlockedRegions        []string `yaml:"blocked_regions"`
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

// Load reads and parses a YAML config file, applying defaults and resolving BaseDir.
func Load(configPath string) (*Config, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", configPath, err)
	}

	cfg := &Config{
		SyncMode: "substore_only",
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
		Probe: ProbeConfig{
			IncludePattern:        "(?i)(AI专用|AI风控排除)",
			ConfirmBlockedCount:   2,
			RecoveryOKCount:       2,
			RecoveryIntervalHours: 6,
			TimeoutSeconds:        10,
			Concurrency:           8,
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
