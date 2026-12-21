package guard

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/prober"
	"github.com/jeblove/egress_guard/internal/state"
	"github.com/jeblove/egress_guard/internal/syncer"
)

func seedOldRetentionData(t *testing.T, dbPath string, oldTS string) {
	t.Helper()
	store, err := state.NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore seed: %v", err)
	}
	defer store.Close()

	// Seed an old excluded node that is still in the source list (last_probe_at old,
	// will have last_seen_at refreshed by RunGuard) and a vanished node (old last_seen_at).
	seenProxy := common.Proxy{"name": "[AI专用] Active-1", "server": "active1.test", "port": 443}
	if _, err := store.UpsertNodeMetadata(seenProxy); err != nil {
		t.Fatalf("seed UpsertNodeMetadata: %v", err)
	}
	if err := store.SetExcludedWithReason("active1.test:443", true, "BLOCKED_GEO"); err != nil {
		t.Fatalf("seed SetExcludedWithReason: %v", err)
	}

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open seed: %v", err)
	}
	defer raw.Close()

	if _, err := raw.Exec(`UPDATE nodes SET last_probe_at = ?, last_seen_at = ? WHERE node_key = ?`, oldTS, oldTS, "active1.test:443"); err != nil {
		t.Fatalf("update active1 timestamps: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO nodes (node_key, name, server, port, excluded, last_probe_at, last_seen_at) VALUES (?, ?, ?, ?, 1, ?, ?)`,
		"vanished.test:443", "[AI专用] Vanished", "vanished.test", 443, oldTS, oldTS,
	); err != nil {
		t.Fatalf("insert vanished node: %v", err)
	}
	if _, err := raw.Exec(
		`INSERT INTO probe_logs (ts, node_key, node_name, result) VALUES (?, ?, ?, 'OK')`,
		oldTS, "vanished.test:443", "[AI专用] Vanished",
	); err != nil {
		t.Fatalf("insert old probe_log: %v", err)
	}
}

func countTableRows(t *testing.T, dbPath, table string) int {
	t.Helper()
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open count: %v", err)
	}
	defer raw.Close()

	var count int
	if err := raw.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

func TestRunGuardPrunesRetentionAndRespectsDryRunAndZero(t *testing.T) {
	proxies := []common.Proxy{
		{"name": "[AI专用] Active-1", "server": "active1.test", "port": 443},
		{"name": "[AI专用] Active-2", "server": "active2.test", "port": 443},
	}
	oldTS := common.NowUTC8().Add(-45 * 24 * time.Hour).Format(common.TimeLayout)

	makeDeps := func() *Deps {
		return &Deps{
			FetchYAML: func(*config.Config) ([]common.Proxy, string, error) {
				return proxies, "", nil
			},
			NewSidecar: func(_ string, _ string, _ []common.Proxy, _, _, concurrency int, _ time.Duration) prober.Sidecar {
				return fakeSidecar{slots: concurrency}
			},
			ProbeWithCfg: func(string, prober.ProbeOptions) state.ProbeOutcome {
				return state.ProbeOutcome{Result: "OK", ExitIP: "8.8.8.8", CFLoc: "US"}
			},
			SyncWithOpts: func(*config.Config, []common.Proxy, syncer.OperatorRenderOptions) error {
				return nil
			},
		}
	}

	// 1. Dry-run skips pruning.
	dryDir := t.TempDir()
	dryDB := filepath.Join(dryDir, "state.db")
	seedOldRetentionData(t, dryDB, oldTS)
	dryCfg := &config.Config{
		BaseDir:  dryDir,
		SyncMode: "substore_only",
		Database: config.DatabaseConfig{Path: "state.db"},
		Probe: config.ProbeConfig{
			IncludePattern:        "(?i)(AI专用|AI风控排除)",
			RecoveryIntervalHours: 10000, // keep active1 excluded without re-probe
		},
	}
	if rc, err := RunGuard(dryCfg, RunOptions{DryRun: true}, makeDeps()); err != nil || rc != 0 {
		t.Fatalf("dry-run RunGuard rc=%d err=%v", rc, err)
	}
	if got := countTableRows(t, dryDB, "nodes"); got != 3 {
		t.Fatalf("dry-run nodes count = %d, want 3 (vanished.test must not be pruned)", got)
	}
	if got := countTableRows(t, dryDB, "probe_logs"); got < 2 {
		t.Fatalf("dry-run probe_logs count = %d, want >= 2 (old log must remain)", got)
	}

	// 2. Explicit 0 disables pruning even in normal mode.
	zeroDir := t.TempDir()
	zeroDB := filepath.Join(zeroDir, "state.db")
	seedOldRetentionData(t, zeroDB, oldTS)
	zero := 0
	zeroCfg := &config.Config{
		BaseDir:  zeroDir,
		SyncMode: "substore_only",
		Database: config.DatabaseConfig{
			Path:                  "state.db",
			ProbeLogRetentionDays: &zero,
			StaleNodeDays:         &zero,
		},
		Probe: config.ProbeConfig{
			IncludePattern:        "(?i)(AI专用|AI风控排除)",
			RecoveryIntervalHours: 10000,
		},
	}
	if rc, err := RunGuard(zeroCfg, RunOptions{}, makeDeps()); err != nil || rc != 0 {
		t.Fatalf("zero-retention RunGuard rc=%d err=%v", rc, err)
	}
	if got := countTableRows(t, zeroDB, "nodes"); got != 3 {
		t.Fatalf("zero-retention nodes count = %d, want 3", got)
	}
	if got := countTableRows(t, zeroDB, "probe_logs"); got != 2 {
		t.Fatalf("zero-retention probe_logs count = %d, want 2", got)
	}

	// 3. Default retention prunes old probe_logs and vanished nodes,
	//    while preserving excluded nodes still present in the source list.
	prodDir := t.TempDir()
	prodDB := filepath.Join(prodDir, "state.db")
	seedOldRetentionData(t, prodDB, oldTS)
	prodCfg := &config.Config{
		BaseDir:  prodDir,
		SyncMode: "substore_only",
		Database: config.DatabaseConfig{Path: "state.db"},
		Probe: config.ProbeConfig{
			IncludePattern:        "(?i)(AI专用|AI风控排除)",
			RecoveryIntervalHours: 10000, // active1 stays unprobed, but is seen in source list
		},
	}
	if rc, err := RunGuard(prodCfg, RunOptions{}, makeDeps()); err != nil || rc != 0 {
		t.Fatalf("default-retention RunGuard rc=%d err=%v", rc, err)
	}
	if got := countTableRows(t, prodDB, "nodes"); got != 2 {
		t.Fatalf("default-retention nodes count = %d, want 2 (active1 + active2 kept, vanished pruned)", got)
	}
	if got := countTableRows(t, prodDB, "probe_logs"); got != 1 {
		t.Fatalf("default-retention probe_logs count = %d, want 1 (old log pruned, new active2 log kept)", got)
	}
}
