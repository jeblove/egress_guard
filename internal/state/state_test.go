package state

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
)

func TestDebounceTempErrorAndRecovery(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	proxy := common.Proxy{
		"name":   "[AI专用] US-1",
		"server": "us1.example.com",
		"port":   443,
	}

	// TEMP_ERROR does not increment blocked count.
	t0, err := store.RecordProbe(proxy, ProbeOutcome{Result: "TEMP_ERROR", Reason: "timeout"}, 2, 2)
	if err != nil {
		t.Fatalf("RecordProbe TEMP_ERROR: %v", err)
	}
	if t0.Action != "none" {
		t.Fatalf("got action %q, want none", t0.Action)
	}
	row, err := store.GetNode("us1.example.com:443")
	if err != nil || row == nil {
		t.Fatalf("GetNode: %v, %v", row, err)
	}
	if row.ConsecutiveBlocked != 0 {
		t.Fatalf("ConsecutiveBlocked = %d, want 0", row.ConsecutiveBlocked)
	}

	// First BLOCKED_GEO -> suspect.
	t1, err := store.RecordProbe(proxy, ProbeOutcome{Result: "BLOCKED_GEO", ExitIP: "9.9.9.9", CFLoc: "CN", Reason: "cf_trace_loc:CN"}, 2, 2)
	if err != nil {
		t.Fatalf("RecordProbe BLOCKED_GEO #1: %v", err)
	}
	if t1.Action != "suspect" {
		t.Fatalf("got action %q, want suspect", t1.Action)
	}

	// Second BLOCKED_GEO -> exclude_candidate.
	t2, err := store.RecordProbe(proxy, ProbeOutcome{Result: "BLOCKED_GEO", ExitIP: "9.9.9.9", CFLoc: "CN", Reason: "cf_trace_loc:CN"}, 2, 2)
	if err != nil {
		t.Fatalf("RecordProbe BLOCKED_GEO #2: %v", err)
	}
	if t2.Action != "exclude_candidate" {
		t.Fatalf("got action %q, want exclude_candidate", t2.Action)
	}
	if err := store.SetExcluded("us1.example.com:443", true); err != nil {
		t.Fatalf("SetExcluded: %v", err)
	}

	// Recovery on IP change.
	t3, err := store.RecordProbe(proxy, ProbeOutcome{Result: "OK", ExitIP: "8.8.8.8", CFLoc: "US"}, 2, 2)
	if err != nil {
		t.Fatalf("RecordProbe OK: %v", err)
	}
	if t3.Action != "restored" {
		t.Fatalf("got action %q, want restored", t3.Action)
	}
	row, err = store.GetNode("us1.example.com:443")
	if err != nil || row == nil {
		t.Fatalf("GetNode after restore: %v, %v", row, err)
	}
	if row.Excluded != 0 {
		t.Fatalf("Excluded = %d, want 0", row.Excluded)
	}
}

func TestHighLatencyExclusionAndRecovery(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	proxy := common.Proxy{"name": "[AI专用] Slow-1", "server": "slow.example.com", "port": 443}

	t1, err := store.RecordProbe(proxy, ProbeOutcome{Result: "OK", ExitIP: "1.1.1.1", CFLoc: "US", LatencyMS: 2500}, 2, 1, 1500)
	if err != nil || t1.Action != "suspect" {
		t.Fatalf("expected suspect, got %+v err=%v", t1, err)
	}

	t2, err := store.RecordProbe(proxy, ProbeOutcome{Result: "OK", ExitIP: "1.1.1.1", CFLoc: "US", LatencyMS: 2600}, 2, 1, 1500)
	if err != nil || t2.Action != "exclude_candidate" {
		t.Fatalf("expected exclude_candidate, got %+v err=%v", t2, err)
	}
	if err := store.SetExcluded("slow.example.com:443", true); err != nil {
		t.Fatalf("SetExcluded: %v", err)
	}

	t3, err := store.RecordProbe(proxy, ProbeOutcome{Result: "OK", ExitIP: "1.1.1.1", CFLoc: "US", LatencyMS: 300}, 2, 1, 1500)
	if err != nil || t3.Action != "restored" {
		t.Fatalf("expected restored, got %+v err=%v", t3, err)
	}
	row, err := store.GetNode("slow.example.com:443")
	if err != nil || row == nil || row.Excluded != 0 || row.LatencyMS != 300 {
		t.Fatalf("unexpected row after restore: %+v err=%v", row, err)
	}
}

func TestRateLimitedNeverBlocksAndRecovers(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	proxy := common.Proxy{"name": "[AI专用] SG-1", "server": "sg1.example.com", "port": 443}
	for i := 0; i < 3; i++ {
		tr, err := store.RecordProbeWithOpts(proxy, ProbeOutcome{
			Result:          "RATE_LIMITED",
			ExitIP:          "50.7.21.90",
			CFLoc:           "SG",
			LatencyMS:       180,
			TargetLatencyMS: 220,
			RateLimitReason: "rate_limited:google_jetski:HTTP503",
			ServiceStatus:   map[string]string{"gemini": "RATE_LIMITED"},
		}, RecordProbeOptions{ConfirmBlockedCount: 2, RecoveryOKCount: 2})
		if err != nil {
			t.Fatalf("RecordProbeWithOpts RATE_LIMITED: %v", err)
		}
		if tr.Action != "rate_limited" {
			t.Fatalf("Action = %q, want rate_limited", tr.Action)
		}
	}

	row, err := store.GetNode("sg1.example.com:443")
	if err != nil || row == nil {
		t.Fatalf("GetNode: %v %v", row, err)
	}
	if row.ConsecutiveBlocked != 0 || row.Excluded != 0 {
		t.Fatalf("RATE_LIMITED must not block/exclude: blocked=%d excluded=%d", row.ConsecutiveBlocked, row.Excluded)
	}
	if row.Status != "RATE_LIMITED" || row.ConsecutiveRateLimited != 3 || row.LastRateLimitedAt == "" {
		t.Fatalf("unexpected rate-limited row: %+v", row)
	}

	_, err = store.RecordProbeWithOpts(proxy, ProbeOutcome{
		Result:          "OK",
		ExitIP:          "50.7.21.90",
		CFLoc:           "SG",
		LatencyMS:       120,
		TargetLatencyMS: 160,
		ServiceStatus:   map[string]string{"gemini": "OK"},
	}, RecordProbeOptions{ConfirmBlockedCount: 2, RecoveryOKCount: 2})
	if err != nil {
		t.Fatalf("RecordProbeWithOpts OK: %v", err)
	}
	row, _ = store.GetNode("sg1.example.com:443")
	if row.Status != "OK" || row.ConsecutiveRateLimited != 0 || row.LastRateLimitedAt == "" {
		t.Fatalf("expected OK with cleared RL streak and preserved LastRateLimitedAt, got %+v", row)
	}
}

func TestTempErrorDemotionAndFastRecovery(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	proxy := common.Proxy{"name": "[AI专用] Flaky-1", "server": "flaky.example.com", "port": 443}
	opts := RecordProbeOptions{ConfirmBlockedCount: 2, RecoveryOKCount: 2, TempErrorDemoteCount: 3}

	for i := 0; i < 2; i++ {
		tr, err := store.RecordProbeWithOpts(proxy, ProbeOutcome{Result: "TEMP_ERROR", Reason: "network_error:Timeout"}, opts)
		if err != nil || tr.Action != "none" {
			t.Fatalf("attempt %d: got %+v err=%v", i+1, tr, err)
		}
	}

	tr3, err := store.RecordProbeWithOpts(proxy, ProbeOutcome{Result: "TEMP_ERROR", Reason: "network_error:Timeout"}, opts)
	if err != nil || tr3.Action != "exclude_candidate" || tr3.ExcludeKind != "TEMP_ERROR" {
		t.Fatalf("attempt 3: got %+v err=%v", tr3, err)
	}
	if err := store.SetExcludedWithReason("flaky.example.com:443", true, "TEMP_ERROR"); err != nil {
		t.Fatalf("SetExcludedWithReason: %v", err)
	}

	// Set last_probe_at to 90 minutes ago -> due for 1h tempErrorRecovery, not due for 6h geo recovery.
	past := common.NowUTC8().Add(-90 * time.Minute).Format(common.TimeLayout)
	if _, err := store.db.Exec(`UPDATE nodes SET last_probe_at = ? WHERE node_key = ?`, past, "flaky.example.com:443"); err != nil {
		t.Fatalf("update last_probe_at: %v", err)
	}
	due, err := store.ShouldProbeExcludedWithInterval("flaky.example.com:443", 6, 1)
	if err != nil || !due {
		t.Fatalf("expected TEMP_ERROR demoted node to be due after 90m (interval 1h): due=%v err=%v", due, err)
	}

	// Single OK restores a TEMP_ERROR-demoted node even when RecoveryOKCount=2.
	tr4, err := store.RecordProbeWithOpts(proxy, ProbeOutcome{Result: "OK", ExitIP: "8.8.4.4", CFLoc: "US", LatencyMS: 90}, opts)
	if err != nil || tr4.Action != "restored" {
		t.Fatalf("expected immediate restore on OK for TEMP_ERROR, got %+v err=%v", tr4, err)
	}
}

func TestGroupStateMetaAndLegacyMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	legacySchema := `
CREATE TABLE nodes (
    node_key TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    server TEXT NOT NULL,
    port INTEGER NOT NULL,
    ws_host TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'UNKNOWN',
    exit_ip TEXT NOT NULL DEFAULT '',
    cf_loc TEXT NOT NULL DEFAULT '',
    consecutive_blocked INTEGER NOT NULL DEFAULT 0,
    consecutive_ok INTEGER NOT NULL DEFAULT 0,
    last_probe_at TEXT NOT NULL DEFAULT '',
    last_blocked_at TEXT NOT NULL DEFAULT '',
    blocked_reason TEXT NOT NULL DEFAULT '',
    excluded INTEGER NOT NULL DEFAULT 0
);
INSERT INTO nodes (node_key, name, server, port, status, exit_ip, cf_loc) VALUES ('a.example:443', '[AI专用] A', 'a.example', 443, 'OK', '1.1.1.1', 'US');
`
	if _, err := rawDB.Exec(legacySchema); err != nil {
		t.Fatalf("init legacy schema: %v", err)
	}
	_ = rawDB.Close()

	store, err := NewStore(dbPath)
	if err != nil {
		t.Fatalf("NewStore on legacy db: %v", err)
	}
	defer store.Close()

	n, err := store.GetNode("a.example:443")
	if err != nil || n == nil || n.Status != "OK" {
		t.Fatalf("GetNode migrated row: %+v err=%v", n, err)
	}

	if err := store.UpdateNodeScoresAndPool([]NodeScoreUpdate{{NodeKey: "a.example:443", QualityScore: 142.5, InPool: 1}}); err != nil {
		t.Fatalf("UpdateNodeScoresAndPool: %v", err)
	}
	n, _ = store.GetNode("a.example:443")
	if n.QualityScore != 142.5 || n.InPool != 1 {
		t.Fatalf("unexpected score/pool after update: %+v", n)
	}

	gs := GroupState{
		TargetName:       "router-a",
		GroupName:        "AI",
		ActiveNode:       "[AI专用] A",
		ActiveFailStreak: 1,
		LastSwitchAt:     common.NowUTC8Str(),
		LastSwitchReason: "test",
	}
	if err := store.SaveGroupState(gs); err != nil {
		t.Fatalf("SaveGroupState: %v", err)
	}
	gotGS, err := store.GetGroupState("router-a", "AI")
	if err != nil || gotGS == nil || gotGS.ActiveNode != "[AI专用] A" || gotGS.ActiveFailStreak != 1 {
		t.Fatalf("GetGroupState: %+v err=%v", gotGS, err)
	}

	if err := store.SetMeta("last_discovery_at", "2026-12-01 20:00:00"); err != nil {
		t.Fatalf("SetMeta: %v", err)
	}
	val, err := store.GetMeta("last_discovery_at")
	if err != nil || val != "2026-12-01 20:00:00" {
		t.Fatalf("GetMeta: %q err=%v", val, err)
	}
	if n.LastSeenAt == "" {
		t.Fatal("expected legacy migration to backfill nodes.last_seen_at")
	}
}

func TestPruneProbeLogs(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	now := common.NowUTC8()
	oldTS := now.Add(-15 * 24 * time.Hour).Format(common.TimeLayout)
	recentTS := now.Add(-2 * 24 * time.Hour).Format(common.TimeLayout)
	boundaryTS := now.Add(-14 * 24 * time.Hour).Format(common.TimeLayout)

	inserts := []string{oldTS, oldTS, boundaryTS, recentTS, ""}
	for i, ts := range inserts {
		if _, err := store.db.Exec(
			`INSERT INTO probe_logs (ts, node_key, node_name, result) VALUES (?, ?, ?, 'OK')`,
			ts, "n.example:443", "N-"+string(rune('A'+i)),
		); err != nil {
			t.Fatalf("insert probe_log %d: %v", i, err)
		}
	}

	cutoff := now.Add(-14 * 24 * time.Hour).In(time.UTC) // verify timezone conversion to UTC+8
	deleted, err := store.PruneProbeLogs(cutoff)
	if err != nil {
		t.Fatalf("PruneProbeLogs: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("deleted = %d, want 2 (only rows strictly older than cutoff with non-empty ts)", deleted)
	}

	var remaining []string
	rows, err := store.db.Query(`SELECT ts FROM probe_logs ORDER BY id`)
	if err != nil {
		t.Fatalf("select probe_logs: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ts string
		if err := rows.Scan(&ts); err != nil {
			t.Fatalf("scan ts: %v", err)
		}
		remaining = append(remaining, ts)
	}
	if len(remaining) != 3 {
		t.Fatalf("remaining len = %d, want 3 (%v)", len(remaining), remaining)
	}
	if remaining[0] != boundaryTS || remaining[1] != recentTS || remaining[2] != "" {
		t.Fatalf("unexpected remaining timestamps: %v", remaining)
	}
}

func TestPruneStaleNodes(t *testing.T) {
	store, err := NewStore(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	defer store.Close()

	now := common.NowUTC8()
	oldTS := now.Add(-40 * 24 * time.Hour).Format(common.TimeLayout)
	recentTS := now.Add(-5 * 24 * time.Hour).Format(common.TimeLayout)

	seenProxy := common.Proxy{"name": "[AI专用] Seen", "server": "seen.example", "port": 443}
	if _, err := store.UpsertNodeMetadata(seenProxy); err != nil {
		t.Fatalf("UpsertNodeMetadata seen: %v", err)
	}
	// Simulate an excluded node still in the source list whose last_probe_at is old,
	// while last_seen_at stays fresh via UpsertNodeMetadata.
	if err := store.SetExcludedWithReason("seen.example:443", true, "BLOCKED_GEO"); err != nil {
		t.Fatalf("SetExcludedWithReason: %v", err)
	}
	if _, err := store.db.Exec(`UPDATE nodes SET last_probe_at = ? WHERE node_key = ?`, oldTS, "seen.example:443"); err != nil {
		t.Fatalf("set old last_probe_at: %v", err)
	}
	if _, err := store.UpsertNodeMetadata(seenProxy); err != nil {
		t.Fatalf("re-upsert seen proxy: %v", err)
	}

	// Vanished excluded node (last_seen_at old) should be pruned.
	if _, err := store.db.Exec(
		`INSERT INTO nodes (node_key, name, server, port, excluded, last_probe_at, last_seen_at) VALUES (?, ?, ?, ?, 1, ?, ?)`,
		"vanished.example:443", "[AI专用] Vanished", "vanished.example", 443, oldTS, oldTS,
	); err != nil {
		t.Fatalf("insert vanished node: %v", err)
	}

	// Recently vanished node should be kept.
	if _, err := store.db.Exec(
		`INSERT INTO nodes (node_key, name, server, port, last_seen_at) VALUES (?, ?, ?, ?, ?)`,
		"recent.example:443", "[AI专用] Recent", "recent.example", 443, recentTS,
	); err != nil {
		t.Fatalf("insert recent node: %v", err)
	}

	// Node with empty last_seen_at must never be pruned.
	if _, err := store.db.Exec(
		`INSERT INTO nodes (node_key, name, server, port, last_seen_at) VALUES (?, ?, ?, ?, '')`,
		"emptyts.example:443", "[AI专用] EmptyTS", "emptyts.example", 443,
	); err != nil {
		t.Fatalf("insert emptyts node: %v", err)
	}

	deleted, err := store.PruneStaleNodes(now.Add(-30 * 24 * time.Hour))
	if err != nil {
		t.Fatalf("PruneStaleNodes: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d, want 1", deleted)
	}

	for _, keptKey := range []string{"seen.example:443", "recent.example:443", "emptyts.example:443"} {
		row, err := store.GetNode(keptKey)
		if err != nil || row == nil {
			t.Fatalf("expected %s to remain, got row=%v err=%v", keptKey, row, err)
		}
	}
	if row, err := store.GetNode("vanished.example:443"); err != nil || row != nil {
		t.Fatalf("expected vanished.example:443 to be pruned, got row=%v err=%v", row, err)
	}
}
