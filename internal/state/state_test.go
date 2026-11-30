package state

import (
	"path/filepath"
	"testing"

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
