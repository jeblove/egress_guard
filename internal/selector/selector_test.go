package selector

import (
	"testing"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/state"
)

func TestTierOrderingAndTempErrorSink(t *testing.T) {
	rows := []state.NodeRow{
		{NodeKey: "temp:443", Name: "[AI专用] Temp", Status: "TEMP_ERROR"},
		{NodeKey: "rl:443", Name: "[AI专用] RateLim", Status: "RATE_LIMITED", ExitIP: "5.5.5.5", CFLoc: "SG", LatencyMS: 80},
		{NodeKey: "unk:443", Name: "[AI专用] Unknown", Status: "UNKNOWN"},
		{NodeKey: "blk:443", Name: "[AI专用] Blocked", Status: "BLOCKED_GEO", Excluded: 1, ExitIP: "9.9.9.9", CFLoc: "HK"},
		{NodeKey: "ok:443", Name: "[AI专用] Healthy", Status: "OK", ExitIP: "8.8.8.8", CFLoc: "US", LatencyMS: 120},
	}

	profiles := config.DefaultProfiles()
	ranked := RankNodes(rows, ScoreOptions{Profile: profiles["balanced"]})
	wantOrder := []string{"ok:443", "unk:443", "rl:443", "temp:443", "blk:443"}
	for i, want := range wantOrder {
		if ranked[i].NodeKey != want {
			t.Fatalf("pos %d: got %s (tier=%d), want %s", i, ranked[i].NodeKey, ranked[i].Tier, want)
		}
	}
}

func TestProfileDifferencesOnUSResidentialFailover(t *testing.T) {
	profiles := config.DefaultProfiles()
	rows := []state.NodeRow{
		{
			NodeKey:         "jp-res:443",
			Name:            "[AI专用]🇯🇵JP01 住宅🏠",
			Status:          "OK",
			ExitIP:          "203.0.113.10",
			CFLoc:           "JP",
			LatencyMS:       140,
			TargetLatencyMS: 160,
		},
		{
			NodeKey:         "us-dc:443",
			Name:            "[AI专用]🇺🇸US-DC-1",
			Status:          "OK",
			ExitIP:          "198.51.100.20",
			CFLoc:           "US",
			LatencyMS:       130,
			TargetLatencyMS: 150,
		},
	}

	// Claude favors residential strongly over same-region datacenter.
	claudeRank := RankNodes(rows, ScoreOptions{Profile: profiles["claude"], CurrentRegion: "US"})
	if claudeRank[0].NodeKey != "jp-res:443" {
		t.Fatalf("claude top = %s, want jp-res:443", claudeRank[0].NodeKey)
	}

	// Gemini favors same-region affinity strongly.
	geminiRank := RankNodes(rows, ScoreOptions{Profile: profiles["gemini"], CurrentRegion: "US"})
	if geminiRank[0].NodeKey != "us-dc:443" {
		t.Fatalf("gemini top = %s, want us-dc:443", geminiRank[0].NodeKey)
	}

	// Balanced picks healthy JP residential when latency is good...
	balRank := RankNodes(rows, ScoreOptions{Profile: profiles["balanced"], CurrentRegion: "US"})
	if balRank[0].NodeKey != "jp-res:443" {
		t.Fatalf("balanced (good JP res) top = %s, want jp-res:443", balRank[0].NodeKey)
	}

	// ...but when remote residential degrades badly, fast US datacenter overtakes it.
	rowsDegraded := []state.NodeRow{
		{
			NodeKey:         "jp-res:443",
			Name:            "[AI专用]🇯🇵JP01 住宅🏠",
			Status:          "OK",
			ExitIP:          "203.0.113.10",
			CFLoc:           "JP",
			LatencyMS:       1600,
			TargetLatencyMS: 1800,
		},
		rows[1],
	}
	balDegraded := RankNodes(rowsDegraded, ScoreOptions{Profile: profiles["balanced"], CurrentRegion: "US"})
	if balDegraded[0].NodeKey != "us-dc:443" {
		t.Fatalf("balanced (degraded JP res) top = %s, want us-dc:443", balDegraded[0].NodeKey)
	}
}

func TestStrictConstraintsSharedIPAndRateLimitCooldown(t *testing.T) {
	now := common.NowUTC8()
	recentRL := now.Add(-10 * time.Minute).Format(common.TimeLayout)

	rows := []state.NodeRow{
		{NodeKey: "us-dc:443", Name: "[AI专用]🇺🇸US-DC", Status: "OK", ExitIP: "1.1.1.1", CFLoc: "US", LatencyMS: 80, ServiceStatus: `{"claude":"OK"}`},
		{NodeKey: "sg-1:443", Name: "[AI专用] SG-1 🏠", Status: "OK", ExitIP: "50.7.21.90", CFLoc: "SG", LatencyMS: 90, ServiceStatus: `{"claude":"OK"}`},
		{NodeKey: "sg-2:443", Name: "[AI专用] SG-2 🏠", Status: "OK", ExitIP: "50.7.21.90", CFLoc: "SG", LatencyMS: 90, LastRateLimitedAt: recentRL, ServiceStatus: `{"claude":"OK"}`},
		{NodeKey: "tw-1:443", Name: "[AI专用] TW-1 🏠", Status: "OK", ExitIP: "61.224.1.1", CFLoc: "TW", LatencyMS: 100, ServiceStatus: `{"claude":"OK"}`},
	}

	strictProfile := config.DefaultProfiles()["claude"]
	strictProfile.RequireResidential = true
	strictProfile.RequiredServices = []string{"claude"}

	ranked := RankNodes(rows, ScoreOptions{
		Profile:            strictProfile,
		RateLimitCooldownMinutes: 60,
		RateLimitedExitIPs: map[string]struct{}{"50.7.21.90": {}},
		Now:                now,
	})

	// tw-1 (dedicated IP, residential, claude OK) must outrank sg-1 (shared + sibling rate-limited IP) and sg-2 (cooldown),
	// while us-dc (datacenter) drops to Tier 2 (ineligible).
	if ranked[0].NodeKey != "tw-1:443" {
		t.Fatalf("expected tw-1:443 on top, got %s (scores: %+v)", ranked[0].NodeKey, ranked)
	}
	var dcNode ScoredNode
	for _, s := range ranked {
		if s.NodeKey == "us-dc:443" {
			dcNode = s
		}
	}
	if dcNode.Eligible || dcNode.Tier != 2 || dcNode.IneligibleReason != "require_residential" {
		t.Fatalf("expected us-dc ineligible Tier 2, got %+v", dcNode)
	}

	pool := SelectDiscoveryPool(ranked, 2)
	if len(pool) != 2 {
		t.Fatalf("SelectDiscoveryPool len = %d, want 2", len(pool))
	}
}

func TestHardRegionBlockAndProfileAllowExclude(t *testing.T) {
	rows := []state.NodeRow{
		{NodeKey: "cn-ok:443", Name: "[AI专用] 🇨🇳 上海 01", Status: "OK", ExitIP: "114.114.114.114", CFLoc: "CN", LatencyMS: 20},
		{NodeKey: "cn-name:443", Name: "[AI专用] 🇨🇳 北京直连", Status: "OK", LatencyMS: 25},
		{NodeKey: "hk-ok:443", Name: "[AI专用] 🇭🇰 HK-01", Status: "OK", ExitIP: "1.2.3.4", CFLoc: "HK", LatencyMS: 30},
		{NodeKey: "tw-ok:443", Name: "[AI专用] 🇨🇳TW01 / Hinet🏠", Status: "OK", ExitIP: "61.224.1.1", CFLoc: "TW", LatencyMS: 60},
		{NodeKey: "us-ok:443", Name: "[AI专用] 🇺🇸US-01", Status: "OK", ExitIP: "8.8.8.8", CFLoc: "US", LatencyMS: 120},
	}

	// 1. Default BlockedRegions blocks CN and HK even if Status==OK, while keeping TW and US!
	rankedDefault := RankNodes(rows, ScoreOptions{Profile: config.DefaultProfiles()["balanced"]})
	pool := SelectDiscoveryPool(rankedDefault, 10)
	if len(pool) != 2 || pool[0].NodeKey != "tw-ok:443" || pool[1].NodeKey != "us-ok:443" {
		t.Fatalf("expected only TW and US in pool, got %+v", pool)
	}
	for _, s := range rankedDefault {
		if s.NodeKey == "cn-ok:443" || s.NodeKey == "cn-name:443" || s.NodeKey == "hk-ok:443" {
			if s.Tier != 6 || s.Eligible || s.Score > -900 {
				t.Fatalf("expected blocked region node %s sunk to Tier 6 & ineligible, got %+v", s.NodeKey, s)
			}
		}
	}

	// 2. Profile excluded_regions & allowed_regions whitelist
	prof := config.DefaultProfiles()["balanced"]
	prof.AllowedRegions = []string{"US"}
	rankedAllowed := RankNodes(rows, ScoreOptions{Profile: prof})
	poolAllowed := SelectDiscoveryPool(rankedAllowed, 10)
	if len(poolAllowed) != 1 || poolAllowed[0].NodeKey != "us-ok:443" {
		t.Fatalf("expected only US with allowed_regions=[US], got %+v", poolAllowed)
	}

	profEx := config.DefaultProfiles()["balanced"]
	profEx.ExcludedRegions = []string{"TW"}
	rankedEx := RankNodes(rows, ScoreOptions{Profile: profEx})
	poolEx := SelectDiscoveryPool(rankedEx, 10)
	if len(poolEx) != 1 || poolEx[0].NodeKey != "us-ok:443" {
		t.Fatalf("expected TW excluded via profile.excluded_regions, got %+v", poolEx)
	}
}

func TestLowMultiplierAndDownloadPenalty(t *testing.T) {
	rows := []state.NodeRow{
		{NodeKey: "tw-low:443", Name: "[AI专用]🇨🇳TW01 / 0.5x / Hinet🏠", Status: "OK", ExitIP: "1.1.1.1", CFLoc: "TW", LatencyMS: 200},
		{NodeKey: "tw-norm:443", Name: "[AI专用]🇨🇳TW02 / 1.5x / Hinet🏠", Status: "OK", ExitIP: "1.1.1.2", CFLoc: "TW", LatencyMS: 200},
		{NodeKey: "us-dl:443", Name: "[AI专用]🇺🇸US15 / 0.01x / ⏬", Status: "OK", ExitIP: "2.2.2.2", CFLoc: "US", LatencyMS: 200},
		{NodeKey: "us-norm:443", Name: "[AI专用]🇺🇸US08 / 1.5x🌟", Status: "OK", ExitIP: "3.3.3.3", CFLoc: "US", LatencyMS: 200},
	}

	prof := config.DefaultProfiles()["balanced"]
	ranked := RankNodes(rows, ScoreOptions{Profile: prof})
	if len(ranked) != 4 {
		t.Fatalf("expected 4 ranked nodes, got %d", len(ranked))
	}
	if ranked[0].NodeKey != "tw-norm:443" {
		t.Fatalf("expected 1.5x residential node first, got %s (%v)", ranked[0].NodeKey, ranked[0].Breakdown.Summary())
	}
	if ranked[1].NodeKey != "tw-low:443" || ranked[1].Breakdown.MultiplierPenalty != -12 {
		t.Fatalf("expected 0.5x node penalized -12, got %s mult=%v", ranked[1].NodeKey, ranked[1].Breakdown.MultiplierPenalty)
	}
	if ranked[3].NodeKey != "us-dl:443" || ranked[3].Breakdown.MultiplierPenalty != -18 {
		t.Fatalf("expected download node penalized -18, got %s mult=%v", ranked[3].NodeKey, ranked[3].Breakdown.MultiplierPenalty)
	}
}

func TestEffectiveIPTypeOverridesSpoofedName(t *testing.T) {
	rows := []state.NodeRow{
		{NodeKey: "spoof:443", Name: "[AI专用]🇺🇸US-家宽🏠", Status: "OK", ExitIP: "159.89.1.10", CFLoc: "US", LatencyMS: 80, IPType: "datacenter", ServiceStatus: `{"claude":"OK"}`},
		{NodeKey: "real-res:443", Name: "[AI专用]🇺🇸US-Node-01", Status: "OK", ExitIP: "99.10.20.30", CFLoc: "US", LatencyMS: 120, IPType: "residential", ServiceStatus: `{"claude":"OK"}`},
	}

	prof := config.DefaultProfiles()["claude"]
	prof.RequireResidential = true
	prof.RequiredServices = []string{"claude"}

	ranked := RankNodes(rows, ScoreOptions{Profile: prof})
	if len(ranked) != 2 {
		t.Fatalf("expected 2 ranked nodes, got %d", len(ranked))
	}
	if ranked[0].NodeKey != "real-res:443" || !ranked[0].Eligible || ranked[0].IPType != "residential" {
		t.Fatalf("expected ASN-verified residential node first and eligible, got %+v", ranked[0])
	}
	if ranked[1].NodeKey != "spoof:443" || ranked[1].Eligible || ranked[1].IneligibleReason != "require_residential" || ranked[1].IPType != "datacenter" {
		t.Fatalf("expected spoofed residential name to be overridden as datacenter and rejected, got %+v", ranked[1])
	}
}

func TestSelectDiscoveryPoolWithStickiness(t *testing.T) {
	ranked := []ScoredNode{
		{NodeKey: "challenger-small", Tier: 1, Score: 130, EffectiveLatencyMS: 100},
		{NodeKey: "challenger-big", Tier: 1, Score: 150, EffectiveLatencyMS: 90},
		{NodeKey: "existing-pool", Tier: 1, Score: 120, EffectiveLatencyMS: 120},
		{NodeKey: "active-node", Tier: 1, Score: 105, EffectiveLatencyMS: 200},
	}

	// Case 1: challenger-small (130) cannot displace existing-pool (120 + 15 = 135); active-node (105) is protected.
	subRanked := []ScoredNode{ranked[0], ranked[2], ranked[3]}
	pool1 := SelectDiscoveryPoolWithStickiness(subRanked, 2, PoolStickinessOptions{
		ExistingPoolKeys:  map[string]struct{}{"existing-pool": {}},
		ProtectedKeys:     map[string]struct{}{"active-node": {}},
		ReplaceScoreDelta: 15,
	})
	if len(pool1) != 2 || pool1[0].NodeKey != "existing-pool" || pool1[1].NodeKey != "active-node" {
		t.Fatalf("expected existing-pool and active-node retained in ranked order, got %+v", pool1)
	}

	// Case 2: challenger-big (150) beats existing-pool (120 + 15 = 135) -> replaces existing-pool; active-node still protected.
	pool2 := SelectDiscoveryPoolWithStickiness(ranked, 2, PoolStickinessOptions{
		ExistingPoolKeys:  map[string]struct{}{"existing-pool": {}},
		ProtectedKeys:     map[string]struct{}{"active-node": {}},
		ReplaceScoreDelta: 15,
	})
	if len(pool2) != 2 || pool2[0].NodeKey != "challenger-big" || pool2[1].NodeKey != "active-node" {
		t.Fatalf("expected challenger-big and active-node in ranked order, got %+v", pool2)
	}
}
