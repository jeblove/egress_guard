// Package selector computes weighted quality scores and builds ranked standby pools.
package selector

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/state"
)

// ScoreBreakdown records the contribution of each scoring component for observability.
type ScoreBreakdown struct {
	BaseHealth        float64
	Latency           float64
	IPType            float64
	SameRegion        float64
	PreferredRegion   float64
	SharedIP          float64
	MultiplierPenalty float64
	RateLimitCooldown float64
	AvoidExitIP       float64
	Stability         float64
}

// Summary formats non-zero scoring factors into a compact human-readable string.
func (b ScoreBreakdown) Summary() string {
	var parts []string
	add := func(label string, v float64) {
		if math.Abs(v) >= 0.05 {
			parts = append(parts, fmt.Sprintf("%s=%+.0f", label, v))
		}
	}
	add("health", b.BaseHealth)
	add("lat", b.Latency)
	add("ip", b.IPType)
	add("same_loc", b.SameRegion)
	add("pref_loc", b.PreferredRegion)
	add("shared", b.SharedIP)
	add("mult", b.MultiplierPenalty)
	add("rl_cd", b.RateLimitCooldown)
	add("avoid_ip", b.AvoidExitIP)
	add("stab", b.Stability)
	return strings.Join(parts, ",")
}

var multiplierRegexp = regexp.MustCompile(`(?i)(?:^|[\s/|_-])(\d+(?:\.\d+)?)\s*(?:x|倍(?:率)?)(?:$|[\s/|_-])`)

func extractMultiplier(name string) (float64, bool) {
	m := multiplierRegexp.FindStringSubmatch(name)
	if len(m) < 2 {
		return 0, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

func isDownloadNode(name string) bool {
	return strings.Contains(name, "⏬") || strings.Contains(strings.ToLower(name), "download")
}

// ScoredNode pairs a NodeRow with its evaluated tier, score, and routing eligibility.
type ScoredNode struct {
	NodeKey            string
	Name               string
	Row                state.NodeRow
	Region             string
	IPType             string // residential | native | datacenter
	SharedIPCount      int
	EffectiveLatencyMS int
	Score              float64
	Tier               int // 1=OK+eligible, 2=OK+ineligible, 3=UNKNOWN, 4=RATE_LIMITED/HIGH_LATENCY/SUSPECT, 5=TEMP_ERROR, 6=BLOCKED/EXCLUDED
	Eligible           bool
	IneligibleReason   string
	Breakdown          ScoreBreakdown
}

// ScoreOptions parameterizes weighted ranking and hot-switch affinity.
type ScoreOptions struct {
	Profile                  config.ScoreProfileConfig
	BlockedRegions           map[string]struct{}
	ResidentialPattern       string
	NativePattern            string
	RateLimitCooldownMinutes int
	CurrentRegion            string
	CurrentNodeKey           string
	AvoidExitIPs             map[string]struct{}
	RateLimitedExitIPs       map[string]struct{}
	Now                      time.Time
}

// EffectiveIPType resolves the node's IP class, preferring verified ASN intelligence over name patterns.
func EffectiveIPType(row state.NodeRow, resRe, natRe *regexp.Regexp) string {
	switch strings.ToLower(strings.TrimSpace(row.IPType)) {
	case "datacenter":
		return "datacenter"
	case "residential":
		return "residential"
	}
	return common.ClassifyIPType(row.Name, resRe, natRe)
}

// RegionForRow resolves a node's region code, preferring observed cf_loc over name inference.
func RegionForRow(row state.NodeRow) string {
	if loc := strings.ToUpper(strings.TrimSpace(row.CFLoc)); loc != "" {
		return loc
	}
	return common.InferRegionFromName(row.Name)
}

func effectiveLatency(row state.NodeRow) int {
	if row.LatencyMS > 0 && row.TargetLatencyMS > 0 {
		return (row.LatencyMS + row.TargetLatencyMS) / 2
	}
	if row.LatencyMS > 0 {
		return row.LatencyMS
	}
	if row.TargetLatencyMS > 0 {
		return row.TargetLatencyMS
	}
	return 0
}

func compilePatternOrDefault(raw, def string) *regexp.Regexp {
	p := strings.TrimSpace(raw)
	if p == "" {
		p = def
	}
	if p == "" {
		return nil
	}
	re, err := regexp.Compile(p)
	if err != nil {
		reDef, _ := regexp.Compile(def)
		return reDef
	}
	return re
}

func checkRegionAllowed(row state.NodeRow, region string, blocked map[string]struct{}, profile config.ScoreProfileConfig) (bool, string) {
	cfLoc := strings.ToUpper(strings.TrimSpace(row.CFLoc))
	inferred := strings.ToUpper(strings.TrimSpace(region))

	checkCode := func(code string) (bool, string) {
		if code == "" {
			return true, ""
		}
		if _, isBlocked := blocked[code]; isBlocked {
			return false, "blocked_region:" + code
		}
		for _, ex := range profile.ExcludedRegions {
			if strings.EqualFold(strings.TrimSpace(ex), code) {
				return false, "profile_excluded_region:" + code
			}
		}
		return true, ""
	}

	if ok, reason := checkCode(cfLoc); !ok {
		return false, reason
	}
	if inferred != cfLoc {
		if ok, reason := checkCode(inferred); !ok {
			return false, reason
		}
	}

	if len(profile.AllowedRegions) > 0 {
		target := cfLoc
		if target == "" {
			target = inferred
		}
		if target == "" {
			return false, "region_not_allowed:"
		}
		allowed := false
		for _, a := range profile.AllowedRegions {
			if strings.EqualFold(strings.TrimSpace(a), target) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false, "region_not_allowed:" + target
		}
	}
	return true, ""
}

func checkEligibility(row state.NodeRow, region string, ipType string, blocked map[string]struct{}, profile config.ScoreProfileConfig) (bool, bool, string) {
	if regOK, regReason := checkRegionAllowed(row, region, blocked, profile); !regOK {
		return false, true, regReason
	}
	if row.Excluded != 0 || row.Status != "OK" {
		return false, false, "status:" + row.Status
	}
	if profile.RequireResidential && ipType != "residential" {
		return false, false, "require_residential"
	}
	if len(profile.RequiredServices) > 0 {
		svcMap := state.ParseServiceStatus(row.ServiceStatus)
		for _, reqSvc := range profile.RequiredServices {
			svc := strings.ToLower(strings.TrimSpace(reqSvc))
			if svc == "" {
				continue
			}
			if svcMap[svc] != "OK" {
				return false, false, "missing_service:" + svc
			}
		}
	}
	return true, false, ""
}

func assignTier(row state.NodeRow, eligible, regionDisallowed bool) int {
	if regionDisallowed || row.Excluded != 0 || row.Status == "BLOCKED_GEO" {
		return 6
	}
	switch row.Status {
	case "OK":
		if eligible {
			return 1
		}
		return 2
	case "", "UNKNOWN":
		return 3
	case "RATE_LIMITED", "HIGH_LATENCY", "SUSPECT":
		return 4
	case "TEMP_ERROR":
		return 5
	default:
		return 4
	}
}

func baseHealthScore(row state.NodeRow, regionDisallowed bool) float64 {
	if regionDisallowed || row.Excluded != 0 || row.Status == "BLOCKED_GEO" {
		return -1000
	}
	switch row.Status {
	case "OK":
		return 100
	case "", "UNKNOWN":
		return 0
	case "SUSPECT":
		return -100
	case "HIGH_LATENCY":
		return -150
	case "RATE_LIMITED":
		return -200
	case "TEMP_ERROR":
		return -500
	default:
		return -150
	}
}

// RankNodes scores and sorts nodes into deterministic standby tiers.
func RankNodes(rows []state.NodeRow, opts ScoreOptions) []ScoredNode {
	resRe := compilePatternOrDefault(opts.ResidentialPattern, config.DefaultResidentialPattern)
	natRe := compilePatternOrDefault(opts.NativePattern, config.DefaultNativePattern)

	now := opts.Now
	if now.IsZero() {
		now = common.NowUTC8()
	}
	cooldownMin := opts.RateLimitCooldownMinutes
	if cooldownMin <= 0 {
		cooldownMin = 60
	}
	softLat := opts.Profile.SoftLatencyMS
	if softLat <= 0 {
		softLat = 1000
	}
	blocked := opts.BlockedRegions
	if blocked == nil {
		blocked = config.DefaultBlockedRegionsSet()
	}

	// Count active nodes per exit IP to penalize crowded shared egress IPs.
	exitIPCounts := make(map[string]int)
	for _, r := range rows {
		if r.Excluded == 0 && r.Status != "BLOCKED_GEO" && r.ExitIP != "" {
			exitIPCounts[r.ExitIP]++
		}
	}

	scored := make([]ScoredNode, 0, len(rows))
	for _, r := range rows {
		region := RegionForRow(r)
		ipType := EffectiveIPType(r, resRe, natRe)
		eligible, regionDisallowed, ineligReason := checkEligibility(r, region, ipType, blocked, opts.Profile)
		tier := assignTier(r, eligible, regionDisallowed)
		effLat := effectiveLatency(r)
		sharedCount := 0
		if r.ExitIP != "" {
			sharedCount = exitIPCounts[r.ExitIP]
		}

		var bd ScoreBreakdown
		bd.BaseHealth = baseHealthScore(r, regionDisallowed)

		if !regionDisallowed && effLat > 0 && r.Status == "OK" {
			if effLat <= softLat {
				bd.Latency = 30.0 * (1.0 - float64(effLat)/float64(softLat))
			} else {
				over := float64(effLat-softLat) / 25.0
				if over > 60 {
					over = 60
				}
				bd.Latency = -over
			}
		}

		switch ipType {
		case "residential":
			bd.IPType = opts.Profile.ResidentialWeight
		case "native":
			bd.IPType = opts.Profile.NativeWeight
		}

		if opts.CurrentRegion != "" && strings.EqualFold(region, opts.CurrentRegion) {
			bd.SameRegion = opts.Profile.SameRegionWeight
		}
		if len(opts.Profile.PreferredRegions) > 0 && region != "" {
			if w, ok := opts.Profile.PreferredRegions[region]; ok {
				bd.PreferredRegion = w
			}
		}

		if sharedCount > 1 && opts.Profile.SharedIPPenalty > 0 {
			pen := float64(sharedCount-1) * opts.Profile.SharedIPPenalty
			maxPen := opts.Profile.MaxSharedIPPenalty
			if maxPen <= 0 {
				maxPen = 3 * opts.Profile.SharedIPPenalty
			}
			if pen > maxPen {
				pen = maxPen
			}
			bd.SharedIP = -pen
		}

		if opts.Profile.LowMultiplierPenalty > 0 {
			if isDownloadNode(r.Name) {
				bd.MultiplierPenalty = -1.5 * opts.Profile.LowMultiplierPenalty
			} else if mult, ok := extractMultiplier(r.Name); ok && mult < 1.0 {
				bd.MultiplierPenalty = -opts.Profile.LowMultiplierPenalty
			}
		}

		appliedRL := false
		if r.LastRateLimitedAt != "" {
			if rlTime, err := time.ParseInLocation(common.TimeLayout, r.LastRateLimitedAt, common.UTC8); err == nil {
				ageMin := now.Sub(rlTime).Minutes()
				if ageMin >= 0 && ageMin < float64(cooldownMin) {
					frac := 1.0 - ageMin/float64(cooldownMin)
					bd.RateLimitCooldown = -120.0 * frac
					appliedRL = true
				}
			}
		}
		if !appliedRL && r.ExitIP != "" && opts.RateLimitedExitIPs != nil {
			if _, ok := opts.RateLimitedExitIPs[r.ExitIP]; ok {
				bd.RateLimitCooldown = -60.0
			}
		}

		if r.ExitIP != "" && opts.AvoidExitIPs != nil {
			if _, ok := opts.AvoidExitIPs[r.ExitIP]; ok {
				bd.AvoidExitIP = -150.0
			}
		}

		if r.Status == "OK" && r.ConsecutiveOK > 0 {
			stab := float64(r.ConsecutiveOK)
			if stab > 10 {
				stab = 10
			}
			bd.Stability = stab
		}

		total := bd.BaseHealth + bd.Latency + bd.IPType + bd.SameRegion +
			bd.PreferredRegion + bd.SharedIP + bd.MultiplierPenalty +
			bd.RateLimitCooldown + bd.AvoidExitIP + bd.Stability

		scored = append(scored, ScoredNode{
			NodeKey:            r.NodeKey,
			Name:               r.Name,
			Row:                r,
			Region:             region,
			IPType:             ipType,
			SharedIPCount:      sharedCount,
			EffectiveLatencyMS: effLat,
			Score:              math.Round(total*100) / 100,
			Tier:               tier,
			Eligible:           eligible,
			IneligibleReason:   ineligReason,
			Breakdown:          bd,
		})
	}

	sort.SliceStable(scored, func(i, j int) bool {
		a, b := scored[i], scored[j]
		if a.Tier != b.Tier {
			return a.Tier < b.Tier
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		aLat, bLat := a.EffectiveLatencyMS, b.EffectiveLatencyMS
		if aLat <= 0 {
			aLat = math.MaxInt32
		}
		if bLat <= 0 {
			bLat = math.MaxInt32
		}
		if aLat != bLat {
			return aLat < bLat
		}
		return a.NodeKey < b.NodeKey
	})

	return scored
}

// PoolStickinessOptions parameterizes retention hysteresis when updating the discovery pool.
type PoolStickinessOptions struct {
	ExistingPoolKeys  map[string]struct{}
	ProtectedKeys     map[string]struct{} // e.g. currently active router nodes; always retained while Tier == 1
	ReplaceScoreDelta float64             // challenger outside pool must beat existing pool member by >= this delta
}

// SelectDiscoveryPool selects the top-K eligible healthy nodes from a ranked slice.
func SelectDiscoveryPool(scored []ScoredNode, poolSize int) []ScoredNode {
	return SelectDiscoveryPoolWithStickiness(scored, poolSize, PoolStickinessOptions{})
}

// SelectDiscoveryPoolWithStickiness selects the top-K eligible healthy nodes while protecting
// currently active nodes and applying replacement hysteresis to existing healthy pool members.
// Returned nodes preserve their original ranked order.
func SelectDiscoveryPoolWithStickiness(scored []ScoredNode, poolSize int, opts PoolStickinessOptions) []ScoredNode {
	if poolSize <= 0 {
		poolSize = 20
	}

	type tier1Entry struct {
		origIdx        int
		protected      bool
		retentionScore float64
	}
	var tier1 []tier1Entry
	for i, s := range scored {
		if s.Tier != 1 {
			continue
		}
		_, isProtected := opts.ProtectedKeys[s.NodeKey]
		retention := s.Score
		if opts.ReplaceScoreDelta > 0 {
			if _, inPool := opts.ExistingPoolKeys[s.NodeKey]; inPool {
				retention += opts.ReplaceScoreDelta
			}
		}
		tier1 = append(tier1, tier1Entry{
			origIdx:        i,
			protected:      isProtected,
			retentionScore: retention,
		})
	}

	if len(tier1) <= poolSize {
		pool := make([]ScoredNode, 0, len(tier1))
		for _, e := range tier1 {
			pool = append(pool, scored[e.origIdx])
		}
		return pool
	}

	// Fast path when no stickiness/protection applies.
	if len(opts.ProtectedKeys) == 0 && (opts.ReplaceScoreDelta <= 0 || len(opts.ExistingPoolKeys) == 0) {
		pool := make([]ScoredNode, 0, poolSize)
		for i := 0; i < poolSize; i++ {
			pool = append(pool, scored[tier1[i].origIdx])
		}
		return pool
	}

	rankedRetention := make([]tier1Entry, len(tier1))
	copy(rankedRetention, tier1)
	sort.SliceStable(rankedRetention, func(i, j int) bool {
		a, b := rankedRetention[i], rankedRetention[j]
		if a.protected != b.protected {
			return a.protected
		}
		if a.retentionScore != b.retentionScore {
			return a.retentionScore > b.retentionScore
		}
		return a.origIdx < b.origIdx
	})

	selected := make(map[int]bool, poolSize)
	for i := 0; i < poolSize; i++ {
		selected[rankedRetention[i].origIdx] = true
	}

	pool := make([]ScoredNode, 0, poolSize)
	for _, e := range tier1 {
		if selected[e.origIdx] {
			pool = append(pool, scored[e.origIdx])
		}
	}
	return pool
}

// BuildPoolUpdates converts scored nodes and pool membership keys into SQLite batch updates.
func BuildPoolUpdates(scored []ScoredNode, poolKeys map[string]struct{}) []state.NodeScoreUpdate {
	updates := make([]state.NodeScoreUpdate, 0, len(scored))
	for _, s := range scored {
		inPool := 0
		if _, ok := poolKeys[s.NodeKey]; ok {
			inPool = 1
		}
		updates = append(updates, state.NodeScoreUpdate{
			NodeKey:      s.NodeKey,
			QualityScore: s.Score,
			InPool:       inPool,
		})
	}
	return updates
}
