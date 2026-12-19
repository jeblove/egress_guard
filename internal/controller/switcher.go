package controller

import (
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/jeblove/egress_guard/internal/common"
	"github.com/jeblove/egress_guard/internal/config"
	"github.com/jeblove/egress_guard/internal/selector"
	"github.com/jeblove/egress_guard/internal/state"
)

var aiTagStripRe = regexp.MustCompile(`(?i)\s*(\[?\s*AI专用\s*\]?|\[?\s*AI风控排除\s*\]?)\s*`)

// StandbyCandidate summarizes a healthy ranked candidate available inside the router group.
type StandbyCandidate struct {
	RouterName string
	NodeKey    string
	Region     string
	IPType     string
	Score      float64
	LatencyMS  int
	ExitIP     string
}

// SwitchResult describes the decision and side effects of EvaluateGroup.
type SwitchResult struct {
	TargetName        string
	GroupName         string
	Action            string // KEEP | SWITCH | WOULD_SWITCH | FAIL_CLOSED | WOULD_FAIL_CLOSED | FAIL_CLOSED_ERROR | NO_CANDIDATE
	PreviousNode      string
	DirectChild       string
	TargetNode        string
	PreviousNodeRow   *state.NodeRow
	TargetNodeRow     *state.NodeRow
	TargetScored      *selector.ScoredNode
	Reason            string
	ClosedConnections int
	StandbyList       []StandbyCandidate
	AuditWarnings     []string
	IsAlert           bool
}

// EvaluateGroupParams bundles inputs required by EvaluateGroup.
type EvaluateGroupParams struct {
	Target             config.ControllerTargetConfig
	Group              config.ControllerGroupConfig
	Cfg                *config.Config
	Client             Client
	Store              *state.Store
	Rows               []state.NodeRow
	RateLimitedExitIPs map[string]struct{}
	DryRun             bool
	Now                time.Time
	ReprobeFn          func(nodeKey string) (state.NodeRow, error)
}

func stripNodeTags(name, poolTag string) string {
	out := aiTagStripRe.ReplaceAllString(name, " ")
	if trimmedTag := strings.TrimSpace(poolTag); trimmedTag != "" {
		re := regexp.MustCompile(`(?i)\s*` + regexp.QuoteMeta(trimmedTag) + `\s*`)
		out = re.ReplaceAllString(out, " ")
	}
	return strings.TrimSpace(strings.Join(strings.Fields(out), " "))
}

type nodeLookup struct {
	byKey      map[string]state.NodeRow
	byExact    map[string]string // proxy name -> node_key
	byStripped map[string]string // unique stripped name -> node_key
	ambiguous  map[string]bool
}

func buildNodeLookup(rows []state.NodeRow, poolTag string) *nodeLookup {
	l := &nodeLookup{
		byKey:      make(map[string]state.NodeRow, len(rows)),
		byExact:    make(map[string]string, len(rows)),
		byStripped: make(map[string]string, len(rows)),
		ambiguous:  make(map[string]bool),
	}
	for _, r := range rows {
		l.byKey[r.NodeKey] = r
		if r.Name != "" {
			l.byExact[r.Name] = r.NodeKey
			stripped := stripNodeTags(r.Name, poolTag)
			if stripped != "" {
				if prev, exists := l.byStripped[stripped]; exists && prev != r.NodeKey {
					l.ambiguous[stripped] = true
					delete(l.byStripped, stripped)
				} else if !l.ambiguous[stripped] {
					l.byStripped[stripped] = r.NodeKey
				}
			}
		}
	}
	return l
}

func (l *nodeLookup) findByName(name, poolTag string) (state.NodeRow, bool) {
	if key, ok := l.byExact[name]; ok {
		row, exists := l.byKey[key]
		return row, exists
	}
	stripped := stripNodeTags(name, poolTag)
	if stripped != "" && !l.ambiguous[stripped] {
		if key, ok := l.byStripped[stripped]; ok {
			row, exists := l.byKey[key]
			return row, exists
		}
	}
	return state.NodeRow{}, false
}

func (l *nodeLookup) matchRouterName(row state.NodeRow, routerAllSet map[string]struct{}, poolTag string) (string, bool) {
	if _, ok := routerAllSet[row.Name]; ok {
		return row.Name, true
	}
	wantStripped := stripNodeTags(row.Name, poolTag)
	if wantStripped == "" || l.ambiguous[wantStripped] {
		return "", false
	}
	for rName := range routerAllSet {
		if stripNodeTags(rName, poolTag) == wantStripped {
			return rName, true
		}
	}
	return "", false
}

func isRejectName(name, configuredReject string) bool {
	if name == "" {
		return false
	}
	if strings.EqualFold(name, "REJECT") || strings.EqualFold(name, "REJECT-DROP") {
		return true
	}
	return configuredReject != "" && strings.EqualFold(name, configuredReject)
}

func pickRejectProxy(all []string, preferred string) string {
	candidates := []string{preferred, "REJECT-DROP", "REJECT"}
	for _, want := range candidates {
		if want == "" {
			continue
		}
		for _, member := range all {
			if strings.EqualFold(member, want) {
				return member
			}
		}
	}
	return ""
}

func resolveEffectiveNow(client Client, group config.ControllerGroupConfig, groupInfo *ProxyInfo, lookup *nodeLookup, poolTag string) (directChild string, effectiveNow string, nestedIgnore bool) {
	directChild = groupInfo.Now
	effectiveNow = directChild
	visited := map[string]bool{group.Name: true}

	for hop := 0; hop < 3; hop++ {
		if effectiveNow == "" || strings.EqualFold(effectiveNow, "DIRECT") || isRejectName(effectiveNow, group.FailClosed.EffectiveRejectProxy()) {
			return directChild, effectiveNow, false
		}
		if _, managed := lookup.findByName(effectiveNow, poolTag); managed {
			return directChild, effectiveNow, false
		}
		if visited[effectiveNow] {
			return directChild, effectiveNow, false
		}
		visited[effectiveNow] = true

		sub, err := client.GetProxy(effectiveNow)
		if err != nil || sub == nil || len(sub.All) == 0 || sub.Now == "" {
			return directChild, effectiveNow, false
		}
		if group.EffectiveNestedGroupMode() == "ignore" {
			return directChild, effectiveNow, true
		}
		effectiveNow = sub.Now
	}
	return directChild, effectiveNow, false
}

func assessHealth(row state.NodeRow, hasRow bool, scored *selector.ScoredNode, group config.ControllerGroupConfig) (healthy bool, severity string, reason string) {
	if !hasRow {
		return true, "", "untracked"
	}
	if row.Excluded != 0 || row.Status == "BLOCKED_GEO" {
		return false, "hard", "blocked:" + row.Status
	}
	if row.Status == "RATE_LIMITED" {
		r := row.RateLimitReason
		if r == "" {
			r = "rate_limited"
		}
		return false, "rate_limit", r
	}
	if row.Status == "TEMP_ERROR" {
		return false, "soft", "temp_error"
	}
	if row.Status == "HIGH_LATENCY" {
		return false, "soft", "high_latency"
	}
	if row.Status == "SUSPECT" {
		return false, "soft", "suspect:" + row.BlockedReason
	}
	if row.Status != "OK" {
		return true, "", "status:" + row.Status
	}
	if scored != nil && !scored.Eligible {
		if strings.HasPrefix(scored.IneligibleReason, "blocked_region:") || strings.HasPrefix(scored.IneligibleReason, "profile_excluded_region:") {
			return false, "hard", scored.IneligibleReason
		}
		return false, "soft", "ineligible:" + scored.IneligibleReason
	}
	lat := row.LatencyMS
	if scored != nil && scored.EffectiveLatencyMS > 0 {
		lat = scored.EffectiveLatencyMS
	}
	threshold := group.EffectiveSwitchLatencyThresholdMS()
	if threshold > 0 && lat > threshold {
		return false, "soft", fmt.Sprintf("latency:%dms>%dms", lat, threshold)
	}
	return true, "", "healthy"
}

func isProbeStale(row state.NodeRow, now time.Time, maxAgeSec int) bool {
	if maxAgeSec <= 0 {
		return false
	}
	if row.LastProbeAt == "" {
		return true
	}
	t, err := time.ParseInLocation(common.TimeLayout, row.LastProbeAt, common.UTC8)
	if err != nil {
		return true
	}
	return now.Sub(t) > time.Duration(maxAgeSec)*time.Second
}

func chainsContain(chains []string, name string) bool {
	for _, c := range chains {
		if c == name {
			return true
		}
	}
	return false
}

func countGroupConnections(client Client, groupName string) (int, error) {
	conns, err := client.GetConnections()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, conn := range conns {
		if chainsContain(conn.Chains, groupName) {
			count++
		}
	}
	return count, nil
}

func isCriticalAIDomainPayload(payload string) bool {
	p := strings.ToLower(strings.TrimSpace(payload))
	for _, kw := range []string{
		"claude.ai", "claude.com", "claudeusercontent.com", "clau.de",
		"claudemcpclient.com", "claudemcpcontent.com",
		"anthropic.com", "anthropic",
		"openai.com", "chatgpt.com",
		"gemini.google.com", "jetski-webchannel.googleapis.com",
	} {
		if p == kw || strings.HasSuffix(p, "."+kw) {
			return true
		}
	}
	return false
}

func auditGroupRules(client Client, groupName, profileName string) []string {
	rules, err := client.GetRules()
	if err != nil || len(rules) == 0 {
		return nil
	}
	var warnings []string
	hasGroupRules := false
	hasClaudeRule := false
	hasUDP443Reject := false
	for _, r := range rules {
		if strings.EqualFold(r.Proxy, "REJECT") {
			low := strings.ToLower(r.Payload)
			if strings.Contains(low, "udp") && strings.Contains(low, "443") {
				hasUDP443Reject = true
			}
		}
		if r.Proxy == groupName {
			hasGroupRules = true
			low := strings.ToLower(r.Payload)
			if strings.Contains(low, "anthropic") || strings.Contains(low, "claude") {
				hasClaudeRule = true
			}
			continue
		}
		if strings.EqualFold(r.Proxy, "DIRECT") && !hasGroupRules && isCriticalAIDomainPayload(r.Payload) {
			warnings = append(warnings, fmt.Sprintf("rule leak risk on %q: %s %s -> DIRECT precedes group rules", groupName, r.Type, r.Payload))
		}
	}
	if hasGroupRules && !hasClaudeRule {
		warnings = append(warnings, fmt.Sprintf("no claude/anthropic rule targeting %q detected", groupName))
	}
	if strings.EqualFold(strings.TrimSpace(profileName), "claude") && !hasUDP443Reject {
		warnings = append(warnings, fmt.Sprintf("no UDP/443 QUIC REJECT rule detected for claude group %q (PC browsers may leak via HTTP/3)", groupName))
	}
	return warnings
}

func closeGroupConnections(client Client, groupName, directChild, effectiveNow string) int {
	conns, err := client.GetConnections()
	if err != nil {
		log.Printf("[WARNING] Failed to fetch Mihomo connections for %s: %v", groupName, err)
		return 0
	}
	closed := 0
	for _, conn := range conns {
		if !chainsContain(conn.Chains, groupName) {
			continue
		}
		matchesNode := (directChild != "" && chainsContain(conn.Chains, directChild)) ||
			(effectiveNow != "" && chainsContain(conn.Chains, effectiveNow))
		if !matchesNode {
			continue
		}
		if err := client.CloseConnection(conn.ID); err != nil {
			log.Printf("[WARNING] Failed to close connection %s on %s: %v", conn.ID, groupName, err)
			continue
		}
		closed++
	}
	return closed
}

// EvaluateGroup inspects one Mihomo policy group and performs hysteresis hot-switching or fail-closed protection.
func EvaluateGroup(params EvaluateGroupParams) (SwitchResult, error) {
	now := params.Now
	if now.IsZero() {
		now = common.NowUTC8()
	}
	nowStr := now.Format(common.TimeLayout)

	res := SwitchResult{
		TargetName: params.Target.Name,
		GroupName:  params.Group.Name,
		Action:     "KEEP",
	}

	groupInfo, err := params.Client.GetProxy(params.Group.Name)
	if err != nil {
		return res, err
	}

	poolTag := ""
	if params.Cfg != nil {
		poolTag = params.Cfg.Discovery.PoolTag
	}

	rejectTarget := pickRejectProxy(groupInfo.All, params.Group.FailClosed.EffectiveRejectProxy())
	if params.Group.FailClosed.IsEnabled() {
		wantReject := params.Group.FailClosed.EffectiveRejectProxy()
		if rejectTarget == "" {
			res.AuditWarnings = append(res.AuditWarnings, fmt.Sprintf("fail_closed enabled on %q but neither %s nor REJECT found in group.all", params.Group.Name, wantReject))
		} else if !strings.EqualFold(rejectTarget, wantReject) {
			res.AuditWarnings = append(res.AuditWarnings, fmt.Sprintf("fail_closed %s missing on %q; will fallback to %s", wantReject, params.Group.Name, rejectTarget))
		}
		if params.Group.FailClosed.IsForbidDirect() {
			for _, m := range groupInfo.All {
				if strings.EqualFold(m, "DIRECT") {
					res.AuditWarnings = append(res.AuditWarnings, fmt.Sprintf("DIRECT found in fail_closed group %q; consider removing DIRECT from router config", params.Group.Name))
					break
				}
			}
		}
	}

	if params.Group.AuditRulesEnabled() {
		res.AuditWarnings = append(res.AuditWarnings, auditGroupRules(params.Client, params.Group.Name, params.Group.Profile)...)
		if strings.EqualFold(strings.TrimSpace(params.Group.Profile), "claude") {
			if !params.Group.FailClosed.IsEnabled() {
				res.AuditWarnings = append(res.AuditWarnings, fmt.Sprintf("claude profile group %q has fail_closed disabled (risk of IP leak on node exhaustion)", params.Group.Name))
			}
			if params.Group.UpgradeOnIdle {
				res.AuditWarnings = append(res.AuditWarnings, fmt.Sprintf("claude profile group %q has upgrade_on_idle enabled (may rotate exit IP during idle windows)", params.Group.Name))
			}
			if params.Cfg != nil && !params.Cfg.CheckClaudeEnabled() {
				res.AuditWarnings = append(res.AuditWarnings, fmt.Sprintf("claude profile group %q is active while probe.services.claude is disabled", params.Group.Name))
			}
		}
	}

	lookup := buildNodeLookup(params.Rows, poolTag)
	directChild, effectiveNow, nestedIgnore := resolveEffectiveNow(params.Client, params.Group, groupInfo, lookup, poolTag)
	res.DirectChild = directChild
	res.PreviousNode = effectiveNow
	res.TargetNode = effectiveNow

	if nestedIgnore {
		res.Reason = "nested_group_ignored:" + directChild
		return res, nil
	}

	isDirectViolation := params.Group.FailClosed.IsEnabled() && params.Group.FailClosed.IsForbidDirect() && strings.EqualFold(effectiveNow, "DIRECT")
	isRejectNow := isRejectName(effectiveNow, params.Group.FailClosed.EffectiveRejectProxy())

	currentRow, hasCurrentRow := lookup.findByName(effectiveNow, poolTag)
	if hasCurrentRow {
		rowCopy := currentRow
		res.PreviousNodeRow = &rowCopy
	}

	// Respect manual selection of non-managed proxies unless forbid_direct or fail_closed applies.
	if !isDirectViolation && !isRejectNow && !hasCurrentRow && params.Group.OnlyManagedNodes() {
		res.Reason = "unmanaged_manual_selection:" + effectiveNow
		return res, nil
	}

	routerAllSet := make(map[string]struct{}, len(groupInfo.All))
	for _, m := range groupInfo.All {
		routerAllSet[m] = struct{}{}
	}

	profile := config.DefaultProfiles()["balanced"]
	resPattern := config.DefaultResidentialPattern
	natPattern := config.DefaultNativePattern
	rlCooldownMin := 60
	blockedRegions := config.DefaultBlockedRegionsSet()
	if params.Cfg != nil {
		profile = params.Cfg.ResolveProfile(params.Group.Profile)
		blockedRegions = params.Cfg.EffectiveBlockedRegions()
		if params.Cfg.Ranking.ResidentialPattern != "" {
			resPattern = params.Cfg.Ranking.ResidentialPattern
		}
		if params.Cfg.Ranking.NativePattern != "" {
			natPattern = params.Cfg.Ranking.NativePattern
		}
		if params.Cfg.Probe.RateLimitCooldownMinutes > 0 {
			rlCooldownMin = params.Cfg.Probe.RateLimitCooldownMinutes
		}
	}

	rankWithCurrent := func(curRow state.NodeRow, hasCur bool, curHealthy bool) []selector.ScoredNode {
		allRows := make([]state.NodeRow, 0, len(lookup.byKey))
		for _, r := range lookup.byKey {
			allRows = append(allRows, r)
		}
		avoidIPs := make(map[string]struct{})
		if hasCur && !curHealthy && curRow.ExitIP != "" {
			avoidIPs[curRow.ExitIP] = struct{}{}
		}
		curRegion := ""
		curKey := ""
		if hasCur {
			curRegion = selector.RegionForRow(curRow)
			curKey = curRow.NodeKey
		}
		return selector.RankNodes(allRows, selector.ScoreOptions{
			Profile:                  profile,
			BlockedRegions:           blockedRegions,
			ResidentialPattern:       resPattern,
			NativePattern:            natPattern,
			RateLimitCooldownMinutes: rlCooldownMin,
			CurrentRegion:            curRegion,
			CurrentNodeKey:           curKey,
			AvoidExitIPs:             avoidIPs,
			RateLimitedExitIPs:       params.RateLimitedExitIPs,
			Now:                      now,
		})
	}

	findScored := func(ranked []selector.ScoredNode, key string) *selector.ScoredNode {
		for i := range ranked {
			if ranked[i].NodeKey == key {
				return &ranked[i]
			}
		}
		return nil
	}

	buildStandbyList := func(ranked []selector.ScoredNode, excludeNameA, excludeNameB string) []StandbyCandidate {
		out := make([]StandbyCandidate, 0, 5)
		for _, s := range ranked {
			if s.Tier != 1 {
				continue
			}
			rName, ok := lookup.matchRouterName(s.Row, routerAllSet, poolTag)
			if !ok || rName == excludeNameA || rName == excludeNameB {
				continue
			}
			out = append(out, StandbyCandidate{
				RouterName: rName,
				NodeKey:    s.NodeKey,
				Region:     s.Region,
				IPType:     s.IPType,
				Score:      s.Score,
				LatencyMS:  s.EffectiveLatencyMS,
				ExitIP:     s.Row.ExitIP,
			})
		}
		return out
	}

	// Rank once to evaluate current node eligibility and compute standby list.
	ranked := rankWithCurrent(currentRow, hasCurrentRow, true)
	var currentScored *selector.ScoredNode
	if hasCurrentRow {
		currentScored = findScored(ranked, currentRow.NodeKey)
	}

	healthy, severity, reason := assessHealth(currentRow, hasCurrentRow, currentScored, params.Group)
	if isDirectViolation {
		healthy = false
		severity = "hard"
		reason = "forbid_direct_violation"
	} else if isRejectNow {
		healthy = false
		severity = "fail_closed"
		reason = "currently_fail_closed"
	}

	if !healthy {
		ranked = rankWithCurrent(currentRow, hasCurrentRow, false)
	}

	standby := buildStandbyList(ranked, effectiveNow, directChild)
	if len(standby) > 3 {
		res.StandbyList = standby[:3]
	} else {
		res.StandbyList = standby
	}

	var gs *state.GroupState
	if params.Store != nil {
		gs, err = params.Store.GetGroupState(params.Target.Name, params.Group.Name)
		if err != nil {
			return res, err
		}
	}
	saveState := func(next state.GroupState) error {
		if params.DryRun || params.Store == nil {
			return nil
		}
		next.TargetName = params.Target.Name
		next.GroupName = params.Group.Name
		next.UpdatedAt = nowStr
		return params.Store.SaveGroupState(next)
	}

	// Node display names drift between [AI专用] and [AI风控排除] when Sub-Store renames excluded
	// proxies. Compare the tracked node, not the raw string, so our own switch is not mistaken for
	// a manual one.
	sameTrackedNode := func() bool {
		if gs == nil || gs.ActiveNode == "" {
			return false
		}
		if gs.ActiveNode == effectiveNow {
			return true
		}
		if hasCurrentRow {
			if prev, ok := lookup.findByName(gs.ActiveNode, poolTag); ok {
				return prev.NodeKey == currentRow.NodeKey
			}
		}
		return false
	}

	// Respect manual router switches for a configurable grace window so automation never fights the user.
	if !isDirectViolation && !isRejectNow && gs != nil {
		if lockMin := params.Group.EffectiveManualOverrideLockMinutes(); lockMin > 0 {
			if gs.ActiveNode != "" && !sameTrackedNode() {
				until := now.Add(time.Duration(lockMin) * time.Minute)
				nextGS := *gs
				nextGS.ActiveNode = effectiveNow
				nextGS.ActiveFailStreak = 0
				nextGS.IdleUpgradeStreak = 0
				nextGS.FailClosedActive = 0
				nextGS.ManualOverrideUntil = until.Format(common.TimeLayout)
				if err := saveState(nextGS); err != nil {
					return res, err
				}
				res.Action = "KEEP"
				res.Reason = fmt.Sprintf("manual_override_locked:%dm(%s)", lockMin, reason)
				return res, nil
			}
			if sameTrackedNode() && gs.ManualOverrideUntil != "" {
				until, parseErr := time.ParseInLocation(common.TimeLayout, gs.ManualOverrideUntil, common.UTC8)
				if parseErr == nil && now.Before(until) {
					remMin := int(until.Sub(now).Minutes()) + 1
					nextGS := *gs
					nextGS.ActiveFailStreak = 0
					nextGS.IdleUpgradeStreak = 0
					if err := saveState(nextGS); err != nil {
						return res, err
					}
					res.Action = "KEEP"
					res.Reason = fmt.Sprintf("manual_override_locked:%dm_remaining(%s)", remMin, reason)
					return res, nil
				}
				gs.ManualOverrideUntil = ""
			}
		}
	}

	cooldownRemainingFor := func(cooldownSec int) int {
		if gs == nil || gs.LastSwitchAt == "" || cooldownSec <= 0 {
			return 0
		}
		lastSwitch, parseErr := time.ParseInLocation(common.TimeLayout, gs.LastSwitchAt, common.UTC8)
		if parseErr != nil {
			return 0
		}
		cooldown := time.Duration(cooldownSec) * time.Second
		elapsed := now.Sub(lastSwitch)
		if elapsed >= 0 && elapsed < cooldown {
			return int((cooldown - elapsed).Seconds())
		}
		return 0
	}

	pickStandby := func(curHealthy bool) (*StandbyCandidate, *state.NodeRow, *selector.ScoredNode) {
		maxPrecheckAge := params.Group.EffectivePrecheckMaxAgeSeconds()
		for i := range standby {
			cand := standby[i]
			row := lookup.byKey[cand.NodeKey]
			var candScored *selector.ScoredNode
			if params.ReprobeFn != nil && !params.DryRun && isProbeStale(row, now, maxPrecheckAge) {
				fresh, probeErr := params.ReprobeFn(cand.NodeKey)
				if probeErr != nil {
					continue
				}
				lookup.byKey[fresh.NodeKey] = fresh
				row = fresh
				candRanked := rankWithCurrent(currentRow, hasCurrentRow, curHealthy)
				candScored = findScored(candRanked, fresh.NodeKey)
				ok, _, _ := assessHealth(fresh, true, candScored, params.Group)
				if !ok {
					continue
				}
			} else {
				candScored = findScored(ranked, cand.NodeKey)
			}
			rowCopy := row
			candCopy := cand
			return &candCopy, &rowCopy, candScored
		}
		return nil, nil, nil
	}

	// Healthy current node -> keep untouched unless idle-window upgrade triggers.
	if healthy {
		nextGS := state.GroupState{}
		if gs != nil {
			nextGS = *gs
		}
		nextGS.ActiveNode = effectiveNow
		nextGS.ActiveFailStreak = 0
		nextGS.FailClosedActive = 0

		deltaThreshold := params.Group.EffectiveUpgradeScoreDelta()
		if params.Group.UpgradeOnIdle && currentScored != nil && len(standby) > 0 {
			delta := standby[0].Score - currentScored.Score
			if delta >= deltaThreshold {
				if rem := cooldownRemainingFor(params.Group.EffectiveUpgradeCooldownSeconds()); rem > 0 {
					nextGS.IdleUpgradeStreak = 0
					if err := saveState(nextGS); err != nil {
						return res, err
					}
					res.Action = "KEEP"
					res.Reason = fmt.Sprintf("idle_upgrade_cooldown:%ds_remaining(delta=%.1f)", rem, delta)
					return res, nil
				}

				activeConns, connErr := countGroupConnections(params.Client, params.Group.Name)
				maxConns := params.Group.EffectiveIdleMaxConnections()
				if connErr == nil && activeConns <= maxConns {
					prevIdle := 0
					if gs != nil && gs.ActiveNode == effectiveNow {
						prevIdle = gs.IdleUpgradeStreak
					}
					idleStreak := prevIdle + 1
					neededIdle := params.Group.EffectiveIdleConfirmChecks()
					if idleStreak >= neededIdle {
						// Re-probe the current node before committing an idle upgrade so transient latency jitter does not trigger unnecessary IP rotation.
						if params.ReprobeFn != nil && !params.DryRun && hasCurrentRow {
							if freshCur, probeErr := params.ReprobeFn(currentRow.NodeKey); probeErr == nil {
								lookup.byKey[freshCur.NodeKey] = freshCur
								currentRow = freshCur
								rowCopy := freshCur
								res.PreviousNodeRow = &rowCopy
								ranked = rankWithCurrent(currentRow, true, true)
								currentScored = findScored(ranked, currentRow.NodeKey)
								standby = buildStandbyList(ranked, effectiveNow, directChild)
								if len(standby) > 3 {
									res.StandbyList = standby[:3]
								} else {
									res.StandbyList = standby
								}
								healthy2, sev2, reason2 := assessHealth(currentRow, true, currentScored, params.Group)
								if !healthy2 {
									healthy = false
									severity = sev2
									reason = reason2
								} else if currentScored != nil && len(standby) > 0 {
									delta = standby[0].Score - currentScored.Score
								} else {
									delta = 0
								}
							}
						}

						if healthy && delta >= deltaThreshold && len(standby) > 0 {
							chosen, chosenRow, chosenScored := pickStandby(true)
							actualDelta := delta
							if chosenScored != nil && currentScored != nil {
								actualDelta = chosenScored.Score - currentScored.Score
							}
							if chosen != nil && actualDelta >= deltaThreshold {
								upReason := fmt.Sprintf("idle_upgrade:delta=%.1f,conns=%d", actualDelta, activeConns)
								res.TargetNode = chosen.RouterName
								res.TargetNodeRow = chosenRow
								res.TargetScored = chosenScored
								res.Reason = upReason
								if params.DryRun {
									res.Action = "WOULD_SWITCH"
									return res, nil
								}
								if err := params.Client.SelectProxy(params.Group.Name, chosen.RouterName); err != nil {
									return res, err
								}
								upgradeGS := state.GroupState{
									ActiveNode:        chosen.RouterName,
									ActiveFailStreak:  0,
									IdleUpgradeStreak: 0,
									LastSwitchAt:      nowStr,
									LastSwitchFrom:    effectiveNow,
									LastSwitchTo:      chosen.RouterName,
									LastSwitchReason:  upReason,
									FailClosedActive:  0,
								}
								if err := saveState(upgradeGS); err != nil {
									return res, err
								}
								res.Action = "SWITCH"
								return res, nil
							}
						} else if healthy {
							nextGS.IdleUpgradeStreak = 0
							if err := saveState(nextGS); err != nil {
								return res, err
							}
							res.Action = "KEEP"
							res.Reason = fmt.Sprintf("idle_upgrade_aborted_after_reprobe:delta=%.1f", delta)
							return res, nil
						}
					} else {
						nextGS.IdleUpgradeStreak = idleStreak
						if err := saveState(nextGS); err != nil {
							return res, err
						}
						res.Action = "KEEP"
						res.Reason = fmt.Sprintf("idle_upgrade_wait:%d/%d:delta=%.1f,conns=%d", idleStreak, neededIdle, delta, activeConns)
						return res, nil
					}
				} else {
					nextGS.IdleUpgradeStreak = 0
					if err := saveState(nextGS); err != nil {
						return res, err
					}
					res.Action = "KEEP"
					if connErr != nil {
						res.Reason = fmt.Sprintf("idle_upgrade_conn_err:delta=%.1f", delta)
					} else {
						res.Reason = fmt.Sprintf("idle_upgrade_busy:delta=%.1f,conns=%d", delta, activeConns)
					}
					return res, nil
				}
			}
		}

	if healthy {
		nextGS.IdleUpgradeStreak = 0
		if err := saveState(nextGS); err != nil {
			return res, err
		}
		res.Action = "KEEP"
		res.Reason = reason
		return res, nil
	}
	// If current node became unhealthy during idle-upgrade re-probe, re-rank with AvoidExitIPs.
	ranked = rankWithCurrent(currentRow, hasCurrentRow, false)
	standby = buildStandbyList(ranked, effectiveNow, directChild)
	if len(standby) > 3 {
		res.StandbyList = standby[:3]
	} else {
		res.StandbyList = standby
	}
	}

	// Hysteresis & optional in-place confirmation re-probe for non-hard failures.
	prevStreak := 0
	if gs != nil && gs.ActiveNode == effectiveNow {
		prevStreak = gs.ActiveFailStreak
	}
	newStreak := prevStreak + 1

	needed := params.Group.EffectiveFailThreshold()
	if severity == "rate_limit" {
		needed = params.Group.EffectiveRateLimitFailThreshold()
	} else if severity == "hard" || severity == "fail_closed" {
		needed = 1
	}

	if newStreak < needed && params.ReprobeFn != nil && !isDirectViolation && !isRejectNow && hasCurrentRow && !params.DryRun {
		if delay := params.Group.EffectiveConfirmDelay(); delay > 0 {
			time.Sleep(delay)
		}
		freshRow, probeErr := params.ReprobeFn(currentRow.NodeKey)
		if probeErr == nil {
			lookup.byKey[freshRow.NodeKey] = freshRow
			currentRow = freshRow
			rowCopy := freshRow
			res.PreviousNodeRow = &rowCopy
			ranked = rankWithCurrent(currentRow, true, false)
			currentScored = findScored(ranked, currentRow.NodeKey)
			standby = buildStandbyList(ranked, effectiveNow, directChild)
			if len(standby) > 3 {
				res.StandbyList = standby[:3]
			} else {
				res.StandbyList = standby
			}
			healthy2, sev2, reason2 := assessHealth(currentRow, true, currentScored, params.Group)
			if healthy2 {
				nextGS := state.GroupState{}
				if gs != nil {
					nextGS = *gs
				}
				nextGS.ActiveNode = effectiveNow
				nextGS.ActiveFailStreak = 0
				nextGS.FailClosedActive = 0
				if err := saveState(nextGS); err != nil {
					return res, err
				}
				res.Action = "KEEP"
				res.Reason = "recovered_after_confirm"
				return res, nil
			}
			severity = sev2
			reason = reason2
			if severity == "hard" {
				needed = 1
			} else if severity == "rate_limit" {
				needed = params.Group.EffectiveRateLimitFailThreshold()
			}
			newStreak++
		}
	}

	if newStreak < needed {
		nextGS := state.GroupState{}
		if gs != nil {
			nextGS = *gs
		}
		nextGS.ActiveNode = effectiveNow
		nextGS.ActiveFailStreak = newStreak
		if err := saveState(nextGS); err != nil {
			return res, err
		}
		res.Action = "KEEP"
		res.Reason = fmt.Sprintf("hysteresis_wait:%d/%d:%s", newStreak, needed, reason)
		return res, nil
	}

	// Cooldown guard for non-hard / non-recovery failures.
	if severity != "hard" && severity != "fail_closed" {
		if rem := cooldownRemainingFor(params.Group.EffectiveCooldownSeconds()); rem > 0 {
			res.Action = "KEEP"
			res.Reason = fmt.Sprintf("cooldown_active:%ds_remaining(%s)", rem, reason)
			return res, nil
		}
	}

	// Pick best valid standby candidate, running optional precheck if probe data is stale.
	chosen, chosenRow, chosenScored := pickStandby(false)

	if chosen != nil {
		if isRejectNow {
			reason = "fail_closed_recovered"
		}
		res.TargetNode = chosen.RouterName
		res.TargetNodeRow = chosenRow
		res.TargetScored = chosenScored
		res.Reason = reason

		if params.DryRun {
			res.Action = "WOULD_SWITCH"
			return res, nil
		}

		if err := params.Client.SelectProxy(params.Group.Name, chosen.RouterName); err != nil {
			return res, err
		}

		closeMode := ""
		if params.Group.FailClosed.IsEnabled() || strings.TrimSpace(params.Group.FailClosed.CloseConnectionsOnSwitch) != "" {
			closeMode = params.Group.FailClosed.EffectiveCloseConnectionsMode()
		}
		if closeMode == "always" || (closeMode == "blocked_only" && (severity == "hard" || isDirectViolation)) {
			res.ClosedConnections = closeGroupConnections(params.Client, params.Group.Name, directChild, effectiveNow)
		}

		nextGS := state.GroupState{
			ActiveNode:       chosen.RouterName,
			ActiveFailStreak: 0,
			LastSwitchAt:     nowStr,
			LastSwitchFrom:   effectiveNow,
			LastSwitchTo:     chosen.RouterName,
			LastSwitchReason: reason,
			FailClosedActive: 0,
		}
		if err := saveState(nextGS); err != nil {
			return res, err
		}
		res.Action = "SWITCH"
		return res, nil
	}

	// No healthy compliant standby candidate found.
	if params.Group.FailClosed.IsEnabled() {
		if rejectTarget == "" {
			res.Action = "FAIL_CLOSED_ERROR"
			res.Reason = fmt.Sprintf("fail_closed_missing_reject_proxy:%s", reason)
			res.IsAlert = true
			return res, nil
		}
		if isRejectNow {
			res.Action = "KEEP"
			res.TargetNode = rejectTarget
			res.Reason = "fail_closed_no_candidate"
			return res, nil
		}
		res.TargetNode = rejectTarget
		res.Reason = "no_healthy_candidate:" + reason
		res.IsAlert = true

		if params.DryRun {
			res.Action = "WOULD_FAIL_CLOSED"
			return res, nil
		}
		if err := params.Client.SelectProxy(params.Group.Name, rejectTarget); err != nil {
			return res, err
		}
		if params.Group.FailClosed.EffectiveCloseConnectionsMode() != "never" {
			res.ClosedConnections = closeGroupConnections(params.Client, params.Group.Name, directChild, effectiveNow)
		}
		nextGS := state.GroupState{
			ActiveNode:       rejectTarget,
			ActiveFailStreak: 0,
			LastSwitchAt:     nowStr,
			LastSwitchFrom:   effectiveNow,
			LastSwitchTo:     rejectTarget,
			LastSwitchReason: res.Reason,
			FailClosedActive: 1,
		}
		if err := saveState(nextGS); err != nil {
			return res, err
		}
		res.Action = "FAIL_CLOSED"
		return res, nil
	}

	res.Action = "NO_CANDIDATE"
	res.Reason = "no_healthy_candidate:" + reason
	return res, nil
}
