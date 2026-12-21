// Package state manages SQLite persistence and node health/exclusion transitions.
package state

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/jeblove/egress_guard/internal/common"
)

// ProbeOutcome holds the result of probing a single proxy node.
type ProbeOutcome struct {
	Result          string // OK | BLOCKED_GEO | RATE_LIMITED | TEMP_ERROR
	ExitIP          string
	CFLoc           string
	Reason          string
	LatencyMS       int
	TargetLatencyMS int
	ServiceStatus   map[string]string
	RateLimitReason string
	ObservedIPType  string // optional ASN-verified type: residential | datacenter | ""
}

// TransitionResult summarizes the state machine outcome after recording a probe.
type TransitionResult struct {
	Action      string // none | suspect | exclude_candidate | restored | rate_limited
	NodeKey     string
	Reason      string
	ExcludeKind string // BLOCKED_GEO | HIGH_LATENCY | TEMP_ERROR | ""
}

// RecordProbeOptions parameterizes threshold and governance behavior for RecordProbeWithOpts.
type RecordProbeOptions struct {
	ConfirmBlockedCount  int
	RecoveryOKCount      int
	MaxLatencyMS         int
	TempErrorDemoteCount int
}

// NodeRow mirrors a row in the SQLite nodes table.
type NodeRow struct {
	NodeKey                string
	Name                   string
	Server                 string
	Port                   int
	WSHost                 string
	Status                 string
	ExitIP                 string
	CFLoc                  string
	ConsecutiveBlocked     int
	ConsecutiveOK          int
	LastProbeAt            string
	LastBlockedAt          string
	BlockedReason          string
	Excluded               int
	LatencyMS              int
	ConsecutiveHighLatency int
	ConsecutiveTempError   int
	ConsecutiveRateLimited int
	LastRateLimitedAt      string
	RateLimitReason        string
	TargetLatencyMS        int
	ExcludeReason          string
	ServiceStatus          string
	QualityScore           float64
	InPool                 int
	IPType                 string
	LastSeenAt             string
}

// GroupState persists switching hysteresis and fail-closed state per router target and group.
type GroupState struct {
	TargetName        string
	GroupName         string
	ActiveNode        string
	ActiveFailStreak  int
	IdleUpgradeStreak int
	LastSwitchAt      string
	LastSwitchFrom    string
	LastSwitchTo      string
	LastSwitchReason  string
	FailClosedActive    int
	ManualOverrideUntil string
	UpdatedAt           string
}

// NodeScoreUpdate represents a batch update of computed score and discovery pool membership.
type NodeScoreUpdate struct {
	NodeKey      string
	QualityScore float64
	InPool       int
}

// Store wraps SQLite state persistence for nodes, probe logs, group states, and metadata.
type Store struct {
	mu     sync.Mutex
	dbPath string
	db     *sql.DB
}

// NewStore opens (or creates) the SQLite database at dbPath and ensures the schema exists.
func NewStore(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		return nil, fmt.Errorf("create db parent dir: %w", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	s := &Store{dbPath: dbPath, db: db}
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) initSchema() error {
	const schema = `
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS nodes (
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
    excluded INTEGER NOT NULL DEFAULT 0,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    consecutive_high_latency INTEGER NOT NULL DEFAULT 0,
    consecutive_temp_error INTEGER NOT NULL DEFAULT 0,
    consecutive_rate_limited INTEGER NOT NULL DEFAULT 0,
    last_rate_limited_at TEXT NOT NULL DEFAULT '',
    rate_limit_reason TEXT NOT NULL DEFAULT '',
    target_latency_ms INTEGER NOT NULL DEFAULT 0,
    exclude_reason TEXT NOT NULL DEFAULT '',
    service_status TEXT NOT NULL DEFAULT '',
    quality_score REAL NOT NULL DEFAULT 0,
    in_pool INTEGER NOT NULL DEFAULT 0,
    ip_type TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS probe_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    node_key TEXT NOT NULL,
    node_name TEXT NOT NULL,
    result TEXT NOT NULL,
    exit_ip TEXT NOT NULL DEFAULT '',
    cf_loc TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    latency_ms INTEGER NOT NULL DEFAULT 0,
    target_latency_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS group_states (
    target_name TEXT NOT NULL,
    group_name TEXT NOT NULL,
    active_node TEXT NOT NULL DEFAULT '',
    active_fail_streak INTEGER NOT NULL DEFAULT 0,
    idle_upgrade_streak INTEGER NOT NULL DEFAULT 0,
    last_switch_at TEXT NOT NULL DEFAULT '',
    last_switch_from TEXT NOT NULL DEFAULT '',
    last_switch_to TEXT NOT NULL DEFAULT '',
    last_switch_reason TEXT NOT NULL DEFAULT '',
    fail_closed_active INTEGER NOT NULL DEFAULT 0,
    manual_override_until TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (target_name, group_name)
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_probe_logs_ts ON probe_logs(ts);
CREATE INDEX IF NOT EXISTS idx_probe_logs_key ON probe_logs(node_key);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("init sqlite schema: %w", err)
	}

	nodeCols := []struct {
		name string
		def  string
	}{
		{"latency_ms", "INTEGER NOT NULL DEFAULT 0"},
		{"consecutive_high_latency", "INTEGER NOT NULL DEFAULT 0"},
		{"consecutive_temp_error", "INTEGER NOT NULL DEFAULT 0"},
		{"consecutive_rate_limited", "INTEGER NOT NULL DEFAULT 0"},
		{"last_rate_limited_at", "TEXT NOT NULL DEFAULT ''"},
		{"rate_limit_reason", "TEXT NOT NULL DEFAULT ''"},
		{"target_latency_ms", "INTEGER NOT NULL DEFAULT 0"},
		{"exclude_reason", "TEXT NOT NULL DEFAULT ''"},
		{"service_status", "TEXT NOT NULL DEFAULT ''"},
		{"quality_score", "REAL NOT NULL DEFAULT 0"},
		{"in_pool", "INTEGER NOT NULL DEFAULT 0"},
		{"ip_type", "TEXT NOT NULL DEFAULT ''"},
		{"last_seen_at", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range nodeCols {
		if err := s.ensureColumn("nodes", col.name, col.def); err != nil {
			return err
		}
	}
	if err := s.ensureColumn("probe_logs", "latency_ms", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn("probe_logs", "target_latency_ms", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn("group_states", "idle_upgrade_streak", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn("group_states", "manual_override_until", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE nodes SET last_seen_at = ? WHERE last_seen_at = ''`, common.NowUTC8Str()); err != nil {
		return fmt.Errorf("backfill nodes.last_seen_at: %w", err)
	}
	return nil
}

func (s *Store) ensureColumn(table, column, colDef string) error {
	rows, err := s.db.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return fmt.Errorf("inspect %s schema: %w", table, err)
	}
	defer rows.Close()

	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return fmt.Errorf("scan %s schema: %w", table, err)
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate %s schema: %w", table, err)
	}
	if _, err := s.db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, colDef)); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, column, err)
	}
	return nil
}

const nodeSelectColumns = `
node_key, name, server, port, ws_host, status, exit_ip, cf_loc,
consecutive_blocked, consecutive_ok, last_probe_at, last_blocked_at,
blocked_reason, excluded, latency_ms, consecutive_high_latency,
consecutive_temp_error, consecutive_rate_limited, last_rate_limited_at,
rate_limit_reason, target_latency_ms, exclude_reason, service_status,
quality_score, in_pool, ip_type, last_seen_at`

func scanNodeRow(scanner interface{ Scan(...any) error }, n *NodeRow) error {
	return scanner.Scan(
		&n.NodeKey, &n.Name, &n.Server, &n.Port, &n.WSHost, &n.Status,
		&n.ExitIP, &n.CFLoc, &n.ConsecutiveBlocked, &n.ConsecutiveOK,
		&n.LastProbeAt, &n.LastBlockedAt, &n.BlockedReason, &n.Excluded,
		&n.LatencyMS, &n.ConsecutiveHighLatency,
		&n.ConsecutiveTempError, &n.ConsecutiveRateLimited, &n.LastRateLimitedAt,
		&n.RateLimitReason, &n.TargetLatencyMS, &n.ExcludeReason, &n.ServiceStatus,
		&n.QualityScore, &n.InPool, &n.IPType, &n.LastSeenAt,
	)
}

func (s *Store) upsertNodeMetadataLocked(proxy common.Proxy) (string, error) {
	key := common.NodeKeyFromProxy(proxy)
	name := common.ProxyName(proxy)
	server := common.ProxyServer(proxy)
	port := common.ProxyPort(proxy)
	wsHost := common.ExtractWSHost(proxy)
	now := common.NowUTC8Str()

	const q = `
INSERT INTO nodes (node_key, name, server, port, ws_host, last_seen_at)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(node_key) DO UPDATE SET
    name = excluded.name,
    server = excluded.server,
    port = excluded.port,
    ws_host = excluded.ws_host,
    last_seen_at = excluded.last_seen_at
`
	if _, err := s.db.Exec(q, key, name, server, port, wsHost, now); err != nil {
		return "", fmt.Errorf("upsert node metadata %s: %w", key, err)
	}
	return key, nil
}

// UpsertNodeMetadata ensures the node exists in the nodes table and returns its node_key.
func (s *Store) UpsertNodeMetadata(proxy common.Proxy) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.upsertNodeMetadataLocked(proxy)
}

func (s *Store) getNodeLocked(nodeKey string) (*NodeRow, error) {
	q := fmt.Sprintf("SELECT %s FROM nodes WHERE node_key = ?", nodeSelectColumns)
	row := s.db.QueryRow(q, nodeKey)
	var n NodeRow
	err := scanNodeRow(row, &n)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get node %s: %w", nodeKey, err)
	}
	return &n, nil
}

// GetNode fetches a single node by node_key, returning nil if not found.
func (s *Store) GetNode(nodeKey string) (*NodeRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getNodeLocked(nodeKey)
}

// GetAllNodes returns all tracked nodes ordered by node_key.
func (s *Store) GetAllNodes() ([]NodeRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	q := fmt.Sprintf("SELECT %s FROM nodes ORDER BY node_key", nodeSelectColumns)
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, fmt.Errorf("get all nodes: %w", err)
	}
	defer rows.Close()

	var result []NodeRow
	for rows.Next() {
		var n NodeRow
		if err := scanNodeRow(rows, &n); err != nil {
			return nil, fmt.Errorf("scan node row: %w", err)
		}
		result = append(result, n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate node rows: %w", err)
	}
	return result, nil
}

// GetExcludedKeys returns the set of node_key values currently marked excluded=1.
func (s *Store) GetExcludedKeys() (map[string]struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query("SELECT node_key FROM nodes WHERE excluded = 1")
	if err != nil {
		return nil, fmt.Errorf("get excluded keys: %w", err)
	}
	defer rows.Close()

	keys := make(map[string]struct{})
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, fmt.Errorf("scan excluded key: %w", err)
		}
		keys[k] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate excluded keys: %w", err)
	}
	return keys, nil
}

// ShouldProbeExcluded returns true if an excluded node is due for a recovery re-probe.
func (s *Store) ShouldProbeExcluded(nodeKey string, recoveryIntervalHours float64) (bool, error) {
	return s.ShouldProbeExcludedWithInterval(nodeKey, recoveryIntervalHours, recoveryIntervalHours)
}

// ShouldProbeExcludedWithInterval chooses recovery interval based on whether the exclusion was due to TEMP_ERROR.
func (s *Store) ShouldProbeExcludedWithInterval(nodeKey string, recoveryIntervalHours, tempErrorRecoveryHours float64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row, err := s.getNodeLocked(nodeKey)
	if err != nil {
		return false, err
	}
	if row == nil || row.LastProbeAt == "" {
		return true, nil
	}
	lastDT, err := time.ParseInLocation(common.TimeLayout, row.LastProbeAt, common.UTC8)
	if err != nil {
		return true, nil
	}
	intervalHours := recoveryIntervalHours
	if row.ExcludeReason == "TEMP_ERROR" && tempErrorRecoveryHours > 0 {
		intervalHours = tempErrorRecoveryHours
	}
	interval := time.Duration(intervalHours * float64(time.Hour))
	return common.NowUTC8().Sub(lastDT) >= interval, nil
}

func encodeServiceStatus(m map[string]string, fallback string) string {
	if len(m) == 0 {
		return fallback
	}
	b, err := json.Marshal(m)
	if err != nil {
		return fallback
	}
	return string(b)
}

// ParseServiceStatus decodes the JSON service_status column into a map.
func ParseServiceStatus(raw string) map[string]string {
	if raw == "" {
		return nil
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

// RecordProbe persists the probe log and applies the state machine transition (backward-compatible wrapper).
func (s *Store) RecordProbe(
	proxy common.Proxy,
	outcome ProbeOutcome,
	confirmBlockedCount int,
	recoveryOKCount int,
	maxLatencyMS ...int,
) (TransitionResult, error) {
	latencyLimit := 0
	if len(maxLatencyMS) > 0 && maxLatencyMS[0] > 0 {
		latencyLimit = maxLatencyMS[0]
	}
	return s.RecordProbeWithOpts(proxy, outcome, RecordProbeOptions{
		ConfirmBlockedCount: confirmBlockedCount,
		RecoveryOKCount:     recoveryOKCount,
		MaxLatencyMS:        latencyLimit,
	})
}

// RecordProbeWithOpts persists the probe log and executes the extended state machine transition.
func (s *Store) RecordProbeWithOpts(proxy common.Proxy, outcome ProbeOutcome, opts RecordProbeOptions) (TransitionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	confirmBlockedCount := opts.ConfirmBlockedCount
	if confirmBlockedCount <= 0 {
		confirmBlockedCount = 2
	}
	recoveryOKCount := opts.RecoveryOKCount
	if recoveryOKCount <= 0 {
		recoveryOKCount = 2
	}

	key, err := s.upsertNodeMetadataLocked(proxy)
	if err != nil {
		return TransitionResult{}, err
	}
	row, err := s.getNodeLocked(key)
	if err != nil {
		return TransitionResult{}, err
	}
	if row == nil {
		return TransitionResult{}, fmt.Errorf("node %s missing after upsert", key)
	}

	ts := common.NowUTC8Str()
	name := common.ProxyName(proxy)

	if _, err := s.db.Exec(
		`INSERT INTO probe_logs (ts, node_key, node_name, result, exit_ip, cf_loc, reason, latency_ms, target_latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ts, key, name, outcome.Result, outcome.ExitIP, outcome.CFLoc, outcome.Reason, outcome.LatencyMS, outcome.TargetLatencyMS,
	); err != nil {
		return TransitionResult{}, fmt.Errorf("insert probe_log %s: %w", key, err)
	}

	oldExcluded := row.Excluded
	oldExitIP := row.ExitIP
	newExitIP := outcome.ExitIP
	if newExitIP == "" {
		newExitIP = oldExitIP
	}
	newCFLoc := outcome.CFLoc
	if newCFLoc == "" {
		newCFLoc = row.CFLoc
	}
	newSvcJSON := encodeServiceStatus(outcome.ServiceStatus, row.ServiceStatus)

	if outcome.Result == "TEMP_ERROR" {
		consecTemp := row.ConsecutiveTempError + 1
		status := "TEMP_ERROR"
		if oldExcluded != 0 {
			if row.ExcludeReason == "TEMP_ERROR" {
				status = "TEMP_ERROR"
			} else {
				status = row.Status
				if status == "" || status == "OK" || status == "TEMP_ERROR" {
					status = "BLOCKED_GEO"
				}
			}
		}
		if _, err := s.db.Exec(
			`UPDATE nodes SET
				status = ?, exit_ip = ?, cf_loc = ?,
				consecutive_ok = 0, consecutive_temp_error = ?,
				last_probe_at = ?, service_status = ?
			WHERE node_key = ?`,
			status, newExitIP, newCFLoc, consecTemp, ts, newSvcJSON, key,
		); err != nil {
			return TransitionResult{}, fmt.Errorf("update TEMP_ERROR node %s: %w", key, err)
		}
		if oldExcluded == 0 && opts.TempErrorDemoteCount > 0 && consecTemp >= opts.TempErrorDemoteCount {
			return TransitionResult{
				Action:      "exclude_candidate",
				NodeKey:     key,
				Reason:      fmt.Sprintf("temp_error_x%d", consecTemp),
				ExcludeKind: "TEMP_ERROR",
			}, nil
		}
		return TransitionResult{Action: "none", NodeKey: key, Reason: outcome.Reason}, nil
	}

	if outcome.Result == "RATE_LIMITED" {
		consecRL := row.ConsecutiveRateLimited + 1
		rlReason := outcome.RateLimitReason
		if rlReason == "" {
			rlReason = outcome.Reason
		}
		status := "RATE_LIMITED"
		if oldExcluded != 0 && row.Status != "" {
			status = row.Status
		}
		if _, err := s.db.Exec(
			`UPDATE nodes SET
				status = ?, exit_ip = ?, cf_loc = ?,
				consecutive_ok = 0, consecutive_temp_error = 0, consecutive_rate_limited = ?,
				last_probe_at = ?, last_rate_limited_at = ?, rate_limit_reason = ?,
				latency_ms = ?, target_latency_ms = ?, service_status = ?
			WHERE node_key = ?`,
			status, newExitIP, newCFLoc, consecRL, ts, ts, rlReason,
			outcome.LatencyMS, outcome.TargetLatencyMS, newSvcJSON, key,
		); err != nil {
			return TransitionResult{}, fmt.Errorf("update RATE_LIMITED node %s: %w", key, err)
		}
		return TransitionResult{Action: "rate_limited", NodeKey: key, Reason: rlReason}, nil
	}

	if outcome.Result == "BLOCKED_GEO" {
		consecBlocked := row.ConsecutiveBlocked + 1
		status := "SUSPECT"
		action := "suspect"
		excludeKind := ""
		if oldExcluded != 0 {
			status = "BLOCKED_GEO"
			action = "none"
		} else if consecBlocked >= confirmBlockedCount {
			status = "BLOCKED_GEO"
			action = "exclude_candidate"
			excludeKind = "BLOCKED_GEO"
		}

		if _, err := s.db.Exec(
			`UPDATE nodes SET
				status = ?, exit_ip = ?, cf_loc = ?,
				consecutive_blocked = ?, consecutive_ok = 0, consecutive_high_latency = 0,
				consecutive_temp_error = 0, consecutive_rate_limited = 0,
				last_probe_at = ?, last_blocked_at = ?, blocked_reason = ?,
				latency_ms = ?, target_latency_ms = ?, service_status = ?
			WHERE node_key = ?`,
			status, newExitIP, newCFLoc, consecBlocked, ts, ts, outcome.Reason,
			outcome.LatencyMS, outcome.TargetLatencyMS, newSvcJSON, key,
		); err != nil {
			return TransitionResult{}, fmt.Errorf("update BLOCKED_GEO node %s: %w", key, err)
		}
		return TransitionResult{Action: action, NodeKey: key, Reason: outcome.Reason, ExcludeKind: excludeKind}, nil
	}

	// outcome.Result == "OK" -> check optional max latency threshold
	if opts.MaxLatencyMS > 0 && outcome.LatencyMS > opts.MaxLatencyMS {
		consecHigh := row.ConsecutiveHighLatency + 1
		reason := fmt.Sprintf("high_latency:%dms>%dms", outcome.LatencyMS, opts.MaxLatencyMS)
		status := "SUSPECT"
		action := "suspect"
		excludeKind := ""
		if oldExcluded != 0 {
			status = "HIGH_LATENCY"
			action = "none"
		} else if consecHigh >= confirmBlockedCount {
			status = "HIGH_LATENCY"
			action = "exclude_candidate"
			excludeKind = "HIGH_LATENCY"
		}

		if _, err := s.db.Exec(
			`UPDATE nodes SET
				status = ?, exit_ip = ?, cf_loc = ?,
				consecutive_blocked = 0, consecutive_ok = 0, consecutive_high_latency = ?,
				consecutive_temp_error = 0, consecutive_rate_limited = 0,
				last_probe_at = ?, last_blocked_at = ?, blocked_reason = ?,
				latency_ms = ?, target_latency_ms = ?, service_status = ?
			WHERE node_key = ?`,
			status, newExitIP, newCFLoc, consecHigh, ts, ts, reason,
			outcome.LatencyMS, outcome.TargetLatencyMS, newSvcJSON, key,
		); err != nil {
			return TransitionResult{}, fmt.Errorf("update HIGH_LATENCY node %s: %w", key, err)
		}
		return TransitionResult{Action: action, NodeKey: key, Reason: reason, ExcludeKind: excludeKind}, nil
	}

	// Healthy OK
	consecOK := row.ConsecutiveOK + 1
	ipChanged := oldExitIP != "" && outcome.ExitIP != "" && outcome.ExitIP != oldExitIP
	restored := oldExcluded != 0 && (ipChanged || consecOK >= recoveryOKCount || row.ExcludeReason == "TEMP_ERROR")
	newExcluded := oldExcluded
	if restored {
		newExcluded = 0
	}
	newStatus := row.Status
	newReason := row.BlockedReason
	newExcludeReason := row.ExcludeReason
	if oldExcluded == 0 || restored {
		newStatus = "OK"
		newReason = ""
		newExcludeReason = ""
	}

	if _, err := s.db.Exec(
		`UPDATE nodes SET
			status = ?, exit_ip = ?, cf_loc = ?,
			consecutive_blocked = 0, consecutive_ok = ?, consecutive_high_latency = 0,
			consecutive_temp_error = 0, consecutive_rate_limited = 0,
			last_probe_at = ?, blocked_reason = ?, exclude_reason = ?, excluded = ?,
			rate_limit_reason = '', latency_ms = ?, target_latency_ms = ?, service_status = ?
		WHERE node_key = ?`,
		newStatus, newExitIP, newCFLoc, consecOK, ts, newReason, newExcludeReason, newExcluded,
		outcome.LatencyMS, outcome.TargetLatencyMS, newSvcJSON, key,
	); err != nil {
		return TransitionResult{}, fmt.Errorf("update OK node %s: %w", key, err)
	}
	if outcome.ObservedIPType != "" || ipChanged {
		_, _ = s.db.Exec(`UPDATE nodes SET ip_type = ? WHERE node_key = ?`, outcome.ObservedIPType, key)
	}

	if restored {
		reason := fmt.Sprintf("ok_x%d", consecOK)
		if row.ExcludeReason == "TEMP_ERROR" {
			reason = "temp_error_recovered"
		}
		if ipChanged {
			reason = fmt.Sprintf("ip_changed:%s->%s", oldExitIP, outcome.ExitIP)
		}
		return TransitionResult{Action: "restored", NodeKey: key, Reason: reason}, nil
	}
	return TransitionResult{Action: "none", NodeKey: key}, nil
}

// SetExcluded updates the excluded flag for a node.
func (s *Store) SetExcluded(nodeKey string, excluded bool) error {
	return s.SetExcludedWithReason(nodeKey, excluded, "")
}

// SetExcludedWithReason updates the excluded flag and exclusion category for a node.
func (s *Store) SetExcludedWithReason(nodeKey string, excluded bool, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	val := 0
	if excluded {
		val = 1
	} else {
		reason = ""
	}
	if _, err := s.db.Exec(`UPDATE nodes SET excluded = ?, exclude_reason = ? WHERE node_key = ?`, val, reason, nodeKey); err != nil {
		return fmt.Errorf("set excluded %s=%d: %w", nodeKey, val, err)
	}
	return nil
}

// UpdateNodeScoresAndPool persists computed quality scores and discovery pool flags in a transaction.
func (s *Store) UpdateNodeScoresAndPool(updates []NodeScoreUpdate) error {
	if len(updates) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("begin score update tx: %w", err)
	}
	stmt, err := tx.Prepare(`UPDATE nodes SET quality_score = ?, in_pool = ? WHERE node_key = ?`)
	if err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("prepare score update: %w", err)
	}
	defer stmt.Close()

	for _, u := range updates {
		if _, err := stmt.Exec(u.QualityScore, u.InPool, u.NodeKey); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("update score for %s: %w", u.NodeKey, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit score updates: %w", err)
	}
	return nil
}

// GetGroupState returns the persisted switching state for a target/group pair, or nil if absent.
func (s *Store) GetGroupState(targetName, groupName string) (*GroupState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `
SELECT target_name, group_name, active_node, active_fail_streak, idle_upgrade_streak,
       last_switch_at, last_switch_from, last_switch_to, last_switch_reason,
       fail_closed_active, manual_override_until, updated_at
FROM group_states
WHERE target_name = ? AND group_name = ?
`
	row := s.db.QueryRow(q, targetName, groupName)
	var gs GroupState
	err := row.Scan(
		&gs.TargetName, &gs.GroupName, &gs.ActiveNode, &gs.ActiveFailStreak, &gs.IdleUpgradeStreak,
		&gs.LastSwitchAt, &gs.LastSwitchFrom, &gs.LastSwitchTo, &gs.LastSwitchReason,
		&gs.FailClosedActive, &gs.ManualOverrideUntil, &gs.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get group_state %s/%s: %w", targetName, groupName, err)
	}
	return &gs, nil
}

// SaveGroupState inserts or updates a target/group switching state record.
func (s *Store) SaveGroupState(gs GroupState) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if gs.UpdatedAt == "" {
		gs.UpdatedAt = common.NowUTC8Str()
	}
	const q = `
INSERT INTO group_states (
    target_name, group_name, active_node, active_fail_streak, idle_upgrade_streak,
    last_switch_at, last_switch_from, last_switch_to, last_switch_reason,
    fail_closed_active, manual_override_until, updated_at
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(target_name, group_name) DO UPDATE SET
    active_node = excluded.active_node,
    active_fail_streak = excluded.active_fail_streak,
    idle_upgrade_streak = excluded.idle_upgrade_streak,
    last_switch_at = excluded.last_switch_at,
    last_switch_from = excluded.last_switch_from,
    last_switch_to = excluded.last_switch_to,
    last_switch_reason = excluded.last_switch_reason,
    fail_closed_active = excluded.fail_closed_active,
    manual_override_until = excluded.manual_override_until,
    updated_at = excluded.updated_at
`
	if _, err := s.db.Exec(
		q,
		gs.TargetName, gs.GroupName, gs.ActiveNode, gs.ActiveFailStreak, gs.IdleUpgradeStreak,
		gs.LastSwitchAt, gs.LastSwitchFrom, gs.LastSwitchTo, gs.LastSwitchReason,
		gs.FailClosedActive, gs.ManualOverrideUntil, gs.UpdatedAt,
	); err != nil {
		return fmt.Errorf("save group_state %s/%s: %w", gs.TargetName, gs.GroupName, err)
	}
	return nil
}

// ListGroupStates returns all persisted target/group switching state records.
func (s *Store) ListGroupStates() ([]GroupState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	const q = `
SELECT target_name, group_name, active_node, active_fail_streak, idle_upgrade_streak,
       last_switch_at, last_switch_from, last_switch_to, last_switch_reason,
       fail_closed_active, manual_override_until, updated_at
FROM group_states
`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, fmt.Errorf("list group_states: %w", err)
	}
	defer rows.Close()

	var out []GroupState
	for rows.Next() {
		var gs GroupState
		if err := rows.Scan(
			&gs.TargetName, &gs.GroupName, &gs.ActiveNode, &gs.ActiveFailStreak, &gs.IdleUpgradeStreak,
			&gs.LastSwitchAt, &gs.LastSwitchFrom, &gs.LastSwitchTo, &gs.LastSwitchReason,
			&gs.FailClosedActive, &gs.ManualOverrideUntil, &gs.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan group_state: %w", err)
		}
		out = append(out, gs)
	}
	return out, rows.Err()
}

// GetMeta retrieves a metadata string value by key, returning "" if not found.
func (s *Store) GetMeta(key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var val string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&val)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("get meta %s: %w", key, err)
	}
	return val, nil
}

// SetMeta inserts or updates a metadata key-value pair.
func (s *Store) SetMeta(key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := common.NowUTC8Str()
	const q = `
INSERT INTO meta (key, value, updated_at)
VALUES (?, ?, ?)
ON CONFLICT(key) DO UPDATE SET
    value = excluded.value,
    updated_at = excluded.updated_at
`
	if _, err := s.db.Exec(q, key, value, ts); err != nil {
		return fmt.Errorf("set meta %s: %w", key, err)
	}
	return nil
}

// PruneProbeLogs deletes probe_logs rows with a non-empty timestamp strictly older than before.
func (s *Store) PruneProbeLogs(before time.Time) (int64, error) {
	return s.pruneBefore("probe_logs", "ts", before)
}

// PruneStaleNodes deletes nodes rows with a non-empty last_seen_at strictly older than before.
func (s *Store) PruneStaleNodes(before time.Time) (int64, error) {
	return s.pruneBefore("nodes", "last_seen_at", before)
}

func (s *Store) pruneBefore(table, tsCol string, before time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cutoff := before.In(common.UTC8).Format(common.TimeLayout)
	q := fmt.Sprintf("DELETE FROM %s WHERE %s != '' AND %s < ?", table, tsCol, tsCol)
	res, err := s.db.Exec(q, cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune %s before %s: %w", table, cutoff, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("prune %s rows affected: %w", table, err)
	}
	return n, nil
}
