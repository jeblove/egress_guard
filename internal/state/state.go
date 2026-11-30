// Package state manages SQLite persistence and node health/exclusion transitions.
package state

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"github.com/jeblove/egress_guard/internal/common"
)

// ProbeOutcome holds the result of probing a single proxy node.
type ProbeOutcome struct {
	Result    string // OK | BLOCKED_GEO | TEMP_ERROR
	ExitIP    string
	CFLoc     string
	Reason    string
	LatencyMS int
}

// TransitionResult summarizes the state machine outcome after recording a probe.
type TransitionResult struct {
	Action  string // none | suspect | exclude_candidate | restored
	NodeKey string
	Reason  string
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
}

// Store wraps SQLite state persistence for nodes and probe logs.
type Store struct {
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
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) initSchema() error {
	const schema = `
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
    consecutive_high_latency INTEGER NOT NULL DEFAULT 0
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
    latency_ms INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_probe_logs_ts ON probe_logs(ts);
CREATE INDEX IF NOT EXISTS idx_probe_logs_key ON probe_logs(node_key);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("init sqlite schema: %w", err)
	}
	if err := s.ensureColumn("nodes", "latency_ms", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn("nodes", "consecutive_high_latency", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	return s.ensureColumn("probe_logs", "latency_ms", "INTEGER NOT NULL DEFAULT 0")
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

// UpsertNodeMetadata ensures the node exists in the nodes table and returns its node_key.
func (s *Store) UpsertNodeMetadata(proxy common.Proxy) (string, error) {
	key := common.NodeKeyFromProxy(proxy)
	name := common.ProxyName(proxy)
	server := common.ProxyServer(proxy)
	port := common.ProxyPort(proxy)
	wsHost := common.ExtractWSHost(proxy)

	const q = `
INSERT INTO nodes (node_key, name, server, port, ws_host)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(node_key) DO UPDATE SET
    name = excluded.name,
    server = excluded.server,
    port = excluded.port,
    ws_host = excluded.ws_host
`
	if _, err := s.db.Exec(q, key, name, server, port, wsHost); err != nil {
		return "", fmt.Errorf("upsert node metadata %s: %w", key, err)
	}
	return key, nil
}

// GetNode fetches a single node by node_key, returning nil if not found.
func (s *Store) GetNode(nodeKey string) (*NodeRow, error) {
	const q = `
SELECT node_key, name, server, port, ws_host, status, exit_ip, cf_loc,
       consecutive_blocked, consecutive_ok, last_probe_at, last_blocked_at,
       blocked_reason, excluded, latency_ms, consecutive_high_latency
FROM nodes
WHERE node_key = ?
`
	row := s.db.QueryRow(q, nodeKey)
	var n NodeRow
	err := row.Scan(
		&n.NodeKey, &n.Name, &n.Server, &n.Port, &n.WSHost, &n.Status,
		&n.ExitIP, &n.CFLoc, &n.ConsecutiveBlocked, &n.ConsecutiveOK,
		&n.LastProbeAt, &n.LastBlockedAt, &n.BlockedReason, &n.Excluded,
		&n.LatencyMS, &n.ConsecutiveHighLatency,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get node %s: %w", nodeKey, err)
	}
	return &n, nil
}

// GetAllNodes returns all tracked nodes ordered by node_key.
func (s *Store) GetAllNodes() ([]NodeRow, error) {
	const q = `
SELECT node_key, name, server, port, ws_host, status, exit_ip, cf_loc,
       consecutive_blocked, consecutive_ok, last_probe_at, last_blocked_at,
       blocked_reason, excluded, latency_ms, consecutive_high_latency
FROM nodes
ORDER BY node_key
`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, fmt.Errorf("get all nodes: %w", err)
	}
	defer rows.Close()

	var result []NodeRow
	for rows.Next() {
		var n NodeRow
		if err := rows.Scan(
			&n.NodeKey, &n.Name, &n.Server, &n.Port, &n.WSHost, &n.Status,
			&n.ExitIP, &n.CFLoc, &n.ConsecutiveBlocked, &n.ConsecutiveOK,
			&n.LastProbeAt, &n.LastBlockedAt, &n.BlockedReason, &n.Excluded,
			&n.LatencyMS, &n.ConsecutiveHighLatency,
		); err != nil {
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
	row, err := s.GetNode(nodeKey)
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
	interval := time.Duration(recoveryIntervalHours * float64(time.Hour))
	return common.NowUTC8().Sub(lastDT) >= interval, nil
}

// RecordProbe persists the probe log and applies the state machine transition.
// Optional maxLatencyMS (> 0) enables high-latency exclusion governance.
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

	key, err := s.UpsertNodeMetadata(proxy)
	if err != nil {
		return TransitionResult{}, err
	}
	row, err := s.GetNode(key)
	if err != nil {
		return TransitionResult{}, err
	}
	if row == nil {
		return TransitionResult{}, fmt.Errorf("node %s missing after upsert", key)
	}

	ts := common.NowUTC8Str()
	name := common.ProxyName(proxy)

	if _, err := s.db.Exec(
		`INSERT INTO probe_logs (ts, node_key, node_name, result, exit_ip, cf_loc, reason, latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		ts, key, name, outcome.Result, outcome.ExitIP, outcome.CFLoc, outcome.Reason, outcome.LatencyMS,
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

	if outcome.Result == "TEMP_ERROR" {
		status := "TEMP_ERROR"
		if oldExcluded != 0 {
			status = row.Status
			if status == "" || status == "OK" || status == "TEMP_ERROR" {
				status = "BLOCKED_GEO"
			}
		}
		if _, err := s.db.Exec(
			`UPDATE nodes SET status = ?, last_probe_at = ? WHERE node_key = ?`,
			status, ts, key,
		); err != nil {
			return TransitionResult{}, fmt.Errorf("update TEMP_ERROR node %s: %w", key, err)
		}
		return TransitionResult{Action: "none", NodeKey: key, Reason: outcome.Reason}, nil
	}

	if outcome.Result == "BLOCKED_GEO" {
		consecBlocked := row.ConsecutiveBlocked + 1
		status := "SUSPECT"
		action := "suspect"
		if oldExcluded != 0 {
			status = "BLOCKED_GEO"
			action = "none"
		} else if consecBlocked >= confirmBlockedCount {
			status = "BLOCKED_GEO"
			action = "exclude_candidate"
		}

		if _, err := s.db.Exec(
			`UPDATE nodes SET
				status = ?, exit_ip = ?, cf_loc = ?,
				consecutive_blocked = ?, consecutive_ok = 0, consecutive_high_latency = 0,
				last_probe_at = ?, last_blocked_at = ?, blocked_reason = ?, latency_ms = ?
			WHERE node_key = ?`,
			status, newExitIP, newCFLoc, consecBlocked, ts, ts, outcome.Reason, outcome.LatencyMS, key,
		); err != nil {
			return TransitionResult{}, fmt.Errorf("update BLOCKED_GEO node %s: %w", key, err)
		}
		return TransitionResult{Action: action, NodeKey: key, Reason: outcome.Reason}, nil
	}

	// outcome.Result == "OK" -> check optional max latency threshold
	if latencyLimit > 0 && outcome.LatencyMS > latencyLimit {
		consecHigh := row.ConsecutiveHighLatency + 1
		reason := fmt.Sprintf("high_latency:%dms>%dms", outcome.LatencyMS, latencyLimit)
		status := "SUSPECT"
		action := "suspect"
		if oldExcluded != 0 {
			status = "HIGH_LATENCY"
			action = "none"
		} else if consecHigh >= confirmBlockedCount {
			status = "HIGH_LATENCY"
			action = "exclude_candidate"
		}

		if _, err := s.db.Exec(
			`UPDATE nodes SET
				status = ?, exit_ip = ?, cf_loc = ?,
				consecutive_blocked = 0, consecutive_ok = 0, consecutive_high_latency = ?,
				last_probe_at = ?, last_blocked_at = ?, blocked_reason = ?, latency_ms = ?
			WHERE node_key = ?`,
			status, newExitIP, newCFLoc, consecHigh, ts, ts, reason, outcome.LatencyMS, key,
		); err != nil {
			return TransitionResult{}, fmt.Errorf("update HIGH_LATENCY node %s: %w", key, err)
		}
		return TransitionResult{Action: action, NodeKey: key, Reason: reason}, nil
	}

	// Healthy OK
	consecOK := row.ConsecutiveOK + 1
	ipChanged := oldExitIP != "" && outcome.ExitIP != "" && outcome.ExitIP != oldExitIP
	restored := oldExcluded != 0 && (ipChanged || consecOK >= recoveryOKCount)
	newExcluded := oldExcluded
	if restored {
		newExcluded = 0
	}
	newStatus := row.Status
	newReason := row.BlockedReason
	if oldExcluded == 0 || restored {
		newStatus = "OK"
		newReason = ""
	}

	if _, err := s.db.Exec(
		`UPDATE nodes SET
			status = ?, exit_ip = ?, cf_loc = ?,
			consecutive_blocked = 0, consecutive_ok = ?, consecutive_high_latency = 0,
			last_probe_at = ?, blocked_reason = ?, excluded = ?, latency_ms = ?
		WHERE node_key = ?`,
		newStatus, newExitIP, newCFLoc, consecOK, ts, newReason, newExcluded, outcome.LatencyMS, key,
	); err != nil {
		return TransitionResult{}, fmt.Errorf("update OK node %s: %w", key, err)
	}

	if restored {
		reason := fmt.Sprintf("ok_x%d", consecOK)
		if ipChanged {
			reason = fmt.Sprintf("ip_changed:%s->%s", oldExitIP, outcome.ExitIP)
		}
		return TransitionResult{Action: "restored", NodeKey: key, Reason: reason}, nil
	}
	return TransitionResult{Action: "none", NodeKey: key}, nil
}

// SetExcluded updates the excluded flag for a node.
func (s *Store) SetExcluded(nodeKey string, excluded bool) error {
	val := 0
	if excluded {
		val = 1
	}
	if _, err := s.db.Exec(`UPDATE nodes SET excluded = ? WHERE node_key = ?`, val, nodeKey); err != nil {
		return fmt.Errorf("set excluded %s=%d: %w", nodeKey, val, err)
	}
	return nil
}
