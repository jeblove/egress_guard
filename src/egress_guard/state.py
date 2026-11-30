"""SQLite state store and node health/exclusion state machine."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
import sqlite3
from typing import Any

from common import UTC8, extract_ws_host, node_key_from_proxy, now_utc8, now_utc8_str


@dataclass
class ProbeOutcome:
    """Result of a single node probe."""

    result: str  # OK | BLOCKED_GEO | TEMP_ERROR
    exit_ip: str = ""
    cf_loc: str = ""
    reason: str = ""


@dataclass
class TransitionResult:
    """Actionable summary of a state update."""

    action: str  # none | suspect | exclude_candidate | restored
    node_key: str
    reason: str = ""


class StateStore:
    """Manages node states and probe logs in SQLite."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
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
                excluded INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS probe_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                node_key TEXT NOT NULL,
                node_name TEXT NOT NULL,
                result TEXT NOT NULL,
                exit_ip TEXT NOT NULL DEFAULT '',
                cf_loc TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_probe_logs_ts ON probe_logs(ts);
            CREATE INDEX IF NOT EXISTS idx_probe_logs_key ON probe_logs(node_key);
            """
        )
        self.conn.commit()

    def upsert_node_metadata(self, proxy: dict[str, Any]) -> str:
        """Ensure node exists in table and return its node_key."""
        key = node_key_from_proxy(proxy)
        name = str(proxy.get("name") or "")
        server = str(proxy.get("server") or "")
        port = int(proxy.get("port") or 0)
        ws_host = extract_ws_host(proxy)
        self.conn.execute(
            """
            INSERT INTO nodes (node_key, name, server, port, ws_host)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(node_key) DO UPDATE SET
                name = excluded.name,
                server = excluded.server,
                port = excluded.port,
                ws_host = excluded.ws_host
            """,
            (key, name, server, port, ws_host),
        )
        self.conn.commit()
        return key

    def get_node(self, node_key: str) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM nodes WHERE node_key = ?", (node_key,)
        ).fetchone()

    def get_all_nodes(self) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM nodes ORDER BY node_key").fetchall()

    def get_excluded_keys(self) -> set[str]:
        rows = self.conn.execute("SELECT node_key FROM nodes WHERE excluded = 1").fetchall()
        return {row["node_key"] for row in rows}

    def should_probe_excluded(self, node_key: str, recovery_interval_hours: float) -> bool:
        """Return True if an excluded node is due for a recovery re-probe."""
        row = self.get_node(node_key)
        if row is None or not row["last_probe_at"]:
            return True
        try:
            last_dt = datetime.strptime(row["last_probe_at"], "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=UTC8
            )
        except ValueError:
            return True
        return (now_utc8() - last_dt) >= timedelta(hours=recovery_interval_hours)

    def record_probe(
        self,
        proxy: dict[str, Any],
        outcome: ProbeOutcome,
        confirm_blocked_count: int = 2,
        recovery_ok_count: int = 2,
    ) -> TransitionResult:
        """Persist probe outcome and evaluate state transition."""
        key = self.upsert_node_metadata(proxy)
        row = self.get_node(key)
        assert row is not None
        ts = now_utc8_str()
        name = str(proxy.get("name") or "")

        self.conn.execute(
            """
            INSERT INTO probe_logs (ts, node_key, node_name, result, exit_ip, cf_loc, reason)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (key_ts := ts, key, name, outcome.result, outcome.exit_ip, outcome.cf_loc, outcome.reason),
        )

        old_excluded = int(row["excluded"])
        old_exit_ip = str(row["exit_ip"] or "")
        new_exit_ip = outcome.exit_ip or old_exit_ip
        new_cf_loc = outcome.cf_loc or str(row["cf_loc"] or "")

        if outcome.result == "TEMP_ERROR":
            status = "BLOCKED_GEO" if old_excluded else "TEMP_ERROR"
            self.conn.execute(
                """
                UPDATE nodes SET
                    status = ?,
                    last_probe_at = ?
                WHERE node_key = ?
                """,
                (status, key_ts, key),
            )
            self.conn.commit()
            return TransitionResult(action="none", node_key=key, reason=outcome.reason)

        if outcome.result == "BLOCKED_GEO":
            consec_blocked = int(row["consecutive_blocked"]) + 1
            if old_excluded:
                status = "BLOCKED_GEO"
                action = "none"
            elif consec_blocked >= confirm_blocked_count:
                status = "BLOCKED_GEO"
                action = "exclude_candidate"
            else:
                status = "SUSPECT"
                action = "suspect"

            self.conn.execute(
                """
                UPDATE nodes SET
                    status = ?,
                    exit_ip = ?,
                    cf_loc = ?,
                    consecutive_blocked = ?,
                    consecutive_ok = 0,
                    last_probe_at = ?,
                    last_blocked_at = ?,
                    blocked_reason = ?
                WHERE node_key = ?
                """,
                (status, new_exit_ip, new_cf_loc, consec_blocked, key_ts, key_ts, outcome.reason, key),
            )
            self.conn.commit()
            return TransitionResult(action=action, node_key=key, reason=outcome.reason)

        # outcome.result == "OK"
        consec_ok = int(row["consecutive_ok"]) + 1
        ip_changed = bool(old_exit_ip and outcome.exit_ip and outcome.exit_ip != old_exit_ip)
        restored = bool(old_excluded and (ip_changed or consec_ok >= recovery_ok_count))
        new_excluded = 0 if restored else old_excluded
        new_status = "OK" if (not old_excluded or restored) else "BLOCKED_GEO"
        new_reason = "" if (not old_excluded or restored) else str(row["blocked_reason"] or "")

        self.conn.execute(
            """
            UPDATE nodes SET
                status = ?,
                exit_ip = ?,
                cf_loc = ?,
                consecutive_blocked = 0,
                consecutive_ok = ?,
                last_probe_at = ?,
                blocked_reason = ?,
                excluded = ?
            WHERE node_key = ?
            """,
            (new_status, new_exit_ip, new_cf_loc, consec_ok, key_ts, new_reason, new_excluded, key),
        )
        self.conn.commit()
        if restored:
            reason = f"ip_changed:{old_exit_ip}->{outcome.exit_ip}" if ip_changed else f"ok_x{consec_ok}"
            return TransitionResult(action="restored", node_key=key, reason=reason)
        return TransitionResult(action="none", node_key=key)

    def set_excluded(self, node_key: str, excluded: bool) -> None:
        self.conn.execute(
            "UPDATE nodes SET excluded = ? WHERE node_key = ?",
            (1 if excluded else 0, node_key),
        )
        self.conn.commit()
