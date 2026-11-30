"""Main orchestrator and CLI for ai-node-guard."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
import re
import sys
from typing import Any

from common import load_config, node_key_from_proxy, now_utc8_str, resolve_path, send_gotify
from prober import MihomoSidecar, probe_via_proxy
from state import StateStore
from sync import fetch_substore_yaml, sync_all

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("ai_node_guard")


def run_guard(
    cfg: dict[str, Any],
    dry_run: bool = False,
    force_sync: bool = False,
    probe_excluded: bool = False,
    limit: int = 0,
) -> int:
    """Execute one full probe -> state transition -> sync cycle."""
    base_dir = Path(cfg["_base_dir"])
    db_path = resolve_path(base_dir, cfg["database"]["path"])
    state = StateStore(db_path)

    try:
        parsed_yaml, _ = fetch_substore_yaml(cfg)
        all_proxies: list[dict[str, Any]] = parsed_yaml["proxies"]
        pattern = re.compile(cfg["probe"].get("include_pattern", r"(?i)(AI专用|AI风控排除)"))
        candidates = [p for p in all_proxies if pattern.search(str(p.get("name") or ""))]
        if not candidates:
            logger.warning("No candidate AI proxies matched pattern; aborting")
            return 1

        for p in candidates:
            state.upsert_node_metadata(p)

        probe_cfg = cfg["probe"]
        recovery_hours = float(probe_cfg.get("recovery_interval_hours", 6))
        confirm_count = int(probe_cfg.get("confirm_blocked_count", 2))
        recovery_ok_count = int(probe_cfg.get("recovery_ok_count", 2))
        timeout_sec = float(probe_cfg.get("timeout_seconds", 10))
        blocked_regions = {str(c).upper() for c in probe_cfg.get("blocked_regions", [])}

        to_probe: list[dict[str, Any]] = []
        current_excluded = state.get_excluded_keys()
        for p in candidates:
            key = node_key_from_proxy(p)
            if key in current_excluded and not probe_excluded:
                if not state.should_probe_excluded(key, recovery_hours):
                    continue
            to_probe.append(p)

        if limit > 0:
            to_probe = to_probe[:limit]

        logger.info(
            "Candidates: %d total, %d excluded, %d scheduled for probing",
            len(candidates),
            len(current_excluded),
            len(to_probe),
        )

        exclude_candidates: dict[str, tuple[str, str]] = {}  # key -> (name, reason)
        restored_nodes: list[tuple[str, str, str]] = []  # (key, name, reason)
        blocked_exit_ips: set[str] = set()
        active_exit_ips: dict[str, list[tuple[str, str]]] = {}  # exit_ip -> [(key, name)]

        if to_probe:
            mihomo_cfg = cfg["mihomo"]
            with MihomoSidecar(
                binary_path=resolve_path(base_dir, mihomo_cfg["binary"]),
                work_dir=resolve_path(base_dir, mihomo_cfg["work_dir"]),
                proxies=candidates,
                mixed_port=int(mihomo_cfg.get("mixed_port", 17890)),
                controller_port=int(mihomo_cfg.get("controller_port", 19090)),
                startup_timeout=float(mihomo_cfg.get("startup_timeout_seconds", 15)),
            ) as sidecar:
                for idx, proxy in enumerate(to_probe, start=1):
                    name = str(proxy.get("name") or "")
                    key = node_key_from_proxy(proxy)
                    sidecar.select_proxy(name)
                    outcome = probe_via_proxy(sidecar.proxy_url, timeout_sec, blocked_regions)
                    trans = state.record_probe(proxy, outcome, confirm_count, recovery_ok_count)

                    if trans.action == "suspect" and confirm_count > 1:
                        logger.info("[%d/%d] %s suspect (%s), re-probing...", idx, len(to_probe), name, outcome.reason)
                        outcome = probe_via_proxy(sidecar.proxy_url, timeout_sec, blocked_regions)
                        trans = state.record_probe(proxy, outcome, confirm_count, recovery_ok_count)

                    logger.info(
                        "[%d/%d] %s (%s) -> %s ip=%s loc=%s %s",
                        idx,
                        len(to_probe),
                        name,
                        key,
                        outcome.result,
                        outcome.exit_ip or "-",
                        outcome.cf_loc or "-",
                        outcome.reason,
                    )

                    if trans.action == "exclude_candidate":
                        exclude_candidates[key] = (name, trans.reason)
                        if outcome.exit_ip:
                            blocked_exit_ips.add(outcome.exit_ip)
                    elif trans.action == "restored":
                        restored_nodes.append((key, name, trans.reason))
                    elif outcome.result == "OK" and outcome.exit_ip and key not in current_excluded:
                        active_exit_ips.setdefault(outcome.exit_ip, []).append((key, name))

        # Propagate confirmed blocked exit_ips to other active nodes sharing the same exit IP
        for ip in blocked_exit_ips:
            for key, name in active_exit_ips.get(ip, []):
                if key not in exclude_candidates:
                    exclude_candidates[key] = (name, f"shared_blocked_exit_ip:{ip}")

        # Apply exclusions with circuit breaker protection
        min_healthy = int(cfg.get("circuit_breaker", {}).get("min_healthy_nodes", 2))
        new_excluded = set(state.get_excluded_keys())
        newly_excluded: list[tuple[str, str, str]] = []
        circuit_breaker_hit = False

        for key, (name, reason) in exclude_candidates.items():
            if key in new_excluded:
                continue
            remaining_healthy = len(candidates) - (len(new_excluded) + 1)
            if remaining_healthy < min_healthy:
                circuit_breaker_hit = True
                logger.error(
                    "Circuit breaker triggered: excluding %s would leave %d < %d healthy nodes",
                    name,
                    remaining_healthy,
                    min_healthy,
                )
                break
            if not dry_run:
                state.set_excluded(key, True)
            new_excluded.add(key)
            newly_excluded.append((key, name, reason))

        changed = (new_excluded != current_excluded) or bool(restored_nodes) or bool(newly_excluded)
        if dry_run:
            logger.info(
                "Dry-run complete: newly_excluded=%d restored=%d circuit_breaker=%s",
                len(newly_excluded),
                len(restored_nodes),
                circuit_breaker_hit,
            )
            return 0

        if changed or force_sync:
            sync_all(cfg, new_excluded)

        if newly_excluded or restored_nodes or circuit_breaker_hit:
            lines = [f"时间 (UTC+8): {now_utc8_str()}"]
            if newly_excluded:
                lines.append(f"新增排除 ({len(newly_excluded)}):")
                lines.extend(f"- {name} ({key}): {reason}" for key, name, reason in newly_excluded)
            if restored_nodes:
                lines.append(f"自动恢复 ({len(restored_nodes)}):")
                lines.extend(f"- {name} ({key}): {reason}" for key, name, reason in restored_nodes)
            if circuit_breaker_hit:
                lines.append(f"⚠️ 触发熔断保护：剩余健康节点已达下限 ({min_healthy})，已停止继续排除！")
            lines.append(f"当前健康 AI 节点: {len(candidates) - len(new_excluded)}/{len(candidates)}")
            send_gotify(
                cfg,
                title="AI Node Guard 状态变更" if not circuit_breaker_hit else "⚠️ AI Node Guard 熔断告警",
                message="\n".join(lines),
                priority=8 if circuit_breaker_hit else 5,
            )

        return 0
    finally:
        state.close()


def print_status(cfg: dict[str, Any]) -> int:
    """Print current SQLite node state summary."""
    base_dir = Path(cfg["_base_dir"])
    state = StateStore(resolve_path(base_dir, cfg["database"]["path"]))
    try:
        rows = state.get_all_nodes()
        excluded = sum(1 for r in rows if r["excluded"])
        print(f"Total tracked nodes: {len(rows)}, excluded: {excluded}")
        for r in rows:
            flag = "EXCLUDED" if r["excluded"] else "ACTIVE"
            print(
                f"  [{flag}] {r['name']} | key={r['node_key']} | status={r['status']} "
                f"| ip={r['exit_ip'] or '-'} | loc={r['cf_loc'] or '-'} "
                f"| last={r['last_probe_at'] or '-'} | reason={r['blocked_reason'] or '-'}"
            )
        return 0
    finally:
        state.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI Node Guard")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--dry-run", action="store_true", help="Probe only, do not mutate DB exclusion or sync")
    parser.add_argument("--force-sync", action="store_true", help="Force Sub-Store/OpenClash sync")
    parser.add_argument("--probe-excluded", action="store_true", help="Force re-probing all excluded nodes")
    parser.add_argument("--limit", type=int, default=0, help="Limit number of nodes probed in this run")
    parser.add_argument("--status", action="store_true", help="Show tracked node states and exit")
    args = parser.parse_args(argv)

    cfg = load_config(Path(args.config).resolve())
    if args.status:
        return print_status(cfg)
    return run_guard(
        cfg,
        dry_run=args.dry_run,
        force_sync=args.force_sync,
        probe_excluded=args.probe_excluded,
        limit=args.limit,
    )


if __name__ == "__main__":
    sys.exit(main())
