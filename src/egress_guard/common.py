"""Shared configuration, node identity, time, and notification helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import logging

import httpx
import yaml

UTC8 = timezone(timedelta(hours=8))
logger = logging.getLogger("ai_node_guard")


def now_utc8() -> datetime:
    """Return current timezone-aware datetime in UTC+8."""
    return datetime.now(UTC8)


def now_utc8_str() -> str:
    """Return current UTC+8 timestamp formatted as YYYY-MM-DD HH:MM:SS."""
    return now_utc8().strftime("%Y-%m-%d %H:%M:%S")


def resolve_path(base_dir: Path, raw_path: str) -> Path:
    """Resolve a relative path against base_dir, leaving absolute paths unchanged."""
    path = Path(raw_path)
    return path if path.is_absolute() else (base_dir / path)


def load_config(config_path: Path) -> dict[str, Any]:
    """Load YAML configuration and attach resolved base_dir."""
    with config_path.open("r", encoding="utf-8") as fh:
        cfg = yaml.safe_load(fh)
    if not isinstance(cfg, dict):
        raise ValueError(f"Invalid config structure in {config_path}")
    cfg["_base_dir"] = str(config_path.resolve().parent)
    return cfg


def extract_ws_host(proxy: dict[str, Any]) -> str:
    """Extract WebSocket Host header from a ClashMeta proxy dict if present."""
    ws_opts = proxy.get("ws-opts") or {}
    if not isinstance(ws_opts, dict):
        return ""
    headers = ws_opts.get("headers") or {}
    if not isinstance(headers, dict):
        return ""
    return str(headers.get("Host") or headers.get("host") or "").strip()


def node_key_from_proxy(proxy: dict[str, Any]) -> str:
    """Build stable node identifier from server, port, and optional ws Host."""
    server = str(proxy.get("server") or "").strip()
    port = str(proxy.get("port") or "").strip()
    base = f"{server}:{port}"
    ws_host = extract_ws_host(proxy)
    return f"{base}|{ws_host}" if ws_host else base


def send_gotify(cfg: dict[str, Any], title: str, message: str, priority: int = 5) -> bool:
    """Send notification to Gotify if enabled. Returns True on success."""
    gotify = cfg.get("gotify") or {}
    if not gotify.get("enabled"):
        return False
    url = str(gotify.get("url") or "").rstrip("/")
    token = str(gotify.get("token") or "").strip()
    if not url or not token or token.startswith("<"):
        logger.warning("Gotify enabled but URL/token not configured")
        return False

    endpoint = f"{url}/message?token={token}"
    timeout = float(gotify.get("timeout_seconds", 10))
    try:
        resp = httpx.post(
            endpoint,
            json={"title": title, "message": message, "priority": priority},
            timeout=timeout,
            trust_env=False,
        )
        resp.raise_for_status()
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Gotify notification failed: %s", exc)
        return False
