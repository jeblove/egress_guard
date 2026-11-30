"""Sub-Store operator synchronization, YAML validation, and optional OpenClash safe sync."""

from __future__ import annotations

import json
import logging
from pathlib import Path
import subprocess
import time
from typing import Any

import httpx
import yaml

from common import resolve_path

logger = logging.getLogger("ai_node_guard")


def _substore_url(cfg: dict[str, Any], suffix: str) -> str:
    sub = cfg["substore"]
    base = str(sub["base_url"]).rstrip("/")
    bpath = "/" + str(sub["backend_path"]).strip("/")
    return f"{base}{bpath}/{suffix.lstrip('/')}"


def fetch_substore_yaml(cfg: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Download ClashMeta YAML from Sub-Store collection and validate syntax."""
    collection = cfg["substore"]["collection"]
    timeout = float(cfg["substore"].get("timeout_seconds", 15))
    url = _substore_url(cfg, f"download/collection/{collection}?target=ClashMeta")
    resp = httpx.get(url, timeout=timeout, trust_env=False)
    resp.raise_for_status()
    raw = resp.text
    parsed = yaml.safe_load(raw)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("proxies"), list) or not parsed["proxies"]:
        raise ValueError(f"Invalid or empty ClashMeta YAML from Sub-Store collection {collection}")
    return parsed, raw


def render_operator_script(template_path: Path, blocked_keys: set[str]) -> str:
    """Inject sorted blocked keys JSON array into sub_store_operator.js template."""
    template = template_path.read_text(encoding="utf-8")
    placeholder = "/* __BLOCKED_KEYS__ */"
    if placeholder not in template:
        raise ValueError(f"Placeholder {placeholder!r} not found in {template_path}")
    keys_json = json.dumps(sorted(blocked_keys), ensure_ascii=False)
    return template.replace(placeholder, keys_json)


def update_substore_collection(cfg: dict[str, Any], blocked_keys: set[str]) -> str:
    """Update Sub-Store collection Script Operator and validate generated YAML."""
    sub = cfg["substore"]
    collection = sub["collection"]
    operator_id = sub.get("operator_id", "ai-node-guard-filter")
    operator_name = sub.get("operator_name", "ai-node-guard")
    timeout = float(sub.get("timeout_seconds", 15))
    template_path = Path(__file__).resolve().parent / "sub_store_operator.js"
    script_content = render_operator_script(template_path, blocked_keys)

    col_url = _substore_url(cfg, f"api/collection/{collection}")
    get_resp = httpx.get(col_url, timeout=timeout, trust_env=False)
    get_resp.raise_for_status()
    payload = get_resp.json()
    if payload.get("status") != "success" or not isinstance(payload.get("data"), dict):
        raise RuntimeError(f"Unexpected Sub-Store collection GET response: {payload}")

    col_data = payload["data"]
    process = list(col_data.get("process") or [])
    op_entry = {
        "type": "Script Operator",
        "args": {
            "content": script_content,
            "mode": "script",
            "arguments": {},
        },
        "customName": operator_name,
        "id": operator_id,
        "disabled": False,
    }

    replaced = False
    for idx, item in enumerate(process):
        if item.get("id") == operator_id or item.get("customName") == operator_name:
            process[idx] = op_entry
            replaced = True
            break
    if not replaced:
        process.append(op_entry)

    col_data["process"] = process
    patch_resp = httpx.patch(col_url, json=col_data, timeout=timeout, trust_env=False)
    patch_resp.raise_for_status()
    patch_json = patch_resp.json()
    if patch_json.get("status") != "success":
        raise RuntimeError(f"Sub-Store collection PATCH failed: {patch_json}")

    _, raw_yaml = fetch_substore_yaml(cfg)
    logger.info("Sub-Store updated (%d blocked keys) and ClashMeta YAML validated", len(blocked_keys))
    return raw_yaml


def _run_remote_ssh(host_cfg: dict[str, Any], remote_cmd: str, stdin_data: str | None = None) -> str:
    """Execute a command on an OpenClash router (direct or via jump host)."""
    inner_cmd = [
        "ssh",
        *[str(x) for x in host_cfg.get("ssh_options", [])],
        str(host_cfg["ssh_host"]),
        remote_cmd,
    ]
    if host_cfg.get("jump_host"):
        import shlex

        quoted_inner = " ".join(shlex.quote(arg) for arg in inner_cmd)
        cmd = [
            "ssh",
            *[str(x) for x in host_cfg.get("jump_options", [])],
            str(host_cfg["jump_host"]),
            quoted_inner,
        ]
    else:
        cmd = inner_cmd

    proc = subprocess.run(
        cmd,
        input=stdin_data,
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"SSH failed on {host_cfg['name']} (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    return proc.stdout


def sync_openclash_host(host_cfg: dict[str, Any], raw_yaml: str, rollback_delay: int) -> None:
    """Safely update OpenClash provider YAML with backup, syntax check, and auto-rollback."""
    name = host_cfg["name"]
    provider = host_cfg["provider_path"]
    config_path = host_cfg["config_path"]
    clash_bin = host_cfg.get("clash_bin", "/etc/openclash/clash")
    clash_dir = host_cfg.get("clash_dir", "/etc/openclash")
    ts = int(time.time())
    backup_path = f"{provider}.bak.{ts}"
    new_path = f"{provider}.new.{ts}"
    flag_path = f"/tmp/ai_node_guard_rollback_{ts}.flag"

    # 1. Upload candidate YAML to .new file
    _run_remote_ssh(host_cfg, f"cat > {new_path}", stdin_data=raw_yaml)

    # 2. Backup existing provider, arm 2-minute auto-rollback, swap file, test syntax, reload
    apply_script = (
        f"set -e; "
        f"if [ -f {provider} ]; then cp -a {provider} {backup_path}; fi; "
        f"touch {flag_path}; "
        f"nohup sh -c 'sleep {rollback_delay} && if [ -f {flag_path} ]; then "
        f"if [ -f {backup_path} ]; then cp -a {backup_path} {provider}; fi; "
        f"/etc/init.d/openclash reload >/dev/null 2>&1 || true; "
        f"rm -f {flag_path}; fi' >/dev/null 2>&1 & "
        f"mv {new_path} {provider}; "
        f"{clash_bin} -t -d {clash_dir} -f {config_path}; "
        f"/etc/init.d/openclash reload"
    )
    try:
        _run_remote_ssh(host_cfg, apply_script)
        # 3. Verify OpenClash process is running after reload, then cancel rollback
        _run_remote_ssh(
            host_cfg,
            f"sleep 3 && pgrep -f 'clash' >/dev/null && rm -f {flag_path}",
        )
        logger.info("OpenClash host %s synced and verified; auto-rollback cancelled", name)
    except Exception:
        # Attempt immediate restore if apply/verify failed
        try:
            _run_remote_ssh(
                host_cfg,
                f"if [ -f {backup_path} ]; then cp -a {backup_path} {provider}; fi; "
                f"/etc/init.d/openclash reload >/dev/null 2>&1 || true; rm -f {flag_path}",
            )
        except Exception as restore_exc:  # noqa: BLE001
            logger.error("Immediate restore failed on %s (auto-rollback armed): %s", name, restore_exc)
        raise


def sync_all(cfg: dict[str, Any], blocked_keys: set[str]) -> None:
    """Update Sub-Store and optionally sync OpenClash hosts based on sync_mode."""
    raw_yaml = update_substore_collection(cfg, blocked_keys)
    sync_mode = cfg.get("sync_mode", "substore_only")
    if sync_mode == "substore_only":
        logger.info("sync_mode=substore_only; OpenClash will pull updates on its interval")
        return
    if sync_mode != "substore_and_openclash":
        raise ValueError(f"Unsupported sync_mode: {sync_mode}")

    oc_cfg = cfg.get("openclash") or {}
    rollback_delay = int(oc_cfg.get("rollback_delay_seconds", 120))
    for host_cfg in oc_cfg.get("hosts", []):
        sync_openclash_host(host_cfg, raw_yaml, rollback_delay)
