"""Isolated mihomo sidecar manager and multi-dimensional Google geo-block prober."""

from __future__ import annotations

from pathlib import Path
import subprocess
import time
from typing import Any
from urllib.parse import urlparse
import logging

import httpx
import yaml

from state import ProbeOutcome

logger = logging.getLogger("ai_node_guard")

DESKTOP_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

CF_TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
GEMINI_API_URL = "https://generativelanguage.googleapis.com/v1beta/models"
GEMINI_WEB_URL = "https://gemini.google.com/app"
GOOGLE_WEB_URL = "https://www.google.com/"


def parse_cf_trace(text: str) -> tuple[str, str]:
    """Extract (ip, loc) from Cloudflare cdn-cgi/trace response."""
    ip = ""
    loc = ""
    for line in text.splitlines():
        if line.startswith("ip="):
            ip = line.split("=", 1)[1].strip()
        elif line.startswith("loc="):
            loc = line.split("=", 1)[1].strip().upper()
    return ip, loc


def check_gemini_api_blocked(status_code: int, body: str) -> bool:
    """Return True when Gemini API explicitly reports unsupported user location."""
    lower = body.lower()
    if "user location is not supported for the api use" in lower:
        return True
    if status_code in (400, 403) and "failed_precondition" in lower and "location" in lower:
        return True
    return False


def check_gemini_web_blocked(final_url: str, body: str) -> str | None:
    """Return block reason if gemini.google.com indicates region unavailability."""
    parsed = urlparse(final_url)
    if "support.google.com" in parsed.netloc:
        return f"gemini_web_redirect:{parsed.netloc}{parsed.path}"
    lower = body.lower()
    for marker in (
        "gemini isn't currently supported in your country",
        "gemini is not currently supported in your country",
        "not available in your country",
        "isn't available in your country",
    ):
        if marker in lower:
            return "gemini_web_region_unavailable"
    return None


def check_google_web_redirect(final_url: str) -> str | None:
    """Return block reason if www.google.com redirects to google.cn or google.com.hk."""
    host = urlparse(final_url).netloc.lower()
    if host.endswith("google.cn") or host.endswith("google.com.hk"):
        return f"google_redirect:{host}"
    return None


class MihomoSidecar:
    """Context manager running an isolated mihomo instance for node probing."""

    def __init__(
        self,
        binary_path: Path,
        work_dir: Path,
        proxies: list[dict[str, Any]],
        mixed_port: int = 17890,
        controller_port: int = 19090,
        startup_timeout: float = 15.0,
    ) -> None:
        self.binary_path = binary_path
        self.work_dir = work_dir
        self.proxies = proxies
        self.mixed_port = mixed_port
        self.controller_port = controller_port
        self.startup_timeout = startup_timeout
        self.proc: subprocess.Popen[str] | None = None
        self.controller_url = f"http://127.0.0.1:{controller_port}"
        self.proxy_url = f"http://127.0.0.1:{mixed_port}"

    def __enter__(self) -> "MihomoSidecar":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def start(self) -> None:
        if not self.binary_path.exists():
            raise FileNotFoundError(f"mihomo binary not found: {self.binary_path}")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        cfg = {
            "mixed-port": self.mixed_port,
            "allow-lan": False,
            "mode": "global",
            "log-level": "warning",
            "ipv6": False,
            "external-controller": f"127.0.0.1:{self.controller_port}",
            "proxies": self.proxies,
        }
        cfg_path = self.work_dir / "config.yaml"
        with cfg_path.open("w", encoding="utf-8") as fh:
            yaml.safe_dump(cfg, fh, allow_unicode=True, sort_keys=False)

        self.proc = subprocess.Popen(
            [str(self.binary_path), "-d", str(self.work_dir), "-f", str(cfg_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                output = self.proc.stdout.read() if self.proc.stdout else ""
                raise RuntimeError(f"mihomo exited prematurely ({self.proc.returncode}): {output}")
            try:
                resp = httpx.get(f"{self.controller_url}/version", timeout=1.0, trust_env=False)
                if resp.status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)

        self.stop()
        raise TimeoutError(f"mihomo controller did not become ready within {self.startup_timeout}s")

    def stop(self) -> None:
        if self.proc is None:
            return
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
        self.proc = None

    def select_proxy(self, proxy_name: str) -> None:
        resp = httpx.put(
            f"{self.controller_url}/proxies/GLOBAL",
            json={"name": proxy_name},
            timeout=5.0,
            trust_env=False,
        )
        resp.raise_for_status()


def probe_via_proxy(
    proxy_url: str,
    timeout_seconds: float,
    blocked_regions: set[str],
) -> ProbeOutcome:
    """Run multi-dimensional geo-block probe through the given HTTP proxy URL."""
    headers = {"User-Agent": DESKTOP_UA, "Accept-Language": "en-US,en;q=0.9"}
    exit_ip = ""
    cf_loc = ""

    try:
        with httpx.Client(
            proxies=proxy_url,
            timeout=timeout_seconds,
            follow_redirects=True,
            headers=headers,
            trust_env=False,
        ) as client:
            # 1. Cloudflare trace: real exit IP + region code (loc)
            cf_resp = client.get(CF_TRACE_URL)
            cf_resp.raise_for_status()
            exit_ip, cf_loc = parse_cf_trace(cf_resp.text)
            if cf_loc and cf_loc in blocked_regions:
                return ProbeOutcome("BLOCKED_GEO", exit_ip, cf_loc, f"cf_trace_loc:{cf_loc}")

            # 2. Google Gemini API location check
            api_resp = client.get(GEMINI_API_URL)
            if check_gemini_api_blocked(api_resp.status_code, api_resp.text):
                return ProbeOutcome("BLOCKED_GEO", exit_ip, cf_loc, "gemini_api_location_unsupported")

            # 3. Gemini Web app check
            gem_resp = client.get(GEMINI_WEB_URL)
            gem_reason = check_gemini_web_blocked(str(gem_resp.url), gem_resp.text)
            if gem_reason:
                return ProbeOutcome("BLOCKED_GEO", exit_ip, cf_loc, gem_reason)

            # 4. Google Search redirect check
            goo_resp = client.get(GOOGLE_WEB_URL)
            goo_reason = check_google_web_redirect(str(goo_resp.url))
            if goo_reason:
                return ProbeOutcome("BLOCKED_GEO", exit_ip, cf_loc, goo_reason)

            return ProbeOutcome("OK", exit_ip, cf_loc, "")

    except (httpx.HTTPError, OSError) as exc:
        return ProbeOutcome("TEMP_ERROR", exit_ip, cf_loc, f"network_error:{type(exc).__name__}")
