"""Unit tests for ai-node-guard."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "egress_guard"))

from common import node_key_from_proxy
import guard
from prober import (
    check_gemini_api_blocked,
    check_gemini_web_blocked,
    check_google_web_redirect,
    parse_cf_trace,
)
from state import ProbeOutcome, StateStore
from sync import render_operator_script


class TestCommonAndProber(unittest.TestCase):
    def test_node_key_from_proxy(self) -> None:
        self.assertEqual(
            node_key_from_proxy({"server": "us1.example.com", "port": 443}),
            "us1.example.com:443",
        )
        self.assertEqual(
            node_key_from_proxy(
                {
                    "server": "cdn.example.com",
                    "port": 443,
                    "ws-opts": {"headers": {"Host": "node1.example.org"}},
                }
            ),
            "cdn.example.com:443|node1.example.org",
        )

    def test_parse_cf_trace(self) -> None:
        text = "fl=12f34\nip=1.2.3.4\nts=1700000\nloc=US\n"
        self.assertEqual(parse_cf_trace(text), ("1.2.3.4", "US"))

    def test_gemini_api_blocked(self) -> None:
        self.assertTrue(
            check_gemini_api_blocked(
                400, '{"error":{"message":"User location is not supported for the API use."}}'
            )
        )
        self.assertFalse(
            check_gemini_api_blocked(400, '{"error":{"message":"API key not valid."}}')
        )

    def test_gemini_web_and_google_redirect(self) -> None:
        self.assertIsNotNone(
            check_gemini_web_blocked("https://support.google.com/gemini/answer/13575153", "")
        )
        self.assertIsNone(check_gemini_web_blocked("https://gemini.google.com/app", "<html>Gemini</html>"))
        self.assertIsNotNone(check_google_web_redirect("https://www.google.com.hk/"))
        self.assertIsNone(check_google_web_redirect("https://www.google.com/?gws_rd=ssl"))


class TestStateStore(unittest.TestCase):
    def test_debounce_temp_error_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = StateStore(Path(tmp) / "state.db")
            proxy = {"name": "[AI专用] US-1", "server": "us1.example.com", "port": 443}

            # TEMP_ERROR does not increment blocked count
            t0 = store.record_probe(proxy, ProbeOutcome("TEMP_ERROR", reason="timeout"))
            self.assertEqual(t0.action, "none")
            self.assertEqual(store.get_node("us1.example.com:443")["consecutive_blocked"], 0)

            # First BLOCKED_GEO -> suspect
            t1 = store.record_probe(proxy, ProbeOutcome("BLOCKED_GEO", "9.9.9.9", "CN", "cf_trace_loc:CN"))
            self.assertEqual(t1.action, "suspect")

            # Second BLOCKED_GEO -> exclude_candidate
            t2 = store.record_probe(proxy, ProbeOutcome("BLOCKED_GEO", "9.9.9.9", "CN", "cf_trace_loc:CN"))
            self.assertEqual(t2.action, "exclude_candidate")
            store.set_excluded("us1.example.com:443", True)

            # Recovery on IP change
            t3 = store.record_probe(proxy, ProbeOutcome("OK", "8.8.8.8", "US", ""))
            self.assertEqual(t3.action, "restored")
            self.assertEqual(store.get_node("us1.example.com:443")["excluded"], 0)
            store.close()


class TestSyncAndCircuitBreaker(unittest.TestCase):
    def test_render_operator_script(self) -> None:
        tpl = Path(__file__).resolve().parent.parent / "src" / "egress_guard" / "sub_store_operator.js"
        rendered = render_operator_script(tpl, {"b.com:443", "a.com:443"})
        self.assertIn('new Set(["a.com:443", "b.com:443"])', rendered)
        self.assertNotIn("/* __BLOCKED_KEYS__ */", rendered)

    def test_circuit_breaker_stops_exclusion(self) -> None:
        proxies = [
            {"name": "[AI专用] Node-1", "server": "n1.test", "port": 443},
            {"name": "[AI专用] Node-2", "server": "n2.test", "port": 443},
            {"name": "[AI专用] Node-3", "server": "n3.test", "port": 443},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "_base_dir": tmp,
                "sync_mode": "substore_only",
                "database": {"path": "state.db"},
                "mihomo": {"binary": "mihomo", "work_dir": "mihomo_wd"},
                "probe": {
                    "include_pattern": "(?i)(AI专用|AI风控排除)",
                    "confirm_blocked_count": 1,
                    "recovery_ok_count": 2,
                    "recovery_interval_hours": 6,
                    "timeout_seconds": 5,
                    "blocked_countries": ["CN", "HK"],
                },
                "circuit_breaker": {"min_healthy_nodes": 2},
                "gotify": {"enabled": False},
            }

            class FakeSidecar:
                def __init__(self, *args, **kwargs):
                    self.proxy_url = "http://127.0.0.1:17890"

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    pass

                def select_proxy(self, name: str) -> None:
                    pass

            with (
                patch.object(guard, "fetch_substore_yaml", return_value=({"proxies": proxies}, "")),
                patch.object(guard, "MihomoSidecar", FakeSidecar),
                patch.object(
                    guard,
                    "probe_via_proxy",
                    return_value=ProbeOutcome("BLOCKED_GEO", "1.1.1.1", "HK", "cf_trace_loc:HK"),
                ),
                patch.object(guard, "sync_all") as mock_sync,
                patch.object(guard, "send_gotify") as mock_gotify,
            ):
                rc = guard.run_guard(cfg)
                self.assertEqual(rc, 0)
                # 3 nodes total, min_healthy_nodes=2 -> only 1 node can be excluded!
                mock_sync.assert_called_once()
                excluded_arg = mock_sync.call_args[0][1]
                self.assertEqual(len(excluded_arg), 1)
                mock_gotify.assert_called_once()
                self.assertIn("熔断告警", mock_gotify.call_args[1]["title"])


if __name__ == "__main__":
    unittest.main()
