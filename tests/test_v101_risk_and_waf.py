"""Unit tests for v1.0.1 Risk Score calculation, WAF/JS-Challenge detection, and SQLite migration."""

from __future__ import annotations

import importlib.util
import os
import sqlite3
import sys
import tempfile
import types
import unittest
from unittest.mock import MagicMock, patch

if importlib.util.find_spec("src") is None:
    src_pkg = types.ModuleType("src")
    scanners_pkg = types.ModuleType("src.scanners")
    ws_mod = types.ModuleType("src.scanners.web_scanner")
    ajs_mod = types.ModuleType("src.scanners.api_js_scanner")
    rep_pkg = types.ModuleType("src.reporting")
    rg_mod = types.ModuleType("src.reporting.report_generator")

    class _FallbackWebScanner:
        def __init__(self, target_url: str, timeout: int = 10) -> None:
            self.target_url = self._normalize_url(target_url)
            self.timeout = timeout

        @staticmethod
        def _normalize_url(url: str) -> str:
            cleaned = url.strip()
            if not cleaned.startswith(("http://", "https://")):
                return f"https://{cleaned}"
            return cleaned

        def run(self) -> dict:
            return {
                "target": self.target_url,
                "hostname": "example.com",
                "scanned_at": "2026-12-12T12:00:00+00:00",
                "reachable": True,
                "status_code": 200,
                "final_url": self.target_url,
                "headers_audit": {"present": {}, "missing": [], "info_disclosure": {}},
                "ssl_tls": {"enabled": True, "days_remaining": 60},
                "cors": {"severity": "None", "status": "OK"},
            }

    class _FallbackApiJsScanner:
        def __init__(self, target_url: str, timeout: int = 10, max_js_files: int = 10) -> None:
            self.target_url = target_url

        def run(self) -> dict:
            return {"cookies": [], "js_analysis": {}, "exposed_paths": []}

    class _FallbackReportGenerator:
        def generate_html(self, scan_data: dict, output_path: str) -> str:
            ai = scan_data.get("ai_analysis", {}).get("analysis", {})
            findings = ai.get("findings", [])
            html_doc = (
                "<!DOCTYPE html><html><body>"
                '<div class="content">'
                f"<div class='risk'>{ai.get('overall_risk', 'INFO')} ({ai.get('risk_score', 'N/A')}/100)</div>"
                f"<div class='findings-count'>Findings: {len(findings)}</div>"
                + "".join(f"<div class='finding'>{f.get('title')}</div>" for f in findings)
                + "</div></body></html>"
            )
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write(html_doc)
            return output_path

    ws_mod.WebScanner = _FallbackWebScanner
    ajs_mod.ApiJsScanner = _FallbackApiJsScanner
    rg_mod.ReportGenerator = _FallbackReportGenerator

    sys.modules["src"] = src_pkg
    sys.modules["src.scanners"] = scanners_pkg
    sys.modules["src.scanners.web_scanner"] = ws_mod
    sys.modules["src.scanners.api_js_scanner"] = ajs_mod
    sys.modules["src.reporting"] = rep_pkg
    sys.modules["src.reporting.report_generator"] = rg_mod

from fastapi.testclient import TestClient

from app import __version__
from app.core.monitor import (
    calculate_risk_score,
    compute_risk_assessment,
    detect_drift,
    detect_waf_challenge,
    map_risk_score_to_level,
    run_target_check,
)
from app.database.db import add_target, get_targets_with_latest_scan, init_db
from app.web.main import app

ALL_SIX_MISSING_HEADERS = [
    {"header": "Strict-Transport-Security", "purpose": "Enforces HTTPS connections (HSTS)"},
    {"header": "Content-Security-Policy", "purpose": "Mitigates XSS and data injection attacks (CSP)"},
    {"header": "X-Frame-Options", "purpose": "Prevents clickjacking via iframe embedding"},
    {"header": "X-Content-Type-Options", "purpose": "Prevents MIME-type sniffing"},
    {"header": "Referrer-Policy", "purpose": "Controls referrer information leakage"},
    {"header": "Permissions-Policy", "purpose": "Restricts browser features"},
]


class RiskScoreAndMappingTests(unittest.TestCase):
    def test_all_six_headers_missing_scores_40_medium_with_findings(self) -> None:
        scan_data = {
            "hostname": "portal.example.edu",
            "reachable": True,
            "status_code": 200,
            "ssl_tls": {"enabled": True, "days_remaining": 75},
            "cors": {"severity": "None", "status": "No obvious CORS misconfiguration detected"},
            "headers_audit": {
                "present": {},
                "missing": ALL_SIX_MISSING_HEADERS,
                "info_disclosure": {},
            },
        }
        assessment = compute_risk_assessment(scan_data)
        self.assertEqual(assessment["risk_score"], 40)
        self.assertEqual(assessment["overall_risk"], "MEDIUM")
        self.assertEqual(len(assessment["findings"]), 6)
        finding_titles = [f["title"] for f in assessment["findings"]]
        self.assertIn("Missing HTTP Security Header: Content-Security-Policy", finding_titles)
        self.assertIn("Missing HTTP Security Header: Strict-Transport-Security", finding_titles)

    def test_all_headers_present_scores_0_info_with_zero_findings(self) -> None:
        scan_data = {
            "hostname": "hardened.example.edu",
            "reachable": True,
            "status_code": 200,
            "ssl_tls": {"enabled": True, "days_remaining": 90},
            "cors": {"severity": "None", "status": "No obvious CORS misconfiguration detected"},
            "headers_audit": {
                "present": {h["header"]: "configured" for h in ALL_SIX_MISSING_HEADERS},
                "missing": [],
                "info_disclosure": {},
            },
        }
        assessment = compute_risk_assessment(scan_data)
        self.assertEqual(assessment["risk_score"], 0)
        self.assertEqual(assessment["overall_risk"], "INFO")
        self.assertEqual(assessment["findings"], [])

    def test_high_risk_cors_and_combined_capping(self) -> None:
        # High-risk CORS alone (+30) -> MEDIUM
        cors_only = {
            "reachable": True,
            "status_code": 200,
            "ssl_tls": {"enabled": True, "days_remaining": 60},
            "cors": {
                "severity": "High",
                "status": "Reflects arbitrary Origin with Allow-Credentials enabled",
            },
            "headers_audit": {"present": {}, "missing": [], "info_disclosure": {}},
        }
        self.assertEqual(calculate_risk_score(cors_only), 30)
        self.assertEqual(map_risk_score_to_level(30), "MEDIUM")

        # High-risk CORS (+30) + 6 missing headers (+40) -> 70 (HIGH)
        cors_plus_headers = {
            **cors_only,
            "headers_audit": {"present": {}, "missing": ALL_SIX_MISSING_HEADERS, "info_disclosure": {}},
        }
        assessment_high = compute_risk_assessment(cors_plus_headers)
        self.assertEqual(assessment_high["risk_score"], 70)
        self.assertEqual(assessment_high["overall_risk"], "HIGH")
        self.assertEqual(len(assessment_high["findings"]), 7)

        # Add expired TLS (+40) -> 110 capped at 100 (CRITICAL)
        critical_capped = {
            **cors_plus_headers,
            "ssl_tls": {"enabled": True, "days_remaining": -3, "is_expired": True},
        }
        self.assertEqual(calculate_risk_score(critical_capped), 100)
        self.assertEqual(map_risk_score_to_level(100), "CRITICAL")

    def test_risk_tier_boundaries(self) -> None:
        self.assertEqual(map_risk_score_to_level(None), "N/A")
        self.assertEqual(map_risk_score_to_level(0), "INFO")
        self.assertEqual(map_risk_score_to_level(1), "LOW")
        self.assertEqual(map_risk_score_to_level(24), "LOW")
        self.assertEqual(map_risk_score_to_level(25), "MEDIUM")
        self.assertEqual(map_risk_score_to_level(49), "MEDIUM")
        self.assertEqual(map_risk_score_to_level(50), "HIGH")
        self.assertEqual(map_risk_score_to_level(74), "HIGH")
        self.assertEqual(map_risk_score_to_level(75), "CRITICAL")
        self.assertEqual(map_risk_score_to_level(100), "CRITICAL")


class WafChallengeDetectionTests(unittest.TestCase):
    def test_infinityfree_openresty_aes_js_challenge_detected(self) -> None:
        html_body = (
            '<html><body><script type="text/javascript" src="/aes.js"></script>'
            "<script>function toNumbers(d){var e=[];return e}"
            'document.cookie="__test="+toHex(slowAES.decrypt(c,2,a,b));</script>'
            "<noscript>This site requires Javascript to work, please enable Javascript</noscript>"
            "</body></html>"
        )
        headers = {"Server": "openresty", "Content-Type": "text/html"}
        result = detect_waf_challenge(headers, html_body)
        self.assertTrue(result["detected"])
        self.assertEqual(result["provider"], "JS Challenge (OpenResty/InfinityFree)")

    def test_cloudflare_challenge_detected_by_body_or_header(self) -> None:
        cf_html = (
            "<!DOCTYPE html><html><head><title>Just a moment...</title></head>"
            '<body><div class="cf-browser-verification"></div>'
            '<script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>'
            "</body></html>"
        )
        res_body = detect_waf_challenge({"Server": "cloudflare"}, cf_html)
        self.assertTrue(res_body["detected"])
        self.assertEqual(res_body["provider"], "WAF Challenge (Cloudflare)")

        res_hdr = detect_waf_challenge({"cf-mitigated": "challenge"}, "<html></html>")
        self.assertTrue(res_hdr["detected"])
        self.assertEqual(res_hdr["provider"], "WAF Challenge (Cloudflare)")

    def test_clean_normal_html_has_no_false_positive(self) -> None:
        clean_html = (
            "<!DOCTYPE html><html lang='en'><head><title>Al-Manahel School Portal</title></head>"
            "<body><h1>Welcome Students & Faculty</h1><p>Sign in to view schedules.</p></body></html>"
        )
        # Even when proxied through Cloudflare CDN without a challenge, normal HTML must not trigger
        res = detect_waf_challenge({"Server": "cloudflare", "Content-Type": "text/html"}, clean_html)
        self.assertFalse(res["detected"])
        self.assertIsNone(res["provider"])

    def test_http_200_waf_challenge_does_not_trigger_site_down_alert(self) -> None:
        waf_scan = {
            "reachable": True,
            "status_code": 200,
            "waf_detected": True,
            "waf_provider": "JS Challenge (OpenResty/InfinityFree)",
            "headers_audit": {"present": {}, "missing": ALL_SIX_MISSING_HEADERS, "info_disclosure": {}},
            "ssl_tls": {"enabled": True, "days_remaining": 80},
            "cors": {"severity": "None", "status": "OK"},
        }
        alerts = detect_drift(None, waf_scan)
        self.assertFalse(any(a["alert_type"] == "SITE_DOWN" for a in alerts))


class MigrationAndReportIntegrationTests(unittest.TestCase):
    def test_v100_sqlite_migration_and_report_rendering(self) -> None:
        self.assertEqual(__version__, "1.0.1")
        self.assertEqual(app.version, "1.0.1")

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "legacy_v100.db")

            # Create legacy v1.0.0 schema without risk_score, overall_risk, waf_detected, waf_provider
            conn = sqlite3.connect(db_path)
            conn.execute(
                """
                CREATE TABLE targets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL UNIQUE,
                    check_interval_hours INTEGER DEFAULT 6,
                    is_active INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE scan_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_id INTEGER NOT NULL,
                    scanned_at TEXT NOT NULL,
                    is_up INTEGER NOT NULL,
                    status_code INTEGER,
                    response_time_ms INTEGER,
                    ssl_days_left INTEGER,
                    missing_headers_count INTEGER,
                    cors_severity TEXT,
                    exposed_paths_count INTEGER,
                    raw_json TEXT NOT NULL
                )
                """
            )
            conn.commit()
            conn.close()

            # Running init_db must idempotently migrate scan_runs without data loss
            init_db(db_path)
            init_db(db_path)

            tid = add_target("Protected InfinityFree App", "https://protected.example.com", 6)

            fake_probe_resp = MagicMock()
            fake_probe_resp.headers = {"Server": "openresty"}
            fake_probe_resp.text = (
                '<html><body><script src="/aes.js"></script>'
                "<script>slowAES.decrypt(c,2,a,b);</script></body></html>"
            )

            fake_web_result = {
                "target": "https://protected.example.com",
                "hostname": "protected.example.com",
                "scanned_at": "2026-12-12T12:30:00+00:00",
                "reachable": True,
                "status_code": 200,
                "final_url": "https://protected.example.com/",
                "headers_audit": {
                    "present": {},
                    "missing": ALL_SIX_MISSING_HEADERS,
                    "info_disclosure": {},
                },
                "ssl_tls": {"enabled": True, "days_remaining": 64},
                "cors": {"severity": "None", "status": "OK"},
            }

            with (
                patch("app.core.monitor.requests.get", return_value=fake_probe_resp),
                patch.object(
                    sys.modules["src.scanners.web_scanner"].WebScanner,
                    "run",
                    return_value=fake_web_result,
                ),
                patch("app.core.monitor.send_telegram_alert", return_value=False),
            ):
                summary = run_target_check(tid, notify=False)

            self.assertTrue(summary["is_up"])
            self.assertTrue(summary["waf_detected"])
            self.assertEqual(summary["waf_provider"], "JS Challenge (OpenResty/InfinityFree)")
            self.assertEqual(summary["risk_score"], 40)
            self.assertEqual(summary["overall_risk"], "MEDIUM")

            targets = get_targets_with_latest_scan()
            self.assertEqual(len(targets), 1)
            self.assertEqual(targets[0]["waf_detected"], 1)
            self.assertEqual(targets[0]["waf_provider"], "JS Challenge (OpenResty/InfinityFree)")

            with (
                patch.dict(
                    os.environ,
                    {
                        "DEMO_MODE": "false",
                        "ADMIN_USERNAME": "admin",
                        "ADMIN_PASSWORD": "v101_test_password",
                        "SESSION_SECRET": "v101_test_secret_key_0123456789",
                    },
                    clear=False,
                ),
                TestClient(app) as client,
            ):
                client.post(
                    "/login",
                    data={"username": "admin", "password": "v101_test_password"},
                    follow_redirects=False,
                )

                dash_resp = client.get("/")
                self.assertEqual(dash_resp.status_code, 200)
                self.assertIn("v1.0.1", dash_resp.text)
                self.assertIn("WAF / JS Challenge", dash_resp.text)
                self.assertIn("JS Challenge (OpenResty/InfinityFree)", dash_resp.text)

                rep_resp = client.get(f"/targets/{tid}/report")
                self.assertEqual(rep_resp.status_code, 200)
                self.assertIn("WAF / Bot JS-Challenge Interstitial Detected", rep_resp.text)
                self.assertIn("JS Challenge (OpenResty/InfinityFree)", rep_resp.text)
                self.assertIn("40/100", rep_resp.text)
                self.assertIn("MEDIUM", rep_resp.text)
                self.assertIn("Missing HTTP Security Header: Content-Security-Policy", rep_resp.text)


if __name__ == "__main__":
    unittest.main()
