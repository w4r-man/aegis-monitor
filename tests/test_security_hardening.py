"""Security hardening regression suite for v1.1.0 (SSRF, XSS, Cookies, Auth, DEMO_MODE, SQLite)."""

from __future__ import annotations

import hmac
import html
import importlib.util
import io
import json
import os
import re
import socket
import sqlite3
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

if "src" not in sys.modules and importlib.util.find_spec("src") is None:
    src_pkg = types.ModuleType("src")
    scanners_pkg = types.ModuleType("src.scanners")
    ws_mod = types.ModuleType("src.scanners.web_scanner")
    ajs_mod = types.ModuleType("src.scanners.api_js_scanner")
    rep_pkg = types.ModuleType("src.reporting")
    rg_mod = types.ModuleType("src.reporting.report_generator")

    class _FallbackWebScanner:
        def __init__(self, target_url: str, timeout: int = 10) -> None:
            self.target_url = self._normalize_url(target_url)
            self.session = None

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
                "scanned_at": "2026-12-16T12:00:00+00:00",
                "reachable": True,
                "status_code": 200,
                "final_url": self.target_url,
                "headers_audit": {"present": {}, "missing": [], "info_disclosure": {}},
                "ssl_tls": {"enabled": True, "days_remaining": 90},
                "cors": {"severity": "None", "status": "OK"},
            }

    class _FallbackApiJsScanner:
        def __init__(self, target_url: str, timeout: int = 10, max_js_files: int = 10) -> None:
            self.target_url = target_url
            self.session = None

        def run(self) -> dict:
            return {"cookies": [], "js_analysis": {}, "exposed_paths": []}

    class _FallbackReportGenerator:
        def generate_html(self, scan_data: dict, output_path: str) -> str:
            ai = (scan_data.get("ai_analysis") or {}).get("analysis") or {}
            findings = ai.get("findings") or []
            headers_audit = scan_data.get("headers_audit") or {}
            present = headers_audit.get("present") or {}
            disclosed = headers_audit.get("info_disclosure") or {}
            cors = scan_data.get("cors") or {}
            parts = [
                "<!DOCTYPE html><html><body><div class=\"content\">",
                f"<h1>{html.escape(str(scan_data.get('hostname') or ''))}</h1>",
                (
                    f"<div class='risk'>{html.escape(str(ai.get('overall_risk', 'INFO')))} "
                    f"({html.escape(str(ai.get('risk_score', 'N/A')))}/100)</div>"
                ),
                f"<div class='findings-count'>Findings: {len(findings)}</div>",
                f"<div>{html.escape(str(cors.get('allow_origin') or ''))}</div>",
            ]
            for f in findings:
                parts.append(f"<div class='finding'>{html.escape(str(f.get('title') or ''))}</div>")
            for k, v in {**present, **disclosed}.items():
                parts.append(f"<div><code>{html.escape(str(k))}</code>: {html.escape(str(v))}</div>")
            parts.append("</div></body></html>")
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write("".join(parts))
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

import requests
from fastapi.testclient import TestClient
from urllib3.response import HTTPResponse

from app.alerts.email import build_alert_email_content
from app.core.monitor import run_target_check
from app.core.url_safety import (
    SSRFGuardAdapter,
    UnsafeTargetError,
    build_guarded_session,
    validate_target_url,
)
from app.database.db import (
    add_target,
    get_target_by_id,
    get_targets_with_latest_scan,
    init_db,
    list_targets,
)
from app.web.main import app

PROJECT_ROOT = Path(__file__).resolve().parents[1]
EXTENSION_DIR = PROJECT_ROOT / "extension"

AUTH_ENV = {
    "DEMO_MODE": "false",
    "ALLOW_PRIVATE_TARGETS": "false",
    "ADMIN_USERNAME": "admin",
    "ADMIN_PASSWORD": "hardening_test_password_2026",
    "SESSION_SECRET": "hardening_test_session_secret_0123456789abcdef",
    "AEGIS_API_KEY": "hardening_test_extension_api_key_2026",
}


def _public_addrinfo(ip: str = "93.184.216.34", port: int = 443) -> list[tuple]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]


class SSRFProtectionTests(unittest.TestCase):
    REQUIRED_BLOCKED_URLS: tuple[str, ...] = (
        "http://127.0.0.1",
        "http://localhost",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1",
        "file:///etc/passwd",
    )

    ADDITIONAL_BLOCKED_URLS: tuple[str, ...] = (
        "ftp://example.com/resource",
        "gopher://127.0.0.1:70/_",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://0.0.0.0",
        "http://172.16.0.1",
        "http://172.31.255.254",
        "http://192.168.1.1",
        "http://100.64.0.1",
        "http://[::1]/",
        "http://[fc00::1]/",
        "http://[fe80::1]/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://sub.localhost:8080/health",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://user:secret@example.com",
    )

    def test_validate_target_url_blocks_loopback_private_metadata_and_bad_schemes(self) -> None:
        with patch.dict(os.environ, {"ALLOW_PRIVATE_TARGETS": "false"}, clear=False):
            for bad_url in (*self.REQUIRED_BLOCKED_URLS, *self.ADDITIONAL_BLOCKED_URLS):
                with self.subTest(url=bad_url), self.assertRaises(UnsafeTargetError):
                    validate_target_url(bad_url)

    def test_dns_resolution_to_private_or_metadata_ip_is_blocked(self) -> None:
        blocked_resolutions = (
            "127.0.0.1",
            "10.0.0.1",
            "172.20.0.5",
            "192.168.0.10",
            "169.254.169.254",
            "::1",
            "fc00::1234",
            "fe80::1",
        )
        with patch.dict(os.environ, {"ALLOW_PRIVATE_TARGETS": "false"}, clear=False):
            for resolved_ip in blocked_resolutions:
                with (
                    self.subTest(resolved_ip=resolved_ip),
                    patch(
                        "app.core.url_safety.socket.getaddrinfo",
                        return_value=_public_addrinfo(resolved_ip, 443),
                    ),
                    self.assertRaises(UnsafeTargetError),
                ):
                    validate_target_url("https://rebind.attacker.example")

    def test_dashboard_and_api_reject_ssrf_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "ssrf_routes.db")
            init_db(db_path)
            with (
                patch.dict(os.environ, {**AUTH_ENV, "DB_PATH": db_path}, clear=False),
                TestClient(app) as client,
            ):
                login_resp = client.post(
                    "/login",
                    data={"username": "admin", "password": AUTH_ENV["ADMIN_PASSWORD"]},
                    follow_redirects=False,
                )
                self.assertEqual(login_resp.status_code, 303)

                for bad_url in self.REQUIRED_BLOCKED_URLS:
                    with self.subTest(channel="api", url=bad_url):
                        api_resp = client.post(
                            "/api/v1/targets",
                            headers={"X-API-Key": AUTH_ENV["AEGIS_API_KEY"]},
                            json={"name": "SSRF Probe", "url": bad_url},
                        )
                        self.assertEqual(api_resp.status_code, 400)

                    with self.subTest(channel="dashboard_form", url=bad_url):
                        form_resp = client.post(
                            "/targets",
                            data={"name": "SSRF Probe", "url": bad_url, "check_interval_hours": "6"},
                            follow_redirects=False,
                        )
                        self.assertEqual(form_resp.status_code, 303)
                        self.assertIn("level=error", form_resp.headers["location"])

                self.assertEqual(len(list_targets(active_only=False)), 0)

    def test_http_redirect_to_metadata_or_private_dns_is_blocked(self) -> None:
        """A public target returning 302 -> 169.254.169.254 or -> internal DNS must be blocked."""

        def fake_urlopen(pool_self: object, method: str, url: str, **kwargs: object) -> HTTPResponse:
            return HTTPResponse(
                body=io.BytesIO(b""),
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                status=302,
                preload_content=False,
            )

        with (
            patch.dict(os.environ, {"ALLOW_PRIVATE_TARGETS": "false"}, clear=False),
            patch(
                "app.core.url_safety.socket.getaddrinfo",
                return_value=_public_addrinfo("93.184.216.34", 443),
            ),
            patch("urllib3.connectionpool.HTTPConnectionPool.urlopen", new=fake_urlopen),
            build_guarded_session() as session,
            self.assertRaises(requests.RequestException),
        ):
            session.get("https://public.example.com/start", allow_redirects=True)

        # Also test redirect to a hostname whose DNS resolves to 127.0.0.1 at connect time
        def fake_getaddrinfo(host: str, port: int, *args: object, **kwargs: object) -> list[tuple]:
            if host == "public.example.com":
                return _public_addrinfo("93.184.216.34", port)
            return _public_addrinfo("127.0.0.1", port)

        def fake_redirect_to_rebind(
            pool_self: object, method: str, url: str, **kwargs: object
        ) -> HTTPResponse:
            if getattr(pool_self, "host", "") == "public.example.com":
                return HTTPResponse(
                    body=io.BytesIO(b""),
                    headers={"Location": "http://rebind-hop.example.com/admin"},
                    status=302,
                    preload_content=False,
                )
            return super(type(pool_self), pool_self).urlopen(method, url, **kwargs)  # type: ignore[misc]

        with (
            patch.dict(os.environ, {"ALLOW_PRIVATE_TARGETS": "false"}, clear=False),
            patch("app.core.url_safety.socket.getaddrinfo", side_effect=fake_getaddrinfo),
            patch("app.core.url_safety.urllib3_connection.create_connection") as mock_connect,
            patch(
                "app.core.url_safety._GuardedHTTPSConnectionPool.urlopen",
                new=fake_redirect_to_rebind,
            ),
            build_guarded_session() as session,
        ):
            self.assertIsInstance(session.get_adapter("http://"), SSRFGuardAdapter)
            with self.assertRaises(requests.RequestException):
                session.get("https://public.example.com/hop", allow_redirects=True)
            mock_connect.assert_not_called()

    def test_allow_private_targets_env_opt_in_permits_lan_but_still_blocks_file_scheme(self) -> None:
        with patch.dict(os.environ, {"ALLOW_PRIVATE_TARGETS": "true"}, clear=False):
            self.assertEqual(validate_target_url("http://192.168.1.50:8080/"), "http://192.168.1.50:8080")
            self.assertEqual(validate_target_url("http://10.0.0.1"), "http://10.0.0.1")
            self.assertEqual(validate_target_url("http://localhost:3000"), "http://localhost:3000")
            with self.assertRaises(UnsafeTargetError):
                validate_target_url("file:///etc/passwd")

    def test_scanner_blocks_legacy_private_db_row_when_opt_in_disabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "legacy_ssrf.db")
            init_db(db_path)
            tid = add_target("Legacy Internal", "http://127.0.0.1:9000", 6)

            with (
                patch.dict(os.environ, {"ALLOW_PRIVATE_TARGETS": "false"}, clear=False),
                self.assertRaises(UnsafeTargetError),
            ):
                run_target_check(tid, notify=False)


class XSSCookieAndExtensionTests(unittest.TestCase):
    XSS_PAYLOAD = "<script>alert(1)</script>"

    def test_xss_escaped_in_dashboard_report_and_javascript_href_neutralized(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "xss.db")
            init_db(db_path)
            tid = add_target(self.XSS_PAYLOAD, "https://xss-target.example.com", 6)

            # Insert a second row directly via SQLite with a javascript: URL to test legacy/tampered DB defense
            conn = sqlite3.connect(db_path)
            conn.execute(
                "INSERT INTO targets (name, url, check_interval_hours, is_active, created_at) "
                "VALUES (?, ?, 6, 1, '2026-12-16T00:00:00+00:00')",
                ("Legacy JS URL", "javascript:alert(1)"),
            )
            conn.commit()
            conn.close()

            malicious_web_scan = {
                "target": "https://xss-target.example.com",
                "hostname": f"xss-target.example.com{self.XSS_PAYLOAD}",
                "scanned_at": "2026-12-16T12:00:00+00:00",
                "reachable": True,
                "status_code": 200,
                "final_url": "https://xss-target.example.com",
                "headers_audit": {
                    "present": {
                        "Content-Security-Policy": self.XSS_PAYLOAD,
                    },
                    "missing": [
                        {"header": f"X-Custom-{self.XSS_PAYLOAD}", "purpose": self.XSS_PAYLOAD},
                    ],
                    "info_disclosure": {
                        "Server": f"nginx {self.XSS_PAYLOAD}",
                    },
                },
                "ssl_tls": {"enabled": True, "tls_version": "TLSv1.3", "issuer": self.XSS_PAYLOAD, "days_remaining": 5},
                "cors": {
                    "severity": "High",
                    "status": f"Reflected {self.XSS_PAYLOAD}",
                    "allow_origin": self.XSS_PAYLOAD,
                    "allow_credentials": True,
                },
            }

            fake_probe = MagicMock()
            fake_probe.headers = {"Server": self.XSS_PAYLOAD}
            fake_probe.text = "<html><body>ok</body></html>"

            with (
                patch.dict(os.environ, {**AUTH_ENV, "DB_PATH": db_path}, clear=False),
                patch(
                    "app.core.url_safety.socket.getaddrinfo",
                    return_value=_public_addrinfo("93.184.216.34", 443),
                ),
                patch("app.core.monitor.requests.get", return_value=fake_probe),
                patch.object(
                    sys.modules["src.scanners.web_scanner"].WebScanner,
                    "run",
                    return_value=malicious_web_scan,
                ),
                patch.object(
                    sys.modules["src.scanners.api_js_scanner"].ApiJsScanner,
                    "run",
                    return_value={"cookies": [{"name": self.XSS_PAYLOAD, "missing_flags": ["Secure"]}], "js_analysis": {}, "exposed_paths": []},
                ),
            ):
                run_target_check(tid, notify=False)

            with (
                patch.dict(os.environ, {**AUTH_ENV, "DB_PATH": db_path}, clear=False),
                TestClient(app) as client,
            ):
                client.post(
                    "/login",
                    data={"username": "admin", "password": AUTH_ENV["ADMIN_PASSWORD"]},
                    follow_redirects=False,
                )

                dash = client.get(f"/?msg={self.XSS_PAYLOAD}&level=warning")
                self.assertEqual(dash.status_code, 200)
                self.assertNotIn(self.XSS_PAYLOAD, dash.text)
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", dash.text)
                self.assertNotIn('href="javascript:alert(1)"', dash.text)
                self.assertEqual(dash.headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(dash.headers.get("x-frame-options"), "DENY")

                report = client.get(f"/targets/{tid}/report")
                self.assertEqual(report.status_code, 200)
                self.assertNotIn(self.XSS_PAYLOAD, report.text)
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report.text)
                self.assertIn("default-src 'none'", report.headers.get("content-security-policy", ""))

            # Also verify HTML alert email neutralizes javascript: hrefs and escapes payloads
            _subj, _txt, email_html = build_alert_email_content(
                self.XSS_PAYLOAD,
                "javascript:alert(1)",
                {"severity": "High", "alert_type": "CORS_RISK", "message": self.XSS_PAYLOAD},
            )
            self.assertNotIn(self.XSS_PAYLOAD, email_html)
            self.assertNotIn('href="javascript:alert(1)"', email_html)

    def test_session_cookie_flags_httponly_samesite_and_secure_over_https_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "cookies.db")
            init_db(db_path)
            with (
                patch.dict(os.environ, {**AUTH_ENV, "DB_PATH": db_path}, clear=False),
                TestClient(app) as client,
            ):
                http_login = client.post(
                    "/login",
                    data={"username": "admin", "password": AUTH_ENV["ADMIN_PASSWORD"]},
                    follow_redirects=False,
                )
                http_cookie = http_login.headers.get("set-cookie", "")
                self.assertIn("HttpOnly", http_cookie)
                self.assertIn("SameSite=lax", http_cookie)
                self.assertNotIn("; Secure", http_cookie)

                https_login = client.post(
                    "/login",
                    headers={"X-Forwarded-Proto": "https"},
                    data={"username": "admin", "password": AUTH_ENV["ADMIN_PASSWORD"]},
                    follow_redirects=False,
                )
                https_cookie = https_login.headers.get("set-cookie", "")
                self.assertIn("HttpOnly", https_cookie)
                self.assertIn("SameSite=lax", https_cookie)
                self.assertIn("Secure", https_cookie)

    def test_extension_sources_have_zero_unsafe_dom_sinks_and_enforce_csp(self) -> None:
        forbidden_patterns = (
            r"\binnerHTML\b",
            r"\bouterHTML\b",
            r"\binsertAdjacentHTML\b",
            r"\bdocument\.write\b",
            r"\beval\s*\(",
            r"\bnew\s+Function\s*\(",
        )
        for js_name in ("popup.js", "background.js", "analyzer.js"):
            source = (EXTENSION_DIR / js_name).read_text(encoding="utf-8")
            for pattern in forbidden_patterns:
                self.assertIsNone(
                    re.search(pattern, source),
                    f"Unsafe pattern {pattern!r} found in extension/{js_name}",
                )

        for manifest_name in ("manifest.json", "manifest.firefox.json"):
            manifest = json.loads((EXTENSION_DIR / manifest_name).read_text(encoding="utf-8"))
            csp = manifest.get("content_security_policy", {}).get("extension_pages", "")
            self.assertIn("script-src 'self'", csp)
            self.assertIn("object-src 'none'", csp)


class AuthDemoModeAndSQLiteHardeningTests(unittest.TestCase):
    def test_demo_mode_rejects_all_mutating_routes_and_api_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "demo_lockdown.db")
            init_db(db_path)
            seeded_id = add_target("Seeded Demo Target", "https://example.com", 6)

            with (
                patch.dict(
                    os.environ,
                    {
                        **AUTH_ENV,
                        "DEMO_MODE": "true",
                        "DB_PATH": db_path,
                    },
                    clear=False,
                ),
                patch("app.core.monitor.run_target_check") as mock_scan,
                TestClient(app) as client,
            ):
                # 1. Direct POST to dashboard mutating endpoints
                r_create = client.post(
                    "/targets",
                    data={"name": "Attacker", "url": "https://attacker.example.com", "check_interval_hours": "6"},
                    follow_redirects=False,
                )
                self.assertEqual(r_create.status_code, 303)
                self.assertIn("Read-only+Live+Demo", r_create.headers["location"])

                r_scan = client.post(f"/targets/{seeded_id}/scan", follow_redirects=False)
                self.assertEqual(r_scan.status_code, 303)
                mock_scan.assert_not_called()

                r_toggle = client.post(f"/targets/{seeded_id}/toggle", follow_redirects=False)
                self.assertEqual(r_toggle.status_code, 303)

                r_delete = client.post(f"/targets/{seeded_id}/delete", follow_redirects=False)
                self.assertEqual(r_delete.status_code, 303)

                # 2. Direct POST to /api/v1/targets even with a valid X-API-Key
                r_api = client.post(
                    "/api/v1/targets",
                    headers={"X-API-Key": AUTH_ENV["AEGIS_API_KEY"]},
                    json={"name": "API Attacker", "url": "https://attacker.example.com"},
                )
                self.assertEqual(r_api.status_code, 403)
                self.assertIn("Read-only Live Demo", r_api.json()["detail"])

                # Verify SQLite state is completely untouched
                remaining = list_targets(active_only=False)
                self.assertEqual(len(remaining), 1)
                self.assertEqual(remaining[0]["id"], seeded_id)
                self.assertEqual(remaining[0]["is_active"], 1)

    def test_unauthenticated_and_cross_origin_mutating_requests_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "auth_guard.db")
            init_db(db_path)
            tid = add_target("Protected Target", "https://example.com", 6)

            with (
                patch.dict(os.environ, {**AUTH_ENV, "DB_PATH": db_path}, clear=False),
                TestClient(app) as client,
            ):
                for path in ("/targets", f"/targets/{tid}/scan", f"/targets/{tid}/toggle", f"/targets/{tid}/delete"):
                    resp = client.post(path, follow_redirects=False)
                    self.assertEqual(resp.status_code, 303)
                    self.assertEqual(resp.headers["location"], "/login")

                self.assertIsNotNone(get_target_by_id(tid))
                self.assertEqual(get_target_by_id(tid)["is_active"], 1)

                # Sign in, then verify cross-origin POST (CSRF) is rejected with 403
                client.post(
                    "/login",
                    data={"username": "admin", "password": AUTH_ENV["ADMIN_PASSWORD"]},
                    follow_redirects=False,
                )
                csrf_resp = client.post(
                    f"/targets/{tid}/delete",
                    headers={"Origin": "https://evil.attacker.example"},
                    follow_redirects=False,
                )
                self.assertEqual(csrf_resp.status_code, 403)
                self.assertIsNotNone(get_target_by_id(tid))

    def test_api_uses_hmac_compare_digest_and_hides_internal_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "api_hardening.db")
            init_db(db_path)

            with (
                patch.dict(os.environ, {**AUTH_ENV, "DB_PATH": db_path}, clear=False),
                patch(
                    "app.core.url_safety.socket.getaddrinfo",
                    return_value=_public_addrinfo("93.184.216.34", 443),
                ),
                patch("app.web.main.hmac.compare_digest", wraps=hmac.compare_digest) as spy_digest,
                patch(
                    "app.web.main.add_target",
                    side_effect=sqlite3.OperationalError("sqlite failure at /secret/private/aegis.db"),
                ),
                TestClient(app, raise_server_exceptions=False) as client,
            ):
                resp = client.post(
                    "/api/v1/targets",
                    headers={"X-API-Key": AUTH_ENV["AEGIS_API_KEY"]},
                    json={"name": "DB Error Probe", "url": "https://public.example.com"},
                )
                self.assertEqual(resp.status_code, 500)
                spy_digest.assert_called_once()
                body_text = resp.text
                self.assertNotIn("/secret/private/aegis.db", body_text)
                self.assertNotIn("Traceback", body_text)
                self.assertNotIn(AUTH_ENV["AEGIS_API_KEY"], body_text)

    def test_sqlite_parameterized_queries_resist_sql_injection_and_avoid_fstrings(self) -> None:
        db_source = (PROJECT_ROOT / "app" / "database" / "db.py").read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"execute\s*\(\s*f[\"']", db_source),
            "Found f-string interpolation inside conn.execute() in app/database/db.py",
        )

        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "sqli.db")
            init_db(db_path)
            sqli_name = "Portal'); DROP TABLE targets; --"
            tid = add_target(sqli_name, "https://sqli-safe.example.com", 6)
            targets = get_targets_with_latest_scan()
            self.assertEqual(len(targets), 1)
            self.assertEqual(targets[0]["id"], tid)
            self.assertEqual(targets[0]["name"], sqli_name)


if __name__ == "__main__":
    unittest.main()
