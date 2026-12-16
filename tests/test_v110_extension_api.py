"""Unit and integration tests for v1.1.0 Extension API (/api/v1/*) and MV3 Packager."""

from __future__ import annotations

import importlib.util
import json
import os
import struct
import sys
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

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

        def run(self) -> dict:
            return {"cookies": [], "js_analysis": {}, "exposed_paths": []}

    class _FallbackReportGenerator:
        def generate_html(self, scan_data: dict, output_path: str) -> str:
            with open(output_path, "w", encoding="utf-8") as fh:
                fh.write("<html><body>Report</body></html>")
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
from app.database.db import get_targets_with_latest_scan, init_db
from app.web.main import app
from scripts.build_extension import (
    EXTENSION_DIR,
    RUNTIME_EXTENSION_FILES,
    build_packages,
)


class ExtensionApiTests(unittest.TestCase):
    def test_health_endpoint_and_v110_version(self) -> None:
        self.assertEqual(__version__, "1.1.0")
        self.assertEqual(app.version, "1.1.0")

        with tempfile.TemporaryDirectory() as tmp:
            init_db(os.path.join(tmp, "health.db"))
            with (
                patch.dict(os.environ, {"DEMO_MODE": "false"}, clear=False),
                TestClient(app) as client,
            ):
                resp = client.get("/api/v1/health")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(
                    resp.json(),
                    {"status": "ok", "version": "1.1.0", "demo_mode": False},
                )

    def test_rejected_with_503_when_aegis_api_key_unset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            init_db(os.path.join(tmp, "no_key.db"))
            with (
                patch.dict(
                    os.environ,
                    {"DEMO_MODE": "false", "AEGIS_API_KEY": ""},
                    clear=False,
                ),
                TestClient(app) as client,
            ):
                resp = client.post(
                    "/api/v1/targets",
                    json={"name": "Portal", "url": "https://portal.example.edu", "interval_hours": 6},
                )
                self.assertEqual(resp.status_code, 503)
                self.assertIn("AEGIS_API_KEY", resp.json()["detail"])

    def test_rejected_with_401_on_missing_or_wrong_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            init_db(os.path.join(tmp, "bad_key.db"))
            with (
                patch.dict(
                    os.environ,
                    {"DEMO_MODE": "false", "AEGIS_API_KEY": "valid_extension_secret_key"},
                    clear=False,
                ),
                TestClient(app) as client,
            ):
                r_missing = client.post(
                    "/api/v1/targets",
                    json={"name": "Portal", "url": "https://portal.example.edu"},
                )
                self.assertEqual(r_missing.status_code, 401)

                r_wrong = client.post(
                    "/api/v1/targets",
                    headers={"X-API-Key": "wrong_secret_key"},
                    json={"name": "Portal", "url": "https://portal.example.edu"},
                )
                self.assertEqual(r_wrong.status_code, 401)
                self.assertEqual(len(get_targets_with_latest_scan()), 0)

    def test_rejected_with_403_when_demo_mode_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "demo_api.db")
            init_db(db_path)
            with (
                patch.dict(
                    os.environ,
                    {
                        "DEMO_MODE": "true",
                        "DB_PATH": db_path,
                        "AEGIS_API_KEY": "valid_extension_secret_key",
                    },
                    clear=False,
                ),
                patch("app.core.monitor._measure_response_time_ms", return_value=50),
                TestClient(app) as client,
            ):
                resp = client.post(
                    "/api/v1/targets",
                    headers={"X-API-Key": "valid_extension_secret_key"},
                    json={"name": "Blocked", "url": "https://blocked.example.com"},
                )
                self.assertEqual(resp.status_code, 403)
                self.assertEqual(
                    resp.json()["detail"],
                    "Read-only Live Demo: API target creation is disabled.",
                )

    def test_creates_target_201_prevents_duplicates_and_supports_extension_cors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            init_db(os.path.join(tmp, "create_api.db"))
            with (
                patch.dict(
                    os.environ,
                    {"DEMO_MODE": "false", "AEGIS_API_KEY": "ext_live_key_2026"},
                    clear=False,
                ),
                patch("app.web.main._trigger_initial_api_scan") as mock_bg_scan,
                TestClient(app) as client,
            ):
                # Extension preflight OPTIONS from Firefox moz-extension:// origin
                r_opt = client.options(
                    "/api/v1/targets",
                    headers={"Origin": "moz-extension://1234-5678"},
                )
                self.assertEqual(r_opt.status_code, 204)
                self.assertEqual(
                    r_opt.headers.get("access-control-allow-origin"),
                    "moz-extension://1234-5678",
                )

                # Invalid URL scheme -> 400
                r_bad_url = client.post(
                    "/api/v1/targets",
                    headers={"X-API-Key": "ext_live_key_2026"},
                    json={"name": "Bad", "url": "javascript:alert(1)"},
                )
                self.assertEqual(r_bad_url.status_code, 400)

                # Valid target creation -> 201 + initial background scan triggered
                r_ok = client.post(
                    "/api/v1/targets",
                    headers={
                        "X-API-Key": "ext_live_key_2026",
                        "Origin": "chrome-extension://abcdefghijklmnop",
                    },
                    json={
                        "name": "School Portal",
                        "url": "https://school.example.edu/",
                        "interval_hours": 12,
                    },
                )
                self.assertEqual(r_ok.status_code, 201)
                self.assertEqual(
                    r_ok.headers.get("access-control-allow-origin"),
                    "chrome-extension://abcdefghijklmnop",
                )
                created = r_ok.json()["target"]
                self.assertEqual(created["name"], "School Portal")
                self.assertEqual(created["url"], "https://school.example.edu")
                self.assertEqual(created["check_interval_hours"], 12)
                mock_bg_scan.assert_called_once()

                # Duplicate URL -> 409 Conflict, no duplicate row inserted
                r_dup = client.post(
                    "/api/v1/targets",
                    headers={"X-API-Key": "ext_live_key_2026"},
                    json={"name": "School Portal Dup", "url": "https://school.example.edu"},
                )
                self.assertEqual(r_dup.status_code, 409)
                self.assertEqual(len(get_targets_with_latest_scan()), 1)


class ExtensionPackagerTests(unittest.TestCase):
    def test_build_extension_produces_valid_chrome_and_firefox_zips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            archives = build_packages(output_dir=out_dir)

            chrome_zip = archives["chrome"]
            firefox_zip = archives["firefox"]

            self.assertEqual(chrome_zip.name, "aegis-monitor-extension-v1.1.0-chrome.zip")
            self.assertEqual(firefox_zip.name, "aegis-monitor-extension-v1.1.0-firefox.zip")
            self.assertTrue(chrome_zip.is_file())
            self.assertTrue(firefox_zip.is_file())

            expected_entries = {"manifest.json", *RUNTIME_EXTENSION_FILES}

            with zipfile.ZipFile(chrome_zip, "r") as zc:
                self.assertEqual(set(zc.namelist()), expected_entries)
                c_manifest = json.loads(zc.read("manifest.json").decode("utf-8"))
                self.assertEqual(c_manifest["manifest_version"], 3)
                self.assertEqual(c_manifest["version"], "1.1.0")
                self.assertEqual(c_manifest["background"]["service_worker"], "background.js")

            with zipfile.ZipFile(firefox_zip, "r") as zf:
                self.assertEqual(set(zf.namelist()), expected_entries)
                f_manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
                self.assertEqual(f_manifest["manifest_version"], 3)
                self.assertEqual(f_manifest["version"], "1.1.0")
                self.assertEqual(
                    f_manifest["background"]["scripts"],
                    ["analyzer.js", "background.js"],
                )
                gecko = f_manifest["browser_specific_settings"]["gecko"]
                self.assertEqual(gecko["id"], "aegis-monitor@w4r-man.github.io")
                self.assertEqual(gecko["strict_min_version"], "109.0")

            # Verify generated PNG icons have valid PNG headers and exact dimensions
            for size in (16, 48, 128):
                icon_bytes = (EXTENSION_DIR / "icons" / f"icon{size}.png").read_bytes()
                self.assertTrue(icon_bytes.startswith(b"\x89PNG\r\n\x1a\n"))
                width, height = struct.unpack(">II", icon_bytes[16:24])
                self.assertEqual((width, height), (size, size))

            # AMO / XSS lint: ensure no innerHTML assignments exist in extension JS files
            for js_name in ("analyzer.js", "background.js", "popup.js"):
                js_source = (EXTENSION_DIR / js_name).read_text(encoding="utf-8")
                self.assertNotIn(".innerHTML", js_source)


if __name__ == "__main__":
    unittest.main()
