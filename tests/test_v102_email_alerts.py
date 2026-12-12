"""Unit and integration tests for v1.0.2 Dual-Channel Alerting (Telegram + Email failover)."""

from __future__ import annotations

import importlib.util
import logging
import os
import smtplib
import sqlite3
import sys
import tempfile
import types
import unittest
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
                "scanned_at": "2026-12-12T15:00:00+00:00",
                "reachable": False,
                "error": "Connection refused",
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
from app.alerts.email import (
    build_alert_email_content,
    parse_email_recipients,
    send_email_alert,
)
from app.core.monitor import run_target_check
from app.database.db import add_target, init_db, list_recent_alerts
from app.web.main import app

SAMPLE_ALERT = {
    "severity": "Critical",
    "alert_type": "SITE_DOWN",
    "message": "Site returned HTTP 503 <upstream>",
    "created_at": "2026-12-12T15:05:00+00:00",
}


class DualChannelAlertingTests(unittest.TestCase):
    def test_version_bumped_to_102(self) -> None:
        self.assertEqual(__version__, "1.0.2")
        self.assertEqual(app.version, "1.0.2")

    def test_both_telegram_and_email_succeed_and_respect_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "both_ok.db")
            init_db(db_path)
            tid = add_target("Primary Portal", "https://portal.example.com", 6)

            down_scan = {
                "target": "https://portal.example.com",
                "hostname": "portal.example.com",
                "scanned_at": "2026-12-12T15:05:00+00:00",
                "reachable": False,
                "error": "Connection timeout",
            }

            with (
                patch.dict(
                    os.environ,
                    {
                        "DEMO_MODE": "false",
                        "TELEGRAM_BOT_TOKEN": "111:VALID_TG_TOKEN",
                        "TELEGRAM_CHAT_ID": "-100123",
                        "ALERT_EMAIL_TO": "secops@example.com",
                        "SMTP_HOST": "smtp.example.com",
                        "SMTP_USER": "alerts@example.com",
                        "SMTP_PASSWORD": "app_password_secret",
                    },
                    clear=False,
                ),
                patch("app.core.monitor._measure_response_time_ms", return_value=None),
                patch.object(
                    sys.modules["src.scanners.web_scanner"].WebScanner,
                    "run",
                    return_value=down_scan,
                ),
                patch("app.core.monitor.send_telegram_alert", return_value=True) as mock_tg,
                patch("app.core.monitor.send_email_alert", return_value=True) as mock_em,
            ):
                s1 = run_target_check(tid, notify=True)
                self.assertEqual(s1["alerts_generated"], 1)
                self.assertEqual(s1["alerts_sent"], 1)
                self.assertEqual(s1["alerts"][0]["delivery_status"], "Telegram + Email")
                self.assertEqual(mock_tg.call_count, 1)
                self.assertEqual(mock_em.call_count, 1)

                # Immediate second run within 24h cooldown suppresses BOTH channels
                s2 = run_target_check(tid, notify=True)
                self.assertEqual(s2["alerts_generated"], 1)
                self.assertEqual(s2["alerts_sent"], 0)
                self.assertEqual(s2["alerts"][0]["delivery_status"], "Cooldown / Local")
                self.assertEqual(mock_tg.call_count, 1)
                self.assertEqual(mock_em.call_count, 1)

            recent = list_recent_alerts(limit=10)
            statuses = [r["delivery_status"] for r in recent]
            self.assertIn("Telegram + Email", statuses)
            self.assertIn("Cooldown / Local", statuses)

    def test_telegram_fails_while_email_succeeds_failover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "tg_failover.db")
            init_db(db_path)
            tid = add_target("Failover Target", "https://failover.example.com", 6)

            down_scan = {
                "target": "https://failover.example.com",
                "hostname": "failover.example.com",
                "scanned_at": "2026-12-12T15:10:00+00:00",
                "reachable": False,
                "error": "Connection refused",
            }

            tg_401_resp = MagicMock(status_code=401)
            tg_401_resp.json.return_value = {"ok": False, "description": "Unauthorized"}

            with (
                patch.dict(
                    os.environ,
                    {
                        "DEMO_MODE": "false",
                        "TELEGRAM_BOT_TOKEN": "999:EXPIRED_TOKEN",
                        "TELEGRAM_CHAT_ID": "-100123",
                        "ALERT_EMAIL_TO": "oncall@example.com",
                        "SMTP_HOST": "smtp.example.com",
                        "SMTP_USER": "alerts@example.com",
                        "SMTP_PASSWORD": "smtp_secret_value",
                        "ADMIN_USERNAME": "admin",
                        "ADMIN_PASSWORD": "test_admin_password",
                        "SESSION_SECRET": "test_session_secret_key_0123456789",
                    },
                    clear=False,
                ),
                patch("app.core.monitor._measure_response_time_ms", return_value=None),
                patch.object(
                    sys.modules["src.scanners.web_scanner"].WebScanner,
                    "run",
                    return_value=down_scan,
                ),
                patch("app.alerts.telegram.requests.post", return_value=tg_401_resp) as mock_tg_http,
                patch("app.core.monitor.send_email_alert", return_value=True) as mock_em,
            ):
                summary = run_target_check(tid, notify=True)
                self.assertEqual(mock_tg_http.call_count, 1)
                self.assertEqual(mock_em.call_count, 1)
                self.assertEqual(summary["alerts_sent"], 1)
                self.assertEqual(summary["alerts"][0]["sent_to_telegram"], 0)
                self.assertEqual(summary["alerts"][0]["sent_to_email"], 1)
                self.assertEqual(summary["alerts"][0]["delivery_status"], "Email Failover")

                # Also verify unexpected Telegram exception still fails over to Email without crashing
                tid2 = add_target("Crash Target", "https://crash-tg.example.com", 6)
                with patch(
                    "app.core.monitor.send_telegram_alert",
                    side_effect=RuntimeError("Telegram socket crash"),
                ):
                    s_exc = run_target_check(tid2, notify=True)
                    self.assertEqual(s_exc["alerts_sent"], 1)
                    self.assertEqual(s_exc["alerts"][0]["delivery_status"], "Email Failover")

                # Verify dashboard DELIVERY column renders 'Email Failover' and 'v1.0.2'
                with TestClient(app) as client:
                    client.post(
                        "/login",
                        data={"username": "admin", "password": "test_admin_password"},
                        follow_redirects=False,
                    )
                    dash = client.get("/")
                    self.assertEqual(dash.status_code, 200)
                    self.assertIn("v1.0.2", dash.text)
                    self.assertIn("Email Failover", dash.text)

    def test_email_fails_while_telegram_succeeds_independently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "em_fail.db")
            init_db(db_path)
            tid = add_target("TG Primary", "https://tg-primary.example.com", 6)

            down_scan = {
                "target": "https://tg-primary.example.com",
                "hostname": "tg-primary.example.com",
                "scanned_at": "2026-12-12T15:15:00+00:00",
                "reachable": False,
                "error": "Timeout",
            }

            with (
                patch.dict(
                    os.environ,
                    {
                        "DEMO_MODE": "false",
                        "TELEGRAM_BOT_TOKEN": "111:VALID_TG_TOKEN",
                        "TELEGRAM_CHAT_ID": "-100123",
                        "ALERT_EMAIL_TO": "oncall@example.com",
                        "SMTP_HOST": "smtp.example.com",
                        "SMTP_USER": "alerts@example.com",
                        "SMTP_PASSWORD": "smtp_secret_value",
                    },
                    clear=False,
                ),
                patch("app.core.monitor._measure_response_time_ms", return_value=None),
                patch.object(
                    sys.modules["src.scanners.web_scanner"].WebScanner,
                    "run",
                    return_value=down_scan,
                ),
                patch("app.core.monitor.send_telegram_alert", return_value=True) as mock_tg,
                patch(
                    "app.core.monitor.send_email_alert",
                    side_effect=RuntimeError("SMTP timeout"),
                ) as mock_em,
            ):
                summary = run_target_check(tid, notify=True)
                self.assertEqual(mock_tg.call_count, 1)
                self.assertEqual(mock_em.call_count, 1)
                self.assertEqual(summary["alerts_sent"], 1)
                self.assertEqual(summary["alerts"][0]["sent_to_telegram"], 1)
                self.assertEqual(summary["alerts"][0]["sent_to_email"], 0)
                self.assertEqual(summary["alerts"][0]["delivery_status"], "Telegram Sent")

    def test_demo_mode_disables_both_telegram_and_email(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "demo_no_alerts.db")
            init_db(db_path)
            tid = add_target("Demo Target", "https://demo-target.example.com", 6)

            down_scan = {
                "target": "https://demo-target.example.com",
                "hostname": "demo-target.example.com",
                "scanned_at": "2026-12-12T15:20:00+00:00",
                "reachable": False,
                "error": "Demo down",
            }

            with (
                patch.dict(
                    os.environ,
                    {
                        "DEMO_MODE": "true",
                        "DB_PATH": db_path,
                        "TELEGRAM_BOT_TOKEN": "111:VALID_TG_TOKEN",
                        "TELEGRAM_CHAT_ID": "-100123",
                        "ALERT_EMAIL_TO": "secops@example.com",
                        "SMTP_HOST": "smtp.example.com",
                        "SMTP_USER": "alerts@example.com",
                        "SMTP_PASSWORD": "smtp_secret_value",
                        "RESEND_API_KEY": "re_secret_123",
                        "EMAIL_FROM": "Aegis <alerts@example.com>",
                    },
                    clear=False,
                ),
                patch("app.core.monitor._measure_response_time_ms", return_value=None),
                patch.object(
                    sys.modules["src.scanners.web_scanner"].WebScanner,
                    "run",
                    return_value=down_scan,
                ),
                patch("app.core.monitor.send_telegram_alert") as mock_tg,
                patch("app.core.monitor.send_email_alert") as mock_em,
                patch("app.alerts.email.smtplib.SMTP") as mock_smtp,
                patch("app.alerts.email.requests.post") as mock_resend,
            ):
                summary = run_target_check(tid, notify=True)
                self.assertEqual(summary["alerts_sent"], 0)
                mock_tg.assert_not_called()
                mock_em.assert_not_called()
                self.assertFalse(send_email_alert("Demo", "https://demo.example", SAMPLE_ALERT))
                mock_smtp.assert_not_called()
                mock_resend.assert_not_called()

                with TestClient(app) as client:
                    dash = client.get("/")
                    self.assertEqual(dash.status_code, 200)
                    self.assertIn("Telegram &amp; Email delivery disabled in demo", dash.text)

    def test_email_formatting_multiple_recipients_smtp_and_resend_fallback(self) -> None:
        recipients = parse_email_recipients(
            " secops@example.com , ciso@example.com, SECOPS@example.com ,  "
        )
        self.assertEqual(recipients, ["secops@example.com", "ciso@example.com"])

        subject, text_body, html_body = build_alert_email_content(
            "Al-Manahel Portal",
            "https://portal.example.edu",
            SAMPLE_ALERT,
        )
        self.assertEqual(subject, "[CRITICAL] Aegis Monitor: SITE_DOWN on Al-Manahel Portal")
        self.assertIn("Al-Manahel Portal", text_body)
        self.assertIn("https://portal.example.edu", text_body)
        self.assertIn("SITE_DOWN", text_body)
        self.assertIn("2026-12-12T15:05:00+00:00", text_body)
        # HTML body must escape <upstream>
        self.assertIn("&lt;upstream&gt;", html_body)
        self.assertNotIn("<upstream>", html_body)

        # 1. SMTP STARTTLS (port 587) with multiple recipients
        with patch.dict(
            os.environ,
            {
                "DEMO_MODE": "false",
                "ALERT_EMAIL_TO": "secops@example.com, ciso@example.com",
                "SMTP_HOST": "smtp.gmail.com",
                "SMTP_PORT": "587",
                "SMTP_USER": "sender@example.com",
                "SMTP_PASSWORD": "SUPER_SECRET_SMTP_PASS",
                "SMTP_FROM": "",
                "SMTP_USE_TLS": "true",
                "RESEND_API_KEY": "",
            },
            clear=False,
        ):
            mock_server = MagicMock()
            mock_smtp_cm = MagicMock()
            mock_smtp_cm.__enter__.return_value = mock_server
            with patch("app.alerts.email.smtplib.SMTP", return_value=mock_smtp_cm):
                ok = send_email_alert("Al-Manahel Portal", "https://portal.example.edu", SAMPLE_ALERT)
                self.assertTrue(ok)
                mock_server.starttls.assert_called_once()
                mock_server.login.assert_called_once_with("sender@example.com", "SUPER_SECRET_SMTP_PASS")
                sent_msg = mock_server.send_message.call_args.args[0]
                self.assertEqual(sent_msg["Subject"], "[CRITICAL] Aegis Monitor: SITE_DOWN on Al-Manahel Portal")
                self.assertEqual(sent_msg["From"], "sender@example.com")
                self.assertEqual(sent_msg["To"], "secops@example.com, ciso@example.com")

        # 2. SMTP failure automatically falls back to Resend HTTP API + redacts SMTP password in logs
        captured_logs: list[str] = []

        class _LogCapture(logging.Handler):
            def emit(self, record: logging.LogRecord) -> None:
                captured_logs.append(self.format(record))

        handler = _LogCapture()
        email_logger = logging.getLogger("app.alerts.email")
        email_logger.addHandler(handler)
        try:
            with patch.dict(
                os.environ,
                {
                    "DEMO_MODE": "false",
                    "ALERT_EMAIL_TO": "secops@example.com, ciso@example.com",
                    "SMTP_HOST": "smtp.gmail.com",
                    "SMTP_PORT": "587",
                    "SMTP_USER": "sender@example.com",
                    "SMTP_PASSWORD": "SUPER_SECRET_SMTP_PASS",
                    "RESEND_API_KEY": "re_SUPER_SECRET_RESEND_KEY",
                    "EMAIL_FROM": "Aegis Monitor <onboarding@resend.dev>",
                },
                clear=False,
            ):
                resend_ok = MagicMock(status_code=200, text='{"id":"em_123"}')
                with (
                    patch(
                        "app.alerts.email.smtplib.SMTP",
                        side_effect=smtplib.SMTPAuthenticationError(
                            535, b"Auth failed for SUPER_SECRET_SMTP_PASS"
                        ),
                    ),
                    patch("app.alerts.email.requests.post", return_value=resend_ok) as mock_resend,
                ):
                    ok_fallback = send_email_alert(
                        "Al-Manahel Portal",
                        "https://portal.example.edu",
                        SAMPLE_ALERT,
                    )
                    self.assertTrue(ok_fallback)
                    mock_resend.assert_called_once()
                    resend_payload = mock_resend.call_args.kwargs["json"]
                    self.assertEqual(resend_payload["to"], ["secops@example.com", "ciso@example.com"])
                    self.assertEqual(resend_payload["from"], "Aegis Monitor <onboarding@resend.dev>")

                joined_logs = "\n".join(captured_logs)
                self.assertNotIn("SUPER_SECRET_SMTP_PASS", joined_logs)
                self.assertNotIn("re_SUPER_SECRET_RESEND_KEY", joined_logs)
        finally:
            email_logger.removeHandler(handler)

    def test_v101_alerts_table_migration_backward_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "legacy_v101.db")
            conn = sqlite3.connect(db_path)
            conn.execute(
                """
                CREATE TABLE alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_id INTEGER NOT NULL,
                    scan_run_id INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    message TEXT NOT NULL,
                    sent_to_telegram INTEGER DEFAULT 0,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()
            conn.close()

            init_db(db_path)
            conn = sqlite3.connect(db_path)
            cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
            conn.close()
            self.assertIn("sent_to_email", cols)
            self.assertIn("delivery_status", cols)


if __name__ == "__main__":
    unittest.main()
