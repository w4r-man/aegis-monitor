"""Telegram Bot API notification sender for Aegis Monitor."""

from __future__ import annotations

import html
import logging
import os
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
import urllib3.util.connection as urllib3_connection
from dotenv import load_dotenv

from app.database.db import is_demo_mode

logger = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_PROJECT_ROOT / ".env")

DEFAULT_TELEGRAM_API_BASE = "https://api.telegram.org"
PLACEHOLDER_TOKENS = {"", "your_telegram_bot_token_here"}
PLACEHOLDER_CHAT_IDS = {"", "your_telegram_chat_id_here"}
PLACEHOLDER_PROXIES = {"", "your_telegram_proxy_here"}
PLACEHOLDER_API_BASES = {"", "your_telegram_api_base_here"}

SEVERITY_BADGES: dict[str, str] = {
    "critical": "🚨 [CRITICAL]",
    "high": "🔴 [HIGH]",
    "medium": "🟠 [MEDIUM]",
    "low": "🟡 [LOW]",
}

_ipv4_tls = threading.local()
_orig_allowed_gai_family = urllib3_connection.allowed_gai_family


def _thread_aware_allowed_gai_family() -> socket.AddressFamily:
    if getattr(_ipv4_tls, "force_ipv4", False):
        return socket.AF_INET
    return _orig_allowed_gai_family()


urllib3_connection.allowed_gai_family = _thread_aware_allowed_gai_family


@contextmanager
def _force_ipv4() -> Iterator[None]:
    """Force IPv4 (AF_INET) DNS resolution in the current thread for the block duration."""
    previous = getattr(_ipv4_tls, "force_ipv4", False)
    _ipv4_tls.force_ipv4 = True
    try:
        yield
    finally:
        _ipv4_tls.force_ipv4 = previous


def _format_alert_html(
    target_name: str,
    target_url: str,
    alert: dict[str, Any],
) -> str:
    severity_raw = str(alert.get("severity") or "Info")
    badge = SEVERITY_BADGES.get(severity_raw.lower(), f"ℹ️ [{severity_raw.upper()}]")
    alert_type = str(alert.get("alert_type") or "SECURITY_ALERT")
    message = str(alert.get("message") or "Security issue detected.")
    created_at = alert.get("created_at")

    lines = [
        f"<b>{html.escape(badge)} Aegis Monitor Alert</b>",
        "",
        f"<b>Target:</b> {html.escape(target_name)}",
        f"<b>URL:</b> {html.escape(target_url)}",
        f"<b>Type:</b> <code>{html.escape(alert_type)}</code>",
        f"<b>Details:</b> {html.escape(message)}",
    ]
    if created_at:
        lines.append(f"<b>Time (UTC):</b> <code>{html.escape(str(created_at))}</code>")

    return "\n".join(lines)


def _redact_secret(text: str, *secrets: str) -> str:
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _resolve_api_base() -> str:
    raw_base = os.getenv("TELEGRAM_API_BASE", "").strip()
    if raw_base in PLACEHOLDER_API_BASES:
        return DEFAULT_TELEGRAM_API_BASE
    if not raw_base.startswith(("http://", "https://")):
        raw_base = f"https://{raw_base}"
    return raw_base.rstrip("/")


def _build_proxies() -> dict[str, str] | None:
    proxy_url = os.getenv("TELEGRAM_PROXY", "").strip()
    if proxy_url in PLACEHOLDER_PROXIES:
        return None
    return {
        "http": proxy_url,
        "https": proxy_url,
    }


def is_telegram_configured() -> bool:
    """Return True when non-placeholder Telegram bot credentials are configured."""
    if is_demo_mode():
        return False
    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    return bot_token not in PLACEHOLDER_TOKENS and chat_id not in PLACEHOLDER_CHAT_IDS


def send_telegram_alert(
    target_name: str,
    target_url: str,
    alert: dict[str, Any],
    timeout: int = 10,
) -> bool:
    """Send a formatted alert via Telegram Bot API; return True on HTTP 200, else False."""
    if is_demo_mode():
        return False

    bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    api_base = _resolve_api_base()
    proxy_url = os.getenv("TELEGRAM_PROXY", "").strip()
    proxy_password = urlparse(proxy_url).password or "" if proxy_url else ""
    api_base_password = urlparse(api_base).password or ""

    if bot_token in PLACEHOLDER_TOKENS or chat_id in PLACEHOLDER_CHAT_IDS:
        logger.warning(
            "Telegram notification skipped: TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID "
            "is missing or still set to placeholder values in .env."
        )
        return False

    endpoint = f"{api_base}/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": _format_alert_html(target_name, target_url, alert),
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    request_kwargs: dict[str, Any] = {
        "json": payload,
        "timeout": timeout,
    }
    proxies = _build_proxies()
    if proxies:
        request_kwargs["proxies"] = proxies

    try:
        with _force_ipv4():
            response = requests.post(endpoint, **request_kwargs)

        if response.status_code == 200:
            try:
                body = response.json()
                if isinstance(body, dict) and body.get("ok") is False:
                    desc = _redact_secret(
                        str(body.get("description", "Unknown error")),
                        bot_token,
                        proxy_password,
                        api_base_password,
                    )
                    logger.warning("Telegram API rejected message: %s", desc)
                    return False
            except ValueError:
                pass
            logger.info(
                "Telegram alert sent for '%s' (%s).",
                target_name,
                alert.get("alert_type", "UNKNOWN"),
            )
            return True

        error_detail = ""
        try:
            body = response.json()
            if isinstance(body, dict) and body.get("description"):
                error_detail = f" ({body['description']})"
        except ValueError:
            pass

        safe_detail = _redact_secret(error_detail, bot_token, proxy_password, api_base_password)
        logger.warning(
            "Telegram alert delivery failed with HTTP %s%s.",
            response.status_code,
            safe_detail,
        )
        return False
    except requests.RequestException as exc:
        safe_err = _redact_secret(str(exc), bot_token, proxy_password, api_base_password)
        if "SOCKS" in str(exc):
            logger.warning(
                "Telegram alert delivery failed (%s). Install PySocks (`pip install PySocks`) "
                "when using a socks5/socks5h TELEGRAM_PROXY.",
                safe_err,
            )
        else:
            logger.warning("Telegram alert delivery failed due to network error: %s", safe_err)
        return False
