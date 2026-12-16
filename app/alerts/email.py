"""Email alert notification channel (stdlib SMTP + optional Resend HTTP API fallback)."""

from __future__ import annotations

import html
import logging
import os
import smtplib
import ssl
from datetime import UTC, datetime
from email.message import EmailMessage
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
from dotenv import load_dotenv

from app.database.db import is_demo_mode

logger = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_PROJECT_ROOT / ".env")

RESEND_API_URL = "https://api.resend.com/emails"
TRUTHY_VALUES: frozenset[str] = frozenset({"true", "1", "yes"})

PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "",
        "your_email_here",
        "your_alert_email_here",
        "your_smtp_host_here",
        "your_smtp_user_here",
        "your_smtp_password_here",
        "your_app_password_here",
        "your_resend_api_key_here",
    }
)

SEVERITY_COLORS: dict[str, tuple[str, str]] = {
    "critical": ("#dc2626", "#fef2f2"),
    "high": ("#ea580c", "#fff7ed"),
    "medium": ("#d97706", "#fffbeb"),
    "low": ("#2563eb", "#eff6ff"),
}


def _sanitize_header_value(value: str) -> str:
    """Strip CR/LF characters to prevent email header injection."""
    return value.replace("\r", " ").replace("\n", " ").strip()


def _redact_secret(text: str, *secrets: str) -> str:
    redacted = text
    for secret in secrets:
        if secret:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def parse_email_recipients(raw_recipients: str | None) -> list[str]:
    """Parse a comma-separated recipient string into a deduplicated list of addresses."""
    if not raw_recipients:
        return []
    recipients: list[str] = []
    seen: set[str] = set()
    for part in raw_recipients.split(","):
        cleaned = _sanitize_header_value(part)
        if not cleaned or cleaned.lower() in PLACEHOLDER_VALUES or "@" not in cleaned:
            continue
        lowered = cleaned.lower()
        if lowered not in seen:
            seen.add(lowered)
            recipients.append(cleaned)
    return recipients


def _is_smtp_configured() -> bool:
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_from = os.getenv("SMTP_FROM", "").strip() or smtp_user
    return (
        smtp_host.lower() not in PLACEHOLDER_VALUES
        and smtp_from.lower() not in PLACEHOLDER_VALUES
    )


def _is_resend_configured() -> bool:
    api_key = os.getenv("RESEND_API_KEY", "").strip()
    email_from = (
        os.getenv("EMAIL_FROM", "").strip()
        or os.getenv("SMTP_FROM", "").strip()
    )
    return (
        api_key.lower() not in PLACEHOLDER_VALUES
        and email_from.lower() not in PLACEHOLDER_VALUES
    )


def is_email_configured() -> bool:
    """Return True when ALERT_EMAIL_TO and either SMTP or Resend transport are configured."""
    if is_demo_mode():
        return False
    recipients = parse_email_recipients(os.getenv("ALERT_EMAIL_TO", ""))
    if not recipients:
        return False
    return _is_smtp_configured() or _is_resend_configured()


def build_alert_email_content(
    target_name: str,
    target_url: str,
    alert: dict[str, Any],
) -> tuple[str, str, str]:
    """Build (subject, plain_text_body, html_body) for a security or uptime alert."""
    severity = _sanitize_header_value(str(alert.get("severity") or "INFO")).upper()
    rule = _sanitize_header_value(str(alert.get("alert_type") or "SECURITY_ALERT"))
    clean_target = _sanitize_header_value(target_name or "Monitored Target")
    clean_url = _sanitize_header_value(target_url or "")
    details = str(alert.get("message") or "Security or availability issue detected.").strip()
    timestamp = str(alert.get("created_at") or datetime.now(UTC).isoformat()).strip()

    subject = f"[{severity}] Aegis Monitor: {rule} on {clean_target}"

    text_body = "\n".join(
        [
            f"Aegis Monitor Security Alert [{severity}]",
            "=" * 48,
            f"Target:    {clean_target}",
            f"URL:       {clean_url}",
            f"Rule:      {rule}",
            f"Severity:  {severity}",
            f"Details:   {details}",
            f"Time (UTC): {timestamp}",
            "",
            "--",
            "Aegis Monitor Automated Security & Uptime Operations",
        ]
    )

    accent_fg, accent_bg = SEVERITY_COLORS.get(severity.lower(), ("#18181b", "#f4f4f5"))
    safe_target = html.escape(clean_target)
    safe_url = html.escape(clean_url)
    safe_rule = html.escape(rule)
    safe_severity = html.escape(severity)
    safe_details = html.escape(details)
    safe_time = html.escape(timestamp)
    url_cell = (
        f'<a href="{safe_url}" style="color:#18181b;">{safe_url}</a>'
        if urlsplit(clean_url).scheme.lower() in ("http", "https")
        else safe_url
    )

    html_body = f"""<!DOCTYPE html>
<html lang="en">
<body style="margin:0;padding:24px;background:#fafafa;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#18181b;">
  <div style="max-width:560px;margin:0 auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:8px;overflow:hidden;">
    <div style="padding:16px 20px;background:#09090b;color:#fafafa;font-size:14px;font-weight:600;">
      Aegis Monitor &mdash; Security &amp; Drift Alert
    </div>
    <div style="padding:20px;">
      <div style="display:inline-block;padding:4px 10px;border-radius:4px;background:{accent_bg};color:{accent_fg};font-size:12px;font-weight:700;letter-spacing:0.4px;margin-bottom:16px;">
        {safe_severity} &middot; {safe_rule}
      </div>
      <table style="width:100%;border-collapse:collapse;font-size:13px;line-height:1.5;">
        <tr>
          <td style="padding:6px 0;color:#71717a;width:110px;font-weight:600;">Target</td>
          <td style="padding:6px 0;color:#09090b;font-weight:600;">{safe_target}</td>
        </tr>
        <tr>
          <td style="padding:6px 0;color:#71717a;font-weight:600;">URL</td>
          <td style="padding:6px 0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">{url_cell}</td>
        </tr>
        <tr>
          <td style="padding:6px 0;color:#71717a;font-weight:600;">Alert Rule</td>
          <td style="padding:6px 0;"><code style="background:#f4f4f5;padding:2px 6px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">{safe_rule}</code></td>
        </tr>
        <tr>
          <td style="padding:6px 0;color:#71717a;font-weight:600;">Severity</td>
          <td style="padding:6px 0;color:{accent_fg};font-weight:600;">{safe_severity}</td>
        </tr>
        <tr>
          <td style="padding:6px 0;color:#71717a;font-weight:600;vertical-align:top;">Finding</td>
          <td style="padding:6px 0;color:#27272a;">{safe_details}</td>
        </tr>
        <tr>
          <td style="padding:6px 0;color:#71717a;font-weight:600;">Time (UTC)</td>
          <td style="padding:6px 0;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:#52525b;">{safe_time}</td>
        </tr>
      </table>
    </div>
  </div>
</body>
</html>"""

    return subject, text_body, html_body


def _send_via_smtp(
    recipients: list[str],
    subject: str,
    text_body: str,
    html_body: str,
    timeout: int = 10,
) -> bool:
    smtp_host = os.getenv("SMTP_HOST", "").strip()
    raw_port = os.getenv("SMTP_PORT", "587").strip() or "587"
    smtp_user = os.getenv("SMTP_USER", "").strip()
    smtp_password = os.getenv("SMTP_PASSWORD", "").strip()
    smtp_from = _sanitize_header_value(os.getenv("SMTP_FROM", "").strip() or smtp_user)
    use_tls = os.getenv("SMTP_USE_TLS", "true").strip().lower() in TRUTHY_VALUES

    try:
        smtp_port = int(raw_port)
    except ValueError:
        logger.warning("Email alert SMTP failed: invalid SMTP_PORT '%s'.", raw_port)
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_from
    msg["To"] = ", ".join(recipients)
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    tls_context = ssl.create_default_context()
    has_auth = (
        smtp_user.lower() not in PLACEHOLDER_VALUES
        and smtp_password.lower() not in PLACEHOLDER_VALUES
    )

    try:
        if smtp_port == 465:
            with smtplib.SMTP_SSL(
                smtp_host,
                smtp_port,
                timeout=timeout,
                context=tls_context,
            ) as server:
                if has_auth:
                    server.login(smtp_user, smtp_password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=timeout) as server:
                server.ehlo()
                if use_tls:
                    server.starttls(context=tls_context)
                    server.ehlo()
                if has_auth:
                    server.login(smtp_user, smtp_password)
                server.send_message(msg)

        logger.info("Email alert delivered via SMTP to %d recipient(s).", len(recipients))
        return True
    except (smtplib.SMTPException, OSError) as exc:
        safe_err = _redact_secret(str(exc), smtp_password)
        logger.warning("SMTP email alert delivery failed: %s", safe_err)
        return False


def _send_via_resend(
    recipients: list[str],
    subject: str,
    text_body: str,
    html_body: str,
    timeout: int = 10,
) -> bool:
    api_key = os.getenv("RESEND_API_KEY", "").strip()
    email_from = _sanitize_header_value(
        os.getenv("EMAIL_FROM", "").strip() or os.getenv("SMTP_FROM", "").strip()
    )

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "from": email_from,
        "to": recipients,
        "subject": subject,
        "text": text_body,
        "html": html_body,
    }

    try:
        response = requests.post(
            RESEND_API_URL,
            headers=headers,
            json=payload,
            timeout=timeout,
        )
        if 200 <= response.status_code < 300:
            logger.info("Email alert delivered via Resend API to %d recipient(s).", len(recipients))
            return True

        safe_body = _redact_secret(response.text[:300], api_key)
        logger.warning(
            "Resend API email alert failed with HTTP %s: %s",
            response.status_code,
            safe_body,
        )
        return False
    except requests.RequestException as exc:
        safe_err = _redact_secret(str(exc), api_key)
        logger.warning("Resend API email alert failed due to network error: %s", safe_err)
        return False


def send_email_alert(
    target_name: str,
    target_url: str,
    alert: dict[str, Any],
    timeout: int = 10,
) -> bool:
    """Send an alert email via SMTP (with optional Resend HTTP fallback); return True on success."""
    if is_demo_mode():
        return False

    recipients = parse_email_recipients(os.getenv("ALERT_EMAIL_TO", ""))
    if not recipients:
        return False

    smtp_ready = _is_smtp_configured()
    resend_ready = _is_resend_configured()
    if not smtp_ready and not resend_ready:
        logger.warning(
            "Email alert skipped: ALERT_EMAIL_TO is set, without valid SMTP_HOST/SMTP_FROM "
            "or RESEND_API_KEY/EMAIL_FROM configuration."
        )
        return False

    subject, text_body, html_body = build_alert_email_content(target_name, target_url, alert)

    if smtp_ready:
        if _send_via_smtp(recipients, subject, text_body, html_body, timeout=timeout):
            return True
        if resend_ready:
            logger.info("Attempting Resend HTTP API fallback after SMTP failure...")
            return _send_via_resend(recipients, subject, text_body, html_body, timeout=timeout)
        return False

    return _send_via_resend(recipients, subject, text_body, html_body, timeout=timeout)
