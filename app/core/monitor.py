"""Passive scan execution, latency measurement, risk scoring, WAF detection, and drift analysis."""

from __future__ import annotations

import json
import logging
import re
import smtplib
import sys
import threading
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv
from src.scanners.api_js_scanner import ApiJsScanner
from src.scanners.web_scanner import WebScanner

from app.alerts.email import is_email_configured, send_email_alert
from app.alerts.telegram import is_telegram_configured, send_telegram_alert
from app.core.url_safety import (
    UnsafeTargetError,
    build_guarded_session,
    harden_session,
    install_socket_guard,
    validate_target_url,
)
from app.database.db import (
    get_latest_scan,
    get_target_by_id,
    is_demo_mode,
    save_alerts,
    save_scan_run,
    update_alert_delivery,
    was_recently_alerted,
)

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_PROJECT_ROOT / ".env")

logger = logging.getLogger(__name__)

ALERT_COOLDOWN_HOURS = 24
SSL_EXPIRY_THRESHOLD_DAYS = 15

HIGH_IMPACT_SENSITIVE_PATHS: dict[str, str] = {
    "/.env": "Critical",
    "/.git/config": "High",
}

CRITICAL_SECURITY_HEADERS: frozenset[str] = frozenset(
    {
        "content-security-policy",
        "strict-transport-security",
    }
)

STANDARD_SECURITY_HEADERS: frozenset[str] = frozenset(
    {
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    }
)

HEADER_REMEDIATION_GUIDANCE: dict[str, tuple[str, str, str]] = {
    "strict-transport-security": (
        "Medium",
        "Browsers may allow initial cleartext HTTP connections, exposing sessions to SSL-stripping attacks.",
        "Return 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS responses.",
    ),
    "content-security-policy": (
        "Medium",
        "Lack of a Content-Security-Policy increases the impact of Cross-Site Scripting (XSS) and unauthorized script injection.",
        "Define a restrictive 'Content-Security-Policy' header limiting script-src, object-src, and frame-ancestors.",
    ),
    "x-frame-options": (
        "Low",
        "Pages may be embedded inside third-party iframes, enabling UI redressing (clickjacking) attacks.",
        "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (alongside CSP frame-ancestors).",
    ),
    "x-content-type-options": (
        "Low",
        "Browsers may MIME-sniff responses away from the declared Content-Type, facilitating drive-by script execution.",
        "Set 'X-Content-Type-Options: nosniff' on all HTTP responses.",
    ),
    "referrer-policy": (
        "Low",
        "Sensitive URL paths or query parameters may leak to external origins via the Referer header.",
        "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
    ),
    "permissions-policy": (
        "Low",
        "Browser APIs (camera, microphone, geolocation) remain available to embedded contexts by default.",
        "Set 'Permissions-Policy: camera=(), microphone=(), geolocation=()' to disable unused browser features.",
    ),
}

_AES_JS_SCRIPT_RE = re.compile(r"""(?:src\s*=\s*["'][^"']*|^|/)aes\.js\b""", re.IGNORECASE)
_CF_TITLE_RE = re.compile(r"<title>\s*just a moment\.\.\.\s*</title>", re.IGNORECASE)
_CF_ACCESS_DENIED_RE = re.compile(
    r"access denied\s*\|[\s\S]{0,240}used cloudflare",
    re.IGNORECASE,
)

_probe_tls = threading.local()
_ORIG_REQUESTS_GET = requests.get

SCANNER_USER_AGENT = "AegisAudit/0.1 (Security Scanner)"

# Pin aegis-audit's raw TLS certificate probe (socket.create_connection) to validated public IPs.
install_socket_guard(sys.modules.get(WebScanner.__module__))


def _harden_scanner(scanner: Any) -> Any:
    """Apply SSRF-guarded transport (IP pinning + per-redirect validation) to a scanner session."""
    session = getattr(scanner, "session", None)
    if isinstance(session, requests.Session):
        harden_session(session)
    return scanner


def _probe_get(url: str, timeout: int) -> requests.Response:
    """Perform a single SSRF-guarded GET (every redirect hop is IP-validated before connecting)."""
    if requests.get is not _ORIG_REQUESTS_GET:
        # Preserve unit-test mocks that patch app.core.monitor.requests.get directly.
        return requests.get(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": SCANNER_USER_AGENT},
        )
    with build_guarded_session(SCANNER_USER_AGENT) as session:
        return session.get(url, timeout=timeout, allow_redirects=True)


def _parse_scan_payload(payload: Any) -> dict[str, Any] | None:
    """Safely normalize a scan payload (None, JSON string, DB row, or dict) into a dict."""
    if not payload:
        return None
    if isinstance(payload, str):
        try:
            parsed = json.loads(payload)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None
    if isinstance(payload, dict):
        if "raw_json" in payload and isinstance(payload["raw_json"], str):
            return _parse_scan_payload(payload["raw_json"])
        return payload
    return None


def _normalize_path(path: str) -> str:
    return "/" + path.strip().lstrip("/")


def _compute_is_up(scan_data: dict[str, Any]) -> int:
    """Return 1 if target is reachable with non-5xx HTTP status, else 0."""
    status_code = scan_data.get("status_code")
    if status_code is not None and status_code >= 500:
        return 0

    if "is_up" in scan_data and scan_data["is_up"] is not None:
        return 1 if scan_data["is_up"] else 0

    if "reachable" in scan_data:
        return 1 if scan_data.get("reachable") else 0

    return 1


def _extract_ssl_days_left(scan_data: dict[str, Any]) -> int | None:
    if "ssl_days_left" in scan_data and scan_data["ssl_days_left"] is not None:
        return int(scan_data["ssl_days_left"])
    ssl_info = scan_data.get("ssl_tls")
    if isinstance(ssl_info, dict) and ssl_info.get("days_remaining") is not None:
        return int(ssl_info["days_remaining"])
    return None


def _extract_cors_severity(scan_data: dict[str, Any]) -> str | None:
    if scan_data.get("cors_severity"):
        return str(scan_data["cors_severity"])
    cors_info = scan_data.get("cors")
    if isinstance(cors_info, dict) and cors_info.get("severity"):
        return str(cors_info["severity"])
    return None


def detect_waf_challenge(
    headers: Mapping[str, Any] | None,
    body: str | None,
) -> dict[str, Any]:
    """Detect passive WAF or bot JS-challenge interstitial pages from headers and HTML body."""
    headers_lower = {
        str(k).lower(): str(v).lower()
        for k, v in (headers or {}).items()
    }
    body_sample = (body or "")[:65536]
    body_lower = body_sample.lower()

    # 1. InfinityFree / Byet / OpenResty testcookie-nginx-module JS challenge
    if (
        "slowaes" in body_lower
        or "tonumbers(" in body_lower
        or "__test=" in body_lower
        or "this site requires javascript to work" in body_lower
        or _AES_JS_SCRIPT_RE.search(body_sample) is not None
    ):
        return {
            "detected": True,
            "provider": "JS Challenge (OpenResty/InfinityFree)",
        }

    # 2. Cloudflare JS / Managed / Turnstile / Block interstitial
    cf_mitigated = headers_lower.get("cf-mitigated", "")
    if (
        "challenge" in cf_mitigated
        or "/cdn-cgi/challenge-platform" in body_lower
        or "cf-browser-verification" in body_lower
        or "_cf_chl_opt" in body_lower
        or _CF_TITLE_RE.search(body_sample) is not None
        or ("just a moment..." in body_lower and "cloudflare" in body_lower)
        or _CF_ACCESS_DENIED_RE.search(body_sample) is not None
    ):
        return {
            "detected": True,
            "provider": "WAF Challenge (Cloudflare)",
        }

    # 3. DDoS-Guard interstitial
    if "check.ddos-guard.net" in body_lower or "ddos-guard" in body_lower:
        return {
            "detected": True,
            "provider": "WAF Challenge (DDoS-Guard)",
        }

    # 4. Imperva / Incapsula bot wall
    if "_incapsula_resource" in body_lower or "incapsula incident id" in body_lower:
        return {
            "detected": True,
            "provider": "WAF Challenge (Imperva/Incapsula)",
        }

    # 5. Sucuri CloudProxy firewall interstitial
    if (
        "sucuri_cloudproxy" in body_lower
        or "sucuri website firewall - access denied" in body_lower
        or "x-sucuri-block" in headers_lower
    ):
        return {
            "detected": True,
            "provider": "WAF Challenge (Sucuri)",
        }

    return {
        "detected": False,
        "provider": None,
    }


def extract_waf_info(scan_data: dict[str, Any]) -> dict[str, Any]:
    """Extract normalized WAF/JS-challenge metadata from stored scan_data."""
    waf_block = scan_data.get("waf_challenge")
    if isinstance(waf_block, dict) and waf_block.get("detected"):
        return {
            "detected": True,
            "provider": str(waf_block.get("provider") or "WAF / JS Challenge"),
        }
    if scan_data.get("waf_detected"):
        return {
            "detected": True,
            "provider": str(scan_data.get("waf_provider") or "WAF / JS Challenge"),
        }
    return {"detected": False, "provider": None}


def map_risk_score_to_level(score: int | None) -> str:
    """Map numeric passive Risk Score (0-100) to OVERALL RISK tier."""
    if score is None:
        return "N/A"
    if score <= 0:
        return "INFO"
    if score <= 24:
        return "LOW"
    if score <= 49:
        return "MEDIUM"
    if score <= 74:
        return "HIGH"
    return "CRITICAL"


def _has_invalid_or_expired_tls(scan_data: dict[str, Any], ssl_days_left: int | None) -> bool:
    if ssl_days_left is not None and ssl_days_left < 0:
        return True
    ssl_info = scan_data.get("ssl_tls")
    if isinstance(ssl_info, dict):
        if ssl_info.get("is_expired") is True:
            return True
        if ssl_info.get("enabled") is False and bool(
            ssl_info.get("error") or ssl_info.get("issue")
        ):
            return True
    return False


def calculate_risk_score(scan_data: dict[str, Any]) -> int:
    """Compute deterministic 0-100 passive security Risk Score from scan findings."""
    score = 0

    is_up = _compute_is_up(scan_data)
    ssl_days_left = _extract_ssl_days_left(scan_data)

    # Availability / TLS posture (+40 for down/5xx or expired/invalid TLS; +20 for expiring <= 15d)
    if is_up == 0 or _has_invalid_or_expired_tls(scan_data, ssl_days_left):
        score += 40
    elif ssl_days_left is not None and ssl_days_left <= SSL_EXPIRY_THRESHOLD_DAYS:
        score += 20

    # High-risk CORS misconfiguration (+30)
    cors_sev = (_extract_cors_severity(scan_data) or "").lower()
    if cors_sev in ("high", "critical"):
        score += 30

    # Missing security headers (+10 critical, +5 standard)
    headers_audit = scan_data.get("headers_audit")
    if isinstance(headers_audit, dict) and isinstance(headers_audit.get("missing"), list):
        seen_headers: set[str] = set()
        for item in headers_audit["missing"]:
            header_name = (
                str(item.get("header") or "").strip().lower()
                if isinstance(item, dict)
                else str(item).strip().lower()
            )
            if not header_name or header_name in seen_headers:
                continue
            seen_headers.add(header_name)
            if header_name in CRITICAL_SECURITY_HEADERS:
                score += 10
            elif header_name in STANDARD_SECURITY_HEADERS:
                score += 5
            else:
                score += 5

    # High-impact exposed sensitive files (/.env, /.git/config)
    api_js = scan_data.get("api_js_audit")
    if isinstance(api_js, dict) and isinstance(api_js.get("exposed_paths"), list):
        for exposed in api_js["exposed_paths"]:
            if not isinstance(exposed, dict) or not exposed.get("path"):
                continue
            norm_path = _normalize_path(str(exposed["path"]))
            sev = str(exposed.get("severity") or "").lower()
            if norm_path == "/.env" or sev == "critical":
                score += 40
            elif norm_path == "/.git/config" or sev == "high":
                score += 25

    return min(100, score)


def compute_risk_assessment(scan_data: dict[str, Any]) -> dict[str, Any]:
    """Compute Risk Score, Overall Risk tier, structured findings, and remediation actions."""
    risk_score = calculate_risk_score(scan_data)
    overall_risk = map_risk_score_to_level(risk_score)

    findings: list[dict[str, str]] = []
    priority_actions: list[str] = []

    is_up = _compute_is_up(scan_data)
    status_code = scan_data.get("status_code")
    ssl_days_left = _extract_ssl_days_left(scan_data)
    ssl_info = scan_data.get("ssl_tls") if isinstance(scan_data.get("ssl_tls"), dict) else {}

    # 1. Availability / HTTP 5xx
    if is_up == 0:
        reason = (
            f"HTTP {status_code} server error"
            if status_code is not None and status_code >= 500
            else str(scan_data.get("error") or "Target failed connection or TLS handshake")
        )
        findings.append(
            {
                "title": "Target Unreachable or Returning Server Error",
                "severity": "Critical",
                "owasp_category": "A05:2021 - Security Misconfiguration / Availability",
                "impact": f"The monitored endpoint could not complete a healthy HTTP response ({reason}).",
                "remediation": "Verify origin server health, upstream proxy availability, DNS records, and TLS certificate validity.",
            }
        )
        priority_actions.append("Restore endpoint availability and verify valid TLS termination.")

    # 2. TLS validity & expiry
    if _has_invalid_or_expired_tls(scan_data, ssl_days_left):
        tls_detail = (
            f"Certificate expired {abs(ssl_days_left)} day(s) ago."
            if ssl_days_left is not None and ssl_days_left < 0
            else str(ssl_info.get("issue") or ssl_info.get("error") or "TLS is disabled or invalid.")
        )
        findings.append(
            {
                "title": "Expired, Missing, or Invalid SSL/TLS Configuration",
                "severity": "High",
                "owasp_category": "A02:2021 - Cryptographic Failures",
                "impact": f"Transport encryption cannot be trusted by clients ({tls_detail}).",
                "remediation": "Provision and auto-renew a valid TLS certificate (e.g. Let's Encrypt) and enforce HTTPS redirects.",
            }
        )
        priority_actions.append("Renew or enable HTTPS/TLS with a valid certificate chain immediately.")
    elif ssl_days_left is not None and ssl_days_left <= SSL_EXPIRY_THRESHOLD_DAYS:
        findings.append(
            {
                "title": f"SSL/TLS Certificate Expiring Soon ({ssl_days_left} day(s) remaining)",
                "severity": "High",
                "owasp_category": "A02:2021 - Cryptographic Failures",
                "impact": "Imminent certificate expiration will trigger browser security warnings and service disruption.",
                "remediation": "Renew the TLS certificate before expiration and verify automated ACME renewal timers.",
            }
        )
        priority_actions.append(f"Renew the TLS certificate (expires in {ssl_days_left} day(s)).")

    # 3. CORS misconfiguration
    cors_info = scan_data.get("cors") if isinstance(scan_data.get("cors"), dict) else {}
    cors_sev = (_extract_cors_severity(scan_data) or "").lower()
    if cors_sev in ("high", "critical"):
        cors_status = str(
            cors_info.get("status")
            or "Arbitrary or wildcard Origin permitted with Allow-Credentials"
        )
        findings.append(
            {
                "title": "High-Risk Cross-Origin Resource Sharing (CORS) Policy",
                "severity": "High",
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "impact": f"{cors_status}, allowing malicious third-party sites to perform authenticated cross-origin reads.",
                "remediation": "Restrict 'Access-Control-Allow-Origin' to an explicit allowlist of trusted origins and disable 'Access-Control-Allow-Credentials' on public endpoints.",
            }
        )
        priority_actions.append("Lock down Access-Control-Allow-Origin to trusted origins only.")
    elif cors_sev == "medium":
        findings.append(
            {
                "title": "Permissive Origin Reflection in CORS Policy",
                "severity": "Medium",
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "impact": "Arbitrary Origin headers are reflected in Access-Control-Allow-Origin.",
                "remediation": "Validate incoming Origin headers against a strict server-side allowlist.",
            }
        )

    # 4. Non-Info exposed paths (/.env, /.git/config, OpenAPI specs)
    api_js = scan_data.get("api_js_audit") if isinstance(scan_data.get("api_js_audit"), dict) else {}
    exposed_paths = api_js.get("exposed_paths") if isinstance(api_js.get("exposed_paths"), list) else []
    for item in exposed_paths:
        if not isinstance(item, dict) or not item.get("path"):
            continue
        raw_sev = str(item.get("severity") or "Info")
        if raw_sev.lower() == "info":
            continue
        norm_path = _normalize_path(str(item["path"]))
        findings.append(
            {
                "title": f"Publicly Accessible Sensitive Path ({norm_path})",
                "severity": raw_sev if raw_sev in ("Critical", "High", "Medium", "Low") else "Low",
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "impact": f"The endpoint '{norm_path}' returned HTTP {item.get('status_code', 200)} and may expose configuration or API schema metadata.",
                "remediation": f"Block public access to '{norm_path}' in your web server or reverse-proxy configuration.",
            }
        )
        priority_actions.append(f"Restrict public HTTP access to '{norm_path}'.")

    # 5. Missing security headers (critical first, then standard)
    headers_audit = scan_data.get("headers_audit") if isinstance(scan_data.get("headers_audit"), dict) else {}
    missing_list = headers_audit.get("missing") if isinstance(headers_audit.get("missing"), list) else []

    ordered_missing: list[dict[str, Any]] = sorted(
        (m for m in missing_list if isinstance(m, dict) and m.get("header")),
        key=lambda m: (0 if str(m["header"]).lower() in CRITICAL_SECURITY_HEADERS else 1, str(m["header"])),
    )

    missing_names: list[str] = []
    for item in ordered_missing:
        header_name = str(item["header"]).strip()
        h_lower = header_name.lower()
        missing_names.append(header_name)
        sev, impact, fix = HEADER_REMEDIATION_GUIDANCE.get(
            h_lower,
            (
                "Low",
                str(item.get("purpose") or f"Missing recommended HTTP response header '{header_name}'."),
                f"Configure your web server or application middleware to send the '{header_name}' security header.",
            ),
        )
        findings.append(
            {
                "title": f"Missing HTTP Security Header: {header_name}",
                "severity": sev,
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "impact": impact,
                "remediation": fix,
            }
        )

    if missing_names:
        priority_actions.append(
            f"Add missing HTTP response security headers ({', '.join(missing_names)})."
        )

    hostname = str(scan_data.get("hostname") or scan_data.get("target") or "target")
    waf_info = extract_waf_info(scan_data)
    if waf_info["detected"]:
        exec_summary = (
            f"Passive security scan for {hostname} encountered an automated protection interstitial "
            f"({waf_info['provider']}). Reported Risk Score ({risk_score}/100, {overall_risk}) and "
            f"{len(findings)} finding(s) reflect the challenge page response rather than the origin application."
        )
    elif not findings:
        exec_summary = (
            f"Passive technical security assessment completed for {hostname} with 0 findings "
            f"(Risk Score: {risk_score}/100, Overall Risk: {overall_risk}). Core HTTP security headers, "
            "TLS posture, and CORS policy passed baseline checks."
        )
    else:
        exec_summary = (
            f"Passive technical security assessment for {hostname} identified {len(findings)} finding(s) "
            f"resulting in a deterministic Risk Score of {risk_score}/100 ({overall_risk}). "
            "Review the prioritized findings and hardening actions below."
        )

    return {
        "risk_score": risk_score,
        "overall_risk": overall_risk,
        "findings": findings,
        "priority_actions": priority_actions,
        "executive_summary": exec_summary,
    }


def _measure_response_time_ms(url: str, timeout: int = 10) -> int | None:
    """Measure single-request HTTP GET latency in milliseconds and inspect for WAF challenges."""
    normalized_url = WebScanner._normalize_url(url)
    _probe_tls.waf_result = None
    start = time.perf_counter()
    try:
        response = _probe_get(normalized_url, timeout)
        elapsed_ms = round((time.perf_counter() - start) * 1000)
        _probe_tls.waf_result = detect_waf_challenge(response.headers, response.text)
        return max(1, elapsed_ms)
    except requests.RequestException:
        return None


def detect_drift(
    previous_scan_json: str | dict[str, Any] | None,
    current_scan_data: str | dict[str, Any],
) -> list[dict[str, Any]]:
    """Evaluate all 5 security drift and alert rules against previous and current scans."""
    curr = _parse_scan_payload(current_scan_data)
    if not curr:
        return []

    prev = _parse_scan_payload(previous_scan_json)
    alerts: list[dict[str, Any]] = []
    now_iso = datetime.now(UTC).isoformat()

    # 1. SITE_DOWN (Critical): is_up is 0 (unreachable or HTTP 5xx)
    curr_is_up = _compute_is_up(curr)
    status_code = curr.get("status_code")
    if curr_is_up == 0:
        if not curr.get("reachable", False) and status_code is None:
            reason = curr.get("error") or "target is unreachable"
            msg = f"Site is down: {reason}"
        else:
            msg = f"Site returned server error HTTP {status_code}."
        alerts.append(
            {
                "severity": "Critical",
                "alert_type": "SITE_DOWN",
                "message": msg,
                "created_at": now_iso,
            }
        )

    # 2. SSL_EXPIRING (High): ssl_days_left is not null and <= 15 days
    ssl_days_left = _extract_ssl_days_left(curr)
    if ssl_days_left is not None and ssl_days_left <= SSL_EXPIRY_THRESHOLD_DAYS:
        if ssl_days_left < 0:
            ssl_msg = f"SSL/TLS certificate expired {abs(ssl_days_left)} day(s) ago."
        else:
            ssl_msg = (
                f"SSL/TLS certificate expires in {ssl_days_left} day(s) "
                f"(threshold: {SSL_EXPIRY_THRESHOLD_DAYS} days)."
            )
        alerts.append(
            {
                "severity": "High",
                "alert_type": "SSL_EXPIRING",
                "message": ssl_msg,
                "created_at": now_iso,
            }
        )

    # 3. CORS_RISK (High): cors_severity is High (newly introduced or persistent)
    curr_cors_severity = _extract_cors_severity(curr)
    if curr_cors_severity and curr_cors_severity.lower() == "high":
        prev_cors_severity = _extract_cors_severity(prev) if prev else None
        cors_status = (
            curr.get("cors", {}).get("status")
            if isinstance(curr.get("cors"), dict)
            else None
        ) or "High-risk CORS policy enabled"

        if prev and (not prev_cors_severity or prev_cors_severity.lower() != "high"):
            cors_msg = f"New High-risk CORS exposure detected: {cors_status}."
        else:
            cors_msg = f"High-risk CORS exposure active: {cors_status}."

        alerts.append(
            {
                "severity": "High",
                "alert_type": "CORS_RISK",
                "message": cors_msg,
                "created_at": now_iso,
            }
        )

    # 4. EXPOSED_PATH (Critical/High): Newly exposed .env or .git/config, or new exposed path vs previous scan
    curr_api_js = curr.get("api_js_audit")
    if isinstance(curr_api_js, dict) and isinstance(curr_api_js.get("exposed_paths"), list):
        prev_api_js = prev.get("api_js_audit") if prev else None
        has_prev_path_baseline = (
            isinstance(prev_api_js, dict)
            and isinstance(prev_api_js.get("exposed_paths"), list)
        )
        prev_paths: set[str] = set()
        if has_prev_path_baseline:
            prev_paths = {
                _normalize_path(str(item["path"]))
                for item in prev_api_js["exposed_paths"]
                if isinstance(item, dict) and item.get("path")
            }

        for item in curr_api_js["exposed_paths"]:
            if not isinstance(item, dict) or not item.get("path"):
                continue
            norm_path = _normalize_path(str(item["path"]))
            exposed_url = item.get("url") or norm_path

            if has_prev_path_baseline:
                if norm_path not in prev_paths:
                    severity = (
                        "Critical"
                        if (
                            norm_path == "/.env"
                            or str(item.get("severity", "")).lower() == "critical"
                        )
                        else "High"
                    )
                    alerts.append(
                        {
                            "severity": severity,
                            "alert_type": "EXPOSED_PATH",
                            "message": f"Newly exposed path detected compared to previous scan: {norm_path} ({exposed_url}).",
                            "created_at": now_iso,
                        }
                    )
            elif norm_path in HIGH_IMPACT_SENSITIVE_PATHS:
                severity = HIGH_IMPACT_SENSITIVE_PATHS[norm_path]
                alerts.append(
                    {
                        "severity": severity,
                        "alert_type": "EXPOSED_PATH",
                        "message": f"Critical sensitive path exposed: {norm_path} ({exposed_url}).",
                        "created_at": now_iso,
                    }
                )

    # 5. HEADER_DRIFT (Medium): A security header present in previous scan is now missing
    if prev and curr_is_up == 1 and _compute_is_up(prev) == 1:
        prev_headers_audit = prev.get("headers_audit")
        curr_headers_audit = curr.get("headers_audit")
        if isinstance(prev_headers_audit, dict) and isinstance(curr_headers_audit, dict):
            prev_present = prev_headers_audit.get("present")
            curr_present = curr_headers_audit.get("present")
            if isinstance(prev_present, dict) and isinstance(curr_present, dict):
                curr_present_lower = {h.lower() for h in curr_present}
                for header_name in sorted(prev_present.keys()):
                    if header_name.lower() not in curr_present_lower:
                        alerts.append(
                            {
                                "severity": "Medium",
                                "alert_type": "HEADER_DRIFT",
                                "message": (
                                    f"Security header '{header_name}' was present in the "
                                    f"previous scan and is now missing."
                                ),
                                "created_at": now_iso,
                            }
                        )

    return alerts


def dispatch_alert_channels(
    target_name: str,
    target_url: str,
    alert: dict[str, Any],
) -> dict[str, Any]:
    """Independently dispatch Telegram and Email alerts so a failure in one never blocks the other."""
    if is_demo_mode():
        return {
            "telegram_sent": False,
            "email_sent": False,
            "any_sent": False,
            "delivery_status": "Cooldown / Local",
        }

    tg_configured = is_telegram_configured()
    email_configured = is_email_configured()

    telegram_sent = False
    telegram_errored = False
    try:
        telegram_sent = bool(send_telegram_alert(target_name, target_url, alert))
    except (requests.RequestException, OSError, ValueError, RuntimeError):
        telegram_errored = True
        logger.warning(
            "Unexpected error during Telegram alert dispatch for '%s' (%s); continuing failover checks.",
            target_name,
            alert.get("alert_type", "UNKNOWN"),
        )

    email_sent = False
    email_errored = False
    try:
        email_sent = bool(send_email_alert(target_name, target_url, alert))
    except (smtplib.SMTPException, requests.RequestException, OSError, ValueError, RuntimeError):
        email_errored = True
        logger.warning(
            "Unexpected error during Email alert dispatch for '%s' (%s).",
            target_name,
            alert.get("alert_type", "UNKNOWN"),
        )

    tg_attempted = tg_configured or telegram_errored
    email_attempted = email_configured or email_errored

    if telegram_sent and email_sent:
        delivery_status = "Telegram + Email"
    elif telegram_sent:
        delivery_status = "Telegram Sent"
    elif email_sent:
        delivery_status = "Email Failover" if tg_attempted else "Email Sent"
    elif tg_attempted or email_attempted:
        logger.warning(
            "All configured alert channels failed for '%s' (%s).",
            target_name,
            alert.get("alert_type", "UNKNOWN"),
        )
        delivery_status = "Delivery Failed"
    else:
        delivery_status = "Cooldown / Local"

    return {
        "telegram_sent": telegram_sent,
        "email_sent": email_sent,
        "any_sent": telegram_sent or email_sent,
        "delivery_status": delivery_status,
    }


def run_target_check(
    target_id: int,
    notify: bool = True,
    timeout: int = 10,
) -> dict[str, Any]:
    """Run passive security & uptime scan for a target, persist results, and evaluate drift."""
    target = get_target_by_id(target_id)
    if not target:
        raise ValueError(f"Target with id={target_id} does not exist.")

    previous_scan = get_latest_scan(target_id)
    previous_scan_json = previous_scan["raw_json"] if previous_scan else None

    target_url = target["url"]
    # SSRF pre-flight: refuse to scan non-http(s) or non-public targets (e.g. legacy DB rows).
    validate_target_url(target_url, resolve=True)

    _probe_tls.waf_result = None
    response_time_ms = _measure_response_time_ms(target_url, timeout=timeout)
    probe_waf_result = getattr(_probe_tls, "waf_result", None)

    web_scanner = _harden_scanner(WebScanner(target_url, timeout=timeout))
    scan_data = web_scanner.run()

    reachable = bool(scan_data.get("reachable"))
    status_code = scan_data.get("status_code")

    if reachable:
        effective_url = str(scan_data.get("final_url") or target_url)
        try:
            validate_target_url(effective_url, resolve=True)
        except UnsafeTargetError as exc:
            logger.warning("Blocked unsafe final_url '%s' during scan: %s", effective_url, exc)
            scan_data["api_js_audit"] = {"error": f"Blocked by SSRF policy: {exc}"}
        else:
            if response_time_ms is None:
                response_time_ms = _measure_response_time_ms(
                    effective_url,
                    timeout=timeout,
                )
                probe_waf_result = getattr(_probe_tls, "waf_result", None)
            api_js_scanner = _harden_scanner(
                ApiJsScanner(
                    effective_url,
                    timeout=timeout,
                )
            )
            scan_data["api_js_audit"] = api_js_scanner.run()
    else:
        response_time_ms = None
        probe_waf_result = {"detected": False, "provider": None}

    if isinstance(probe_waf_result, dict):
        waf_info = probe_waf_result
    elif isinstance(scan_data.get("waf_challenge"), dict):
        waf_info = extract_waf_info(scan_data)
    else:
        waf_info = {"detected": False, "provider": None}

    is_up = _compute_is_up(scan_data)
    scanned_at = scan_data.get("scanned_at") or datetime.now(UTC).isoformat()

    ssl_days_left = _extract_ssl_days_left(scan_data)
    cors_severity = _extract_cors_severity(scan_data)

    headers_audit = scan_data.get("headers_audit")
    missing_headers_count = (
        len(headers_audit["missing"])
        if isinstance(headers_audit, dict) and isinstance(headers_audit.get("missing"), list)
        else None
    )

    api_js_audit = scan_data.get("api_js_audit")
    exposed_paths_count = (
        len(api_js_audit["exposed_paths"])
        if isinstance(api_js_audit, dict) and isinstance(api_js_audit.get("exposed_paths"), list)
        else None
    )

    scan_data["is_up"] = is_up
    scan_data["response_time_ms"] = response_time_ms
    scan_data["waf_challenge"] = waf_info
    scan_data["waf_detected"] = bool(waf_info.get("detected"))
    scan_data["waf_provider"] = waf_info.get("provider")

    assessment = compute_risk_assessment(scan_data)
    scan_data["risk_score"] = assessment["risk_score"]
    scan_data["overall_risk"] = assessment["overall_risk"]
    scan_data["risk_assessment"] = assessment

    scan_summary = {
        "scanned_at": scanned_at,
        "is_up": is_up,
        "status_code": status_code,
        "response_time_ms": response_time_ms,
        "ssl_days_left": ssl_days_left,
        "missing_headers_count": missing_headers_count,
        "cors_severity": cors_severity,
        "exposed_paths_count": exposed_paths_count,
        "risk_score": assessment["risk_score"],
        "overall_risk": assessment["overall_risk"],
        "waf_detected": bool(waf_info.get("detected")),
        "waf_provider": waf_info.get("provider"),
    }

    raw_json_str = json.dumps(scan_data, ensure_ascii=False)
    scan_run_id = save_scan_run(target_id, scan_summary, raw_json_str)

    generated_alerts = detect_drift(previous_scan_json, scan_data)
    alert_ids = save_alerts(target_id, scan_run_id, generated_alerts)

    effective_notify = notify and not is_demo_mode()
    alerts_sent = 0
    for alert_id, alert in zip(alert_ids, generated_alerts):
        alert["id"] = alert_id
        alert["sent_to_telegram"] = 0
        alert["sent_to_email"] = 0
        alert["delivery_status"] = "Cooldown / Local"

        if not effective_notify:
            update_alert_delivery(
                alert_id,
                sent_to_telegram=False,
                sent_to_email=False,
                delivery_status="Cooldown / Local",
            )
            continue

        alert_type = alert["alert_type"]
        if was_recently_alerted(target_id, alert_type, hours=ALERT_COOLDOWN_HOURS):
            logger.info(
                "Cooldown active: skipping alert notifications '%s' for '%s' (delivered within %sh).",
                alert_type,
                target["name"],
                ALERT_COOLDOWN_HOURS,
            )
            update_alert_delivery(
                alert_id,
                sent_to_telegram=False,
                sent_to_email=False,
                delivery_status="Cooldown / Local",
            )
            continue

        dispatch_result = dispatch_alert_channels(target["name"], target_url, alert)
        alert["sent_to_telegram"] = 1 if dispatch_result["telegram_sent"] else 0
        alert["sent_to_email"] = 1 if dispatch_result["email_sent"] else 0
        alert["delivery_status"] = dispatch_result["delivery_status"]
        update_alert_delivery(
            alert_id,
            sent_to_telegram=dispatch_result["telegram_sent"],
            sent_to_email=dispatch_result["email_sent"],
            delivery_status=dispatch_result["delivery_status"],
        )
        if dispatch_result["any_sent"]:
            alerts_sent += 1

    return {
        "target_id": target_id,
        "target_name": target["name"],
        "target_url": target_url,
        "scan_run_id": scan_run_id,
        "scanned_at": scanned_at,
        "is_up": bool(is_up),
        "status_code": status_code,
        "response_time_ms": response_time_ms,
        "ssl_days_left": ssl_days_left,
        "missing_headers_count": missing_headers_count,
        "cors_severity": cors_severity,
        "exposed_paths_count": exposed_paths_count,
        "risk_score": assessment["risk_score"],
        "overall_risk": assessment["overall_risk"],
        "waf_detected": bool(waf_info.get("detected")),
        "waf_provider": waf_info.get("provider"),
        "alerts_generated": len(generated_alerts),
        "alerts_sent": alerts_sent,
        "alerts": generated_alerts,
    }
