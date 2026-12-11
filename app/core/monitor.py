"""Passive scan execution, latency measurement, and security drift detection."""

from __future__ import annotations

import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv
from src.scanners.api_js_scanner import ApiJsScanner
from src.scanners.web_scanner import WebScanner

from app.alerts.telegram import send_telegram_alert
from app.database.db import (
    get_latest_scan,
    get_target_by_id,
    is_demo_mode,
    mark_alert_sent,
    save_alerts,
    save_scan_run,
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


def _measure_response_time_ms(url: str, timeout: int = 10) -> int | None:
    """Measure single-request HTTP GET latency in milliseconds."""
    normalized_url = WebScanner._normalize_url(url)
    start = time.perf_counter()
    try:
        requests.get(
            normalized_url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "AegisMonitor/0.1 (Uptime & Latency Probe)"},
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000)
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
    response_time_ms = _measure_response_time_ms(target_url, timeout=timeout)

    web_scanner = WebScanner(target_url, timeout=timeout)
    scan_data = web_scanner.run()

    reachable = bool(scan_data.get("reachable"))
    status_code = scan_data.get("status_code")

    if reachable:
        if response_time_ms is None:
            response_time_ms = _measure_response_time_ms(
                scan_data.get("final_url") or target_url,
                timeout=timeout,
            )
        api_js_scanner = ApiJsScanner(
            scan_data.get("final_url") or target_url,
            timeout=timeout,
        )
        scan_data["api_js_audit"] = api_js_scanner.run()
    else:
        response_time_ms = None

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

    scan_summary = {
        "scanned_at": scanned_at,
        "is_up": is_up,
        "status_code": status_code,
        "response_time_ms": response_time_ms,
        "ssl_days_left": ssl_days_left,
        "missing_headers_count": missing_headers_count,
        "cors_severity": cors_severity,
        "exposed_paths_count": exposed_paths_count,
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
        if not effective_notify:
            continue

        alert_type = alert["alert_type"]
        if was_recently_alerted(target_id, alert_type, hours=ALERT_COOLDOWN_HOURS):
            logger.info(
                "Cooldown active: skipping Telegram alert '%s' for '%s' (sent within %sh).",
                alert_type,
                target["name"],
                ALERT_COOLDOWN_HOURS,
            )
            continue

        if send_telegram_alert(target["name"], target_url, alert):
            mark_alert_sent(alert_id)
            alert["sent_to_telegram"] = 1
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
        "alerts_generated": len(generated_alerts),
        "alerts_sent": alerts_sent,
        "alerts": generated_alerts,
    }
