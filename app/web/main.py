"""FastAPI web dashboard routes and APScheduler lifecycle integration."""

from __future__ import annotations

import html
import json
import logging
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import urlencode, urlparse

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, select_autoescape
from src.reporting.report_generator import ReportGenerator

from app.core.monitor import SSL_EXPIRY_THRESHOLD_DAYS, run_target_check
from app.core.scheduler import start_background_scheduler, sync_target_jobs
from app.database.db import (
    add_target,
    count_alerts,
    delete_target,
    get_db_path,
    get_latest_scan,
    get_target_by_id,
    get_target_by_url,
    get_targets_with_latest_scan,
    init_db,
    list_recent_alerts,
    toggle_target_active,
)

logger = logging.getLogger(__name__)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def _format_utc(iso_str: str | None) -> str:
    if not iso_str:
        return "Never scanned"
    try:
        dt = datetime.fromisoformat(str(iso_str))
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return str(iso_str)


_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"], default=True, default_for_string=True),
)
_jinja_env.filters["format_utc"] = _format_utc

templates = Jinja2Templates(env=_jinja_env)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite schema and manage the APScheduler background scheduler."""
    init_db(get_db_path())
    scheduler = start_background_scheduler(notify=True)
    app.state.scheduler = scheduler
    logger.info("Aegis Monitor web dashboard started with background scheduler.")
    try:
        yield
    finally:
        scheduler.shutdown(wait=False)
        logger.info("Aegis Monitor background scheduler stopped cleanly.")


app = FastAPI(
    title="Aegis Monitor",
    description="Continuous Passive Web & API Security Monitoring Dashboard",
    version="1.0.0",
    lifespan=lifespan,
)


def _sync_scheduler_if_running(request: Request) -> None:
    scheduler = getattr(request.app.state, "scheduler", None)
    if scheduler is not None and getattr(scheduler, "running", False):
        try:
            sync_target_jobs(scheduler, notify=True)
        except Exception as exc:
            logger.warning("Failed to synchronize scheduler jobs: %s", exc)


def _redirect_dashboard(message: str, level: str = "success") -> RedirectResponse:
    query = urlencode({"msg": message, "level": level})
    return RedirectResponse(url=f"/?{query}", status_code=303)


def _validate_target_url(raw_url: str) -> str:
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Target URL is required.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("Target URL must explicitly use http:// or https://.")
    if not parsed.hostname:
        raise ValueError("Target URL must include a valid hostname.")

    if parsed.path == "/" and not parsed.query and not parsed.fragment:
        cleaned = cleaned.rstrip("/")
    return cleaned


def _classify_target_posture(target: dict[str, Any]) -> dict[str, str]:
    """Classify target badge color: healthy (green), warning (yellow), danger (red), neutral."""
    if target.get("latest_scan_id") is None:
        return {"badge_label": "Pending Scan", "badge_tone": "neutral"}

    if not target.get("is_up"):
        return {"badge_label": "DOWN", "badge_tone": "danger"}

    cors_sev = str(target.get("cors_severity") or "").lower()
    ssl_days = target.get("ssl_days_left")
    missing_headers = target.get("missing_headers_count") or 0

    if cors_sev in ("critical", "high"):
        return {"badge_label": "High Risk", "badge_tone": "danger"}
    if ssl_days is not None and ssl_days <= 0:
        return {"badge_label": "SSL Expired", "badge_tone": "danger"}

    if ssl_days is not None and ssl_days <= SSL_EXPIRY_THRESHOLD_DAYS:
        return {"badge_label": "SSL Expiring", "badge_tone": "warning"}
    if str(target.get("url") or "").lower().startswith("http://"):
        return {"badge_label": "Plain HTTP", "badge_tone": "warning"}
    if cors_sev == "medium":
        return {"badge_label": "CORS Warning", "badge_tone": "warning"}
    if missing_headers > 0:
        return {"badge_label": "Headers Warning", "badge_tone": "warning"}

    return {"badge_label": "Healthy", "badge_tone": "healthy"}


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    raw_targets = get_targets_with_latest_scan()
    enriched_targets: list[dict[str, Any]] = []

    sites_up = 0
    sites_down = 0
    unscanned_count = 0
    expiring_ssl_count = 0
    active_count = 0

    for item in raw_targets:
        enriched = dict(item)
        enriched.update(_classify_target_posture(enriched))
        enriched_targets.append(enriched)

        if enriched.get("is_active"):
            active_count += 1

        if enriched.get("latest_scan_id") is None:
            unscanned_count += 1
        elif enriched.get("is_up"):
            sites_up += 1
        else:
            sites_down += 1

        ssl_days = enriched.get("ssl_days_left")
        if ssl_days is not None and ssl_days <= SSL_EXPIRY_THRESHOLD_DAYS:
            expiring_ssl_count += 1

    recent_alerts = list_recent_alerts(limit=20)
    total_alerts = count_alerts()

    flash_msg = request.query_params.get("msg", "").strip()
    flash_level = request.query_params.get("level", "info").strip().lower()
    if flash_level not in ("success", "warning", "error", "info"):
        flash_level = "info"

    context = {
        "targets": enriched_targets,
        "recent_alerts": recent_alerts,
        "stats": {
            "total_targets": len(enriched_targets),
            "active_targets": active_count,
            "paused_targets": len(enriched_targets) - active_count,
            "sites_up": sites_up,
            "sites_down": sites_down,
            "unscanned": unscanned_count,
            "expiring_ssl": expiring_ssl_count,
            "total_alerts": total_alerts,
        },
        "flash_msg": flash_msg,
        "flash_level": flash_level,
    }
    return templates.TemplateResponse(request, "dashboard.html", context=context)


@app.post("/targets")
def create_target(
    request: Request,
    name: str = Form(""),
    url: str = Form(""),
    check_interval_hours: str = Form("6"),
) -> RedirectResponse:
    cleaned_name = name.strip()
    if not cleaned_name:
        return _redirect_dashboard("Target name must not be empty.", level="error")

    try:
        validated_url = _validate_target_url(url)
    except ValueError as exc:
        return _redirect_dashboard(str(exc), level="error")

    try:
        interval = int(check_interval_hours)
        if interval < 1 or interval > 720:
            raise ValueError
    except ValueError:
        return _redirect_dashboard(
            "Check interval must be an integer between 1 and 720 hours.",
            level="error",
        )

    existing = get_target_by_url(validated_url)
    if existing is not None:
        return _redirect_dashboard(
            f"Target URL '{validated_url}' is already registered under '{existing['name']}'.",
            level="warning",
        )

    add_target(cleaned_name, validated_url, check_interval_hours=interval)
    _sync_scheduler_if_running(request)
    return _redirect_dashboard(
        f"Added target '{cleaned_name}' ({validated_url}). Click 'Scan Now' to run an initial audit.",
        level="success",
    )


@app.post("/targets/{target_id}/scan")
def trigger_target_scan(request: Request, target_id: int) -> RedirectResponse:
    target = get_target_by_id(target_id)
    if not target:
        return _redirect_dashboard(f"Target #{target_id} was not found.", level="error")

    try:
        summary = run_target_check(target_id, notify=True)
    except Exception as exc:
        logger.exception("Manual scan failed for target_id=%s: %s", target_id, exc)
        return _redirect_dashboard(
            f"Scan failed for '{target['name']}': {exc}",
            level="error",
        )

    status_word = "UP" if summary["is_up"] else "DOWN"
    alerts_count = summary["alerts_generated"]
    level = "warning" if (not summary["is_up"] or alerts_count > 0) else "success"
    return _redirect_dashboard(
        f"Completed scan for '{target['name']}': Status {status_word}, "
        f"{alerts_count} alert(s) detected.",
        level=level,
    )


@app.post("/targets/{target_id}/toggle")
def toggle_target(request: Request, target_id: int) -> RedirectResponse:
    target = get_target_by_id(target_id)
    if not target:
        return _redirect_dashboard(f"Target #{target_id} was not found.", level="error")

    new_active = toggle_target_active(target_id)
    _sync_scheduler_if_running(request)
    state_text = "Resumed" if new_active else "Paused"
    return _redirect_dashboard(
        f"{state_text} scheduled checks for '{target['name']}'.",
        level="info",
    )


@app.post("/targets/{target_id}/delete")
def remove_target(request: Request, target_id: int) -> RedirectResponse:
    target = get_target_by_id(target_id)
    if not target:
        return _redirect_dashboard(f"Target #{target_id} was not found.", level="error")

    delete_target(target_id)
    _sync_scheduler_if_running(request)
    return _redirect_dashboard(
        f"Deleted target '{target['name']}' and its scan history.",
        level="info",
    )


def _not_found_html(title: str, detail: str) -> HTMLResponse:
    safe_title = html.escape(title)
    safe_detail = html.escape(detail)
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>{safe_title} — Aegis Monitor</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #020617; color: #e2e8f0; display: flex; align-items: center;
      justify-content: center; min-height: 100vh; margin: 0; padding: 24px;
    }}
    .card {{
      max-width: 480px; background: #0f172a; border: 1px solid #1e293b;
      border-radius: 12px; padding: 32px; text-align: center;
    }}
    h1 {{ margin: 0 0 12px; font-size: 20px; color: #f8fafc; }}
    p {{ margin: 0 0 24px; color: #94a3b8; line-height: 1.5; font-size: 14px; }}
    a {{
      display: inline-block; background: #2563eb; color: #ffffff;
      text-decoration: none; padding: 10px 18px; border-radius: 8px;
      font-weight: 600; font-size: 14px;
    }}
  </style>
</head>
<body>
  <div class="card">
    <h1>{safe_title}</h1>
    <p>{safe_detail}</p>
    <a href="/">Back to Dashboard</a>
  </div>
</body>
</html>"""
    return HTMLResponse(content=body, status_code=404)


@app.get("/targets/{target_id}/report", response_class=HTMLResponse)
def view_target_report(target_id: int) -> HTMLResponse:
    target = get_target_by_id(target_id)
    if not target:
        return _not_found_html(
            "Target Not Found",
            f"Monitored target #{target_id} does not exist.",
        )

    latest_scan = get_latest_scan(target_id)
    if not latest_scan:
        return _not_found_html(
            "No Scan Report Available",
            f"'{target['name']}' has not been scanned yet. Trigger 'Scan Now' from the dashboard first.",
        )

    try:
        scan_data = json.loads(latest_scan["raw_json"])
    except json.JSONDecodeError:
        return _not_found_html(
            "Invalid Scan Data",
            "The stored scan JSON could not be parsed.",
        )

    reporter = ReportGenerator()
    with tempfile.NamedTemporaryFile(mode="r+", suffix=".html", encoding="utf-8") as tmp:
        reporter.generate_html(scan_data, tmp.name)
        tmp.seek(0)
        rendered_html = tmp.read()

    return HTMLResponse(content=rendered_html, status_code=200)
