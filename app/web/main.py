"""FastAPI web dashboard routes, session authentication, and APScheduler lifecycle."""

from __future__ import annotations

import hmac
import html
import json
import logging
import os
import secrets
import sqlite3
import tempfile
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse, urlsplit

from apscheduler.schedulers import SchedulerNotRunningError
from dotenv import load_dotenv
from fastapi import FastAPI, Form, Request, Response
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
)
from fastapi.templating import Jinja2Templates
from itsdangerous import BadData, URLSafeTimedSerializer
from jinja2 import Environment, FileSystemLoader, select_autoescape
from src.reporting.report_generator import ReportGenerator

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_PROJECT_ROOT / ".env")

from app import __version__ as APP_VERSION
from app.core.monitor import (
    SSL_EXPIRY_THRESHOLD_DAYS,
    compute_risk_assessment,
    extract_waf_info,
    run_target_check,
)
from app.core.scheduler import start_background_scheduler, sync_target_jobs
from app.core.url_safety import (
    ALLOWED_URL_SCHEMES,
    UnsafeTargetError,
    validate_target_url,
)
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
    is_demo_mode,
    list_recent_alerts,
    list_targets,
    toggle_target_active,
)

logger = logging.getLogger(__name__)

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"

SESSION_COOKIE_NAME = "aegis_session"
SESSION_MAX_AGE_SECONDS = 12 * 60 * 60  # 12 hours
SESSION_SALT = "aegis-monitor-admin-session"

PLACEHOLDER_PASSWORDS = {"", "your_admin_password_here", "change_this_strong_password"}
PLACEHOLDER_SECRETS = {"", "your_random_session_secret_here", "changeme"}
PLACEHOLDER_API_KEYS = {"", "your_aegis_api_key_here", "changeme"}
_EPHEMERAL_SESSION_SECRET = secrets.token_hex(32)

PUBLIC_PATHS = {"/login", "/logout"}
API_PATH_PREFIX = "/api/v1/"
EXTENSION_ORIGIN_PREFIXES = ("chrome-extension://", "moz-extension://")
MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

MAX_TARGET_NAME_LENGTH = 120
MAX_FLASH_MESSAGE_LENGTH = 300
CSRF_REJECTED_DETAIL = "Cross-site request blocked: Origin does not match this Aegis Monitor host."

BASE_SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}
DASHBOARD_CSP = "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'"
# Audit reports contain no scripts: block all script execution as XSS defense in depth.
REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

DEMO_USER = "demo"
DEMO_READONLY_MESSAGE = "Read-only Live Demo: write and scan actions are disabled."
DEMO_API_READONLY_DETAIL = "Read-only Live Demo: API target creation is disabled."
API_DISABLED_DETAIL = (
    "API access is disabled. Set AEGIS_API_KEY to enable extension integration."
)
DEMO_SEED_TARGETS: tuple[tuple[str, str], ...] = (
    ("Example Baseline", "https://example.com"),
    ("Expired TLS Demo", "https://expired.badssl.com"),
    ("CORS Risk Demo", "https://httpbin.org"),
)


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


def _get_admin_username() -> str:
    return os.getenv("ADMIN_USERNAME", "").strip() or "admin"


def _get_admin_password() -> str:
    return os.getenv("ADMIN_PASSWORD", "").strip()


def _is_admin_password_configured() -> bool:
    return _get_admin_password() not in PLACEHOLDER_PASSWORDS


def _get_session_secret() -> str:
    configured = os.getenv("SESSION_SECRET", "").strip()
    if configured in PLACEHOLDER_SECRETS:
        return _EPHEMERAL_SESSION_SECRET
    return configured


def _get_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(_get_session_secret(), salt=SESSION_SALT)


def _verify_credentials(username: str, password: str) -> bool:
    expected_user = _get_admin_username()
    expected_pass = _get_admin_password()

    user_ok = secrets.compare_digest(
        username.strip().encode("utf-8"),
        expected_user.encode("utf-8"),
    )
    pass_ok = secrets.compare_digest(
        password.encode("utf-8"),
        expected_pass.encode("utf-8"),
    )

    if expected_pass in PLACEHOLDER_PASSWORDS:
        return False
    return user_ok and pass_ok


def _get_authenticated_user(request: Request) -> str | None:
    if is_demo_mode():
        return DEMO_USER
    if not _is_admin_password_configured():
        return None
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    try:
        payload = _get_serializer().loads(token, max_age=SESSION_MAX_AGE_SECONDS)
    except (BadData, ValueError, TypeError):
        return None

    if not isinstance(payload, dict):
        return None
    cookie_user = str(payload.get("u") or "")
    expected_user = _get_admin_username()
    if secrets.compare_digest(cookie_user.encode("utf-8"), expected_user.encode("utf-8")):
        return expected_user
    return None


def _run_initial_demo_scans(
    target_ids: list[int],
    stop_event: threading.Event,
) -> None:
    for tid in target_ids:
        if stop_event.is_set():
            break
        try:
            run_target_check(tid, notify=False)
        except Exception:
            if not stop_event.is_set():
                logger.exception("DEMO_MODE: initial background scan failed for target_id=%s", tid)


def _seed_demo_targets_if_empty(stop_event: threading.Event) -> threading.Thread | None:
    if list_targets(active_only=False):
        return None

    seeded_ids = [
        add_target(name, url, check_interval_hours=6)
        for name, url in DEMO_SEED_TARGETS
    ]
    logger.info(
        "DEMO_MODE: seeded %d public demo targets; launching background baseline scans.",
        len(seeded_ids),
    )
    thread = threading.Thread(
        target=_run_initial_demo_scans,
        args=(seeded_ids, stop_event),
        name="aegis-demo-seed-scan",
        daemon=True,
    )
    thread.start()
    return thread


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize SQLite schema and manage the APScheduler background scheduler."""
    active_db = init_db(get_db_path())
    demo_active = is_demo_mode()
    demo_stop_event = threading.Event()
    demo_seed_thread: threading.Thread | None = None

    if demo_active:
        logger.info("DEMO_MODE enabled: starting read-only live demo (Telegram alerts disabled).")
        demo_seed_thread = _seed_demo_targets_if_empty(demo_stop_event)
    else:
        if not _is_admin_password_configured():
            logger.warning(
                "ADMIN_PASSWORD is not set in .env! Dashboard login will remain locked until configured."
            )
        if os.getenv("SESSION_SECRET", "").strip() in PLACEHOLDER_SECRETS:
            logger.warning(
                "SESSION_SECRET is missing or placeholder in .env; using an ephemeral per-process secret."
            )

    scheduler = start_background_scheduler(notify=not demo_active)
    app.state.scheduler = scheduler
    app.state.demo_seed_thread = demo_seed_thread
    app.state.stop_event = demo_stop_event
    logger.info(
        "Aegis Monitor web dashboard started (db=%s, demo_mode=%s).",
        active_db,
        demo_active,
    )
    try:
        yield
    finally:
        demo_stop_event.set()
        scheduler.shutdown(wait=False)
        if demo_seed_thread is not None and demo_seed_thread.is_alive():
            demo_seed_thread.join(timeout=1.0)
        logger.info("Aegis Monitor background scheduler stopped cleanly.")


app = FastAPI(
    title="Aegis Monitor",
    description="Continuous Passive Web & API Security Monitoring Dashboard",
    version=APP_VERSION,
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)


def _attach_extension_cors_headers(request: Request, response: Response) -> Response:
    origin = request.headers.get("origin", "")
    if origin.startswith(EXTENSION_ORIGIN_PREFIXES):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-API-Key"
        response.headers["Vary"] = "Origin"
    return response


def _is_https_request(request: Request) -> bool:
    """Return True when the request arrived over HTTPS directly or via a TLS-terminating proxy."""
    if request.url.scheme.lower() == "https":
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "")
    if forwarded_proto and forwarded_proto.split(",", 1)[0].strip().lower() == "https":
        return True
    if request.headers.get("x-forwarded-ssl", "").strip().lower() == "on":
        return True
    forwarded = request.headers.get("forwarded", "")
    if forwarded:
        first_hop = forwarded.split(",", 1)[0]
        for param in first_hop.split(";"):
            key, _, val = param.partition("=")
            if key.strip().lower() == "proto" and val.strip().strip('"').lower() == "https":
                return True
    return False


def _is_same_origin_request(request: Request) -> bool:
    """CSRF defense in depth: reject browser requests whose Origin/Referer host differs from ours."""
    source = request.headers.get("origin")
    if source is None:
        source = request.headers.get("referer")
        if not source:
            # Non-browser clients send neither header; the SameSite=Lax session cookie still applies.
            return True
    if source.strip().lower() == "null":
        return False
    try:
        source_netloc = urlsplit(source.strip()).netloc.lower()
    except ValueError:
        return False
    if not source_netloc:
        return False

    allowed_hosts = {request.headers.get("host", ""), request.url.netloc}
    forwarded_host = request.headers.get("x-forwarded-host", "")
    if forwarded_host:
        allowed_hosts.add(forwarded_host.split(",", 1)[0].strip())
    return source_netloc in {host.lower() for host in allowed_hosts if host}


def _apply_security_headers(response: Response) -> Response:
    for header_name, header_value in BASE_SECURITY_HEADERS.items():
        response.headers.setdefault(header_name, header_value)
    if response.headers.get("content-type", "").startswith("text/html"):
        response.headers.setdefault("Content-Security-Policy", DASHBOARD_CSP)
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> Response:
    """Prevent internal stack traces, file paths, or secrets from leaking in HTTP error responses."""
    logger.exception("Unhandled error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
    if request.url.path.startswith(API_PATH_PREFIX):
        return _apply_security_headers(
            _attach_extension_cors_headers(
                request,
                JSONResponse(status_code=500, content={"detail": "Internal server error."}),
            )
        )
    resp = _not_found_html(
        "Internal Server Error",
        "An unexpected error occurred while processing your request.",
    )
    resp.status_code = 500
    return _apply_security_headers(resp)


@app.middleware("http")
async def enforce_authentication(
    request: Request,
    call_next: Callable[[Request], Any],
) -> Response:
    """Apply auth / demo / CSRF guards, then attach baseline security headers to every response."""
    response = await _dispatch_with_guards(request, call_next)
    return _apply_security_headers(response)


async def _dispatch_with_guards(
    request: Request,
    call_next: Callable[[Request], Any],
) -> Response:
    """Enforce read-only demo guards or redirect unauthenticated browser requests to /login."""
    method = request.method.upper()
    if request.url.path.startswith(API_PATH_PREFIX):
        if method == "OPTIONS" and request.headers.get("origin", "").startswith(
            EXTENSION_ORIGIN_PREFIXES
        ):
            return _attach_extension_cors_headers(request, Response(status_code=204))
        if is_demo_mode() and method in MUTATING_HTTP_METHODS:
            return _attach_extension_cors_headers(
                request,
                JSONResponse(status_code=403, content={"detail": DEMO_API_READONLY_DETAIL}),
            )
        api_response = await call_next(request)
        return _attach_extension_cors_headers(request, api_response)

    if is_demo_mode():
        request.state.admin_user = DEMO_USER
        if request.url.path in PUBLIC_PATHS:
            return RedirectResponse(url="/", status_code=303)
        if method in MUTATING_HTTP_METHODS:
            return _redirect_dashboard(DEMO_READONLY_MESSAGE, level="warning")
        return await call_next(request)

    if method in MUTATING_HTTP_METHODS and not _is_same_origin_request(request):
        logger.warning("Blocked cross-site %s %s request.", method, request.url.path)
        return PlainTextResponse(CSRF_REJECTED_DETAIL, status_code=403)

    if request.url.path in PUBLIC_PATHS:
        return await call_next(request)

    admin_user = _get_authenticated_user(request)
    if admin_user is None:
        return RedirectResponse(url="/login", status_code=303)

    request.state.admin_user = admin_user
    return await call_next(request)


def _sync_scheduler_if_running(request: Request) -> None:
    scheduler = getattr(request.app.state, "scheduler", None)
    if scheduler is not None and getattr(scheduler, "running", False):
        try:
            sync_target_jobs(scheduler, notify=True)
        except (sqlite3.Error, SchedulerNotRunningError, LookupError, ValueError, RuntimeError) as exc:
            logger.warning("Failed to synchronize scheduler jobs: %s", exc)


def _redirect_dashboard(message: str, level: str = "success") -> RedirectResponse:
    query = urlencode({"msg": message, "level": level})
    return RedirectResponse(url=f"/?{query}", status_code=303)


def _validate_target_url(raw_url: str) -> str:
    """Validate scheme allowlist + SSRF IP policy (raises UnsafeTargetError, a ValueError)."""
    return validate_target_url(raw_url, resolve=True)


def _safe_external_href(url: Any) -> str | None:
    """Return the URL only if it is an http(s) link; never emit javascript:/data: hrefs."""
    text = str(url or "").strip()
    try:
        scheme = urlsplit(text).scheme.lower()
    except ValueError:
        return None
    return text if scheme in ALLOWED_URL_SCHEMES else None


def _read_flash(request: Request) -> tuple[str, str]:
    flash_msg = request.query_params.get("msg", "").strip()[:MAX_FLASH_MESSAGE_LENGTH]
    flash_level = request.query_params.get("level", "info").strip().lower()
    if flash_level not in ("success", "warning", "error", "info"):
        flash_level = "info"
    return flash_msg, flash_level


def _classify_target_posture(target: dict[str, Any]) -> dict[str, str]:
    """Classify target badge color: healthy (green), warning (yellow), waf, danger (red), neutral."""
    if target.get("latest_scan_id") is None:
        return {"badge_label": "Pending Scan", "badge_tone": "neutral"}

    if not target.get("is_up"):
        return {"badge_label": "DOWN", "badge_tone": "danger"}

    if target.get("waf_detected"):
        return {"badge_label": "WAF / JS Challenge", "badge_tone": "waf"}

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


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> Response:
    if _get_authenticated_user(request) is not None:
        return RedirectResponse(url="/", status_code=303)

    flash_msg, flash_level = _read_flash(request)

    return templates.TemplateResponse(
        request,
        "login.html",
        context={
            "app_version": APP_VERSION,
            "flash_msg": flash_msg,
            "flash_level": flash_level,
            "password_configured": _is_admin_password_configured(),
            "default_username": _get_admin_username(),
        },
    )


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
) -> Response:
    if is_demo_mode():
        return RedirectResponse(url="/", status_code=303)

    safe_default_user = username.strip()[:MAX_TARGET_NAME_LENGTH] or _get_admin_username()
    if not _is_admin_password_configured():
        return templates.TemplateResponse(
            request,
            "login.html",
            context={
                "app_version": APP_VERSION,
                "flash_msg": "Login is locked: set a strong ADMIN_PASSWORD in .env first.",
                "flash_level": "error",
                "password_configured": False,
                "default_username": safe_default_user,
            },
            status_code=401,
        )

    if not _verify_credentials(username, password):
        return templates.TemplateResponse(
            request,
            "login.html",
            context={
                "app_version": APP_VERSION,
                "flash_msg": "Invalid administrator username or password.",
                "flash_level": "error",
                "password_configured": True,
                "default_username": safe_default_user,
            },
            status_code=401,
        )

    token = _get_serializer().dumps({"u": _get_admin_username()})

    response = RedirectResponse(url="/", status_code=303)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_MAX_AGE_SECONDS,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )
    return response


@app.post("/logout")
def logout_submit(request: Request) -> RedirectResponse:
    if is_demo_mode():
        return _redirect_dashboard(DEMO_READONLY_MESSAGE, level="warning")
    query = urlencode({"msg": "Signed out successfully.", "level": "info"})
    response = RedirectResponse(url=f"/login?{query}", status_code=303)
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
    )
    return response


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
        enriched["href"] = _safe_external_href(enriched.get("url"))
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

    flash_msg, flash_level = _read_flash(request)

    demo_active = is_demo_mode()
    context = {
        "app_version": APP_VERSION,
        "admin_user": DEMO_USER if demo_active else getattr(request.state, "admin_user", _get_admin_username()),
        "demo_mode": demo_active,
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
    if is_demo_mode():
        return _redirect_dashboard(DEMO_READONLY_MESSAGE, level="warning")

    cleaned_name = name.strip()
    if not cleaned_name:
        return _redirect_dashboard("Target name must not be empty.", level="error")
    if len(cleaned_name) > MAX_TARGET_NAME_LENGTH:
        return _redirect_dashboard(
            f"Target name must be at most {MAX_TARGET_NAME_LENGTH} characters.",
            level="error",
        )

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
    if is_demo_mode():
        return _redirect_dashboard(DEMO_READONLY_MESSAGE, level="warning")

    target = get_target_by_id(target_id)
    if not target:
        return _redirect_dashboard(f"Target #{target_id} was not found.", level="error")

    try:
        summary = run_target_check(target_id, notify=True)
    except UnsafeTargetError as exc:
        logger.warning("Manual scan blocked by SSRF policy for target_id=%s: %s", target_id, exc)
        return _redirect_dashboard(
            f"Scan blocked for '{target['name']}': {exc}",
            level="error",
        )
    except Exception:
        logger.exception("Manual scan failed for target_id=%s", target_id)
        return _redirect_dashboard(
            f"Scan failed for '{target['name']}'. Check the server logs for details.",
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
    if is_demo_mode():
        return _redirect_dashboard(DEMO_READONLY_MESSAGE, level="warning")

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
    if is_demo_mode():
        return _redirect_dashboard(DEMO_READONLY_MESSAGE, level="warning")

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


def _build_waf_report_banner(provider: str | None) -> str:
    safe_provider = html.escape(provider or "WAF / JS Challenge")
    return (
        '<div class="waf-interstitial-notice" style="background:#fffbeb;border:1px solid #f59e0b;'
        "border-left:4px solid #d97706;border-radius:8px;padding:14px 18px;margin-bottom:22px;"
        'color:#78350f;">'
        f'<div style="font-weight:700;font-size:14px;margin-bottom:4px;">'
        f"WAF / Bot JS-Challenge Interstitial Detected &mdash; {safe_provider}"
        "</div>"
        '<div style="font-size:13px;line-height:1.5;">'
        "The passive scanner received an automated bot-protection or JavaScript challenge page "
        "rather than the origin web application. Missing security headers, cookie flags, and "
        "JavaScript analysis in this report reflect the interstitial challenge page rather than "
        "the underlying web application."
        "</div>"
        "</div>"
    )


def _render_enriched_report_html(scan_data: dict[str, Any], reporter: ReportGenerator) -> str:
    report_payload = dict(scan_data)
    assessment = compute_risk_assessment(report_payload)

    existing_ai = report_payload.get("ai_analysis")
    has_valid_ai = (
        isinstance(existing_ai, dict)
        and existing_ai.get("status") == "success"
        and isinstance(existing_ai.get("analysis"), dict)
        and existing_ai["analysis"].get("risk_score") not in (None, "N/A")
    )
    if not has_valid_ai:
        report_payload["ai_analysis"] = {
            "status": "success",
            "model_used": "",
            "analysis": {
                "overall_risk": assessment["overall_risk"],
                "risk_score": assessment["risk_score"],
                "executive_summary": assessment["executive_summary"],
                "findings": assessment["findings"],
                "priority_actions": assessment["priority_actions"],
            },
        }

    with tempfile.NamedTemporaryFile(mode="r+", suffix=".html", encoding="utf-8") as tmp:
        reporter.generate_html(report_payload, tmp.name)
        tmp.seek(0)
        rendered_html = tmp.read()

    waf_info = extract_waf_info(report_payload)
    if waf_info["detected"]:
        banner_html = _build_waf_report_banner(waf_info.get("provider"))
        content_marker = '<div class="content">'
        if content_marker in rendered_html:
            rendered_html = rendered_html.replace(
                content_marker,
                f"{content_marker}\n      {banner_html}",
                1,
            )
        elif "<body>" in rendered_html:
            rendered_html = rendered_html.replace("<body>", f"<body>{banner_html}", 1)

    return rendered_html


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
        detail_msg = (
            f"Initial demo baseline scan for '{target['name']}' is currently in progress. Refresh in a few seconds."
            if is_demo_mode()
            else f"'{target['name']}' has not been scanned yet. Trigger 'Scan Now' from the dashboard first."
        )
        return _not_found_html(
            "No Scan Report Available",
            detail_msg,
        )

    try:
        scan_data = json.loads(latest_scan["raw_json"])
    except json.JSONDecodeError:
        return _not_found_html(
            "Invalid Scan Data",
            "The stored scan JSON could not be parsed.",
        )

    reporter = ReportGenerator()
    rendered_html = _render_enriched_report_html(scan_data, reporter)

    response = HTMLResponse(content=rendered_html, status_code=200)
    response.headers["Content-Security-Policy"] = REPORT_CSP
    return response


def _get_configured_api_key() -> str:
    raw_key = os.getenv("AEGIS_API_KEY", "").strip()
    if raw_key in PLACEHOLDER_API_KEYS:
        return ""
    return raw_key


def _run_background_api_scan(target_id: int, stop_event: threading.Event | None) -> None:
    if stop_event is not None and stop_event.is_set():
        return
    try:
        run_target_check(target_id, notify=not is_demo_mode())
    except Exception:
        if stop_event is None or not stop_event.is_set():
            logger.exception("Initial background API scan failed for target_id=%s", target_id)


def _trigger_initial_api_scan(request: Request, target_id: int) -> threading.Thread:
    stop_event = getattr(request.app.state, "stop_event", None)
    thread = threading.Thread(
        target=_run_background_api_scan,
        args=(target_id, stop_event),
        name=f"aegis-api-initial-scan-{target_id}",
        daemon=True,
    )
    thread.start()
    return thread


@app.get("/api/v1/health", response_class=JSONResponse)
def api_health() -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={
            "status": "ok",
            "version": APP_VERSION,
            "demo_mode": is_demo_mode(),
        },
    )


@app.post("/api/v1/targets", response_class=JSONResponse)
async def api_create_target(request: Request) -> JSONResponse:
    if is_demo_mode():
        return JSONResponse(
            status_code=403,
            content={"detail": DEMO_API_READONLY_DETAIL},
        )

    configured_key = _get_configured_api_key()
    if not configured_key:
        return JSONResponse(
            status_code=503,
            content={"detail": API_DISABLED_DETAIL},
        )

    provided_key = (request.headers.get("X-API-Key") or "").strip()
    key_valid = hmac.compare_digest(
        provided_key.encode("utf-8"),
        configured_key.encode("utf-8"),
    )
    if not provided_key or not key_valid:
        return JSONResponse(
            status_code=401,
            content={"detail": "Invalid or missing X-API-Key header."},
        )

    try:
        body = await request.json()
    except (json.JSONDecodeError, ValueError):
        return JSONResponse(
            status_code=400,
            content={"detail": "Request body must be valid JSON."},
        )

    if not isinstance(body, dict):
        return JSONResponse(
            status_code=400,
            content={"detail": "Request body must be a JSON object."},
        )

    raw_url = str(body.get("url") or "").strip()
    try:
        validated_url = _validate_target_url(raw_url)
    except ValueError as exc:
        return JSONResponse(
            status_code=400,
            content={"detail": str(exc)},
        )

    raw_name = str(body.get("name") or "").strip()
    if len(raw_name) > MAX_TARGET_NAME_LENGTH:
        return JSONResponse(
            status_code=400,
            content={"detail": f"name must be at most {MAX_TARGET_NAME_LENGTH} characters."},
        )
    cleaned_name = raw_name or (urlparse(validated_url).hostname or validated_url)[:MAX_TARGET_NAME_LENGTH]

    raw_interval = body.get("interval_hours", body.get("check_interval_hours", 6))
    if isinstance(raw_interval, bool):
        return JSONResponse(
            status_code=400,
            content={"detail": "interval_hours must be an integer between 1 and 720."},
        )
    try:
        interval = int(raw_interval)
        if interval < 1 or interval > 720:
            raise ValueError
    except (TypeError, ValueError):
        return JSONResponse(
            status_code=400,
            content={"detail": "interval_hours must be an integer between 1 and 720."},
        )

    try:
        existing = get_target_by_url(validated_url)
        if existing is not None:
            return JSONResponse(
                status_code=409,
                content={
                    "detail": f"Target URL '{validated_url}' is already monitored.",
                    "target": existing,
                },
            )

        target_id = add_target(cleaned_name, validated_url, check_interval_hours=interval)
        _sync_scheduler_if_running(request)
        _trigger_initial_api_scan(request, target_id)
        created_target = get_target_by_id(target_id)
    except sqlite3.Error:
        logger.exception("Database error in POST /api/v1/targets for url=%s", validated_url)
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal database error while registering target."},
        )

    return JSONResponse(
        status_code=201,
        content={
            "status": "created",
            "target": created_target,
        },
    )
