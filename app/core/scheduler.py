"""APScheduler periodic background job runner for Aegis Monitor."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading
from datetime import UTC, timedelta
from pathlib import Path
from typing import Any

# Ensure project root is importable when executed directly as `python app/core/scheduler.py`
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.schedulers.base import BaseScheduler
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table

load_dotenv(_PROJECT_ROOT / ".env")

from app.core.monitor import run_target_check
from app.core.url_safety import UnsafeTargetError
from app.database.db import init_db, is_demo_mode, list_targets

logger = logging.getLogger(__name__)
console = Console()

JOB_PREFIX = "target_check_"


def _safe_run_single_target(target_id: int, notify: bool = True) -> dict[str, Any] | None:
    """Execute a scheduled check for one target without crashing the scheduler on failure."""
    effective_notify = notify and not is_demo_mode()
    try:
        summary = run_target_check(target_id, notify=effective_notify)
        logger.info(
            "Checked target #%s '%s' (%s): up=%s, status=%s, alerts_generated=%s, alerts_sent=%s",
            target_id,
            summary["target_name"],
            summary["target_url"],
            summary["is_up"],
            summary["status_code"],
            summary["alerts_generated"],
            summary["alerts_sent"],
        )
        return summary
    except UnsafeTargetError as exc:
        logger.warning("Scheduled check skipped for target_id=%s (SSRF policy): %s", target_id, exc)
        return None
    except Exception:
        logger.exception("Scheduled check failed for target_id=%s", target_id)
        return None


def run_all_active_targets(notify: bool = True) -> list[dict[str, Any]]:
    """Run checks sequentially across all active targets in SQLite."""
    targets = list_targets(active_only=True)
    if not targets:
        logger.info("No active targets found in database.")
        return []

    summaries: list[dict[str, Any]] = []
    for target in targets:
        summary = _safe_run_single_target(int(target["id"]), notify=notify)
        if summary is not None:
            summaries.append(summary)
    return summaries


def sync_target_jobs(scheduler: BaseScheduler, notify: bool = True) -> list[str]:
    """Synchronize APScheduler interval jobs with active targets in SQLite."""
    active_targets = list_targets(active_only=True)
    expected_job_ids: set[str] = set()

    for target in active_targets:
        target_id = int(target["id"])
        interval_hours = max(1, int(target.get("check_interval_hours") or 6))
        job_id = f"{JOB_PREFIX}{target_id}"
        expected_job_ids.add(job_id)

        existing_job = scheduler.get_job(job_id)
        desired_interval = timedelta(hours=interval_hours)
        current_interval = getattr(getattr(existing_job, "trigger", None), "interval", None)

        if existing_job is None or current_interval != desired_interval:
            scheduler.add_job(
                _safe_run_single_target,
                trigger="interval",
                hours=interval_hours,
                args=[target_id, notify],
                id=job_id,
                name=f"Check {target['name']} ({target['url']})",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
                misfire_grace_time=300,
            )
            logger.info(
                "Scheduled target #%s '%s' (%s) every %s hour(s).",
                target_id,
                target["name"],
                target["url"],
                interval_hours,
            )

    for job in scheduler.get_jobs():
        if job.id.startswith(JOB_PREFIX) and job.id not in expected_job_ids:
            scheduler.remove_job(job.id)
            logger.info("Removed deactivated/deleted target job '%s'.", job.id)

    return sorted(expected_job_ids)


def start_background_scheduler(
    notify: bool = True,
    sync_minutes: int = 5,
) -> BackgroundScheduler:
    """Create, populate, and start a BackgroundScheduler for active targets."""
    effective_notify = notify and not is_demo_mode()
    scheduler = BackgroundScheduler(timezone=UTC)
    sync_target_jobs(scheduler, notify=effective_notify)
    scheduler.add_job(
        sync_target_jobs,
        trigger="interval",
        minutes=max(1, sync_minutes),
        args=[scheduler, effective_notify],
        id="sync_active_targets",
        name="Sync active SQLite targets",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )
    scheduler.start()
    return scheduler


def _print_cycle_summary(summaries: list[dict[str, Any]]) -> None:
    if not summaries:
        console.print("[yellow][!] No active targets to check.[/yellow]")
        return

    table = Table(title="Aegis Monitor — Scheduled Check Cycle Summary")
    table.add_column("Target", style="cyan")
    table.add_column("Status", style="white", no_wrap=True)
    table.add_column("Latency", style="white", no_wrap=True)
    table.add_column("Alerts Found", style="yellow", justify="right")
    table.add_column("Telegram Sent", style="green", justify="right")

    for item in summaries:
        status_str = (
            f"[green]UP ({item['status_code']})[/green]"
            if item["is_up"]
            else f"[bold red]DOWN ({item['status_code'] or 'ERR'})[/bold red]"
        )
        latency_str = (
            f"{item['response_time_ms']} ms"
            if item["response_time_ms"] is not None
            else "N/A"
        )
        table.add_row(
            f"{item['target_name']} ({item['target_url']})",
            status_str,
            latency_str,
            str(item["alerts_generated"]),
            str(item["alerts_sent"]),
        )

    console.print()
    console.print(table)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Aegis Monitor — Periodic Security & Uptime Scheduler"
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Execute a single check cycle across all active targets and exit.",
    )
    parser.add_argument(
        "--no-notify",
        action="store_true",
        help="Disable Telegram alert delivery for this run.",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Override SQLite database path (defaults to DB_PATH env var or aegis_monitor.db).",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    active_db = init_db(args.db)
    logger.info("Using SQLite database: %s", active_db)
    notify = not args.no_notify

    if args.once:
        console.rule("[bold cyan]Aegis Monitor — Single Scheduler Cycle (--once)[/bold cyan]")
        summaries = run_all_active_targets(notify=notify)
        _print_cycle_summary(summaries)
        return

    console.rule("[bold cyan]Aegis Monitor — Background Scheduler[/bold cyan]")
    scheduler = start_background_scheduler(notify=notify)
    target_jobs = [j for j in scheduler.get_jobs() if j.id.startswith(JOB_PREFIX)]
    console.print(
        f"[green][+][/green] Scheduler started with [bold]{len(target_jobs)}[/bold] active target job(s). "
        "Press Ctrl+C to stop."
    )

    stop_event = threading.Event()

    def _handle_signal(signum: int, _frame: Any) -> None:
        logger.info("Received signal %s, shutting down scheduler...", signum)
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    try:
        stop_event.wait()
    except KeyboardInterrupt:
        pass
    finally:
        scheduler.shutdown(wait=False)
        console.print("[yellow][*] Scheduler stopped cleanly.[/yellow]")


if __name__ == "__main__":
    main()
