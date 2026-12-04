"""Milestone 1 smoke-test runner for Aegis Monitor."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from app.core.monitor import run_target_check
from app.database.db import (
    add_target,
    get_latest_scan,
    init_db,
    list_recent_alerts,
    list_targets,
)

TEST_TARGET_NAME = "HTTPBin Test Target"
TEST_TARGET_URL = "https://httpbin.org"

console = Console()


def _severity_style(severity: str | None) -> str:
    return {
        "Critical": "bold red",
        "High": "red",
        "Medium": "yellow",
        "Low": "cyan",
        "Info": "green",
    }.get(severity or "", "white")


def main() -> None:
    console.rule("[bold cyan]Aegis Monitor — Milestone 1 Smoke Test[/bold cyan]")

    init_db("aegis_monitor.db")
    console.print("[green][+][/green] Initialized SQLite database ([bold]aegis_monitor.db[/bold]).")

    existing_targets = list_targets(active_only=False)
    matched = next(
        (t for t in existing_targets if t["url"].rstrip("/") == TEST_TARGET_URL.rstrip("/")),
        None,
    )

    if matched:
        target_id = matched["id"]
        console.print(
            f"[cyan][*][/cyan] Using existing target: [bold]{matched['name']}[/bold] "
            f"({matched['url']}, id={target_id})"
        )
    else:
        target_id = add_target(TEST_TARGET_NAME, TEST_TARGET_URL, check_interval_hours=6)
        console.print(
            f"[green][+][/green] Added test target: [bold]{TEST_TARGET_NAME}[/bold] "
            f"({TEST_TARGET_URL}, id={target_id})"
        )

    console.print("[blue][*][/blue] Running passive scan, latency probe, and drift detection...")
    summary = run_target_check(target_id)
    saved_scan = get_latest_scan(target_id)

    summary_table = Table(title=f"Saved Scan Summary (Run #{summary['scan_run_id']})")
    summary_table.add_column("Metric", style="cyan", no_wrap=True)
    summary_table.add_column("Value", style="white")

    status_badge = "[bold green]UP[/bold green]" if summary["is_up"] else "[bold red]DOWN[/bold red]"
    resp_time = (
        f"{summary['response_time_ms']} ms"
        if summary["response_time_ms"] is not None
        else "N/A"
    )
    ssl_days = (
        f"{summary['ssl_days_left']} days"
        if summary["ssl_days_left"] is not None
        else "N/A"
    )
    cors_sev = summary["cors_severity"] or "N/A"
    cors_style = _severity_style(cors_sev)

    summary_table.add_row("Target", f"{summary['target_name']} ({summary['target_url']})")
    summary_table.add_row("Scanned At", str(saved_scan["scanned_at"] if saved_scan else summary["scanned_at"]))
    summary_table.add_row("Uptime Status", status_badge)
    summary_table.add_row("HTTP Status Code", str(summary["status_code"] or "N/A"))
    summary_table.add_row("Response Time", resp_time)
    summary_table.add_row("SSL Days Left", ssl_days)
    summary_table.add_row(
        "Missing Security Headers",
        str(summary["missing_headers_count"] if summary["missing_headers_count"] is not None else "N/A"),
    )
    summary_table.add_row("CORS Severity", f"[{cors_style}]{cors_sev}[/{cors_style}]")
    summary_table.add_row(
        "Exposed Paths Count",
        str(summary["exposed_paths_count"] if summary["exposed_paths_count"] is not None else "N/A"),
    )
    summary_table.add_row("Alerts Generated", str(summary["alerts_generated"]))

    console.print()
    console.print(summary_table)

    persisted_run_alerts = [
        a for a in list_recent_alerts(limit=50) if a["scan_run_id"] == summary["scan_run_id"]
    ]

    console.print()
    if persisted_run_alerts:
        alerts_table = Table(
            title=f"Generated Alerts for Run #{summary['scan_run_id']}",
            show_lines=True,
        )
        alerts_table.add_column("ID", style="dim", width=6)
        alerts_table.add_column("Severity", width=10)
        alerts_table.add_column("Type", style="cyan", no_wrap=True)
        alerts_table.add_column("Message", style="white")

        for alert in reversed(persisted_run_alerts):
            sev = alert["severity"]
            sev_style = _severity_style(sev)
            alerts_table.add_row(
                str(alert["id"]),
                f"[{sev_style}]{sev}[/{sev_style}]",
                alert["alert_type"],
                alert["message"],
            )
        console.print(alerts_table)
    else:
        console.print(
            Panel(
                "[green]No security drift or critical alerts triggered for this scan run.[/green]",
                title="Alerts",
                border_style="green",
            )
        )


if __name__ == "__main__":
    main()
