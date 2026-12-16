"""SQLite database initialization and CRUD helpers for Aegis Monitor."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_PROJECT_ROOT / ".env")

DEFAULT_DB_PATH: str = "aegis_monitor.db"
DEMO_TRUTHY_VALUES: frozenset[str] = frozenset({"true", "1", "yes"})
_explicit_db_path: str | None = None

SCAN_RUNS_COLUMN_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("risk_score", "ALTER TABLE scan_runs ADD COLUMN risk_score INTEGER"),
    ("overall_risk", "ALTER TABLE scan_runs ADD COLUMN overall_risk TEXT"),
    ("waf_detected", "ALTER TABLE scan_runs ADD COLUMN waf_detected INTEGER DEFAULT 0"),
    ("waf_provider", "ALTER TABLE scan_runs ADD COLUMN waf_provider TEXT"),
)

ALERTS_COLUMN_MIGRATIONS: tuple[tuple[str, str], ...] = (
    ("sent_to_email", "ALTER TABLE alerts ADD COLUMN sent_to_email INTEGER DEFAULT 0"),
    ("delivery_status", "ALTER TABLE alerts ADD COLUMN delivery_status TEXT"),
)


def is_demo_mode() -> bool:
    """Return True when DEMO_MODE is enabled ('true', '1', or 'yes', case-insensitive)."""
    return os.getenv("DEMO_MODE", "false").strip().lower() in DEMO_TRUTHY_VALUES


def get_db_path() -> str:
    """Return active SQLite database path (explicit init_db override -> DB_PATH env -> default)."""
    if _explicit_db_path:
        return _explicit_db_path
    env_path = os.getenv("DB_PATH", "").strip()
    return env_path or DEFAULT_DB_PATH


def reset_db_path() -> None:
    """Clear any explicit DB path override so DB_PATH env var / default is used."""
    global _explicit_db_path
    _explicit_db_path = None


_FORBIDDEN_SCHEME_PREFIXES: tuple[str, ...] = (
    "file:",
    "ftp:",
    "gopher:",
    "javascript:",
    "data:",
    "vbscript:",
    "mailto:",
)


def _normalize_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Target URL must not be empty.")
    lowered = cleaned.lower()
    if lowered.startswith(_FORBIDDEN_SCHEME_PREFIXES):
        raise ValueError("Target URL must explicitly use http:// or https://.")
    if "://" in cleaned and not lowered.startswith(("http://", "https://")):
        raise ValueError("Target URL must explicitly use http:// or https://.")
    if not lowered.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    return cleaned


@contextmanager
def _get_connection(db_path: str | None = None) -> Iterator[sqlite3.Connection]:
    target_path = db_path or get_db_path()
    if target_path != ":memory:":
        parent_dir = os.path.dirname(os.path.abspath(target_path))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(target_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _migrate_scan_runs_schema(conn: sqlite3.Connection) -> None:
    """Idempotently add v1.0.1+ columns to existing scan_runs tables without data loss."""
    existing_cols = {
        str(row["name"])
        for row in conn.execute("PRAGMA table_info(scan_runs)").fetchall()
    }
    for col_name, ddl_sql in SCAN_RUNS_COLUMN_MIGRATIONS:
        if col_name not in existing_cols:
            conn.execute(ddl_sql)


def _migrate_alerts_schema(conn: sqlite3.Connection) -> None:
    """Idempotently add v1.0.2+ delivery columns to existing alerts tables without data loss."""
    existing_cols = {
        str(row["name"])
        for row in conn.execute("PRAGMA table_info(alerts)").fetchall()
    }
    for col_name, ddl_sql in ALERTS_COLUMN_MIGRATIONS:
        if col_name not in existing_cols:
            conn.execute(ddl_sql)


def init_db(db_path: str | None = None) -> str:
    """Initialize SQLite schema for targets, scan_runs, and alerts; return active DB path."""
    global _explicit_db_path
    if db_path is not None:
        _explicit_db_path = db_path

    resolved_path = get_db_path()

    with _get_connection(resolved_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                url TEXT NOT NULL UNIQUE,
                check_interval_hours INTEGER DEFAULT 6,
                is_active INTEGER DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id INTEGER NOT NULL,
                scanned_at TEXT NOT NULL,
                is_up INTEGER NOT NULL,
                status_code INTEGER,
                response_time_ms INTEGER,
                ssl_days_left INTEGER,
                missing_headers_count INTEGER,
                cors_severity TEXT,
                exposed_paths_count INTEGER,
                risk_score INTEGER,
                overall_risk TEXT,
                waf_detected INTEGER DEFAULT 0,
                waf_provider TEXT,
                raw_json TEXT NOT NULL,
                FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE
            )
            """
        )
        _migrate_scan_runs_schema(conn)

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id INTEGER NOT NULL,
                scan_run_id INTEGER NOT NULL,
                severity TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                message TEXT NOT NULL,
                sent_to_telegram INTEGER DEFAULT 0,
                sent_to_email INTEGER DEFAULT 0,
                delivery_status TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (target_id) REFERENCES targets(id) ON DELETE CASCADE,
                FOREIGN KEY (scan_run_id) REFERENCES scan_runs(id) ON DELETE CASCADE
            )
            """
        )
        _migrate_alerts_schema(conn)

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_runs_target_id ON scan_runs(target_id, id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at DESC, id DESC)"
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_alerts_cooldown
            ON alerts(target_id, alert_type, sent_to_telegram, created_at DESC)
            """
        )

    return resolved_path


def add_target(name: str, url: str, check_interval_hours: int = 6) -> int:
    """Add a monitored target (or return existing target ID if URL already exists)."""
    cleaned_name = name.strip()
    if not cleaned_name:
        raise ValueError("Target name must not be empty.")
    if check_interval_hours <= 0:
        raise ValueError("check_interval_hours must be a positive integer.")

    normalized_url = _normalize_url(url)
    created_at = datetime.now(UTC).isoformat()

    with _get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM targets WHERE url = ?",
            (normalized_url,),
        ).fetchone()
        if existing:
            return int(existing["id"])

        cursor = conn.execute(
            """
            INSERT INTO targets (name, url, check_interval_hours, is_active, created_at)
            VALUES (?, ?, ?, 1, ?)
            """,
            (cleaned_name, normalized_url, int(check_interval_hours), created_at),
        )
        return int(cursor.lastrowid)


def get_target_by_id(target_id: int) -> dict[str, Any] | None:
    """Fetch a single target row by ID, or None if not found."""
    with _get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM targets WHERE id = ?",
            (target_id,),
        ).fetchone()
        return dict(row) if row else None


def get_target_by_url(url: str) -> dict[str, Any] | None:
    """Fetch a single target row by normalized URL, or None if not found."""
    normalized_url = _normalize_url(url)
    with _get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM targets WHERE url = ?",
            (normalized_url,),
        ).fetchone()
        return dict(row) if row else None


def get_targets_with_latest_scan() -> list[dict[str, Any]]:
    """Return all targets paired with summary fields from their most recent scan_run."""
    with _get_connection() as conn:
        rows = conn.execute(
            """
            SELECT
                t.id,
                t.name,
                t.url,
                t.check_interval_hours,
                t.is_active,
                t.created_at,
                s.id AS latest_scan_id,
                s.scanned_at,
                s.is_up,
                s.status_code,
                s.response_time_ms,
                s.ssl_days_left,
                s.missing_headers_count,
                s.cors_severity,
                s.exposed_paths_count,
                s.risk_score,
                s.overall_risk,
                s.waf_detected,
                s.waf_provider
            FROM targets t
            LEFT JOIN scan_runs s
              ON s.id = (
                  SELECT sr.id
                  FROM scan_runs sr
                  WHERE sr.target_id = t.id
                  ORDER BY sr.scanned_at DESC, sr.id DESC
                  LIMIT 1
              )
            ORDER BY t.id ASC
            """
        ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            if item["latest_scan_id"] is not None:
                item["latest_scan"] = {
                    "id": item["latest_scan_id"],
                    "scanned_at": item["scanned_at"],
                    "is_up": item["is_up"],
                    "status_code": item["status_code"],
                    "response_time_ms": item["response_time_ms"],
                    "ssl_days_left": item["ssl_days_left"],
                    "missing_headers_count": item["missing_headers_count"],
                    "cors_severity": item["cors_severity"],
                    "exposed_paths_count": item["exposed_paths_count"],
                    "risk_score": item["risk_score"],
                    "overall_risk": item["overall_risk"],
                    "waf_detected": bool(item["waf_detected"]),
                    "waf_provider": item["waf_provider"],
                }
            else:
                item["latest_scan"] = None
            results.append(item)
        return results


def toggle_target_active(target_id: int) -> bool | None:
    """Toggle targets.is_active between 1 and 0; return new active bool or None if missing."""
    with _get_connection() as conn:
        existing = conn.execute(
            "SELECT is_active FROM targets WHERE id = ?",
            (target_id,),
        ).fetchone()
        if not existing:
            return None

        new_state = 0 if existing["is_active"] else 1
        conn.execute(
            "UPDATE targets SET is_active = ? WHERE id = ?",
            (new_state, target_id),
        )
        return bool(new_state)


def delete_target(target_id: int) -> bool:
    """Delete a target (and cascade its scan_runs and alerts); return True if deleted."""
    with _get_connection() as conn:
        cursor = conn.execute(
            "DELETE FROM targets WHERE id = ?",
            (target_id,),
        )
        return cursor.rowcount > 0


def list_targets(active_only: bool = True) -> list[dict[str, Any]]:
    """List monitored targets, optionally filtering to active ones only."""
    with _get_connection() as conn:
        if active_only:
            rows = conn.execute(
                "SELECT * FROM targets WHERE is_active = 1 ORDER BY id ASC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM targets ORDER BY id ASC"
            ).fetchall()
        return [dict(row) for row in rows]


def save_scan_run(
    target_id: int,
    scan_summary: dict[str, Any],
    raw_json: str | dict[str, Any],
) -> int:
    """Persist a completed scan run and return its scan_run ID."""
    serialized_json = (
        raw_json
        if isinstance(raw_json, str)
        else json.dumps(raw_json, ensure_ascii=False)
    )
    scanned_at = scan_summary.get("scanned_at") or datetime.now(UTC).isoformat()
    is_up = 1 if scan_summary.get("is_up") else 0
    waf_detected = 1 if scan_summary.get("waf_detected") else 0

    with _get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_runs (
                target_id,
                scanned_at,
                is_up,
                status_code,
                response_time_ms,
                ssl_days_left,
                missing_headers_count,
                cors_severity,
                exposed_paths_count,
                risk_score,
                overall_risk,
                waf_detected,
                waf_provider,
                raw_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target_id,
                scanned_at,
                is_up,
                scan_summary.get("status_code"),
                scan_summary.get("response_time_ms"),
                scan_summary.get("ssl_days_left"),
                scan_summary.get("missing_headers_count"),
                scan_summary.get("cors_severity"),
                scan_summary.get("exposed_paths_count"),
                scan_summary.get("risk_score"),
                scan_summary.get("overall_risk"),
                waf_detected,
                scan_summary.get("waf_provider"),
                serialized_json,
            ),
        )
        return int(cursor.lastrowid)


def get_latest_scan(target_id: int) -> dict[str, Any] | None:
    """Retrieve the most recent scan_run for a target, or None if never scanned."""
    with _get_connection() as conn:
        row = conn.execute(
            """
            SELECT * FROM scan_runs
            WHERE target_id = ?
            ORDER BY scanned_at DESC, id DESC
            LIMIT 1
            """,
            (target_id,),
        ).fetchone()
        return dict(row) if row else None


def save_alerts(
    target_id: int,
    scan_run_id: int,
    alerts_list: list[dict[str, Any]],
) -> list[int]:
    """Save generated alerts for a scan run and return their inserted IDs."""
    if not alerts_list:
        return []

    inserted_ids: list[int] = []
    default_created_at = datetime.now(UTC).isoformat()

    with _get_connection() as conn:
        for alert in alerts_list:
            created_at = alert.get("created_at") or default_created_at
            sent_to_telegram = int(alert.get("sent_to_telegram", 0))
            sent_to_email = int(alert.get("sent_to_email", 0))
            delivery_status = alert.get("delivery_status")
            cursor = conn.execute(
                """
                INSERT INTO alerts (
                    target_id,
                    scan_run_id,
                    severity,
                    alert_type,
                    message,
                    sent_to_telegram,
                    sent_to_email,
                    delivery_status,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    target_id,
                    scan_run_id,
                    alert["severity"],
                    alert["alert_type"],
                    alert["message"],
                    sent_to_telegram,
                    sent_to_email,
                    delivery_status,
                    created_at,
                ),
            )
            inserted_ids.append(int(cursor.lastrowid))

    return inserted_ids


def count_alerts() -> int:
    """Return total number of alerts stored across all targets."""
    with _get_connection() as conn:
        row = conn.execute("SELECT COUNT(*) AS total FROM alerts").fetchone()
        return int(row["total"]) if row else 0


def list_recent_alerts(limit: int = 20) -> list[dict[str, Any]]:
    """Return the most recent alerts across targets, newest first."""
    with _get_connection() as conn:
        rows = conn.execute(
            """
            SELECT
                a.*,
                t.name AS target_name,
                t.url AS target_url
            FROM alerts a
            JOIN targets t ON a.target_id = t.id
            ORDER BY a.created_at DESC, a.id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()
        return [dict(row) for row in rows]


def was_recently_alerted(
    target_id: int,
    alert_type: str,
    hours: float = 24,
) -> bool:
    """Return True if an alert of the same type for target_id was delivered via any channel within `hours`."""
    if hours <= 0:
        return False

    cutoff_iso = (datetime.now(UTC) - timedelta(hours=hours)).isoformat()
    with _get_connection() as conn:
        row = conn.execute(
            """
            SELECT 1
            FROM alerts
            WHERE target_id = ?
              AND alert_type = ?
              AND (sent_to_telegram = 1 OR sent_to_email = 1)
              AND julianday(created_at) >= julianday(?)
            LIMIT 1
            """,
            (target_id, alert_type, cutoff_iso),
        ).fetchone()
        return row is not None


def mark_alert_sent(alert_id: int) -> bool:
    """Mark an alert record as sent to Telegram (sent_to_telegram = 1)."""
    with _get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE alerts
            SET sent_to_telegram = 1,
                delivery_status = COALESCE(delivery_status, 'Telegram Sent')
            WHERE id = ?
            """,
            (alert_id,),
        )
        return cursor.rowcount > 0


def update_alert_delivery(
    alert_id: int,
    *,
    sent_to_telegram: bool = False,
    sent_to_email: bool = False,
    delivery_status: str = "Cooldown / Local",
) -> bool:
    """Persist per-channel delivery flags and delivery_status label for an alert record."""
    with _get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE alerts
            SET sent_to_telegram = ?,
                sent_to_email = ?,
                delivery_status = ?
            WHERE id = ?
            """,
            (
                1 if sent_to_telegram else 0,
                1 if sent_to_email else 0,
                delivery_status,
                alert_id,
            ),
        )
        return cursor.rowcount > 0
