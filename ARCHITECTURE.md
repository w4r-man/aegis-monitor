# Aegis Monitor — System Architecture

## Overview
Aegis Monitor is a continuous passive security & uptime monitoring platform for schools, small businesses, and web applications. It wraps the `aegis-audit` scanning engine with persistent SQLite storage, automated change detection (Security Drift), scheduled checks, Telegram alerts, and a FastAPI dashboard.

## Directory Structure
aegis-monitor/
├── app/
│   ├── __init__.py
│   ├── database/
│   │   ├── __init__.py
│   │   └── db.py            # SQLite connection, schema init, and CRUD helpers
│   ├── core/
│   │   ├── __init__.py
│   │   ├── monitor.py       # Runs aegis-audit + uptime check + drift detection
│   │   └── scheduler.py     # APScheduler periodic background jobs (Milestone 2)
│   ├── alerts/
│   │   ├── __init__.py
│   │   └── telegram.py      # Telegram Bot API notifications (Milestone 2)
│   └── web/
│       ├── __init__.py
│       ├── main.py          # FastAPI routes (Milestone 3)
│       └── templates/       # Jinja2 + Tailwind dashboard (Milestone 3)
├── AGENT_RULES.md
├── ARCHITECTURE.md
├── .env.example
└── requirements.txt

## SQLite Schema (Milestone 1)
1. `targets`:
   - `id` (INTEGER PRIMARY KEY AUTOINCREMENT)
   - `name` (TEXT NOT NULL) — e.g., "Al-Manahel School"
   - `url` (TEXT NOT NULL UNIQUE)
   - `check_interval_hours` (INTEGER DEFAULT 6)
   - `is_active` (INTEGER DEFAULT 1)
   - `created_at` (TEXT NOT NULL)

2. `scan_runs`:
   - `id` (INTEGER PRIMARY KEY AUTOINCREMENT)
   - `target_id` (INTEGER NOT NULL, FOREIGN KEY -> targets.id ON DELETE CASCADE)
   - `scanned_at` (TEXT NOT NULL)
   - `is_up` (INTEGER NOT NULL)
   - `status_code` (INTEGER)
   - `response_time_ms` (INTEGER)
   - `ssl_days_left` (INTEGER)
   - `missing_headers_count` (INTEGER)
   - `cors_severity` (TEXT)
   - `exposed_paths_count` (INTEGER)
   - `raw_json` (TEXT NOT NULL)

3. `alerts`:
   - `id` (INTEGER PRIMARY KEY AUTOINCREMENT)
   - `target_id` (INTEGER NOT NULL, FOREIGN KEY -> targets.id ON DELETE CASCADE)
   - `scan_run_id` (INTEGER NOT NULL, FOREIGN KEY -> scan_runs.id ON DELETE CASCADE)
   - `severity` (TEXT NOT NULL) — Critical | High | Medium | Low
   - `alert_type` (TEXT NOT NULL) — SITE_DOWN | SSL_EXPIRING | HEADER_DRIFT | CORS_RISK | EXPOSED_PATH
   - `message` (TEXT NOT NULL)
   - `sent_to_telegram` (INTEGER DEFAULT 0)
   - `created_at` (TEXT NOT NULL)

## Security Drift & Alert Rules
Compare the latest `scan_run` with the previous `scan_run` for the same target:
- `SITE_DOWN` (Critical): `is_up` is 0 (unreachable or HTTP 5xx).
- `SSL_EXPIRING` (High): `ssl_days_left` is not null and <= 15 days.
- `CORS_RISK` (High): `cors_severity` is High (either newly introduced or persistent critical exposure).
- `EXPOSED_PATH` (Critical/High): Newly exposed `.env` or `.git/config`, or new exposed path compared to previous scan.
- `HEADER_DRIFT` (Medium): A security header that was present in the previous scan is now missing.

## Build Roadmap
- Milestone 1: SQLite database layer (`app/database/db.py`), monitoring & drift engine (`app/core/monitor.py`), and a CLI smoke-test script (`run_check.py`).
- Milestone 2: Background scheduler (`APScheduler`) and Telegram Bot alerting.
- Milestone 3: FastAPI web dashboard with target CRUD, status cards, manual scan trigger, and HTML/PDF report download.
- Milestone 4: Basic admin login, Docker packaging, and portfolio README.