# Aegis Monitor

**Continuous Passive Web & API Security Posture, Uptime, and Drift Monitoring Platform**

![Aegis Monitor Dashboard](docs/dashboard.png)

[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Web%20Console-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![SQLite](https://img.shields.io/badge/SQLite-Zero--Dependency%20DB-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Docker Ready](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](./Dockerfile)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

> **Live Demo (Read-Only):** https://aegis-monitor-demo.onrender.com

**Aegis Monitor** wraps the [`aegis-audit`](https://github.com/w4r-man/aegis-audit) passive security auditing engine into a self-hosted continuous monitoring platform designed for schools, small-to-medium organizations, and web engineering teams. It combines scheduled passive security scans, HTTP uptime and latency probes, baseline **Security Drift** detection, deduplicated Telegram Bot notifications, and an authenticated FastAPI executive dashboard—without requiring heavy infrastructure like Redis, Celery, or PostgreSQL.

---

## Key Features

- **Passive Web & API Security Auditing:** Reuses `WebScanner` and `ApiJsScanner` from `aegis-audit` to evaluate security headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), TLS certificate validity, CORS misconfigurations, cookie flags, JavaScript endpoints/secrets, and exposed configuration paths (`/.env`, `/.git/config`, OpenAPI specs).
- **Automated Security Drift & Posture Rules:** Compares every scan run against the target's prior baseline to detect regressions automatically:
  - `SITE_DOWN` (**Critical**): Target is unreachable or returns HTTP `5xx`.
  - `EXPOSED_PATH` (**Critical / High**): Newly exposed `/.env`, `/.git/config`, or newly discovered sensitive endpoints compared to the previous scan.
  - `SSL_EXPIRING` (**High**): TLS certificate expires in 15 days or less (or has already expired).
  - `CORS_RISK` (**High**): Arbitrary `Origin` reflection or wildcard origin combined with `Allow-Credentials: true`.
  - `HEADER_DRIFT` (**Medium**): A security header present in the previous scan was removed.
- **Telegram Bot Alerting with 24h Cooldown:** Sends HTML-escaped notifications to Telegram with a 24-hour per-target, per-alert-type deduplication window, scoped IPv4 (`AF_INET`) resolution, optional HTTP/SOCKS5 proxy support (`TELEGRAM_PROXY`), and optional custom relay URL (`TELEGRAM_API_BASE`).
- **Per-Target Background Scheduling:** Embedded `APScheduler` job runner executes checks according to each target's configured interval (`1h`–`24h`) and dynamically syncs newly added, paused, or deleted targets.
- **Executive Web Console & One-Click Audit Reports:** Responsive dark-slate FastAPI + Jinja2 + Tailwind CSS dashboard protected by constant-time (`secrets.compare_digest`) admin authentication and `itsdangerous` signed `HttpOnly` cookies, with instant HTML audit report rendering via `aegis-audit`'s `ReportGenerator`.
- ## Roadmap

See [ROADMAP.md](ROADMAP.md) for upcoming features including Domain/DNS security checks, PDF audit exports, and Phase 2 multi-tenant monitoring.


---

## System Architecture

```mermaid
flowchart LR
    Admin["Administrator Browser"] -->|Signed Session Cookie| Web["FastAPI Dashboard (app/web/main.py)"]
    Sched["APScheduler (app/core/scheduler.py)"] -->|Periodic Intervals| Mon["Monitor & Drift Engine (app/core/monitor.py)"]
    Web -->|Manual Scan / CRUD| Mon
    Mon -->|WebScanner & ApiJsScanner| Targets["Monitored Web & API Targets"]
    Mon -->|Read Baseline & Save Runs| DB[("SQLite (aegis_monitor.db)")]
    Web -->|Query Posture & Reports| DB
    Mon -->|24h Cooldown Check| TG["Telegram Bot Notifier (app/alerts/telegram.py)"]
```

### Project Layout

```text
aegis-monitor/
├── app/
│   ├── alerts/
│   │   └── telegram.py          # Telegram Bot API sender (IPv4, proxy, relay, HTML escaping)
│   ├── core/
│   │   ├── monitor.py           # Latency probe, scanner orchestration, and 5-rule drift engine
│   │   └── scheduler.py         # APScheduler background loop and --once CLI runner
│   ├── database/
│   │   └── db.py                # Parameterized SQLite schema & CRUD/cooldown helpers
│   └── web/
│       ├── main.py              # FastAPI routes, session auth middleware, & report endpoint
│       └── templates/           # Auto-escaped Jinja2 templates (dashboard.html, login.html)
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
└── LICENSE
```

---

## Configuration (`.env`)

Copy `.env.example` to `.env` and set your credentials before launching:

```bash
cp .env.example .env
```

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `ADMIN_USERNAME` | No | `admin` | Administrator login username for the web console |
| `ADMIN_PASSWORD` | **Yes** | — | Strong password for dashboard sign-in (login stays locked until set) |
| `SESSION_SECRET` | **Yes** | Ephemeral | Random secret used to sign session cookies (`python3 -c "import secrets; print(secrets.token_hex(32))"`) |
| `DB_PATH` | No | `aegis_monitor.db` | SQLite database file path (`/app/data/aegis_monitor.db` in Docker) |
| `TELEGRAM_BOT_TOKEN` | Optional | — | Telegram Bot token from `@BotFather` |
| `TELEGRAM_CHAT_ID` | Optional | — | Destination chat or channel ID for alert notifications |
| `TELEGRAM_API_BASE` | Optional | `https://api.telegram.org` | Custom Telegram Bot API base URL or Cloudflare Worker relay |
| `TELEGRAM_PROXY` | Optional | — | Optional proxy URL (e.g. `http://127.0.0.1:10808` or `socks5h://127.0.0.1:10808`) |

---

## Docker Quickstart (Recommended)

1. Configure your `.env` file:
   ```bash
   cp .env.example .env
   # Edit .env and set ADMIN_PASSWORD, SESSION_SECRET, and optional Telegram settings
   ```

2. Build and start the container:
   ```bash
   docker compose up -d --build
   ```

3. Open `http://127.0.0.1:8000` in your browser and sign in with `ADMIN_USERNAME` and `ADMIN_PASSWORD`. SQLite data persists across container restarts in `./data/aegis_monitor.db`.

---

## Local Development Setup

1. Create a virtual environment and install dependencies:
   ```bash
   python3 -m venv venv
   ./venv/bin/pip install --upgrade pip
   ./venv/bin/pip install "git+https://github.com/w4r-man/aegis-audit.git"
   ./venv/bin/pip install -r requirements.txt
   ```

2. Configure `.env` with `ADMIN_PASSWORD` and `SESSION_SECRET`, then start the FastAPI server (which automatically starts the `APScheduler` background scheduler via FastAPI `lifespan`):
   ```bash
   ./venv/bin/uvicorn app.web.main:app --host 127.0.0.1 --port 8000 --reload
   ```

3. *(Optional)* Run a single standalone check cycle from the CLI:
   ```bash
   ./venv/bin/python app/core/scheduler.py --once
   ```

---

## Security & Legal Disclaimer

Aegis Monitor performs **passive** HTTP, TLS, header, CORS, and standard public-path checks (`robots.txt`, `security.txt`, OpenAPI docs, accidental `.env`/`.git/config` exposure). Only monitor domains, web applications, and APIs that you own or have explicit written authorization to assess. The author assumes no liability for misuse or unauthorized scanning.

---

## License

Released under the [MIT License](./LICENSE). Copyright (c) 2026 Ibrahim Mazin.
