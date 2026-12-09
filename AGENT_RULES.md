# Agent Rules — Aegis Monitor

You are assisting in building **Aegis Monitor**, a lightweight Web & API continuous security monitoring SaaS built on top of `aegis-audit`. Follow these strict rules on every task:

1. **Milestone Scope Only:** Create or edit ONLY the files required for the active milestone. Do not build future milestones early.
2. **Avoid Namespace Collisions:** Never create a top-level `src/` folder in this project. All application code must live inside `app/` because `aegis-audit` already uses the `src` package name.
3. **Reuse Existing Scanners:** Import `WebScanner` from `src.scanners.web_scanner` and `ApiJsScanner` from `src.scanners.api_js_scanner`. Never duplicate their scanning logic.
4. **Simplicity & Readability:** Use clean standard Python, built-in `sqlite3`, and lightweight FastAPI/Jinja2 when requested. Do NOT introduce heavy dependencies (no React, SQLAlchemy, Celery, Redis, or PostgreSQL).
5. **Security by Default:** Use parameterized SQL queries (`?` placeholders) everywhere, auto-escape HTML templates, and read all secrets (such as Telegram tokens) from `.env`.
6. **Mandatory Explanation After Changes:** After every task, stop and summarize in 3 short points:
   - What files were created or modified and how they connect.
   - Any edge cases handled.
   - The exact terminal command to test the milestone locally.
   7. **Self-Review Gate:** Before finishing any task, run `./venv/bin/ruff check .` (fix all reported errors/warnings) and inspect your own diff for security issues (SQL injection, XSS, hardcoded secrets, missing auth checks). Report only after all checks pass.