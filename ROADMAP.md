# Aegis Monitor Roadmap

Aegis Monitor is designed to bridge the gap between basic uptime pingers and heavyweight enterprise security scanners—delivering continuous, low-footprint passive security drift monitoring for developers, DevOps teams, and organizations.

---

## Shipped

### v1.0.x — Core Engine, Live Demo & Resilient Alerting
- [x] Passive monitoring engine (HTTP availability, TLS/SSL expiry, CORS misconfigurations, security headers, exposed paths)
- [x] Lightweight single-container stack (`FastAPI` + `SQLite` + `APScheduler`, ~105MB RAM)
- [x] Read-Only Live Demo mode (`DEMO_MODE=true`) with auto-seeded public targets
- [x] Deterministic Risk Score (`0–100`), prioritized remediation, and WAF / JS-Challenge interstitial detection (`v1.0.1`)
- [x] Independent dual-channel alerting with Telegram + Email failover via SMTP and Resend API (`v1.0.2`)

---

## In Progress

### v1.1.0 — Companion Browser Extension & API
- [x] Cross-browser Manifest V3 extension (Chrome & Firefox) for local, privacy-first header, cookie, and CORS inspection
- [x] Authenticated `POST /api/v1/targets` endpoint for one-click target onboarding directly from the browser
- [x] Zero-dependency build packager for Chrome and Mozilla Add-ons (AMO)

---

## Phase 1: Deeper Passive Drift & Reporting

### v1.2.0 — Domain, DNS & Integrity Monitoring
- [ ] **Domain Expiry (WHOIS):** Alert before domain registration lapses
- [ ] **Email & DNS Security Posture:** Passive checks for `SPF` and `DMARC` records to catch spoofing exposure
- [ ] **Defacement / Content Drift Detection:** Baseline homepage checksum/structure monitoring to alert on unexpected or unauthorized page changes

### v1.3.0 — Shareable Reports & Team Channels
- [ ] One-click **PDF Audit Report** export for stakeholders and clients
- [ ] Additional notification channels (**Discord**, **Slack**, and generic **Webhooks**)
- [ ] Custom alert thresholds per target (e.g., custom TLS warning windows and header policies)

---

## Phase 2: Organization-Ready Platform

### v2.0.0 — Accessible Monitoring for Non-Technical Teams
- [ ] **Multi-Tenant Accounts:** Hosted workspace support so schools, small businesses, and agencies can monitor sites without managing Docker
- [ ] **Executive Bilingual Reports (EN / AR):** High-level health summaries for decision-makers paired with technical remediation appendices for developers
- [ ] **Public Status Pages:** Shareable, real-time uptime and health pages for end-users and students
- [ ] **Extended Alerting:** Expanded messaging integrations tailored to regional business workflows (e.g., WhatsApp notifications)

---

## Feedback & Contributions
Have a drift check or integration you would like to see prioritized? Open an issue in this repository to propose it.
