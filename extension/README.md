# Aegis Monitor Companion Extension (`v1.1.0`)

A lightweight, zero-dependency **Manifest V3** browser companion for **Chrome, Brave, Edge, and Firefox** that passively inspects HTTP security headers, cookie flags, CORS posture, and server banner disclosure locally in your browser—and lets you enroll any visited site into your self-hosted **Aegis Monitor** instance with one click.

## Privacy & Security Guarantees

- **100% Local Passive Inspection:** Response headers (`webRequest.onHeadersReceived`) and cookies (`cookies.getAll`) are evaluated entirely in browser memory using `analyzer.js`. **Zero external network requests** are made while browsing.
- **Explicit One-Click Enrollment:** Outbound traffic only occurs when you click **`+ Monitor in Aegis`**, which sends an authenticated `POST /api/v1/targets` request (`X-API-Key`) to the self-hosted Aegis Monitor URL configured in Settings.
- **Zero Build Chain / Auditable Vanilla JS:** Pure HTML, CSS, and JavaScript with strict DOM rendering (`createElement` + `textContent`, no dynamic `innerHTML`) for fast security auditing and Chrome Web Store / Mozilla AMO review.

---

## 1. Enable the Backend API Key

In your self-hosted Aegis Monitor `.env` file, set a strong random `AEGIS_API_KEY`:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

```ini
AEGIS_API_KEY=your_generated_api_key_here
```

Restart Aegis Monitor so `POST /api/v1/targets` is enabled (`AEGIS_API_KEY` left empty keeps the endpoint disabled with HTTP `503` by default).

---

## 2. Load Unpacked for Local Testing

### Chrome / Brave / Edge (Chromium MV3)
1. Open `chrome://extensions` in your browser.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `extension/` directory.

### Firefox (Gecko MV3 — Firefox 109+)
1. First build the Firefox package (which swaps `manifest.firefox.json` into `manifest.json`):
   ```bash
   python3 scripts/build_extension.py
   ```
2. Open `about:debugging#/runtime/this-firefox`.
3. Click **Load Temporary Add-on...** and select `dist/aegis-monitor-extension-v1.1.0-firefox.zip` (or copy `extension/manifest.firefox.json` over `manifest.json` in a temporary folder).

---

## 3. Package Release Archives (Chrome Web Store & Mozilla AMO)

Run the zero-dependency packager from the repository root:

```bash
python3 scripts/build_extension.py
```

This generates:
- `dist/aegis-monitor-extension-v1.1.0-chrome.zip` (Chromium `background.service_worker` manifest)
- `dist/aegis-monitor-extension-v1.1.0-firefox.zip` (Firefox `background.scripts` + `browser_specific_settings.gecko` manifest)
