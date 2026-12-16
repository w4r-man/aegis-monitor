/**
 * Aegis Monitor Companion — Popup UI Controller (v1.1.0)
 * Strictly uses createElement + textContent (safe DOM APIs only; zero raw HTML sinks).
 */
"use strict";

const api = globalThis.browser ?? globalThis.chrome;

const state = {
  activeTab: null,
  originUrl: "",
  hostname: "",
  report: null,
};

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) {
    el.className = className;
  }
  if (text !== undefined) {
    el.textContent = text;
  }
  return el;
}

function showFeedback(message, tone) {
  const box = document.getElementById("action-feedback");
  box.textContent = message;
  box.className = `feedback ${tone || "ok"}`;
}

function hideFeedback() {
  const box = document.getElementById("action-feedback");
  box.className = "feedback hidden";
  box.textContent = "";
}

function applyRiskPill(overallRisk) {
  const pill = document.getElementById("risk-pill");
  const risk = String(overallRisk || "N/A").toUpperCase();
  const toneMap = {
    INFO: "risk-info",
    LOW: "risk-low",
    MEDIUM: "risk-medium",
    HIGH: "risk-high",
    CRITICAL: "risk-critical",
  };
  pill.textContent = risk;
  pill.className = `risk-pill ${toneMap[risk] || "risk-na"}`;
}

function renderHeadersPanel(report) {
  const container = document.getElementById("panel-headers");
  clearNode(container);

  if (!report.headersCaptured) {
    container.appendChild(
      createEl(
        "div",
        "empty-note",
        "Response headers were received before the extension loaded. Click 'Reload tab to capture headers' above."
      )
    );
    return;
  }

  const list = createEl("div", "row-list");

  for (const missing of report.headers.missing) {
    const row = createEl("div", "item-row");
    const main = createEl("div", "item-main");
    main.appendChild(createEl("div", "item-name", missing.name));
    main.appendChild(createEl("div", "item-sub", missing.purpose));
    const badge = createEl(
      "span",
      `status-tag ${missing.tier === "critical" ? "tag-bad" : "tag-warn"}`,
      `Missing (+${missing.points})`
    );
    row.appendChild(main);
    row.appendChild(badge);
    list.appendChild(row);
  }

  for (const present of report.headers.present) {
    const row = createEl("div", "item-row");
    const main = createEl("div", "item-main");
    main.appendChild(createEl("div", "item-name", present.name));
    const preview =
      present.value.length > 72 ? `${present.value.slice(0, 72)}...` : present.value;
    main.appendChild(createEl("div", "item-sub", preview));
    row.appendChild(createEl("span", "status-tag tag-ok", "Present"));
    list.appendChild(row);
  }

  container.appendChild(list);
}

function renderCookiesPanel(report) {
  const container = document.getElementById("panel-cookies");
  clearNode(container);

  if (!report.cookies || report.cookies.total === 0) {
    container.appendChild(
      createEl("div", "empty-note", "No cookies detected for this URL.")
    );
    return;
  }

  const list = createEl("div", "row-list");
  for (const cookie of report.cookies.items) {
    const row = createEl("div", "item-row");
    const main = createEl("div", "item-main");
    main.appendChild(createEl("div", "item-name", cookie.name));
    const flagsText = [
      cookie.secure ? "Secure" : "No-Secure",
      cookie.httpOnly ? "HttpOnly" : "No-HttpOnly",
      `SameSite=${cookie.sameSite}`,
    ].join(" · ");
    const subText =
      cookie.issues.length > 0
        ? `${flagsText} — ${cookie.issues.join(", ")}`
        : flagsText;
    main.appendChild(createEl("div", "item-sub", subText));
    row.appendChild(main);
    row.appendChild(
      createEl(
        "span",
        `status-tag ${cookie.issues.length > 0 ? "tag-warn" : "tag-ok"}`,
        cookie.issues.length > 0 ? "Weak Flags" : "Hardened"
      )
    );
    list.appendChild(row);
  }

  container.appendChild(list);
}

function renderCorsPanel(report) {
  const container = document.getElementById("panel-cors");
  clearNode(container);

  if (!report.headersCaptured) {
    container.appendChild(
      createEl("div", "empty-note", "Reload the active tab to inspect CORS and Server headers.")
    );
    return;
  }

  const list = createEl("div", "row-list");

  const corsRow = createEl("div", "item-row");
  const corsMain = createEl("div", "item-main");
  corsMain.appendChild(createEl("div", "item-name", "CORS Policy"));
  corsMain.appendChild(createEl("div", "item-sub", report.cors.summary));
  const corsTone =
    report.cors.severity === "High"
      ? "tag-bad"
      : report.cors.severity === "None"
        ? "tag-ok"
        : "tag-muted";
  corsRow.appendChild(corsMain);
  corsRow.appendChild(createEl("span", `status-tag ${corsTone}`, report.cors.severity));
  list.appendChild(corsRow);

  if (report.infoDisclosure.length === 0) {
    const cleanRow = createEl("div", "item-row");
    const cleanMain = createEl("div", "item-main");
    cleanMain.appendChild(createEl("div", "item-name", "Server Banner Disclosure"));
    cleanMain.appendChild(createEl("div", "item-sub", "No Server or X-Powered-By version headers disclosed."));
    cleanRow.appendChild(cleanMain);
    cleanRow.appendChild(createEl("span", "status-tag tag-ok", "Clean"));
    list.appendChild(cleanRow);
  } else {
    for (const item of report.infoDisclosure) {
      const row = createEl("div", "item-row");
      const main = createEl("div", "item-main");
      main.appendChild(createEl("div", "item-name", item.name));
      main.appendChild(createEl("div", "item-sub", item.value));
      row.appendChild(main);
      row.appendChild(createEl("span", "status-tag tag-muted", "Disclosed"));
      list.appendChild(row);
    }
  }

  container.appendChild(list);
}

function renderReport(report) {
  state.report = report;
  document.getElementById("target-domain").textContent = state.hostname || report.url;
  document.getElementById("target-status").textContent =
    report.statusCode != null ? `HTTP ${report.statusCode}` : "HTTP —";

  const reloadBtn = document.getElementById("reload-tab-btn");
  if (report.headersCaptured) {
    reloadBtn.classList.add("hidden");
    document.getElementById("risk-score").textContent = `${report.riskScore}/100`;
  } else {
    reloadBtn.classList.remove("hidden");
    document.getElementById("risk-score").textContent = "—/100";
  }

  applyRiskPill(report.overallRisk);
  renderHeadersPanel(report);
  renderCookiesPanel(report);
  renderCorsPanel(report);
}

async function loadSettings() {
  try {
    const stored = await api.storage.local.get(["aegisInstanceUrl", "aegisApiKey"]);
    document.getElementById("instance-url").value = stored.aegisInstanceUrl || "";
    document.getElementById("api-key").value = stored.aegisApiKey || "";
    return {
      instanceUrl: String(stored.aegisInstanceUrl || "").trim(),
      apiKey: String(stored.aegisApiKey || "").trim(),
    };
  } catch (_) {
    return { instanceUrl: "", apiKey: "" };
  }
}

function normalizeInstanceUrl(rawValue) {
  const trimmed = String(rawValue || "").trim();
  if (!trimmed) {
    return { ok: true, url: "" };
  }
  try {
    const parsed = new URL(trimmed);
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      !parsed.hostname ||
      parsed.username ||
      parsed.password
    ) {
      return { ok: false, url: "" };
    }
    const cleanPath = parsed.pathname.replace(/\/+$/, "");
    return { ok: true, url: `${parsed.origin}${cleanPath}` };
  } catch (_) {
    return { ok: false, url: "" };
  }
}

async function saveSettings() {
  const rawInput = document.getElementById("instance-url").value;
  const rawKey = document.getElementById("api-key").value.trim();
  const statusEl = document.getElementById("settings-status");
  const normalized = normalizeInstanceUrl(rawInput);

  if (!normalized.ok) {
    statusEl.textContent = "Use a valid http:// or https:// URL";
    return;
  }
  const rawUrl = normalized.url;

  await api.storage.local.set({
    aegisInstanceUrl: rawUrl,
    aegisApiKey: rawKey,
  });
  document.getElementById("instance-url").value = rawUrl;
  statusEl.textContent = "Saved";
  setTimeout(() => {
    statusEl.textContent = "";
  }, 2000);
}

async function sendToAegisMonitor() {
  hideFeedback();
  if (!state.originUrl) {
    showFeedback("No valid HTTP/HTTPS origin on this tab.", "err");
    return;
  }

  const { instanceUrl, apiKey } = await loadSettings();
  const normalizedInstance = normalizeInstanceUrl(instanceUrl);
  if (!normalizedInstance.ok || !normalizedInstance.url || !apiKey) {
    document.getElementById("settings-panel").classList.remove("hidden");
    showFeedback("Configure a valid Aegis Monitor http(s) URL and API Key above first.", "warn");
    return;
  }

  const btn = document.getElementById("monitor-btn");
  btn.disabled = true;
  btn.textContent = "Sending...";

  try {
    const endpoint = `${normalizedInstance.url}/api/v1/targets`;
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": apiKey,
      },
      body: JSON.stringify({
        name: state.hostname || state.originUrl,
        url: state.originUrl,
        interval_hours: 6,
      }),
    });

    let data = {};
    try {
      data = await response.json();
    } catch (_) {
      data = {};
    }

    if (response.status === 201) {
      showFeedback(`Added ${state.originUrl} to Aegis Monitor (initial scan queued).`, "ok");
    } else if (response.status === 409) {
      showFeedback(data.detail || `${state.originUrl} is already monitored in Aegis.`, "warn");
    } else {
      showFeedback(
        data.detail || `Aegis returned HTTP ${response.status}. Check URL and API Key.`,
        "err"
      );
    }
  } catch (err) {
    showFeedback(
      `Connection failed: ${err && err.message ? err.message : "Unable to reach Aegis instance."}`,
      "err"
    );
  } finally {
    btn.disabled = false;
    btn.textContent = "+ Monitor in Aegis";
  }
}

function setupTabs() {
  const buttons = document.querySelectorAll(".tab");
  const panels = {
    headers: document.getElementById("panel-headers"),
    cookies: document.getElementById("panel-cookies"),
    cors: document.getElementById("panel-cors"),
  };

  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetKey = btn.dataset.tab;
      buttons.forEach((b) => b.classList.toggle("active", b === btn));
      Object.entries(panels).forEach(([key, panel]) => {
        panel.classList.toggle("hidden", key !== targetKey);
      });
      // Update tab counts neatly
      if (state.report && state.report.headersCaptured) {
        buttons[0].textContent = `Headers (${state.report.headers.missing.length} miss)`;
      }
      if (state.report) {
        buttons[1].textContent = `Cookies (${state.report.cookies.total})`;
      }
    });
  });
}

async function initPopup() {
  setupTabs();
  await loadSettings();

  document.getElementById("settings-toggle").addEventListener("click", () => {
    document.getElementById("settings-panel").classList.toggle("hidden");
  });

  document.getElementById("save-settings-btn").addEventListener("click", () => {
    saveSettings();
  });

  document.getElementById("reload-tab-btn").addEventListener("click", async () => {
    if (state.activeTab && state.activeTab.id != null) {
      await api.tabs.reload(state.activeTab.id);
      window.close();
    }
  });

  document.getElementById("copy-summary-btn").addEventListener("click", async () => {
    const md = globalThis.AegisAnalyzer.formatMarkdownSummary(state.report);
    try {
      await navigator.clipboard.writeText(md);
      showFeedback("Copied Markdown security summary to clipboard.", "ok");
    } catch (_) {
      showFeedback("Clipboard access was blocked by the browser.", "err");
    }
  });

  document.getElementById("monitor-btn").addEventListener("click", () => {
    sendToAegisMonitor();
  });

  const tabs = await api.tabs.query({ active: true, currentWindow: true });
  const tab = tabs && tabs[0];
  state.activeTab = tab || null;

  let parsed = null;
  if (tab && tab.url && /^https?:\/\//i.test(tab.url)) {
    try {
      const candidate = new URL(tab.url);
      if (
        (candidate.protocol === "http:" || candidate.protocol === "https:") &&
        candidate.hostname &&
        candidate.origin !== "null"
      ) {
        parsed = candidate;
      }
    } catch (_) {
      parsed = null;
    }
  }

  if (!parsed) {
    document.getElementById("inspection-view").classList.add("hidden");
    document.getElementById("unsupported-state").classList.remove("hidden");
    return;
  }

  state.originUrl = parsed.origin;
  state.hostname = parsed.hostname;

  const response = await api.runtime.sendMessage({
    type: "GET_TAB_POSTURE",
    tabId: tab.id,
    url: tab.url,
  });

  if (response && response.ok && response.report) {
    renderReport(response.report);
    const tabBtns = document.querySelectorAll(".tab");
    if (response.report.headersCaptured) {
      tabBtns[0].textContent = `Headers (${response.report.headers.missing.length} miss)`;
    }
    tabBtns[1].textContent = `Cookies (${response.report.cookies.total})`;
  } else {
    showFeedback("Unable to read passive posture data for this tab.", "err");
  }
}

document.addEventListener("DOMContentLoaded", initPopup);
