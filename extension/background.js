/**
 * Aegis Monitor Companion — Background Worker / Event Page (v1.1.0)
 * Passively caches main_frame response headers per tab in memory (100% local).
 */
"use strict";

if (typeof globalThis.AegisAnalyzer === "undefined" && typeof importScripts === "function") {
  importScripts("analyzer.js");
}

const api = globalThis.browser ?? globalThis.chrome;
const tabHeaderCache = new Map();

const BADGE_STYLES = {
  INFO: { text: "OK", color: "#10b981" },
  LOW: { text: "LOW", color: "#3b82f6" },
  MEDIUM: { text: "MED", color: "#d97706" },
  HIGH: { text: "HIGH", color: "#ea580c" },
  CRITICAL: { text: "CRIT", color: "#dc2626" },
  "N/A": { text: "", color: "#52525b" },
};

function updateTabBadge(tabId, overallRisk) {
  if (typeof tabId !== "number" || tabId < 0 || !api.action) {
    return;
  }
  const badge = BADGE_STYLES[overallRisk] || BADGE_STYLES["N/A"];
  try {
    Promise.resolve(api.action.setBadgeText({ tabId, text: badge.text })).catch(() => {});
    Promise.resolve(api.action.setBadgeBackgroundColor({ tabId, color: badge.color })).catch(() => {});
  } catch (_) {
    // Tab may have closed before badge update completed
  }
}

api.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId < 0 || details.type !== "main_frame") {
      return;
    }
    const headers = Array.isArray(details.responseHeaders)
      ? details.responseHeaders.map((h) => ({ name: h.name || "", value: h.value || "" }))
      : [];

    let origin = "";
    try {
      origin = new URL(details.url).origin;
    } catch (_) {
      origin = details.url;
    }

    tabHeaderCache.set(details.tabId, {
      url: details.url,
      origin,
      statusCode: details.statusCode,
      headers,
      capturedAt: Date.now(),
    });

    const initialReport = globalThis.AegisAnalyzer.analyzeSecurityPosture({
      url: details.url,
      statusCode: details.statusCode,
      headers,
      cookies: [],
      headersCaptured: true,
    });
    updateTabBadge(details.tabId, initialReport.overallRisk);
  },
  { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] },
  ["responseHeaders"]
);

api.tabs.onRemoved.addListener((tabId) => {
  tabHeaderCache.delete(tabId);
});

async function getCookiesForUrl(url) {
  if (!api.cookies || !url || !/^https?:\/\//i.test(url)) {
    return [];
  }
  try {
    const list = await api.cookies.getAll({ url });
    return Array.isArray(list) ? list : [];
  } catch (_) {
    return [];
  }
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || message.type !== "GET_TAB_POSTURE") {
    return false;
  }
  if (sender && sender.id && api.runtime && api.runtime.id && sender.id !== api.runtime.id) {
    return false;
  }

  (async () => {
    const tabId = message.tabId;
    if (typeof tabId !== "number" || !Number.isInteger(tabId) || tabId < 0) {
      sendResponse({ ok: false, error: "Invalid tab identifier." });
      return;
    }
    const currentUrl = String(message.url || "");
    const cached = tabHeaderCache.get(tabId);

    let currentOrigin = "";
    try {
      currentOrigin = new URL(currentUrl).origin;
    } catch (_) {
      currentOrigin = "";
    }

    const cacheMatchesOrigin =
      Boolean(cached) && Boolean(currentOrigin) && cached.origin === currentOrigin;

    const cookies = await getCookiesForUrl(currentUrl);
    const report = globalThis.AegisAnalyzer.analyzeSecurityPosture({
      url: currentUrl,
      statusCode: cacheMatchesOrigin ? cached.statusCode : null,
      headers: cacheMatchesOrigin ? cached.headers : null,
      cookies,
      headersCaptured: cacheMatchesOrigin,
    });

    if (cacheMatchesOrigin) {
      updateTabBadge(tabId, report.overallRisk);
    }

    sendResponse({ ok: true, report });
  })().catch((err) => {
    sendResponse({ ok: false, error: String(err && err.message ? err.message : err) });
  });

  return true;
});
