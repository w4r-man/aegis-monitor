/**
 * Aegis Monitor Companion — Deterministic Passive Security Analyzer (v1.1.0)
 * Pure JavaScript scoring engine with zero external dependencies.
 */
(function (root) {
  "use strict";

  const CORE_SECURITY_HEADERS = [
    {
      name: "Content-Security-Policy",
      key: "content-security-policy",
      tier: "critical",
      points: 10,
      purpose: "Mitigates XSS and unauthorized script/frame injection",
    },
    {
      name: "Strict-Transport-Security",
      key: "strict-transport-security",
      tier: "critical",
      points: 10,
      purpose: "Enforces HTTPS transport and prevents SSL stripping",
    },
    {
      name: "X-Frame-Options",
      key: "x-frame-options",
      tier: "standard",
      points: 5,
      purpose: "Prevents clickjacking via third-party iframe embedding",
    },
    {
      name: "X-Content-Type-Options",
      key: "x-content-type-options",
      tier: "standard",
      points: 5,
      purpose: "Disables browser MIME-type sniffing (nosniff)",
    },
    {
      name: "Referrer-Policy",
      key: "referrer-policy",
      tier: "standard",
      points: 5,
      purpose: "Restricts cross-origin Referer URL leakage",
    },
    {
      name: "Permissions-Policy",
      key: "permissions-policy",
      tier: "standard",
      points: 5,
      purpose: "Restricts sensitive browser APIs (camera, mic, geolocation)",
    },
  ];

  const INFO_DISCLOSURE_HEADERS = [
    { name: "Server", key: "server" },
    { name: "X-Powered-By", key: "x-powered-by" },
    { name: "X-AspNet-Version", key: "x-aspnet-version" },
    { name: "X-Generator", key: "x-generator" },
  ];

  function normalizeHeaderMap(rawHeaders) {
    const map = Object.create(null);
    if (!rawHeaders) {
      return map;
    }
    if (Array.isArray(rawHeaders)) {
      for (const item of rawHeaders) {
        if (item && typeof item.name === "string") {
          const k = item.name.trim().toLowerCase();
          if (k) {
            map[k] = typeof item.value === "string" ? item.value.trim() : "";
          }
        }
      }
      return map;
    }
    if (typeof rawHeaders === "object") {
      for (const [k, v] of Object.entries(rawHeaders)) {
        const key = String(k).trim().toLowerCase();
        if (key) {
          map[key] = v == null ? "" : String(v).trim();
        }
      }
    }
    return map;
  }

  function mapRiskScoreToLevel(score) {
    if (score == null || Number.isNaN(Number(score))) {
      return "N/A";
    }
    const n = Number(score);
    if (n <= 0) {
      return "INFO";
    }
    if (n <= 24) {
      return "LOW";
    }
    if (n <= 49) {
      return "MEDIUM";
    }
    if (n <= 74) {
      return "HIGH";
    }
    return "CRITICAL";
  }

  function evaluateHeaders(headerMap) {
    const present = [];
    const missing = [];
    let riskPoints = 0;

    for (const spec of CORE_SECURITY_HEADERS) {
      if (Object.prototype.hasOwnProperty.call(headerMap, spec.key) && headerMap[spec.key] !== "") {
        present.push({
          name: spec.name,
          value: headerMap[spec.key],
          tier: spec.tier,
        });
      } else {
        missing.push({
          name: spec.name,
          tier: spec.tier,
          points: spec.points,
          purpose: spec.purpose,
        });
        riskPoints += spec.points;
      }
    }

    return {
      present,
      missing,
      riskPoints,
    };
  }

  function evaluateCors(headerMap) {
    const allowOrigin = headerMap["access-control-allow-origin"] || "";
    const allowCredsRaw = (headerMap["access-control-allow-credentials"] || "").toLowerCase();
    const allowCredentials = allowCredsRaw === "true";

    if (!allowOrigin) {
      return {
        allowOrigin: null,
        allowCredentials,
        severity: "None",
        riskPoints: 0,
        summary: "No cross-origin policy exposed on document response",
      };
    }

    if (allowOrigin === "*" && allowCredentials) {
      return {
        allowOrigin,
        allowCredentials,
        severity: "High",
        riskPoints: 30,
        summary: "Wildcard (*) Access-Control-Allow-Origin combined with Allow-Credentials: true",
      };
    }

    if (allowOrigin !== "*" && allowCredentials) {
      return {
        allowOrigin,
        allowCredentials,
        severity: "High",
        riskPoints: 30,
        summary: `Explicit/reflected Origin (${allowOrigin}) combined with Allow-Credentials: true`,
      };
    }

    if (allowOrigin === "*") {
      return {
        allowOrigin,
        allowCredentials: false,
        severity: "Info",
        riskPoints: 0,
        summary: "Public wildcard (*) Access-Control-Allow-Origin without credentials",
      };
    }

    return {
      allowOrigin,
      allowCredentials: false,
      severity: "Low",
      riskPoints: 0,
      summary: `Restricted Access-Control-Allow-Origin: ${allowOrigin}`,
    };
  }

  function evaluateInfoDisclosure(headerMap) {
    const disclosed = [];
    for (const item of INFO_DISCLOSURE_HEADERS) {
      if (Object.prototype.hasOwnProperty.call(headerMap, item.key) && headerMap[item.key] !== "") {
        disclosed.push({
          name: item.name,
          value: headerMap[item.key],
        });
      }
    }
    return disclosed;
  }

  function normalizeSameSite(rawSameSite) {
    const val = String(rawSameSite || "").toLowerCase();
    if (val === "no_restriction" || val === "none") {
      return "None";
    }
    if (val === "strict") {
      return "Strict";
    }
    if (val === "lax") {
      return "Lax";
    }
    return "Unspecified";
  }

  function evaluateCookies(cookiesList, targetUrl) {
    const cookies = Array.isArray(cookiesList) ? cookiesList : [];
    const isHttps = typeof targetUrl === "string" && targetUrl.toLowerCase().startsWith("https://");

    let missingSecureCount = 0;
    let missingHttpOnlyCount = 0;
    let insecureSameSiteNoneCount = 0;

    const items = cookies.map((cookie) => {
      const secure = Boolean(cookie && cookie.secure);
      const httpOnly = Boolean(cookie && (cookie.httpOnly || cookie.httponly));
      const sameSite = normalizeSameSite(cookie && (cookie.sameSite || cookie.samesite));
      const issues = [];

      if (isHttps && !secure) {
        issues.push("Missing Secure");
        missingSecureCount += 1;
      }
      if (!httpOnly) {
        issues.push("Missing HttpOnly");
        missingHttpOnlyCount += 1;
      }
      if (sameSite === "None" && !secure) {
        issues.push("SameSite=None without Secure");
        insecureSameSiteNoneCount += 1;
      }

      return {
        name: String((cookie && cookie.name) || "unnamed"),
        secure,
        httpOnly,
        sameSite,
        issues,
      };
    });

    // +5 risk per insecure cookie category triggered (capped at +15)
    let categoryCount = 0;
    if (missingSecureCount > 0) {
      categoryCount += 1;
    }
    if (missingHttpOnlyCount > 0) {
      categoryCount += 1;
    }
    if (insecureSameSiteNoneCount > 0) {
      categoryCount += 1;
    }
    const riskPoints = Math.min(15, categoryCount * 5);

    return {
      total: items.length,
      flaggedCount: items.filter((c) => c.issues.length > 0).length,
      missingSecureCount,
      missingHttpOnlyCount,
      insecureSameSiteNoneCount,
      riskPoints,
      items,
    };
  }

  function analyzeSecurityPosture(input) {
    const opts = input || {};
    const url = String(opts.url || "");
    const statusCode = opts.statusCode != null ? Number(opts.statusCode) : null;
    const headersCaptured = opts.headersCaptured !== false && opts.headers != null;

    const headerMap = normalizeHeaderMap(opts.headers);
    const headersReport = headersCaptured
      ? evaluateHeaders(headerMap)
      : { present: [], missing: [], riskPoints: 0 };
    const corsReport = headersCaptured
      ? evaluateCors(headerMap)
      : { allowOrigin: null, allowCredentials: false, severity: "Unknown", riskPoints: 0, summary: "Reload tab to inspect headers" };
    const infoDisclosure = headersCaptured ? evaluateInfoDisclosure(headerMap) : [];
    const cookiesReport = evaluateCookies(opts.cookies, url);

    if (!headersCaptured) {
      return {
        url,
        statusCode,
        headersCaptured: false,
        riskScore: null,
        overallRisk: "N/A",
        headers: headersReport,
        cors: corsReport,
        infoDisclosure,
        cookies: cookiesReport,
      };
    }

    const totalRaw =
      headersReport.riskPoints +
      corsReport.riskPoints +
      cookiesReport.riskPoints +
      (statusCode != null && statusCode >= 500 ? 40 : 0);

    const riskScore = Math.min(100, totalRaw);
    const overallRisk = mapRiskScoreToLevel(riskScore);

    return {
      url,
      statusCode,
      headersCaptured: true,
      riskScore,
      overallRisk,
      headers: headersReport,
      cors: corsReport,
      infoDisclosure,
      cookies: cookiesReport,
    };
  }

  function formatMarkdownSummary(report) {
    if (!report || !report.headersCaptured) {
      return "# Aegis Monitor Companion\nNo HTTP response headers captured yet. Reload the active tab and try again.";
    }
    const lines = [
      `# Aegis Monitor Passive Posture — ${report.url}`,
      `- **Overall Risk:** ${report.overallRisk} (${report.riskScore}/100)`,
      `- **HTTP Status:** ${report.statusCode != null ? report.statusCode : "N/A"}`,
      `- **Missing Headers (${report.headers.missing.length}/6):** ${
        report.headers.missing.length > 0
          ? report.headers.missing.map((h) => h.name).join(", ")
          : "None"
      }`,
      `- **CORS Posture:** [${report.cors.severity}] ${report.cors.summary}`,
      `- **Cookies Audited:** ${report.cookies.total} total (${report.cookies.flaggedCount} with flag warnings)`,
      `- **Server Disclosure:** ${
        report.infoDisclosure.length > 0
          ? report.infoDisclosure.map((d) => `${d.name}: ${d.value}`).join(", ")
          : "None"
      }`,
    ];
    return lines.join("\n");
  }

  const exported = {
    CORE_SECURITY_HEADERS,
    analyzeSecurityPosture,
    evaluateHeaders,
    evaluateCors,
    evaluateInfoDisclosure,
    evaluateCookies,
    mapRiskScoreToLevel,
    formatMarkdownSummary,
  };

  root.AegisAnalyzer = exported;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
