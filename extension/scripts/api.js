/**
 * SentinelAI Backend API Client Wrapper.
 * Handles timeouts, bearer auth headers, and structured backend_unavailable errors
 * (never returning SAFE when the backend cannot be reached).
 */

import { getPreferences, savePreferences } from "./storage.js";

const DEFAULT_TIMEOUT_MS = 5000;

async function fetchWithTimeout(url, options, headers, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      ...options,
      headers,
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const errBody = await resp.json();
        detail = errBody.detail || detail;
      } catch {
        // ignore JSON parse errors
      }
      return { ok: false, errorType: "http_error", status: resp.status, message: detail };
    }

    const data = await resp.json();
    return { ok: true, data };
  } catch (err) {
    clearTimeout(timer);
    return {
      ok: false,
      errorType: "backend_unavailable",
      message: err?.name === "AbortError" ? "Backend request timed out" : "Backend service unavailable",
    };
  }
}

function getAlternateLocalBase(baseUrl) {
  if (baseUrl === "http://127.0.0.1:8000" || baseUrl === "http://localhost:8000") {
    return "http://127.0.0.1:8001";
  }
  if (baseUrl === "http://127.0.0.1:8001" || baseUrl === "http://localhost:8001") {
    return "http://127.0.0.1:8000";
  }
  return null;
}

async function requestJson(path, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const prefs = await getPreferences();
  const baseUrl = (prefs.backendUrl || "http://127.0.0.1:8001").replace(/\/+$/, "");

  const headers = {
    "Content-Type": "application/json",
    ...(options.headers || {}),
  };
  if (prefs.authToken) {
    headers.Authorization = `Bearer ${prefs.authToken}`;
  }

  const primary = await fetchWithTimeout(`${baseUrl}/api/v1${path}`, options, headers, timeoutMs);
  if (primary.ok || primary.errorType !== "backend_unavailable") {
    return primary;
  }

  const altBase = getAlternateLocalBase(baseUrl);
  if (altBase) {
    const fallback = await fetchWithTimeout(`${altBase}/api/v1${path}`, options, headers, 2500);
    if (fallback.ok) {
      savePreferences({ backendUrl: altBase }).catch(() => {});
      return fallback;
    }
  }
  return primary;
}

export async function checkBackendHealth() {
  return requestJson("/health", { method: "GET" }, 3000);
}

export async function analyzeUrl(url, options = {}) {
  const prefs = await getPreferences();
  return requestJson("/analyze", {
    method: "POST",
    body: JSON.stringify({
      url,
      source: options.source || "chrome_extension",
      include_explanation: Boolean(options.includeExplanation),
      include_domain_intel: Boolean(options.includeDomainIntel),
      include_threat_details: Boolean(options.includeThreatDetails),
      save_history: Boolean(options.saveHistory ?? prefs.scanHistoryEnabled),
    }),
  });
}

export async function getFullAnalysis(scanId, options = {}) {
  const params = new URLSearchParams({
    include_explanation: String(options.includeExplanation ?? true),
    include_domain_intel: String(options.includeDomainIntel ?? true),
    include_threat_details: String(options.includeThreatDetails ?? true),
  });
  return requestJson(`/analyze/${encodeURIComponent(scanId)}?${params.toString()}`, { method: "GET" }, 9000);
}

export async function getReportUrl(scanId, download = false) {
  const prefs = await getPreferences();
  const baseUrl = (prefs.backendUrl || "http://127.0.0.1:8001").replace(/\/+$/, "");
  const suffix = download ? "?download=true" : "";
  return `${baseUrl}/api/v1/analyze/${encodeURIComponent(scanId)}/report${suffix}`;
}

export async function getReportDownloadUrl(scanId) {
  return getReportUrl(scanId, true);
}

export async function submitFeedback(scanId, reportedVerdict, comments = "") {
  return requestJson("/feedback", {
    method: "POST",
    body: JSON.stringify({
      scan_id: scanId,
      reported_verdict: reportedVerdict,
      comments,
    }),
  });
}

export async function loginAccount(email, password) {
  return requestJson("/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
}

export async function registerAccount(name, email, password) {
  return requestJson("/auth/register", {
    method: "POST",
    body: JSON.stringify({ name, email, password }),
  });
}

export async function syncRemotePreferences(prefsPayload) {
  return requestJson("/preferences", {
    method: "PUT",
    body: JSON.stringify(prefsPayload),
  });
}

export async function fetchRemoteHistory(search = "", verdict = "") {
  const params = new URLSearchParams();
  if (search) params.set("search", search);
  if (verdict) params.set("verdict", verdict);
  const qs = params.toString() ? `?${params.toString()}` : "";
  return requestJson(`/history${qs}`, { method: "GET" });
}

export async function deleteRemoteHistoryItem(scanId) {
  return requestJson(`/history/${encodeURIComponent(scanId)}`, { method: "DELETE" });
}

export async function clearRemoteHistory() {
  return requestJson("/history", { method: "DELETE" });
}
