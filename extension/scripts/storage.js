/**
 * SentinelAI Storage & State Management (chrome.storage wrapper).
 * Survives MV3 service worker suspension; keeps Scan History OFF by default.
 */

import { buildCacheKey, extractDomain, sanitizeUrl } from "./url-utils.js";

export const DEFAULT_PREFERENCES = {
  backendUrl: "http://127.0.0.1:8001",
  language: "en",
  automaticAnalysis: true,
  protectionPaused: false,
  warningsEnabled: true,
  linkHoverPreview: true,
  interstitialEnabled: false, // Warn in badge/popup by default; do not block/redirect tabs unless opted in
  explainableAiOnDemand: true,
  domainIntelligenceOnDemand: true,
  scanHistoryEnabled: false, // Privacy rule: OFF by default
  retentionDays: 30,
  authToken: null,
  userEmail: null,
};

const STORAGE_KEYS = {
  PREFS: "sentinelai_preferences",
  CACHE: "sentinelai_verdict_cache",
  OVERRIDES: "sentinelai_temp_overrides",
  TAB_STATE: "sentinelai_tab_state",
  HISTORY: "sentinelai_local_history",
  DNR_REGISTRY: "sentinelai_dnr_rules",
};

const MAX_CACHE_ENTRIES = 200;
const MAX_DNR_RULES = 50;

function getSessionArea() {
  return chrome.storage.session || chrome.storage.local;
}

export async function getPreferences() {
  const res = await chrome.storage.local.get(STORAGE_KEYS.PREFS);
  return { ...DEFAULT_PREFERENCES, ...(res[STORAGE_KEYS.PREFS] || {}) };
}

export async function savePreferences(updates) {
  const current = await getPreferences();
  const merged = { ...current, ...updates };
  await chrome.storage.local.set({ [STORAGE_KEYS.PREFS]: merged });
  return merged;
}

export async function getCachedVerdict(rawUrl) {
  const key = buildCacheKey(rawUrl);
  const res = await chrome.storage.local.get(STORAGE_KEYS.CACHE);
  const cache = res[STORAGE_KEYS.CACHE] || {};
  const entry = cache[key];
  if (!entry) return null;
  if (Date.now() > entry.expiresAt) {
    delete cache[key];
    await chrome.storage.local.set({ [STORAGE_KEYS.CACHE]: cache });
    return null;
  }
  return entry.result;
}

export async function setCachedVerdict(rawUrl, result, ttlMinutes = 15) {
  const key = buildCacheKey(rawUrl);
  const res = await chrome.storage.local.get(STORAGE_KEYS.CACHE);
  const cache = res[STORAGE_KEYS.CACHE] || {};
  const now = Date.now();

  // Prune expired or oldest entries
  const entries = Object.entries(cache).filter(([, val]) => val && val.expiresAt > now);
  if (entries.length >= MAX_CACHE_ENTRIES) {
    entries.sort((a, b) => a[1].expiresAt - b[1].expiresAt);
    entries.splice(0, entries.length - MAX_CACHE_ENTRIES + 1);
  }
  const pruned = Object.fromEntries(entries);
  pruned[key] = {
    result,
    expiresAt: now + ttlMinutes * 60 * 1000,
  };
  await chrome.storage.local.set({ [STORAGE_KEYS.CACHE]: pruned });
}

export async function clearVerdictCache() {
  await chrome.storage.local.remove(STORAGE_KEYS.CACHE);
}

export async function setTabScanState(tabId, state) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const area = getSessionArea();
  const res = await area.get(STORAGE_KEYS.TAB_STATE);
  const all = res[STORAGE_KEYS.TAB_STATE] || {};
  all[String(tabId)] = { ...state, updatedAt: Date.now() };
  await area.set({ [STORAGE_KEYS.TAB_STATE]: all });
}

export async function getTabScanState(tabId) {
  if (typeof tabId !== "number" || tabId < 0) return null;
  const area = getSessionArea();
  const res = await area.get(STORAGE_KEYS.TAB_STATE);
  const all = res[STORAGE_KEYS.TAB_STATE] || {};
  return all[String(tabId)] || null;
}

export async function clearTabScanState(tabId) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const area = getSessionArea();
  const res = await area.get(STORAGE_KEYS.TAB_STATE);
  const all = res[STORAGE_KEYS.TAB_STATE] || {};
  delete all[String(tabId)];
  await area.set({ [STORAGE_KEYS.TAB_STATE]: all });
}

export async function addTemporaryOverride(rawUrl, ttlMinutes = 15) {
  const domain = extractDomain(rawUrl);
  const sanitized = sanitizeUrl(rawUrl);
  const res = await chrome.storage.local.get(STORAGE_KEYS.OVERRIDES);
  const overrides = res[STORAGE_KEYS.OVERRIDES] || {};
  const expiresAt = Date.now() + ttlMinutes * 60 * 1000;
  if (domain) overrides[domain] = expiresAt;
  if (sanitized) overrides[sanitized] = expiresAt;
  await chrome.storage.local.set({ [STORAGE_KEYS.OVERRIDES]: overrides });
}

export async function hasTemporaryOverride(rawUrl) {
  const domain = extractDomain(rawUrl);
  const sanitized = sanitizeUrl(rawUrl);
  const res = await chrome.storage.local.get(STORAGE_KEYS.OVERRIDES);
  const overrides = res[STORAGE_KEYS.OVERRIDES] || {};
  const now = Date.now();
  let changed = false;
  for (const [k, exp] of Object.entries(overrides)) {
    if (exp <= now) {
      delete overrides[k];
      changed = true;
    }
  }
  if (changed) {
    await chrome.storage.local.set({ [STORAGE_KEYS.OVERRIDES]: overrides });
  }
  return Boolean((domain && overrides[domain] > now) || (sanitized && overrides[sanitized] > now));
}

export async function getLocalHistory(search = "", verdict = "") {
  const prefs = await getPreferences();
  if (!prefs.scanHistoryEnabled) return [];
  const res = await chrome.storage.local.get(STORAGE_KEYS.HISTORY);
  let items = res[STORAGE_KEYS.HISTORY] || [];
  const cutoff = Date.now() - prefs.retentionDays * 24 * 60 * 60 * 1000;
  items = items.filter((it) => new Date(it.analyzed_at).getTime() >= cutoff);
  if (verdict) {
    items = items.filter((it) => it.verdict === verdict);
  }
  if (search) {
    const q = search.toLowerCase();
    items = items.filter(
      (it) =>
        (it.domain || "").toLowerCase().includes(q) ||
        (it.sanitized_url || "").toLowerCase().includes(q)
    );
  }
  return items;
}

export async function appendLocalHistory(scanResult) {
  const prefs = await getPreferences();
  if (!prefs.scanHistoryEnabled) return;
  const res = await chrome.storage.local.get(STORAGE_KEYS.HISTORY);
  const items = res[STORAGE_KEYS.HISTORY] || [];
  const existing = items.find(
    (it) => it.sanitized_url === scanResult.sanitized_url || it.scan_id === scanResult.scan_id
  );
  const visitCount = (existing?.visit_count || 0) + 1;
  const filtered = items.filter(
    (it) => it.scan_id !== scanResult.scan_id && it.sanitized_url !== scanResult.sanitized_url
  );
  filtered.unshift({
    scan_id: scanResult.scan_id,
    sanitized_url: scanResult.sanitized_url,
    domain: scanResult.domain,
    verdict: scanResult.verdict,
    risk_score: scanResult.risk_score,
    model_confidence: scanResult.model_confidence,
    reasons: scanResult.reasons || [],
    visit_count: visitCount,
    analyzed_at: new Date().toISOString(),
  });
  await chrome.storage.local.set({ [STORAGE_KEYS.HISTORY]: filtered.slice(0, 250) });
}

export async function deleteLocalHistoryItem(scanId) {
  const res = await chrome.storage.local.get(STORAGE_KEYS.HISTORY);
  const items = res[STORAGE_KEYS.HISTORY] || [];
  const next = items.filter((it) => it.scan_id !== scanId);
  await chrome.storage.local.set({ [STORAGE_KEYS.HISTORY]: next });
}

export async function clearLocalHistory() {
  await chrome.storage.local.remove(STORAGE_KEYS.HISTORY);
}

export async function getDynamicRuleRegistry() {
  const res = await chrome.storage.local.get(STORAGE_KEYS.DNR_REGISTRY);
  return res[STORAGE_KEYS.DNR_REGISTRY] || [];
}

export async function saveDynamicRuleRegistry(rules) {
  await chrome.storage.local.set({
    [STORAGE_KEYS.DNR_REGISTRY]: rules.slice(0, MAX_DNR_RULES),
  });
}
