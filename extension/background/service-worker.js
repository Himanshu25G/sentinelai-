/**
 * SentinelAI Manifest V3 Background Service Worker.
 *
 * Implements Section 3.1, 3.3, and 5.2:
 * - Listeners registered synchronously at startup.
 * - Top-level HTTP/HTTPS navigation detection only.
 * - Duplicate-navigation suppression and tab-URL verification before redirecting.
 * - Two-stage protection: first-time post-verdict redirect + subsequent-visit dynamic DNR rule.
 * - Explicit temporary Continue Anyway override with priority-2 DNR allow rule & TTL cleanup.
 */

import { analyzeUrl } from "../scripts/api.js";
import {
  addTemporaryOverride,
  appendLocalHistory,
  clearTabScanState,
  getCachedVerdict,
  getDynamicRuleRegistry,
  getPreferences,
  getTabScanState,
  hasTemporaryOverride,
  saveDynamicRuleRegistry,
  savePreferences,
  setCachedVerdict,
  setTabScanState,
} from "../scripts/storage.js";
import { extractDomain, isLocalOrBackendUrl, isSupportedHttpUrl, sanitizeUrl } from "../scripts/url-utils.js";

const CLEANUP_ALARM_NAME = "sentinelai_rule_cleanup";
const DYNAMIC_BLOCK_RULE_BASE = 1000;
const TEMP_ALLOW_RULE_BASE = 2000;
const MAX_DYNAMIC_RULES = 50;

const inFlightNavigations = new Map();
const inFlightHovers = new Map();
const recentTabScans = new Map();

function setBadgeForStatus(tabId, status) {
  if (typeof tabId !== "number" || tabId < 0) return;
  const config = {
    SAFE: { text: "OK", color: "#16a34a" },
    SUSPICIOUS: { text: "!", color: "#d97706" },
    UNSAFE: { text: "!!", color: "#dc2626" },
    INCONCLUSIVE: { text: "?", color: "#64748b" },
    UNAVAILABLE: { text: "OFF", color: "#475569" },
    PAUSED: { text: "||", color: "#64748b" },
  }[status] || { text: "", color: "#1d4ed8" };

  chrome.action.setBadgeText({ tabId, text: config.text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color: config.color }).catch(() => {});
  if (typeof chrome.action.setBadgeTextColor === "function") {
    chrome.action.setBadgeTextColor({ tabId, color: "#ffffff" }).catch(() => {});
  }
}

async function addDynamicUnsafeRule(rawUrl, scanId) {
  const sanitized = sanitizeUrl(rawUrl);
  if (!sanitized) return;

  const registry = await getDynamicRuleRegistry();
  const existing = registry.find((r) => r.type === "block" && r.url === sanitized);
  if (existing) return;

  const usedIds = new Set(registry.map((r) => r.id));
  let ruleId = DYNAMIC_BLOCK_RULE_BASE;
  while (usedIds.has(ruleId) && ruleId < DYNAMIC_BLOCK_RULE_BASE + MAX_DYNAMIC_RULES) {
    ruleId += 1;
  }
  if (ruleId >= DYNAMIC_BLOCK_RULE_BASE + MAX_DYNAMIC_RULES) {
    // Evict oldest block rule to respect rule cap
    const oldest = registry.shift();
    if (oldest) {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [oldest.id] });
      ruleId = oldest.id;
    }
  }

  const warningPath = `/warning/warning.html?url=${encodeURIComponent(sanitized)}&scan_id=${encodeURIComponent(
    scanId || ""
  )}&source=dnr_rule`;

  const dnrRule = {
    id: ruleId,
    priority: 1,
    action: {
      type: "redirect",
      redirect: { extensionPath: warningPath },
    },
    condition: {
      urlFilter: sanitized,
      resourceTypes: ["main_frame"],
    },
  };

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [ruleId],
    addRules: [dnrRule],
  });

  registry.push({
    id: ruleId,
    type: "block",
    url: sanitized,
    domain: extractDomain(sanitized),
    expiresAt: Date.now() + 24 * 60 * 60 * 1000,
  });
  await saveDynamicRuleRegistry(registry);
}

async function addTemporaryAllowDnrRule(rawUrl, ttlMinutes = 15) {
  const domain = extractDomain(rawUrl);
  const sanitized = sanitizeUrl(rawUrl);
  if (!domain && !sanitized) return;

  const registry = await getDynamicRuleRegistry();
  // Remove any matching dynamic block rules for this URL/domain first
  const matchingBlocks = registry.filter(
    (r) => r.type === "block" && (r.url === sanitized || (domain && r.domain === domain))
  );
  const removeIds = matchingBlocks.map((r) => r.id);

  let allowId = TEMP_ALLOW_RULE_BASE;
  const usedIds = new Set(registry.map((r) => r.id));
  while (usedIds.has(allowId) && allowId < TEMP_ALLOW_RULE_BASE + 50) {
    allowId += 1;
  }

  const allowRule = {
    id: allowId,
    priority: 2, // Overrides static/dynamic priority-1 redirect rules temporarily
    action: { type: "allow" },
    condition: {
      urlFilter: domain ? `||${domain}^` : sanitized,
      resourceTypes: ["main_frame"],
    },
  };

  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: [...removeIds, allowId],
    addRules: [allowRule],
  });

  const nextRegistry = registry.filter((r) => !removeIds.includes(r.id) && r.id !== allowId);
  nextRegistry.push({
    id: allowId,
    type: "allow",
    url: sanitized,
    domain,
    expiresAt: Date.now() + ttlMinutes * 60 * 1000,
  });
  await saveDynamicRuleRegistry(nextRegistry);
}

async function cleanupExpiredDynamicRules() {
  const registry = await getDynamicRuleRegistry();
  const now = Date.now();
  const expiredIds = registry.filter((r) => r.expiresAt <= now).map((r) => r.id);
  if (expiredIds.length > 0) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: expiredIds });
    await saveDynamicRuleRegistry(registry.filter((r) => r.expiresAt > now));
  }
}

async function redirectTabToWarning(tabId, targetUrl, scanResult) {
  try {
    const tab = await chrome.tabs.get(tabId);
    // Guard: avoid redirecting if tab navigated elsewhere during async analysis
    if (!tab || !tab.url || sanitizeUrl(tab.url) !== sanitizeUrl(targetUrl)) {
      return;
    }
    const warningUrl = chrome.runtime.getURL(
      `warning/warning.html?url=${encodeURIComponent(targetUrl)}&scan_id=${encodeURIComponent(
        scanResult.scan_id || ""
      )}&verdict=${encodeURIComponent(scanResult.verdict || "UNSAFE")}&source=post_verdict`
    );
    await chrome.tabs.update(tabId, { url: warningUrl });
  } catch {
    // Tab may have been closed
  }
}

async function clearAllDynamicRules() {
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const ids = existing.map((r) => r.id);
    if (ids.length > 0) {
      await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
    }
    await saveDynamicRuleRegistry([]);
  } catch {
    // ignore
  }
}

async function processNavigation(tabId, url, isManual = false) {
  if (!isSupportedHttpUrl(url)) return null;

  const prefs = await getPreferences();
  if (!isManual && isLocalOrBackendUrl(url, prefs.backendUrl)) {
    return null;
  }
  if (!isManual && (prefs.protectionPaused || !prefs.automaticAnalysis)) {
    setBadgeForStatus(tabId, prefs.protectionPaused ? "PAUSED" : "DEFAULT");
    return null;
  }

  const sanitized = sanitizeUrl(url);
  if (!isManual && (await hasTemporaryOverride(url))) {
    await setTabScanState(tabId, {
      url,
      sanitized_url: sanitized,
      status: "override_active",
      verdict: "INCONCLUSIVE",
      reasons: ["Temporary 'Continue Anyway' exception active for this site."],
    });
    setBadgeForStatus(tabId, "INCONCLUSIVE");
    return null;
  }

  // Duplicate navigation suppression for automatic scans
  const navKey = `${tabId}:${sanitized}`;
  if (!isManual && inFlightNavigations.has(navKey)) {
    return inFlightNavigations.get(navKey);
  }
  const lastAt = recentTabScans.get(navKey);
  if (!isManual && lastAt && Date.now() - lastAt < 4000) {
    return getTabScanState(tabId);
  }
  if (!isManual) {
    recentTabScans.set(navKey, Date.now());
  }

  const runPromise = (async () => {
    try {
      let result = !isManual ? await getCachedVerdict(url) : null;
      let fromCache = Boolean(result);

      if (!result) {
        const apiResp = await analyzeUrl(url, {
          source: isManual ? "chrome_extension_manual" : "chrome_extension_auto",
          saveHistory: prefs.scanHistoryEnabled,
        });

        if (!apiResp.ok) {
          const failureState = {
            status: "backend_unavailable",
            url,
            sanitized_url: sanitized,
            domain: extractDomain(url),
            verdict: null,
            error_message: apiResp.message,
            reasons: ["Analysis unavailable: SentinelAI backend could not be reached. Do not assume site is safe."],
            analyzed_at: new Date().toISOString(),
          };
          await setTabScanState(tabId, failureState);
          setBadgeForStatus(tabId, "UNAVAILABLE");
          return failureState;
        }

        result = apiResp.data;
        await setCachedVerdict(url, result, 15);
      }

      const tabState = {
        status: "analyzed",
        from_cache: fromCache,
        url,
        ...result,
      };
      await setTabScanState(tabId, tabState);
      if (prefs.scanHistoryEnabled) {
        await appendLocalHistory(result);
      }

      setBadgeForStatus(tabId, result.verdict);

      // Only block/redirect when the user has explicitly enabled interstitial blocking
      if (result.verdict === "UNSAFE" && prefs.interstitialEnabled) {
        await addDynamicUnsafeRule(url, result.scan_id);
        if (!isManual && prefs.warningsEnabled && !(await hasTemporaryOverride(url))) {
          await redirectTabToWarning(tabId, url, result);
        }
      }

      return tabState;
    } finally {
      inFlightNavigations.delete(navKey);
    }
  })();

  if (!isManual) {
    inFlightNavigations.set(navKey, runPromise);
  }
  return runPromise;
}

// --- Synchronous Top-Level Listener Registration (MV3 requirement) ---

async function ensureWorkingBackendPreference() {
  const prefs = await getPreferences();
  const updates = { interstitialEnabled: false };
  if (!prefs.backendUrl || prefs.backendUrl === "http://127.0.0.1:8000" || prefs.backendUrl === "http://localhost:8000") {
    updates.backendUrl = "http://127.0.0.1:8001";
  }
  await savePreferences(updates);
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(CLEANUP_ALARM_NAME, { periodInMinutes: 30 });
  ensureWorkingBackendPreference()
    .then(() => clearAllDynamicRules())
    .catch(() => {});
  chrome.declarativeNetRequest
    .updateEnabledRulesets({ disableRulesetIds: ["sentinelai_static_rules"] })
    .catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  ensureWorkingBackendPreference().catch(() => {});
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === CLEANUP_ALARM_NAME) {
    cleanupExpiredDynamicRules().catch(() => {});
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!isSupportedHttpUrl(details.url)) return;
  processNavigation(details.tabId, details.url, false).catch(() => {});
});

chrome.webNavigation.onHistoryStateUpdated.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!isSupportedHttpUrl(details.url)) return;
  processNavigation(details.tabId, details.url, false).catch(() => {});
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") return;
  if (!tab?.url || !isSupportedHttpUrl(tab.url)) return;
  processNavigation(tabId, tab.url, false).catch(() => {});
});

chrome.tabs.onRemoved.addListener((tabId) => {
  clearTabScanState(tabId).catch(() => {});
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  (async () => {
    try {
      if (!message || !message.type) {
        sendResponse({ ok: false, error: "Invalid message" });
        return;
      }

      if (message.type === "GET_TAB_STATE") {
        const state = await getTabScanState(message.tabId);
        sendResponse({ ok: true, state });
        return;
      }

      if (message.type === "ANALYZE_MANUAL_URL") {
        const state = await processNavigation(message.tabId ?? -1, message.url, true);
        sendResponse({ ok: Boolean(state), state });
        return;
      }

      if (message.type === "CHECK_LINK_HOVER") {
        const targetUrl = message.url;
        const prefs = await getPreferences();
        if (prefs.protectionPaused || !prefs.linkHoverPreview) {
          sendResponse({ ok: true, state: { disabled: true } });
          return;
        }
        if (!isSupportedHttpUrl(targetUrl) || isLocalOrBackendUrl(targetUrl, prefs.backendUrl)) {
          sendResponse({ ok: true, state: { disabled: true } });
          return;
        }
        const cached = await getCachedVerdict(targetUrl);
        if (cached) {
          sendResponse({ ok: true, state: { status: "analyzed", from_cache: true, language: prefs.language || "en", ...cached } });
          return;
        }
        let hoverPromise = inFlightHovers.get(targetUrl);
        if (!hoverPromise) {
          hoverPromise = analyzeUrl(targetUrl, {
            source: "chrome_extension_hover",
            saveHistory: false,
          }).finally(() => inFlightHovers.delete(targetUrl));
          inFlightHovers.set(targetUrl, hoverPromise);
        }
        const apiResp = await hoverPromise;
        if (!apiResp.ok) {
          sendResponse({
            ok: true,
            state: {
              status: "backend_unavailable",
              language: prefs.language || "en",
              domain: extractDomain(targetUrl),
              reasons: [`Analysis unavailable: ${apiResp.message || "backend offline."}`],
            },
          });
          return;
        }
        await setCachedVerdict(targetUrl, apiResp.data, 15);
        sendResponse({ ok: true, state: { status: "analyzed", from_cache: false, language: prefs.language || "en", ...apiResp.data } });
        return;
      }

      if (message.type === "CONTINUE_ANYWAY") {
        await addTemporaryOverride(message.url, 15);
        await addTemporaryAllowDnrRule(message.url, 15);
        sendResponse({ ok: true });
        return;
      }

      if (message.type === "REFRESH_BADGE") {
        setBadgeForStatus(message.tabId, message.verdict || "DEFAULT");
        sendResponse({ ok: true });
        return;
      }

      sendResponse({ ok: false, error: "Unknown message type" });
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || "Service worker error" });
    }
  })();
  return true; // keep message channel open for async sendResponse
});
