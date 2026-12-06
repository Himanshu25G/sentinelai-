import { getFullAnalysis, submitFeedback } from "../scripts/api.js";
import { applyTranslations } from "../scripts/i18n.js";
import { getPreferences } from "../scripts/storage.js";
import { isSupportedHttpUrl } from "../scripts/url-utils.js";

const targetUrlEl = document.getElementById("targetUrl");
const verdictTextEl = document.getElementById("verdictText");
const sourceTextEl = document.getElementById("sourceText");
const reasonsListEl = document.getElementById("reasonsList");
const goBackBtn = document.getElementById("goBackBtn");
const continueBtn = document.getElementById("continueBtn");

const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("url") || document.referrer || "";
const scanId = params.get("scan_id") || "";
const verdict = params.get("verdict") || "UNSAFE";
const source = params.get("source") || "post_verdict";

const SOURCE_LABELS = {
  post_verdict: "First-Time Post-Verdict Redirect",
  dnr_rule: "Declarative Net Request (Pre-Navigation Rule)",
  static_rule: "Known Threat List Rule (Static DNR)",
};

async function init() {
  const prefs = await getPreferences();
  applyTranslations(prefs.language || "en");
  targetUrlEl.textContent = targetUrl || "Blocked known-unsafe destination";
  verdictTextEl.textContent = verdict;
  sourceTextEl.textContent = SOURCE_LABELS[source] || source;

  let reasons = [];
  if (scanId) {
    const resp = await getFullAnalysis(scanId, {
      includeExplanation: false,
      includeDomainIntel: false,
      includeThreatDetails: true,
    });
    if (resp.ok && resp.data?.reasons?.length) {
      reasons = resp.data.reasons;
    }
  }

  if (!reasons.length) {
    reasons = [
      source === "static_rule"
        ? "Matched a known unsafe test/threat URL pattern in SentinelAI static DNR rules."
        : "Flagged as UNSAFE by SentinelAI ML and threat-intelligence risk assessment.",
    ];
  }

  reasonsListEl.innerHTML = "";
  for (const r of reasons) {
    const li = document.createElement("li");
    li.textContent = r;
    reasonsListEl.appendChild(li);
  }
}

goBackBtn.addEventListener("click", () => {
  if (window.history.length > 1) {
    window.history.back();
  } else {
    window.location.href = "about:blank";
  }
});

continueBtn.addEventListener("click", async () => {
  if (!isSupportedHttpUrl(targetUrl)) {
    window.history.back();
    return;
  }
  continueBtn.disabled = true;
  continueBtn.textContent = "Applying temporary exception...";

  await chrome.runtime.sendMessage({
    type: "CONTINUE_ANYWAY",
    url: targetUrl,
  });

  if (scanId) {
    submitFeedback(scanId, "FALSE_POSITIVE", "User clicked explicit Continue Anyway override").catch(() => {});
  }

  window.location.replace(targetUrl);
});

init();
