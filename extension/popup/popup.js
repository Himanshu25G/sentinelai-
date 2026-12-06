import { getFullAnalysis, getReportUrl, submitFeedback } from "../scripts/api.js";
import { applyTranslations, getTranslations } from "../scripts/i18n.js";
import { getPreferences, savePreferences } from "../scripts/storage.js";
import { isLocalOrBackendUrl, isSupportedHttpUrl, normalizeUserInputUrl } from "../scripts/url-utils.js";

const urlInput = document.getElementById("urlInput");
const scanBtn = document.getElementById("scanBtn");
const pauseBtn = document.getElementById("pauseBtn");
const optionsBtn = document.getElementById("optionsBtn");
const openOptionsLink = document.getElementById("openOptionsLink");
const statusHint = document.getElementById("statusHint");

const verdictCard = document.getElementById("verdictCard");
const verdictBadge = document.getElementById("verdictBadge");
const riskScoreVal = document.getElementById("riskScoreVal");
const confidenceVal = document.getElementById("confidenceVal");
const domainLabel = document.getElementById("domainLabel");
const reasonsList = document.getElementById("reasonsList");
const fullAnalysisBtn = document.getElementById("fullAnalysisBtn");
const viewPdfBtn = document.getElementById("viewPdfBtn");
const pdfReportBtn = document.getElementById("pdfReportBtn");

const fullAnalysisPanel = document.getElementById("fullAnalysisPanel");
const closeDetailsBtn = document.getElementById("closeDetailsBtn");
const xaiContent = document.getElementById("xaiContent");
const domainIntelContent = document.getElementById("domainIntelContent");
const threatIntelContent = document.getElementById("threatIntelContent");
const reportFpBtn = document.getElementById("reportFpBtn");
const reportFnBtn = document.getElementById("reportFnBtn");
const feedbackStatus = document.getElementById("feedbackStatus");

let activeTabId = -1;
let currentScan = null;
let currentLang = "en";

function renderPauseState(paused) {
  const dict = getTranslations(currentLang);
  pauseBtn.textContent = paused ? dict.paused : dict.active;
  pauseBtn.classList.toggle("paused", Boolean(paused));
}

function renderVerdict(scan) {
  if (!scan) {
    verdictCard.classList.add("hidden");
    return;
  }
  currentScan = scan;
  verdictCard.classList.remove("hidden");
  fullAnalysisPanel.classList.add("hidden");

  if (scan.status === "backend_unavailable") {
    verdictCard.className = "verdict-card UNAVAILABLE";
    verdictBadge.textContent = "! ANALYSIS UNAVAILABLE";
    verdictBadge.className = "badge UNAVAILABLE";
    riskScoreVal.textContent = "N/A";
    confidenceVal.textContent = "N/A";
    domainLabel.textContent = scan.domain || scan.url || "";
    fullAnalysisBtn.classList.add("hidden");
    viewPdfBtn.classList.add("hidden");
    pdfReportBtn.classList.add("hidden");
  } else {
    const verdict = scan.verdict || "INCONCLUSIVE";
    const icons = {
      SAFE: "✓",
      SUSPICIOUS: "⚠",
      UNSAFE: "✕",
      INCONCLUSIVE: "?",
    };
    verdictCard.className = `verdict-card ${verdict}`;
    verdictBadge.textContent = `${icons[verdict] || ""} ${verdict}`.trim();
    verdictBadge.className = `badge ${verdict}`;
    riskScoreVal.textContent = scan.risk_score !== null && scan.risk_score !== undefined ? `${scan.risk_score}/100` : "N/A";
    confidenceVal.textContent =
      scan.model_confidence !== null && scan.model_confidence !== undefined
        ? `${Math.round(scan.model_confidence * 100)}%`
        : "N/A";
    domainLabel.textContent = scan.sanitized_url || scan.domain || "";
    fullAnalysisBtn.classList.toggle("hidden", !scan.scan_id);
    viewPdfBtn.classList.toggle("hidden", !scan.scan_id);
    pdfReportBtn.classList.toggle("hidden", !scan.scan_id);
  }

  reasonsList.innerHTML = "";
  const reasons = scan.reasons && scan.reasons.length ? scan.reasons : ["No additional notes."];
  for (const r of reasons) {
    const li = document.createElement("li");
    li.textContent = r;
    reasonsList.appendChild(li);
  }
}

function renderDetailedAnalysis(data) {
  fullAnalysisPanel.classList.remove("hidden");

  // 1. Explainable AI
  if (data.explanation) {
    const exp = data.explanation;
    const parts = [];
    parts.push(`<div><strong>Model:</strong> ${exp.model_name} (${exp.method})</div>`);
    if (exp.top_risk_increasing?.length) {
      parts.push(`<div style="margin-top:4px;"><strong>Risk-Increasing Signals:</strong></div>`);
      for (const item of exp.top_risk_increasing) {
        parts.push(
          `<div class="shap-item"><span>${item.feature} (${item.value})</span><span class="shap-pos">+${item.shap_impact}</span></div>`
        );
      }
    }
    if (exp.top_risk_decreasing?.length) {
      parts.push(`<div style="margin-top:4px;"><strong>Risk-Decreasing Signals:</strong></div>`);
      for (const item of exp.top_risk_decreasing) {
        parts.push(
          `<div class="shap-item"><span>${item.feature} (${item.value})</span><span class="shap-neg">${item.shap_impact}</span></div>`
        );
      }
    }
    if (exp.limitations?.length) {
      parts.push(`<div style="margin-top:5px;color:#94a3b8;"><em>${exp.limitations[0]}</em></div>`);
    }
    xaiContent.innerHTML = parts.join("");
  } else {
    xaiContent.textContent = "Explainable AI disabled in settings or unavailable for this scan.";
  }

  // 2. Domain Intelligence
  if (data.domain_intelligence) {
    const d = data.domain_intelligence;
    const rdap = d.rdap || {};
    const dns = d.dns || {};
    const tls = d.tls || {};
    domainIntelContent.innerHTML = [
      `<div><strong>Status:</strong> ${d.status}</div>`,
      `<div><strong>RDAP Age:</strong> ${
        rdap.domain_age_days !== undefined && rdap.domain_age_days !== null
          ? `${rdap.domain_age_days} days (reg: ${rdap.registration_date || "N/A"})`
          : "Unavailable"
      }</div>`,
      `<div><strong>DNS IPs:</strong> ${dns.resolved_ips?.length ? dns.resolved_ips.join(", ") : "Unavailable"}</div>`,
      `<div><strong>TLS Issuer:</strong> ${tls.issuer_organization || "Unavailable"}</div>`,
    ].join("");
  } else {
    domainIntelContent.textContent = "Domain Intelligence disabled in settings or unavailable.";
  }

  // 3. Threat Intelligence
  if (data.threat_intelligence) {
    const t = data.threat_intelligence;
    threatIntelContent.innerHTML = [
      `<div><strong>Source:</strong> ${t.source}</div>`,
      `<div><strong>Status:</strong> ${t.match_status}</div>`,
      `<div><strong>Category:</strong> ${t.category || "None"}</div>`,
      `<div><strong>Checked:</strong> ${t.last_checked}</div>`,
      `<div>${t.details || ""}</div>`,
    ].join("");
  } else {
    threatIntelContent.textContent = "Threat intelligence summary unavailable.";
  }
}

async function runManualScan() {
  const normalized = normalizeUserInputUrl(urlInput.value);
  if (!isSupportedHttpUrl(normalized)) {
    statusHint.textContent = "Please enter a valid http:// or https:// website URL.";
    return;
  }
  const dict = getTranslations(currentLang);
  urlInput.value = normalized;
  scanBtn.disabled = true;
  scanBtn.textContent = dict.scanning;
  statusHint.textContent = "Running URL & threat assessment...";

  try {
    const resp = await chrome.runtime.sendMessage({
      type: "ANALYZE_MANUAL_URL",
      tabId: activeTabId,
      url: normalized,
    });
    if (resp?.state) {
      renderVerdict(resp.state);
      statusHint.textContent = resp.state.status === "backend_unavailable"
        ? `Backend unreachable (${resp.state.error_message || "check port 8001"}).`
        : "Scan complete.";
    } else {
      statusHint.textContent = resp?.error ? `Scan error: ${resp.error}` : "Could not complete scan.";
    }
  } catch (err) {
    statusHint.textContent = `Extension error: ${err?.message || "reload extension"}`;
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = getTranslations(currentLang).analyze;
  }
}

async function init() {
  try {
    const prefs = await getPreferences();
    currentLang = prefs.language || "en";
    applyTranslations(currentLang);
    renderPauseState(prefs.protectionPaused);

    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab) return;
    activeTabId = tab.id;

    if (!isSupportedHttpUrl(tab.url)) {
      statusHint.textContent = "Internal browser page — enter an HTTP/HTTPS URL to analyze manually.";
      return;
    }

    urlInput.value = tab.url;
    if (isLocalOrBackendUrl(tab.url, prefs.backendUrl)) {
      statusHint.textContent = "Local / SentinelAI page — enter a public URL above to analyze.";
      return;
    }

    const resp = await chrome.runtime.sendMessage({ type: "GET_TAB_STATE", tabId: tab.id });
    if (resp?.state && resp.state.url === tab.url) {
      renderVerdict(resp.state);
      statusHint.textContent = resp.state.from_cache ? "Showing cached local assessment." : "Latest tab assessment loaded.";
    } else if (prefs.automaticAnalysis && !prefs.protectionPaused) {
      await runManualScan();
    } else {
      statusHint.textContent = prefs.protectionPaused
        ? "Protection is paused. Click Analyze for manual check."
        : "Automatic analysis is OFF. Click Analyze for manual check.";
    }
  } catch (err) {
    statusHint.textContent = `Popup init error: ${err?.message || "reload extension"}`;
  }
}

scanBtn.addEventListener("click", runManualScan);
urlInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") runManualScan();
});

pauseBtn.addEventListener("click", async () => {
  const prefs = await getPreferences();
  const next = !prefs.protectionPaused;
  await savePreferences({ protectionPaused: next });
  renderPauseState(next);
  statusHint.textContent = next ? "Automatic protection paused." : "Automatic protection active.";
});

function openOptions() {
  chrome.runtime.openOptionsPage();
}
optionsBtn.addEventListener("click", openOptions);
openOptionsLink.addEventListener("click", (e) => {
  e.preventDefault();
  openOptions();
});

fullAnalysisBtn.addEventListener("click", async () => {
  if (!currentScan?.scan_id) return;
  const prefs = await getPreferences();
  fullAnalysisBtn.disabled = true;
  fullAnalysisBtn.textContent = "Loading...";
  fullAnalysisPanel.classList.remove("hidden");
  xaiContent.textContent = "Computing SHAP attributions...";
  domainIntelContent.textContent = "Querying RDAP / DNS / TLS on demand...";
  threatIntelContent.textContent = "Fetching reputation metadata...";

  try {
    const resp = await getFullAnalysis(currentScan.scan_id, {
      includeExplanation: prefs.explainableAiOnDemand,
      includeDomainIntel: prefs.domainIntelligenceOnDemand,
      includeThreatDetails: true,
    });
    if (resp.ok) {
      renderDetailedAnalysis(resp.data);
    } else {
      xaiContent.textContent = `Failed to load detailed analysis: ${resp.message}`;
    }
  } finally {
    fullAnalysisBtn.disabled = false;
    fullAnalysisBtn.textContent = "View Full Analysis";
  }
});

closeDetailsBtn.addEventListener("click", () => {
  fullAnalysisPanel.classList.add("hidden");
});

viewPdfBtn.addEventListener("click", async () => {
  if (!currentScan?.scan_id) return;
  const url = await getReportUrl(currentScan.scan_id, false);
  chrome.tabs.create({ url });
});

pdfReportBtn.addEventListener("click", async () => {
  if (!currentScan?.scan_id) return;
  const url = await getReportUrl(currentScan.scan_id, true);
  chrome.tabs.create({ url });
});

async function handleFeedback(type) {
  if (!currentScan?.scan_id) return;
  const resp = await submitFeedback(currentScan.scan_id, type, "Submitted from SentinelAI popup");
  feedbackStatus.textContent = resp.ok ? "Feedback recorded. Thank you!" : "Could not send feedback.";
}

reportFpBtn.addEventListener("click", () => handleFeedback("FALSE_POSITIVE"));
reportFnBtn.addEventListener("click", () => handleFeedback("FALSE_NEGATIVE"));

init();
