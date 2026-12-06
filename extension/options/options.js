import {
  checkBackendHealth,
  clearRemoteHistory,
  deleteRemoteHistoryItem,
  fetchRemoteHistory,
  getFullAnalysis,
  getReportUrl,
  loginAccount,
  registerAccount,
  syncRemotePreferences,
} from "../scripts/api.js";
import { applyTranslations, getTranslations } from "../scripts/i18n.js";
import {
  clearLocalHistory,
  clearVerdictCache,
  deleteLocalHistoryItem,
  getLocalHistory,
  getPreferences,
  savePreferences,
} from "../scripts/storage.js";

const fields = {
  language: document.getElementById("languageSelectPref"),
  automaticAnalysis: document.getElementById("automaticAnalysis"),
  protectionPaused: document.getElementById("protectionPaused"),
  warningsEnabled: document.getElementById("warningsEnabled"),
  linkHoverPreview: document.getElementById("linkHoverPreview"),
  interstitialEnabled: document.getElementById("interstitialEnabled"),
  explainableAiOnDemand: document.getElementById("explainableAiOnDemand"),
  domainIntelligenceOnDemand: document.getElementById("domainIntelligenceOnDemand"),
  scanHistoryEnabled: document.getElementById("scanHistoryEnabled"),
  retentionDays: document.getElementById("retentionDays"),
  backendUrl: document.getElementById("backendUrl"),
};

const openWebDashboardBtn = document.getElementById("openWebDashboardBtn");
const languageSelectHeader = document.getElementById("languageSelectHeader");
const quickEnableHistoryBtn = document.getElementById("quickEnableHistoryBtn");
const saveSettingsBtn = document.getElementById("saveSettingsBtn");
const clearCacheBtn = document.getElementById("clearCacheBtn");
const saveMsg = document.getElementById("saveMsg");
const checkHealthBtn = document.getElementById("checkHealthBtn");
const healthStatus = document.getElementById("healthStatus");

const accountState = document.getElementById("accountState");
const authForm = document.getElementById("authForm");
const authName = document.getElementById("authName");
const authEmail = document.getElementById("authEmail");
const authPassword = document.getElementById("authPassword");
const loginBtn = document.getElementById("loginBtn");
const registerBtn = document.getElementById("registerBtn");
const logoutBtn = document.getElementById("logoutBtn");
const authMsg = document.getElementById("authMsg");

const historySearch = document.getElementById("historySearch");
const historyVerdictFilter = document.getElementById("historyVerdictFilter");
const refreshHistoryBtn = document.getElementById("refreshHistoryBtn");
const clearHistoryBtn = document.getElementById("clearHistoryBtn");
const historyDisabledNotice = document.getElementById("historyDisabledNotice");
const analyticsSection = document.getElementById("analyticsSection");
const historyTable = document.getElementById("historyTable");
const historyBody = document.getElementById("historyBody");

const kpiTotal = document.getElementById("kpiTotal");
const kpiSafe = document.getElementById("kpiSafe");
const kpiSuspicious = document.getElementById("kpiSuspicious");
const kpiUnsafe = document.getElementById("kpiUnsafe");
const kpiInconclusive = document.getElementById("kpiInconclusive");
const kpiAvgRisk = document.getElementById("kpiAvgRisk");

const verdictDonutChart = document.getElementById("verdictDonutChart");
const riskTrendChart = document.getElementById("riskTrendChart");
const topDomainsChart = document.getElementById("topDomainsChart");

const detailModal = document.getElementById("detailModal");
const modalDomain = document.getElementById("modalDomain");
const modalUrl = document.getElementById("modalUrl");
const modalBody = document.getElementById("modalBody");
const modalViewPdfBtn = document.getElementById("modalViewPdfBtn");
const modalPdfBtn = document.getElementById("modalPdfBtn");
const closeModalBtn = document.getElementById("closeModalBtn");

let modalScanId = null;

function renderAccountUI(prefs) {
  if (prefs.authToken && prefs.userEmail) {
    accountState.textContent = `Signed in as ${prefs.userEmail}`;
    authForm.classList.add("hidden");
    logoutBtn.classList.remove("hidden");
  } else {
    accountState.textContent = "Not signed in (using local browser storage).";
    authForm.classList.remove("hidden");
    logoutBtn.classList.add("hidden");
  }
}

function renderVerdictDonut(items) {
  const counts = { SAFE: 0, SUSPICIOUS: 0, UNSAFE: 0, INCONCLUSIVE: 0 };
  for (const it of items) {
    const v = it.verdict || "INCONCLUSIVE";
    counts[v] = (counts[v] || 0) + 1;
  }
  const total = items.length;
  const series = [
    { label: "SAFE", color: "#22c55e", val: counts.SAFE },
    { label: "SUSPICIOUS", color: "#f59e0b", val: counts.SUSPICIOUS },
    { label: "UNSAFE", color: "#ef4444", val: counts.UNSAFE },
    { label: "INCONCLUSIVE", color: "#64748b", val: counts.INCONCLUSIVE },
  ];
  const r = 50;
  const circ = 2 * Math.PI * r;
  let offset = 0;

  const arcs =
    total === 0
      ? `<circle cx="66" cy="66" r="${r}" fill="none" stroke="#1e293b" stroke-width="18"></circle>`
      : series
          .map((s) => {
            const len = (s.val / total) * circ;
            const seg = `<circle cx="66" cy="66" r="${r}" fill="none" stroke="${s.color}" stroke-width="18" stroke-dasharray="${len} ${circ - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 66 66)"></circle>`;
            offset += len;
            return seg;
          })
          .join("");

  const legend = series
    .map((s) => {
      const pct = total ? Math.round((s.val / total) * 100) : 0;
      return `<div class="legend-item"><span class="legend-dot" style="background:${s.color}"></span><span>${s.label}: <strong>${s.val}</strong> (${pct}%)</span></div>`;
    })
    .join("");

  verdictDonutChart.innerHTML = `
    <svg width="132" height="132" viewBox="0 0 132 132">
      ${arcs}
      <text x="66" y="64" text-anchor="middle" fill="#f8fafc" font-size="19" font-weight="800">${total}</text>
      <text x="66" y="80" text-anchor="middle" fill="#94a3b8" font-size="10.5">Sites</text>
    </svg>
    <div class="legend">${legend}</div>
  `;
}

function renderRiskTrend(items) {
  const recent = items
    .filter((it) => it.risk_score !== null && it.risk_score !== undefined)
    .slice(0, 14)
    .reverse();

  if (recent.length < 2) {
    riskTrendChart.innerHTML = `<p class="muted" style="margin:24px 0;">Visit at least 2 scored websites to view the risk trend graph.</p>`;
    return;
  }

  const w = 310;
  const h = 132;
  const padX = 24;
  const padY = 14;
  const innerW = w - padX * 2;
  const innerH = h - padY * 2;

  const pts = recent.map((it, idx) => {
    const x = padX + (idx / (recent.length - 1)) * innerW;
    const score = Math.max(0, Math.min(100, Number(it.risk_score)));
    const y = padY + innerH - (score / 100) * innerH;
    const color = score >= 70 ? "#ef4444" : score >= 30 ? "#f59e0b" : "#22c55e";
    return { x, y, score, domain: it.domain || "", color };
  });

  const polyline = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const area = `${padX},${padY + innerH} ${polyline} ${padX + innerW},${padY + innerH}`;
  const y30 = padY + innerH - 0.3 * innerH;
  const y70 = padY + innerH - 0.7 * innerH;

  const dots = pts
    .map(
      (p) =>
        `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3.6" fill="${p.color}" stroke="#0f172a" stroke-width="1"><title>${p.domain}: ${p.score}/100</title></circle>`
    )
    .join("");

  riskTrendChart.innerHTML = `
    <svg width="100%" viewBox="0 0 ${w} ${h}">
      <line x1="${padX}" y1="${y70.toFixed(1)}" x2="${w - padX}" y2="${y70.toFixed(1)}" stroke="#ef4444" stroke-dasharray="3 3" stroke-opacity="0.5"/>
      <line x1="${padX}" y1="${y30.toFixed(1)}" x2="${w - padX}" y2="${y30.toFixed(1)}" stroke="#f59e0b" stroke-dasharray="3 3" stroke-opacity="0.5"/>
      <polygon points="${area}" fill="rgba(56, 189, 248, 0.14)"></polygon>
      <polyline points="${polyline}" fill="none" stroke="#38bdf8" stroke-width="2.2" stroke-linejoin="round"></polyline>
      ${dots}
      <text x="2" y="${y70.toFixed(1)}" fill="#ef4444" font-size="9">70</text>
      <text x="2" y="${y30.toFixed(1)}" fill="#f59e0b" font-size="9">30</text>
      <text x="6" y="${padY + innerH}" fill="#64748b" font-size="9">0</text>
    </svg>
  `;
}

function renderTopDomains(items) {
  if (!items.length) {
    topDomainsChart.innerHTML = `<p class="muted">No visited domains recorded yet.</p>`;
    return;
  }

  const byDomain = new Map();
  for (const it of items) {
    const dom = it.domain || "unknown";
    const prev = byDomain.get(dom) || { domain: dom, visits: 0, maxRisk: 0, verdict: it.verdict };
    prev.visits += Number(it.visit_count || 1);
    const r = it.risk_score !== null && it.risk_score !== undefined ? Number(it.risk_score) : 0;
    if (r >= prev.maxRisk) {
      prev.maxRisk = r;
      prev.verdict = it.verdict;
    }
    byDomain.set(dom, prev);
  }

  const top = [...byDomain.values()].sort((a, b) => b.visits - a.visits || b.maxRisk - a.maxRisk).slice(0, 5);
  topDomainsChart.innerHTML = top
    .map((d) => {
      const pct = Math.max(6, Math.min(100, Math.round(d.maxRisk)));
      const color = d.verdict === "UNSAFE" ? "#ef4444" : d.verdict === "SUSPICIOUS" ? "#f59e0b" : "#22c55e";
      return `
        <div class="domain-bar-row" title="${d.domain} — ${d.visits} visit(s), risk ${d.maxRisk}/100">
          <span class="domain-name">${d.domain}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color};"></div></div>
          <span style="text-align:right;color:#cbd5e1;">${d.visits}x (${Math.round(d.maxRisk)})</span>
        </div>
      `;
    })
    .join("");
}

function renderKPIsAndCharts(allItems) {
  const counts = { SAFE: 0, SUSPICIOUS: 0, UNSAFE: 0, INCONCLUSIVE: 0 };
  let riskSum = 0;
  let riskCount = 0;

  for (const it of allItems) {
    const v = it.verdict || "INCONCLUSIVE";
    counts[v] = (counts[v] || 0) + 1;
    if (it.risk_score !== null && it.risk_score !== undefined) {
      riskSum += Number(it.risk_score);
      riskCount += 1;
    }
  }

  kpiTotal.textContent = String(allItems.length);
  kpiSafe.textContent = String(counts.SAFE);
  kpiSuspicious.textContent = String(counts.SUSPICIOUS);
  kpiUnsafe.textContent = String(counts.UNSAFE);
  kpiInconclusive.textContent = String(counts.INCONCLUSIVE);
  kpiAvgRisk.textContent = riskCount > 0 ? `${(riskSum / riskCount).toFixed(1)}` : "—";

  renderVerdictDonut(allItems);
  renderRiskTrend(allItems);
  renderTopDomains(allItems);
}

async function openSiteDetailsModal(item) {
  modalScanId = item.scan_id;
  modalDomain.textContent = `${item.domain || "Website"} — ${item.verdict || "INCONCLUSIVE"}`;
  modalUrl.textContent = item.sanitized_url || "";
  modalBody.innerHTML = `<p class="muted">Loading SHAP attributions &amp; Domain Intelligence from backend...</p>`;
  detailModal.classList.remove("hidden");

  const resp = await getFullAnalysis(item.scan_id, {
    includeExplanation: true,
    includeDomainIntel: true,
    includeThreatDetails: true,
  });

  if (!resp.ok) {
    modalBody.innerHTML = `
      <div class="detail-section">
        <h4>Cached Summary (Backend Detail Unavailable)</h4>
        <p class="muted">${resp.message}</p>
        <ul>${(item.reasons || ["No reasons stored."]).map((r) => `<li>${r}</li>`).join("")}</ul>
      </div>
    `;
    return;
  }

  const d = resp.data;
  const exp = d.explanation;
  const dom = d.domain_intelligence || {};
  const th = d.threat_intelligence || {};

  let shapHtml = `<p class="muted">Explainable AI data unavailable.</p>`;
  if (exp) {
    const allContribs = [...(exp.top_risk_increasing || []), ...(exp.top_risk_decreasing || [])];
    const maxAbs = Math.max(...allContribs.map((x) => Math.abs(x.shap_impact)), 0.1);
    shapHtml = allContribs
      .map((c) => {
        const pct = Math.min(100, Math.round((Math.abs(c.shap_impact) / maxAbs) * 100));
        const col = c.shap_impact > 0 ? "#ef4444" : "#22c55e";
        const sign = c.shap_impact > 0 ? "+" : "";
        return `
          <div class="domain-bar-row" style="grid-template-columns:180px 1fr 60px;margin:6px 0;">
            <span class="domain-name" title="${c.description}">${c.feature} (${c.value})</span>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col};"></div></div>
            <span style="text-align:right;color:${col};font-weight:700;">${sign}${c.shap_impact}</span>
          </div>
        `;
      })
      .join("");
  }

  const rdap = dom.rdap || {};
  const dns = dom.dns || {};
  const tls = dom.tls || {};

  modalBody.innerHTML = `
    <div class="detail-section">
      <h4>Assessment Summary &amp; Reasons</h4>
      <div><strong>Verdict:</strong> <span class="verdict-pill ${d.verdict}">${d.verdict}</span> &nbsp; <strong>Risk:</strong> ${d.risk_score ?? "N/A"}/100 &nbsp; <strong>Confidence:</strong> ${d.model_confidence ? Math.round(d.model_confidence * 100) + "%" : "N/A"}</div>
      <ul style="margin:8px 0 0 0;padding-left:18px;">${(d.reasons || []).map((r) => `<li>${r}</li>`).join("")}</ul>
    </div>
    <div class="detail-section">
      <h4>Explainable AI (SHAP Feature Attribution)</h4>
      ${shapHtml}
    </div>
    <div class="detail-section">
      <h4>Domain &amp; Threat Intelligence</h4>
      <div class="muted"><strong>RDAP Age:</strong> ${rdap.domain_age_days ?? "Unavailable"} days (Reg: ${rdap.registration_date || "Unavailable"})</div>
      <div class="muted"><strong>DNS IPs:</strong> ${(dns.resolved_ips || []).join(", ") || "Unavailable"}</div>
      <div class="muted"><strong>TLS Issuer:</strong> ${tls.issuer_organization || "Unavailable"}</div>
      <div class="muted"><strong>Threat Feed:</strong> ${th.source || "N/A"} — ${th.match_status || "unknown"}</div>
    </div>
  `;
}

async function loadPreferencesUI() {
  const prefs = await getPreferences();
  const lang = prefs.language || "en";
  fields.language.value = lang;
  languageSelectHeader.value = lang;
  applyTranslations(lang);
  fields.automaticAnalysis.checked = Boolean(prefs.automaticAnalysis);
  fields.protectionPaused.checked = Boolean(prefs.protectionPaused);
  fields.warningsEnabled.checked = Boolean(prefs.warningsEnabled);
  fields.linkHoverPreview.checked = prefs.linkHoverPreview !== false;
  fields.interstitialEnabled.checked = Boolean(prefs.interstitialEnabled);
  fields.explainableAiOnDemand.checked = Boolean(prefs.explainableAiOnDemand);
  fields.domainIntelligenceOnDemand.checked = Boolean(prefs.domainIntelligenceOnDemand);
  fields.scanHistoryEnabled.checked = Boolean(prefs.scanHistoryEnabled);
  fields.retentionDays.value = Number(prefs.retentionDays || 30);
  fields.backendUrl.value = prefs.backendUrl || "http://127.0.0.1:8001";
  renderAccountUI(prefs);
  await renderHistory();
}

async function persistPreferences() {
  const retention = Math.max(1, Math.min(365, Number(fields.retentionDays.value || 30)));
  const lang = fields.language.value || "en";
  languageSelectHeader.value = lang;
  applyTranslations(lang);
  const updated = await savePreferences({
    language: lang,
    automaticAnalysis: fields.automaticAnalysis.checked,
    protectionPaused: fields.protectionPaused.checked,
    warningsEnabled: fields.warningsEnabled.checked,
    linkHoverPreview: fields.linkHoverPreview.checked,
    interstitialEnabled: fields.interstitialEnabled.checked,
    explainableAiOnDemand: fields.explainableAiOnDemand.checked,
    domainIntelligenceOnDemand: fields.domainIntelligenceOnDemand.checked,
    scanHistoryEnabled: fields.scanHistoryEnabled.checked,
    retentionDays: retention,
    backendUrl: fields.backendUrl.value.trim() || "http://127.0.0.1:8001",
  });

  if (updated.interstitialEnabled) {
    chrome.declarativeNetRequest
      .updateEnabledRulesets({ enableRulesetIds: ["sentinelai_static_rules"] })
      .catch(() => {});
  } else {
    chrome.declarativeNetRequest
      .updateEnabledRulesets({ disableRulesetIds: ["sentinelai_static_rules"] })
      .catch(() => {});
    chrome.declarativeNetRequest
      .getDynamicRules()
      .then((rules) => {
        const ids = rules.map((r) => r.id);
        if (ids.length > 0) {
          return chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: ids });
        }
      })
      .catch(() => {});
  }

  if (updated.authToken) {
    await syncRemotePreferences({
      automatic_analysis: updated.automaticAnalysis,
      warnings: updated.warningsEnabled,
      explainable_ai: updated.explainableAiOnDemand,
      domain_intelligence: updated.domainIntelligenceOnDemand,
      scan_history: updated.scanHistoryEnabled,
      retention_days: updated.retentionDays,
    });
  }

  saveMsg.textContent = "Preferences saved.";
  setTimeout(() => {
    saveMsg.textContent = "";
  }, 2500);
  await renderHistory();
}

async function renderHistory() {
  const prefs = await getPreferences();
  if (!prefs.scanHistoryEnabled) {
    historyDisabledNotice.classList.remove("hidden");
    analyticsSection.classList.add("hidden");
    historyTable.classList.add("hidden");
    historyBody.innerHTML = "";
    return;
  }

  historyDisabledNotice.classList.add("hidden");
  analyticsSection.classList.remove("hidden");
  historyTable.classList.remove("hidden");

  const search = historySearch.value.trim();
  const verdict = historyVerdictFilter.value;
  let allItems = [];
  let filteredItems = [];

  if (prefs.authToken) {
    const allResp = await fetchRemoteHistory("", "");
    const filtResp = search || verdict ? await fetchRemoteHistory(search, verdict) : allResp;
    allItems = allResp.ok && allResp.data?.items ? allResp.data.items : await getLocalHistory("", "");
    filteredItems = filtResp.ok && filtResp.data?.items ? filtResp.data.items : await getLocalHistory(search, verdict);
  } else {
    allItems = await getLocalHistory("", "");
    filteredItems = await getLocalHistory(search, verdict);
  }

  renderKPIsAndCharts(allItems);

  historyBody.innerHTML = "";
  if (!filteredItems.length) {
    const row = document.createElement("tr");
    row.innerHTML = `<td colspan="7" class="muted">No visited sites recorded yet. Browse any HTTP/HTTPS tab or scan via popup to populate graphs &amp; reports.</td>`;
    historyBody.appendChild(row);
    return;
  }

  for (const item of filteredItems) {
    const row = document.createElement("tr");
    const ts = item.created_at || item.analyzed_at || "";
    const formattedTs = ts ? new Date(ts).toLocaleString() : "—";
    const v = item.verdict || "INCONCLUSIVE";
    const risk = item.risk_score !== null && item.risk_score !== undefined ? `${item.risk_score}/100` : "N/A";
    const visits = item.visit_count || 1;

    const dict = getTranslations(prefs.language || "en");
    row.innerHTML = `
      <td>${formattedTs}</td>
      <td><strong>${item.domain || "—"}</strong></td>
      <td>${item.sanitized_url || "—"}</td>
      <td>${visits}x</td>
      <td><span class="verdict-pill ${v}">${v}</span></td>
      <td>${risk}</td>
      <td>
        <button class="btn-secondary inspect-btn" data-id="${item.scan_id}">${dict.detailsBtn}</button>
        <button class="btn-secondary view-pdf-btn" data-id="${item.scan_id}">${dict.viewPdf}</button>
        <button class="btn-secondary pdf-btn" data-id="${item.scan_id}">${dict.pdfBtn}</button>
        <button class="btn-danger del-btn" data-id="${item.scan_id}">${dict.deleteBtn}</button>
      </td>
    `;
    historyBody.appendChild(row);
  }

  historyBody.querySelectorAll(".inspect-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = filteredItems.find((x) => x.scan_id === btn.dataset.id);
      if (target) openSiteDetailsModal(target);
    });
  });

  historyBody.querySelectorAll(".view-pdf-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const url = await getReportUrl(btn.dataset.id, false);
      chrome.tabs.create({ url });
    });
  });

  historyBody.querySelectorAll(".pdf-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const url = await getReportUrl(btn.dataset.id, true);
      chrome.tabs.create({ url });
    });
  });

  historyBody.querySelectorAll(".del-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.id;
      const currentPrefs = await getPreferences();
      if (currentPrefs.authToken) {
        await deleteRemoteHistoryItem(id);
      }
      await deleteLocalHistoryItem(id);
      await renderHistory();
    });
  });
}

quickEnableHistoryBtn.addEventListener("click", async () => {
  fields.scanHistoryEnabled.checked = true;
  await persistPreferences();
});

openWebDashboardBtn.addEventListener("click", async () => {
  const prefs = await getPreferences();
  const baseUrl = (prefs.backendUrl || "http://127.0.0.1:8001").replace(/\/+$/, "");
  chrome.tabs.create({ url: `${baseUrl}/dashboard` });
});

closeModalBtn.addEventListener("click", () => {
  detailModal.classList.add("hidden");
});

modalViewPdfBtn.addEventListener("click", async () => {
  if (!modalScanId) return;
  const url = await getReportUrl(modalScanId, false);
  chrome.tabs.create({ url });
});

modalPdfBtn.addEventListener("click", async () => {
  if (!modalScanId) return;
  const url = await getReportUrl(modalScanId, true);
  chrome.tabs.create({ url });
});

saveSettingsBtn.addEventListener("click", persistPreferences);
fields.scanHistoryEnabled.addEventListener("change", persistPreferences);
languageSelectHeader.addEventListener("change", async () => {
  fields.language.value = languageSelectHeader.value;
  await persistPreferences();
});
fields.language.addEventListener("change", async () => {
  languageSelectHeader.value = fields.language.value;
  await persistPreferences();
});

clearCacheBtn.addEventListener("click", async () => {
  await clearVerdictCache();
  saveMsg.textContent = "Local verdict cache cleared.";
});

checkHealthBtn.addEventListener("click", async () => {
  healthStatus.textContent = "Checking...";
  const resp = await checkBackendHealth();
  if (resp.ok) {
    healthStatus.textContent = `Connected (ML=${resp.data.ml_model_loaded ? "ready" : "missing"}, DB=${resp.data.database_mode})`;
    healthStatus.style.color = "#86efac";
  } else {
    healthStatus.textContent = `Offline: ${resp.message}`;
    healthStatus.style.color = "#fca5a5";
  }
});

loginBtn.addEventListener("click", async () => {
  const resp = await loginAccount(authEmail.value.trim(), authPassword.value);
  if (resp.ok) {
    const updated = await savePreferences({
      authToken: resp.data.access_token,
      userEmail: resp.data.user.email,
    });
    renderAccountUI(updated);
    authMsg.textContent = "Signed in.";
    await renderHistory();
  } else {
    authMsg.textContent = `Sign-in failed: ${resp.message}`;
  }
});

registerBtn.addEventListener("click", async () => {
  const resp = await registerAccount(authName.value.trim() || "Sentinel User", authEmail.value.trim(), authPassword.value);
  if (resp.ok) {
    const updated = await savePreferences({
      authToken: resp.data.access_token,
      userEmail: resp.data.user.email,
    });
    renderAccountUI(updated);
    authMsg.textContent = "Account created and signed in.";
    await renderHistory();
  } else {
    authMsg.textContent = `Registration failed: ${resp.message}`;
  }
});

logoutBtn.addEventListener("click", async () => {
  const updated = await savePreferences({ authToken: null, userEmail: null });
  renderAccountUI(updated);
  authMsg.textContent = "Signed out.";
  await renderHistory();
});

historySearch.addEventListener("input", renderHistory);
historyVerdictFilter.addEventListener("change", renderHistory);
refreshHistoryBtn.addEventListener("click", renderHistory);

clearHistoryBtn.addEventListener("click", async () => {
  const prefs = await getPreferences();
  if (prefs.authToken) {
    await clearRemoteHistory();
  }
  await clearLocalHistory();
  await renderHistory();
});

loadPreferencesUI();
