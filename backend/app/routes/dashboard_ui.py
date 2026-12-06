"""
Self-Contained Web Reports & Analytics Portal (GET /dashboard).
Provides a modern cybersecurity UI with English/Hindi/Hinglish localization,
interactive Risk Gauge, TreeSHAP bars, Domain Intelligence, live SVG charts,
ML model benchmarks, and graphical PDF downloads.
"""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

router = APIRouter(tags=["Dashboard UI"])

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SentinelAI — Security Reports &amp; Analytics Portal</title>
  <style>
    :root {
      --bg: #050914;
      --surface: rgba(15, 23, 42, 0.88);
      --surface-2: #162238;
      --border: rgba(51, 65, 85, 0.72);
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --blue: #2563eb;
      --green: #22c55e;
      --amber: #f59e0b;
      --red: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background:
        radial-gradient(900px 420px at 85% -10%, rgba(37, 99, 235, 0.22), transparent),
        radial-gradient(700px 380px at 10% 10%, rgba(56, 189, 248, 0.14), transparent),
        var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 14px;
    }
    .wrap { max-width: 1240px; margin: 0 auto; padding: 26px; display: flex; flex-direction: column; gap: 22px; }
    .topbar {
      display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;
      background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
      padding: 16px 20px; backdrop-filter: blur(12px);
      box-shadow: 0 14px 36px rgba(0, 0, 0, 0.32);
    }
    .brand { display: flex; align-items: center; gap: 14px; }
    .shield-logo {
      width: 44px; height: 44px; border-radius: 12px;
      background: linear-gradient(135deg, #1d4ed8, #0ea5e9);
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 8px 20px rgba(14, 165, 233, 0.35);
    }
    .topbar h1 { margin: 0; font-size: 20px; color: #f8fafc; letter-spacing: -0.2px; }
    .topbar p { margin: 3px 0 0 0; color: var(--muted); font-size: 12.5px; }
    .top-controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .status-chip {
      display: inline-flex; align-items: center; gap: 7px;
      background: rgba(22, 163, 74, 0.14); border: 1px solid rgba(34, 197, 94, 0.4);
      color: #86efac; padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
    }
    .pulse-dot { width: 8px; height: 8px; border-radius: 50%; background: #22c55e; box-shadow: 0 0 8px #22c55e; }
    .privacy-pill {
      color: var(--accent); border: 1px solid var(--border); background: var(--surface-2);
      padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 600;
    }
    select, input[type="text"], input[type="email"], input[type="password"] {
      background: #080e1c; color: #f8fafc; border: 1px solid #334155;
      border-radius: 9px; padding: 9px 12px; font-size: 13.5px; outline: none;
    }
    input:focus, select:focus { border-color: var(--accent); }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 14px; }
    .kpi {
      background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
      padding: 16px 18px; position: relative; overflow: hidden;
    }
    .kpi::before { content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px; background: var(--accent); }
    .kpi.kpi-green::before { background: var(--green); }
    .kpi.kpi-amber::before { background: var(--amber); }
    .kpi .label { font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.5px; color: var(--muted); }
    .kpi .val { font-size: 25px; font-weight: 800; margin-top: 6px; color: #f8fafc; }
    .card {
      background: var(--surface); border: 1px solid var(--border); border-radius: 16px;
      padding: 20px; display: flex; flex-direction: column; gap: 14px;
      box-shadow: 0 12px 30px rgba(0, 0, 0, 0.24);
    }
    .card h2 { margin: 0; font-size: 16px; color: #f8fafc; display: flex; align-items: center; gap: 8px; }
    .card h2 span.accent-bar { width: 4px; height: 16px; border-radius: 4px; background: var(--accent); display: inline-block; }
    .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
    .row input[type="text"] { flex: 1; min-width: 240px; }
    button {
      background: linear-gradient(135deg, #2563eb, #1d4ed8); color: #fff; border: none; border-radius: 9px;
      padding: 9px 16px; font-weight: 600; cursor: pointer; font-size: 13px; transition: transform 0.12s ease, opacity 0.12s ease;
    }
    button:hover { transform: translateY(-1px); opacity: 0.95; }
    button.secondary { background: var(--surface-2); border: 1px solid #334155; color: var(--text); }
    button.chip {
      background: rgba(56, 189, 248, 0.1); border: 1px solid rgba(56, 189, 248, 0.3);
      color: #bae6fd; padding: 5px 10px; font-size: 11.5px; border-radius: 999px;
    }
    .result-hero {
      display: none; grid-template-columns: 185px 1fr; gap: 18px; align-items: center;
      background: var(--surface-2); border: 1px solid var(--border); border-radius: 14px; padding: 16px;
    }
    @media (max-width: 720px) { .result-hero { grid-template-columns: 1fr; } }
    .gauge-box { display: flex; flex-direction: column; align-items: center; justify-content: center; }
    .verdict-badge { display: inline-flex; align-items: center; gap: 6px; padding: 6px 14px; border-radius: 999px; font-weight: 800; font-size: 14px; }
    .SAFE { background: #16a34a; color: #fff; box-shadow: 0 0 14px rgba(34, 197, 94, 0.35); }
    .SUSPICIOUS { background: #b45309; color: #fef3c7; }
    .UNSAFE { background: #dc2626; color: #fff; box-shadow: 0 0 14px rgba(239, 68, 68, 0.35); }
    .INCONCLUSIVE { background: #334155; color: #f1f5f9; }
    .breakdown-chips { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
    .b-chip { background: #0b1324; border: 1px solid #26344d; border-radius: 8px; padding: 6px 10px; font-size: 12px; }
    .detail-grid { display: none; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; }
    .subpanel { background: #0b1324; border: 1px solid #1e293b; border-radius: 12px; padding: 14px; }
    .subpanel h3 { margin: 0 0 10px 0; font-size: 13.5px; color: var(--accent); }
    .grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(330px, 1fr)); gap: 18px; }
    .bar-row { display: grid; grid-template-columns: 165px 1fr 58px; align-items: center; gap: 10px; margin: 6px 0; font-size: 12.2px; }
    .bar-track { height: 9px; background: #080e1c; border-radius: 999px; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; }
    .muted { color: var(--muted); font-size: 12.5px; }
    .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; word-break: break-all; }
    table { width: 100%; border-collapse: collapse; font-size: 12.8px; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.4px; }
    .donut-wrap { display: flex; align-items: center; gap: 20px; flex-wrap: wrap; }
    .legend { display: flex; flex-direction: column; gap: 7px; font-size: 12.5px; }
    .legend-item { display: flex; align-items: center; gap: 8px; }
    .dot { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div class="brand">
        <div class="shield-logo">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="m9 12 2 2 4-4"/>
          </svg>
        </div>
        <div>
          <h1 data-i18n="title">SentinelAI — Security Reports &amp; Analytics</h1>
          <p data-i18n="subtitle">Live URL risk inspection, SHAP explainability, domain intelligence, and graphical PDF reports.</p>
        </div>
      </div>
      <div class="top-controls">
        <span class="status-chip"><span class="pulse-dot"></span><span id="headerStatusText">API Online</span></span>
        <span class="privacy-pill" data-i18n="privacyMode">Privacy-First Mode</span>
        <select id="portalLangSelect" aria-label="Portal Language">
          <option value="en">English</option>
          <option value="hi">हिन्दी (Hindi)</option>
          <option value="hinglish">Hinglish</option>
        </select>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi kpi-green"><div class="label" data-i18n="kpiBackend">Backend Status</div><div class="val" id="kpiStatus">...</div></div>
      <div class="kpi"><div class="label" data-i18n="kpiModel">Selected ML Model</div><div class="val" id="kpiModel">...</div></div>
      <div class="kpi"><div class="label" data-i18n="kpiAuc">Holdout ROC-AUC</div><div class="val" id="kpiAuc">...</div></div>
      <div class="kpi kpi-amber"><div class="label" data-i18n="kpiScans">Saved Scans (DB)</div><div class="val" id="kpiScans">0</div></div>
      <div class="kpi"><div class="label" data-i18n="kpiThreats">Threat Cache</div><div class="val" id="kpiThreats">0</div></div>
    </section>

    <section class="card">
      <h2><span class="accent-bar"></span><span data-i18n="inspectTitle">Inspect Any URL &amp; Generate Graphical PDF Report</span></h2>
      <div class="row">
        <input type="text" id="urlInput" placeholder="https://example.com" value="https://www.wikipedia.org" />
        <button id="analyzeBtn" data-i18n="analyzeBtn">Analyze URL</button>
        <button id="viewPdfBtn" class="secondary" style="display:none;" data-i18n="viewPdfBtn">View PDF</button>
        <button id="pdfBtn" class="secondary" style="display:none;" data-i18n="pdfBtn">Download PDF</button>
      </div>
      <div class="row">
        <span class="muted" data-i18n="quickSamples">Quick test samples:</span>
        <button class="chip sample-chip" data-url="https://www.wikipedia.org">wikipedia.org (Safe)</button>
        <button class="chip sample-chip" data-url="https://paypal.com.verify-account-4821.xyz/login?otp=991">Phishing pattern</button>
        <button class="chip sample-chip" data-url="https://unverified-example-portal.invalid/home">Unknown (.invalid)</button>
      </div>

      <div id="resultHero" class="result-hero">
        <div id="riskGaugeBox" class="gauge-box"></div>
        <div>
          <div class="row" style="justify-content:space-between;">
            <span id="verdictBadge" class="verdict-badge SAFE">SAFE</span>
            <span id="verdictMeta" class="muted"></span>
          </div>
          <div id="verdictDomain" class="mono" style="margin-top:8px;color:#38bdf8;font-size:13px;"></div>
          <div id="breakdownChips" class="breakdown-chips"></div>
        </div>
      </div>

      <div id="detailGrid" class="detail-grid">
        <div class="subpanel">
          <h3 data-i18n="shapTitle">Explainable AI (SHAP Feature Attribution)</h3>
          <div id="shapBars"></div>
          <ul id="reasonsList" class="muted" style="margin:10px 0 0 0;padding-left:18px;"></ul>
        </div>
        <div class="subpanel">
          <h3 data-i18n="domTitle">Domain &amp; Threat Intelligence</h3>
          <div id="domainIntelBox" class="muted"></div>
        </div>
      </div>
    </section>

    <div class="grid-3">
      <section class="card">
        <h2><span class="accent-bar"></span><span data-i18n="donutTitle">Saved Scan Verdict Breakdown</span></h2>
        <div id="donutChart" class="donut-wrap"></div>
      </section>

      <section class="card">
        <h2><span class="accent-bar"></span><span data-i18n="trendTitle">Session Risk Trend</span></h2>
        <div id="sessionTrendChart"></div>
      </section>

      <section class="card">
        <h2><span class="accent-bar"></span><span data-i18n="benchTitle">ML Model Benchmarks (Holdout)</span></h2>
        <div id="modelChart"></div>
      </section>
    </div>

    <section class="card">
      <div class="row" style="justify-content:space-between;">
        <h2><span class="accent-bar"></span><span data-i18n="historyTitle">Recent &amp; Account Scan History</span></h2>
        <input type="text" id="tableFilter" placeholder="Filter by domain or verdict..." style="max-width:260px;" />
      </div>
      <div class="row">
        <input type="email" id="loginEmail" placeholder="Optional account email for saved backend history" />
        <input type="password" id="loginPass" placeholder="Password" />
        <button id="loginBtn" class="secondary" data-i18n="loadAccountBtn">Load Account History</button>
      </div>
      <table>
        <thead>
          <tr>
            <th>Time</th><th>Domain</th><th>Sanitized URL</th><th>Verdict</th><th>Risk</th><th>Report</th>
          </tr>
        </thead>
        <tbody id="recentBody">
          <tr><td colspan="6" class="muted" data-i18n="emptyTable">Analyze a URL above or sign in to view saved history.</td></tr>
        </tbody>
      </table>
    </section>
  </div>

  <!-- In-Page PDF Preview Modal -->
  <div id="pdfPreviewModal" style="display:none;position:fixed;inset:0;background:rgba(2,6,23,0.85);z-index:80;padding:24px;align-items:center;justify-content:center;">
    <div style="width:100%;max-width:960px;height:90vh;background:#0f172a;border:1px solid #334155;border-radius:14px;display:flex;flex-direction:column;overflow:hidden;">
      <div style="display:flex;justify-content:space-between;align-items:center;padding:12px 18px;border-bottom:1px solid #1e293b;">
        <strong style="color:#f8fafc;" data-i18n="pdfModalTitle">Security Report PDF Preview</strong>
        <div class="row">
          <button id="modalOpenTabBtn" class="secondary" data-i18n="openTabBtn">Open in New Tab</button>
          <button id="modalDownloadPdfBtn" data-i18n="pdfBtn">Download PDF</button>
          <button id="closePdfModalBtn" class="secondary" data-i18n="closeBtn">Close</button>
        </div>
      </div>
      <iframe id="pdfPreviewFrame" title="PDF Preview" style="flex:1;width:100%;border:none;background:#1e293b;"></iframe>
    </div>
  </div>

  <script>
    const PORTAL_I18N = {
      en: {
        title: "SentinelAI — Security Reports & Analytics",
        subtitle: "Live URL risk inspection, SHAP explainability, domain intelligence, and graphical PDF reports.",
        privacyMode: "Privacy-First Mode",
        kpiBackend: "Backend Status", kpiModel: "Selected ML Model", kpiAuc: "Holdout ROC-AUC",
        kpiScans: "Saved Scans (DB)", kpiThreats: "Threat Cache",
        inspectTitle: "Inspect Any URL & Generate Graphical PDF Report",
        analyzeBtn: "Analyze URL", viewPdfBtn: "View PDF", pdfBtn: "Download PDF",
        pdfModalTitle: "Security Report PDF Preview", openTabBtn: "Open in New Tab", closeBtn: "Close",
        quickSamples: "Quick test samples:",
        shapTitle: "Explainable AI (SHAP Feature Attribution)",
        domTitle: "Domain & Threat Intelligence",
        donutTitle: "Saved Scan Verdict Breakdown",
        trendTitle: "Session Risk Trend",
        benchTitle: "ML Model Benchmarks (Holdout)",
        historyTitle: "Recent & Account Scan History",
        loadAccountBtn: "Load Account History",
        emptyTable: "Analyze a URL above or sign in to view saved history.",
      },
      hi: {
        title: "SentinelAI — सुरक्षा रिपोर्ट और एनालिटिक्स पोर्टल",
        subtitle: "लाइव URL जांच, SHAP व्याख्या, डोमेन जानकारी और ग्राफिकल PDF रिपोर्ट्स।",
        privacyMode: "गोपनीयता-प्रथम मोड",
        kpiBackend: "बैकएंड स्थिति", kpiModel: "चयनित ML मॉडल", kpiAuc: "होल्डआउट ROC-AUC",
        kpiScans: "सहेजे गए स्कैन", kpiThreats: "थ्रेट कैश",
        inspectTitle: "किसी भी URL की जांच करें और ग्राफिकल PDF रिपोर्ट बनाएं",
        analyzeBtn: "URL जांचें", viewPdfBtn: "PDF देखें", pdfBtn: "PDF डाउनलोड करें",
        pdfModalTitle: "सुरक्षा रिपोर्ट PDF प्रीव्यू", openTabBtn: "नए टैब में खोलें", closeBtn: "बंद करें",
        quickSamples: "त्वरित परीक्षण URL:",
        shapTitle: "Explainable AI (SHAP फीचर प्रभाव)",
        domTitle: "डोमेन और थ्रेट जानकारी",
        donutTitle: "सहेजे गए स्कैन का परिणाम वितरण",
        trendTitle: "सेशन जोखिम ट्रेंड",
        benchTitle: "ML मॉडल बेंचमार्क तुलना",
        historyTitle: "हालिया और अकाउंट स्कैन इतिहास",
        loadAccountBtn: "अकाउंट इतिहास लोड करें",
        emptyTable: "इतिहास देखने के लिए ऊपर URL जांचें या साइन इन करें।",
      },
      hinglish: {
        title: "SentinelAI — Security Reports aur Analytics Portal",
        subtitle: "Live URL inspection, SHAP explainability, domain details aur graphical PDF reports.",
        privacyMode: "Privacy-First Mode",
        kpiBackend: "Backend Status", kpiModel: "Selected ML Model", kpiAuc: "Holdout ROC-AUC",
        kpiScans: "Saved Scans (DB)", kpiThreats: "Threat Cache",
        inspectTitle: "Kisi bhi URL ko Inspect karein aur Graphical PDF Report Banayein",
        analyzeBtn: "URL Check Karein", viewPdfBtn: "PDF Dekhein", pdfBtn: "PDF Download Karein",
        pdfModalTitle: "Security Report PDF Preview", openTabBtn: "Naye Tab Mein Kholein", closeBtn: "Band Karein",
        quickSamples: "Quick test samples:",
        shapTitle: "Explainable AI (SHAP Feature Impact)",
        domTitle: "Domain aur Threat Intelligence",
        donutTitle: "Saved Scan Verdict Breakdown",
        trendTitle: "Session Risk Trend",
        benchTitle: "ML Model Benchmarks (Holdout)",
        historyTitle: "Recent aur Account Scan History",
        loadAccountBtn: "Account History Load Karein",
        emptyTable: "History dekhne ke liye upar URL check karein ya sign in karein.",
      }
    };

    const sessionScans = [];
    let currentTableRows = [];
    let activeScanId = null;

    function applyPortalLanguage(lang) {
      const dict = PORTAL_I18N[lang] || PORTAL_I18N.en;
      localStorage.setItem("sentinelai_portal_lang", lang);
      document.querySelectorAll("[data-i18n]").forEach((el) => {
        const k = el.getAttribute("data-i18n");
        if (k && dict[k]) el.textContent = dict[k];
      });
    }

    function renderRiskGauge(score, verdict) {
      const box = document.getElementById("riskGaugeBox");
      const val = score !== null && score !== undefined ? Math.max(0, Math.min(100, Number(score))) : null;
      const color = verdict === "UNSAFE" ? "#ef4444" : verdict === "SUSPICIOUS" ? "#f59e0b" : verdict === "SAFE" ? "#22c55e" : "#94a3b8";
      const arcLen = Math.PI * 56;
      const fillLen = val !== null ? (val / 100) * arcLen : 0;
      box.innerHTML = `
        <svg width="150" height="92" viewBox="0 0 150 92">
          <path d="M 19 78 A 56 56 0 0 1 131 78" fill="none" stroke="#080e1c" stroke-width="14" stroke-linecap="round"/>
          <path d="M 19 78 A 56 56 0 0 1 131 78" fill="none" stroke="${color}" stroke-width="14" stroke-linecap="round" stroke-dasharray="${fillLen.toFixed(1)} ${arcLen.toFixed(1)}"/>
          <text x="75" y="64" text-anchor="middle" fill="#f8fafc" font-size="22" font-weight="800">${val !== null ? val : "N/A"}</text>
          <text x="75" y="82" text-anchor="middle" fill="#94a3b8" font-size="10.5">RISK / 100</text>
        </svg>
      `;
    }

    function renderDonut(container, counts) {
      const items = [
        { key: "SAFE", color: "#22c55e", val: counts.SAFE || 0 },
        { key: "SUSPICIOUS", color: "#f59e0b", val: counts.SUSPICIOUS || 0 },
        { key: "UNSAFE", color: "#ef4444", val: counts.UNSAFE || 0 },
        { key: "INCONCLUSIVE", color: "#64748b", val: counts.INCONCLUSIVE || 0 },
      ];
      const total = items.reduce((a, b) => a + b.val, 0);
      const r = 50, c = 2 * Math.PI * r;
      let offset = 0;
      const circles = total === 0
        ? `<circle cx="68" cy="68" r="${r}" fill="none" stroke="#1e293b" stroke-width="17"></circle>`
        : items.map((it) => {
            const len = (it.val / total) * c;
            const seg = `<circle cx="68" cy="68" r="${r}" fill="none" stroke="${it.color}" stroke-width="17" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 68 68)"></circle>`;
            offset += len;
            return seg;
          }).join("");
      const legend = items.map((it) => {
        const pct = total ? Math.round((it.val / total) * 100) : 0;
        return `<div class="legend-item"><span class="dot" style="background:${it.color}"></span><span>${it.key}: <strong>${it.val}</strong> (${pct}%)</span></div>`;
      }).join("");
      container.innerHTML = `
        <svg width="136" height="136" viewBox="0 0 136 136">
          ${circles}
          <text x="68" y="66" text-anchor="middle" fill="#f8fafc" font-size="20" font-weight="800">${total}</text>
          <text x="68" y="83" text-anchor="middle" fill="#94a3b8" font-size="11">Scans</text>
        </svg>
        <div class="legend">${legend}</div>
      `;
    }

    function renderSessionTrend() {
      const el = document.getElementById("sessionTrendChart");
      const ptsData = sessionScans.filter((s) => s.risk_score !== null && s.risk_score !== undefined).slice(0, 12).reverse();
      if (ptsData.length < 2) {
        el.innerHTML = '<p class="muted" style="margin:26px 0;">Analyze 2 or more URLs above to plot a live session risk trend.</p>';
        return;
      }
      const w = 310, h = 136, px = 22, py = 14, iw = w - px * 2, ih = h - py * 2;
      const pts = ptsData.map((s, i) => {
        const x = px + (i / (ptsData.length - 1)) * iw;
        const sc = Math.max(0, Math.min(100, Number(s.risk_score)));
        const y = py + ih - (sc / 100) * ih;
        return { x, y, sc, domain: s.domain, color: sc >= 70 ? "#ef4444" : sc >= 30 ? "#f59e0b" : "#22c55e" };
      });
      const poly = pts.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
      const area = `${px},${py + ih} ${poly} ${px + iw},${py + ih}`;
      el.innerHTML = `
        <svg width="100%" viewBox="0 0 ${w} ${h}">
          <polygon points="${area}" fill="rgba(56,189,248,0.16)"></polygon>
          <polyline points="${poly}" fill="none" stroke="#38bdf8" stroke-width="2.2"></polyline>
          ${pts.map((p) => `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4" fill="${p.color}" stroke="#0f172a"><title>${p.domain}: ${p.sc}</title></circle>`).join("")}
        </svg>
      `;
    }

    function renderModelChart(modelsObj) {
      const container = document.getElementById("modelChart");
      const rows = Object.entries(modelsObj || {}).map(([name, info]) => {
        const m = info.holdout_test || {};
        const aucPct = Math.round((m.roc_auc || 0) * 100);
        const f1Pct = Math.round((m.f1_score || 0) * 100);
        return `
          <div class="bar-row">
            <span><strong>${name}</strong></span>
            <div class="bar-track"><div class="bar-fill" style="width:${aucPct}%; background:linear-gradient(90deg,#2563eb,#38bdf8);"></div></div>
            <span>${aucPct}% AUC</span>
          </div>
          <div class="muted" style="margin:-2px 0 8px 175px;font-size:11px;">F1: ${f1Pct}% | P: ${Math.round((m.precision||0)*100)}% | R: ${Math.round((m.recall||0)*100)}%</div>
        `;
      }).join("");
      container.innerHTML = rows || '<span class="muted">Metrics unavailable.</span>';
    }

    function renderShapBars(exp) {
      const el = document.getElementById("shapBars");
      if (!exp) { el.innerHTML = '<span class="muted">No SHAP explanation available.</span>'; return; }
      const all = [...(exp.top_risk_increasing || []), ...(exp.top_risk_decreasing || [])];
      if (!all.length) { el.innerHTML = ""; return; }
      const maxAbs = Math.max(...all.map((x) => Math.abs(x.shap_impact)), 0.1);
      el.innerHTML = all.map((item) => {
        const pct = Math.min(100, Math.round((Math.abs(item.shap_impact) / maxAbs) * 100));
        const color = item.shap_impact > 0 ? "#ef4444" : "#22c55e";
        const sign = item.shap_impact > 0 ? "+" : "";
        return `
          <div class="bar-row">
            <span>${item.feature} (${item.value})</span>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%; background:${color};"></div></div>
            <span style="color:${color};font-weight:700;">${sign}${item.shap_impact}</span>
          </div>
        `;
      }).join("");
    }

    function renderRecentTable(items) {
      currentTableRows = items;
      const q = (document.getElementById("tableFilter").value || "").trim().toLowerCase();
      const filtered = q ? items.filter((it) => (it.domain || "").toLowerCase().includes(q) || (it.verdict || "").toLowerCase().includes(q)) : items;
      const tbody = document.getElementById("recentBody");
      if (!filtered.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="muted">No matching scan records.</td></tr>';
        return;
      }
      tbody.innerHTML = filtered.map((it) => `
        <tr>
          <td>${new Date(it.analyzed_at || it.created_at).toLocaleString()}</td>
          <td><strong>${it.domain}</strong></td>
          <td class="mono">${it.sanitized_url}</td>
          <td><span class="verdict-badge ${it.verdict}" style="font-size:11px;padding:3px 9px;">${it.verdict}</span></td>
          <td>${it.risk_score ?? "N/A"}</td>
          <td>
            <button class="secondary preview-row-pdf" data-id="${it.scan_id}" style="padding:4px 9px;font-size:11.5px;">View</button>
            <a class="privacy-pill" style="text-decoration:none;display:inline-block;padding:4px 9px;font-size:11.5px;" href="/api/v1/analyze/${encodeURIComponent(it.scan_id)}/report?download=true">Save</a>
          </td>
        </tr>
      `).join("");
      tbody.querySelectorAll(".preview-row-pdf").forEach((btn) => {
        btn.addEventListener("click", () => openPdfPreview(btn.dataset.id));
      });
    }

    let previewScanId = null;
    function openPdfPreview(scanId) {
      if (!scanId) return;
      previewScanId = scanId;
      document.getElementById("pdfPreviewFrame").src = `/api/v1/analyze/${encodeURIComponent(scanId)}/report`;
      document.getElementById("pdfPreviewModal").style.display = "flex";
    }

    async function analyzeTarget(url) {
      if (!url) return;
      const btn = document.getElementById("analyzeBtn");
      btn.disabled = true;
      try {
        const resp = await fetch("/api/v1/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url, source: "web_dashboard", include_explanation: true, include_domain_intel: true, include_threat_details: true }),
        });
        const data = await resp.json();
        if (!resp.ok) { alert(data.detail || "Analyze failed"); return; }

        activeScanId = data.scan_id;
        document.getElementById("resultHero").style.display = "grid";
        document.getElementById("detailGrid").style.display = "grid";
        document.getElementById("viewPdfBtn").style.display = "inline-block";
        document.getElementById("pdfBtn").style.display = "inline-block";

        const badge = document.getElementById("verdictBadge");
        badge.textContent = data.verdict;
        badge.className = `verdict-badge ${data.verdict}`;
        document.getElementById("verdictMeta").textContent = `Confidence: ${data.model_confidence ? Math.round(data.model_confidence * 100) + "%" : "N/A"}`;
        document.getElementById("verdictDomain").textContent = data.sanitized_url;

        const bd = data.score_breakdown || {};
        document.getElementById("breakdownChips").innerHTML = [
          `<div class="b-chip">ML Risk (M): <strong>${bd.ml_risk ?? "N/A"}</strong></div>`,
          `<div class="b-chip">Threat (T): <strong>${bd.threat_risk ?? "UNKNOWN"}</strong></div>`,
          `<div class="b-chip">Indicators (D): <strong>${bd.domain_indicator_risk ?? "N/A"}</strong></div>`,
        ].join("");

        renderRiskGauge(data.risk_score, data.verdict);
        renderShapBars(data.explanation);
        document.getElementById("reasonsList").innerHTML = (data.reasons || []).map((r) => `<li>${r}</li>`).join("");

        const di = data.domain_intelligence || {};
        const rdap = di.rdap || {};
        const dns = di.dns || {};
        const tls = di.tls || {};
        const th = data.threat_intelligence || {};
        document.getElementById("domainIntelBox").innerHTML = [
          `<p><strong>Status:</strong> ${di.status || "unavailable"}</p>`,
          `<p><strong>RDAP Age:</strong> ${rdap.domain_age_days ?? "Unavailable"} days (Reg: ${rdap.registration_date || "Unavailable"})</p>`,
          `<p><strong>DNS IPs:</strong> ${(dns.resolved_ips || []).join(", ") || "Unavailable"}</p>`,
          `<p><strong>TLS Issuer:</strong> ${tls.issuer_organization || "Unavailable"}</p>`,
          `<p><strong>Threat Feed:</strong> ${th.source || "N/A"} (${th.match_status || "unknown"})</p>`,
        ].join("");

        sessionScans.unshift(data);
        renderSessionTrend();
        renderRecentTable(sessionScans);
      } finally {
        btn.disabled = false;
      }
    }

    async function loadOverview() {
      const [h, s, m] = await Promise.all([
        fetch("/api/v1/health").then((r) => r.json()),
        fetch("/api/v1/dashboard/stats").then((r) => r.json()),
        fetch("/api/v1/model/metrics").then((r) => r.json()),
      ]);
      document.getElementById("kpiStatus").textContent = h.status === "ok" ? "Online" : "Offline";
      document.getElementById("headerStatusText").textContent = h.status === "ok" ? "API Online" : "Offline";
      document.getElementById("kpiModel").textContent = (m.selected_model || "N/A").toUpperCase();
      const selMetrics = m.models?.[m.selected_model]?.holdout_test;
      document.getElementById("kpiAuc").textContent = selMetrics ? `${Math.round(selMetrics.roc_auc * 1000) / 10}%` : "N/A";
      document.getElementById("kpiScans").textContent = s.total_saved_scans ?? 0;
      document.getElementById("kpiThreats").textContent = s.threat_cache_count ?? 0;
      renderDonut(document.getElementById("donutChart"), s.verdict_counts || {});
      renderModelChart(m.models || {});
      renderSessionTrend();
    }

    document.getElementById("analyzeBtn").addEventListener("click", () => analyzeTarget(document.getElementById("urlInput").value.trim()));
    document.querySelectorAll(".sample-chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("urlInput").value = btn.dataset.url;
        analyzeTarget(btn.dataset.url);
      });
    });

    document.getElementById("viewPdfBtn").addEventListener("click", () => openPdfPreview(activeScanId));

    document.getElementById("pdfBtn").addEventListener("click", () => {
      if (activeScanId) window.location.href = `/api/v1/analyze/${encodeURIComponent(activeScanId)}/report?download=true`;
    });

    document.getElementById("modalOpenTabBtn").addEventListener("click", () => {
      if (previewScanId) window.open(`/api/v1/analyze/${encodeURIComponent(previewScanId)}/report`, "_blank");
    });

    document.getElementById("modalDownloadPdfBtn").addEventListener("click", () => {
      if (previewScanId) window.location.href = `/api/v1/analyze/${encodeURIComponent(previewScanId)}/report?download=true`;
    });

    document.getElementById("closePdfModalBtn").addEventListener("click", () => {
      document.getElementById("pdfPreviewModal").style.display = "none";
      document.getElementById("pdfPreviewFrame").src = "about:blank";
    });

    document.getElementById("tableFilter").addEventListener("input", () => renderRecentTable(currentTableRows));

    document.getElementById("loginBtn").addEventListener("click", async () => {
      const email = document.getElementById("loginEmail").value.trim();
      const password = document.getElementById("loginPass").value;
      const loginResp = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      if (!loginResp.ok) { alert("Login failed"); return; }
      const token = (await loginResp.json()).access_token;
      const hist = await fetch("/api/v1/history", { headers: { Authorization: `Bearer ${token}` } }).then((r) => r.json());
      renderRecentTable(hist.items || []);
    });

    const savedLang = localStorage.getItem("sentinelai_portal_lang") || "en";
    const langSel = document.getElementById("portalLangSelect");
    langSel.value = savedLang;
    applyPortalLanguage(savedLang);
    langSel.addEventListener("change", () => applyPortalLanguage(langSel.value));

    loadOverview();
  </script>
</body>
</html>
"""


@router.get("/dashboard", response_class=HTMLResponse)
def web_dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_HTML)
