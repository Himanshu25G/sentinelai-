"""
Self-Contained Web Reports & Analytics Dashboard (GET /dashboard).
Provides interactive URL analysis, ML model comparison charts,
saved scan history visualization (when opted-in), and graphical PDF downloads.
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
  <title>SentinelAI — Security Reports &amp; Analytics</title>
  <style>
    :root {
      --bg: #070c17;
      --surface: #0f172a;
      --surface-2: #162033;
      --border: #1e293b;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --green: #22c55e;
      --amber: #f59e0b;
      --red: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: radial-gradient(circle at top right, #0f1e3a 0%, var(--bg) 60%);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      font-size: 14px;
    }
    .wrap { max-width: 1180px; margin: 0 auto; padding: 26px; display: flex; flex-direction: column; gap: 22px; }
    .topbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }
    .topbar h1 { margin: 0; font-size: 22px; color: #f8fafc; }
    .topbar p { margin: 4px 0 0 0; color: var(--muted); font-size: 13px; }
    .pill-nav { display: flex; gap: 10px; }
    .nav-link { color: var(--accent); text-decoration: none; border: 1px solid var(--border); background: var(--surface); padding: 7px 12px; border-radius: 8px; font-size: 12.5px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; }
    .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
    .kpi .label { font-size: 12px; color: var(--muted); }
    .kpi .val { font-size: 26px; font-weight: 800; margin-top: 6px; color: #f8fafc; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 18px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 18px; display: flex; flex-direction: column; gap: 12px; }
    .card h2 { margin: 0; font-size: 16px; color: var(--accent); }
    .row { display: flex; gap: 8px; flex-wrap: wrap; }
    input[type="text"], input[type="email"], input[type="password"] {
      flex: 1; min-width: 220px; background: #090f1d; color: #f8fafc;
      border: 1px solid #334155; border-radius: 8px; padding: 9px 12px; font-size: 13.5px;
    }
    button {
      background: #2563eb; color: #fff; border: none; border-radius: 8px;
      padding: 9px 15px; font-weight: 600; cursor: pointer; font-size: 13px;
    }
    button.secondary { background: var(--surface-2); border: 1px solid #334155; color: var(--text); }
    .verdict-banner { display: none; align-items: center; justify-content: space-between; gap: 12px; padding: 14px; border-radius: 10px; background: var(--surface-2); border-left: 5px solid var(--accent); }
    .verdict-badge { padding: 6px 14px; border-radius: 999px; font-weight: 800; font-size: 14px; }
    .SAFE { background: #16a34a; color: #fff; }
    .SUSPICIOUS { background: #b45309; color: #fef3c7; }
    .UNSAFE { background: #dc2626; color: #fff; }
    .INCONCLUSIVE { background: #334155; color: #f1f5f9; }
    .bar-row { display: grid; grid-template-columns: 165px 1fr 56px; align-items: center; gap: 10px; margin: 5px 0; font-size: 12.5px; }
    .bar-track { height: 10px; background: #090f1d; border-radius: 999px; overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; }
    .muted { color: var(--muted); font-size: 12.5px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .donut-wrap { display: flex; align-items: center; gap: 22px; flex-wrap: wrap; }
    .legend { display: flex; flex-direction: column; gap: 7px; font-size: 13px; }
    .legend-item { display: flex; align-items: center; gap: 8px; }
    .dot { width: 11px; height: 11px; border-radius: 3px; display: inline-block; }
  </style>
</head>
<body>
  <div class="wrap">
    <header class="topbar">
      <div>
        <h1>SentinelAI — Security Reports &amp; Analytics Portal</h1>
        <p>Live URL risk inspection, ML model benchmarks, visual graphs, and downloadable PDF reports.</p>
      </div>
      <div class="pill-nav">
        <span class="nav-link">Privacy-First Mode</span>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi"><div class="label">Backend Status</div><div class="val" id="kpiStatus">...</div></div>
      <div class="kpi"><div class="label">Selected ML Model</div><div class="val" id="kpiModel">...</div></div>
      <div class="kpi"><div class="label">Holdout ROC-AUC</div><div class="val" id="kpiAuc">...</div></div>
      <div class="kpi"><div class="label">Saved Scans (Backend)</div><div class="val" id="kpiScans">0</div></div>
      <div class="kpi"><div class="label">Threat Cache Entries</div><div class="val" id="kpiThreats">0</div></div>
    </section>

    <section class="card">
      <h2>Inspect a URL &amp; Generate Graphical PDF Report</h2>
      <div class="row">
        <input type="text" id="urlInput" placeholder="https://example.com" value="https://www.wikipedia.org" />
        <button id="analyzeBtn">Analyze URL</button>
        <button id="pdfBtn" class="secondary" style="display:none;">Download Graphical PDF</button>
      </div>
      <div id="verdictBanner" class="verdict-banner">
        <div>
          <span id="verdictBadge" class="verdict-badge">SAFE</span>
          <span id="verdictMeta" style="margin-left:10px; font-weight:600;"></span>
        </div>
        <div id="verdictDomain" class="muted"></div>
      </div>
      <div id="shapBars"></div>
      <ul id="reasonsList" class="muted" style="margin:0; padding-left:18px;"></ul>
    </section>

    <div class="grid-2">
      <section class="card">
        <h2>Backend Saved Scan Verdict Breakdown</h2>
        <div id="donutChart" class="donut-wrap"></div>
      </section>

      <section class="card">
        <h2>ML Model Benchmark Comparison (Holdout Test)</h2>
        <div id="modelChart"></div>
      </section>
    </div>

    <section class="card">
      <h2>Recent Analyzed URLs (Session &amp; Opt-In Account History)</h2>
      <div class="row">
        <input type="email" id="loginEmail" placeholder="Optional account email for saved backend history" />
        <input type="password" id="loginPass" placeholder="Password" />
        <button id="loginBtn" class="secondary">Load Account History</button>
      </div>
      <table>
        <thead>
          <tr><th>Time</th><th>Domain</th><th>Sanitized URL</th><th>Verdict</th><th>Risk</th><th>Report</th></tr>
        </thead>
        <tbody id="recentBody">
          <tr><td colspan="6" class="muted">Analyze a URL above or sign in to view saved history.</td></tr>
        </tbody>
      </table>
    </section>
  </div>

  <script>
    const sessionScans = [];
    let activeScanId = null;
    let authToken = null;

    function renderDonut(container, counts) {
      const items = [
        { key: "SAFE", color: "#22c55e", val: counts.SAFE || 0 },
        { key: "SUSPICIOUS", color: "#f59e0b", val: counts.SUSPICIOUS || 0 },
        { key: "UNSAFE", color: "#ef4444", val: counts.UNSAFE || 0 },
        { key: "INCONCLUSIVE", color: "#64748b", val: counts.INCONCLUSIVE || 0 },
      ];
      const total = items.reduce((a, b) => a + b.val, 0);
      const r = 54, c = 2 * Math.PI * r;
      let offset = 0;
      const circles = total === 0
        ? `<circle cx="70" cy="70" r="${r}" fill="none" stroke="#1e293b" stroke-width="18"></circle>`
        : items.map((it) => {
            const len = (it.val / total) * c;
            const seg = `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${it.color}" stroke-width="18" stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 70 70)"></circle>`;
            offset += len;
            return seg;
          }).join("");
      const legend = items.map((it) =>
        `<div class="legend-item"><span class="dot" style="background:${it.color}"></span><span>${it.key}: <strong>${it.val}</strong></span></div>`
      ).join("");
      container.innerHTML = `
        <svg width="140" height="140" viewBox="0 0 140 140">
          ${circles}
          <text x="70" y="68" text-anchor="middle" fill="#f8fafc" font-size="20" font-weight="800">${total}</text>
          <text x="70" y="86" text-anchor="middle" fill="#94a3b8" font-size="11">Scans</text>
        </svg>
        <div class="legend">${legend}</div>
      `;
    }

    function renderModelChart(modelsObj) {
      const container = document.getElementById("modelChart");
      const rows = Object.entries(modelsObj || {}).map(([name, info]) => {
        const m = info.holdout_test || {};
        const f1Pct = Math.round((m.f1_score || 0) * 100);
        const aucPct = Math.round((m.roc_auc || 0) * 100);
        return `
          <div class="bar-row">
            <span><strong>${name}</strong></span>
            <div class="bar-track"><div class="bar-fill" style="width:${aucPct}%; background:linear-gradient(90deg,#2563eb,#38bdf8);"></div></div>
            <span>${aucPct}% AUC</span>
          </div>
          <div class="muted" style="margin:-2px 0 8px 175px;font-size:11.5px;">F1: ${f1Pct}% | Precision: ${Math.round((m.precision||0)*100)}% | Recall: ${Math.round((m.recall||0)*100)}%</div>
        `;
      }).join("");
      container.innerHTML = rows || '<span class="muted">Metrics unavailable.</span>';
    }

    function renderShapBars(exp) {
      const el = document.getElementById("shapBars");
      if (!exp) { el.innerHTML = ""; return; }
      const all = [...(exp.top_risk_increasing || []), ...(exp.top_risk_decreasing || [])];
      if (!all.length) { el.innerHTML = ""; return; }
      const maxAbs = Math.max(...all.map((x) => Math.abs(x.shap_impact)), 0.1);
      el.innerHTML = '<div style="font-weight:600;margin-bottom:4px;">Explainable AI (Top SHAP Feature Impacts)</div>' +
        all.map((item) => {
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
      const tbody = document.getElementById("recentBody");
      if (!items.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="muted">No scans recorded yet.</td></tr>';
        return;
      }
      tbody.innerHTML = items.map((it) => `
        <tr>
          <td>${new Date(it.analyzed_at || it.created_at).toLocaleString()}</td>
          <td>${it.domain}</td>
          <td>${it.sanitized_url}</td>
          <td><span class="verdict-badge ${it.verdict}" style="font-size:11px;padding:3px 9px;">${it.verdict}</span></td>
          <td>${it.risk_score ?? "N/A"}</td>
          <td><a class="nav-link" href="/api/v1/analyze/${encodeURIComponent(it.scan_id)}/report" target="_blank">PDF</a></td>
        </tr>
      `).join("");
    }

    async function loadOverview() {
      const [h, s, m] = await Promise.all([
        fetch("/api/v1/health").then((r) => r.json()),
        fetch("/api/v1/dashboard/stats").then((r) => r.json()),
        fetch("/api/v1/model/metrics").then((r) => r.json()),
      ]);
      document.getElementById("kpiStatus").textContent = h.status === "ok" ? "Online" : "Offline";
      document.getElementById("kpiModel").textContent = (m.selected_model || "N/A").toUpperCase();
      const selMetrics = m.models?.[m.selected_model]?.holdout_test;
      document.getElementById("kpiAuc").textContent = selMetrics ? `${Math.round(selMetrics.roc_auc * 1000) / 10}%` : "N/A";
      document.getElementById("kpiScans").textContent = s.total_saved_scans ?? 0;
      document.getElementById("kpiThreats").textContent = s.threat_cache_count ?? 0;
      renderDonut(document.getElementById("donutChart"), s.verdict_counts || {});
      renderModelChart(m.models || {});
    }

    document.getElementById("analyzeBtn").addEventListener("click", async () => {
      const url = document.getElementById("urlInput").value.trim();
      if (!url) return;
      const resp = await fetch("/api/v1/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, source: "web_dashboard", include_explanation: true, include_domain_intel: true, include_threat_details: true }),
      });
      const data = await resp.json();
      if (!resp.ok) { alert(data.detail || "Analyze failed"); return; }
      activeScanId = data.scan_id;
      const banner = document.getElementById("verdictBanner");
      banner.style.display = "flex";
      const badge = document.getElementById("verdictBadge");
      badge.textContent = data.verdict;
      badge.className = `verdict-badge ${data.verdict}`;
      document.getElementById("verdictMeta").textContent = `Risk: ${data.risk_score ?? "N/A"}/100 | Confidence: ${data.model_confidence ? Math.round(data.model_confidence * 100) + "%" : "N/A"}`;
      document.getElementById("verdictDomain").textContent = data.sanitized_url;
      document.getElementById("pdfBtn").style.display = "inline-block";
      renderShapBars(data.explanation);
      document.getElementById("reasonsList").innerHTML = (data.reasons || []).map((r) => `<li>${r}</li>`).join("");
      sessionScans.unshift(data);
      renderRecentTable(sessionScans);
    });

    document.getElementById("pdfBtn").addEventListener("click", () => {
      if (activeScanId) window.open(`/api/v1/analyze/${encodeURIComponent(activeScanId)}/report`, "_blank");
    });

    document.getElementById("loginBtn").addEventListener("click", async () => {
      const email = document.getElementById("loginEmail").value.trim();
      const password = document.getElementById("loginPass").value;
      const loginResp = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      if (!loginResp.ok) { alert("Login failed"); return; }
      authToken = (await loginResp.json()).access_token;
      const hist = await fetch("/api/v1/history", { headers: { Authorization: `Bearer ${authToken}` } }).then((r) => r.json());
      renderRecentTable(hist.items || []);
    });

    loadOverview();
  </script>
</body>
</html>
"""


@router.get("/dashboard", response_class=HTMLResponse)
def web_dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_HTML)
