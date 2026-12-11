# SentinelAI — AI-Powered Real-Time Website Security Chrome Extension

SentinelAI is a privacy-conscious Google Chrome / Brave (Manifest V3) extension backed by a FastAPI risk engine, an XGBoost/Scikit-learn phishing URL classifier trained on real-world URLs with on-demand `shap.TreeExplainer` attributions, threat & domain intelligence (RDAP, DNS, TLS), pre-click link-hover tooltips, visual activity reports, and downloadable graphical PDF security reports.

## Product Principle
> **Automatic protection with user-controlled information.**  
> Essential URL security checks run automatically in the background (when enabled), while Explainable AI (SHAP), Domain Intelligence, Visited Sites / Scan History, and graphical PDF reports appear only when requested or explicitly enabled.

---

## Key Features
- **Real-Time & Auto-Open Tab Protection:** Monitors `webNavigation.onCommitted`, SPA `onHistoryStateUpdated`, and `tabs.onUpdated`, plus auto-scans the active tab on popup open when not yet cached.
- **Pre-Click Link-Hover Verdict Preview:** Hovering over any external HTTP/HTTPS link renders an isolated Shadow DOM tooltip near the cursor showing the verdict (`SAFE`, `SUSPICIOUS`, `UNSAFE`, `INCONCLUSIVE`), risk score, and main reason without touching host-page styles or polluting Scan History.
- **Non-Blocking Warn-First Default:** Shows high-contrast toolbar badges and prominent popup verdicts without hijacking or blocking tabs unless the user explicitly opts into **Block & Redirect UNSAFE Websites** (interstitial + dynamic/static DNR rules) in Settings. Loopback (`127.0.0.1`, `localhost`) URLs are automatically exempted from background scanning.
- **On-Demand Explainable AI & Domain Intelligence:** Computes `shap.TreeExplainer` feature impacts and RDAP/DNS/TLS lookups only when requested via **View Full Analysis** or **Details**.
- **Visual Activity Reports & Graphical PDFs:**
  - Extension **Visited Sites & Reports** dashboard (`options.html`) with KPI cards, Verdict Distribution Donut, Risk Score Trend Line/Area graph, Top Visited Domains bar chart, and a SHAP/Domain detail modal (enabled only on opt-in; query strings & fragments stripped before storage).
  - Backend **Web Reports Portal** (`/dashboard`) with live URL analyzer, model benchmark comparison, and saved history viewer.
  - 2-page **Graphical A4 PDF Reports** (`GET /api/v1/analyze/{scan_id}/report`) with Risk Score Breakdown and TreeSHAP diverging bar charts.
- **Production Hardening:** Disables `/docs`, `/redoc`, and `/openapi.json` automatically when `APP_ENV=production`, enforces strict CORS origins, and sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.

---

## Repository Structure

```text
SENTINELAI/
├── extension/                    # Chrome / Brave Manifest V3 extension
│   ├── manifest.json
│   ├── background/service-worker.js
│   ├── content/link-hover.js     # Isolated Shadow DOM pre-click hover verdict tooltip
│   ├── popup/                    # Prominent verdict card, manual scan & on-demand full analysis
│   ├── warning/                  # Optional unsafe interstitial + Go Back / Continue Anyway
│   ├── options/                  # Settings, privacy controls, SVG graphs & Visited Sites log
│   ├── scripts/                  # api.js (8001/8000 fallback), storage.js, url-utils.js
│   ├── rules/static-rules.json   # Static DNR rules (disabled by default until opted in)
│   └── assets/icons/             # Extension icons (16, 48, 128)
├── backend/                      # FastAPI REST API (/api/v1) & Web Portal (/dashboard)
│   ├── app/main.py               # App factory, security headers, CORS, conditional docs
│   ├── app/config.py             # Environment config & production mode flags
│   ├── app/routes/               # analyze, history, feedback, auth, system, dashboard_ui
│   ├── app/services/             # risk_engine, ml_service, threat_intel, domain_intel, pdf_report, auth_service
│   ├── app/ml/                   # feature_extraction wrapper + SHAP TreeExplainer
│   ├── app/database/             # MongoDB manager (PyMongo + local JSON fallback) & repositories
│   ├── app/schemas/              # Pydantic request/response schemas
│   └── requirements.txt
├── ml/                           # Offline ML pipeline
│   ├── dataset/                  # fetch_real_dataset.py, urls_dataset.csv (63.4k), PROVENANCE.md
│   ├── notebooks/                # eda_and_model_comparison.py
│   ├── feature_extraction.py     # Canonical 40-feature extractor (+ 3-view char n-gram)
│   ├── preprocessing.py          # Deduplication + zero-leakage domain-grouped splits
│   ├── train.py                  # LightGBM, XGBoost, RF, Extra Trees, LR, DT + GroupKFold OOF
│   └── saved_model/              # sentinel_model.joblib, evaluation_report.json, feature_schema.json
├── tests/                        # Pytest (12 tests) & Node.js extension tests
├── documentation/                # Synopsis, Mermaid diagrams, test plan, final report
└── .env.example
```

---

## Quick Start

### 1. Create & Activate Virtual Environment + Install Dependencies
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
```

### 2. Train / Verify the ML Pipeline (Optional — pre-trained real-dataset model included)
```bash
python ml/dataset/fetch_real_dataset.py
python ml/preprocessing.py
python ml/train.py
```

### 3. Start the FastAPI Backend
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8001
```
- **Web Reports Portal:** `http://127.0.0.1:8001/dashboard`
- **Health Check:** `http://127.0.0.1:8001/api/v1/health`
- **Swagger Docs (development only):** `http://127.0.0.1:8001/docs` *(automatically disabled when `APP_ENV=production`)*
- **Database:** Uses MongoDB automatically when `MONGO_URI` is reachable; otherwise falls back seamlessly to `backend/data/local_db.json`.

### 4. Load the Extension (Manifest V3)
1. Open `chrome://extensions` (or `brave://extensions`) and enable **Developer mode**.
2. Click **Load unpacked** and select `extension/`.
3. Pin **SentinelAI** to your toolbar; click **Visited Sites & Reports** in the popup footer to view graphs or opt into Scan History.

### 5. Run Automated Tests
```powershell
.\.venv\Scripts\python.exe -m pytest -v
node tests/test_extension.mjs
```

---

## Key Safeguards & Limitations
- SentinelAI provides an **automated risk assessment**, never a guarantee of safety.
- Missing/unavailable intelligence, unverified `.invalid`/`.local` domains without overt attack signals, or uncertain ML probabilities (`0.35–0.65`) return **`INCONCLUSIVE`**, and offline backend errors return **`ANALYSIS UNAVAILABLE`**, never **`SAFE`**.
- Scan History is **OFF by default**, strips query strings and fragments before persistence, and supports search, filtering, single-item deletion, and full clearing.
