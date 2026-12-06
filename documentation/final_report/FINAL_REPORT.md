# SentinelAI — Final Implementation & Technical Report

## 1. Executive Summary
**SentinelAI** is a privacy-first, AI-powered Google Chrome / Chromium (Manifest V3) security extension paired with a FastAPI risk assessment backend, an XGBoost phishing URL classifier trained on real-world URLs, on-demand `shap.TreeExplainer` explainability, RDAP/DNS/TLS domain intelligence, pre-click link-hover verdict tooltips, interactive visual dashboards, and 2-page graphical PDF reports.

---

## 2. Implemented Architecture & Components

### 2.1 Chrome Manifest V3 Extension (`extension/`)
- **Service Worker (`background/service-worker.js`):**
  - Registers all listeners synchronously at startup (`onInstalled`, `onStartup`, `alarms.onAlarm`, `webNavigation.onCommitted`, `webNavigation.onHistoryStateUpdated`, `tabs.onUpdated`, `tabs.onRemoved`, `runtime.onMessage`).
  - Filters strictly to top-level `http://` and `https://` URLs while exempting loopback/backend origins (`127.0.0.1`, `localhost`).
  - Suppresses duplicate automatic scans, persists per-tab state in `chrome.storage.session`, caches verdicts for 15 minutes, and updates high-contrast toolbar badges (`OK`, `!`, `!!`, `?`, `OFF`).
  - Operates in **warn-first non-blocking mode by default**; opt-in interstitial & dynamic/static Declarative Net Request (`DNR`) blocking + temporary 15-minute `Continue Anyway` overrides are available in Settings.
- **Pre-Click Link-Hover Preview (`content/link-hover.js`):**
  - Renders a glassmorphic floating verdict tooltip inside an isolated closed Shadow DOM (`pointer-events: none`) after a 180ms hover debounce.
  - Uses per-page memory caching + service-worker deduplication with `save_history: false` so hovering never pollutes Scan History.
- **Popup (`popup/popup.html`, `popup.css`, `popup.js`):**
  - Automatically scans the active tab on open if not yet cached, displays a prominent color-coded verdict card, supports manual URL analysis, and loads Explainable AI + Domain Intelligence + PDF downloads strictly on demand (**View Full Analysis**).
- **Visited Sites, Visual Reports & Settings (`options/options.html`, `options.css`, `options.js`):**
  - Displays KPI cards, three inline SVG graphs (Verdict Distribution Donut, Recent Visits Risk Trend Line/Area graph, Top Visited Domains bar chart), and a searchable/filterable/deletable Visited Sites table with an interactive SHAP + Domain Intelligence details modal.
- **API Client & Resilience (`scripts/api.js`, `scripts/storage.js`, `scripts/url-utils.js`):**
  - Enforces request timeouts, strips query strings and fragments before storage, and automatically falls back between local ports `8001` and `8000` if one is occupied.

### 2.2 Machine Learning & Explainability (`ml/`)
- **Real Dataset & Provenance (`ml/dataset/`):**
  - Built from `pirocheto/phishing-url` (`11,429` deduplicated real URLs: `5,715` legitimate, `5,714` phishing).
  - UCI #967 (`PhiUSIIL`) was audited and excluded because 100% of its legitimate records were root-level `https://www.*` addresses (`has_path=0.000`), which biased URL-only classifiers against legitimate subpages.
- **Feature Engineering (`ml/feature_extraction.py`):**
  - Extracts 28 deterministic lexical, hostname, and structural features (URL/hostname/path/query lengths, digit count/ratio, special characters, Shannon host/path entropy, IP-literal check, subdomain count ignoring standard `www.`, suspicious TLDs, Punycode, HTTPS, URL shorteners, credential keywords, brand impersonation, non-standard ports, double-slash redirects).
- **Zero-Leakage Splitting (`ml/preprocessing.py`):**
  - Domain-grouped `GroupShuffleSplit` on `registered_domain`: Train = `8,028`, Validation = `1,879`, Holdout Test = `1,522` (zero domain overlap).
- **Model Comparison & Selection (`ml/train.py`, `ml/saved_model/evaluation_report.json`):**

| Model | Role | Precision | Recall | F1-Score | ROC-AUC | FPR |
|---|---|---:|---:|---:|---:|---:|
| Logistic Regression | Baseline | 0.8542 | 0.7232 | 0.7832 | 0.8994 | 0.1159 |
| Decision Tree | Interpretable comparison | 0.8479 | 0.6431 | 0.7315 | 0.8633 | 0.1083 |
| Random Forest | Primary candidate | 0.8551 | 0.7286 | 0.7868 | 0.9091 | 0.1159 |
| **XGBoost (Selected)** | **Advanced comparison** | **0.8662** | **0.7381** | **0.7971** | **0.9088** | **0.1070** |

- **Explainable AI (`backend/app/ml/explainer.py`):**
  - Computes on-demand feature contributions using `shap.TreeExplainer` (with native XGBoost `pred_contribs=True` fallback) and explicitly surfaces statistical limitations.

### 2.3 FastAPI Backend, Risk Engine & Database (`backend/`)
- **API Endpoints (`/api/v1` + `/dashboard`):**
  - `POST /api/v1/analyze`, `GET /api/v1/analyze/{scan_id}`, `GET /api/v1/analyze/{scan_id}/report`, `GET/DELETE /api/v1/history`, `POST /api/v1/feedback`, `GET /api/v1/dashboard/stats`, `GET /api/v1/threats/check`, `GET /api/v1/health`, `GET /api/v1/model/metrics`, `POST /api/v1/auth/*`, `GET/PUT /api/v1/preferences`, and `GET /dashboard`.
- **Risk Fusion (`backend/app/services/risk_engine.py`):**
  - `R = 0.50M + 0.30T + 0.20D` (`0–29 SAFE`, `30–69 SUSPICIOUS`, `70–100 UNSAFE`), re-normalizing available weights when external threat intel is `UNKNOWN`, overriding to `UNSAFE` on confirmed malicious threat matches, and returning `INCONCLUSIVE` when ML confidence is uncertain (`0.35–0.65`), ML is unavailable, or reserved `.invalid`/`.local` domains lack overt attack signals.
- **Graphical PDF Reports (`backend/app/services/pdf_report.py`):**
  - Generates a 2-page A4 `%PDF-1.4` report featuring a Risk Score Breakdown horizontal bar chart and an Explainable AI TreeSHAP diverging bar chart.
- **Database & Privacy (`backend/app/database/mongo.py`, `repositories.py`):**
  - Implements `users`, `user_preferences`, `scans`, `threat_intelligence`, `feedback`, and short-lived `ephemeral_scans` via PyMongo with automatic local JSON fallback (`backend/data/local_db.json`). Scan History is OFF by default and strips query strings/fragments before saving.
- **Security Hardening (`backend/app/main.py`, `config.py`):**
  - `APP_ENV=production` disables `/docs`, `/redoc`, and `/openapi.json`; `/dashboard` never links `/docs`; strict CORS origins and security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) are enforced.

---

## 3. Known Limitations & Production Readiness Next Steps
- **URL-Only Classifier:** Does not inspect live webpage HTML/DOM; compromised legitimate domains without deceptive URLs rely on threat intelligence feeds.
- **Production Deployment Checklist:** Configure HTTPS hosting, strong `JWT_SECRET_KEY`, `APP_ENV=production`, managed MongoDB Atlas with TTL indexes, Redis-backed distributed rate limiting, live threat-feed API keys (`URLHAUS_AUTH_KEY`), and Chrome Web Store permission disclosures.
