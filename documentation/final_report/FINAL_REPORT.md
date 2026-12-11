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
  - Built from `pirocheto/phishing-url` (`11.4k`), `alexkstern/phishing_urls` (`24k`, symmetric scheme), `Razvan27/remla_phishing_url` (`21.5k` scheme-matched HTTP/HTTPS), and active `OpenPhish` + `Phishing.Database` (`6.5k` HTTPS phishing) -> **`63,399` deduplicated real URLs** (`31,710` legitimate, `31,689` phishing).
  - UCI #967 (`PhiUSIIL`) was excluded for `has_path=0.000` root-only shortcut bias, and `kmack/Phishing_urls` was excluded after audit uncovered ~15–18% noisy labels.
  - Also builds local `backend/data/tranco_top_domains.txt` (`150,000` domains) and `backend/data/threat_feeds_snapshot.json` (`25,300` active phishing URLs / `10,842` malicious hosts).
- **Feature Engineering (`ml/feature_extraction.py`):**
  - Extracts 40 deterministic lexical, hostname, hosting/DDNS, and DGA structural features combined with 3 regularized leak-free 5-fold `GroupKFold` out-of-fold Character N-Gram TF-IDF views (`host`, `path`, `full` -> `43` hybrid multiview features, `min_df=6`, `C=1.0`) for the `v4.0.0-multiview-lgbm-ensemble` pipeline.
- **Zero-Leakage Splitting (`ml/preprocessing.py`):**
  - Domain-grouped `GroupShuffleSplit` on `registered_domain`: Train = `45,033`, Validation = `8,998`, Holdout Test = `9,368` (zero domain overlap).
- **Model Comparison & Selection (`ml/train.py`, `ml/saved_model/evaluation_report.json`):**

| Model | Role | Precision | Recall | F1-Score | ROC-AUC | FPR |
|---|---|---:|---:|---:|---:|---:|
| Char N-Gram (3-View TF-IDF) | Multi-view URL sequence sub-models | 0.9451 | 0.9028 | 0.9234 | 0.9794 | 0.0517 |
| Logistic Regression | Baseline (hybrid multiview) | 0.9518 | 0.9305 | 0.9410 | 0.9838 | 0.0464 |
| Decision Tree | Interpretable comparison (hybrid multiview) | 0.9452 | 0.9129 | 0.9288 | 0.9752 | 0.0521 |
| Random Forest | Bagged trees comparison (regularized) | 0.9536 | 0.9292 | 0.9413 | 0.9853 | 0.0445 |
| Extra Trees | Randomized trees comparison (regularized) | 0.9551 | 0.9243 | 0.9394 | 0.9849 | 0.0428 |
| XGBoost (GroupKFold tuned) | Regularized gradient boosted trees | 0.9576 | 0.9370 | 0.9472 | 0.9873 | 0.0409 |
| **LightGBM (Selected)** | **GroupKFold tuned (Val 95.01% / Holdout 94.72%)** | **0.9555** | **0.9372** | **0.9462** | **0.9874** | **0.0430** |
| Hybrid Ensemble (OOF-weighted) | Soft-voting (LGB 0.50 + XGB 0.25 + RF 0.15 + ET 0.10) | 0.9561 | 0.9370 | 0.9464 | 0.9873 | 0.0424 |

- **Explainable AI (`backend/app/ml/explainer.py`):**
  - Computes on-demand feature contributions using `shap.TreeExplainer` (with native XGBoost `pred_contribs=True` fallback) and explicitly surfaces statistical limitations.

### 2.3 FastAPI Backend, Risk Engine & Database (`backend/`)
- **API Endpoints (`/api/v1` + `/dashboard`):**
  - `POST /api/v1/analyze`, `GET /api/v1/analyze/{scan_id}`, `GET /api/v1/analyze/{scan_id}/report`, `GET/DELETE /api/v1/history`, `POST /api/v1/feedback`, `GET /api/v1/dashboard/stats`, `GET /api/v1/threats/check`, `GET /api/v1/health`, `GET /api/v1/model/metrics`, `POST /api/v1/auth/*`, `GET/PUT /api/v1/preferences`, and `GET /dashboard`.
- **Risk Fusion (`backend/app/services/risk_engine.py`):**
  - `R = 0.50M + 0.30T + 0.20D` (`0–29 SAFE`, `30–69 SUSPICIOUS`, `70–100 UNSAFE`), checking in-memory OpenPhish/Phishing.Database threat snapshots + Tranco top-50k domain reputation (excluding shared hosting/DDNS/shorteners), re-normalizing weights when external threat intel is `UNKNOWN`, overriding to `UNSAFE` on confirmed malicious threat matches, and returning `INCONCLUSIVE` when ML confidence is uncertain (`0.35–0.65`) on unverified domains or reserved `.invalid`/`.local` domains lack overt attack signals.
- **Graphical PDF Reports (`backend/app/services/pdf_report.py`):**
  - Generates a 2-page A4 `%PDF-1.4` report featuring a Risk Score Breakdown horizontal bar chart and an Explainable AI TreeSHAP diverging bar chart.
- **Database & Privacy (`backend/app/database/mongo.py`, `repositories.py`):**
  - Implements `users`, `user_preferences`, `scans`, `threat_intelligence`, `feedback`, and short-lived `ephemeral_scans` via PyMongo with automatic local JSON fallback (`backend/data/local_db.json`). Scan History is OFF by default and strips query strings/fragments before saving.
- **Security Hardening (`backend/app/main.py`, `config.py`):**
  - `APP_ENV=production` disables `/docs`, `/redoc`, and `/openapi.json`; `/dashboard` never links `/docs`; strict CORS origins and security headers (`X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`) are enforced.

---

## 3. Known Limitations & Production Readiness Next Steps
- **URL-Only Classifier:** Does not inspect live webpage HTML/DOM; compromised legitimate domains without deceptive URLs rely on threat intelligence feeds.
- **Production Deployment Checklist:** Configure HTTPS hosting, strong `JWT_SECRET_KEY`, `APP_ENV=production`, managed MongoDB Atlas with TTL indexes, Redis-backed distributed rate limiting, live threat-feed API keys (`URLHAUS_AUTH_KEY`), and Chrome Web Store permission disclosures.
