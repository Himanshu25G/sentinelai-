# SentinelAI — Project Synopsis

**Project Title:** SentinelAI: AI-Powered Real-Time Website Security Chrome Extension  
**Domain:** AI/ML • Cybersecurity • Browser Extension Development  
**Platform:** Google Chrome / Chromium (Manifest V3) + FastAPI + Scikit-learn / XGBoost + SHAP + MongoDB

---

## 1. Problem Statement
Internet users regularly encounter phishing portals, deceptive lookalike domains, credential-harvesting links, and suspicious redirects. Existing browser warnings rarely explain *why* a URL is risky, and aggressive security tools either overwhelm users with popups or collect browsing history without explicit consent. SentinelAI delivers browser-level real-time risk assessment, pre-click link-hover inspection, and understandable on-demand explanations while respecting user privacy.

## 2. Core Product Principle
**Automatic protection with user-controlled information.**  
Essential URL risk checks run automatically in the background (and on link hover), while Explainable AI (`shap.TreeExplainer`), Domain Intelligence (`RDAP / DNS / TLS`), Visited Sites / Scan History, and graphical PDF security reports are generated **only when requested or explicitly enabled by the user**.

## 3. Objectives
1. Build a Chrome Manifest V3 extension supporting automatic navigation scanning (`webNavigation` + SPA hooks), manual URL checks, and pre-click **link-hover verdict previews**.
2. Curate and audit a real-world labelled URL dataset (`pirocheto/phishing-url`, 11,429 deduplicated URLs) with strict domain-grouped train/validation/test splits to eliminate domain leakage.
3. Train and compare four ML classifiers (Logistic Regression, Decision Tree, Random Forest, XGBoost) using Precision, Recall, F1-score, ROC-AUC, FPR, and FNR rather than accuracy alone.
4. Combine ML risk (`M`), Threat Intelligence (`T`), and URL/Domain Indicator risk (`D`) in a calibrated Risk Engine (`R = 0.50M + 0.30T + 0.20D`) with an explicit `INCONCLUSIVE` path.
5. Provide on-demand TreeSHAP feature attributions, RDAP/DNS/TLS Domain Intelligence, a visual extension & web analytics dashboard (`/dashboard`), and 2-page graphical PDF reports.
6. Enforce privacy-by-default rules: Scan History OFF by default, query/fragment sanitization before storage, and full delete/clear controls.

## 4. Scope and Boundaries

| Included in Project | Not Promised |
|---|---|
| URL lexical/hostname/structural feature extraction (40 features + 3-view char n-gram) | Complete antivirus or endpoint malware protection |
| Real-dataset ML classification + on-demand `shap.TreeExplainer` | Guaranteed zero-day detection or guaranteed website safety |
| Threat-cache & optional URLhaus checks + on-demand RDAP/DNS/TLS | Enterprise SOC / SIEM platform |
| Pre-click link-hover tooltip & prominent popup verdict | Automatic inspection of every webpage's full DOM/body content |
| Optional opt-in DNR blocking/interstitial & temporary `Continue Anyway` | Silent persistent disabling of security protections |
| Visual activity graphs, opt-in sanitized Scan History & graphical PDF reports | Unconsented browsing telemetry or analytics tracking |

## 5. Technology Stack
- **Extension (MV3):** JavaScript (ES Modules), HTML5, CSS3, Shadow DOM (`content/link-hover.js`), `chrome.webNavigation`, `chrome.storage`, `chrome.alarms`, `chrome.declarativeNetRequest`.
- **Backend & Security:** Python 3.12, FastAPI, Uvicorn, Pydantic, HTTPX, Argon2 (`argon2-cffi`), HMAC-SHA256 signed tokens.
- **ML & Explainability:** Scikit-learn, XGBoost, Pandas, NumPy, Joblib, SHAP (`shap.TreeExplainer`).
- **Database & Reports:** MongoDB (`pymongo`) with automatic local JSON fallback, Matplotlib (`PdfPages`) & ReportLab for graphical PDF generation.
