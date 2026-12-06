# SentinelAI Testing Plan & Verification Matrix

Implements and extends Section 11 of `SentinelAI_Team_Development_Report.pdf`.  
All automated tests were verified inside `.venv` (`.\.venv\Scripts\python.exe -m pytest -v` → **12 passed**) and Node.js (`node tests/test_extension.mjs` → **Passed**).

| ID | Scenario | Test Case / Verification | Observed Result |
|---|---|---|---|
| TC-01 | Legitimate test URL | `tests/test_api_and_privacy.py::test_legitimate_test_url_returns_safe_and_omits_ondemand_fields_by_default` | Returns `SAFE`, omits SHAP/Domain Intel by default, strips query secrets (`token=...`) |
| TC-02 | Known phishing test sample | `tests/test_api_and_privacy.py::test_known_phishing_test_sample_triggers_unsafe` | Returns `UNSAFE` (`risk=90.0`), explains threat-feed match source |
| TC-03 | Suspicious lexical pattern | `tests/test_api_and_privacy.py::test_suspicious_or_deceptive_lexical_pattern` | Returns `UNSAFE`/`SUSPICIOUS` with clear URL indicator reasons |
| TC-04 | Unknown domain / missing ML | `tests/test_api_and_privacy.py::test_unknown_domain_or_missing_ml_returns_inconclusive_never_safe` | `.invalid` domain & missing ML return `INCONCLUSIVE`; never assume `SAFE` |
| TC-05 | Previously confirmed unsafe URL (DNR) | `tests/test_extension.mjs` + `extension/background/service-worker.js` | Static & dynamic DNR rules validated; blocking disabled by default unless opted in |
| TC-06 | On-demand SHAP & graphical PDF | `tests/test_api_and_privacy.py::test_on_demand_full_analysis_shap_and_pdf_report` + live probe | `shap.TreeExplainer` & Domain Intel load on `GET /analyze/{scan_id}`; graphical PDF returns `%PDF-1.4` (`59,860` bytes) |
| TC-07 | History disabled vs enabled & deletion | `tests/test_api_and_privacy.py::test_history_privacy_opt_in_search_and_delete` | History OFF by default; opt-in stores sanitized URLs, supports search & single/full delete |
| TC-08 | Feedback, threats check & stats | `tests/test_api_and_privacy.py::test_feedback_and_threats_check_and_stats` | Records feedback, verifies `/threats/check`, returns dashboard stats & `/dashboard` HTML |
| TC-09 | Production `/docs` hardening & headers | `tests/test_api_and_privacy.py::test_production_mode_disables_api_docs` | `APP_ENV=production` returns `404` on `/docs`, `/redoc`, `/openapi.json`; `/dashboard` omits `/docs` link & sends `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` |
| TC-10 | Zero-leakage domain-grouped splits | `tests/test_ml_pipeline.py::test_domain_grouped_splits_have_zero_leakage` | Zero `registered_domain` overlap across train (`8,028`), val (`1,879`), and holdout test (`1,522`) |
| TC-11 | Saved model & multi-model report | `tests/test_ml_pipeline.py::test_saved_model_and_evaluation_report_exist` | Verifies `sentinel_model.joblib` & all 4 model evaluations in `evaluation_report.json` |
| TC-12 | MV3 manifest, hover script & local exemption | `tests/test_extension.mjs` + `node --check` on all 8 JS files | Verifies `manifest_version: 3`, `content/link-hover.js`, URL sanitization, and `127.0.0.1`/`localhost` exemption |
