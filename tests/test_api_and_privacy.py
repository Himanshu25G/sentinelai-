"""
Integration tests covering Section 11 Testing Plan, Backend API (Section 6),
Risk Engine (Section 7.1), On-Demand Features (Section 2.3), and Privacy Rules (Section 8).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["ENABLE_LIVE_THREAT_FEEDS"] = "false"
os.environ["ENABLE_LIVE_DOMAIN_INTEL"] = "false"

from app.database.mongo import db_manager  # noqa: E402
from app.main import app  # noqa: E402
from app.ml.feature_extraction import parse_url_info  # noqa: E402
from app.services.ml_service import MLPredictionResult, ml_service  # noqa: E402
from app.services.risk_engine import assess_risk  # noqa: E402
from app.services.threat_intel import ThreatCheckResult  # noqa: E402


@pytest.fixture(autouse=True)
def isolated_test_db(tmp_path: Path):
    db_manager.reset_for_tests(tmp_path / "test_db.json")
    yield


client = TestClient(app)


def test_health_and_model_metrics():
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["ml_model_loaded"] is True

    m_resp = client.get("/api/v1/model/metrics")
    assert m_resp.status_code == 200
    assert "selected_model" in m_resp.json()


def test_legitimate_test_url_returns_safe_and_omits_ondemand_fields_by_default():
    resp = client.post(
        "/api/v1/analyze",
        json={
            "url": "https://docs.python.org/3/library/index.html?token=secret123",
            "source": "chrome_extension",
            "include_explanation": False,
            "save_history": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "SAFE"
    assert data["risk_score"] is not None and data["risk_score"] < 30
    assert data["model_confidence"] is not None
    # Query parameters must be stripped in sanitized_url
    assert "token=secret123" not in data["sanitized_url"]
    # On-demand fields must NOT be computed/returned unless requested
    assert data["explanation"] is None
    assert data["domain_intelligence"] is None


def test_known_phishing_test_sample_triggers_unsafe():
    resp = client.post(
        "/api/v1/analyze",
        json={"url": "https://testsafebrowsing.appspot.com/s/phishing.html"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "UNSAFE"
    assert data["risk_score"] >= 70
    assert data["checks"]["known_threat"] == "malicious_match"
    assert any("threat" in r.lower() for r in data["reasons"])


def test_suspicious_or_deceptive_lexical_pattern():
    resp = client.post(
        "/api/v1/analyze",
        json={"url": "https://paypal.com.verify-account-4821.xyz/login?otp=991"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] in {"SUSPICIOUS", "UNSAFE"}
    assert data["risk_score"] >= 30


def test_unknown_domain_or_missing_ml_returns_inconclusive_never_safe():
    # Reserved .invalid domain without confirmed threat match -> INCONCLUSIVE
    resp = client.post(
        "/api/v1/analyze",
        json={"url": "https://unverified-example-portal.invalid/home"},
    )
    assert resp.status_code == 200
    assert resp.json()["verdict"] == "INCONCLUSIVE"

    # Missing/unavailable ML model -> INCONCLUSIVE (never SAFE)
    parsed = parse_url_info("https://example.com")
    missing_ml = MLPredictionResult(
        available=False,
        model_name="unavailable",
        prob_unsafe=None,
        ml_risk_score=None,
        model_confidence=None,
        features={},
    )
    unknown_threat = ThreatCheckResult(
        source="local",
        category=None,
        match_status="unknown",
        threat_risk_score=None,
        confirmed_malicious=False,
        last_checked="2026-12-04T00:00:00Z",
        details="unavailable",
    )
    assessment = assess_risk(parsed, missing_ml, unknown_threat)
    assert assessment.verdict == "INCONCLUSIVE"
    assert assessment.risk_score is None


def test_on_demand_full_analysis_shap_and_pdf_report():
    scan = client.post(
        "/api/v1/analyze",
        json={"url": "http://192.168.10.50/microsoft/login/verify.php", "include_explanation": False},
    ).json()
    assert scan["explanation"] is None

    # Request full analysis on demand
    full = client.get(f"/api/v1/analyze/{scan['scan_id']}").json()
    assert full["explanation"] is not None
    assert len(full["explanation"]["limitations"]) >= 1
    assert full["domain_intelligence"] is not None
    assert full["threat_intelligence"] is not None

    # Preview PDF security report inline on demand (default download=false)
    pdf_view_resp = client.get(f"/api/v1/analyze/{scan['scan_id']}/report")
    assert pdf_view_resp.status_code == 200
    assert pdf_view_resp.headers["content-type"] == "application/pdf"
    assert pdf_view_resp.headers["content-disposition"].startswith("inline;")
    assert pdf_view_resp.content.startswith(b"%PDF-1.4")

    # Download PDF security report as attachment (download=true)
    pdf_dl_resp = client.get(f"/api/v1/analyze/{scan['scan_id']}/report?download=true")
    assert pdf_dl_resp.status_code == 200
    assert pdf_dl_resp.headers["content-disposition"].startswith("attachment;")
    assert pdf_dl_resp.content.startswith(b"%PDF-1.4")


def test_history_privacy_opt_in_search_and_delete():
    reg = client.post(
        "/api/v1/auth/register",
        json={"name": "Test User", "email": "tester@example.com", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201
    token = reg.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # By default scan_history is OFF -> nothing saved even if save_history=True
    client.post(
        "/api/v1/analyze",
        json={"url": "https://github.com/fastapi/fastapi?secret=abc", "save_history": True},
        headers=headers,
    )
    hist_off = client.get("/api/v1/history", headers=headers).json()
    assert hist_off["history_enabled"] is False
    assert hist_off["items"] == []

    # Enable scan_history explicitly
    put_pref = client.put(
        "/api/v1/preferences",
        json={
            "automatic_analysis": True,
            "warnings": True,
            "explainable_ai": True,
            "domain_intelligence": False,
            "scan_history": True,
            "retention_days": 30,
        },
        headers=headers,
    )
    assert put_pref.status_code == 200
    assert put_pref.json()["scan_history"] is True

    scan_saved = client.post(
        "/api/v1/analyze",
        json={"url": "https://wikipedia.org/wiki/Security?session_id=xyz", "save_history": True},
        headers=headers,
    ).json()

    hist_on = client.get("/api/v1/history?search=wikipedia", headers=headers).json()
    assert hist_on["history_enabled"] is True
    assert len(hist_on["items"]) == 1
    assert "session_id" not in hist_on["items"][0]["sanitized_url"]

    # Delete single item
    del_resp = client.delete(f"/api/v1/history/{scan_saved['scan_id']}", headers=headers)
    assert del_resp.status_code == 200
    assert client.get("/api/v1/history", headers=headers).json()["items"] == []


def test_feedback_and_threats_check_and_stats():
    scan = client.post("/api/v1/analyze", json={"url": "https://example.org"}).json()
    fb = client.post(
        "/api/v1/feedback",
        json={"scan_id": scan["scan_id"], "reported_verdict": "SAFE", "comments": "Verified site"},
    )
    assert fb.status_code == 200
    assert fb.json()["status"] == "received"

    th = client.get("/api/v1/threats/check", params={"url": "https://testsafebrowsing.appspot.com/s/phishing.html"})
    assert th.status_code == 200
    assert th.json()["confirmed_malicious"] is True

    stats = client.get("/api/v1/dashboard/stats")
    assert stats.status_code == 200
    assert "verdict_counts" in stats.json()

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "SentinelAI" in dash.text
    assert 'href="/docs"' not in dash.text
    assert dash.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert dash.headers.get("X-Content-Type-Options") == "nosniff"


def test_production_mode_disables_api_docs():
    from app.main import create_app

    prod_client = TestClient(create_app(is_production=True))
    assert prod_client.get("/docs").status_code == 404
    assert prod_client.get("/redoc").status_code == 404
    assert prod_client.get("/openapi.json").status_code == 404
    assert prod_client.get("/api/v1/health").status_code == 200
    assert prod_client.get("/dashboard").status_code == 200
