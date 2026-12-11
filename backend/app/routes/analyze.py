"""
Analysis & On-Demand Detailed Report Routes (/api/v1/analyze).
"""

from __future__ import annotations

import time
import uuid
from collections import defaultdict, deque
from typing import Any, Deque, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.config import settings
from app.database.mongo import utc_now_iso
from app.database.repositories import PreferencesRepository, ScanRepository, sanitize_url_for_storage
from app.ml.feature_extraction import parse_url_info
from app.schemas.models import AnalyzeRequest, AnalyzeResponse
from app.services.auth_service import get_optional_user
from app.services.domain_intel import domain_intel_service
from app.services.ml_service import ml_service
from app.services.pdf_report import generate_scan_pdf_report
from app.services.risk_engine import assess_risk
from app.services.threat_intel import threat_intel_service

router = APIRouter(prefix="/analyze", tags=["Analysis"])

# Simple sliding-window rate limiter per client host
_rate_buckets: Dict[str, Deque[float]] = defaultdict(deque)


def _enforce_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    bucket = _rate_buckets[client_ip]
    while bucket and now - bucket[0] > 60.0:
        bucket.popleft()
    if len(bucket) >= settings.analyze_rate_limit_per_min:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Analysis rate limit exceeded. Please wait before submitting more URLs.",
        )
    bucket.append(now)


@router.post("", response_model=AnalyzeResponse)
async def analyze_url(
    payload: AnalyzeRequest,
    request: Request,
    current_user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    _enforce_rate_limit(request)

    parsed = parse_url_info(payload.url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only valid HTTP and HTTPS URLs with a hostname can be analyzed.",
        )

    ml_res = ml_service.predict(parsed.normalized_url, include_explanation=payload.include_explanation)
    threat_res = await threat_intel_service.check(parsed.normalized_url, parsed.hostname)
    assessment = assess_risk(parsed, ml_res, threat_res)

    dom_intel = None
    if payload.include_domain_intel:
        dom_intel = await domain_intel_service.fetch_on_demand(parsed)

    threat_details = None
    if payload.include_threat_details:
        threat_details = {
            "source": threat_res.source,
            "category": threat_res.category,
            "match_status": threat_res.match_status,
            "last_checked": threat_res.last_checked,
            "details": threat_res.details,
        }

    scan_id = f"scan_{uuid.uuid4().hex[:12]}"
    analyzed_at = utc_now_iso()
    sanitized_url = sanitize_url_for_storage(parsed.normalized_url)

    response_doc: Dict[str, Any] = {
        "scan_id": scan_id,
        "sanitized_url": sanitized_url,
        "domain": parsed.hostname,
        "verdict": assessment.verdict,
        "risk_score": assessment.risk_score,
        "model_confidence": assessment.model_confidence,
        "score_breakdown": assessment.score_breakdown,
        "checks": assessment.checks,
        "reasons": assessment.reasons,
        "analyzed_at": analyzed_at,
        "explanation": ml_res.explanation,
        "domain_intelligence": dom_intel,
        "threat_intelligence": threat_details,
    }

    # Short-lived cache for on-demand View Full Analysis & PDF export (separate from permanent history)
    # Skip persistent/ephemeral disk writes on lightweight hover previews unless save_history is enabled
    if payload.source != "chrome_extension_hover" or payload.save_history:
        ephemeral_record = {
            **response_doc,
            "raw_url": parsed.normalized_url,
            "features": ml_res.features,
            "source": payload.source,
            "user_id": current_user["user_id"] if current_user else "anonymous",
        }
        ScanRepository.save_ephemeral(ephemeral_record)

        # Privacy rule: Only persist permanent history when explicitly enabled & requested
        if payload.save_history:
            if current_user is not None:
                prefs = PreferencesRepository.get_preferences(current_user["user_id"])
                if prefs.get("scan_history", False):
                    ScanRepository.save_history(ephemeral_record)
            else:
                # Explicit opt-in request from local extension when user enabled local/backend history
                ScanRepository.save_history(ephemeral_record)

    return response_doc


@router.get("/{scan_id}", response_model=AnalyzeResponse)
async def get_detailed_analysis(
    scan_id: str,
    include_explanation: bool = Query(default=True),
    include_domain_intel: bool = Query(default=True),
    include_threat_details: bool = Query(default=True),
    current_user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    record = ScanRepository.get_ephemeral(scan_id)
    if not record and current_user:
        hist = ScanRepository.get_history_item(current_user["user_id"], scan_id)
        if hist:
            record = {
                **hist,
                "raw_url": hist.get("sanitized_url"),
                "model_confidence": hist.get("confidence"),
                "analyzed_at": hist.get("created_at"),
                "checks": {},
            }

    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan record not found or expired.")

    target_url = record.get("raw_url") or record.get("sanitized_url")
    parsed = parse_url_info(target_url)

    explanation = record.get("explanation")
    if include_explanation and explanation is None and target_url:
        ml_res = ml_service.predict(parsed.normalized_url, include_explanation=True)
        explanation = ml_res.explanation

    dom_intel = record.get("domain_intelligence")
    if include_domain_intel and dom_intel is None:
        dom_intel = await domain_intel_service.fetch_on_demand(parsed)

    threat_details = record.get("threat_intelligence")
    if include_threat_details and threat_details is None:
        t_res = await threat_intel_service.check(parsed.normalized_url, parsed.hostname)
        threat_details = {
            "source": t_res.source,
            "category": t_res.category,
            "match_status": t_res.match_status,
            "last_checked": t_res.last_checked,
            "details": t_res.details,
        }

    enriched = {
        "scan_id": record["scan_id"],
        "sanitized_url": record["sanitized_url"],
        "domain": record["domain"],
        "verdict": record["verdict"],
        "risk_score": record.get("risk_score"),
        "model_confidence": record.get("model_confidence"),
        "score_breakdown": record.get("score_breakdown"),
        "checks": record.get("checks", {}),
        "reasons": record.get("reasons", []),
        "analyzed_at": record.get("analyzed_at", utc_now_iso()),
        "explanation": explanation if include_explanation else None,
        "domain_intelligence": dom_intel if include_domain_intel else None,
        "threat_intelligence": threat_details if include_threat_details else None,
    }
    ScanRepository.save_ephemeral({**record, **enriched})
    return enriched


@router.get("/{scan_id}/report")
async def download_pdf_report(
    scan_id: str,
    download: bool = Query(default=False),
    current_user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Response:
    detailed = await get_detailed_analysis(
        scan_id=scan_id,
        include_explanation=True,
        include_domain_intel=True,
        include_threat_details=True,
        current_user=current_user,
    )
    pdf_bytes = generate_scan_pdf_report(detailed)
    disposition = "attachment" if download else "inline"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disposition}; filename="sentinelai_report_{scan_id}.pdf"'},
    )
