"""
System, Threat Check, Dashboard Stats, and Model Metrics Routes (/api/v1/...).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.database.mongo import db_manager, utc_now_iso
from app.database.repositories import ScanRepository
from app.ml.feature_extraction import parse_url_info
from app.services.auth_service import get_optional_user
from app.services.ml_service import ml_service
from app.services.threat_intel import threat_intel_service

router = APIRouter(tags=["System & Intelligence"])


@router.get("/health")
def health_check() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "SentinelAI API",
        "timestamp": utc_now_iso(),
        "ml_model_loaded": ml_service.is_loaded,
        "database_mode": db_manager.mode,
    }


@router.get("/model/metrics")
def model_metrics() -> Dict[str, Any]:
    return ml_service.get_metrics()


@router.get("/threats/check")
async def check_threat_reputation(
    url: str = Query(..., min_length=3, max_length=2048),
) -> Dict[str, Any]:
    parsed = parse_url_info(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only valid HTTP and HTTPS URLs are permitted.",
        )
    res = await threat_intel_service.check(parsed.normalized_url, parsed.hostname)
    return {
        "domain": parsed.hostname,
        "source": res.source,
        "category": res.category,
        "match_status": res.match_status,
        "confirmed_malicious": res.confirmed_malicious,
        "last_checked": res.last_checked,
        "details": res.details,
    }


@router.get("/dashboard/stats")
def dashboard_stats(
    current_user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    uid = current_user["user_id"] if current_user else None
    return ScanRepository.get_dashboard_stats(uid)
