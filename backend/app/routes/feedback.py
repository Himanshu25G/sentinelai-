"""Feedback Route (/api/v1/feedback)."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends

from app.database.repositories import FeedbackRepository
from app.schemas.models import FeedbackRequest
from app.services.auth_service import get_optional_user

router = APIRouter(prefix="/feedback", tags=["Feedback"])


@router.post("")
def submit_feedback(
    payload: FeedbackRequest,
    current_user: Optional[Dict[str, Any]] = Depends(get_optional_user),
) -> Dict[str, Any]:
    user_id = current_user["user_id"] if current_user else "anonymous"
    record = FeedbackRepository.create_feedback(
        scan_id=payload.scan_id,
        user_id=user_id,
        reported_verdict=payload.reported_verdict,
        comments=payload.comments,
    )
    return {"status": "received", "feedback": record}
