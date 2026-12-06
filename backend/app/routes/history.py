"""
Scan History Routes (/api/v1/history).

Privacy-first:
- Requires authenticated user and only returns/persists history when user enabled scan_history.
- Supports search, verdict filter, single-record retrieval, single deletion, and clear-all.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.database.repositories import PreferencesRepository, ScanRepository
from app.services.auth_service import get_required_user

router = APIRouter(prefix="/history", tags=["History"])


@router.get("")
def list_scan_history(
    search: Optional[str] = Query(default=None),
    verdict: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: Dict[str, Any] = Depends(get_required_user),
) -> Dict[str, Any]:
    prefs = PreferencesRepository.get_preferences(current_user["user_id"])
    if not prefs.get("scan_history", False):
        return {
            "history_enabled": False,
            "items": [],
            "message": "Scan History is currently disabled in your preferences.",
        }
    items = ScanRepository.list_history(
        user_id=current_user["user_id"],
        search=search,
        verdict=verdict,
        limit=limit,
    )
    return {"history_enabled": True, "count": len(items), "items": items}


@router.get("/{scan_id}")
def get_scan_history_item(
    scan_id: str,
    current_user: Dict[str, Any] = Depends(get_required_user),
) -> Dict[str, Any]:
    item = ScanRepository.get_history_item(current_user["user_id"], scan_id)
    if not item:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="History record not found.")
    return item


@router.delete("/{scan_id}")
def delete_scan_history_item(
    scan_id: str,
    current_user: Dict[str, Any] = Depends(get_required_user),
) -> Dict[str, Any]:
    deleted = ScanRepository.delete_history_item(current_user["user_id"], scan_id)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="History record not found.")
    return {"deleted": True, "scan_id": scan_id}


@router.delete("")
def clear_scan_history(
    current_user: Dict[str, Any] = Depends(get_required_user),
) -> Dict[str, Any]:
    deleted_count = ScanRepository.clear_history(current_user["user_id"])
    return {"cleared": True, "deleted_count": deleted_count}
