"""Authentication & User Preferences Routes (/api/v1/auth, /api/v1/preferences)."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status

from app.database.repositories import PreferencesRepository, UserRepository
from app.schemas.models import (
    AuthTokenResponse,
    UserLoginRequest,
    UserPreferencesSchema,
    UserRegisterRequest,
)
from app.services.auth_service import (
    create_access_token,
    get_required_user,
    hash_password,
    verify_password,
)

auth_router = APIRouter(prefix="/auth", tags=["Authentication"])
prefs_router = APIRouter(prefix="/preferences", tags=["Preferences"])


def _safe_user(user: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "user_id": user["user_id"],
        "name": user["name"],
        "email": user["email"],
        "created_at": user["created_at"],
    }


@auth_router.post("/register", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: UserRegisterRequest) -> Dict[str, Any]:
    try:
        user = UserRepository.create_user(
            name=payload.name,
            email=payload.email,
            password_hash=hash_password(payload.password),
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    token = create_access_token(user["user_id"], user["email"])
    return {"access_token": token, "token_type": "bearer", "user": _safe_user(user)}


@auth_router.post("/login", response_model=AuthTokenResponse)
def login(payload: UserLoginRequest) -> Dict[str, Any]:
    user = UserRepository.get_by_email(payload.email)
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")
    token = create_access_token(user["user_id"], user["email"])
    return {"access_token": token, "token_type": "bearer", "user": _safe_user(user)}


@auth_router.get("/me")
def get_me(current_user: Dict[str, Any] = Depends(get_required_user)) -> Dict[str, Any]:
    return _safe_user(current_user)


@prefs_router.get("")
def get_preferences(current_user: Dict[str, Any] = Depends(get_required_user)) -> Dict[str, Any]:
    return PreferencesRepository.get_preferences(current_user["user_id"])


@prefs_router.put("")
def update_preferences(
    payload: UserPreferencesSchema,
    current_user: Dict[str, Any] = Depends(get_required_user),
) -> Dict[str, Any]:
    return PreferencesRepository.upsert_preferences(current_user["user_id"], payload.model_dump())
