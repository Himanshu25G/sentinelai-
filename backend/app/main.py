"""
SentinelAI FastAPI Application Entrypoint.
Base path: /api/v1 (Section 6).
"""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings
from app.routes.analyze import router as analyze_router
from app.routes.auth import auth_router, prefs_router
from app.routes.dashboard_ui import router as dashboard_ui_router
from app.routes.feedback import router as feedback_router
from app.routes.history import router as history_router
from app.routes.system import router as system_router


def create_app(is_production: bool | None = None) -> FastAPI:
    prod_mode = settings.is_production if is_production is None else is_production
    application = FastAPI(
        title="SentinelAI Backend API",
        description="AI-Powered Real-Time Website Security & Explainable Risk Assessment API",
        version="1.0.0",
        docs_url=None if prod_mode else "/docs",
        redoc_url=None if prod_mode else "/redoc",
        openapi_url=None if prod_mode else "/openapi.json",
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.allowed_origins),
        allow_origin_regex=r"^chrome-extension://.*",
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization"],
    )

    @application.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    api_v1_prefix = "/api/v1"
    application.include_router(system_router, prefix=api_v1_prefix)
    application.include_router(analyze_router, prefix=api_v1_prefix)
    application.include_router(history_router, prefix=api_v1_prefix)
    application.include_router(feedback_router, prefix=api_v1_prefix)
    application.include_router(auth_router, prefix=api_v1_prefix)
    application.include_router(prefs_router, prefix=api_v1_prefix)
    application.include_router(dashboard_ui_router)

    @application.get("/")
    def root() -> dict:
        payload = {
            "name": "SentinelAI API",
            "version": "1.0.0",
            "dashboard": "/dashboard",
            "health": "/api/v1/health",
        }
        if not prod_mode:
            payload["docs"] = "/docs"
        return payload

    return application


app = create_app()
