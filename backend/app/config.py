"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    app_env: str = os.getenv("APP_ENV", "development")
    host: str = os.getenv("HOST", "127.0.0.1")
    port: int = int(os.getenv("PORT", "8000"))

    mongo_uri: str = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    mongo_db_name: str = os.getenv("MONGO_DB_NAME", "sentinelai")
    local_db_path: Path = Path(
        os.getenv("SENTINEL_LOCAL_DB_PATH", str(PROJECT_ROOT / "backend" / "data" / "local_db.json"))
    )

    jwt_secret_key: str = os.getenv("JWT_SECRET_KEY", "sentinelai-dev-secret-change-in-prod")
    access_token_expire_minutes: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "1440"))

    analyze_rate_limit_per_min: int = int(os.getenv("ANALYZE_RATE_LIMIT_PER_MIN", "300"))
    external_timeout_seconds: float = float(os.getenv("EXTERNAL_TIMEOUT_SECONDS", "3.0"))

    urlhaus_api_url: str = os.getenv("URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1/url/")
    urlhaus_auth_key: str = os.getenv("URLHAUS_AUTH_KEY", "")
    enable_live_threat_feeds: bool = os.getenv("ENABLE_LIVE_THREAT_FEEDS", "false").lower() == "true"
    enable_live_domain_intel: bool = os.getenv("ENABLE_LIVE_DOMAIN_INTEL", "true").lower() == "true"

    model_path: Path = PROJECT_ROOT / "ml" / "saved_model" / "sentinel_model.joblib"
    eval_report_path: Path = PROJECT_ROOT / "ml" / "saved_model" / "evaluation_report.json"

    # CORS Allowed Origins
    allowed_origins: tuple[str, ...] = tuple(
        o.strip()
        for o in os.getenv(
            "ALLOWED_ORIGINS",
            "http://127.0.0.1:8000,http://localhost:8000,http://127.0.0.1:8001,http://localhost:8001",
        ).split(",")
        if o.strip() and o.strip() != "*" and not o.strip().startswith("chrome-extension://")
    )

    # Risk formula weights (Section 7.1): R = 0.50*M + 0.30*T + 0.20*D
    weight_ml: float = 0.50
    weight_threat: float = 0.30
    weight_domain: float = 0.20

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"


settings = Settings()
