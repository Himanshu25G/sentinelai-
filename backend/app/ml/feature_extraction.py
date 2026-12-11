"""
Re-exports the canonical feature extraction functions from ml/feature_extraction.py
to guarantee zero training/serving skew.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
ML_DIR = PROJECT_ROOT / "ml"
if str(ML_DIR) not in sys.path:
    sys.path.insert(0, str(ML_DIR))

from feature_extraction import (  # noqa: E402, F401
    FEATURE_DESCRIPTIONS,
    FEATURE_NAMES,
    FREE_HOSTING_OR_DDNS,
    URL_SHORTENERS,
    ParsedURLInfo,
    extract_feature_vector,
    extract_features,
    is_ip_address,
    parse_url_info,
)
