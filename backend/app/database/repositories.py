"""
Database repositories implementing SentinelAI privacy, retention, and index semantics.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urlunparse

from app.database.mongo import db_manager, utc_now_iso


def sanitize_url_for_storage(url: str) -> str:
    """
    Strip query strings and fragments before storage so tokens, personal data,
    or session identifiers are never persisted in scan history (Section 8 Privacy Rules).
    """
    parsed = urlparse((url or "").strip())
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", "", ""))


class UserRepository:
    @staticmethod
    def create_user(name: str, email: str, password_hash: str) -> Dict[str, Any]:
        col = db_manager.collection("users")
        normalized_email = email.strip().lower()
        if col.find_one({"email": normalized_email}):
            raise ValueError("Email already registered")
        user_doc = {
            "user_id": f"usr_{uuid.uuid4().hex[:12]}",
            "name": name.strip(),
            "email": normalized_email,
            "password_hash": password_hash,
            "created_at": utc_now_iso(),
            "is_active": True,
        }
        col.insert_one(user_doc)
        # Create default preferences with scan_history OFF by default
        PreferencesRepository.upsert_preferences(user_doc["user_id"], {})
        return user_doc

    @staticmethod
    def get_by_email(email: str) -> Optional[Dict[str, Any]]:
        return db_manager.collection("users").find_one({"email": email.strip().lower()})

    @staticmethod
    def get_by_id(user_id: str) -> Optional[Dict[str, Any]]:
        return db_manager.collection("users").find_one({"user_id": user_id})


class PreferencesRepository:
    DEFAULT_PREFS = {
        "automatic_analysis": True,
        "warnings": True,
        "explainable_ai": False,
        "domain_intelligence": False,
        "scan_history": False,
        "retention_days": 30,
    }

    @classmethod
    def get_preferences(cls, user_id: str) -> Dict[str, Any]:
        doc = db_manager.collection("user_preferences").find_one({"user_id": user_id})
        if not doc:
            return {"user_id": user_id, **cls.DEFAULT_PREFS}
        result = {"user_id": user_id, **cls.DEFAULT_PREFS}
        for k in cls.DEFAULT_PREFS:
            if k in doc:
                result[k] = doc[k]
        return result

    @classmethod
    def upsert_preferences(cls, user_id: str, updates: Dict[str, Any]) -> Dict[str, Any]:
        current = cls.get_preferences(user_id)
        for k in cls.DEFAULT_PREFS:
            if k in updates and updates[k] is not None:
                current[k] = updates[k]
        current["updated_at"] = utc_now_iso()
        db_manager.collection("user_preferences").update_one(
            {"user_id": user_id},
            {"$set": current},
            upsert=True,
        )
        return current


class ScanRepository:
    @staticmethod
    def save_ephemeral(scan_doc: Dict[str, Any], ttl_minutes: int = 30) -> None:
        """Short-lived analysis cache (separate from permanent user history) for on-demand detail/PDF."""
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=ttl_minutes)).isoformat()
        doc = dict(scan_doc)
        doc["expires_at"] = expires_at
        col = db_manager.collection("ephemeral_scans")
        col.update_one(
            {"scan_id": doc["scan_id"]},
            {"$set": doc},
            upsert=True,
        )
        if db_manager.mode == "local_json_fallback":
            rows = db_manager._db.data.get("ephemeral_scans", [])
            if len(rows) > 100:
                del rows[:-100]

    @staticmethod
    def get_ephemeral(scan_id: str) -> Optional[Dict[str, Any]]:
        doc = db_manager.collection("ephemeral_scans").find_one({"scan_id": scan_id})
        if not doc:
            return None
        exp = doc.get("expires_at")
        if exp and exp < utc_now_iso():
            db_manager.collection("ephemeral_scans").delete_one({"scan_id": scan_id})
            return None
        return doc

    @staticmethod
    def save_history(scan_doc: Dict[str, Any]) -> Dict[str, Any]:
        """Persist scan to permanent user history ONLY when explicitly enabled."""
        sanitized = sanitize_url_for_storage(scan_doc.get("raw_url") or scan_doc.get("sanitized_url", ""))
        record = {
            "scan_id": scan_doc["scan_id"],
            "user_id": scan_doc["user_id"],
            "sanitized_url": sanitized,
            "domain": scan_doc["domain"],
            "verdict": scan_doc["verdict"],
            "risk_score": scan_doc.get("risk_score"),
            "confidence": scan_doc.get("model_confidence"),
            "features": scan_doc.get("features", {}),
            "reasons": scan_doc.get("reasons", []),
            "source": scan_doc.get("source", "chrome_extension"),
            "created_at": scan_doc.get("analyzed_at", utc_now_iso()),
        }
        db_manager.collection("scans").insert_one(record)
        return record

    @staticmethod
    def list_history(
        user_id: str,
        search: Optional[str] = None,
        verdict: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        rows = list(db_manager.collection("scans").find({"user_id": user_id}))
        # Apply retention window if set
        prefs = PreferencesRepository.get_preferences(user_id)
        retention_days = int(prefs.get("retention_days", 30))
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        filtered = [r for r in rows if r.get("created_at", "") >= cutoff]

        if verdict:
            v_up = verdict.upper()
            filtered = [r for r in filtered if r.get("verdict") == v_up]
        if search:
            q = search.strip().lower()
            filtered = [
                r
                for r in filtered
                if q in r.get("domain", "").lower() or q in r.get("sanitized_url", "").lower()
            ]

        filtered.sort(key=lambda r: r.get("created_at", ""), reverse=True)
        return filtered[:limit]

    @staticmethod
    def get_history_item(user_id: str, scan_id: str) -> Optional[Dict[str, Any]]:
        return db_manager.collection("scans").find_one({"user_id": user_id, "scan_id": scan_id})

    @staticmethod
    def delete_history_item(user_id: str, scan_id: str) -> bool:
        deleted = db_manager.collection("scans").delete_one({"user_id": user_id, "scan_id": scan_id})
        return deleted > 0

    @staticmethod
    def clear_history(user_id: str) -> int:
        return db_manager.collection("scans").delete_many({"user_id": user_id})

    @staticmethod
    def get_dashboard_stats(user_id: Optional[str] = None) -> Dict[str, Any]:
        query = {"user_id": user_id} if user_id else {}
        rows = list(db_manager.collection("scans").find(query))
        counts = {"SAFE": 0, "SUSPICIOUS": 0, "UNSAFE": 0, "INCONCLUSIVE": 0}
        for r in rows:
            v = r.get("verdict", "INCONCLUSIVE")
            counts[v] = counts.get(v, 0) + 1
        return {
            "total_saved_scans": len(rows),
            "verdict_counts": counts,
            "ephemeral_cache_count": db_manager.collection("ephemeral_scans").count_documents({}),
            "threat_cache_count": db_manager.collection("threat_intelligence").count_documents({}),
            "feedback_count": db_manager.collection("feedback").count_documents({}),
        }


class ThreatCacheRepository:
    @staticmethod
    def get_cached(indicator: str) -> Optional[Dict[str, Any]]:
        col = db_manager.collection("threat_intelligence")
        matches = list(col.find({"indicator": indicator.lower()}))
        now = utc_now_iso()
        for doc in matches:
            if doc.get("expires_at", "") > now:
                return doc
        return None

    @staticmethod
    def upsert_cached(
        indicator: str,
        source: str,
        threat_type: Optional[str],
        status: str,
        ttl_minutes: int = 60,
    ) -> Dict[str, Any]:
        now = datetime.now(timezone.utc)
        doc = {
            "indicator": indicator.lower(),
            "domain": indicator.lower(),
            "source": source,
            "threat_type": threat_type,
            "status": status,
            "last_checked": now.isoformat(),
            "expires_at": (now + timedelta(minutes=ttl_minutes)).isoformat(),
        }
        db_manager.collection("threat_intelligence").update_one(
            {"source": source, "indicator": indicator.lower()},
            {"$set": doc},
            upsert=True,
        )
        return doc


class FeedbackRepository:
    @staticmethod
    def create_feedback(
        scan_id: str,
        user_id: str,
        reported_verdict: str,
        comments: str,
    ) -> Dict[str, Any]:
        doc = {
            "feedback_id": f"fb_{uuid.uuid4().hex[:12]}",
            "scan_id": scan_id,
            "user_id": user_id,
            "reported_verdict": reported_verdict,
            "comments": comments,
            "created_at": utc_now_iso(),
        }
        db_manager.collection("feedback").insert_one(doc)
        return doc
