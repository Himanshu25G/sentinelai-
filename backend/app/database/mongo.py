"""
MongoDB Connection Manager & Local Persistence Fallback.

Implements Section 8 collections and recommended indexes:
- users (unique email)
- user_preferences (unique user_id)
- scans (user_id + created_at; domain + created_at)
- threat_intelligence (source + indicator; status + expires_at)
- feedback (scan_id + created_at)
Plus ephemeral_scans (short-lived cache separate from permanent user history).
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings

COLLECTIONS = (
    "users",
    "user_preferences",
    "scans",
    "ephemeral_scans",
    "threat_intelligence",
    "feedback",
)


class LocalCollection:
    """Thread-safe local JSON-backed collection mimicking PyMongo's core API."""

    def __init__(self, store: "LocalDatabase", name: str) -> None:
        self._store = store
        self._name = name

    def _rows(self) -> List[Dict[str, Any]]:
        return self._store.data.setdefault(self._name, [])

    @staticmethod
    def _matches(doc: Dict[str, Any], query: Dict[str, Any]) -> bool:
        for k, v in query.items():
            val = doc.get(k)
            if isinstance(v, dict):
                if "$regex" in v:
                    import re

                    flags = re.IGNORECASE if "i" in v.get("$options", "") else 0
                    if not isinstance(val, str) or not re.search(v["$regex"], val, flags):
                        return False
                if "$gt" in v and (val is None or val <= v["$gt"]):
                    return False
                if "$lt" in v and (val is None or val >= v["$lt"]):
                    return False
            elif val != v:
                return False
        return True

    def find_one(self, query: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        with self._store.lock:
            for doc in self._rows():
                if self._matches(doc, query):
                    return dict(doc)
            return None

    def find(self, query: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        q = query or {}
        with self._store.lock:
            return [dict(doc) for doc in self._rows() if self._matches(doc, q)]

    def insert_one(self, document: Dict[str, Any]) -> None:
        with self._store.lock:
            rows = self._rows()
            # Enforce unique indexes defined in Section 8
            if self._name == "users":
                for existing in rows:
                    if existing.get("email") == document.get("email"):
                        raise ValueError("Duplicate email in users collection")
            if self._name == "user_preferences":
                for existing in rows:
                    if existing.get("user_id") == document.get("user_id"):
                        raise ValueError("Duplicate user_id in user_preferences collection")
            rows.append(dict(document))
            self._store.save()

    def update_one(self, query: Dict[str, Any], update: Dict[str, Any], upsert: bool = False) -> bool:
        with self._store.lock:
            rows = self._rows()
            set_fields = update.get("$set", {})
            for idx, doc in enumerate(rows):
                if self._matches(doc, query):
                    updated = dict(doc)
                    updated.update(set_fields)
                    rows[idx] = updated
                    self._store.save()
                    return True
            if upsert:
                new_doc = dict(query)
                new_doc.update(set_fields)
                rows.append(new_doc)
                self._store.save()
                return True
            return False

    def delete_one(self, query: Dict[str, Any]) -> int:
        with self._store.lock:
            rows = self._rows()
            for idx, doc in enumerate(rows):
                if self._matches(doc, query):
                    rows.pop(idx)
                    self._store.save()
                    return 1
            return 0

    def delete_many(self, query: Dict[str, Any]) -> int:
        with self._store.lock:
            rows = self._rows()
            kept = [doc for doc in rows if not self._matches(doc, query)]
            deleted = len(rows) - len(kept)
            if deleted > 0:
                self._store.data[self._name] = kept
                self._store.save()
            return deleted

    def count_documents(self, query: Optional[Dict[str, Any]] = None) -> int:
        return len(self.find(query))


class LocalDatabase:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.lock = threading.RLock()
        self.data: Dict[str, List[Dict[str, Any]]] = {c: [] for c in COLLECTIONS}
        self._load()

    def _load(self) -> None:
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    for c in COLLECTIONS:
                        self.data[c] = loaded.get(c, [])
            except Exception:
                self.data = {c: [] for c in COLLECTIONS}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, separators=(",", ":")), encoding="utf-8")

    def __getitem__(self, name: str) -> LocalCollection:
        return LocalCollection(self, name)


class DatabaseManager:
    """Provides unified access to MongoDB or LocalDatabase fallback."""

    def __init__(self) -> None:
        self.mode: str = "local_json_fallback"
        self._mongo_client = None
        self._db: Any = None
        self.connect()

    def connect(self) -> None:
        try:
            import pymongo  # type: ignore

            client = pymongo.MongoClient(settings.mongo_uri, serverSelectionTimeoutMS=1200)
            client.admin.command("ping")
            db = client[settings.mongo_db_name]
            self._ensure_mongo_indexes(db, pymongo)
            self._mongo_client = client
            self._db = db
            self.mode = "mongodb"
            return
        except Exception:
            self._mongo_client = None
            self._db = LocalDatabase(settings.local_db_path)
            self.mode = "local_json_fallback"

    @staticmethod
    def _ensure_mongo_indexes(db: Any, pymongo_mod: Any) -> None:
        db["users"].create_index([("email", pymongo_mod.ASCENDING)], unique=True)
        db["user_preferences"].create_index([("user_id", pymongo_mod.ASCENDING)], unique=True)
        db["scans"].create_index([("user_id", pymongo_mod.ASCENDING), ("created_at", pymongo_mod.DESCENDING)])
        db["scans"].create_index([("domain", pymongo_mod.ASCENDING), ("created_at", pymongo_mod.DESCENDING)])
        db["threat_intelligence"].create_index(
            [("source", pymongo_mod.ASCENDING), ("indicator", pymongo_mod.ASCENDING)]
        )
        db["threat_intelligence"].create_index(
            [("status", pymongo_mod.ASCENDING), ("expires_at", pymongo_mod.ASCENDING)]
        )
        db["feedback"].create_index([("scan_id", pymongo_mod.ASCENDING), ("created_at", pymongo_mod.DESCENDING)])

    def collection(self, name: str) -> Any:
        return self._db[name]

    def reset_for_tests(self, test_db_path: Optional[Path] = None) -> None:
        path = test_db_path or settings.local_db_path
        self._mongo_client = None
        self._db = LocalDatabase(path)
        self.mode = "local_json_fallback"


db_manager = DatabaseManager()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
