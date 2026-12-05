import hashlib
import os
import secrets
from pathlib import Path
from typing import Any

from .models import utc_now
from .storage import WorkspaceStore

VALID_ROLES = ("admin", "analyst", "viewer")


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def is_auth_enforced() -> bool:
    return os.getenv("VULNSAGE_AUTH_REQUIRED", "0").strip() == "1"


def create_api_key(db_path: Path | str, label: str, role: str = "analyst") -> dict[str, Any]:
    r = role.strip().lower()
    if r not in VALID_ROLES:
        raise ValueError(f"Role must be one of {VALID_ROLES}")
    raw_token = f"vs_{secrets.token_urlsafe(24)}"
    key_id = f"key_{secrets.token_hex(4)}"
    key_hash = _hash_key(raw_token)
    now = utc_now()

    store = WorkspaceStore(db_path)
    with store._connect() as conn:
        conn.execute(
            "INSERT INTO api_keys (key_id, label, role, key_hash, created_at) VALUES (?, ?, ?, ?, ?)",
            (key_id, label.strip() or "API Client", r, key_hash, now),
        )
        conn.commit()
    return {"key_id": key_id, "label": label, "role": r, "api_key": raw_token, "created_at": now}


def list_api_keys(db_path: Path | str) -> list[dict[str, Any]]:
    store = WorkspaceStore(db_path)
    with store._connect() as conn:
        rows = conn.execute("SELECT key_id, label, role, created_at FROM api_keys ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]


def verify_api_token(db_path: Path | str, token: str | None) -> dict[str, Any] | None:
    if not token:
        return None
    env_master = os.getenv("VULNSAGE_API_KEY", "").strip()
    if env_master and secrets.compare_digest(token.strip(), env_master):
        return {"key_id": "env-master", "label": "Master Env Key", "role": "admin"}
    h = _hash_key(token.strip())
    store = WorkspaceStore(db_path)
    with store._connect() as conn:
        row = conn.execute("SELECT key_id, label, role FROM api_keys WHERE key_hash = ?", (h,)).fetchone()
        return dict(row) if row else None
