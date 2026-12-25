"""API keys. A key is shown once, when it is created. Only a salted hash is stored."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from typing import Any

from src.service.gate import ROLES, Identity
from src.service.store import AuditLog, StateStore, now_iso

_KEY_RE = re.compile(r"^iip_([0-9a-f]{12})_([A-Za-z0-9_-]{43})$")


def _hash(salt: str, secret: str) -> str:
    # The secret has 256 random bits, so a slow password hash would add nothing.
    return hashlib.sha256(f"{salt}:{secret}".encode("utf-8")).hexdigest()


class ApiKeys:
    def __init__(self, store: StateStore) -> None:
        self.store = store

    def create(self, name: str, role: str, *, actor: str = "command-line") -> str:
        """Create a key for one person or system and return it. It cannot be shown again."""
        name = name.strip()
        if not re.fullmatch(r"[\w .@-]{2,64}", name):
            raise ValueError("The name needs 2 to 64 letters, digits, spaces or . _ @ -")
        if role not in ROLES:
            raise ValueError(f"The role must be one of: {', '.join(ROLES)}.")
        key_id, secret, salt = secrets.token_hex(6), secrets.token_urlsafe(32), secrets.token_hex(16)
        with self.store.write() as db:
            db.execute("INSERT INTO api_keys VALUES (?,?,?,?,?,?,NULL)", (key_id, name, role, salt, _hash(salt, secret), now_iso()))
            AuditLog(self.store).append(actor, "key.created", key_id, {"name": name, "role": role})
        return f"iip_{key_id}_{secret}"

    def revoke(self, key_id: str, *, actor: str = "command-line") -> bool:
        with self.store.write() as db:
            done = db.execute("UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL", (now_iso(), key_id)).rowcount == 1
            if done:
                AuditLog(self.store).append(actor, "key.revoked", key_id)
        return done

    def list(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.store.read("SELECT id, name, role, created_at, revoked_at FROM api_keys ORDER BY created_at")]

    def configured(self) -> bool:
        """True once any key was ever created, so that revoking the last key does not open the service."""
        return bool(self.store.read("SELECT 1 FROM api_keys LIMIT 1"))

    def authenticate(self, presented: str) -> Identity | None:
        match = _KEY_RE.match(presented.strip())
        if not match:
            return None
        rows = self.store.read("SELECT * FROM api_keys WHERE id=? AND revoked_at IS NULL", (match.group(1),))
        salt, expected = (rows[0]["salt"], rows[0]["hash"]) if rows else ("none", "0" * 64)
        if not hmac.compare_digest(_hash(salt, match.group(2)), expected) or not rows:
            return None
        return Identity(rows[0]["name"], rows[0]["role"], "api_key")
