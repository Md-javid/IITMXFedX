"""Durable platform state in SQLite: packages, decisions, jobs, keys and the audit chain.

One file and no server, so a single node needs nothing else. All SQL lives in this package, so a different database
means replacing this module, not its callers.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from src.service.digest import canonical_json

GENESIS = "0" * 64
_SCHEMA = """
CREATE TABLE IF NOT EXISTS packages (
    package_id TEXT PRIMARY KEY, run_folder TEXT NOT NULL, incident_id TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL,
    status TEXT NOT NULL, requested_by TEXT NOT NULL DEFAULT '', job_id TEXT, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS packages_by_job ON packages(job_id);
CREATE TABLE IF NOT EXISTS decisions (
    package_id TEXT PRIMARY KEY, decision TEXT NOT NULL, reviewer TEXT NOT NULL, role TEXT NOT NULL, authentication TEXT NOT NULL, digest TEXT NOT NULL, decided_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, subject TEXT NOT NULL, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY, idempotency_key TEXT UNIQUE, fingerprint TEXT NOT NULL, payload TEXT NOT NULL, level INTEGER NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL, run_after REAL NOT NULL, lease_owner TEXT, lease_expires REAL, error TEXT NOT NULL DEFAULT '', package_id TEXT, run_folder TEXT,
    requested_by TEXT NOT NULL DEFAULT '', duplicates INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS jobs_ready ON jobs(status, run_after);
CREATE INDEX IF NOT EXISTS jobs_fingerprint ON jobs(fingerprint, created_at);
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, role TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class StateStore:
    """Thread-safe access to the platform database. Writers take the lock up front, so check-then-write is atomic."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        with self.write() as db:
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    db.execute(statement)

    @classmethod
    def beside(cls, output_root: str | Path) -> "StateStore":
        """The store that belongs to an output folder, unless INCIDENT_STATE_DIR names another place."""
        folder = os.getenv("INCIDENT_STATE_DIR")
        return cls((Path(folder) if folder else Path(output_root) / ".state") / "platform.db")

    def _connection(self) -> sqlite3.Connection:
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self.path, timeout=15, isolation_level=None)
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            self._local.db = db
        return db

    @contextmanager
    def write(self) -> Iterator[sqlite3.Connection]:
        """Run a block as one transaction. Any exception undoes all of it. Nested blocks join the outer one."""
        db = self._connection()
        if db.in_transaction:
            yield db
            return
        db.execute("BEGIN IMMEDIATE")
        try:
            yield db
        except BaseException:
            db.execute("ROLLBACK")
            raise
        db.execute("COMMIT")

    def read(self, sql: str, args: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        return self._connection().execute(sql, args).fetchall()

    def close(self) -> None:
        db = getattr(self._local, "db", None)
        if db is not None:
            db.close()
            self._local.db = None

    # ------------------------------------------------------------------ packages

    def register_package(self, package: dict[str, Any], run_folder: str, *, job_id: str | None = None) -> None:
        with self.write() as db:
            db.execute(
                "INSERT INTO packages VALUES (?,?,?,?,?,?,?,?,?)",
                (package["package_id"], run_folder, package["incident_id"], package["revision"], package["content_digest"], package["status"], package.get("requested_by") or "", job_id, now_iso()),
            )
            AuditLog(self).append(
                "pipeline", "package.created", package["package_id"],
                {"requested_by": package.get("requested_by") or "", "digest": package["content_digest"], "revision": package["revision"], "parent": package.get("parent_package_id") or "", "status": package["status"]},
            )

    def package(self, package_id: str) -> sqlite3.Row | None:
        rows = self.read("SELECT * FROM packages WHERE package_id=?", (package_id,))
        return rows[0] if rows else None


@dataclass(frozen=True)
class ChainCheck:
    intact: bool
    records: int
    head: str
    broken_at: int | None = None
    reason: str = ""


class AuditLog:
    """Append-only log in which every record carries the hash of the one before it.

    Editing, reordering or removing a record breaks the chain from that point. Removing the newest records cannot be
    seen from the chain alone, so `head` should also be recorded somewhere else, such as the central log.
    """

    def __init__(self, store: StateStore) -> None:
        self.store = store

    @staticmethod
    def _hash(seq: int, at: str, actor: str, action: str, subject: str, detail: str, prev: str) -> str:
        return hashlib.sha256(canonical_json([seq, at, actor, action, subject, detail, prev]).encode("utf-8")).hexdigest()

    def append(self, actor: str, action: str, subject: str, detail: dict[str, Any] | None = None) -> str:
        with self.store.write() as db:
            last = db.execute("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (last["seq"] + 1, last["hash"]) if last else (1, GENESIS)
            at, body = now_iso(), canonical_json(detail or {})
            digest = self._hash(seq, at, actor, action, subject, body, prev)
            db.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?,?)", (seq, at, actor, action, subject, body, prev, digest))
        return digest

    def entries(self, *, subject: str | None = None, limit: int = 100, before: int | None = None) -> list[dict[str, Any]]:
        where, args = ["1=1"], []
        if subject:
            where.append("subject=?")
            args.append(subject)
        if before:
            where.append("seq<?")
            args.append(before)
        rows = self.store.read(f"SELECT * FROM audit WHERE {' AND '.join(where)} ORDER BY seq DESC LIMIT ?", (*args, max(1, min(limit, 500))))
        return [dict(row) for row in rows]

    def verify(self) -> ChainCheck:
        prev, expected, count = GENESIS, 1, 0
        for row in self.store.read("SELECT * FROM audit ORDER BY seq"):
            if row["seq"] != expected:
                return ChainCheck(False, count, prev, expected, "a record is missing")
            if row["prev_hash"] != prev:
                return ChainCheck(False, count, prev, row["seq"], "the link to the previous record does not match")
            if self._hash(row["seq"], row["at"], row["actor"], row["action"], row["subject"], row["detail"], row["prev_hash"]) != row["hash"]:
                return ChainCheck(False, count, prev, row["seq"], "the record was changed after it was written")
            prev, expected, count = row["hash"], expected + 1, count + 1
        return ChainCheck(True, count, prev)
