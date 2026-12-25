"""Durable job queue and the worker that runs investigations.

Delivery is at least once. A worker holds a lease while it works and renews it. If the worker dies, the lease runs out
and another worker takes the job. A job that already produced a package is completed with that package, not run again.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from src.config import AgentConfig
from src.orchestrator import IncidentOrchestrator, OrchestrationRunResult
from src.schemas.normalizer import SignalNormalizer
from src.schemas.signal import AbnormalSignal
from src.security.redactor import SecretPIIRedactor
from src.service.digest import canonical_json
from src.service.settings import ServiceSettings
from src.service.store import AuditLog, StateStore

log = logging.getLogger("incident.jobs")
_BUNDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class InvalidRequest(ValueError):
    """The submission can never succeed as it is."""


class IdempotencyConflict(Exception):
    """The same idempotency key was used for a different request."""


def fingerprint(signal: AbnormalSignal) -> str:
    """Identify repeats of one alert: same service, environment, type and title, ignoring numbers and ids."""
    title = re.sub(r"\b(?:[0-9a-f]{6,}|\d[\d.,:%]*\w{0,3})\b", "#", signal.title.lower())
    return canonical_json([signal.service.lower(), signal.environment.lower(), signal.alert_type.lower(), re.sub(r"\W+", " ", title).strip()])


def bundle_path(root: Path, name: str) -> Path:
    """Resolve a bundle by name. Paths are never accepted, so a caller cannot point the service at other folders."""
    base = root.resolve()
    path = (base / name).resolve() if _BUNDLE_RE.match(name) else base
    if path.parent != base or not path.is_dir():
        raise InvalidRequest(f"There is no evidence bundle named '{name[:80]}'.")
    return path


class JobQueue:
    def __init__(self, store: StateStore, settings: ServiceSettings, redactor: SecretPIIRedactor | None = None) -> None:
        self.store, self.settings = store, settings
        self.audit = AuditLog(store)
        self.redactor = redactor or SecretPIIRedactor()

    # ------------------------------------------------------------------ submitting

    def submit_incident(
        self, *, alert: dict[str, Any] | None, bundle: str | None, level: int = 2, requested_by: str = "", idempotency_key: str | None = None, deduplicate: bool = True
    ) -> tuple[dict[str, Any], bool]:
        """Queue an investigation. Returns the job and whether it already existed."""
        folder = bundle_path(self.settings.bundle_root, bundle) if bundle else None
        if alert is None:
            if folder is None:
                raise InvalidRequest("Send an alert, the name of an evidence bundle, or both.")
            try:
                alert = json.loads((folder / "signal.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                raise InvalidRequest(f"The bundle '{bundle}' has no readable signal.json, so an alert is needed.") from None
        try:
            mark = fingerprint(SignalNormalizer.normalize(alert))
        except Exception as exc:
            raise InvalidRequest(f"The alert could not be read: {type(exc).__name__}.") from exc
        payload = {"kind": "incident", "alert": self.redactor.redact_structure(alert)[0], "bundle": bundle}
        return self._insert(payload, level, mark, requested_by, idempotency_key, deduplicate)

    def submit_revision(self, *, package_id: str, feedback: str, level: int, requested_by: str = "") -> dict[str, Any]:
        """Queue a new revision of a package that a reviewer sent back."""
        payload = {"kind": "revision", "package_id": package_id, "feedback": feedback}
        return self._insert(payload, level, f"revision:{package_id}", requested_by, f"revision:{package_id}", False)[0]

    def _insert(self, payload: dict[str, Any], level: int, mark: str, who: str, key: str | None, deduplicate: bool) -> tuple[dict[str, Any], bool]:
        body, now = canonical_json(payload), time.time()
        scoped = f"{who}|{key}" if key else None
        with self.store.write() as db:
            if scoped:
                row = db.execute("SELECT * FROM jobs WHERE idempotency_key=?", (scoped,)).fetchone()
                if row:
                    if row["payload"] != body or row["level"] != level:
                        raise IdempotencyConflict("This idempotency key was already used for a different request.")
                    return dict(row), True
            if deduplicate and self.settings.dedupe_minutes:
                row = db.execute(
                    "SELECT * FROM jobs WHERE fingerprint=? AND created_at>? AND status!='dead' ORDER BY created_at DESC LIMIT 1", (mark, now - 60 * self.settings.dedupe_minutes)
                ).fetchone()
                if row:
                    db.execute("UPDATE jobs SET duplicates=duplicates+1, updated_at=? WHERE id=?", (now, row["id"]))
                    return {**dict(row), "duplicates": row["duplicates"] + 1}, True
            job_id = f"job-{uuid.uuid4().hex[:16]}"
            db.execute(
                "INSERT INTO jobs (id, idempotency_key, fingerprint, payload, level, status, max_attempts, run_after, requested_by, created_at, updated_at) VALUES (?,?,?,?,?,'queued',?,?,?,?,?)",
                (job_id, scoped, mark, body, level, self.settings.max_attempts, now, who, now, now),
            )
            self.audit.append(who or "local", "job.submitted", job_id, {"kind": payload["kind"], "level": level})
        return self.get(job_id), False  # type: ignore[return-value]

    def get(self, job_id: str) -> dict[str, Any] | None:
        rows = self.store.read("SELECT * FROM jobs WHERE id=?", (job_id,))
        return dict(rows[0]) if rows else None

    def retry(self, job_id: str, *, actor: str) -> bool:
        """Put a dead job back in the queue with a fresh set of attempts."""
        with self.store.write() as db:
            now = time.time()
            done = db.execute("UPDATE jobs SET status='queued', attempts=0, run_after=?, error='', updated_at=? WHERE id=? AND status='dead'", (now, now, job_id)).rowcount == 1
            if done:
                self.audit.append(actor or "local", "job.retried", job_id)
        return done

    # ------------------------------------------------------------------ working

    def claim(self, owner: str) -> dict[str, Any] | None:
        """Take the next job that is ready, or one whose worker stopped renewing its lease."""
        now = time.time()
        ready = "((status='queued' AND run_after<=?) OR (status='running' AND lease_expires<?))"
        if not self.store.read(f"SELECT 1 FROM jobs WHERE {ready} LIMIT 1", (now, now)):
            return None
        with self.store.write() as db:
            while row := db.execute(f"SELECT * FROM jobs WHERE {ready} ORDER BY run_after, created_at LIMIT 1", (now, now)).fetchone():
                if row["attempts"] >= row["max_attempts"]:
                    self._bury(row["id"], "The worker stopped before finishing, on every attempt.")
                    continue
                db.execute(
                    "UPDATE jobs SET status='running', attempts=attempts+1, lease_owner=?, lease_expires=?, updated_at=? WHERE id=?", (owner, now + self.settings.lease_seconds, now, row["id"])
                )
                return {**dict(row), "status": "running", "attempts": row["attempts"] + 1, "lease_owner": owner}
        return None

    def renew(self, job_id: str, owner: str) -> bool:
        now = time.time()
        with self.store.write() as db:
            return db.execute("UPDATE jobs SET lease_expires=? WHERE id=? AND lease_owner=? AND status='running'", (now + self.settings.lease_seconds, job_id, owner)).rowcount == 1

    def finish(self, job_id: str, owner: str, package_id: str, run_folder: str) -> bool:
        """Complete a job. Has no effect when the lease was lost, because another worker then owns the job."""
        with self.store.write() as db:
            return db.execute(
                "UPDATE jobs SET status='done', package_id=?, run_folder=?, error='', lease_owner=NULL, lease_expires=NULL, updated_at=? WHERE id=? AND lease_owner=? AND status='running'",
                (package_id, run_folder, time.time(), job_id, owner),
            ).rowcount == 1

    def fail(self, job: dict[str, Any], owner: str, error: str, *, permanent: bool = False) -> None:
        now = time.time()
        with self.store.write() as db:
            if not db.execute("SELECT 1 FROM jobs WHERE id=? AND lease_owner=? AND status='running'", (job["id"], owner)).fetchone():
                return
            if permanent or job["attempts"] >= job["max_attempts"]:
                self._bury(job["id"], error)
                return
            wait = min(600.0, 2.0 ** job["attempts"])
            db.execute("UPDATE jobs SET status='queued', run_after=?, error=?, lease_owner=NULL, lease_expires=NULL, updated_at=? WHERE id=?", (now + wait, error, now, job["id"]))

    def _bury(self, job_id: str, error: str) -> None:
        with self.store.write() as db:
            db.execute("UPDATE jobs SET status='dead', error=?, lease_owner=NULL, lease_expires=NULL, updated_at=? WHERE id=?", (error, time.time(), job_id))
            self.audit.append("worker", "job.dead", job_id, {"error": error})

    def package_for(self, job_id: str) -> tuple[str, str] | None:
        rows = self.store.read("SELECT package_id, run_folder FROM packages WHERE job_id=? LIMIT 1", (job_id,))
        return (rows[0]["package_id"], rows[0]["run_folder"]) if rows else None


class Worker:
    """Runs queued investigations one at a time. Start as many as needed, in one process or several."""

    def __init__(self, config: AgentConfig, output_root: Path, queue: JobQueue, *, poll_seconds: float = 0.5) -> None:
        self.config, self.output_root, self.queue, self.poll = config, Path(output_root), queue, poll_seconds
        self.name = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> "Worker":
        self._thread = threading.Thread(target=self.run_forever, name=f"worker-{self.name}", daemon=True)
        self._thread.start()
        return self

    def stop(self, timeout: float = 20.0) -> None:
        """Stop taking jobs and let the current one finish. If it takes too long, its lease runs out and it is retried."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)

    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def run_forever(self) -> None:
        while not self._stop.is_set():
            try:
                busy = self.run_once()
            except Exception:  # For example a locked database. The loop must survive it.
                log.exception("worker loop failed")
                busy = False
            if not busy:
                self._stop.wait(self.poll)
        self.queue.store.close()

    def run_once(self) -> bool:
        """Process one job if there is one."""
        job = self.queue.claim(self.name)
        if job is None:
            return False
        started = time.perf_counter()
        extra = {"job_id": job["id"], "attempt": job["attempts"]}
        done = threading.Event()
        threading.Thread(target=self._keep_lease, args=(job["id"], done), daemon=True).start()
        try:
            made = self.queue.package_for(job["id"])
            if made is None:
                result = self._investigate(job)
                made = (result.package.package_id, Path(result.package.artifact_paths["run_dir"]).name)
            kept = self.queue.finish(job["id"], self.name, *made)
            log.info("job finished" if kept else "job finished after its lease was lost", extra={**extra, "package_id": made[0], "duration_ms": round((time.perf_counter() - started) * 1000)})
        except (InvalidRequest, FileNotFoundError) as exc:
            self.queue.fail(job, self.name, self._describe(exc), permanent=True)
            log.warning("job rejected", extra={**extra, "error": self._describe(exc)})
        except Exception as exc:
            self.queue.fail(job, self.name, self._describe(exc))
            log.exception("job failed", extra=extra)
        finally:
            done.set()
        return True

    def _keep_lease(self, job_id: str, done: threading.Event) -> None:
        try:
            while not done.wait(self.queue.settings.lease_seconds / 3):
                if not self.queue.renew(job_id, self.name):
                    return
        finally:
            self.queue.store.close()

    def _describe(self, exc: Exception) -> str:
        return self.queue.redactor.redact_text(f"{type(exc).__name__}: {exc}").redacted_text[:400]

    def _investigate(self, job: dict[str, Any]) -> OrchestrationRunResult:
        payload, settings = json.loads(job["payload"]), self.queue.settings
        orchestrator = IncidentOrchestrator(self.config)
        shared = dict(output_dir=self.output_root, job_id=job["id"], live_git_repo=settings.git_repo, gcp_project_id=settings.gcp_project)
        if payload["kind"] == "revision":
            row = self.queue.store.package(payload["package_id"])
            if row is None:
                raise InvalidRequest("The package to revise is not registered.")
            path = self.output_root / row["run_folder"] / "approval_package.json"
            return orchestrator.rerun_after_send_back(path, reviewer_feedback=payload["feedback"], **shared)
        shared["requested_by"] = job["requested_by"]
        if payload["bundle"]:
            return orchestrator.run_alert(payload["alert"], level=job["level"], telemetry_dir=bundle_path(settings.bundle_root, payload["bundle"]), **shared)
        with tempfile.TemporaryDirectory() as empty:  # No bundle: only the live connectors, if any are configured.
            return orchestrator.run_alert(payload["alert"], level=job["level"], telemetry_dir=empty, record_source=False, **shared)

