"""The job queue under failure: dead workers, lost leases, errors and competition."""

from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from src.service import jobs as jobs_module
from src.service.jobs import JobQueue, Worker
from src.service.settings import ServiceSettings
from src.service.store import AuditLog, StateStore

SCENARIOS = Path(__file__).resolve().parent.parent / "sandbox_scenarios"
ALERT = {"signal_id": "INC-1", "source": "monitor", "title": "Load failing", "description": "Errors", "timestamp": "2026-12-16T02:14:12Z", "service": "loader"}


@pytest.fixture()
def queue(tmp_path):
    return JobQueue(StateStore.beside(tmp_path / "out"), ServiceSettings(bundle_root=SCENARIOS, max_attempts=3, lease_seconds=60))


def _submit(queue, **options):
    return queue.submit_incident(alert=ALERT, bundle=None, deduplicate=False, **options)[0]["id"]


def _advance(monkeypatch, seconds):
    real = time.time
    monkeypatch.setattr(jobs_module.time, "time", lambda: real() + seconds)


def test_a_dead_workers_job_is_taken_over_and_its_late_result_ignored(queue, monkeypatch):
    job_id = _submit(queue)
    assert queue.claim("first")["id"] == job_id
    assert queue.claim("second") is None
    _advance(monkeypatch, 61)
    assert queue.claim("second")["attempts"] == 2
    assert queue.renew(job_id, "first") is False
    assert queue.finish(job_id, "first", "PKG-late", "late") is False
    assert queue.finish(job_id, "second", "PKG-right", "right") is True
    assert queue.get(job_id)["package_id"] == "PKG-right"


def test_renewing_keeps_a_long_job(queue, monkeypatch):
    job_id = _submit(queue)
    queue.claim("first")
    _advance(monkeypatch, 50)
    assert queue.renew(job_id, "first")
    _advance(monkeypatch, 50)
    assert queue.claim("second") is None


def test_errors_are_retried_with_growing_delay_then_given_up(queue, config, tmp_path, monkeypatch):
    job_id = _submit(queue)
    worker = Worker(config, tmp_path / "out", queue)
    monkeypatch.setattr(worker, "_investigate", lambda job: (_ for _ in ()).throw(ConnectionError("token=abcd1234efgh5678 refused")))
    waits, offset = [], 0.0
    real = time.time
    for _ in range(3):
        monkeypatch.setattr(jobs_module.time, "time", lambda: real() + offset)
        assert worker.run_once()
        job = queue.get(job_id)
        waits.append(job["run_after"] - (real() + offset))
        assert not worker.run_once(), "a failed job must wait before it is tried again"
        offset += 700
    assert waits[1] > waits[0] > 0
    assert job["status"] == "dead" and job["attempts"] == 3
    assert "ConnectionError" in job["error"] and "abcd1234efgh5678" not in job["error"]
    assert AuditLog(queue.store).entries()[0]["action"] == "job.dead"
    assert queue.retry(job_id, actor="asha") and queue.get(job_id)["status"] == "queued"


def test_a_job_that_kills_its_worker_every_time_is_given_up(queue, monkeypatch):
    job_id = _submit(queue)
    for n in range(3):
        _advance(monkeypatch, 61 * n)
        assert queue.claim(f"worker-{n}")
    _advance(monkeypatch, 61 * 3 + 100)
    assert queue.claim("worker-4") is None
    assert queue.get(job_id)["status"] == "dead"


def test_package_made_before_a_crash_is_reused(queue, config, tmp_path, monkeypatch):
    queue.submit_incident(alert=None, bundle="scenario_01_schema_drift")
    first = Worker(config, tmp_path / "out", queue)
    monkeypatch.setattr(queue, "finish", lambda *a: False)  # The worker dies after writing the package.
    first.run_once()
    monkeypatch.undo()
    _advance(monkeypatch, 3700)
    second = Worker(config, tmp_path / "out", queue)
    monkeypatch.setattr(second, "_investigate", lambda job: pytest.fail("the investigation must not run twice"))
    assert second.run_once()
    assert len(queue.store.read("SELECT * FROM packages")) == 1
    assert queue.store.read("SELECT status FROM jobs")[0][0] == "done"


def test_every_job_runs_once_with_several_workers(queue, config, tmp_path, monkeypatch):
    ids = [_submit(queue) for _ in range(24)]
    seen: list[str] = []
    workers = [Worker(config, tmp_path / "out", queue, poll_seconds=0.01) for _ in range(4)]
    for worker in workers:
        monkeypatch.setattr(worker, "_investigate", lambda job: (seen.append(job["id"]), (_ for _ in ()).throw(jobs_module.InvalidRequest("stop")))[0])
    threads = [threading.Thread(target=lambda w=w: [None for _ in iter(w.run_once, False)]) for w in workers]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert sorted(seen) == sorted(ids)
    assert AuditLog(queue.store).verify().intact
