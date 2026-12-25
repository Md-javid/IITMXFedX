"""The HTTP API, tested mostly by trying to misuse it."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.service.observability import JsonFormatter
from src.service.settings import ServiceSettings
from src.web.app import create_app

REPO_ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = REPO_ROOT / "sandbox_scenarios"
ALERT = {"signal_id": "INC-1", "source": "monitor", "title": "Load job failing", "description": "Errors", "timestamp": "2026-12-16T02:14:12Z", "service": "loader", "severity_hint": "P2"}


class Platform:
    def __init__(self, tmp_path, **settings):
        self.app = create_app(config_path=REPO_ROOT / "config" / "agent_config.yaml", output_dir=tmp_path / "out", settings=ServiceSettings(bundle_root=SCENARIOS, **settings))
        self.state = self.app.state

    def client(self, key: str | None = None, base_url: str = "http://localhost") -> TestClient:
        return TestClient(self.app, base_url=base_url, headers={"Authorization": f"Bearer {key}"} if key else {}, raise_server_exceptions=False)

    def key(self, name: str, role: str) -> TestClient:
        return self.client(self.state.keys.create(name, role))

    def work(self) -> bool:
        return self.state.workers[0].run_once()


@pytest.fixture()
def platform(tmp_path):
    return Platform(tmp_path)


# ---------------------------------------------------------------------------------------------- who gets in


@pytest.mark.parametrize("base_url", ["http://10.0.0.5", "http://rebind.attacker.example"])
def test_without_keys_only_the_local_machine_is_served(platform, base_url):
    assert platform.client().get("/v1/packages").status_code == 200
    assert platform.client(base_url=base_url).get("/v1/packages").status_code == 403


def test_requests_from_other_web_sites_are_refused(platform):
    for origin in ("https://attacker.example", "null"):
        assert platform.client().post("/v1/incidents", json={"bundle": "scenario_01_schema_drift"}, headers={"Origin": origin}).status_code == 403
    assert platform.client().get("/v1/packages", headers={"Origin": "http://localhost"}).status_code == 200


def test_once_a_key_exists_every_data_route_needs_one(platform):
    key = platform.state.keys.create("asha", "admin")
    open_routes = {"/", "/healthz", "/readyz", "/api/health", "/docs", "/openapi.json"}
    paths = {(m, r.path) for r in platform.app.routes for m in getattr(r, "methods", ()) if m in {"GET", "POST"}} | {(m.upper(), p) for p, ops in platform.app.openapi()["paths"].items() for m in ops}
    checked = 0
    for method, path in paths:
        if path in open_routes or path.startswith("/docs") or path == "/redoc":
            continue
        response = platform.client().request(method, path.replace("{", "").replace("}", ""))
        assert response.status_code in {401, 429}, (method, path, response.status_code)
        checked += 1
    assert checked >= 18
    assert platform.client(key).get("/v1/whoami").json() == {"name": "asha", "role": "admin", "authentication": "api_key"}


def test_wrong_and_revoked_keys_are_refused_and_revoking_the_last_key_does_not_open_the_service(platform):
    key = platform.state.keys.create("asha", "admin")
    altered = key[:-1] + ("A" if key[-1] != "A" else "B")
    for bad in (altered, "iip_000000000000_" + "x" * 43, "", "Bearer", key[:20]):
        assert platform.client(bad).get("/v1/whoami").status_code == 401
    assert platform.state.keys.revoke(key.split("_")[1])
    assert platform.client(key).get("/v1/whoami").status_code == 401
    assert platform.client().get("/v1/packages").status_code == 401


def test_keys_are_not_stored_in_readable_form(platform, tmp_path):
    secret = platform.state.keys.create("asha", "admin").split("_", 2)[2]
    platform.state.store.read("PRAGMA wal_checkpoint(FULL)")
    assert all(secret.encode() not in p.read_bytes() for p in (tmp_path / "out" / ".state").iterdir())


@pytest.mark.parametrize(
    ("role", "submit", "decide", "audit"), [("viewer", 403, 403, 403), ("operator", 202, 403, 403), ("approver", 202, 404, 200), ("admin", 202, 404, 200)]
)
def test_roles(platform, role, submit, decide, audit):
    client = platform.key("sam", role)
    assert client.get("/v1/packages").status_code == 200
    assert client.post("/v1/incidents", json={"alert": ALERT}).status_code == submit
    assert client.post("/v1/packages/PKG-none/decisions", json={"decision": "APPROVE", "package_digest": "0" * 64}).status_code == decide
    assert client.get("/v1/audit").status_code == audit


# ---------------------------------------------------------------------------------------------- submitting


def test_repeated_alert_returns_the_same_job(platform):
    client = platform.client()
    first = client.post("/v1/incidents", json={"alert": ALERT})
    again = client.post("/v1/incidents", json={"alert": {**ALERT, "signal_id": "INC-2", "timestamp": "2026-12-16T02:19:00Z"}})
    other = client.post("/v1/incidents", json={"alert": {**ALERT, "service": "another-loader"}})
    assert (first.status_code, again.status_code, other.status_code) == (202, 200, 202)
    assert again.json()["id"] == first.json()["id"] != other.json()["id"]
    assert again.json()["duplicates"] == 1
    assert client.post("/v1/incidents", json={"alert": ALERT, "deduplicate": False}).status_code == 202


def test_idempotency_key(platform):
    client, headers = platform.client(), {"Idempotency-Key": "abc-123"}
    first = client.post("/v1/incidents", json={"alert": ALERT, "deduplicate": False}, headers=headers)
    same = client.post("/v1/incidents", json={"alert": ALERT, "deduplicate": False}, headers=headers)
    different = client.post("/v1/incidents", json={"alert": {**ALERT, "service": "x"}, "deduplicate": False}, headers=headers)
    assert (first.status_code, same.status_code, different.status_code) == (202, 200, 409)
    assert same.json()["id"] == first.json()["id"]


@pytest.mark.parametrize("bundle", ["../tests", "..", ".", "/etc", "C:\\Windows", "scenario_01_schema_drift/..", "scenario_01_schema_drift/../../src", "nope", "a\x00b", ""])
def test_bundle_names_cannot_leave_the_allowed_folder(platform, bundle):
    response = platform.client().post("/v1/incidents", json={"alert": ALERT if bundle else None, "bundle": bundle})
    assert response.status_code == 422


@pytest.mark.parametrize("alert_id", ["../../escaped", "..\\..\\escaped", "/etc/x", "C:\\x", "scheduled__2026-12-16T02:00:00+00:00", "a');alert(1);//", "<img src=x>", "n" * 500, "..", "\u202e"])
def test_alert_ids_from_outside_cannot_choose_where_files_go(platform, tmp_path, alert_id):
    client = platform.client()
    client.post("/v1/incidents", json={"alert": {**ALERT, "signal_id": alert_id}})
    platform.work()
    job = client.get("/v1/jobs").json()["jobs"][0]
    assert job["status"] == "done", job["error"]
    runs = [p for p in (tmp_path / "out").iterdir() if p.is_dir() and p.name != ".state"]
    assert len(runs) == 1 and (runs[0] / "approval_package.json").exists()
    assert {p.name for p in tmp_path.iterdir()} == {"out"}
    assert client.get(job["links"]["package"]).status_code == 200


def test_secrets_in_an_alert_are_masked_before_they_are_stored(platform):
    platform.client().post("/v1/incidents", json={"alert": {**ALERT, "description": "failed with password=Hunter2Hunter2 for priya@example.com"}})
    stored = platform.state.store.read("SELECT payload FROM jobs")[0][0]
    assert "Hunter2" not in stored and "priya@" not in stored


def test_validation_errors_do_not_repeat_submitted_values(platform):
    response = platform.client().post("/v1/incidents", json={"alert": "password=Hunter2Hunter2", "level": 7})
    assert response.status_code == 422 and "Hunter2" not in response.text


def test_large_requests_are_refused_even_without_a_declared_length(tmp_path):
    client = Platform(tmp_path, max_body_bytes=2048).client()
    assert client.post("/v1/incidents", json={"alert": {**ALERT, "description": "x" * 4000}}).status_code == 413
    assert client.post("/v1/incidents", content=(b"x" * 500 for _ in range(10))).status_code == 413


def test_rate_limit(tmp_path):
    client = Platform(tmp_path, requests_per_minute=20).client()
    codes = [client.get("/v1/packages").status_code for _ in range(8)]
    assert codes == [200] * 5 + [429] * 3
    assert int(client.get("/v1/packages").headers["Retry-After"]) >= 1


def test_internal_errors_do_not_leak_details(platform, monkeypatch):
    monkeypatch.setattr(platform.state.store, "read", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret path C:/private")) if "FROM packages" in a[0] else [])
    response = platform.client().get("/v1/packages")
    assert response.status_code == 500 and "private" not in response.text
    assert response.headers["X-Request-ID"]


# ---------------------------------------------------------------------------------------------- the whole flow


def test_incident_to_decision(platform):
    operator, approver = platform.key("asha", "operator"), platform.key("ravi", "approver")
    job = operator.post("/v1/incidents", json={"bundle": "scenario_02_iam_permission_gcp"}).json()
    assert platform.work() and not platform.work()
    done = operator.get(job["links"]["self"]).json()
    assert done["status"] == "done"
    package = approver.get(done["links"]["package"]).json()
    assert package["status"] == "PENDING_HUMAN_APPROVAL" and package["requested_by"] == "asha"

    url = f"/v1/packages/{package['package_id']}"
    assert "Content-Security-Policy" in approver.get(f"{url}/report").headers
    assert "## Root cause" in approver.get(f"{url}/report?format=markdown").text
    assert approver.get(f"{url}/trace").json()["investigation_steps"]
    assert approver.get(f"{url}/usage").json()["total_llm_calls"] == 0

    body = {"decision": "APPROVE", "package_digest": package["content_digest"], "comments": "Checked the policy."}
    assert approver.post(f"{url}/decisions", json={**body, "package_digest": "f" * 64}).status_code == 409
    decided = approver.post(f"{url}/decisions", json={**body, "reviewer": "someone-else"})
    assert decided.status_code == 201
    assert decided.json()["decision"]["reviewer"] == "ravi", "the name comes from the key, not from the request"
    assert decided.json()["decision"]["execution_performed"] is False
    assert approver.post(f"{url}/decisions", json=body).status_code == 409

    assert approver.get("/v1/audit/verify").json()["intact"] is True
    actions = [r["action"] for r in approver.get(f"/v1/audit?subject={package['package_id']}").json()["records"]]
    assert actions == ["decision.refused", "decision.approve", "decision.refused", "package.created"]


def test_requester_cannot_approve_their_own_p1_change(platform):
    client = platform.key("asha", "approver")
    client.post("/v1/incidents", json={"bundle": "scenario_02_iam_permission_gcp"})
    platform.work()
    row = client.get("/v1/packages").json()["packages"][0]
    response = client.post(f"/v1/packages/{row['package_id']}/decisions", json={"decision": "APPROVE", "package_digest": row["digest"]})
    assert response.status_code == 403 and "person who asked" in response.json()["detail"]


def test_sending_back_queues_a_new_revision(platform):
    client = platform.client()
    client.post("/v1/incidents", json={"bundle": "scenario_01_schema_drift"})
    platform.work()
    row = client.get("/v1/packages").json()["packages"][0]
    sent = client.post(f"/v1/packages/{row['package_id']}/decisions", json={"decision": "SEND_BACK", "package_digest": row["digest"], "comments": "Check the schema history."})
    assert sent.status_code == 201
    assert platform.work()
    job = client.get(sent.json()["revision_job"]["links"]["self"]).json()
    revised = client.get(job["links"]["package"]).json()
    assert (revised["revision"], revised["parent_package_id"]) == (2, row["package_id"])
    assert revised["reviewer_feedback_incorporated"] == "Check the schema history."
    assert revised["status"] == "PENDING_HUMAN_APPROVAL"


def test_who_sent_a_p1_back_may_approve_the_revision_but_the_requester_still_may_not(platform):
    requester, reviewer = platform.key("asha", "approver"), platform.key("ravi", "approver")
    requester.post("/v1/incidents", json={"bundle": "scenario_02_iam_permission_gcp"})
    platform.work()
    row = reviewer.get("/v1/packages").json()["packages"][0]
    reviewer.post(f"/v1/packages/{row['package_id']}/decisions", json={"decision": "SEND_BACK", "package_digest": row["digest"], "comments": "Look again."})
    platform.work()
    revised = next(p for p in reviewer.get("/v1/packages").json()["packages"] if p["revision"] == 2)
    assert revised["requested_by"] == "asha"
    url, body = f"/v1/packages/{revised['package_id']}/decisions", {"decision": "APPROVE", "package_digest": revised["digest"]}
    assert requester.post(url, json=body).status_code == 403
    assert reviewer.post(url, json=body).status_code == 201


def test_workers_run_with_the_server_and_readiness_reports_them(platform):
    assert platform.client().get("/readyz").status_code == 503
    with platform.client() as client:
        assert client.get("/readyz").json()["status"] == "ready"
        job = client.post("/v1/incidents", json={"bundle": "scenario_04_transient_canary_false_alarm"} if (SCENARIOS / "scenario_04_transient_canary_false_alarm").exists() else {"bundle": sorted(p.name for p in SCENARIOS.iterdir())[3]}).json()
        deadline = time.monotonic() + 20
        while (state := client.get(job["links"]["self"]).json())["status"] != "done" and time.monotonic() < deadline:
            time.sleep(0.1)
        assert state["status"] == "done", state


def test_metrics_cover_requests_jobs_and_decisions(platform):
    client = platform.client()
    client.post("/v1/incidents", json={"alert": ALERT})
    client.get("/v1/jobs/unknown")
    text = client.get("/metrics").text
    assert 'incident_jobs{status="queued"} 1' in text
    assert 'route="/v1/jobs/{job_id}",status="404"' in text
    assert 'incident_decisions_total{decision="APPROVE"} 0' in text


def test_log_lines_are_json_and_masked():
    record = logging.makeLogRecord({"name": "incident", "levelname": "ERROR", "msg": "failed for %s", "args": ("priya@example.com",), "note": "password=Hunter2Hunter2"})
    line = JsonFormatter().format(record)
    assert json.loads(line)["severity"] == "ERROR"
    assert "priya@" not in line and "Hunter2" not in line
