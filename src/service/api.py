"""Version 1 of the HTTP API. Nothing here can change an investigated system."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any, Callable, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from src.schemas.enums import ApprovalStatus, HumanDecisionAction
from src.service.gate import ApprovalGate, GateError, Identity
from src.service.jobs import IdempotencyConflict, InvalidRequest, JobQueue
from src.service.store import AuditLog, StateStore

REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'"


class IncidentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert: dict[str, Any] | None = Field(default=None, description="Alert as sent by Cloud Monitoring, Prometheus, PagerDuty or Airflow, or in the canonical form")
    bundle: str | None = Field(default=None, max_length=128, description="Name of an evidence bundle on the server")
    level: Literal[1, 2] = Field(default=2, description="1 stops after the diagnosis. 2 adds the recommendation")
    deduplicate: bool = Field(default=True, description="Return the existing job when the same alert was sent recently")


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: HumanDecisionAction
    package_digest: str = Field(..., min_length=64, max_length=64, description="content_digest of the package you reviewed")
    comments: str = Field(default="", max_length=4000)
    reviewer: str | None = Field(default=None, max_length=64, description="Used only when no API keys are configured")
    investigate_again: bool = Field(default=True, description="After SEND_BACK, queue a new revision")


def caller(request: Request) -> Identity:
    return request.state.identity


def need(role: str) -> Callable[[Identity], Identity]:
    def check(identity: Annotated[Identity, Depends(caller)]) -> Identity:
        if not identity.may(role):
            raise HTTPException(403, f"The role '{identity.role}' is not enough. This needs '{role}'.")
        return identity

    return check


Viewer = Annotated[Identity, Depends(need("viewer"))]
Operator = Annotated[Identity, Depends(need("operator"))]
Approver = Annotated[Identity, Depends(need("approver"))]


def job_view(job: dict[str, Any]) -> dict[str, Any]:
    view = {k: job[k] for k in ("id", "status", "attempts", "max_attempts", "duplicates", "error", "level", "requested_by", "package_id", "created_at", "updated_at")}
    return {**view, "links": {"self": f"/v1/jobs/{job['id']}", **({"package": f"/v1/packages/{job['package_id']}"} if job["package_id"] else {})}}


def build_router(store: StateStore, queue: JobQueue, output_root: Path) -> APIRouter:
    router = APIRouter(prefix="/v1", tags=["v1"])
    gate, audit = ApprovalGate(store, queue.redactor), AuditLog(store)

    def folder(package_id: str) -> Path:
        row = store.package(package_id)
        path = output_root / row["run_folder"] if row else None
        if path is None or not (path / "approval_package.json").exists():
            raise HTTPException(404, "There is no such package.")
        return path

    def text(package_id: str, name: str) -> str:
        path = folder(package_id) / name
        if not path.exists():
            raise HTTPException(404, "This run did not write that file.")
        return path.read_text(encoding="utf-8")

    @router.get("/whoami")
    def whoami(who: Viewer) -> dict[str, str]:
        return {"name": who.name, "role": who.role, "authentication": who.authentication}

    @router.post("/incidents", status_code=202)
    def submit(body: IncidentRequest, who: Operator, response: Response, idempotency_key: Annotated[str | None, Header(max_length=128)] = None) -> dict[str, Any]:
        """Queue a read-only investigation. Repeats of an open alert return the job that already exists."""
        try:
            job, existed = queue.submit_incident(
                alert=body.alert, bundle=body.bundle, level=body.level, requested_by=_requester(who), idempotency_key=idempotency_key, deduplicate=body.deduplicate
            )
        except InvalidRequest as exc:
            raise HTTPException(422, str(exc)) from exc
        except IdempotencyConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        response.status_code = 200 if existed else 202
        response.headers["Location"] = f"/v1/jobs/{job['id']}"
        return {**job_view(job), "already_existed": existed}

    @router.get("/jobs")
    def jobs(who: Viewer, status: Literal["queued", "running", "done", "dead"] | None = None, limit: Annotated[int, Query(ge=1, le=200)] = 50) -> dict[str, Any]:
        rows = store.read(f"SELECT * FROM jobs {'WHERE status=?' if status else ''} ORDER BY created_at DESC LIMIT ?", (status, limit) if status else (limit,))
        return {"jobs": [job_view(dict(r)) for r in rows]}

    @router.get("/jobs/{job_id}")
    def job(job_id: str, who: Viewer) -> dict[str, Any]:
        found = queue.get(job_id)
        if found is None:
            raise HTTPException(404, "There is no such job.")
        return job_view(found)

    @router.post("/jobs/{job_id}/retry", status_code=202)
    def retry(job_id: str, who: Operator) -> dict[str, Any]:
        if queue.get(job_id) is None:
            raise HTTPException(404, "There is no such job.")
        if not queue.retry(job_id, actor=who.name):
            raise HTTPException(409, "Only a job that ran out of attempts can be retried.")
        return job_view(queue.get(job_id))  # type: ignore[arg-type]

    @router.get("/packages")
    def packages(who: Viewer, status: ApprovalStatus | None = None, limit: Annotated[int, Query(ge=1, le=200)] = 50) -> dict[str, Any]:
        rows = store.read(f"SELECT * FROM packages {'WHERE status=?' if status else ''} ORDER BY created_at DESC LIMIT ?", (status.value, limit) if status else (limit,))
        return {"packages": [{**dict(r), "links": {"self": f"/v1/packages/{r['package_id']}"}} for r in rows]}

    @router.get("/packages/{package_id}")
    def package(package_id: str, who: Viewer) -> dict[str, Any]:
        return json.loads(text(package_id, "approval_package.json"))

    @router.get("/packages/{package_id}/trace")
    def trace(package_id: str, who: Viewer) -> dict[str, Any]:
        return json.loads(text(package_id, "trace.json"))

    @router.get("/packages/{package_id}/usage")
    def usage(package_id: str, who: Viewer) -> dict[str, Any]:
        return json.loads(text(package_id, "usage_declaration.json"))

    @router.get("/packages/{package_id}/report")
    def report(package_id: str, who: Viewer, format: Literal["html", "markdown"] = "html") -> Response:
        if format == "markdown":
            return PlainTextResponse(text(package_id, "incident_report.md"), media_type="text/markdown; charset=utf-8")
        return HTMLResponse(text(package_id, "incident_report.html"), headers={"Content-Security-Policy": REPORT_CSP})

    @router.post("/packages/{package_id}/decisions", status_code=201)
    def decide(package_id: str, body: DecisionRequest, who: Approver) -> dict[str, Any]:
        """Record a decision. It is bound to the digest you reviewed, is final for this revision, and executes nothing."""
        identity = who if who.authentication == "api_key" or not body.reviewer else Identity(body.reviewer.strip() or who.name, "approver")
        try:
            decided = gate.decide(folder(package_id) / "approval_package.json", decision=body.decision, identity=identity, comments=body.comments, reviewed_digest=body.package_digest)
        except GateError as exc:
            raise HTTPException(exc.status, str(exc)) from exc
        result: dict[str, Any] = {"package_id": package_id, "status": decided.status.value, "decision": decided.human_decision.model_dump(mode="json")}  # type: ignore[union-attr]
        if body.decision == HumanDecisionAction.SEND_BACK and body.investigate_again:
            result["revision_job"] = job_view(queue.submit_revision(package_id=package_id, feedback=decided.human_decision.comments, level=decided.execution_level, requested_by=_requester(who)))  # type: ignore[union-attr]
        return result

    @router.get("/audit")
    def audit_log(who: Approver, subject: str | None = None, before: int | None = None, limit: Annotated[int, Query(ge=1, le=500)] = 100) -> dict[str, Any]:
        entries = audit.entries(subject=subject, limit=limit, before=before)
        return {"records": [{**e, "detail": json.loads(e["detail"])} for e in entries], "next_before": entries[-1]["seq"] if len(entries) == limit else None}

    @router.get("/audit/verify")
    def audit_verify(who: Approver) -> JSONResponse:
        check = audit.verify()
        return JSONResponse(vars(check), status_code=200 if check.intact else 409)

    return router


def _requester(who: Identity) -> str:
    """Without API keys a name proves nothing, so none is recorded as the requester."""
    return who.name if who.authentication == "api_key" else ""
