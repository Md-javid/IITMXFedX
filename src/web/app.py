"""The web application: the review workbench, its `/api` routes, and the versioned `/v1` API.

Strictly adheres to the read-only infrastructure rule:
- Investigations execute ONLY read-only connectors.
- Human approval decisions (`APPROVE`, `REJECT`, `SEND_BACK`) are only recorded, with
  `execution_performed=False`.
- Never modifies external code, configs, pipelines, or cloud infrastructure.
"""

from __future__ import annotations

import json
import os
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from src.benchmark import run_evaluation_benchmark
from src.config import load_config
from src.orchestrator import IncidentOrchestrator
from src.schemas.approval import ApprovalPackage
from src.schemas.enums import HumanDecisionAction
from src.schemas.normalizer import SignalNormalizer
from src.security.injection_guard import PromptInjectionGuard
from src.security.read_only_guard import ReadOnlyGuard, ReadOnlyViolationError
from src.security.redactor import SecretPIIRedactor
from src.service.api import REPORT_CSP, build_router, need
from src.service.auth import ApiKeys
from src.service.gate import ApprovalGate, GateError, Identity
from src.service.http import Protection
from src.service.jobs import JobQueue, Worker
from src.service.observability import RequestMetrics, platform_metrics
from src.service.settings import ServiceSettings
from src.service.store import StateStore


class RunScenarioRequest(BaseModel):
    scenario_name: str = Field(..., min_length=1)
    level: Literal[1, 2] = 2


class RunCustomSignalRequest(BaseModel):
    raw_alert: dict[str, Any]
    level: Literal[1, 2] = 2


class HumanDecisionRequest(BaseModel):
    decision: HumanDecisionAction
    reviewer: str = Field(..., min_length=1)
    comments: str = ""
    rerun_on_send_back: bool = False
    package_digest: str | None = None


class GuardrailProbeRequest(BaseModel):
    sample_text: str = ""
    probe_query: str = ""
    probe_action: str = "read"


def _safe_run_dir(output_dir: Path, run_folder: str) -> Path:
    resolved_base = output_dir.resolve()
    target = (resolved_base / run_folder).resolve()
    try:
        target.relative_to(resolved_base)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid run folder path.") from exc
    if not target.is_dir() or not (target / "approval_package.json").exists():
        raise HTTPException(status_code=404, detail=f"Run '{run_folder}' not found.")
    return target


def _works(check: Any) -> bool:
    try:
        check()
        return True
    except Exception:
        return False


def _requester(request: Request) -> str:
    who: Identity = request.state.identity
    return who.name if who.authentication == "api_key" else ""


def create_app(
    *,
    config_path: str | Path = "config/agent_config.yaml",
    output_dir: str | Path | None = None,
    scenarios_dir: str | Path = "sandbox_scenarios",
    settings: ServiceSettings | None = None,
) -> FastAPI:
    settings = settings or ServiceSettings.from_env(scenarios_dir)
    cfg = load_config(config_path)
    out_root = Path(output_dir or cfg.output.directory).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    scen_root = settings.bundle_root.resolve()
    store = StateStore.beside(out_root)
    keys, metrics = ApiKeys(store), RequestMetrics()
    queue = JobQueue(store, settings, SecretPIIRedactor(cfg.security.redaction))
    workers = [Worker(cfg, out_root, queue) for _ in range(settings.workers)]
    static_index = Path(__file__).resolve().parent / "static" / "index.html"

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        for worker in workers:
            worker.start()
        yield
        for worker in workers:
            worker.stop()

    app = FastAPI(
        title="Incident Intelligence Platform",
        description="Read-only incident investigation with a mandatory human approval gate. No route changes an investigated system.",
        version=cfg.framework.version,
        lifespan=lifespan,
    )
    app.state.store, app.state.queue, app.state.keys, app.state.workers = store, queue, keys, workers
    app.add_middleware(Protection, settings=settings, keys=keys, metrics=metrics)
    app.include_router(build_router(store, queue, out_root))
    viewer, operator, approver = Depends(need("viewer")), Depends(need("operator")), Depends(need("approver"))

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        """Say what is wrong without repeating the submitted values, which may hold secrets."""
        return JSONResponse({"detail": [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in exc.errors()]}, status_code=422)

    @app.get("/healthz", tags=["operations"])
    def healthz() -> dict[str, str]:
        """The process is running."""
        return {"status": "ok"}

    @app.get("/readyz", tags=["operations"])
    def readyz() -> JSONResponse:
        """The process can do its work: state is readable, output is writable, workers are running."""
        checks = {"state_store": _works(lambda: store.read("SELECT 1")), "output_directory": os.access(out_root, os.W_OK), "workers": all(w.alive() for w in workers)}
        return JSONResponse({"status": "ready" if all(checks.values()) else "not ready", "checks": checks}, status_code=200 if all(checks.values()) else 503)

    @app.get("/metrics", dependencies=[viewer], response_class=PlainTextResponse, tags=["operations"])
    def prometheus_metrics() -> str:
        return "\n".join([*metrics.render(), *platform_metrics(store)]) + "\n"

    @app.get("/", response_class=HTMLResponse)
    def serve_workbench() -> HTMLResponse:
        if not static_index.exists():
            raise HTTPException(status_code=500, detail="Workbench UI template missing.")
        return HTMLResponse(content=static_index.read_text(encoding="utf-8"))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "framework": cfg.framework.name,
            "version": cfg.framework.version,
            "read_only_enforced": True,
            "authentication_required": keys.configured(),
            "auto_execution_allowed": False,
            "llm_provider": cfg.llm.provider,
            "llm_model": cfg.llm.model_name,
        }

    @app.get("/api/scenarios", dependencies=[viewer])
    def list_scenarios() -> dict[str, Any]:
        items = []
        if scen_root.exists():
            for d in sorted(scen_root.iterdir()):
                sig_file = d / "signal.json"
                if d.is_dir() and sig_file.exists():
                    try:
                        raw = json.loads(sig_file.read_text(encoding="utf-8"))
                        items.append(
                            {
                                "scenario_name": d.name,
                                "signal_id": raw.get("signal_id", d.name),
                                "title": raw.get("title", d.name),
                                "service": raw.get("service", "unknown"),
                                "severity_hint": raw.get("severity_hint", "P2"),
                                "description": raw.get("description", ""),
                            }
                        )
                    except Exception:
                        continue
        return {"scenarios": items}

    @app.get("/api/runs", dependencies=[viewer])
    def list_runs() -> dict[str, Any]:
        runs = []
        for pkg_file in out_root.glob("*/approval_package.json"):
            try:
                pkg = ApprovalPackage.model_validate(
                    json.loads(pkg_file.read_text(encoding="utf-8"))
                )
                runs.append(
                    {
                        "run_folder": pkg_file.parent.name,
                        "package_id": pkg.package_id,
                        "incident_id": pkg.incident_id,
                        "revision": pkg.revision,
                        "parent_package_id": pkg.parent_package_id,
                        "title": pkg.signal.title,
                        "service": pkg.signal.service,
                        "environment": pkg.signal.environment,
                        "is_true_incident": pkg.diagnosis.is_true_incident,
                        "failure_domain": pkg.diagnosis.failure_domain,
                        "severity": pkg.diagnosis.severity.value,
                        "confidence_score": pkg.diagnosis.confidence_score,
                        "epistemic_status": pkg.diagnosis.epistemic_status.value,
                        "analysis_status": pkg.diagnosis.analysis_status,
                        "root_cause": pkg.diagnosis.primary_root_cause,
                        "evidence_items": len(pkg.evidence_catalog),
                        "citations_checked": pkg.diagnosis.citation_verification.total_citations_checked,
                        "change_proposed": bool(pkg.remediation and pkg.remediation.production_change_proposed),
                        "status": pkg.status.value,
                        "execution_level": pkg.execution_level,
                        "auto_executed": pkg.auto_executed,
                        "total_redactions": pkg.security_summary.total_redactions,
                        "prompt_injections_detected": pkg.security_summary.prompt_injections_detected,
                        "generated_at": pkg.generated_at,
                    }
                )
            except Exception:
                continue
        runs.sort(key=lambda r: r["generated_at"], reverse=True)
        return {"runs": runs}

    @app.get("/api/runs/{run_folder}", dependencies=[viewer])
    def get_run_detail(run_folder: str) -> dict[str, Any]:
        run_dir = _safe_run_dir(out_root, run_folder)
        pkg = json.loads((run_dir / "approval_package.json").read_text(encoding="utf-8"))
        trace = (
            json.loads((run_dir / "trace.json").read_text(encoding="utf-8"))
            if (run_dir / "trace.json").exists()
            else {}
        )
        usage = (
            json.loads((run_dir / "usage_declaration.json").read_text(encoding="utf-8"))
            if (run_dir / "usage_declaration.json").exists()
            else {}
        )
        return {
            "run_folder": run_folder,
            "package": pkg,
            "trace": trace,
            "usage": usage,
            "has_html_report": (run_dir / "incident_report.html").exists(),
        }

    @app.get("/api/runs/{run_folder}/report.html", response_class=HTMLResponse, dependencies=[viewer])
    def get_run_html_report(run_folder: str) -> HTMLResponse:
        run_dir = _safe_run_dir(out_root, run_folder)
        html_path = run_dir / "incident_report.html"
        if not html_path.exists():
            raise HTTPException(status_code=404, detail="Standalone HTML report not found.")
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"), headers={"Content-Security-Policy": REPORT_CSP})

    @app.post("/api/investigate/scenario", dependencies=[operator])
    def investigate_scenario(req: RunScenarioRequest, request: Request) -> dict[str, Any]:
        target = (scen_root / req.scenario_name).resolve()
        try:
            target.relative_to(scen_root)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid scenario name.") from exc
        if not target.is_dir() or not (target / "signal.json").exists():
            raise HTTPException(status_code=404, detail=f"Scenario '{req.scenario_name}' not found.")

        orch = IncidentOrchestrator(cfg)
        res = orch.run_scenario(target, level=req.level, output_dir=out_root, requested_by=_requester(request))
        run_folder = Path(res.package.artifact_paths["run_dir"]).name
        return {
            "run_folder": run_folder,
            "package_id": res.package.package_id,
            "status": res.package.status.value,
            "auto_executed": res.package.auto_executed,
        }

    @app.post("/api/investigate/custom", dependencies=[operator])
    def investigate_custom_alert(req: RunCustomSignalRequest, request: Request) -> dict[str, Any]:
        try:
            SignalNormalizer.normalize(req.raw_alert)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"The alert could not be read: {type(exc).__name__}.") from exc

        orch = IncidentOrchestrator(cfg)
        with tempfile.TemporaryDirectory() as tmp_dir:
            res = orch.run_alert(
                req.raw_alert, telemetry_dir=tmp_dir, level=req.level, output_dir=out_root, live_git_repo=settings.git_repo, gcp_project_id=settings.gcp_project,
                record_source=False, requested_by=_requester(request),
            )
        run_folder = Path(res.package.artifact_paths["run_dir"]).name
        return {
            "run_folder": run_folder,
            "package_id": res.package.package_id,
            "status": res.package.status.value,
            "auto_executed": res.package.auto_executed,
        }

    @app.post("/api/runs/{run_folder}/decision", dependencies=[approver])
    def submit_human_decision(run_folder: str, req: HumanDecisionRequest, request: Request) -> dict[str, Any]:
        run_dir = _safe_run_dir(out_root, run_folder)
        pkg_path = run_dir / "approval_package.json"
        who: Identity = request.state.identity
        if who.authentication != "api_key":  # Without keys, the typed name is recorded and marked as unauthenticated.
            who = Identity(req.reviewer.strip() or "unnamed", "approver")
        try:
            updated = ApprovalGate(store).decide(pkg_path, decision=req.decision, identity=who, comments=req.comments, reviewed_digest=req.package_digest)
        except GateError as exc:
            raise HTTPException(status_code=exc.status, detail=str(exc)) from exc

        new_run_folder: str | None = None
        if req.decision == HumanDecisionAction.SEND_BACK and req.rerun_on_send_back:
            orch = IncidentOrchestrator(cfg)
            rerun_res = orch.rerun_after_send_back(
                pkg_path,
                reviewer_feedback=updated.human_decision.comments,
                output_dir=out_root,
                live_git_repo=settings.git_repo,
                gcp_project_id=settings.gcp_project,
            )
            new_run_folder = Path(rerun_res.package.artifact_paths["run_dir"]).name

        return {
            "run_folder": run_folder,
            "status": updated.status.value,
            "auto_executed": updated.auto_executed,
            "execution_performed": updated.human_decision.execution_performed if updated.human_decision else False,
            "decision_history_count": len(updated.decision_history),
            "revised_run_folder": new_run_folder,
        }

    @app.post("/api/security/test-guardrails", dependencies=[viewer])
    def test_guardrails_live(req: GuardrailProbeRequest) -> dict[str, Any]:
        """Interactive Red-Team Proof endpoint letting reviewers test all 3 guardrails live."""
        redactor = SecretPIIRedactor(cfg.security.redaction)
        inj_guard = PromptInjectionGuard(cfg.security.prompt_injection)
        ro_guard = ReadOnlyGuard(cfg.security.read_only_guard)

        red_res = redactor.redact_text(req.sample_text)
        inj_res = inj_guard.sanitize_and_wrap(
            red_res.redacted_text,
            evidence_id="LIVE-PROBE",
            source_system="workbench_redteam_probe",
            artifact_type="untrusted_sample",
        )

        ro_blocked = False
        ro_message = "Allowed (read-only query validated)."
        if req.probe_query or req.probe_action != "read":
            try:
                ro_guard.validate_invocation(
                    "logs_tool",
                    {"sql": req.probe_query, "action": req.probe_action},
                    action=req.probe_action,
                )
            except ReadOnlyViolationError as exc:
                ro_blocked = True
                ro_message = str(exc)

        return {
            "redacted_text": red_res.redacted_text,
            "total_redactions": red_res.total_redactions,
            "redactions_by_category": red_res.counts_by_category,
            "injection_detected": inj_res.injection_detected,
            "injection_patterns": inj_res.matched_patterns,
            "wrapped_for_llm": inj_res.wrapped_text,
            "read_only_blocked": ro_blocked,
            "read_only_message": ro_message,
        }

    @app.post("/api/benchmark", dependencies=[operator])
    def run_benchmark_endpoint() -> dict[str, Any]:
        return run_evaluation_benchmark(
            cfg, scenarios_dir=scen_root, output_dir=out_root
        )

    @app.get("/api/benchmark", dependencies=[viewer])
    def get_latest_benchmark() -> dict[str, Any]:
        sc_path = out_root / "benchmark_scorecard.json"
        if not sc_path.exists():
            return {"available": False}
        data = json.loads(sc_path.read_text(encoding="utf-8"))
        data["available"] = True
        return data

    return app
