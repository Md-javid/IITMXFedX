"""FastAPI backend for the local Incident Intelligence Review Workbench.

Strictly adheres to the read-only infrastructure rule:
- Investigations execute ONLY read-only connectors.
- Human approval decisions (`APPROVE`, `REJECT`, `SEND_BACK`) update ONLY local
  approval audit records in `outputs/` with `execution_performed=False`.
- Never modifies external code, configs, pipelines, or cloud infrastructure.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from src.agent.packager import ApprovalGateManager
from src.benchmark import run_evaluation_benchmark
from src.config import load_config
from src.orchestrator import IncidentOrchestrator
from src.schemas.approval import ApprovalPackage
from src.schemas.enums import HumanDecisionAction
from src.schemas.normalizer import SignalNormalizer
from src.security.injection_guard import PromptInjectionGuard
from src.security.read_only_guard import ReadOnlyGuard, ReadOnlyViolationError
from src.security.redactor import SecretPIIRedactor
from src.tools import build_sandbox_tool_registry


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


def create_app(
    *,
    config_path: str | Path = "config/agent_config.yaml",
    output_dir: str | Path | None = None,
    scenarios_dir: str | Path = "sandbox_scenarios",
) -> FastAPI:
    cfg = load_config(config_path)
    out_root = Path(output_dir or cfg.output.directory).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    scen_root = Path(scenarios_dir).resolve()
    static_index = Path(__file__).resolve().parent / "static" / "index.html"

    app = FastAPI(
        title="Incident Intelligence Review Workbench",
        description="Read-Only Autonomous Incident Intelligence & Human Approval Gate UI",
        version=cfg.framework.version,
    )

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
            "auto_execution_allowed": False,
            "llm_provider": cfg.llm.provider,
            "llm_model": cfg.llm.model_name,
        }

    @app.get("/api/scenarios")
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

    @app.get("/api/runs")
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

    @app.get("/api/runs/{run_folder}")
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

    @app.get("/api/runs/{run_folder}/report.html", response_class=HTMLResponse)
    def get_run_html_report(run_folder: str) -> HTMLResponse:
        run_dir = _safe_run_dir(out_root, run_folder)
        html_path = run_dir / "incident_report.html"
        if not html_path.exists():
            raise HTTPException(status_code=404, detail="Standalone HTML report not found.")
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"))

    @app.post("/api/investigate/scenario")
    def investigate_scenario(req: RunScenarioRequest) -> dict[str, Any]:
        target = (scen_root / req.scenario_name).resolve()
        try:
            target.relative_to(scen_root)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid scenario name.") from exc
        if not target.is_dir() or not (target / "signal.json").exists():
            raise HTTPException(status_code=404, detail=f"Scenario '{req.scenario_name}' not found.")

        orch = IncidentOrchestrator(cfg)
        res = orch.run_scenario(target, level=req.level, output_dir=out_root)
        run_folder = Path(res.package.artifact_paths["run_dir"]).name
        return {
            "run_folder": run_folder,
            "package_id": res.package.package_id,
            "status": res.package.status.value,
            "auto_executed": res.package.auto_executed,
        }

    @app.post("/api/investigate/custom")
    def investigate_custom_alert(req: RunCustomSignalRequest) -> dict[str, Any]:
        try:
            signal = SignalNormalizer.normalize(req.raw_alert)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid alert JSON: {exc}") from exc

        orch = IncidentOrchestrator(cfg)
        with tempfile.TemporaryDirectory() as tmp_dir:
            registry = build_sandbox_tool_registry(
                Path(tmp_dir),
                read_only_guard=orch.read_only_guard,
                redactor=orch.redactor,
                injection_guard=orch.injection_guard,
                max_tool_calls=cfg.investigation.max_tool_calls,
            )
            res = orch.run_signal(
                signal,
                registry=registry,
                level=req.level,
                output_dir=out_root,
            )
        run_folder = Path(res.package.artifact_paths["run_dir"]).name
        return {
            "run_folder": run_folder,
            "package_id": res.package.package_id,
            "status": res.package.status.value,
            "auto_executed": res.package.auto_executed,
        }

    @app.post("/api/runs/{run_folder}/decision")
    def submit_human_decision(
        run_folder: str, req: HumanDecisionRequest
    ) -> dict[str, Any]:
        run_dir = _safe_run_dir(out_root, run_folder)
        pkg_path = run_dir / "approval_package.json"
        updated = ApprovalGateManager.record_human_decision(
            pkg_path,
            decision=req.decision,
            reviewer=req.reviewer.strip(),
            comments=req.comments.strip(),
        )

        new_run_folder: str | None = None
        if req.decision == HumanDecisionAction.SEND_BACK and req.rerun_on_send_back:
            orch = IncidentOrchestrator(cfg)
            rerun_res = orch.rerun_after_send_back(
                pkg_path,
                reviewer_feedback=req.comments.strip() or "Reviewer requested deeper verification.",
                output_dir=out_root,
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

    @app.post("/api/security/test-guardrails")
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

    @app.post("/api/benchmark")
    def run_benchmark_endpoint() -> dict[str, Any]:
        return run_evaluation_benchmark(
            cfg, scenarios_dir=scen_root, output_dir=out_root
        )

    @app.get("/api/benchmark")
    def get_latest_benchmark() -> dict[str, Any]:
        sc_path = out_root / "benchmark_scorecard.json"
        if not sc_path.exists():
            return {"available": False}
        data = json.loads(sc_path.read_text(encoding="utf-8"))
        data["available"] = True
        return data

    return app
