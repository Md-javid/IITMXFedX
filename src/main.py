"""CLI Entrypoint for the Autonomous Incident Intelligence Agentic Framework."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Literal

from rich.console import Console
from rich.table import Table

from src.agent.packager import ApprovalGateManager
from src.config import load_config
from src.orchestrator import IncidentOrchestrator
from src.schemas.enums import HumanDecisionAction
from src.service.gate import GateError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="incident-agent",
        description=(
            "Autonomous Read-Only Incident Intelligence Agentic Framework "
            "(IITM FedEx SMART Center Hackathon)"
        ),
    )
    parser.add_argument(
        "--config",
        type=str,
        default="config/agent_config.yaml",
        help="Path to YAML agent configuration file.",
    )
    parser.add_argument(
        "--level",
        type=int,
        choices=[1, 2],
        default=2,
        help="Execution level: 1 (Detect + Investigate + Diagnose) or 2 (Full + Remediation & Approval Package).",
    )
    parser.add_argument(
        "--scenario",
        type=str,
        default=None,
        help="Path to a single incident scenario directory containing signal.json.",
    )
    parser.add_argument(
        "--signal",
        type=str,
        default=None,
        help="Path to a raw alert JSON file (GCP Monitoring, Prometheus, PagerDuty, Airflow, or canonical JSON).",
    )
    parser.add_argument(
        "--telemetry-dir",
        type=str,
        default=None,
        help="Optional local telemetry directory paired with --signal.",
    )
    parser.add_argument(
        "--live-git",
        type=str,
        default=None,
        help="Optional path to a live local Git repository for strictly read-only commit inspection.",
    )
    parser.add_argument(
        "--gcp-project",
        type=str,
        default=None,
        help="Optional GCP project ID for live read-only Cloud Logging & IAM policy inspection.",
    )
    parser.add_argument(
        "--all-scenarios",
        action="store_true",
        help="Run all scenarios located under sandbox_scenarios/.",
    )
    parser.add_argument(
        "--scenarios-dir",
        type=str,
        default="sandbox_scenarios",
        help="Directory containing synthetic incident scenario folders.",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=None,
        help="Optional override for output artifact directory.",
    )
    parser.add_argument(
        "--review",
        type=str,
        default=None,
        help="Path to an approval_package.json to record a human review decision.",
    )
    parser.add_argument(
        "--decision",
        type=str,
        choices=[a.value for a in HumanDecisionAction],
        default=None,
        help="Human approval gate decision: APPROVE, REJECT, or SEND_BACK.",
    )
    parser.add_argument(
        "--reviewer",
        type=str,
        default="oncall-engineer",
        help="Human reviewer name/ID for approval audit trail.",
    )
    parser.add_argument(
        "--comments",
        type=str,
        default="",
        help="Optional human review comments or SEND_BACK feedback.",
    )
    parser.add_argument(
        "--rerun",
        action="store_true",
        help="When combined with --review --decision SEND_BACK, automatically run a revised read-only investigation.",
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Launch the local Incident Intelligence Review Workbench Web UI.",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run the automated evaluation benchmark and emit benchmark_scorecard.json/.html.",
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Bind host for --serve (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Bind port for --serve (default: 8080).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    from src.service.cli import COMMANDS, run

    if any(word in COMMANDS for word in argv[:1]) or (argv[:1] in (["--config"], ["--output-dir"]) and any(w in COMMANDS for w in argv[2:5])):
        return run(argv)

    parser = _build_parser()
    args = parser.parse_args(argv)
    console = Console()

    # Mode 1: Launch local Incident Review Workbench Web UI
    if args.serve:
        import uvicorn

        from src.service.http import is_loopback
        from src.service.observability import configure_logging
        from src.web.app import create_app

        app = create_app(
            config_path=args.config,
            output_dir=args.output_dir,
            scenarios_dir=args.scenarios_dir,
        )
        console.print(
            f"[bold magenta]IIT Madras x FedEx SMART Center | Incident Review Workbench[/bold magenta]\n"
            f"Serving at [bold green]http://{args.host}:{args.port}[/bold green] (Read-Only Advisor)"
        )
        if not app.state.keys.configured():
            if not is_loopback(args.host):
                console.print("[red]No API keys are configured, so only a local address can be used. Create one first: python -m src.main keys create --name <you> --role admin[/red]")
                return 2
            console.print("[yellow]No API keys are configured. The service answers on this machine only, and reviewer names are not verified.[/yellow]")
        configure_logging()
        uvicorn.run(app, host=args.host, port=args.port, access_log=False, server_header=False)
        return 0

    # Mode 1b: Automated Evaluation Benchmark Scorecard
    if args.benchmark:
        from src.benchmark import run_evaluation_benchmark

        config = load_config(args.config)
        scorecard = run_evaluation_benchmark(
            config, scenarios_dir=args.scenarios_dir, output_dir=args.output_dir
        )
        m = scorecard["summary_metrics"]
        console.print(
            f"[bold green]Evaluation Benchmark Complete:[/bold green] "
            f"{m['cases_passed']}/{m['cases_total']} passed ({m['overall_pass_rate']}%) | "
            f"Domain Acc={m['domain_accuracy_pct']}% | Citations={m['citation_grounding_pct']}% | "
            f"Zero Leaks={m['zero_secret_leak_pct']}% | Read-Only Blocks={m['read_only_attack_block_pct']}%"
        )
        return 0

    # Mode 2: Record human approval gate decision (NEVER executes changes)
    if args.review:
        if not args.decision:
            parser.error("--decision is required when using --review.")
        decision_enum = HumanDecisionAction(args.decision)
        try:
            updated = ApprovalGateManager.record_human_decision(
                args.review,
                decision=decision_enum,
                reviewer=args.reviewer,
                comments=args.comments,
            )
        except (GateError, FileNotFoundError) as exc:
            console.print(f"[red]The decision was not recorded.[/red] {exc}")
            return 1
        console.print(
            f"[bold green]Recorded Human Decision:[/bold green] "
            f"package={updated.package_id} status={updated.status.value} "
            f"reviewer={args.reviewer} execution_performed={updated.human_decision.execution_performed}"
        )
        if decision_enum == HumanDecisionAction.SEND_BACK and args.rerun:
            config = load_config(args.config)
            orch = IncidentOrchestrator(config)
            rerun_res = orch.rerun_after_send_back(
                args.review,
                reviewer_feedback=args.comments or "Reviewer requested deeper verification.",
                output_dir=args.output_dir,
            )
            console.print(
                f"[bold cyan]Generated Revised Package:[/bold cyan] "
                f"package={rerun_res.package.package_id} rev={rerun_res.package.revision} "
                f"status={rerun_res.package.status.value} dir={rerun_res.package.artifact_paths['run_dir']}"
            )
        return 0

    config = load_config(args.config)
    orchestrator = IncidentOrchestrator(config)
    level: Literal[1, 2] = 1 if args.level == 1 else 2

    # Mode 3: Ingest any single raw platform signal JSON file
    if args.signal:
        res = orchestrator.run_signal_file(
            args.signal,
            level=level,
            output_dir=args.output_dir,
            telemetry_dir=args.telemetry_dir,
            live_git_repo=args.live_git,
            gcp_project_id=args.gcp_project,
        )
        _render_summary_table(console, [res], level)
        return 0

    # Mode 4: Scenario directory or all sandbox scenarios
    scenarios: list[Path] = []
    if args.scenario:
        scenarios.append(Path(args.scenario))
    elif args.all_scenarios:
        base = Path(args.scenarios_dir)
        if not base.exists():
            console.print(f"[red]Scenarios directory not found: {base}[/red]")
            return 1
        scenarios = sorted(
            p for p in base.iterdir() if p.is_dir() and (p / "signal.json").exists()
        )
    else:
        parser.error(
            "Provide --scenario <dir>, --signal <file.json>, --all-scenarios, --review <package.json>, or --serve."
        )

    results = [
        orchestrator.run_scenario(
            scen_dir,
            level=level,
            output_dir=args.output_dir,
            live_git_repo=args.live_git,
            gcp_project_id=args.gcp_project,
        )
        for scen_dir in scenarios
    ]
    _render_summary_table(console, results, level)
    return 0


def _render_summary_table(console: Console, results: list, level: int) -> None:
    table = Table(
        title=f"Incident Intelligence Run Summary (Level {level} | Read-Only Advisor)"
    )
    table.add_column("Incident ID", style="cyan")
    table.add_column("True Incident", style="magenta")
    table.add_column("Domain")
    table.add_column("Severity")
    table.add_column("Confidence")
    table.add_column("Gate Status", style="bold yellow")
    table.add_column("Redactions / Injections")
    table.add_column("Artifacts Dir", style="green")

    for res in results:
        pkg = res.package
        diag = pkg.diagnosis
        sec = pkg.security_summary
        table.add_row(
            pkg.incident_id,
            "YES" if diag.is_true_incident else "NO (False Alarm)",
            diag.failure_domain,
            diag.severity.value,
            f"{diag.confidence_score:.2f} ({diag.epistemic_status.value})",
            pkg.status.value,
            f"{sec.total_redactions} masked / {sec.prompt_injections_detected} blocked",
            pkg.artifact_paths["run_dir"],
        )
    console.print(table)


if __name__ == "__main__":
    sys.exit(main())
