"""Integration tests for CLI entrypoint (src/main.py)."""

from __future__ import annotations

import json
from pathlib import Path

from src.main import main


def test_cli_single_scenario_and_human_review_workflow(tmp_path: Path):
    rc = main(
        [
            "--scenario",
            "sandbox_scenarios/scenario_01_schema_drift",
            "--level",
            "2",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc == 0

    packages = list(tmp_path.rglob("approval_package.json"))
    assert len(packages) == 1
    pkg_data = json.loads(packages[0].read_text(encoding="utf-8"))
    assert pkg_data["status"] == "PENDING_HUMAN_APPROVAL"
    assert pkg_data["auto_executed"] is False

    # Record human approval via CLI --review
    rc_review = main(
        [
            "--review",
            str(packages[0]),
            "--decision",
            "APPROVE",
            "--reviewer",
            "sre-oncall-1",
            "--comments",
            "Verified schema contract patch for manual rollout.",
        ]
    )
    assert rc_review == 0

    updated = json.loads(packages[0].read_text(encoding="utf-8"))
    assert updated["status"] == "APPROVED"
    assert updated["human_decision"]["decision"] == "APPROVE"
    assert updated["human_decision"]["execution_performed"] is False
    assert updated["auto_executed"] is False


def test_cli_level_1_mode(tmp_path: Path):
    rc = main(
        [
            "--scenario",
            "sandbox_scenarios/scenario_04_false_alarm",
            "--level",
            "1",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc == 0
    packages = list(tmp_path.rglob("approval_package.json"))
    assert len(packages) == 1
    pkg_data = json.loads(packages[0].read_text(encoding="utf-8"))
    assert pkg_data["execution_level"] == 1
    assert pkg_data["remediation"] is None
    assert pkg_data["diagnosis"]["is_true_incident"] is False
