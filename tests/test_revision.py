"""A second look must say what it changed. An unchanged result must not look like an answer to the reviewer."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from src.config import load_config
from src.orchestrator import IncidentOrchestrator

SCENARIO = Path("sandbox_scenarios/scenario_03_sql_transform_bug")
COMMENT = "Do other models use the same expression?"


def test_an_unchanged_revision_says_so(tmp_path: Path) -> None:
    orchestrator = IncidentOrchestrator(load_config("config/agent_config.yaml"))
    first = orchestrator.run_scenario(SCENARIO, level=2, output_dir=tmp_path).package
    assert first.revision_note == ""
    second = orchestrator.rerun_after_send_back(first.artifact_paths["approval_package_json"], reviewer_feedback=COMMENT, output_dir=tmp_path).package
    assert second.revision == 2 and second.content_digest != first.content_digest
    assert "same as in revision 1" in second.revision_note
    assert "has not been answered" in second.revision_note
    for key in ("incident_report_md", "incident_report_html"):
        text = Path(second.artifact_paths[key]).read_text(encoding="utf-8")
        assert COMMENT in text and "has not been answered" in text


def test_new_evidence_shows_up_in_the_note(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    shutil.copytree(SCENARIO, bundle)
    commits = bundle / "repo" / "commits.json"
    original = commits.read_text(encoding="utf-8")
    commits.write_text(json.dumps([]), encoding="utf-8")
    orchestrator = IncidentOrchestrator(load_config("config/agent_config.yaml"))
    first = orchestrator.run_scenario(bundle, level=2, output_dir=tmp_path / "out").package
    commits.write_text(original, encoding="utf-8")
    second = orchestrator.rerun_after_send_back(first.artifact_paths["approval_package_json"], reviewer_feedback="The commits are available now.", output_dir=tmp_path / "out").package
    assert second.revision_note.startswith("Changed since revision 1:")
    assert "the root cause" in second.revision_note and "the evidence" in second.revision_note
