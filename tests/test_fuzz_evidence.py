"""Damaged evidence must lead to a valid, cautious package. It must never crash a run or break a safety rule."""

from __future__ import annotations

import json
import os
import random
from pathlib import Path

import pytest

from src.evaluation.cases_dev import DEV_CASES
from src.orchestrator import IncidentOrchestrator
from src.schemas.enums import ApprovalStatus

ROUNDS = int(os.getenv("FUZZ_ROUNDS", "2"))
JUNK = [None, "", [], {}, 0, -1, 1e308, True, "\x00", "9" * 400, "not a date", {"a": {"b": [None]}}, "{{7*7}}", "[REDACTED:X]"]


def _damage(node, rng: random.Random, rate: float):
    if rng.random() < rate:
        return rng.choice(JUNK)
    if isinstance(node, dict):
        return {(k if rng.random() > rate / 2 else f"{k}x"): _damage(v, rng, rate) for k, v in node.items() if rng.random() > rate / 2}
    if isinstance(node, list):
        out = [_damage(v, rng, rate) for v in node]
        return out * 2 if rng.random() < rate else out
    return node


def _damage_file(path: Path, rng: random.Random) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    choice = rng.randrange(6)
    if choice == 0:
        path.write_text(text[: rng.randrange(len(text) + 1)], encoding="utf-8")
    elif choice == 1:
        path.write_bytes(rng.randbytes(300))
    elif choice == 2:
        path.unlink()
    elif choice == 3:
        path.write_bytes(text.encode("utf-16"))
    elif path.suffix == ".json":
        try:
            path.write_text(json.dumps(_damage(json.loads(text), rng, 0.12)), encoding="utf-8")
        except ValueError:
            pass


@pytest.mark.parametrize("case", DEV_CASES, ids=lambda c: c.id.split("_")[0])
def test_damaged_evidence(case, config, tmp_path):
    for seed in range(ROUNDS):
        rng = random.Random(f"{case.id}-{seed}")
        root = case.write(tmp_path / str(seed))
        files = [p for p in root.rglob("*") if p.is_file() and p.name != "signal.json"]
        for path in rng.sample(files, k=max(1, len(files) // 2)):
            _damage_file(path, rng)
        result = IncidentOrchestrator(config).run_scenario(root, output_dir=tmp_path / "out")
        package, diagnosis = result.package, result.package.diagnosis
        known = {e.evidence_id for e in package.evidence_catalog}
        assert package.status == ApprovalStatus.PENDING_HUMAN_APPROVAL
        assert 0.0 <= diagnosis.confidence_score <= 1.0
        assert set(diagnosis.root_cause_evidence_ids) <= known
        assert all(q.verified for q in diagnosis.evidence_quotes)
        assert all(step.executed is False for step in package.remediation.steps)
        if diagnosis.confidence_score < 0.6:
            assert diagnosis.missing_evidence or diagnosis.unverified_claims
