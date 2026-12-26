"""Shared fixtures."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

# load_config reads .env but keeps variables that are already set, also empty ones. Without this, a developer whose .env
# names a hosted model would pay for every test run.
for _name in (
    "LLM_PROVIDER", "LLM_MODEL", "LLM_BASE_URL", "LLM_TEMPERATURE", "LLM_REASONING_EFFORT", "LLM_SEED",
    "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
):
    os.environ[_name] = ""

from src.config import AgentConfig, load_config
from src.orchestrator import IncidentOrchestrator, OrchestrationRunResult

REPO_ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = REPO_ROOT / "sandbox_scenarios"


@pytest.fixture(scope="session")
def config() -> AgentConfig:
    return load_config(REPO_ROOT / "config" / "agent_config.yaml")


@pytest.fixture()
def run(config: AgentConfig, tmp_path: Path):
    """Run one sandbox incident and return its result."""

    def _run(name: str, **options) -> OrchestrationRunResult:
        folder = next(p for p in SCENARIOS.iterdir() if p.name.startswith(name))
        return IncidentOrchestrator(config).run_scenario(folder, output_dir=tmp_path / "out", **options)

    return _run
