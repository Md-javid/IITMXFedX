"""Tokens are counted for every answer a provider gives, also when the answer is rejected."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from src.agent.llm_client import LLMClient
from src.config import LLMConfig, load_config
from src.orchestrator import IncidentOrchestrator


def client(monkeypatch: pytest.MonkeyPatch, answers: list[Any], retries: int) -> LLMClient:
    llm = LLMClient(LLMConfig(provider="openai_compatible", model_name="test-model", base_url="http://127.0.0.1:1/v1", max_retries=retries))
    queue = iter(answers)

    def call(system: str, user: str) -> tuple[str, int, int, str]:
        answer = next(queue)
        if isinstance(answer, Exception):
            raise answer
        llm._usage_reported = True
        return answer, 100, 10, "test-model-2026"

    monkeypatch.setattr(llm, "_call_openai_compatible", call)
    monkeypatch.setattr("time.sleep", lambda _: None)
    return llm


def test_a_rejected_answer_is_counted_and_the_retry_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    llm = client(monkeypatch, ["not json", json.dumps({"ok": True})], retries=1)
    response = llm.generate_json(stage="s", system_prompt="", user_prompt="")
    assert response.source == "model" and response.parsed_json == {"ok": True}
    assert [c.answer_used for c in llm.call_history] == [False, True]
    assert llm.stage_summary("s")["total_tokens"] == 220


def test_a_timeout_reports_no_tokens_and_the_engine_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    llm = client(monkeypatch, [httpx.ReadTimeout("slow")], retries=0)
    llm.register_local_handler("s", lambda _: {"from": "engine"})
    response = llm.generate_json(stage="s", system_prompt="", user_prompt="")
    assert response.source == "engine_fallback" and response.parsed_json == {"from": "engine"}
    assert llm.stage_summary("s")["llm_calls"] == 0
    assert llm.fallbacks == [{"stage": "s", "provider": "openai_compatible", "error": "ReadTimeout"}]


def test_the_usage_declaration_includes_rejected_answers(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    llm = client(monkeypatch, ["not json"] * 50, retries=0)
    result = IncidentOrchestrator(load_config("config/agent_config.yaml"), llm_client=llm).run_scenario("sandbox_scenarios/scenario_04_false_alarm", level=2, output_dir=tmp_path)
    usage = result.usage
    assert usage.total_llm_calls == len(usage.model_fallbacks) > 0
    assert usage.total_tokens == 110 * usage.total_llm_calls
    assert result.package.diagnosis.model_review is None  # No answer was usable, so none is claimed.
