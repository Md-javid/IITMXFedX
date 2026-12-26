"""Requests to hosted models, checked against stand-ins that reject what the providers' documentation says they reject.

No test here reaches a real provider.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

from src.agent.llm_client import LLMClient
from src.config import LLMConfig, load_config
from src.orchestrator import IncidentOrchestrator
from src.schemas.signal import DetectionResult

HOSTED = ["anthropic", "openai", "gemini"]
KEY = "test-key-for-a-stand-in"
Handler = Callable[[httpx.Request], httpx.Response]


def reply(provider: str, text: str, *, stop: str | None = None) -> httpx.Response:
    """An answer in the provider's own format. Every one reports 100 tokens in and 30 out, 20 of them for thinking."""
    if provider == "anthropic":
        blocks = [{"type": "thinking", "thinking": "", "signature": "x"}, {"type": "text", "text": text}]
        return httpx.Response(200, json={"model": "claude-served", "content": blocks, "stop_reason": stop or "end_turn", "usage": {"input_tokens": 100, "output_tokens": 30}})
    if provider == "openai":
        usage = {"prompt_tokens": 100, "completion_tokens": 30, "completion_tokens_details": {"reasoning_tokens": 20}}
        return httpx.Response(200, json={"model": "gpt-served", "choices": [{"message": {"content": text, "refusal": None}, "finish_reason": stop or "stop"}], "usage": usage})
    parts = [{"text": "private thoughts {", "thought": True}, {"text": text}]
    usage = {"promptTokenCount": 100, "candidatesTokenCount": 10, "thoughtsTokenCount": 20}
    return httpx.Response(200, json={"modelVersion": "gemini-served", "candidates": [{"content": {"parts": parts}, "finishReason": stop or "STOP"}], "usageMetadata": usage})


def rejected_fields(request: httpx.Request) -> list[str]:
    """What the real provider would answer with HTTP 400."""
    body = json.loads(request.content)
    if request.url.host == "api.anthropic.com":
        wrong = [k for k in body if k not in {"model", "max_tokens", "system", "messages", "output_config"}]
        return wrong + ([] if request.headers["anthropic-version"] == "2026-10-21" else ["anthropic-version"])
    if request.url.host == "api.openai.com":
        return [k for k in body if k not in {"model", "max_completion_tokens", "seed", "reasoning_effort", "response_format", "messages"}]
    return [k for k in body["generationConfig"] if k not in {"maxOutputTokens", "seed", "responseMimeType", "thinkingConfig"}]


@pytest.fixture()
def hosted(monkeypatch: pytest.MonkeyPatch):
    """Build a client whose network is replaced by `handler`."""
    real_client = httpx.Client

    def build(provider: str, handler: Handler, **settings: Any) -> LLMClient:
        for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY"):
            monkeypatch.setenv(name, KEY)
        monkeypatch.setattr(httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw))
        return LLMClient(LLMConfig(provider=provider, model_name="a-model", **settings))  # type: ignore[arg-type]

    return build


@pytest.fixture()
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    seen: list[float] = []
    monkeypatch.setattr("time.sleep", seen.append)
    return seen


def ask(llm: LLMClient, **options: Any):
    llm.register_local_handler("s", lambda _: {"from": "engine"})
    return llm.generate_json(stage="s", system_prompt="Answer in JSON.", user_prompt="Question", **options)


@pytest.mark.parametrize("effort", [None, "low"])
@pytest.mark.parametrize("provider", HOSTED)
def test_the_request_has_only_fields_the_provider_accepts(hosted, provider: str, effort: str | None) -> None:
    sent: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(400) if rejected_fields(request) else reply(provider, '{"ok": true}')

    llm = hosted(provider, handler, temperature=0.0, reasoning_effort=effort)
    response = ask(llm)
    assert response.source == "model", (llm.fallbacks, rejected_fields(sent[0]))
    assert response.parsed_json == {"ok": True}
    assert response.telemetry.input_tokens == 100 and response.telemetry.output_tokens == 30  # Thinking is billed, so it is counted.
    assert llm.resolved_model_version.endswith("-served") and llm.token_accounting == "provider_reported"
    assert KEY not in str(sent[0].url)
    body = json.loads(sent[0].content)
    settings = body["generationConfig"] if provider == "gemini" else body
    assert llm.request_settings().items() <= settings.items() and "temperature" not in llm.request_settings()
    assert ("low" in json.dumps(llm.request_settings())) is (effort == "low")


@pytest.mark.parametrize(("provider", "stop", "expected"), [
    ("anthropic", "refusal", "declined"), ("anthropic", "max_tokens", "cut off"), ("openai", "content_filter", "declined"),
    ("openai", "length", "cut off"), ("gemini", "SAFETY", "declined"), ("gemini", "MAX_TOKENS", "cut off"),
])
def test_a_refused_or_cut_off_answer_is_counted_but_not_used_or_repeated(hosted, waits: list[float], provider: str, stop: str, expected: str) -> None:
    llm = hosted(provider, lambda _: reply(provider, '{"looks": "complete"}', stop=stop))
    response = ask(llm)
    assert response.source == "engine_fallback" and response.parsed_json == {"from": "engine"}
    assert expected in llm.fallbacks[0]["error"]
    assert llm.stage_summary("s")["llm_calls"] == 1 and llm.stage_summary("s")["total_tokens"] == 130


@pytest.mark.parametrize("provider", HOSTED)
def test_a_wrong_key_is_named_once_and_never_shown(hosted, waits: list[float], provider: str) -> None:
    calls: list[int] = []

    def handler(_: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(401, json={"error": {"type": "authentication_error", "code": None, "message": f"Incorrect key {KEY}"}})

    llm = hosted(provider, handler)
    ask(llm)
    assert len(calls) == 1 and waits == []
    assert llm.fallbacks[0]["error"] == "HTTP 401 from provider (authentication_error)"


@pytest.mark.parametrize(("header", "expected"), [({"retry-after": "7"}, 7.0), ({"retry-after": "900"}, 60.0), ({}, 10.0)])
def test_a_rate_limit_is_waited_out(hosted, waits: list[float], header: dict[str, str], expected: float) -> None:
    answers = iter([httpx.Response(429, headers=header), reply("gemini", '{"ok": true}')])
    assert ask(hosted("gemini", lambda _: next(answers))).source == "model"
    assert waits == [expected]


def test_detection_is_accepted_without_the_id_that_the_prompt_never_asks_for(hosted) -> None:
    answer = {
        "classification": "TRUE_INCIDENT", "is_true_incident": True, "failure_domain": "data_pipeline_failure", "severity": "P2",
        "rationale": "The nightly load stopped.", "initial_confidence": 0.6, "a_field_of_its_own": "ignored",
    }
    llm = hosted("anthropic", lambda _: reply("anthropic", json.dumps(answer)))
    response = ask(llm, expected_schema=DetectionResult, known_fields={"signal_id": "INC-1"})
    assert response.source == "model" and len(llm.call_history) == 1
    assert response.parsed_json["signal_id"] == "INC-1" and "a_field_of_its_own" not in response.parsed_json


@pytest.mark.parametrize("provider", HOSTED)
def test_the_usage_declaration_names_only_settings_that_were_sent(hosted, provider: str, tmp_path: Path) -> None:
    llm = hosted(provider, lambda _: reply(provider, '{"action": "STOP"}'), max_retries=0)
    config = load_config("config/agent_config.yaml")
    config.llm = llm.config
    result = IncidentOrchestrator(config, llm_client=llm).run_scenario("sandbox_scenarios/scenario_04_false_alarm", level=2, output_dir=tmp_path)
    assert result.usage.temperature is None and result.usage.model_request_settings == llm.request_settings()
    assert result.usage.total_llm_calls > 0
    service = result.usage.external_services_used[-1]
    assert service.adapter_type == "language_model" and service.call_count == result.usage.total_llm_calls
    for report in tmp_path.rglob("incident_report.*"):
        text = report.read_text(encoding="utf-8").lower()
        assert "sent to the model: max" in text and "temperature 0" not in text


def test_no_test_can_reach_a_paid_model() -> None:
    """conftest.py clears these, so a provider or key in a developer's .env is not used by the test suite."""
    assert load_config("config/agent_config.yaml").llm.provider == "local_analytical"
