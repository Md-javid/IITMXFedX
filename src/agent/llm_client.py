"""Provider-agnostic LLM Client Adapter with exact telemetry & offline analytical mode.

Supports:
- OpenAI / OpenAI-compatible HTTP endpoints (exact token counts, seed, temperature)
- Anthropic Messages API
- Google Gemini generateContent API
- Local deterministic analytical reasoning adapter (`local_analytical`) for zero-key
  reproducible execution, offline demos, and CI verification without hard-coding
  scenario-specific rules.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from src.config import LLMConfig


@dataclass
class LLMCallTelemetry:
    """Per-call token, latency, and model identity metadata."""

    stage: str
    provider: str
    model_name: str
    model_version: str
    input_tokens: int
    output_tokens: int
    total_tokens: int
    latency_ms: float
    is_model_call: bool = True
    tokens_reported_by_provider: bool = False
    answer_used: bool = True


@dataclass
class LLMResponse:
    """Structured response returned by LLMClient.generate_json.

    `source` says who produced it: the deterministic engine, a language model, or the engine standing in after the
    model failed.
    """

    raw_text: str
    parsed_json: dict[str, Any]
    telemetry: LLMCallTelemetry
    source: str = "engine"


class AnswerUnusable(RuntimeError):
    """The provider answered, but the answer was refused or cut off. The same question would end the same way."""


def _estimate_tokens(text: str) -> int:
    """Token estimate, used only when a provider omits usage data. Runs that use it are labelled "estimated"."""
    if not text:
        return 0
    # Approximate 1 token per ~3.8 characters (standard BPE average)
    return max(1, int(round(len(text) / 3.8)))


def _extract_json_object(text: str) -> dict[str, Any]:
    """Robustly extract a JSON object from raw LLM output (handles fenced code blocks)."""
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```(?:json)?\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end != -1 and end > start:
        candidate = stripped[start : end + 1]
        parsed = json.loads(candidate)
        if isinstance(parsed, dict):
            return parsed

    raise ValueError(f"LLM output did not contain a valid JSON object: {text[:240]}")


class LLMClient:
    """Unified LLM adapter tracking exact tokens, versions, seeds, and latencies."""

    def __init__(
        self,
        config: LLMConfig,
        *,
        local_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] | None = None,
    ) -> None:
        self.config = config
        self.local_handlers = local_handlers or {}
        self.call_history: list[LLMCallTelemetry] = []
        self.fallbacks: list[dict[str, str]] = []
        self._resolved_model_version: str = config.model_version
        self._usage_reported = False
        self._stop_problem: str | None = None

    @property
    def resolved_model_version(self) -> str:
        return self._resolved_model_version

    @property
    def uses_model(self) -> bool:
        """True when a language model answers. The local engine is deterministic code, not a model."""
        return self.config.provider != "local_analytical"

    @property
    def token_accounting(self) -> str:
        calls = [c for c in self.call_history if c.is_model_call]
        if not calls:
            return "not_applicable_no_llm"
        return "provider_reported" if all(c.tokens_reported_by_provider for c in calls) else "estimated"

    def request_settings(self) -> dict[str, Any]:
        """The settings that are really sent, under the names the provider uses. The usage declaration repeats them.

        Hosted reasoning models reject a temperature, and Anthropic has no seed. Sending either would fail the request, and
        declaring one that was not sent would be wrong.
        """
        cfg, effort = self.config, self.config.reasoning_effort
        if cfg.provider == "anthropic":
            return {"max_tokens": cfg.max_output_tokens, **({"output_config": {"effort": effort}} if effort else {})}
        if cfg.provider == "gemini":
            return {"maxOutputTokens": cfg.max_output_tokens, "seed": cfg.seed, **({"thinkingConfig": {"thinkingLevel": effort}} if effort else {})}
        common = {"seed": cfg.seed, **({"reasoning_effort": effort} if effort else {})}
        if cfg.provider == "openai":
            return {"max_completion_tokens": cfg.max_output_tokens, **common}
        if cfg.provider == "openai_compatible":
            return {"max_tokens": cfg.max_output_tokens, **common, **({"temperature": cfg.temperature} if cfg.temperature is not None else {})}
        return {}

    def register_local_handler(
        self, stage: str, handler: Callable[[dict[str, Any]], dict[str, Any]]
    ) -> None:
        self.local_handlers[stage] = handler

    def generate_json(
        self,
        *,
        stage: str,
        system_prompt: str,
        user_prompt: str,
        local_context: dict[str, Any] | None = None,
        expected_schema: type[Any] | None = None,
        known_fields: dict[str, Any] | None = None,
    ) -> LLMResponse:
        """Invoke the configured LLM provider and return parsed JSON with telemetry.

        If `expected_schema` (a Pydantic BaseModel class) is supplied in live LLM mode,
        any schema-validation error triggers a targeted JSON self-repair retry.
        `known_fields` holds schema fields that the caller fills in, so a model is not failed for leaving them out.
        """
        start = time.perf_counter()
        provider = self.config.provider

        if provider == "local_analytical":
            return self._run_engine(stage, local_context, start)

        last_err: Exception | None = None
        current_prompt = user_prompt
        for attempt in range(self.config.max_retries + 1):
            call_started = time.perf_counter()
            try:
                if provider in {"openai", "openai_compatible"}:
                    answer = self._call_openai_compatible(system_prompt, current_prompt)
                elif provider == "anthropic":
                    answer = self._call_anthropic(system_prompt, current_prompt)
                elif provider == "gemini":
                    answer = self._call_gemini(system_prompt, current_prompt)
                else:
                    raise ValueError(f"Unsupported LLM provider: {provider}")

                telemetry = self._record_call(stage, answer, call_started)
                if self._stop_problem:
                    raise AnswerUnusable(self._stop_problem)
                parsed = _extract_json_object(answer[0])
                if expected_schema is not None and hasattr(expected_schema, "model_validate"):
                    parsed = {**{k: v for k, v in parsed.items() if k in expected_schema.model_fields}, **(known_fields or {})}
                    expected_schema.model_validate(parsed)

                telemetry.answer_used = True
                return LLMResponse(raw_text=answer[0], parsed_json=parsed, telemetry=telemetry, source="model")
            except Exception as exc:
                last_err = exc
                if attempt >= self.config.max_retries or isinstance(exc, AnswerUnusable):
                    break
                if isinstance(exc, httpx.HTTPError):
                    delay = _retry_delay(exc, attempt)
                    if delay is None:
                        break
                    time.sleep(delay)
                    continue
                # Feed schema/JSON parse error back into prompt for self-repair
                current_prompt = (
                    f"{user_prompt}\n\n"
                    f"PREVIOUS JSON OUTPUT FAILED VALIDATION WITH ERROR:\n{str(exc)[:1200]}\n"
                    "Return a corrected valid JSON object strictly matching the required schema."
                )
        reason = _safe_error(last_err)
        if stage in self.local_handlers:
            self.fallbacks.append({"stage": stage, "provider": provider, "error": reason})
            return self._run_engine(stage, local_context, start, source="engine_fallback")
        raise RuntimeError(f"LLM call failed for provider='{provider}', stage='{stage}': {reason}")

    def _run_engine(
        self, stage: str, local_context: dict[str, Any] | None, start: float, source: str = "engine"
    ) -> LLMResponse:
        """Answer a stage with the deterministic engine. No model is involved, so no tokens are reported."""
        if stage not in self.local_handlers:
            raise RuntimeError(f"No local analytical handler registered for stage '{stage}'.")
        parsed = self.local_handlers[stage](local_context or {})
        telemetry = LLMCallTelemetry(
            stage=stage, provider="local_analytical", model_name="local-analytical", model_version=self.config.model_version,
            input_tokens=0, output_tokens=0, total_tokens=0, latency_ms=round((time.perf_counter() - start) * 1000.0, 2), is_model_call=False,
        )
        self.call_history.append(telemetry)
        return LLMResponse(raw_text=json.dumps(parsed, default=str), parsed_json=parsed, telemetry=telemetry, source=source)

    def _record_call(self, stage: str, answer: tuple[str, int, int, str], started: float) -> LLMCallTelemetry:
        """Count a call as soon as the provider answers, because an answer that is rejected later was still paid for."""
        _, input_tokens, output_tokens, self._resolved_model_version = answer
        telemetry = LLMCallTelemetry(
            stage=stage, provider=self.config.provider, model_name=self.config.model_name, model_version=self._resolved_model_version, input_tokens=input_tokens,
            output_tokens=output_tokens, total_tokens=input_tokens + output_tokens, latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            tokens_reported_by_provider=self._usage_reported, answer_used=False,
        )
        self.call_history.append(telemetry)
        return telemetry

    def _call_openai_compatible(
        self, system_prompt: str, user_prompt: str
    ) -> tuple[str, int, int, str]:
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        if not api_key and self.config.provider == "openai":
            raise RuntimeError("OPENAI_API_KEY is required when LLM_PROVIDER=openai.")

        base_url = (
            self.config.base_url
            or os.getenv("LLM_BASE_URL")
            or "https://api.openai.com/v1"
        ).rstrip("/")
        url = f"{base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        payload: dict[str, Any] = {
            "model": self.config.model_name,
            **self.request_settings(),
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }

        with httpx.Client(timeout=self.config.timeout_seconds) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()

        choice = data["choices"][0]
        content = choice["message"].get("content") or ""
        self._stop_problem = _DECLINED if choice["message"].get("refusal") else _STOP_PROBLEMS.get(str(choice.get("finish_reason")))
        usage = data.get("usage") or {}
        self._usage_reported = bool(usage)
        in_tok = int(usage.get("prompt_tokens", _estimate_tokens(system_prompt + user_prompt)))
        out_tok = int(usage.get("completion_tokens", _estimate_tokens(content)))
        version = str(data.get("model") or self.config.model_name)
        return content, in_tok, out_tok, version

    def _call_anthropic(
        self, system_prompt: str, user_prompt: str
    ) -> tuple[str, int, int, str]:
        api_key = os.getenv("ANTHROPIC_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is required when LLM_PROVIDER=anthropic.")

        base_url = (self.config.base_url or "https://api.anthropic.com/v1").rstrip("/")
        url = f"{base_url}/messages"
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2026-10-21",
            "content-type": "application/json",
        }
        payload = {
            "model": self.config.model_name,
            **self.request_settings(),
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }

        with httpx.Client(timeout=self.config.timeout_seconds) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()

        blocks = data.get("content", [])
        content = "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        self._stop_problem = _STOP_PROBLEMS.get(str(data.get("stop_reason")))
        usage = data.get("usage") or {}
        self._usage_reported = bool(usage)
        in_tok = int(usage.get("input_tokens", _estimate_tokens(system_prompt + user_prompt)))
        out_tok = int(usage.get("output_tokens", _estimate_tokens(content)))
        version = str(data.get("model") or self.config.model_name)
        return content, in_tok, out_tok, version

    def _call_gemini(
        self, system_prompt: str, user_prompt: str
    ) -> tuple[str, int, int, str]:
        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY is required when LLM_PROVIDER=gemini.")

        base_url = (
            self.config.base_url
            or "https://generativelanguage.googleapis.com/v1beta"
        ).rstrip("/")
        url = f"{base_url}/models/{self.config.model_name}:generateContent"
        headers = {"x-goog-api-key": api_key}  # A header keeps the key out of URLs, proxies and error messages.
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                **self.request_settings(),
                "responseMimeType": "application/json",
            },
        }

        with httpx.Client(timeout=self.config.timeout_seconds) as client:
            resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()

        candidates = data.get("candidates", [])
        parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
        content = "\n".join(p.get("text", "") for p in parts if not p.get("thought"))
        finish = str(candidates[0].get("finishReason") or "STOP") if candidates else "SAFETY"
        self._stop_problem = None if finish == "STOP" else _STOP_PROBLEMS.get(finish, _DECLINED)
        usage = data.get("usageMetadata") or {}
        self._usage_reported = bool(usage)
        in_tok = int(usage.get("promptTokenCount", _estimate_tokens(system_prompt + user_prompt)))
        # Thinking is billed as output but counted apart from the visible answer.
        out_tok = int(usage.get("candidatesTokenCount", _estimate_tokens(content))) + int(usage.get("thoughtsTokenCount") or 0)
        version = str(data.get("modelVersion") or self.config.model_name)
        return content, in_tok, out_tok, version

    def stage_summary(self, stage: str) -> dict[str, Any]:
        calls = [c for c in self.call_history if c.stage == stage]
        model_calls = [c for c in calls if c.is_model_call]
        return {
            "llm_calls": len(model_calls),
            "reasoning_engine_calls": len(calls) - len(model_calls),
            "input_tokens": sum(c.input_tokens for c in model_calls),
            "output_tokens": sum(c.output_tokens for c in model_calls),
            "total_tokens": sum(c.total_tokens for c in model_calls),
        }


_CUT_OFF = "the answer was cut off at the token limit"
_DECLINED = "the model declined to answer"
_STOP_PROBLEMS = {
    "max_tokens": _CUT_OFF, "model_context_window_exceeded": _CUT_OFF, "length": _CUT_OFF, "MAX_TOKENS": _CUT_OFF,
    "refusal": _DECLINED, "content_filter": _DECLINED,
}


def _retry_delay(exc: httpx.HTTPError, attempt: int) -> float | None:
    """Seconds to wait before asking again, or None when the provider would only repeat its answer."""
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        if status == 429:
            try:
                wait = float(exc.response.headers.get("retry-after", ""))
            except ValueError:
                wait = 10.0 * 2**attempt
            return min(60.0, max(0.5, wait))
        if status < 500 and status not in {408, 409}:
            return None
    return min(4.0, 0.5 * 2**attempt)


def _error_code(response: httpx.Response) -> str:
    """The provider's short error name, such as authentication_error. Its message is left out, because it can repeat input."""
    try:
        error = response.json()["error"]
        names = [error.get(key) for key in ("code", "status", "type")]
    except (ValueError, KeyError, TypeError, AttributeError):
        return ""
    return next((n for n in names if isinstance(n, str) and re.fullmatch(r"[A-Za-z_]{3,60}", n)), "")


def _safe_error(exc: Exception | None) -> str:
    """Describe a provider failure without echoing request headers, URLs or prompt content."""
    if isinstance(exc, httpx.HTTPStatusError):
        code = _error_code(exc.response)
        return f"HTTP {exc.response.status_code} from provider" + (f" ({code})" if code else "")
    if isinstance(exc, httpx.HTTPError):
        return exc.__class__.__name__
    return f"{exc.__class__.__name__}: {str(exc).splitlines()[0][:160] if str(exc) else ''}"


class ScriptedMockLLMClient(LLMClient):
    """Deterministic scripted LLM client for unit tests (including adversarial LLM output tests)."""

    def __init__(
        self,
        responses_by_stage: dict[str, list[dict[str, Any]]],
        *,
        config: LLMConfig | None = None,
    ) -> None:
        cfg = config or LLMConfig(
            provider="local_analytical",
            model_name="scripted-mock-v1",
            model_version="test-mock-1.0",
        )
        super().__init__(cfg)
        self._queues: dict[str, list[dict[str, Any]]] = {
            k: list(v) for k, v in responses_by_stage.items()
        }

    @property
    def uses_model(self) -> bool:
        """Scripted output stands in for a model, so it goes through model verification."""
        return True

    def generate_json(
        self,
        *,
        stage: str,
        system_prompt: str,
        user_prompt: str,
        local_context: dict[str, Any] | None = None,
        expected_schema: type[Any] | None = None,
        known_fields: dict[str, Any] | None = None,
    ) -> LLMResponse:
        queue = self._queues.get(stage)
        if not queue:  # Behaves like a real provider that stops answering.
            self.fallbacks.append({"stage": stage, "provider": "scripted", "error": "no response"})
            return self._run_engine(stage, local_context, time.perf_counter(), source="engine_fallback")
        payload = queue.pop(0)
        raw_text = json.dumps(payload, default=str)
        answer = (raw_text, _estimate_tokens(system_prompt + user_prompt), _estimate_tokens(raw_text), self.config.model_version)
        telemetry = self._record_call(stage, answer, time.perf_counter())
        telemetry.answer_used = True
        return LLMResponse(raw_text=raw_text, parsed_json=payload, telemetry=telemetry, source="model")
