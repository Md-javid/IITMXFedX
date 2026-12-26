"""Typed configuration loader combining YAML config with environment overrides."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Literal

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field


class FrameworkConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = "incident-intelligence-agent"
    version: str = "2.0.0"
    strict_read_only: Literal[True] = True
    mandatory_human_approval_gate: Literal[True] = True
    allow_auto_execution: Literal[False] = False


class LLMConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal[
        "local_analytical", "openai", "anthropic", "gemini", "openai_compatible"
    ] = "local_analytical"
    model_name: str = "local-analytical-v1"
    model_version: str = "2026.12-deterministic"
    temperature: float | None = Field(default=0.0, ge=0.0, le=2.0, description="Sent to OpenAI-compatible servers only, because hosted reasoning models reject it. Null omits it")
    seed: int = 42
    max_output_tokens: int = Field(default=16000, ge=128, description="Includes the tokens a model spends on thinking")
    timeout_seconds: int = Field(default=180, ge=5)
    max_retries: int = Field(default=2, ge=0)
    base_url: str | None = None
    reasoning_effort: str | None = Field(default=None, description="How much a model may think, for example low, medium or high. Null keeps the provider's default")


class InvestigationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_steps: int = Field(default=10, ge=1, le=50)
    max_tool_calls: int = Field(default=15, ge=1, le=100)
    convergence_confidence_threshold: float = Field(default=0.82, ge=0.5, le=1.0)
    min_independent_sources_for_high_confidence: int = Field(default=2, ge=1)
    weak_evidence_confidence_ceiling: float = Field(default=0.55, ge=0.1, le=0.9)
    false_alarm_recovery_window_minutes: int = Field(default=10, ge=1)


class RedactionPolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    mask_emails: bool = True
    mask_ip_addresses: bool = True
    preserve_loopback_ips: bool = True
    mask_phone_numbers: bool = True
    mask_credit_cards: bool = True
    mask_ssn_gov_ids: bool = True
    mask_api_keys_and_tokens: bool = True
    mask_connection_strings: bool = True
    mask_private_keys: bool = True
    entropy_detection_enabled: bool = True
    entropy_threshold: float = Field(default=4.3, ge=3.0, le=6.0)
    entropy_min_length: int = Field(default=20, ge=12)


class PromptInjectionPolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    wrap_untrusted_delimiters: bool = True
    strip_control_sequences: bool = True
    block_policy_override_outputs: bool = True
    record_security_events: bool = True


class ReadOnlyGuardPolicyConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: Literal[True] = True
    enforce_sandbox_path_containment: bool = True
    blocked_sql_keywords: list[str] = Field(
        default_factory=lambda: [
            "INSERT",
            "UPDATE",
            "DELETE",
            "DROP",
            "ALTER",
            "TRUNCATE",
            "CREATE",
            "REPLACE",
            "MERGE",
            "GRANT",
            "REVOKE",
            "EXEC",
            "EXECUTE",
            "CALL",
            "COPY",
        ]
    )
    blocked_action_verbs: list[str] = Field(
        default_factory=lambda: [
            "write",
            "modify",
            "patch",
            "put",
            "post",
            "delete",
            "remove",
            "destroy",
            "deploy",
            "apply",
            "commit",
            "push",
            "merge",
            "mutate",
            "execute_remediation",
            "auto_approve",
            "set_policy",
            "grant_role",
            "revoke_role",
            "restart",
            "scale",
            "rollback_execute",
        ]
    )


class SecurityConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    redaction: RedactionPolicyConfig = Field(default_factory=RedactionPolicyConfig)
    prompt_injection: PromptInjectionPolicyConfig = Field(
        default_factory=PromptInjectionPolicyConfig
    )
    read_only_guard: ReadOnlyGuardPolicyConfig = Field(
        default_factory=ReadOnlyGuardPolicyConfig
    )


class OutputConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    directory: str = "outputs"
    write_json_package: bool = True
    write_markdown_report: bool = True
    write_trace_json: bool = True
    write_trace_log: bool = True
    write_usage_declaration: bool = True


class AgentConfig(BaseModel):
    """Top-level validated runtime configuration."""

    model_config = ConfigDict(extra="forbid")

    framework: FrameworkConfig = Field(default_factory=FrameworkConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    investigation: InvestigationConfig = Field(default_factory=InvestigationConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)

    def sanitized_snapshot(self) -> dict[str, Any]:
        """Return JSON-safe configuration snapshot (never contains secrets/API keys)."""
        return self.model_dump(mode="json")

    def snapshot_sha256(self) -> str:
        serialized = json.dumps(self.sanitized_snapshot(), sort_keys=True)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def load_config(config_path: str | Path | None = None) -> AgentConfig:
    """Load configuration from YAML file and apply safe environment variable overrides."""
    load_dotenv(override=False)

    raw_data: dict[str, Any] = {}
    if config_path is not None:
        path = Path(config_path)
        if not path.exists():
            raise FileNotFoundError(f"Configuration file not found: {path}")
        with path.open("r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh)
            if isinstance(loaded, dict):
                raw_data = loaded

    cfg = AgentConfig.model_validate(raw_data)

    # Apply environment overrides (non-destructive)
    env_provider = os.getenv("LLM_PROVIDER")
    if env_provider:
        cfg.llm.provider = env_provider  # type: ignore[assignment]
    env_model = os.getenv("LLM_MODEL")
    if env_model:
        cfg.llm.model_name = env_model
    env_base_url = os.getenv("LLM_BASE_URL")
    if env_base_url:
        cfg.llm.base_url = env_base_url
    env_effort = os.getenv("LLM_REASONING_EFFORT")
    if env_effort:
        cfg.llm.reasoning_effort = env_effort
    env_temp = os.getenv("LLM_TEMPERATURE")
    if env_temp:
        cfg.llm.temperature = None if env_temp.strip().lower() in {"none", "null", "unset"} else float(env_temp)
    env_seed = os.getenv("LLM_SEED")
    if env_seed:
        cfg.llm.seed = int(env_seed)
    env_max_steps = os.getenv("AGENT_MAX_STEPS")
    if env_max_steps:
        cfg.investigation.max_steps = int(env_max_steps)
    env_timeout = os.getenv("AGENT_TIMEOUT_SECONDS")
    if env_timeout:
        cfg.llm.timeout_seconds = int(env_timeout)
    env_output = os.getenv("OUTPUT_DIR")
    if env_output:
        cfg.output.directory = env_output

    # Overrides are validated like the file itself, so a mistyped provider fails at start-up.
    return AgentConfig.model_validate(cfg.model_dump())
