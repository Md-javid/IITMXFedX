"""Pluggable Read-Only Tool Registry with strict registration & budget enforcement."""

from __future__ import annotations

from typing import Any

from src.schemas.enums import AccessMode
from src.schemas.evidence import EvidenceItem, EvidenceStore
from src.schemas.telemetry import ExternalServiceRecord
from src.security.injection_guard import PromptInjectionGuard
from src.security.read_only_guard import ReadOnlyGuard
from src.security.redactor import SecretPIIRedactor
from src.tools.base import ReadOnlyTool


class ToolBudgetExceededError(RuntimeError):
    """Raised when the agent exceeds its configured max_tool_calls budget."""


class ReadOnlyToolRegistry:
    """Central registry guaranteeing every registered connector is read-only."""

    def __init__(
        self,
        *,
        read_only_guard: ReadOnlyGuard,
        redactor: SecretPIIRedactor,
        injection_guard: PromptInjectionGuard,
        max_tool_calls: int = 15,
    ) -> None:
        self._guard = read_only_guard
        self._redactor = redactor
        self._injection_guard = injection_guard
        self._max_tool_calls = max_tool_calls
        self._tools: dict[str, ReadOnlyTool] = {}
        self._total_calls: int = 0

    def register(self, tool: ReadOnlyTool) -> None:
        """Validate read-only compliance and register a tool."""
        self._guard.validate_tool_registration(tool)
        if tool.name in self._tools:
            raise ValueError(f"Tool '{tool.name}' is already registered.")
        self._tools[tool.name] = tool

    def list_names(self) -> list[str]:
        return list(self._tools.keys())

    def get(self, tool_name: str) -> ReadOnlyTool:
        if tool_name not in self._tools:
            raise KeyError(f"Unknown read-only tool: '{tool_name}'. Available: {self.list_names()}")
        return self._tools[tool_name]

    def tool_catalog(self) -> list[dict[str, Any]]:
        """Describe all registered read-only tools for LLM/agent tool selection."""
        return [
            {
                "name": tool.name,
                "source_system": tool.source_system,
                "access_mode": tool.access_mode.value,
                "description": tool.description,
                "parameters": tool.parameter_schema(),
            }
            for tool in self._tools.values()
        ]

    @property
    def total_calls(self) -> int:
        return self._total_calls

    def invoke(
        self,
        tool_name: str,
        params: dict[str, Any] | None,
        *,
        evidence_store: EvidenceStore,
    ) -> list[EvidenceItem]:
        """Invoke a registered read-only tool under budget and security controls."""
        if self._total_calls >= self._max_tool_calls:
            raise ToolBudgetExceededError(
                f"Tool call budget exhausted ({self._total_calls}/{self._max_tool_calls})."
            )
        tool = self.get(tool_name)
        items = tool.execute(
            params or {},
            evidence_store=evidence_store,
            redactor=self._redactor,
            read_only_guard=self._guard,
            injection_guard=self._injection_guard,
        )
        self._total_calls += 1
        return items

    def external_service_records(self) -> list[ExternalServiceRecord]:
        return [
            ExternalServiceRecord(
                service_name=tool.source_system,
                adapter_type=tool.adapter_type,
                access_mode=AccessMode.READ_ONLY,
                call_count=tool.call_count,
            )
            for tool in self._tools.values()
            if tool.call_count > 0
        ]
