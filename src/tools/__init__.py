"""Pluggable read-only tool interfaces, sandbox connectors, and live platform adapters."""

from pathlib import Path

from src.security.injection_guard import PromptInjectionGuard
from src.security.read_only_guard import ReadOnlyGuard
from src.security.redactor import SecretPIIRedactor
from src.tools.base import RawToolArtifact, ReadOnlyTool
from src.tools.cloud_config_tool import CloudConfigTool
from src.tools.incident_history_tool import IncidentHistoryTool
from src.tools.live_adapters import (
    LiveGCPCloudLoggingTool,
    LiveGCPIAMConfigTool,
    LiveGitRepoTool,
)
from src.tools.logs_tool import LogsTool
from src.tools.metrics_tool import MetricsTool
from src.tools.registry import ReadOnlyToolRegistry, ToolBudgetExceededError
from src.tools.repo_git_tool import RepoGitTool
from src.tools.schema_registry_tool import SchemaRegistryTool


def build_sandbox_tool_registry(
    scenario_dir: Path,
    *,
    read_only_guard: ReadOnlyGuard,
    redactor: SecretPIIRedactor,
    injection_guard: PromptInjectionGuard,
    max_tool_calls: int = 15,
    live_git_repo: Path | None = None,
    gcp_project_id: str | None = None,
) -> ReadOnlyToolRegistry:
    """Create a ReadOnlyToolRegistry with sandbox adapters and optional live read-only swaps."""
    registry = ReadOnlyToolRegistry(
        read_only_guard=read_only_guard,
        redactor=redactor,
        injection_guard=injection_guard,
        max_tool_calls=max_tool_calls,
    )
    logs_adapter: ReadOnlyTool = (
        LiveGCPCloudLoggingTool(gcp_project_id, scenario_dir)
        if gcp_project_id
        else LogsTool(scenario_dir)
    )
    cloud_adapter: ReadOnlyTool = (
        LiveGCPIAMConfigTool(gcp_project_id, scenario_dir)
        if gcp_project_id
        else CloudConfigTool(scenario_dir)
    )
    git_adapter: ReadOnlyTool = (
        LiveGitRepoTool(live_git_repo)
        if live_git_repo is not None
        else RepoGitTool(scenario_dir)
    )
    for tool in (
        logs_adapter,
        MetricsTool(scenario_dir),
        git_adapter,
        SchemaRegistryTool(scenario_dir),
        cloud_adapter,
        IncidentHistoryTool(scenario_dir),
    ):
        registry.register(tool)
    return registry


__all__ = [
    "CloudConfigTool",
    "IncidentHistoryTool",
    "LiveGCPCloudLoggingTool",
    "LiveGCPIAMConfigTool",
    "LiveGitRepoTool",
    "LogsTool",
    "MetricsTool",
    "RawToolArtifact",
    "ReadOnlyTool",
    "ReadOnlyToolRegistry",
    "RepoGitTool",
    "SchemaRegistryTool",
    "ToolBudgetExceededError",
    "build_sandbox_tool_registry",
]
