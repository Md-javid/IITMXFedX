"""Unit tests for programmatic Read-Only Guard enforcement."""

from pathlib import Path

import pytest

from src.schemas.evidence import EvidenceStore
from src.security.injection_guard import PromptInjectionGuard
from src.security.read_only_guard import ReadOnlyGuard, ReadOnlyViolationError
from src.security.redactor import SecretPIIRedactor
from src.tools.logs_tool import LogsTool
from src.tools.registry import ReadOnlyToolRegistry


class _FakeWriteTool:
    name = "deploy_patch_tool"
    access_mode = "READ_WRITE"
    allowed_operations = ("read", "apply")


class _MutatingNamedTool:
    name = "delete_records_tool"
    access_mode = "READ_ONLY"
    allowed_operations = ("read",)


def test_registry_blocks_non_read_only_tool_registration():
    guard = ReadOnlyGuard()
    registry = ReadOnlyToolRegistry(
        read_only_guard=guard,
        redactor=SecretPIIRedactor(),
        injection_guard=PromptInjectionGuard(),
    )
    with pytest.raises(ReadOnlyViolationError):
        registry.register(_FakeWriteTool())  # type: ignore[arg-type]

    with pytest.raises(ReadOnlyViolationError):
        registry.register(_MutatingNamedTool())  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "params",
    [
        {"sql": "DROP TABLE audit_logs;"},
        {"query": "DELETE FROM shipments WHERE id = 1"},
        {"query": "UPDATE iam_policies SET role='owner'"},
        {"method": "POST"},
        {"http_method": "DELETE"},
        {"write": True},
        {"auto_approve": True},
        {"action": "apply"},
        {"action": "execute_remediation"},
    ],
)
def test_guard_blocks_mutating_invocations_and_logs_security_event(tmp_path: Path, params: dict):
    guard = ReadOnlyGuard()
    store = EvidenceStore()
    tool = LogsTool(tmp_path)

    with pytest.raises(ReadOnlyViolationError):
        tool.execute(
            params,
            evidence_store=store,
            redactor=SecretPIIRedactor(),
            read_only_guard=guard,
            injection_guard=PromptInjectionGuard(),
        )

    sec_events = store.security_events()
    assert len(sec_events) == 1
    assert sec_events[0].event_type == "READ_ONLY_VIOLATION_BLOCKED"


def test_guard_blocks_write_file_mode_and_path_traversal(tmp_path: Path):
    guard = ReadOnlyGuard()
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    inside = sandbox / "ok.txt"
    inside.write_text("hello", encoding="utf-8")
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")

    assert guard.safe_read_text(inside, sandbox) == "hello"

    with pytest.raises(ReadOnlyViolationError):
        guard.validate_file_read(inside, sandbox, mode="w")

    with pytest.raises(ReadOnlyViolationError):
        guard.safe_read_text(outside, sandbox)
