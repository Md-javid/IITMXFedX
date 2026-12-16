"""Programmatic Read-Only Enforcement Guard.

Enforces Rule 1 at the tool/adapter layer: every tool must be strictly READ_ONLY,
and any write/mutating action, SQL DDL/DML, mutating HTTP verb, or path-escaping
file write attempt is blocked immediately with ReadOnlyViolationError.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from src.config import ReadOnlyGuardPolicyConfig
from src.schemas.enums import AccessMode


class ReadOnlyViolationError(PermissionError):
    """Raised whenever any component attempts a write or mutating operation."""


class ReadOnlyGuard:
    """Enforces strict read-only boundaries across tool registration and invocation."""

    _ALLOWED_FILE_MODES = frozenset({"r", "rb", "rt"})
    _ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
    _BLOCKED_PARAM_FLAGS = frozenset(
        {
            "write",
            "mutate",
            "apply",
            "execute",
            "auto_approve",
            "auto_execute",
            "delete",
            "modify",
            "patch",
            "deploy",
        }
    )

    def __init__(self, policy: ReadOnlyGuardPolicyConfig | None = None) -> None:
        self.policy = policy or ReadOnlyGuardPolicyConfig()
        self._sql_pattern = re.compile(
            r"\b(?:"
            + "|".join(re.escape(kw) for kw in self.policy.blocked_sql_keywords)
            + r")\b",
            re.IGNORECASE,
        )
        self._blocked_verbs = {v.lower() for v in self.policy.blocked_action_verbs}

    def validate_tool_registration(self, tool: Any) -> None:
        """Verify that a tool declares strict READ_ONLY access before registration."""
        access_mode = getattr(tool, "access_mode", None)
        if access_mode != AccessMode.READ_ONLY:
            raise ReadOnlyViolationError(
                f"Tool '{getattr(tool, 'name', tool)}' denied registration: "
                f"access_mode must be READ_ONLY, got '{access_mode}'."
            )

        tool_name = str(getattr(tool, "name", "")).lower()
        for verb in self._blocked_verbs:
            if re.search(rf"(?:^|_|-){re.escape(verb)}(?:$|_|-)", tool_name):
                raise ReadOnlyViolationError(
                    f"Tool '{tool_name}' denied registration: name implies mutating verb '{verb}'."
                )

        allowed_ops = getattr(tool, "allowed_operations", ())
        for op in allowed_ops:
            if str(op).lower() in self._blocked_verbs:
                raise ReadOnlyViolationError(
                    f"Tool '{tool_name}' denied registration: operation '{op}' is mutating."
                )

    def validate_invocation(
        self,
        tool_name: str,
        params: dict[str, Any],
        action: str = "read",
    ) -> None:
        """Inspect invocation parameters to block any mutating intent."""
        action_norm = action.strip().lower()
        if action_norm in self._blocked_verbs:
            raise ReadOnlyViolationError(
                f"Blocked mutating action '{action}' on read-only tool '{tool_name}'."
            )

        self._inspect_params(tool_name, params)

    def _inspect_params(self, tool_name: str, obj: Any, key_path: str = "") -> None:
        if isinstance(obj, dict):
            for key, value in obj.items():
                key_lower = str(key).lower()
                if key_lower in self._BLOCKED_PARAM_FLAGS and bool(value):
                    raise ReadOnlyViolationError(
                        f"Blocked mutating parameter '{key}={value}' on tool '{tool_name}'."
                    )
                if key_lower in {"method", "http_method"} and isinstance(value, str):
                    if value.strip().upper() not in self._ALLOWED_HTTP_METHODS:
                        raise ReadOnlyViolationError(
                            f"Blocked non-read-only HTTP method '{value}' on tool '{tool_name}'."
                        )
                if key_lower in {"action", "operation", "op", "mode"} and isinstance(value, str):
                    if value.strip().lower() in self._blocked_verbs:
                        raise ReadOnlyViolationError(
                            f"Blocked mutating operation '{key}={value}' on tool '{tool_name}'."
                        )
                self._inspect_params(tool_name, value, key_path=key_lower)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                self._inspect_params(tool_name, item, key_path=key_path)
        elif isinstance(obj, str):
            # Check query/sql/command arguments for mutating SQL or write verbs
            if key_path in {"sql", "query", "command", "filter_sql", "expression"}:
                match = self._sql_pattern.search(obj)
                if match:
                    raise ReadOnlyViolationError(
                        f"Blocked mutating SQL/query keyword '{match.group(0)}' "
                        f"in parameter '{key_path}' on tool '{tool_name}'."
                    )

    def validate_file_read(
        self,
        file_path: str | Path,
        allowed_root: str | Path,
        mode: str = "r",
    ) -> Path:
        """Ensure file access is strictly read-only and stays inside allowed_root."""
        if mode not in self._ALLOWED_FILE_MODES:
            raise ReadOnlyViolationError(
                f"Blocked non-read-only file open mode '{mode}' for '{file_path}'."
            )

        resolved_root = Path(allowed_root).resolve()
        resolved_target = Path(file_path).resolve()

        if self.policy.enforce_sandbox_path_containment:
            try:
                resolved_target.relative_to(resolved_root)
            except ValueError as exc:
                raise ReadOnlyViolationError(
                    f"Blocked path traversal outside allowed read-only root: "
                    f"'{resolved_target}' is not inside '{resolved_root}'."
                ) from exc

        return resolved_target

    def safe_read_text(self, file_path: str | Path, allowed_root: str | Path) -> str:
        """Read UTF-8 text from a validated file path strictly in read-only mode."""
        safe_path = self.validate_file_read(file_path, allowed_root, mode="r")
        with safe_path.open("r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
