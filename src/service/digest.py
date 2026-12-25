"""Content digest that binds a human decision to the exact package that was reviewed."""

from __future__ import annotations

import hashlib
import json
from typing import Any

# These change when a decision is recorded or files are moved. Everything else is fixed when the package is created.
MUTABLE_FIELDS = frozenset({"status", "human_decision", "decision_history", "artifact_paths", "content_digest"})


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def package_digest(package: dict[str, Any]) -> str:
    fixed = {k: v for k, v in package.items() if k not in MUTABLE_FIELDS}
    return hashlib.sha256(canonical_json(fixed).encode("utf-8")).hexdigest()
