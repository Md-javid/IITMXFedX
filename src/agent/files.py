"""File helpers for run artifacts."""

from __future__ import annotations

import os
import re
import time
from pathlib import Path


def write_atomic(path: Path, text: str) -> None:
    """Replace a file in one step, so that a reader never sees half of it."""
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(text, encoding="utf-8")
    for attempt in range(6):
        try:
            os.replace(temporary, path)
            return
        except PermissionError:  # A sync client or virus scanner may hold the file for a moment on Windows.
            if attempt == 5:
                temporary.unlink(missing_ok=True)
                raise
            time.sleep(0.05 * 2**attempt)


def run_name(incident_id: str, run_id: str) -> str:
    """Folder name for a run. Alert ids come from outside, so only safe characters are kept and no path can be formed."""
    safe = re.sub(r"[^A-Za-z0-9_-]+", "-", incident_id).strip("-_")[:80] or "incident"
    return f"{safe}_{run_id}"


def portable_path(path: str | Path) -> str:
    """Path relative to the working folder where possible, so artifacts do not reveal the user's home folder."""
    resolved = Path(path).resolve()
    try:
        return resolved.relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return resolved.as_posix()
