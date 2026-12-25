"""Read-only repository and commit-history connector."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from src.facts.timeutil import parse_timestamp
from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool
from src.tools.bundle import BundleLoader

_MAX_FILE_CHARS = 12_000


class RepoGitTool(ReadOnlyTool):
    """Inspects recent commits, diffs and source files."""

    def __init__(self, root_dir: Path, loader: BundleLoader | None = None) -> None:
        super().__init__(
            name="repo_git_tool",
            source_system="git_repository_sandbox",
            adapter_type="local_sandbox_readonly",
            description=(
                "Read-only access to recent git commits, commit diffs, SQL transformation files, "
                "and pipeline/service source definitions."
            ),
            root_dir=root_dir,
        )
        self._loader = loader or BundleLoader(root_dir)

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["inspect", "list_commits", "read_file"], "default": "inspect"},
                "file_path": {"type": "string", "description": "Relative path of one repository file"},
                "keyword": {"type": "string", "description": "Optional filter across commits/files"},
            },
        }

    def _fetch_read_only(self, params: dict[str, Any], guard: ReadOnlyGuard) -> list[RawToolArtifact]:
        action = str(params.get("action") or "inspect").lower()
        target = str(params.get("file_path") or "")
        if target:
            guard.validate_file_read(self.root_dir / target, self.root_dir)
        bundle = self._loader.load(guard)
        problems = bundle.problems_for("repo")
        if "repo" not in bundle.present or (problems and not bundle.commits and not bundle.files):
            detail = "; ".join(f"{p['file']}: {p['error']}" for p in problems)
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="repo_unavailable",
                    summary="Commit history could not be read." if problems else "No repository snapshot available in target environment.",
                    content=detail or "Repository/git history source is absent for this incident.",
                    structured_data={"available": False, "commits": [], "files": {}, "problems": problems},
                )
            ]

        artifacts: list[RawToolArtifact] = []
        keyword = str(params.get("keyword") or "").lower().strip()
        if action in {"inspect", "list_commits"} and not target:
            commits = sorted(
                bundle.commits, key=lambda c: (parse_timestamp(c.get("timestamp")) is not None, str(c.get("timestamp") or "")), reverse=True
            )
            if keyword:
                commits = [c for c in commits if keyword in f"{c['message']} {c['diff']} {' '.join(c['files_changed'])}".lower()] or commits
            rendered = "\n\n".join(
                f"Commit {c['sha'][:10] or 'unknown'} | {c['timestamp'] or 'unknown-ts'} | author={c['author'] or 'unknown'} | msg={c['message']}\n"
                f"  files_changed={c['files_changed']}\n  diff:\n{c['diff']}"
                for c in commits
            )
            summary = f"Retrieved {len(commits)} recent git commit(s) and diffs." if commits else "Repository queried: 0 recent commits found in window."
            if problems:
                summary += f" {len(problems)} repository file(s) could not be read."
            artifacts.append(
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="git_commit_history",
                    summary=summary,
                    content=rendered or "No recent commits recorded in the investigation time window.",
                    timestamp=commits[0]["timestamp"] if commits else None,
                    structured_data={"available": True, "commits": commits, "problems": problems},
                )
            )

        if action in {"inspect", "read_file"} and bundle.files:
            wanted = {n: t for n, t in bundle.files.items() if not target or n == target or n.endswith("/" + target)}
            files = {name: text[:_MAX_FILE_CHARS] for name, text in wanted.items()}
            if files:
                names = ", ".join(list(files)[:8]) + (f" and {len(files) - 8} more" if len(files) > 8 else "")
                artifacts.append(
                    RawToolArtifact(
                        source_system=self.source_system,
                        artifact_type="repository_source_files",
                        summary=f"Read {len(files)} repository source/SQL file(s): {names}.",
                        content="\n\n".join(f"--- FILE: {n} ---\n{t}" for n, t in files.items()),
                        structured_data={"available": True, "files": files},
                    )
                )
        if not artifacts:
            artifacts.append(
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="repo_empty",
                    summary=f"No repository file matches '{target}'." if target else "Repository queried: no matching content.",
                    content="No matching repository content.",
                    structured_data={"available": True, "commits": [], "files": {}},
                )
            )
        return artifacts
