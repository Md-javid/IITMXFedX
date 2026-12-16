"""Read-only Repository & Git History Investigation Tool."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.security.read_only_guard import ReadOnlyGuard
from src.tools.base import RawToolArtifact, ReadOnlyTool


class RepoGitTool(ReadOnlyTool):
    """Inspects recent commits, diffs, SQL models, and pipeline/app source code read-only."""

    def __init__(self, root_dir: Path) -> None:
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

    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["inspect", "list_commits", "read_file"],
                    "default": "inspect",
                },
                "file_path": {"type": "string", "description": "Relative path under repo/files/"},
                "keyword": {"type": "string", "description": "Optional filter across commits/files"},
            },
        }

    def _fetch_read_only(
        self,
        params: dict[str, Any],
        guard: ReadOnlyGuard,
    ) -> list[RawToolArtifact]:
        repo_dir = self.root_dir / "repo"
        if not repo_dir.exists():
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="repo_unavailable",
                    summary="No repository snapshot available in target environment.",
                    content="Repository/git history source is absent for this incident.",
                    structured_data={"available": False, "commits": [], "files": {}},
                )
            ]

        action = str(params.get("action") or "inspect").lower()
        target_file = params.get("file_path")
        artifacts: list[RawToolArtifact] = []

        # 1. Commits log
        commits_file = repo_dir / "commits.json"
        commits: list[dict[str, Any]] = []
        if commits_file.exists():
            raw_commits = json.loads(guard.safe_read_text(commits_file, self.root_dir))
            if isinstance(raw_commits, list):
                commits = raw_commits
            elif isinstance(raw_commits, dict):
                commits = raw_commits.get("commits", [])

        if action in {"inspect", "list_commits"}:
            if commits:
                lines = []
                for c in commits:
                    lines.append(
                        f"Commit {c.get('sha', 'unknown')[:10]} | {c.get('timestamp', 'unknown-ts')} | "
                        f"author={c.get('author', 'unknown')} | msg={c.get('message', '')}\n"
                        f"  files_changed={c.get('files_changed', [])}\n"
                        f"  diff:\n{c.get('diff', '')}"
                    )
                artifacts.append(
                    RawToolArtifact(
                        source_system=self.source_system,
                        artifact_type="git_commit_history",
                        summary=f"Retrieved {len(commits)} recent git commit(s) and diffs.",
                        content="\n\n".join(lines),
                        timestamp=str(commits[0].get("timestamp")) if commits[0].get("timestamp") else None,
                        structured_data={"available": True, "commits": commits},
                    )
                )
            else:
                artifacts.append(
                    RawToolArtifact(
                        source_system=self.source_system,
                        artifact_type="git_commit_history",
                        summary="Repository queried: 0 recent commits found in window.",
                        content="No recent commits recorded in the investigation time window.",
                        structured_data={"available": True, "commits": []},
                    )
                )

        # 2. Source / SQL / pipeline files
        files_dir = repo_dir / "files"
        if action in {"inspect", "read_file"} and files_dir.exists():
            if target_file:
                candidate = files_dir / str(target_file)
                content = guard.safe_read_text(candidate, self.root_dir)
                artifacts.append(
                    RawToolArtifact(
                        source_system=self.source_system,
                        artifact_type="repository_source_file",
                        summary=f"Read source file '{target_file}' ({len(content.splitlines())} lines).",
                        content=f"--- FILE: {target_file} ---\n{content}",
                        structured_data={"available": True, "file_path": str(target_file), "content": content},
                    )
                )
            else:
                file_map: dict[str, str] = {}
                chunks: list[str] = []
                for fp in sorted(files_dir.rglob("*")):
                    if fp.is_file():
                        rel = fp.relative_to(files_dir).as_posix()
                        text = guard.safe_read_text(fp, self.root_dir)
                        file_map[rel] = text
                        chunks.append(f"--- FILE: {rel} ---\n{text}")
                if file_map:
                    artifacts.append(
                        RawToolArtifact(
                            source_system=self.source_system,
                            artifact_type="repository_source_files",
                            summary=f"Read {len(file_map)} repository source/SQL file(s): {', '.join(file_map.keys())}.",
                            content="\n\n".join(chunks),
                            structured_data={"available": True, "files": file_map},
                        )
                    )

        return artifacts
