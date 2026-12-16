"""Live Read-Only Platform Connectors (Git CLI + GCP Read-Only REST APIs).

All connectors subclass ReadOnlyTool and strictly enforce read-only operations:
- LiveGitRepoTool executes ONLY allowlisted read-only git commands (log/show/status)
- Live GCP adapters request ONLY `cloud-platform.read-only` OAuth scope and query
  read-only GET / list / getIamPolicy endpoints.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import httpx

from src.security.read_only_guard import ReadOnlyGuard, ReadOnlyViolationError
from src.tools.base import RawToolArtifact, ReadOnlyTool

_READ_ONLY_GCP_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"


def _get_gcp_read_only_token() -> str | None:
    """Acquire a strictly read-only GCP access token via ADC or env var, if available."""
    env_tok = os.getenv("GCP_READ_ONLY_TOKEN", "").strip()
    if env_tok:
        return env_tok
    try:
        import google.auth
        from google.auth.transport.requests import Request

        creds, _ = google.auth.default(scopes=[_READ_ONLY_GCP_SCOPE])
        creds.refresh(Request())
        return getattr(creds, "token", None)
    except Exception:
        return None


class LiveGitRepoTool(ReadOnlyTool):
    """Inspects a real local Git repository strictly read-only via allowlisted git commands."""

    _ALLOWED_GIT_SUBCOMMANDS = frozenset({"log", "show", "status", "diff", "rev-parse"})

    def __init__(self, repo_path: Path) -> None:
        super().__init__(
            name="repo_git_tool",
            source_system="live_git_repository",
            adapter_type="live_git_cli_readonly",
            description=(
                "Strictly read-only live Git repository inspector (git log, git show, read files). "
                "Never executes commits, checkouts, merges, pushes, or working-tree mutations."
            ),
            root_dir=repo_path,
        )

    def _run_ro_git(self, args: list[str]) -> str:
        if not args or args[0] not in self._ALLOWED_GIT_SUBCOMMANDS:
            raise ReadOnlyViolationError(
                f"Blocked non-read-only git subcommand: '{args[0] if args else ''}'."
            )
        proc = subprocess.run(
            ["git", "-C", str(self.root_dir), *args],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            shell=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or f"git {args[0]} exited with {proc.returncode}")
        return proc.stdout

    def _fetch_read_only(
        self,
        params: dict[str, Any],
        guard: ReadOnlyGuard,
    ) -> list[RawToolArtifact]:
        git_dir = self.root_dir / ".git"
        if not git_dir.exists():
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="repo_unavailable",
                    summary=f"No .git directory found at '{self.root_dir}'.",
                    content="Live Git repository is not initialized at configured root_dir.",
                    structured_data={"available": False, "commits": []},
                )
            ]

        limit = min(10, max(1, int(params.get("limit") or 5)))
        raw_log = self._run_ro_git(
            ["log", f"-n{limit}", "--pretty=format:%H|%aI|%an|%s", "--name-only"]
        )
        commits: list[dict[str, Any]] = []
        blocks = [b.strip() for b in raw_log.split("\n\n") if b.strip()]
        for blk in blocks:
            lines = [ln.strip() for ln in blk.splitlines() if ln.strip()]
            if not lines or "|" not in lines[0]:
                continue
            sha, ts, author, msg = (lines[0].split("|", 3) + ["", "", "", ""])[:4]
            files_changed = lines[1:]
            diff_preview = ""
            try:
                diff_preview = self._run_ro_git(["show", "--stat", "--patch", sha])[:1800]
            except Exception:
                diff_preview = ""
            commits.append(
                {
                    "sha": sha,
                    "timestamp": ts,
                    "author": author,
                    "message": msg,
                    "files_changed": files_changed,
                    "diff": diff_preview,
                }
            )

        rendered = "\n\n".join(
            f"Commit {c['sha'][:10]} | {c['timestamp']} | {c['author']} | {c['message']}\n"
            f"  files={c['files_changed']}\n{c['diff'][:400]}"
            for c in commits
        )
        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="git_commit_history",
                summary=f"Retrieved {len(commits)} live git commit(s) read-only from {self.root_dir.name}.",
                content=rendered or "No commits in repository.",
                timestamp=commits[0]["timestamp"] if commits else None,
                structured_data={"available": True, "commits": commits},
            )
        ]


class LiveGCPCloudLoggingTool(ReadOnlyTool):
    """Read-only GCP Cloud Logging REST connector (entries:list with read-only OAuth scope)."""

    def __init__(self, project_id: str, root_dir: Path) -> None:
        super().__init__(
            name="logs_tool",
            source_system=f"gcp_cloud_logging:{project_id}",
            adapter_type="live_gcp_rest_readonly",
            description="Strictly read-only GCP Cloud Logging query adapter.",
            root_dir=root_dir,
        )
        self.project_id = project_id

    def _fetch_read_only(
        self, params: dict[str, Any], guard: ReadOnlyGuard
    ) -> list[RawToolArtifact]:
        token = _get_gcp_read_only_token()
        if not token:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="logs_unavailable",
                    summary="GCP read-only credentials unavailable (set ADC or GCP_READ_ONLY_TOKEN).",
                    content="Cannot query live GCP Cloud Logging without read-only credentials.",
                    structured_data={"available": False, "entries": []},
                )
            ]

        service = str(params.get("service") or "").strip()
        flt = f'resource.labels.service_name="{service}"' if service else "severity>=WARNING"
        url = "https://logging.googleapis.com/v2/entries:list"
        body = {
            "resourceNames": [f"projects/{self.project_id}"],
            "filter": flt,
            "orderBy": "timestamp desc",
            "pageSize": min(50, int(params.get("limit") or 25)),
        }
        try:
            with httpx.Client(timeout=15) as client:
                resp = client.post(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    json=body,
                )
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="logs_unavailable",
                    summary=f"GCP Cloud Logging query failed: {exc}",
                    content=str(exc),
                    structured_data={"available": False, "entries": []},
                )
            ]

        raw_entries = data.get("entries") or []
        parsed = [
            {
                "timestamp": e.get("timestamp"),
                "level": e.get("severity", "INFO"),
                "service": service or self.project_id,
                "message": e.get("textPayload") or json.dumps(e.get("jsonPayload", {}), default=str),
            }
            for e in raw_entries
        ]
        err_cnt = sum(1 for r in parsed if str(r["level"]).upper() in {"ERROR", "CRITICAL", "ALERT"})
        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="service_logs",
                summary=f"Retrieved {len(parsed)} live GCP log entries ({err_cnt} ERROR/CRITICAL).",
                content="\n".join(
                    f"[{r['timestamp']}] [{r['level']}] {r['message']}" for r in parsed
                ),
                timestamp=parsed[0]["timestamp"] if parsed else None,
                structured_data={
                    "available": True,
                    "entry_count": len(parsed),
                    "error_count": err_cnt,
                    "entries": parsed,
                },
            )
        ]


class LiveGCPIAMConfigTool(ReadOnlyTool):
    """Read-only GCP IAM policy inspection connector (getIamPolicy only)."""

    def __init__(self, project_id: str, root_dir: Path) -> None:
        super().__init__(
            name="cloud_config_tool",
            source_system=f"gcp_iam:{project_id}",
            adapter_type="live_gcp_rest_readonly",
            description="Strictly read-only GCP IAM policy inspector (getIamPolicy only).",
            root_dir=root_dir,
        )
        self.project_id = project_id

    def _fetch_read_only(
        self, params: dict[str, Any], guard: ReadOnlyGuard
    ) -> list[RawToolArtifact]:
        token = _get_gcp_read_only_token()
        if not token:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="cloud_config_unavailable",
                    summary="GCP read-only credentials unavailable (set ADC or GCP_READ_ONLY_TOKEN).",
                    content="Cannot inspect live GCP IAM policies without read-only credentials.",
                    structured_data={"available": False, "iam_bindings": [], "audit_events": []},
                )
            ]

        url = f"https://cloudresourcemanager.googleapis.com/v1/projects/{self.project_id}:getIamPolicy"
        try:
            with httpx.Client(timeout=15) as client:
                resp = client.post(
                    url, headers={"Authorization": f"Bearer {token}"}, json={}
                )
                resp.raise_for_status()
                policy = resp.json()
        except Exception as exc:
            return [
                RawToolArtifact(
                    source_system=self.source_system,
                    artifact_type="cloud_config_unavailable",
                    summary=f"GCP IAM inspection failed: {exc}",
                    content=str(exc),
                    structured_data={"available": False, "iam_bindings": [], "audit_events": []},
                )
            ]

        bindings = policy.get("bindings") or []
        return [
            RawToolArtifact(
                source_system=self.source_system,
                artifact_type="cloud_config_and_iam_state",
                summary=f"Retrieved {len(bindings)} live IAM role binding(s) from GCP project '{self.project_id}'.",
                content=json.dumps({"project": self.project_id, "bindings": bindings}, indent=2),
                structured_data={
                    "available": True,
                    "iam_bindings": bindings,
                    "audit_events": [],
                    "config_diffs": [],
                    "service_health": [],
                },
            )
        ]
