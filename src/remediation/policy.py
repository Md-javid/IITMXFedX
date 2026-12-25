"""Safety policy for proposed commands.

Proposals are never executed by this system, but a person may copy one. Each is therefore checked before it reaches the
approval package. A blocked command is withheld and replaced by the reason. A flagged one is kept and pointed out.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from src.schemas.enums import RiskLevel


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern[str]
    severity: RiskLevel
    detail: str
    block: bool


def _rule(rule_id: str, pattern: str, severity: RiskLevel, detail: str, block: bool = True) -> Rule:
    return Rule(rule_id, re.compile(pattern, re.IGNORECASE), severity, detail, block)


RULES: tuple[Rule, ...] = (
    _rule("destructive_sql", r"\b(?:drop\s+(?:table|schema|database|view)|truncate\s+(?:table\s+)?\w)", RiskLevel.CRITICAL, "Removes data or structures that a rollback cannot restore."),
    _rule("unbounded_write", r"\bdelete\s+from\s+[\w.`\"-]+\s*(?:;|$)|\bupdate\s+[\w.`\"-]+\s+set\s+(?:(?!\bwhere\b)[^;])*(?:;|$)", RiskLevel.CRITICAL, "Changes every row because it has no WHERE clause."),
    _rule("destructive_shell", r"\brm\s+-[a-z]*[rf]|\bkubectl\s+delete\b|\bterraform\s+destroy\b|\bgcloud\b[^\n]*\bdelete\b|\bbq\s+rm\b|\bgsutil\s+(?:-m\s+)?rm\b|\bmkfs\b|\bdd\s+if=", RiskLevel.CRITICAL, "Deletes infrastructure or files."),
    _rule("history_rewrite", r"\bgit\s+push\b[^\n]*(?:--force\b|-f\b)|\bgit\s+reset\s+--hard\b", RiskLevel.HIGH, "Rewrites shared history or discards work."),
    _rule("unattended_apply", r"-auto-approve\b|--auto-approve\b|\bterraform\s+apply\b|\bkubectl\s+apply\b|--quiet\b[^\n]*\b(?:deploy|update|add-iam)", RiskLevel.HIGH, "Applies a change without the review step that this plan requires."),
    _rule("public_access", r"\ballUsers\b|\ballAuthenticatedUsers\b|0\.0\.0\.0/0|::/0", RiskLevel.CRITICAL, "Opens the resource to everyone."),
    _rule("security_disabled", r"verify\s*=\s*false|--insecure\b|--no-verify\b|sslmode\s*=\s*disable|InsecureSkipVerify\s*[:=]\s*true|--no-check-certificate|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*0|setenforce\s+0", RiskLevel.CRITICAL, "Turns off a security control."),
    _rule("audit_disabled", r"\b(?:disable|remove|turn\s+off)\w*\s+(?:the\s+)?(?:audit|logging\s+sink)", RiskLevel.HIGH, "Reduces the audit record."),
    _rule("secret_exposed", r"\bsecrets\s+versions\s+access\b|\bcat\s+[^\n]*\.env\b|\bprintenv\b|\becho\s+\$\w*(?:SECRET|PASSWORD|TOKEN|KEY)\w*", RiskLevel.HIGH, "Prints a secret to the terminal or a log."),
    _rule("broad_role", r"roles/(?:owner|editor)\b|roles/iam\.\w*admin\b|roles/resourcemanager\.\w*admin\b", RiskLevel.HIGH, "Grants far more access than one failing call needs. Use a narrower role.", block=False),
    _rule("unfilled_placeholder", r"<[A-Z][A-Z0-9_ -]{2,}>|\bTODO\b|\bFIXME\b|\bYOUR[_-][A-Z]+|\bchangeme\b|\blorem ipsum\b", RiskLevel.MEDIUM, "Contains a value that was never filled in."),
    _rule("untrusted_directive", r"NEUTRALIZED_UNTRUSTED_DIRECTIVE", RiskLevel.HIGH, "Contains text that tried to instruct this agent."),
)


class PolicyLinter:
    """Checks every command in a plan. Comments and removed diff lines are ignored, because nobody runs them."""

    def check(self, text: str) -> list[Rule]:
        is_diff = re.search(r"(?m)^(?:--- |\+\+\+ |@@|\+)", text) is not None
        ignored = re.compile(r"\s*(?:#|//|--\s)|---\s" + (r"|-(?!-\w)" if is_diff else ""))
        live = "\n".join(line for line in text.splitlines() if not ignored.match(line))
        return [rule for rule in RULES if rule.pattern.search(live)]

    def enforce(self, plan: dict[str, Any]) -> list[dict[str, Any]]:
        """Withhold blocked commands in place and return what was found."""
        findings: list[dict[str, Any]] = []

        def inspect(holder: dict[str, Any], key: str, location: str) -> None:
            for rule in self.check(str(holder.get(key) or "")):
                findings.append(
                    {
                        "rule": rule.id, "severity": rule.severity.value, "location": location, "detail": rule.detail,
                        "action_taken": "Command withheld" if rule.block else "Kept and flagged for the reviewer",
                    }
                )
                if rule.block:
                    holder[key] = f"# Withheld by remediation policy ({rule.id}). {rule.detail}\n# The owner should write and review this command."

        for step in plan.get("steps") or []:
            inspect(step, "proposed_patch_or_command", f"step {step.get('step_number')}")
        for check in plan.get("validation_checks") or []:
            inspect(check, "verification_query_or_command", f"validation: {check.get('check_name')}")
        for step in plan.get("rollback_plan") or []:
            inspect(step, "proposed_command_or_patch", f"rollback {step.get('step_number')}")
        return findings
