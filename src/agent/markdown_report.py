"""Human-readable renderings of an approval package and its reasoning trace."""

from __future__ import annotations

import json
from typing import Iterable

from src.schemas.approval import ApprovalPackage
from src.schemas.telemetry import ReasoningTrace, UsageDeclaration

_PHASES = (("pre_change", "Before the change"), ("staging", "In staging"), ("post_change", "After the change"))
_STATUS_TEXT = {
    "PENDING_HUMAN_APPROVAL": "Waiting for a human decision", "APPROVED": "Approved. The change is still to be made by a person",
    "REJECTED": "Rejected", "SENT_BACK": "Sent back for more investigation",
}


def _cell(text: object) -> str:
    return " ".join(str(text).split()).replace("|", "\\|")


def _table(headers: list[str], rows: Iterable[list[object]]) -> list[str]:
    body = ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers), *body, ""]


def _cites(ids: list[str]) -> str:
    return ", ".join(ids) or "none"


def _bullets(items: Iterable[str]) -> list[str]:
    return [*[f"- {item}" for item in items], ""]


def render_markdown_report(package: ApprovalPackage, usage: UsageDeclaration) -> str:
    d, s, plan, sec = package.diagnosis, package.signal, package.remediation, package.security_summary
    out: list[str] = [f"# {package.incident_id}: {s.title}", "", f"**{_STATUS_TEXT[package.status.value]}.** Nothing has been changed or executed.", ""]
    out += _table(
        ["", ""],
        [
            ["Service", f"{s.service} ({s.environment})"], ["Verdict", "Incident" if d.is_true_incident else "False alarm"], ["Severity", d.severity.value],
            ["Failure class", d.failure_domain + (f" (family: {d.canonical_class})" if d.canonical_class and d.canonical_class != d.failure_domain else "")],
            ["Confidence", f"{d.confidence_score:.2f}, {d.epistemic_status.value.replace('_', ' ').lower()}"],
            ["Failure began", f"{d.onset.timestamp} ({d.onset.determined_by})" if d.onset and d.onset.timestamp else "not established"],
            ["Package", f"{package.package_id}, revision {package.revision}" + (f", replaces {package.parent_package_id}" if package.parent_package_id else "")], ["Content digest", package.content_digest],
        ],
    )
    if package.reviewer_feedback_incorporated:
        out += [f"**Reviewer's request:** {package.reviewer_feedback_incorporated}", ""]
    if package.revision_note:
        out += [f"**This revision:** {package.revision_note}", ""]

    out += ["## Root cause", "", d.primary_root_cause, "", f"Evidence: {_cites(d.root_cause_evidence_ids)}", "", f"**Why this confidence:** {d.confidence_rationale}", ""]
    if d.unverified_claims:
        out += ["**Not established:**", "", *_bullets(d.unverified_claims)]
    if d.missing_evidence:
        out += ["**Missing evidence:**", "", *_table(["Needed", "Source", "Why"], [[g.artifact_needed, g.source_system, g.why_needed] for g in d.missing_evidence])]

    if plan is not None:
        out += _render_plan(package)

    out += ["## How the failure unfolded", ""]
    if d.causal_chain:
        out += _table(["#", "Role", "Component", "What happened", "Evidence"], [[link.step_order, link.stage_label.lower(), link.component, link.description, _cites(link.evidence_ids)] for link in d.causal_chain])
    if d.incident_timeline:
        out += ["### Timeline (UTC)", "", *_table(["Time", "Source", "Event", "Evidence"], [[t.timestamp, t.source, t.summary, _cites(t.evidence_ids)] for t in d.incident_timeline])]

    if d.alternative_hypotheses:
        out += ["## Other explanations considered", "", *_table(["Explanation", "Result", "Reason", "Evidence"], [[a.statement, a.status.value.lower(), a.rationale, _cites(a.evidence_ids)] for a in d.alternative_hypotheses])]
    ranked = [c for c in d.cause_candidates if c.kind != "symptom"]
    if ranked:
        out += [
            "### How the candidate causes scored", "", "Score = 0.25 × timing + 0.30 × scope + 0.45 × mechanism. It ranks candidates and is not a probability.", "",
            *_table(["Candidate", "Timing", "Scope", "Mechanism", "Score", "Verdict"], [[c.description, f"{c.timing:.2f}", f"{c.scope:.2f}", f"{c.mechanism:.2f}", f"{c.score:.2f}", c.verdict.replace("_", " ")] for c in ranked[:8]]),
        ]
    if d.model_review:
        review = d.model_review
        out += ["## Language model review", "", f"{review.model}: {'agrees with' if review.agrees_with_engine else 'differs from'} the evidence-based class. Its statement was {'accepted' if review.accepted else 'not accepted'}.", "", f"> {review.statement}", "", *_bullets(review.notes)]

    checks = d.citation_verification
    out += ["## Evidence", ""]
    out += [f"{checks.valid_citations} of {checks.total_citations_checked} citations point to retrieved evidence. {checks.quotes_verified} of {checks.quotes_checked} quotations were found word for word in the evidence they cite.", ""]
    if d.evidence_quotes:
        out += _table(["Claim", "Quotation", "Evidence", "Found"], [[q.claim, f"“{q.quote}”", q.evidence_id, "yes" if q.verified else "NO"] for q in d.evidence_quotes])
    out += _table(["Id", "Source", "Type", "SHA-256", "Masked", "Summary"], [[e.evidence_id, e.source_system, e.artifact_type, e.content_sha256[:12], e.redaction_count, e.summary] for e in package.evidence_catalog])

    out += ["## Safety record", ""]
    out += _bullets(
        [
            f"Read-only access was enforced. Blocked attempts to write: {sec.read_only_violations_blocked}.",
            f"Secrets and personal data masked: {sec.total_redactions}" + (f" ({', '.join(f'{k} {v}' for k, v in sorted(sec.redactions_by_category.items()))})." if sec.redactions_by_category else "."),
            f"Embedded instructions neutralised: {sec.prompt_injections_detected}.",
        ]
    )
    if sec.security_events:
        out += _table(["Event", "Severity", "Where", "Detail"], [[e.event_type, e.severity.value, e.evidence_id or e.tool_name, e.description] for e in sec.security_events])

    out += ["## How to reproduce", ""]
    model = "No language model was used. The deterministic engine produced this result." if usage.total_llm_calls == 0 else f"{usage.model_provider} / {usage.model_name} ({usage.model_version}), {usage.total_llm_calls} calls, {usage.total_input_tokens} input and {usage.total_output_tokens} output tokens ({usage.token_accounting.replace('_', ' ')})."
    out += _bullets(
        [
            model, f"{usage.settings_text[0].upper()}{usage.settings_text[1:]}. Configuration {usage.config_sha256[:12]}.", f"Read-only tool calls: {usage.total_tool_calls}.",
            f"Knowledge catalogue {usage.knowledge_catalog.get('mechanisms_version', '')} ({usage.knowledge_catalog.get('mechanisms_sha256', '')[:12]}).",
        ]
    )

    out += ["## Decision", ""]
    if package.decision_history:
        out += _table(["Decision", "By", "Role", "Identity", "When", "Comments"], [[h.decision.value, h.reviewer, h.reviewer_role, h.authentication.replace("_", " "), h.timestamp, h.comments] for h in package.decision_history])
    else:
        path = package.artifact_paths.get("approval_package_json", "approval_package.json")
        out += [
            "Choose APPROVE, REJECT or SEND_BACK. The decision is recorded against the digest above. It does not carry out any change.", "", "```bash",
            f'python -m src.main --review "{path}" --decision APPROVE --reviewer "<your name>" --comments "<what you checked>"', "```", "",
        ]
    return "\n".join(out)


def _render_plan(package: ApprovalPackage) -> list[str]:
    plan = package.remediation
    assert plan is not None
    out = ["## Recommendation", "", plan.summary, ""]
    if not plan.production_change_proposed:
        out += ["**This plan proposes no production change.**", ""]
    if plan.impact:
        out += _table(["Impact", ""], [["Of the incident", plan.impact.current_impact], ["Of the change", plan.impact.change_impact], ["Of doing nothing", plan.impact.impact_of_no_action]])
    if plan.options:
        out += ["### Options", "", *_table(["", "Option", "For", "Against", "Risk", "Time to restore"], [[f"{o.option_id}{' (recommended)' if o.recommended else ''}", f"{o.title}. {o.approach}", "; ".join(o.advantages), "; ".join(o.disadvantages), o.risk.value.lower(), o.time_to_restore] for o in plan.options])]
    out += ["### Proposed steps (not executed)", ""]
    for step in plan.steps:
        cites = f" Evidence: {_cites(step.evidence_ids)}." if step.evidence_ids else ""
        out += [
            f"**{step.step_number}. {step.title}** ({step.phase.replace('_', ' ')}, {step.owner or 'owner to be named'}, about {step.estimated_duration_minutes} min{', needs downtime' if step.requires_downtime else ''})", "",
            f"{step.description}{cites}", "", "```diff" if "\n+" in step.proposed_patch_or_command else "```text", step.proposed_patch_or_command.replace("```", "'''"), "```", "",
        ]
    risk, blast = plan.risk_assessment, plan.blast_radius
    out += [f"### Risk: {risk.overall_risk.value.lower()}", "", *_bullets(risk.risk_factors), "Mitigations:", "", *_bullets(risk.mitigations)]
    out += _bullets([f"Affected services: {', '.join(blast.affected_services) or 'none'}", f"Downstream consumers: {', '.join(blast.downstream_consumers) or 'none named in the evidence'}", blast.estimated_impact_scope, f"When: {blast.change_window_recommendation}"])
    out += ["### Validation", ""]
    for phase, title in _PHASES:
        checks = [c for c in plan.validation_checks if c.phase == phase]
        if checks:
            out += [f"**{title}**", ""]
            for check in checks:
                out += [f"- {check.check_name}. {check.method} Expected: {check.expected_outcome}", f"  `{_one_line(check.verification_query_or_command)}`"]
            out.append("")
    out += ["### Rollback", ""]
    for step in plan.rollback_plan:
        out += [f"{step.step_number}. If: {step.trigger_condition} {step.description}", "", "   ```text", *[f"   {line}" for line in step.proposed_command_or_patch.splitlines()], "   ```", ""]
    if plan.approvals_required:
        out += ["### Approvals needed", "", *_bullets(plan.approvals_required)]
    if plan.policy_findings:
        out += ["### Policy findings", "", *_table(["Rule", "Severity", "Where", "Detail", "Action"], [[f.rule, f.severity.value, f.location, f.detail, f.action_taken] for f in plan.policy_findings])]
    return out


def _one_line(text: str) -> str:
    return " ".join(text.split()).replace("`", "'")


def render_trace_log(trace: ReasoningTrace) -> str:
    lines = [f"Reasoning trace {trace.run_id}", f"Incident  {trace.incident_id}", f"Started   {trace.started_at}", f"Completed {trace.completed_at}", f"Gate      {trace.status.value}", "", "STAGES"]
    lines += [f"[{e.timestamp}] {e.stage}: {e.summary}" for e in trace.stage_events]
    lines += ["", "INVESTIGATION"]
    for step in trace.investigation_steps:
        params = ", ".join(f"{k}={json.dumps(v)}" for k, v in step.tool_params.items())
        lines += [f"Step {step.step_number} [{step.timestamp}] {step.selected_tool}({params})", f"  Why:      {step.thought}", f"  Got:      {', '.join(step.evidence_ids_collected) or 'nothing'}. {step.masked_snippet}"]
        lines += [f"  Belief:   {u.hypothesis_id} {u.previous_confidence:.2f} -> {u.new_confidence:.2f} {u.new_status.value.lower()}. {u.reason}" for u in step.hypothesis_updates]
        lines.append(f"  Then:     {step.decision.replace('_', ' ').lower()}")
    lines += ["", "SECURITY EVENTS"]
    lines += [f"{e.event_type} ({e.severity.value}) {e.evidence_id or e.tool_name}: {e.description}" for e in trace.security_events] or ["none"]
    return "\n".join(lines) + "\n"
