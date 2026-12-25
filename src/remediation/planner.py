"""Turns a diagnosis into a plan that a person can approve, reject or send back.

The plan depends on how much is known:

* cause established       reverse the responsible change, or respond to the condition, using observed values
* cause not established   propose no production change, and list the checks that would settle it
* false alarm            propose alert tuning only
"""

from __future__ import annotations

import re
from typing import Any, Callable

from src.causal import CausalAnalysis
from src.causal.describe import relative_time
from src.facts.model import MetricFact
from src.facts.timeutil import iso
from src.knowledge.playbooks import Playbook, load_playbooks
from src.remediation.fixes import NOT_EXECUTED, Fix, build_fix
from src.schemas.diagnosis import DiagnosisResult
from src.schemas.enums import EpistemicStatus, RiskLevel, Severity
from src.schemas.evidence import EvidenceStore
from src.schemas.signal import AbnormalSignal

_ORDER = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]
_PROJECT_RE = re.compile(r"projects/([a-z][a-z0-9-]{4,28}[a-z0-9])\b|@([a-z][a-z0-9-]{4,28}[a-z0-9])\.iam\.gserviceaccount\.com")


def cause_is_actionable(diagnosis: DiagnosisResult) -> bool:
    """A production change is proposed only when the cause is established well enough to act on."""
    return diagnosis.is_true_incident and diagnosis.analysis_status in {"determined", "probable"} and diagnosis.epistemic_status in {
        EpistemicStatus.HIGH_CONFIDENCE, EpistemicStatus.MODERATE_CONFIDENCE,
    }


def build_plan(signal: AbnormalSignal, diagnosis: DiagnosisResult, analysis: CausalAnalysis, store: EvidenceStore) -> dict[str, Any]:
    if not diagnosis.is_true_incident:
        return _false_alarm_plan(signal, diagnosis, analysis)
    if not cause_is_actionable(diagnosis):
        return _evidence_plan(signal, diagnosis, analysis, store)
    return _change_plan(signal, diagnosis, analysis, store)


# ---------------------------------------------------------------------------------------------- shared parts


def find_project(store: EvidenceStore) -> str:
    """The cloud project named most often in the evidence, or empty when none is named."""
    counts: dict[str, int] = {}
    for item in store.all_items():
        for match in _PROJECT_RE.finditer(item.content):
            name = match.group(1) or match.group(2)
            counts[name] = counts.get(name, 0) + 1
    return max(counts, key=lambda k: (counts[k], k)) if counts else ""


def _filler(signal: AbnormalSignal, analysis: CausalAnalysis) -> Callable[[str], str]:
    fault = analysis.fault_service or signal.service
    upstream = analysis.symptom.upstream if analysis.symptom and analysis.symptom.upstream else ""
    condition = analysis.leading.condition if analysis.leading else None
    values = {
        "service": signal.service, "fault": fault, "upstream": upstream or "the dependency", "onset": iso(analysis.onset) or "the onset",
        "component": condition.component if condition else fault,
    }
    return lambda text: re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)), text)


def _stable_phrase(analysis: CausalAnalysis) -> str:
    """The most descriptive part of the error that does not vary, for use in a log filter."""
    if analysis.symptom is None:
        return ""
    parts = [p.strip(" .,:;=()[]'\"-") for p in re.split(r"<\w+>|\w+://\S+|\[(?:REDACTED|NEUTRALIZED)[^\]]*\]|[\"'\\\n]", analysis.symptom.template)]
    best = max(parts, key=lambda p: (len(re.findall(r"[A-Za-z]{2,}", p)), len(p)), default="")
    return best[:80].rsplit(" ", 1)[0] if len(best) > 80 else best


def _log_check(service: str, phrase: str, project: str, minutes: int) -> str:
    text = f' "{phrase}"' if phrase else ""
    return f"gcloud logging read 'severity>=ERROR \"{service}\"{text}'{f' --project={project}' if project else ''} --freshness={minutes}m --limit=20"


def _breached(analysis: CausalAnalysis) -> list[MetricFact]:
    return [m for m in analysis.metrics if m.sustained or m.recovered][:3]


def _limit(metric: MetricFact) -> float:
    return metric.threshold if metric.threshold is not None else metric.baseline


def _metric_check(metric: MetricFact, minutes: int) -> tuple[str, str]:
    """A PromQL query and the result that counts as recovery."""
    name = re.sub(r"[^a-zA-Z0-9_:]", "_", metric.name)
    label = f'{{service="{metric.service}"}}' if metric.service else ""
    fn, sign, word = ("min_over_time", ">=", "at or above") if metric.lower_is_worse else ("max_over_time", "<=", "at or below")
    return f"{fn}({name}{label}[{minutes}m]) {sign} {_limit(metric):g}", f"{metric.name} stays {word} {_limit(metric):g} for {minutes} minutes. It reached {metric.peak:g} during the incident."


def _downstream(signal: AbnormalSignal, analysis: CausalAnalysis) -> list[str]:
    names = [d.downstream for d in analysis.facts.dependencies if d.upstream in {signal.service, analysis.fault_service}]
    names += [c for change in analysis.facts.changes if analysis.leading and change is analysis.leading.change for c in change.consumers]
    return [n for n in dict.fromkeys(names) if n not in {signal.service, analysis.fault_service}]


def _affected(signal: AbnormalSignal, analysis: CausalAnalysis) -> list[str]:
    return list(dict.fromkeys([signal.service, *[name for name, _ in analysis.hops], analysis.fault_service]))


def _current_impact(signal: AbnormalSignal, analysis: CausalAnalysis) -> str:
    parts = []
    for metric in _breached(analysis)[:2]:
        limit = f", against a limit of {metric.threshold:g}" if metric.threshold is not None else ""
        parts.append(f"{metric.name} moved from {metric.baseline:g} to {metric.peak:g}{limit}" + (", and has not recovered." if metric.sustained else ", and later recovered."))
    if analysis.symptom:
        parts.append(f"'{analysis.fault_service}' logged this failure {analysis.symptom.count} time(s) in the retrieved window.")
    downstream = _downstream(signal, analysis)
    if downstream:
        parts.append(f"Downstream consumers: {', '.join(downstream[:6])}.")
    return " ".join(parts) or f"'{signal.service}' raised an alert. The retrieved evidence does not show its extent."


def _step(number: int, title: str, action: str, target: str, description: str, command: str, *, phase: str, owner: str, minutes: int, evidence: list[str], downtime: bool = False) -> dict[str, Any]:
    return {
        "step_number": number, "title": title, "action_type": action, "target_component": target, "description": description, "proposed_patch_or_command": command,
        "requires_downtime": downtime, "estimated_duration_minutes": max(1, minutes), "executed": False, "phase": phase, "owner": owner, "evidence_ids": evidence,
    }


def _check(name: str, method: str, expected: str, command: str, phase: str) -> dict[str, Any]:
    return {"check_name": name, "method": method, "expected_outcome": expected, "verification_query_or_command": command, "phase": phase}


def _raise(risk: RiskLevel, to: RiskLevel) -> RiskLevel:
    return max(risk, to, key=_ORDER.index)


# ---------------------------------------------------------------------------------------------- cause established


def _change_plan(signal: AbnormalSignal, diagnosis: DiagnosisResult, analysis: CausalAnalysis, store: EvidenceStore) -> dict[str, Any]:
    library = load_playbooks()
    playbook: Playbook = library.get(analysis.mechanism.id if analysis.mechanism else diagnosis.mechanism)
    fill, project = _filler(signal, analysis), find_project(store)
    fix: Fix = build_fix(analysis, store, playbook, project, fill)
    fault = analysis.fault_service
    cited = diagnosis.root_cause_evidence_ids
    symptom_ids = [analysis.symptom.evidence_id] if analysis.symptom else cited[:1]
    lead_ids = analysis.leading.evidence_ids if analysis.leading else cited[:1]

    steps: list[dict[str, Any]] = []
    if playbook.contain:
        steps.append(
            _step(
                1, fill(playbook.contain.title), "containment_proposal", signal.service, fill(playbook.contain.description),
                f"{NOT_EXECUTED}\n# {fill(playbook.contain.description)}\n# Optional. It limits harm while the fix is reviewed.", phase="contain", owner="On-call engineer", minutes=10, evidence=symptom_ids,
            )
        )
    steps.append(
        _step(
            len(steps) + 1, fix.title, fix.action_type, fix.target, fix.description, fix.command, phase="fix", owner=fix.owner, minutes=fix.minutes,
            evidence=list(dict.fromkeys(lead_ids + symptom_ids)), downtime=fix.downtime,
        )
    )
    if playbook.backfill:
        start = iso(analysis.onset) or "the onset"
        steps.append(
            _step(
                len(steps) + 1, "Reprocess the affected window", "data_backfill_proposal", signal.service,
                f"Once the fix is confirmed, rerun '{signal.service}' for data from {start} until the fix took effect. Check first that a rerun replaces rows and does not add duplicates.",
                f"{NOT_EXECUTED}\n# Service: {signal.service}\n# Window:  {start} until the fix is confirmed\n# Compare source and target row counts for the window before and after.", phase="fix", owner=f"Owner of {signal.service}", minutes=60, evidence=symptom_ids,
            )
        )
    steps.append(
        _step(
            len(steps) + 1, fill(playbook.prevent.title), "prevention_proposal", fault, fill(playbook.prevent.description),
            f"{NOT_EXECUTED}\n# Track as separate work after recovery. It is not needed to resolve this incident.", phase="prevent", owner=f"Owner of {fault}", minutes=240, evidence=lead_ids,
        )
    )

    risk, factors, mitigations = fix.risk, list(fix.risks), list(fix.mitigations)
    if diagnosis.analysis_status == "probable":
        risk = _raise(risk, RiskLevel.MEDIUM)
        factors.append("The cause is likely, not confirmed. The change might not resolve the incident.")
        mitigations.append("Confirm the cause in staging before the change reaches production.")
    downstream = _downstream(signal, analysis)
    if len(downstream) >= 3:
        risk = _raise(risk, RiskLevel.MEDIUM)
        factors.append(f"{len(downstream)} downstream consumers depend on this path.")
    factors.append(f"Watch for: {fill(playbook.watch)[0].lower()}{fill(playbook.watch)[1:]}")

    phrase = _stable_phrase(analysis)
    checks: list[dict[str, Any]] = []
    if fix.precheck:
        checks.append(_check(*fix.precheck, "pre_change"))
    checks.append(_check("The failure is still active", f"Read recent errors from {fault}.", "The same error still occurs. If it has stopped, do not make the change.", _log_check(fault, phrase, project, 30), "pre_change"))
    if fix.changes_production:
        checks.append(
            _check(
                "The change resolves the failure in staging", "Apply the change in staging and replay an input that failed, first without the change and then with it.",
                f"The error appears without the change and is gone with it{': ' + chr(34) + phrase + chr(34) if phrase else ''}.", f"# Staging only. Replay one failing input for {fault} and compare the two runs.", "staging",
            )
        )
    for metric in _breached(analysis):
        query, expected = _metric_check(metric, 30)
        checks.append(_check(f"{metric.name} is back within its limit", "Evaluate the query 30 minutes after the change.", expected, query, "post_change"))
    checks.append(_check("The error has stopped", f"Read errors from {fault} for 30 minutes after the change.", "No new occurrence of the error, and no new type of error.", _log_check(fault, phrase, project, 30), "post_change"))
    for name in ([signal.service] if signal.service != fault else []) + downstream[:2]:
        checks.append(_check(f"'{name}' is healthy", f"Read errors from {name} after the change.", "No errors that began after the change.", _log_check(name, "", project, 30), "post_change"))

    breached = _breached(analysis)
    if breached:
        metric = breached[0]
        word = "above" if metric.lower_is_worse is False else "below"
        trigger = f"{metric.name} is still {word} {_limit(metric):g} 15 minutes after the change, or it gets worse than the incident's {metric.peak:g}."
    else:
        trigger = "The original error still occurs 15 minutes after the change."
    rollback = [
        {"step_number": 1, "trigger_condition": trigger, "description": fix.undo, "proposed_command_or_patch": fix.undo_command},
        {
            "step_number": 2, "trigger_condition": f"A new type of error appears in {', '.join(_affected(signal, analysis)[:3])} after the change.",
            "description": "Stop the rollout, undo the change as in rollback step 1, and send this package back with what was seen.", "proposed_command_or_patch": _log_check(fault, "", project, 15),
        },
    ]

    approvals = list(fix.approvers)
    urgent = diagnosis.severity == Severity.P1 or _ORDER.index(risk) >= _ORDER.index(RiskLevel.HIGH)
    if urgent:
        approvals.append("Incident commander, who must not be the person who asked for the change")
    options = [
        {
            "option_id": "A", "title": fix.title, "approach": fix.description, "advantages": fix.advantages, "disadvantages": fix.disadvantages, "risk": fix.risk.value,
            "time_to_restore": f"About {fix.minutes} minutes after approval" if fix.changes_production else "Depends on the provider", "recommended": True,
        }
    ]
    options += [
        {"option_id": chr(66 + i), "title": o.title, "approach": o.approach, "advantages": o.advantages, "disadvantages": o.disadvantages, "risk": o.risk.value, "time_to_restore": o.time_to_restore, "recommended": False}
        for i, o in enumerate(fix.alternatives)
    ]
    options.append(
        {
            "option_id": chr(66 + len(fix.alternatives)), "title": "Take no action", "approach": "Leave the system as it is.", "advantages": ["No risk from a change"],
            "disadvantages": [fill(playbook.no_action)], "risk": (RiskLevel.HIGH if diagnosis.severity in {Severity.P1, Severity.P2} else RiskLevel.MEDIUM).value, "time_to_restore": "Unknown", "recommended": False,
        }
    )
    qualifier = "" if diagnosis.analysis_status == "determined" else "The cause is likely but not confirmed. "
    return {
        "advisory_only": True, "strategy": fix.strategy, "production_change_proposed": fix.changes_production,
        "summary": f"{qualifier}Recommended: {fix.title[0].lower()}{fix.title[1:]}. {fix.change_impact}", "steps": steps, "options": options,
        "impact": {
            "current_impact": _current_impact(signal, analysis), "change_impact": fix.change_impact, "impact_of_no_action": fill(playbook.no_action), "affected_metrics": [m.name for m in breached],
        },
        "risk_assessment": {"overall_risk": risk.value, "risk_factors": factors, "mitigations": mitigations},
        "blast_radius": {
            "affected_services": _affected(signal, analysis), "downstream_consumers": downstream,
            "estimated_impact_scope": f"The change touches {fix.target}. " + (f"{len(downstream)} downstream consumer(s) are named in the evidence." if downstream else "No downstream consumers are named in the evidence. Confirm with the owner."),
            "change_window_recommendation": "Now, under incident change control, once approved." if urgent else "Next staffed change window, once approved.",
        },
        "validation_checks": checks, "rollback_plan": rollback, "prerequisites": [*fix.prerequisites, *[f"Approval from: {a}." for a in approvals]],
        "approvals_required": approvals, "residual_unknowns": [*diagnosis.unverified_claims, *[g.artifact_needed for g in diagnosis.missing_evidence]], "evidence_ids": cited,
    }


# ---------------------------------------------------------------------------------------------- cause not established


def _collection_command(source: str, artifact: str, service: str, project: str, onset: str) -> str:
    """A read-only command that would fetch the missing evidence."""
    text, flag = artifact.lower() if source.startswith("owner of") else f"{source} {artifact}".lower(), f" --project={project}" if project else ""
    if re.search(r"\blogs?\b|stack trace|error output", text) and "audit log" not in text:
        return f"gcloud logging read 'severity>=WARNING \"{service}\"'{flag} --freshness=6h --limit=200 --format=json"
    if re.search(r"\biam\b|audit|\bcloud\b|quota|firewall|secret|\brole", text):
        return f"gcloud logging read 'logName:\"cloudaudit.googleapis.com\" \"{service}\"'{flag} --freshness=2d --limit=100 --format=json"
    if re.search(r"git|commit|repo|release|code|query|model", text):
        return f"git log --since='7 days before {onset}' --stat -- '*{service}*'" if onset else f"git log --stat -20 -- '*{service}*'"
    if re.search(r"metric|usage|latency|rate|count", text):
        return f"# Read-only: export the last 24 hours of metrics for {service}"
    if re.search(r"schema|contract", text):
        return 'curl -s "$SCHEMA_REGISTRY_URL/subjects"'
    return f"# Read-only: ask the owner of {service} for this, covering the hours around {onset or 'the alert'}"


def _evidence_plan(signal: AbnormalSignal, diagnosis: DiagnosisResult, analysis: CausalAnalysis, store: EvidenceStore) -> dict[str, Any]:
    project, onset, fault = find_project(store), iso(analysis.onset) or "", analysis.fault_service or signal.service
    library = load_playbooks()
    playbook = library.get(analysis.mechanism.id if analysis.mechanism else "")
    fill = _filler(signal, analysis)
    cited = diagnosis.root_cause_evidence_ids
    steps: list[dict[str, Any]] = []
    rivals = [c for c in analysis.candidates if c.verdict in {"leading", "competing"} and c.kind != "symptom"] if analysis.status == "competing" else []
    if len(rivals) >= 2:
        first, second = rivals[0], rivals[1]
        steps.append(
            _step(
                1, "Separate the competing causes in staging", "diagnostic_test_proposal", fault,
                f"Reproduce the failure in staging, then reverse one change at a time. (a) {first.description}, {relative_time(first.when, analysis.onset)}. (b) {second.description}, {relative_time(second.when, analysis.onset)}.",
                f"{NOT_EXECUTED}\n# Staging only\n# 1. Replay a failing input with both changes in place. It should fail.\n# 2. Reverse (a) only and replay.\n# 3. Restore (a), reverse (b) only and replay.\n# The reversal that stops the failure identifies the cause.",
                phase="collect_evidence", owner=f"Owner of {fault}", minutes=45, evidence=list(dict.fromkeys(first.evidence_ids + second.evidence_ids)),
            )
        )
    for gap in diagnosis.missing_evidence[:6]:
        steps.append(
            _step(
                len(steps) + 1, f"Collect: {gap.artifact_needed}"[:140], "evidence_collection_proposal", gap.source_system, f"{gap.why_needed} {gap.impact_on_confidence}",
                f"# Read-only. Not executed by this agent.\n{_collection_command(gap.source_system, gap.artifact_needed, fault, project, onset)}", phase="collect_evidence", owner=f"Owner of {fault}", minutes=15, evidence=cited[:2],
            )
        )
    if not steps:
        steps.append(
            _step(1, f"Review the evidence with the owner of {fault}", "evidence_collection_proposal", fault, "The retrieved sources do not settle the cause.", f"# Read-only. Not executed by this agent.\n{_log_check(fault, '', project, 360)}", phase="collect_evidence", owner=f"Owner of {fault}", minutes=30, evidence=cited[:2])
        )
    reason = {
        "competing": "Several changes fit almost equally well.", "contradictory": "The evidence contradicts itself.",
    }.get(analysis.status, "The evidence does not establish a cause.")
    return {
        "advisory_only": True, "strategy": "collect_evidence", "production_change_proposed": False,
        "summary": f"No production change is recommended yet. {reason} Collect the evidence below, then send this package back to rerun the diagnosis.", "steps": steps,
        "options": [
            {"option_id": "A", "title": "Collect evidence, then diagnose again", "approach": "Run the read-only checks and send this package back.", "advantages": ["No risk to production", "Leads to a fix aimed at the real cause"], "disadvantages": ["The incident continues meanwhile"], "risk": "LOW", "time_to_restore": "Unknown until the cause is found", "recommended": True},
            {"option_id": "B", "title": "Act on the closest match now", "approach": "Reverse the closest matching change without confirming it." if rivals else "Restart or roll back the service without knowing the cause.", "advantages": ["Might restore service sooner"], "disadvantages": ["May not help, and may destroy evidence", "Adds a second change to an unexplained failure"], "risk": "HIGH", "time_to_restore": "Unknown", "recommended": False},
        ],
        "impact": {"current_impact": _current_impact(signal, analysis), "change_impact": "None. Every proposed step only reads data or runs in staging.", "impact_of_no_action": fill(playbook.no_action), "affected_metrics": [m.name for m in _breached(analysis)]},
        "risk_assessment": {
            "overall_risk": "LOW", "risk_factors": ["Changing production before the cause is known could make the incident worse and hide evidence."],
            "mitigations": ["Keep logs and metrics for the incident window beyond their normal retention.", "If the service must be restored at once, the service owner decides, with this uncertainty in view."],
        },
        "blast_radius": {
            "affected_services": _affected(signal, analysis), "downstream_consumers": _downstream(signal, analysis), "estimated_impact_scope": "None. No production system is changed.",
            "change_window_recommendation": "No change window is needed. The checks can start now.",
        },
        "validation_checks": [
            _check("The new evidence settles the cause", "Rerun the diagnosis with the collected evidence.", "One cause leads clearly, and confidence rises above 0.60.", "# Send this package back with the new evidence attached", "pre_change"),
            _check("The failure is still active", f"Read recent errors from {fault}.", "Shows whether the incident is continuing.", _log_check(fault, _stable_phrase(analysis), project, 30), "pre_change"),
        ],
        "rollback_plan": [{"step_number": 1, "trigger_condition": "A diagnostic query slows production.", "description": "Stop the query. The checks change nothing, so there is nothing else to undo.", "proposed_command_or_patch": "# No change is made, so no rollback is needed."}],
        "prerequisites": ["Read access to the sources listed."], "approvals_required": [f"Owner of {fault}, for access to the evidence"], "residual_unknowns": diagnosis.unverified_claims, "evidence_ids": cited,
    }


# ---------------------------------------------------------------------------------------------- false alarm


def _false_alarm_plan(signal: AbnormalSignal, diagnosis: DiagnosisResult, analysis: CausalAnalysis) -> dict[str, Any]:
    recovered = next((m for m in analysis.metrics if m.recovered), None)
    try:
        seconds = float(signal.metrics_snapshot.get("duration_seconds") or 0)
    except (TypeError, ValueError):
        seconds = 0.0
    hold = max(5, int(seconds // 60) * 2 + 1) if seconds else 5
    lasted = f"The breach lasted {seconds:g} seconds. " if seconds else ""
    name = recovered.name if recovered else "the alerting metric"
    query = _metric_check(recovered, 60) if recovered else (f"# Read-only: review {signal.service} for the past hour", "No further breach.")
    cited = diagnosis.root_cause_evidence_ids
    return {
        "advisory_only": True, "strategy": "tune_alert", "production_change_proposed": False,
        "summary": "No fix is needed, because the service recovered on its own. Consider requiring the alert condition to last longer before it pages someone.",
        "steps": [
            _step(1, f"Require {hold} minutes of breach before alerting", "monitoring_tuning", signal.service, f"{lasted}Waiting {hold} minutes would have avoided this page and still catches a lasting failure.", f"{NOT_EXECUTED}\n# Alert on {name}\n+ for: {hold}m", phase="prevent", owner=f"Owner of the {signal.service} alerts", minutes=15, evidence=cited)
        ],
        "options": [
            {"option_id": "A", "title": "Lengthen the alert's hold time", "approach": f"Alert only when the breach lasts {hold} minutes.", "advantages": ["Fewer pages for brief changes"], "disadvantages": [f"A real failure is reported up to {hold} minutes later"], "risk": "LOW", "time_to_restore": "Already recovered", "recommended": True},
            {"option_id": "B", "title": "Leave the alert as it is", "approach": "Accept an occasional false page.", "advantages": ["Fastest possible detection"], "disadvantages": ["More false pages"], "risk": "LOW", "time_to_restore": "Already recovered", "recommended": False},
        ],
        "impact": {"current_impact": _current_impact(signal, analysis), "change_impact": "Only the alert rule changes. The service is not touched.", "impact_of_no_action": "The same brief change may page someone again.", "affected_metrics": [recovered.name] if recovered else []},
        "risk_assessment": {"overall_risk": "LOW", "risk_factors": [f"A real failure shorter than {hold} minutes would not page anyone."], "mitigations": ["Keep recording short breaches on a dashboard, and review them weekly."]},
        "blast_radius": {"affected_services": [signal.service], "downstream_consumers": [], "estimated_impact_scope": "The alert rule only.", "change_window_recommendation": "Any time, through normal review."},
        "validation_checks": [
            _check("The service stayed healthy", "Evaluate the query over the last hour.", query[1], query[0], "pre_change"),
            _check("The new rule would have caught past incidents", "Test the rule against the last 90 days of alerts.", "Every confirmed incident still raises an alert.", "# Read-only: evaluate the proposed rule on historical data", "staging"),
            _check("False pages have fallen", "Compare the number of pages two weeks after the change.", "Fewer false pages, and no missed incident.", "# Read-only: count pages for this alert", "post_change"),
        ],
        "rollback_plan": [{"step_number": 1, "trigger_condition": "A confirmed incident is reported late because of the longer hold time.", "description": "Return the alert to its present hold time.", "proposed_command_or_patch": f"{NOT_EXECUTED}\n# Alert on {name}\n- for: {hold}m"}],
        "prerequisites": [], "approvals_required": [f"Owner of the {signal.service} alerts"], "residual_unknowns": diagnosis.unverified_claims, "evidence_ids": cited,
    }
