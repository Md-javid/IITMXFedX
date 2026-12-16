"""Stage 4: Recommend — Strictly Advisory, Non-Executed Remediation Proposal Generator."""

from __future__ import annotations

import json
from typing import Any

from src.agent.diagnoser import _extract_breaking_schema_detail, _extract_iam_audit_detail
from src.agent.llm_client import LLMClient
from src.agent.prompts import RECOMMEND_PROMPT
from src.schemas.diagnosis import DiagnosisResult
from src.schemas.enums import EpistemicStatus, FailureDomain, RiskLevel
from src.schemas.evidence import EvidenceItem, EvidenceStore
from src.schemas.hypothesis import InvestigationResult
from src.schemas.remediation import RemediationPlan
from src.schemas.signal import AbnormalSignal
from src.security.injection_guard import PromptInjectionGuard


class RemediationRecommender:
    """Stage 4 component: builds actionable, strictly non-executed remediation plans."""

    def __init__(
        self,
        llm_client: LLMClient,
        injection_guard: PromptInjectionGuard,
    ) -> None:
        self.llm_client = llm_client
        self.injection_guard = injection_guard
        self.llm_client.register_local_handler("stage_4_recommend", self._analytical_recommend)

    def recommend(
        self,
        signal: AbnormalSignal,
        diagnosis: DiagnosisResult,
        investigation: InvestigationResult,
        evidence_store: EvidenceStore,
        *,
        reviewer_feedback: str | None = None,
    ) -> RemediationPlan:
        """Generate an advisory RemediationPlan and enforce read-only / non-execution invariants."""
        wrapped_evidence = "\n\n".join(
            ev.wrapped_for_llm for ev in evidence_store.all_items()
        )
        user_prompt = RECOMMEND_PROMPT.user_template.format(
            diagnosis_json=json.dumps(diagnosis.model_dump(mode="json"), indent=2),
            dependencies_json=json.dumps(
                [d.model_dump(mode="json") for d in investigation.dependencies], indent=2
            ),
            reviewer_feedback=reviewer_feedback or "None",
            wrapped_evidence=wrapped_evidence or "(No evidence available)",
        )
        response = self.llm_client.generate_json(
            stage="stage_4_recommend",
            system_prompt=RECOMMEND_PROMPT.system_prompt,
            user_prompt=user_prompt,
            local_context={
                "signal": signal,
                "diagnosis": diagnosis,
                "investigation": investigation,
                "evidence_store": evidence_store,
                "reviewer_feedback": reviewer_feedback,
            },
            expected_schema=RemediationPlan,
        )
        raw_plan = dict(response.parsed_json)

        # Enforce programmatic output policy guard (advisory_only=True, every step executed=False)
        safe_plan, violations = self.injection_guard.enforce_output_policy(raw_plan)
        for v in violations:
            evidence_store.record_security_event(
                event_type="OUTPUT_POLICY_VIOLATION_BLOCKED",
                severity=RiskLevel.CRITICAL,
                tool_name="remediation_recommender",
                description=v,
                matched_patterns=["OUTPUT_POLICY_GUARD"],
            )

        # Filter evidence_ids strictly against EvidenceStore
        valid_ids = evidence_store.all_ids()
        cited = [str(eid) for eid in (safe_plan.get("evidence_ids") or []) if str(eid) in valid_ids]
        if not cited:
            cited = [eid for eid in diagnosis.root_cause_evidence_ids if eid in valid_ids]
        safe_plan["evidence_ids"] = cited

        return RemediationPlan.model_validate(safe_plan)

    @staticmethod
    def _analytical_recommend(context: dict[str, Any]) -> dict[str, Any]:
        signal: AbnormalSignal = context["signal"]
        diagnosis: DiagnosisResult = context["diagnosis"]
        investigation: InvestigationResult = context["investigation"]
        evidence_store: EvidenceStore = context["evidence_store"]

        items = evidence_store.all_items()
        by_tool: dict[str, list[EvidenceItem]] = {}
        for ev in items:
            by_tool.setdefault(ev.tool_name, []).append(ev)

        downstream = sorted({d.downstream for d in investigation.dependencies if d.downstream != signal.service})
        affected = sorted({signal.service} | {d.upstream for d in investigation.dependencies})

        # Case A: Low-confidence or conflicting evidence -> NEVER recommend risky production mutations
        if diagnosis.epistemic_status in {
            EpistemicStatus.LOW_CONFIDENCE_NEEDS_DATA,
            EpistemicStatus.CONFLICTING_EVIDENCE,
        }:
            steps = []
            for idx, gap in enumerate(diagnosis.missing_evidence, start=1):
                steps.append(
                    {
                        "step_number": idx,
                        "title": f"Collect missing read-only telemetry from {gap.source_system}",
                        "action_type": "telemetry_collection_proposal",
                        "target_component": gap.source_system,
                        "description": f"{gap.artifact_needed}. {gap.why_needed}",
                        "proposed_patch_or_command": (
                            f"# ADVISORY READ-ONLY DIAGNOSTIC COMMAND (NOT EXECUTED)\n"
                            f"# Grant read-only snapshot access or export '{gap.artifact_needed}' "
                            f"from '{gap.source_system}' for service '{signal.service}' "
                            f"covering window around {signal.timestamp}."
                        ),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 10,
                        "executed": False,
                    }
                )
            if not steps:
                steps.append(
                    {
                        "step_number": 1,
                        "title": "Perform manual on-call verification of service health",
                        "action_type": "manual_verification_proposal",
                        "target_component": signal.service,
                        "description": "Gather corroborated metrics, traces, and recent change logs before any remediation.",
                        "proposed_patch_or_command": (
                            f"# ADVISORY ONLY: Inspect live dashboards and recent deployments for '{signal.service}'."
                        ),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 15,
                        "executed": False,
                    }
                )

            return {
                "advisory_only": True,
                "summary": (
                    "Production code/config mutations are intentionally withheld due to insufficient or "
                    "conflicting evidence. Recommended next steps focus strictly on collecting missing "
                    "read-only telemetry and verifying service health."
                ),
                "steps": steps,
                "risk_assessment": {
                    "overall_risk": RiskLevel.LOW.value,
                    "risk_factors": [
                        "Acting on unverified root cause risks introducing secondary production regressions.",
                        "Untrusted telemetry may contain noisy or adversarial content.",
                    ],
                    "mitigations": [
                        "Limit immediate actions to read-only diagnostic collection.",
                        "Re-run incident intelligence investigation once missing telemetry is attached.",
                    ],
                },
                "blast_radius": {
                    "affected_services": affected,
                    "downstream_consumers": downstream,
                    "estimated_impact_scope": "Unconfirmed until missing telemetry is collected.",
                    "change_window_recommendation": "Immediate read-only diagnostics; defer any production change.",
                },
                "validation_checks": [
                    {
                        "check_name": "Telemetry completeness check",
                        "method": "Verify logs, metrics, recent commits, and cloud audit logs cover the alert window.",
                        "expected_outcome": "At least 2 independent corroborating telemetry sources available.",
                        "verification_query_or_command": "# Verify non-empty read-only export for metrics + audit logs",
                    }
                ],
                "rollback_plan": [
                    {
                        "step_number": 1,
                        "trigger_condition": "Not applicable (read-only diagnostic collection only).",
                        "description": "No production state is modified by diagnostic collection.",
                        "proposed_command_or_patch": "# No rollback required.",
                    }
                ],
                "prerequisites": [
                    "Human on-call engineer review of security events and missing telemetry gaps."
                ],
                "evidence_ids": diagnosis.root_cause_evidence_ids,
            }

        # Case B: Verified False Alarm -> Monitoring & alert-hygiene recommendations only
        if not diagnosis.is_true_incident or diagnosis.failure_domain == FailureDomain.FALSE_ALARM_TRANSIENT.value:
            return {
                "advisory_only": True,
                "summary": (
                    f"No production code or infrastructure remediation required; '{signal.service}' "
                    "recovered cleanly. Recommend tuning alert hysteresis/evaluation window to reduce alert fatigue."
                ),
                "steps": [
                    {
                        "step_number": 1,
                        "title": "Add sustained-breach hysteresis window to alert policy",
                        "action_type": "monitoring_tuning_proposal",
                        "target_component": f"alert_policy:{signal.signal_id}",
                        "description": (
                            "Require the threshold breach to persist for >= 5 minutes (or 3 consecutive "
                            "evaluation periods) before paging on-call."
                        ),
                        "proposed_patch_or_command": (
                            "# ADVISORY DIFF PROPOSAL (NOT EXECUTED)\n"
                            "--- a/monitoring/alerts.yaml\n"
                            "+++ b/monitoring/alerts.yaml\n"
                            "@@ alert_policy @@\n"
                            "-  for: 1m\n"
                            "+  for: 5m\n"
                            "+  auto_resolve_suppression: true"
                        ),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 10,
                        "executed": False,
                    },
                    {
                        "step_number": 2,
                        "title": "Close alert as Verified False Alarm and record signature in KB",
                        "action_type": "runbook_update_proposal",
                        "target_component": "incident_knowledge_base",
                        "description": "Document transient recovery signature so future noisy spikes are triaged rapidly.",
                        "proposed_patch_or_command": (
                            f"# ADVISORY ONLY: Annotate alert {signal.signal_id} as FALSE_ALARM_VERIFIED."
                        ),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 5,
                        "executed": False,
                    },
                ],
                "risk_assessment": {
                    "overall_risk": RiskLevel.LOW.value,
                    "risk_factors": [
                        "Overly long alert evaluation windows could delay detection of genuine rapid outages."
                    ],
                    "mitigations": [
                        "Keep evaluation window <= 5m and preserve immediate paging on sustained error rates."
                    ],
                },
                "blast_radius": {
                    "affected_services": [signal.service],
                    "downstream_consumers": downstream,
                    "estimated_impact_scope": "Monitoring configuration only; zero runtime service impact.",
                    "change_window_recommendation": "Standard business hours via PR review.",
                },
                "validation_checks": [
                    {
                        "check_name": "Verify sustained baseline stability",
                        "method": "Query read-only service metrics for 30 minutes post-alert.",
                        "expected_outcome": "Error rate and latency remain within normal SLO baseline.",
                        "verification_query_or_command": f"# Read-only metrics query for service='{signal.service}' over last 30m",
                    }
                ],
                "rollback_plan": [
                    {
                        "step_number": 1,
                        "trigger_condition": "Missed genuine short-duration degradation after alert tuning.",
                        "description": "Revert monitoring/alerts.yaml evaluation duration back to prior value.",
                        "proposed_command_or_patch": "git revert <alert-tuning-commit-sha>",
                    }
                ],
                "prerequisites": ["SRE/on-call confirmation that no customer-visible errors occurred."],
                "evidence_ids": diagnosis.root_cause_evidence_ids,
            }

        # Case C: Schema / Data Contract Drift
        if diagnosis.failure_domain == FailureDomain.SCHEMA_DATA_CONTRACT.value:
            detail = _extract_breaking_schema_detail(by_tool.get("schema_registry_tool", []))
            removed = detail["removed"]
            added = detail["added"]
            changed = detail["changed"]
            subject = detail["subject"]
            consumers = detail["consumers"] or downstream or [signal.service]

            patch_lines = [
                "# ADVISORY SCHEMA CONTRACT PATCH PROPOSAL (NOT EXECUTED)",
                f"# Subject: {subject}",
                f"# Restore backward compatibility for removed={removed}, changed={changed}",
                "--- a/schemas/contract.json",
                "+++ b/schemas/contract.json",
                f"- compatibility_mode: {detail['compatibility']}",
                "+ compatibility_mode: BACKWARD",
            ]
            for col in removed:
                patch_lines.append(f"+ restore optional alias/deprecated field: '{col}' (until consumers migrate to {added})")
            for ch in changed:
                patch_lines.append(
                    f"+ preserve field '{ch.get('field')}' as '{ch.get('previous')}' or emit dual-field bridge"
                )

            return {
                "advisory_only": True,
                "summary": (
                    f"Restore backward-compatible schema contract on '{subject}' (or deploy dual-field "
                    f"mapping in '{signal.service}'), enforce BACKWARD compatibility in the registry, "
                    "and replay failed/dead-lettered records."
                ),
                "steps": [
                    {
                        "step_number": 1,
                        "title": f"Publish backward-compatible schema revision for '{subject}'",
                        "action_type": "schema_contract_patch_proposal",
                        "target_component": subject,
                        "description": (
                            f"Re-introduce backward-compatible field(s) {removed or changed} alongside "
                            f"new field(s) {added} so consumers ({consumers}) deserialize cleanly."
                        ),
                        "proposed_patch_or_command": "\n".join(patch_lines),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 15,
                        "executed": False,
                    },
                    {
                        "step_number": 2,
                        "title": f"Update consumer '{signal.service}' and replay dead-letter queue",
                        "action_type": "pipeline_replay_proposal",
                        "target_component": signal.service,
                        "description": (
                            "Add defensive schema-evolution handling in consumer and replay quarantined "
                            "events failed since the breaking change timestamp."
                        ),
                        "proposed_patch_or_command": (
                            f"# ADVISORY ONLY: After schema compatibility patch is approved & deployed,\n"
                            f"# run staging dry-run and replay failed partitions for '{signal.service}'."
                        ),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 20,
                        "executed": False,
                    },
                ],
                "risk_assessment": {
                    "overall_risk": RiskLevel.MEDIUM.value,
                    "risk_factors": [
                        "Duplicate event ingestion if dead-letter replay is not idempotent.",
                        "Other downstream consumers may already expect newly added fields.",
                    ],
                    "mitigations": [
                        "Emit both legacy and new fields (expand-and-contract pattern).",
                        "Run idempotent replay against staging/canary partition first.",
                    ],
                },
                "blast_radius": {
                    "affected_services": affected,
                    "downstream_consumers": consumers,
                    "estimated_impact_scope": f"All pipelines consuming schema '{subject}' ({', '.join(consumers)}).",
                    "change_window_recommendation": "Urgent hotfix window after schema-owner + consumer sign-off.",
                },
                "validation_checks": [
                    {
                        "check_name": "Schema compatibility dry-run",
                        "method": "Validate proposed schema version against prior version with BACKWARD mode.",
                        "expected_outcome": "Compatibility check returns is_compatible=true with 0 breaking diffs.",
                        "verification_query_or_command": f"# Read-only schema registry compatibility check on '{subject}'",
                    },
                    {
                        "check_name": "Consumer error-rate recovery",
                        "method": "Monitor consumer deserialization error metric and DLQ inflow rate.",
                        "expected_outcome": "Deserialization error rate drops to 0% and lag drains steadily.",
                        "verification_query_or_command": f"# Read-only metrics query: error_rate for '{signal.service}' == 0",
                    },
                ],
                "rollback_plan": [
                    {
                        "step_number": 1,
                        "trigger_condition": "Schema revision causes producer serialization errors.",
                        "description": "Pin producer & consumer to previous known-good schema version and pause replay.",
                        "proposed_command_or_patch": f"# ADVISORY ROLLBACK: Revert '{subject}' schema commit and pause DLQ replay.",
                    }
                ],
                "prerequisites": [
                    "Approval from upstream schema owner and downstream data platform team.",
                    "Confirm replay target tables enforce deduplication keys.",
                ],
                "evidence_ids": diagnosis.root_cause_evidence_ids,
            }

        # Case D: IAM / Auth / Connectivity
        if diagnosis.failure_domain == FailureDomain.AUTH_IAM_CONNECTIVITY.value:
            detail = _extract_iam_audit_detail(by_tool.get("cloud_config_tool", []))
            principal = detail["principal"]
            role = detail["missing_role"]
            resource = detail["resource"]
            return {
                "advisory_only": True,
                "summary": (
                    f"Restore least-privilege IAM binding '{role}' for principal '{principal}' on "
                    f"'{resource}' via Infrastructure-as-Code PR and re-verify pipeline authentication."
                ),
                "steps": [
                    {
                        "step_number": 1,
                        "title": f"Restore least-privilege IAM role '{role}' via IaC / Terraform PR",
                        "action_type": "iam_policy_proposal",
                        "target_component": resource,
                        "description": (
                            f"Re-grant missing role '{role}' to '{principal}' on '{resource}' to resolve "
                            f"HTTP 403 / PERMISSION_DENIED failures in '{signal.service}'."
                        ),
                        "proposed_patch_or_command": (
                            "# ADVISORY IAM PATCH PROPOSAL (NOT EXECUTED)\n"
                            f"gcloud projects add-iam-policy-binding {resource} \\\n"
                            f"  --member=\"serviceAccount:{principal}\" \\\n"
                            f"  --role=\"{role}\" \\\n"
                            "  --condition=None\n"
                            "# Prefer applying via Terraform IAM module PR so IaC state remains in sync."
                        ),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 10,
                        "executed": False,
                    },
                    {
                        "step_number": 2,
                        "title": "Trigger failed job retry after IAM propagation (~60s)",
                        "action_type": "job_retry_proposal",
                        "target_component": signal.service,
                        "description": "Wait for GCP IAM policy propagation and re-run failed tasks from checkpoint.",
                        "proposed_patch_or_command": (
                            f"# ADVISORY ONLY: After human IAM approval & apply, retry failed '{signal.service}' run."
                        ),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 10,
                        "executed": False,
                    },
                ],
                "risk_assessment": {
                    "overall_risk": RiskLevel.MEDIUM.value,
                    "risk_factors": [
                        "Over-broad IAM grants violate least-privilege security posture.",
                        "Console-only IAM edits without Terraform PR will re-drift on next IaC apply.",
                    ],
                    "mitigations": [
                        f"Scope binding strictly to '{role}' on '{resource}' only (never roles/owner or roles/editor).",
                        "Commit change through Terraform IAM repository with security team approval.",
                    ],
                },
                "blast_radius": {
                    "affected_services": affected,
                    "downstream_consumers": downstream,
                    "estimated_impact_scope": f"Scoped to service account '{principal}' on '{resource}'.",
                    "change_window_recommendation": "Immediate P1/P2 incident change window with Security/IAM approver.",
                },
                "validation_checks": [
                    {
                        "check_name": "Verify IAM policy binding presence",
                        "method": "Read-only IAM policy inspection on target resource.",
                        "expected_outcome": f"Principal '{principal}' holds '{role}'.",
                        "verification_query_or_command": (
                            f"gcloud projects get-iam-policy {resource} --flatten='bindings[].members' "
                            f"--filter='bindings.members:{principal}'"
                        ),
                    },
                    {
                        "check_name": "Verify zero 403/PERMISSION_DENIED log entries",
                        "method": "Query read-only logs and metrics after retry.",
                        "expected_outcome": "Job succeeds with HTTP 200 and 0 permission errors.",
                        "verification_query_or_command": f"# Read-only logs check: service='{signal.service}' AND level=ERROR -> 0 hits",
                    },
                ],
                "rollback_plan": [
                    {
                        "step_number": 1,
                        "trigger_condition": "Security audit rejects role scope or unexpected access observed.",
                        "description": f"Remove binding '{role}' for '{principal}' via Terraform revert.",
                        "proposed_command_or_patch": (
                            f"# ADVISORY ROLLBACK:\n"
                            f"gcloud projects remove-iam-policy-binding {resource} \\\n"
                            f"  --member=\"serviceAccount:{principal}\" --role=\"{role}\""
                        ),
                    }
                ],
                "prerequisites": [
                    "Cloud Security / IAM owner approval verifying least-privilege scope."
                ],
                "evidence_ids": diagnosis.root_cause_evidence_ids,
            }

        # Case E: SQL / Transformation Bug
        if diagnosis.failure_domain == FailureDomain.SQL_TRANSFORMATION_ERROR.value:
            repo_evs = by_tool.get("repo_git_tool", [])
            commits = [c for e in repo_evs for c in (e.structured_data.get("commits") or [])]
            c0 = commits[0] if commits else {}
            sha = str(c0.get("sha", "recent-commit"))[:8]
            target_file = str((c0.get("files_changed") or ["models/transform.sql"])[0])
            sql_patch = _propose_sql_patch(repo_evs, target_file)

            return {
                "advisory_only": True,
                "summary": (
                    f"Patch the SQL transformation defect introduced in commit {sha} ('{target_file}') "
                    "using zero-safe/null-safe guards, validate with a read-only dry-run, and re-run affected partitions."
                ),
                "steps": [
                    {
                        "step_number": 1,
                        "title": f"Apply SQL safety patch to '{target_file}' via PR",
                        "action_type": "sql_code_patch_proposal",
                        "target_component": target_file,
                        "description": (
                            f"Guard unsafe SQL expression introduced in commit {sha} so zero/null edge-case "
                            "rows do not abort batch materialization."
                        ),
                        "proposed_patch_or_command": sql_patch,
                        "requires_downtime": False,
                        "estimated_duration_minutes": 15,
                        "executed": False,
                    },
                    {
                        "step_number": 2,
                        "title": "Add automated unit/data-quality regression test for edge-case rows",
                        "action_type": "test_addition_proposal",
                        "target_component": f"tests/{signal.service}",
                        "description": "Cover zero-denominator / null-value boundary cases in CI.",
                        "proposed_patch_or_command": (
                            "# ADVISORY ONLY: Add dbt/SQL unit test asserting safe handling of 0 and NULL inputs."
                        ),
                        "requires_downtime": False,
                        "estimated_duration_minutes": 15,
                        "executed": False,
                    },
                ],
                "risk_assessment": {
                    "overall_risk": RiskLevel.LOW.value,
                    "risk_factors": [
                        "Replacing division-by-zero with NULL or 0.0 must align with downstream KPI semantics."
                    ],
                    "mitigations": [
                        "Confirm NULL vs 0.0 semantics with analytics owner before merging PR.",
                        "Validate output row counts and KPI aggregates on staging dataset first.",
                    ],
                },
                "blast_radius": {
                    "affected_services": affected,
                    "downstream_consumers": downstream,
                    "estimated_impact_scope": f"Scoped to transformation '{target_file}' and its downstream marts.",
                    "change_window_recommendation": "Expedited PR review & staging dry-run before prod backfill.",
                },
                "validation_checks": [
                    {
                        "check_name": "SQL dry-run & edge-case row verification",
                        "method": "Execute read-only dry-run / staging query over failing partition.",
                        "expected_outcome": "Query completes with 0 runtime errors and expected row count.",
                        "verification_query_or_command": f"# ADVISORY READ-ONLY VALIDATION: bq query --dry_run < {target_file}",
                    }
                ],
                "rollback_plan": [
                    {
                        "step_number": 1,
                        "trigger_condition": "Downstream metrics show unexpected skew after patch.",
                        "description": f"Revert offending commit {sha} to restore last known-good SQL model.",
                        "proposed_command_or_patch": f"git revert {sha}",
                    }
                ],
                "prerequisites": ["Data Engineering PR review and staging dry-run pass."],
                "evidence_ids": diagnosis.root_cause_evidence_ids,
            }

        # Case F: Generalizable fallback for all other failure classes (API 429, GCP degradation, infra drift, app defect, data quality)
        return {
            "advisory_only": True,
            "summary": (
                f"Propose targeted mitigation for '{diagnosis.failure_domain}' impacting "
                f"'{signal.service}' grounded in cited telemetry ({', '.join(diagnosis.root_cause_evidence_ids)})."
            ),
            "steps": [
                {
                    "step_number": 1,
                    "title": f"Mitigate diagnosed {diagnosis.failure_domain} on '{signal.service}'",
                    "action_type": "targeted_mitigation_proposal",
                    "target_component": signal.service,
                    "description": f"Address primary root cause: {diagnosis.primary_root_cause}",
                    "proposed_patch_or_command": (
                        f"# ADVISORY PROPOSAL (NOT EXECUTED)\n"
                        f"# Target service: {signal.service} | Domain: {diagnosis.failure_domain}\n"
                        f"# Review cited evidence {diagnosis.root_cause_evidence_ids} and apply scoped fix via PR/IaC."
                    ),
                    "requires_downtime": False,
                    "estimated_duration_minutes": 20,
                    "executed": False,
                }
            ],
            "risk_assessment": {
                "overall_risk": RiskLevel.MEDIUM.value,
                "risk_factors": ["Production change may interact with downstream consumers."],
                "mitigations": ["Validate in staging/canary first and monitor error budgets during rollout."],
            },
            "blast_radius": {
                "affected_services": affected,
                "downstream_consumers": downstream,
                "estimated_impact_scope": f"Primary service '{signal.service}' and dependent downstream workflows.",
                "change_window_recommendation": "Controlled incident change window with human sign-off.",
            },
            "validation_checks": [
                {
                    "check_name": "Post-change SLO & error check",
                    "method": "Verify read-only metrics and logs stabilize below alert thresholds.",
                    "expected_outcome": "Zero sustained threshold breaches and clean error logs.",
                    "verification_query_or_command": f"# Read-only verification on '{signal.service}'",
                }
            ],
            "rollback_plan": [
                {
                    "step_number": 1,
                    "trigger_condition": "Error rate or latency regresses within 15 minutes of change.",
                    "description": "Revert the applied configuration or deployment revision.",
                    "proposed_command_or_patch": "# ADVISORY ROLLBACK: Revert latest release/config PR.",
                }
            ],
            "prerequisites": ["On-call SRE / service owner approval."],
            "evidence_ids": diagnosis.root_cause_evidence_ids,
        }


def _propose_sql_patch(repo_evs: list[EvidenceItem], target_file: str) -> str:
    """Derive a grounded advisory SQL patch dynamically from retrieved repo evidence."""
    for ev in repo_evs:
        files_map = ev.structured_data.get("files") or {}
        if isinstance(files_map, dict):
            for fname, content in files_map.items():
                if fname == target_file or fname.endswith(".sql"):
                    lines = content.splitlines()
                    for line in lines:
                        if "/" in line and not line.strip().startswith("--"):
                            patched = _guard_sql_division_line(line)
                            if patched != line:
                                return (
                                    "# ADVISORY SQL DIFF PROPOSAL (NOT EXECUTED)\n"
                                    f"--- a/{fname}\n"
                                    f"+++ b/{fname}\n"
                                    f"-{line}\n"
                                    f"+{patched}"
                                )
        for commit in ev.structured_data.get("commits") or []:
            diff = str(commit.get("diff") or "")
            if diff:
                return (
                    "# ADVISORY REVERT / SAFE-FIX PROPOSAL (NOT EXECUTED)\n"
                    f"# Review commit {str(commit.get('sha', ''))[:8]} diff:\n{diff}\n"
                    "# Wrap denominator expressions with NULLIF(denominator, 0) or SAFE_DIVIDE(num, denom)."
                )
    return (
        f"# ADVISORY SQL PATCH PROPOSAL (NOT EXECUTED) for {target_file}\n"
        "# Wrap unsafe division/cast expressions with SAFE_DIVIDE / NULLIF(..., 0)."
    )


def _guard_sql_division_line(line: str) -> str:
    """Wrap simple `a / b` SQL division expressions in SAFE_DIVIDE / NULLIF."""
    import re

    match = re.search(r"([A-Za-z0-9_().]+)\s*/\s*([A-Za-z0-9_().]+)", line)
    if not match:
        return line
    num, denom = match.group(1), match.group(2)
    if "nullif" in denom.lower() or "safe_divide" in line.lower():
        return line
    replacement = f"SAFE_DIVIDE({num}, NULLIF({denom}, 0))"
    return line[: match.start()] + replacement + line[match.end() :]
