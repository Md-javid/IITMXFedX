"""Remediation plans: complete, built from observed values, and safe to show a person."""

from __future__ import annotations

import pytest

from src.agent.llm_client import ScriptedMockLLMClient
from src.evaluation.cases_dev import DEV_CASES
from src.knowledge import load_catalog
from src.knowledge.playbooks import load_playbooks
from src.orchestrator import IncidentOrchestrator
from src.remediation.fixes import reverse_diff
from src.remediation.policy import PolicyLinter

CASES = {c.id.split("_")[0]: c for c in DEV_CASES}


@pytest.fixture()
def plan_for(config, tmp_path):
    def _plan(case_id: str, **options):
        root = CASES[case_id].write(tmp_path / "bundles")
        return IncidentOrchestrator(config, **options).run_scenario(root, output_dir=tmp_path / "out").package.remediation

    return _plan


def test_every_failure_mechanism_has_a_playbook():
    assert {m.id for m in load_catalog().mechanisms} == set(load_playbooks().by_mechanism)


def test_reverse_diff_undoes_a_change_and_can_select_one_file():
    diff = "--- a/x.sql\n+++ b/x.sql\n@@ -1,2 +1,3 @@\n keep\n-old\n+new1\n+new2\n--- a/y.md\n+++ b/y.md\n-before\n+after"
    assert reverse_diff(diff, "x.sql").splitlines() == ["--- a/x.sql", "+++ b/x.sql", "@@ -1,3 +1,2 @@", " keep", "-new1", "-new2", "+old"]
    assert "+before" in reverse_diff(diff)


def test_setting_is_restored_to_the_value_seen_in_evidence(plan_for):
    plan = plan_for("dev07")
    fix = next(s for s in plan.steps if s.phase == "fix")
    assert "- resources.limits.memory: 512Mi" in fix.proposed_patch_or_command
    assert "+ resources.limits.memory: 2Gi" in fix.proposed_patch_or_command
    assert "+ resources.limits.memory: 512Mi" in plan.rollback_plan[0].proposed_command_or_patch


def test_access_is_restored_on_the_narrowest_resource(plan_for):
    plan = plan_for("dev01")
    command = plan.steps[0].proposed_patch_or_command
    assert "google_bigquery_dataset_iam_member" in command and 'dataset_id = "customs"' in command
    assert "Security or IAM owner" in plan.approvals_required


def test_provider_outage_proposes_no_change(plan_for):
    plan = plan_for("dev10")
    assert plan.strategy == "wait_for_provider" and plan.production_change_proposed is False


@pytest.mark.parametrize("case_id", ["dev21", "dev22"])
def test_unknown_cause_leads_to_evidence_collection_only(plan_for, case_id):
    plan = plan_for(case_id)
    assert plan.production_change_proposed is False
    assert {s.phase for s in plan.steps} == {"collect_evidence"}


@pytest.mark.parametrize("case_id", ["dev01", "dev06", "dev14", "dev18"])
def test_validation_covers_every_phase_and_rollback_is_measurable(plan_for, case_id):
    plan = plan_for(case_id)
    assert {c.phase for c in plan.validation_checks} == {"pre_change", "staging", "post_change"}
    assert "15 minutes after the change" in plan.rollback_plan[0].trigger_condition
    assert plan.impact.current_impact and plan.impact.change_impact and plan.impact.impact_of_no_action
    assert sum(o.recommended for o in plan.options) == 1


@pytest.mark.parametrize(
    ("command", "rule"),
    [
        ("DROP TABLE orders;", "destructive_sql"), ("DELETE FROM orders;", "unbounded_write"), ("UPDATE orders SET status = 'x';", "unbounded_write"),
        ("rm -rf /var/lib/data", "destructive_shell"), ("terraform apply -auto-approve", "unattended_apply"), ("git push --force origin main", "history_rewrite"),
        ("gcloud x add-iam-policy-binding p \\\n  --member=allUsers", "public_access"), ("requests.get(url, verify=False)", "security_disabled"),
        ("gcloud secrets versions access latest --secret=db", "secret_exposed"), ("kubectl scale deploy <SERVICE_NAME> --replicas=3", "unfilled_placeholder"),
        ("--- a/x\n+++ b/x\n+  role = \"roles/owner\"", "broad_role"),
    ],
)
def test_policy_finds_unsafe_commands(command, rule):
    assert rule in {r.id for r in PolicyLinter().check(command)}


@pytest.mark.parametrize(
    "command",
    [
        "DELETE FROM orders WHERE run_date = '2026-01-01';", "UPDATE orders SET status = 'x' WHERE id = 4;", "# DROP TABLE orders",
        "--- a/x.sql\n+++ b/x.sql\n-DROP TABLE old\n+SELECT 1", "git revert --no-edit abc1234", "gcloud logging read 'severity>=ERROR' --limit=5",
    ],
)
def test_policy_accepts_safe_commands(command):
    assert PolicyLinter().check(command) == []


def test_policy_withholds_a_blocked_command():
    plan = {"steps": [{"step_number": 1, "proposed_patch_or_command": "DROP TABLE orders;"}]}
    findings = PolicyLinter().enforce(plan)
    assert findings[0]["action_taken"] == "Command withheld"
    assert "DROP TABLE" not in plan["steps"][0]["proposed_patch_or_command"]


def test_model_can_add_checks_but_not_unsafe_ones_or_replace_the_fix(plan_for):
    model = ScriptedMockLLMClient(
        {
            "stage_4_recommend": [
                {
                    "additional_risks": ["The old pool size may exceed the database limit"],
                    "additional_checks": [
                        {"check_name": "Database connection count", "method": "Read pg_stat_activity", "expected_outcome": "Under the limit", "verification_query_or_command": "SELECT count(*) FROM pg_stat_activity", "phase": "pre_change"},
                        {"check_name": "Clean up", "method": "Reset", "expected_outcome": "Empty", "verification_query_or_command": "TRUNCATE TABLE sessions;", "phase": "post_change"},
                    ],
                    "steps": [{"step_number": 1, "title": "Restart everything", "proposed_patch_or_command": "kubectl delete pods --all"}],
                }
            ]
        }
    )
    plan = plan_for("dev06", llm_client=model)
    text = plan.model_dump_json()
    assert "Database connection count" in text and "may exceed the database limit" in text
    assert "TRUNCATE" not in text and "kubectl delete" not in text
    assert any("77c0de5" in s.proposed_patch_or_command for s in plan.steps)
    assert any(f.rule == "destructive_sql" for f in plan.policy_findings)


def test_a_long_note_from_a_model_ends_at_a_word(plan_for):
    model = ScriptedMockLLMClient({"stage_4_recommend": [{"additional_risks": ["Restoring one field is incomplete. " * 40, "Short one."]}]})
    long, short = plan_for("dev06", llm_client=model).risk_assessment.risk_factors[-2:]
    assert short == "Short one. (Suggested by the language model)"
    assert long.endswith(" … (Suggested by the language model)") and long.split(" …")[0].split()[-1] in {"Restoring", "one", "field", "is", "incomplete."}
