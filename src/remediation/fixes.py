"""Builds the fix for a responsible change or condition from the values that were actually observed.

Each builder answers one question: what exactly would put things right, and how would that be undone? Where a value is
not in the evidence, the proposal says so instead of guessing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from src.causal import CausalAnalysis, Candidate
from src.causal.describe import describe_effect
from src.facts.model import ChangeFact, Effect
from src.knowledge.playbooks import Playbook
from src.schemas.enums import RiskLevel
from src.schemas.evidence import EvidenceStore

NOT_EXECUTED = "# Proposal for review. Not executed."
_SECURITY_CHANGE_RE = re.compile(r"(?i)\bcve-|\bvulnerab|\bsecurity\s+(?:fix|patch|update)|\bpatch(?:es|ed)?\s+security")


@dataclass
class Option:
    title: str
    approach: str
    advantages: list[str]
    disadvantages: list[str]
    risk: RiskLevel
    time_to_restore: str


@dataclass
class Fix:
    """A proposed correction with everything a reviewer needs to judge it."""

    strategy: str
    action_type: str
    title: str
    description: str
    command: str
    target: str
    owner: str
    undo: str
    undo_command: str
    change_impact: str
    risk: RiskLevel = RiskLevel.LOW
    minutes: int = 20
    downtime: bool = False
    changes_production: bool = True
    approvers: list[str] = field(default_factory=list)
    risks: list[str] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    precheck: tuple[str, str, str, str] | None = None
    advantages: list[str] = field(default_factory=list)
    disadvantages: list[str] = field(default_factory=list)
    alternatives: list[Option] = field(default_factory=list)


def build_fix(analysis: CausalAnalysis, store: EvidenceStore, playbook: Playbook, project: str, fill: Any) -> Fix:
    lead = analysis.leading
    if lead is None or lead.kind == "symptom":
        return _from_playbook(analysis, playbook, fill)
    if lead.condition is not None:
        return _for_condition(lead, analysis, playbook, fill)
    change, effect = lead.change, lead.effect or Effect("config_value_changed")
    assert change is not None
    if change.source == "commit":
        return _for_commit(change, effect, analysis, store, playbook)
    if change.source == "schema":
        return _for_schema(change, effect, store)
    if change.source == "flag":
        return _for_flag(change, effect)
    if change.source == "deployment":
        return _for_deployment(change, effect)
    if effect.kind == "permission_removed" and change.principal:
        return _for_permission(change, effect, project)
    if effect.kind == "credential_changed":
        return _for_credential(change, effect, project)
    if effect.before is not None and effect.after is not None:
        return _for_setting(change, effect)
    return _for_admin_action(change, effect, project)


# ---------------------------------------------------------------------------------------------- commits


def reverse_diff(diff: str, path: str = "") -> str:
    """Turn a unified diff into the diff that undoes it, optionally for one file only."""
    out: list[str] = []
    removed: list[str] = []
    added: list[str] = []
    keep = True

    def flush() -> None:
        out.extend(removed)
        out.extend(added)
        removed.clear()
        added.clear()

    for line in diff.splitlines():
        if line.startswith("--- "):
            flush()
            keep = not path or path in line or "/dev/null" in line
            if keep:
                out.append(line)
        elif not keep:
            continue
        elif line.startswith("+++ "):
            out.append(line)
        elif line.startswith("@@"):
            flush()
            match = re.match(r"@@ -(\S+) \+(\S+) @@(.*)", line)
            out.append(f"@@ -{match.group(2)} +{match.group(1)} @@{match.group(3)}" if match else line)
        elif line.startswith("+"):
            removed.append("-" + line[1:])
        elif line.startswith("-"):
            added.append("+" + line[1:])
        elif not line.startswith(("diff ", "index ")):
            flush()
            out.append(line)
    flush()
    return "\n".join(out)


def _raw_commit(store: EvidenceStore, ref: str, title: str) -> dict[str, Any]:
    for item in store.all_items():
        for raw in item.structured_data.get("commits") or []:
            if str(raw.get("sha") or "").startswith(ref) and str(raw.get("message") or "").startswith(title[:60]):
                return raw
    return {}


def _for_commit(change: ChangeFact, effect: Effect, analysis: CausalAnalysis, store: EvidenceStore, playbook: Playbook) -> Fix:
    diff = str(_raw_commit(store, change.ref, change.title).get("diff") or "")
    others = [e for e in change.effects if e.path != effect.path and e.target != effect.target]
    later = [c for c in analysis.facts.changes if c.source == "commit" and c is not change and change.when and c.when and c.when > change.when and set(c.paths) & set(change.paths)]
    security = bool(_SECURITY_CHANGE_RE.search(change.text))
    partial = bool(diff and others) or security
    patch = reverse_diff(diff, effect.path if partial else "") if diff else ""
    target = effect.path or (change.paths[0] if change.paths else change.component)
    undoing = describe_effect(effect)
    lines = [NOT_EXECUTED]
    if partial:
        lines += [f"# Open a pull request that restores only this part of commit {change.ref}:"]
    else:
        lines += [f"git switch --create revert-{change.ref} && git revert --no-edit {change.ref}", "# Then open a pull request." + (" It would make this change:" if patch else "")]
    if patch:
        lines.append(patch)
    elif partial:
        lines.append(f"# {effect.target}: restore the earlier behaviour in {target}")

    risks, mitigations = [], ["Release through the normal pipeline, to one instance or a small share of traffic first."]
    if others:
        risks.append(f"Commit {change.ref} also {'; '.join(describe_effect(e) for e in others[:3])}. A full revert would undo that too, so only the responsible part is reversed.")
    if later:
        risks.append(f"Later commit(s) {', '.join(c.ref for c in later[:3])} changed the same file, so the revert may conflict.")
        mitigations.append("Resolve conflicts with the authors of the later commits.")
    if security:
        risks.append(f"The commit is described as a security change (\"{change.title}\"). Reversing it could restore a vulnerability.")
        mitigations.append("Have the security team confirm that the restored version is acceptable, or fix forward.")
    if not risks:
        risks.append(f"Reversing the commit also removes whatever it was meant to achieve (\"{change.title or change.ref}\").")
    if effect.before and effect.after:
        impact = f"{effect.target} returns from {_short(effect.after)} to {_short(effect.before)} in {target}."
    else:
        impact = f"{target} returns to its content before commit {change.ref}."
    return Fix(
        strategy="partial_revert" if partial else "revert_commit", action_type="code_patch_proposal",
        title=f"Restore {effect.target or target}" if partial else f"Revert commit {change.ref}",
        description=f"The commit {undoing}. Put that back through a reviewed pull request, then release.", command="\n".join(lines), target=target,
        owner=f"Owner of {change.component or analysis.fault_service}", approvers=["Code owner, through pull request review"], change_impact=impact,
        undo=f"Revert the pull request. This brings back the behaviour that caused the incident, so stop and escalate instead of retrying.",
        undo_command=f"{NOT_EXECUTED}\n# Revert the merged pull request, then redeploy the previous build of {change.component or analysis.fault_service}.",
        risk=RiskLevel.MEDIUM if (security or later or not diff) else RiskLevel.LOW, minutes=25, risks=risks, mitigations=mitigations,
        precheck=(
            "The responsible change is still in place", f"Read {target} on the deployed branch and confirm that it still matches the cited commit.",
            "The file still contains the change, and nobody has already corrected it.", f"git log --oneline -5 -- {target}",
        ),
        advantages=["Returns to a state that was working", "Small and easy to review"], disadvantages=["Undoes the purpose of the original change until it is redone safely"],
        alternatives=[
            Option(
                "Fix forward", _forward_hint(effect, change, playbook), ["Keeps the purpose of the original change"],
                ["New code that has never run in production", "Takes longer to write and test"], RiskLevel.MEDIUM, "Hours",
            )
        ],
        prerequisites=[] if diff else [f"The diff of {change.ref} was not in the retrieved evidence. Read it before approving."],
    )


def _short(value: str) -> str:
    text = " ".join(value.split())
    return f"`{text}`" if len(text) <= 80 else f"`{text[:79]}…`"


def _forward_hint(effect: Effect, change: ChangeFact, playbook: Playbook) -> str:
    kind = effect.kind
    if kind in {"guard_removed", "validation_changed"}:
        return f"Keep the new code and add the missing check back to {effect.target or effect.path}."
    if kind == "dedup_removed":
        return f"Keep the new query and make its keys unique another way, for example with QUALIFY ROW_NUMBER() = 1 in {effect.path or effect.target}."
    if kind.startswith("limit_lowered") and effect.before and effect.after:
        return f"Choose a value for {effect.target} between {effect.after} and {effect.before}, based on measured peak use."
    if kind.startswith("limit_raised") and effect.before and effect.after:
        return f"Keep a value of {effect.target} between {effect.before} and {effect.after}, and add a rate limit so that the dependency is not overloaded."
    if kind == "version_changed":
        return f"Stay on {effect.after or 'the new version'} and update the code to its changed interface."
    if kind in {"endpoint_changed", "resource_moved"}:
        return f"Keep the new address {effect.after or effect.target}, and make it resolvable and reachable first."
    if kind == "schedule_changed":
        return "Keep the new schedule, and start the job when its input arrives instead of at a fixed time."
    if kind == "logging_increased":
        return "Keep detailed logs for a short window only, with sampling and a size limit."
    return f"{playbook.resolve.title}. {playbook.resolve.description}".replace("{fault}", change.component or "the service").replace("{service}", change.component or "the service").replace("{upstream}", "the dependency").replace("{component}", change.component or "the resource")


# ---------------------------------------------------------------------------------------------- data contracts


def _field_definition(store: EvidenceStore, subject: str, name: str) -> dict[str, Any] | None:
    """Find the last recorded definition of a field in the retrieved schema versions."""
    for item in store.all_items():
        for raw in item.structured_data.get("subjects") or []:
            if str(raw.get("subject")) != subject:
                continue
            for version in reversed(raw.get("versions") or []):
                schema = version.get("schema") or version
                fields = (schema.get("fields") if isinstance(schema, dict) else None) or version.get("fields") or []
                for entry in fields if isinstance(fields, list) else [{"name": k, "type": v} for k, v in fields.items()]:
                    if isinstance(entry, dict) and str(entry.get("name")) == name:
                        return {k: entry[k] for k in ("name", "type") if k in entry}
    return None


def _for_schema(change: ChangeFact, effect: Effect, store: EvidenceStore) -> Fix:
    subject, name = change.component, effect.target
    definition = _field_definition(store, subject, name) or {"name": name}
    field_type = definition.get("type")
    if effect.kind == "field_type_changed" and effect.before:
        restored: dict[str, Any] = {"name": name, "type": effect.before}
        title, what = f"Restore the type of {name} to {effect.before}", f"Publish a new version of '{subject}' in which {name} is {effect.before} again."
    elif effect.kind == "field_required":
        restored = {**definition, "default": None}
        title, what = f"Make {name} optional again", f"Publish a new version of '{subject}' in which {name} is optional."
    else:
        optional = field_type if isinstance(field_type, list) and "null" in field_type else ["null", field_type] if field_type else None
        restored = {"name": name, **({"type": optional} if optional else {}), "default": None}
        title, what = f"Restore field {name} in '{subject}'", f"Publish a new version of '{subject}' that carries {name} again" + (f" alongside {effect.after}" if effect.after else "") + ". An optional field keeps consumers of the current version working."
    known = "type" in restored
    consumers = ", ".join(change.consumers[:6])
    command = "\n".join(
        [NOT_EXECUTED, f"# Field to put in the next version of '{subject}':", json.dumps(restored, indent=2)]
        + ([] if known else ["# The field's earlier type is not in the retrieved evidence. Take it from the previous registered version."])
    )
    return Fix(
        strategy="restore_contract", action_type="schema_contract_patch", title=title, description=f"{what} The producer must then fill the field.", command=command, target=subject,
        owner=f"Owner of the '{subject}' contract", approvers=["Data contract owner"] + ([f"Consumers of the contract: {consumers}"] if consumers else ["Each team that reads this contract"]),
        undo="Return the subject to the version that is current now, and keep consumers on tolerant parsing.",
        undo_command=f"{NOT_EXECUTED}\n# Re-register the {change.ref} definition of '{subject}' as the next version. Registry versions are never deleted.",
        change_impact=f"The contract '{subject}' gains a new version. " + (f"It is read by {consumers}." if consumers else "Its consumers are not listed in the evidence."),
        risk=RiskLevel.MEDIUM, minutes=45,
        risks=["Consumers that already moved to the new contract must keep working with the restored field.", "The registry change has no effect until the producer writes the field."],
        mitigations=["Test the proposed version against the registry's compatibility rule before publishing.", "Release the producer to one partition or instance first."],
        prerequisites=["The producing team agrees to fill the restored field."],
        precheck=(
            "The proposed schema is compatible", "Submit it to the registry's compatibility endpoint, which tests a schema without registering it.",
            "The registry reports that the schema is compatible.", f'curl -s -X POST "$SCHEMA_REGISTRY_URL/compatibility/subjects/{subject}/versions/latest" -H "Content-Type: application/vnd.schemaregistry.v1+json" --data @proposed_schema.json',
        ),
        advantages=["Repairs every consumer at once", "Rejected records can be replayed unchanged"], disadvantages=["Needs the producing team to release"],
        alternatives=[
            Option(
                "Change the consumer", f"Update the failing consumer to read {effect.after or 'the new contract'} and to accept both forms during the change.",
                ["Can be released by the consumer's own team"], ["Every other consumer needs the same change", "Old and new records must both be handled"], RiskLevel.MEDIUM, "Hours",
            )
        ],
    )


# ---------------------------------------------------------------------------------------------- access and credentials

_MEMBER_RESOURCES: tuple[tuple[str, str, str], ...] = (
    (r"datasets/([\w-]+)", "google_bigquery_dataset_iam_member", "dataset_id"),
    (r"buckets/([\w.-]+)", "google_storage_bucket_iam_member", "bucket"),
    (r"topics/([\w.-]+)", "google_pubsub_topic_iam_member", "topic"),
    (r"subscriptions/([\w.-]+)", "google_pubsub_subscription_iam_member", "subscription"),
    (r"secrets/([\w-]+)", "google_secret_manager_secret_iam_member", "secret_id"),
)


def _member(principal: str) -> str:
    if ":" in principal:
        return principal
    return f"serviceAccount:{principal}" if principal.endswith("gserviceaccount.com") else f"user:{principal}"


def _for_permission(change: ChangeFact, effect: Effect, project: str) -> Fix:
    role, member = effect.target, _member(change.principal)
    kind, key, value = "google_project_iam_member", "", ""
    for pattern, resource, argument in _MEMBER_RESOURCES:
        match = re.search(pattern, change.component)
        if match:
            kind, key, value = resource, argument, match.group(1)
            break
    slug = re.sub(r"[^a-z0-9]+", "_", f"{change.principal.split('@')[0]}_{role.rsplit('.', 1)[-1]}".lower()).strip("_")
    body = [f'resource "{kind}" "{slug}" {{', f'  project = "{project}"' if project else "  project = var.project_id"]
    body += [f'  {key} = "{value}"'] if key else []
    body += [f'  role    = "{role}"', f'  member  = "{member}"', "}"]
    scope = f"on {value}" if key else f"on project {project}" if project else "on the project"
    broad = re.search(r"roles/(?:owner|editor)$|admin$", role, re.IGNORECASE) is not None
    risks = [f"It restores access that was removed {'by ' + change.actor if change.actor else 'by an administrator'}, possibly on purpose."]
    if not key:
        risks.append(f"The binding covers the whole project. Narrow it to one dataset, bucket or topic if that is all '{change.principal.split('@')[0]}' uses.")
    if broad:
        risks.append(f"{role} is a broad role. Grant a narrower one that contains the denied permission.")
    where = f"projects get-iam-policy {project or '$PROJECT_ID'}"
    return Fix(
        strategy="restore_least_privilege_access", action_type="iam_policy_proposal", title=f"Restore {role} for {change.principal}",
        description=f"Grant {role} to {change.principal} {scope} again, through the infrastructure repository so that the next apply does not remove it.",
        command="\n".join([NOT_EXECUTED, "# Add to the infrastructure repository. Attach the output of `terraform plan` to the pull request.", *body]),
        target=change.component or "IAM policy", owner="Cloud platform team", approvers=["Security or IAM owner", f"Owner of {change.component or 'the affected resource'}"],
        undo="Remove the restored binding through the same repository.", undo_command=f"{NOT_EXECUTED}\n# Revert the pull request that added {kind}.{slug}, and review the plan before it is applied.",
        change_impact=f"{change.principal} can use the permissions in {role} {scope}. No other identity changes, and no restart is needed.",
        risk=RiskLevel.HIGH if broad else RiskLevel.MEDIUM, minutes=15, risks=risks,
        mitigations=["Confirm with whoever removed the access whether it was intended.", "Add an expiry condition to the binding if the removal was part of a clean-up."],
        precheck=(
            "The role is still missing", "Read the current policy and confirm that the binding is absent.", f"{role} is not listed for this identity.",
            f'gcloud {where} --flatten="bindings[].members" --filter="bindings.members:{change.principal}" --format="value(bindings.role)"',
        ),
        advantages=["Takes effect within minutes, without a release", "Returns to access that was working"], disadvantages=["May conflict with the reason for the removal"],
        alternatives=[
            Option(
                "Grant a narrower custom role", "Create a custom role with only the permission named in the error, and grant that.",
                ["Smallest possible access"], ["Other permissions from the old role may turn out to be needed", "One more role to maintain"], RiskLevel.MEDIUM, "Under an hour",
            )
        ],
    )


def _for_credential(change: ChangeFact, effect: Effect, project: str) -> Fix:
    match = re.search(r"secrets/([\w-]+)(?:/versions/(\w+))?", change.component)
    secret, version = (match.group(1), match.group(2)) if match else ("", None)
    name = secret or change.component or effect.target
    flag = f" --project={project}" if project else ""
    disabled = re.search(r"disabl", f"{change.ref} {change.title}", re.IGNORECASE) is not None
    if secret and version and disabled:
        title, description = f"Re-enable version {version} of secret {secret}", f"Version {version} was disabled while still in use. Re-enable it to restore sign-in, then finish the rotation in order."
        command = f"{NOT_EXECUTED}\ngcloud secrets versions enable {version} --secret={secret}{flag}"
        undo_command = f"{NOT_EXECUTED}\ngcloud secrets versions disable {version} --secret={secret}{flag}"
    else:
        title, description = f"Give every consumer a valid version of {name}", f"{change.title or 'The credential changed'}. Point the failing service at a version that is enabled and accepted by the target system, then reload it."
        command = f"{NOT_EXECUTED}\n# Update the reference to {name} in the service's configuration to an enabled version, then redeploy."
        undo_command = f"{NOT_EXECUTED}\n# Return the reference to {name} to its present value and redeploy."
    return Fix(
        strategy="restore_credential", action_type="credential_proposal", title=title, description=description, command=command, target=name,
        owner="Security team", approvers=["Security or secrets owner"], undo="Disable the restored version again.", undo_command=undo_command,
        change_impact=f"Services that use {name} can sign in again. The secret's value is never shown or changed.", risk=RiskLevel.MEDIUM, minutes=15,
        risks=["If the credential was withdrawn because it leaked, restoring it reopens that exposure."],
        mitigations=["Ask the security team why it was withdrawn. If it may have leaked, issue a new one instead.", "Finish the rotation once every consumer uses the new version."],
        precheck=("The state of the credential", "List the versions and their state. This does not show the secret.", "The version in use is disabled, destroyed or expired.", f"gcloud secrets versions list {secret or '$SECRET_NAME'}{flag}"),
        advantages=["Fast, and needs no release"], disadvantages=["Extends the life of a credential that was due to be retired"],
        alternatives=[Option("Complete the rotation", "Create a new version, move every consumer to it, and leave the old one disabled.", ["Leaves no old credential in use"], ["Takes longer, because each consumer must reload"], RiskLevel.LOW, "Under an hour")],
        prerequisites=["Written confirmation that the credential was not withdrawn because of a leak."],
    )


# ---------------------------------------------------------------------------------------------- settings and platform


def _for_setting(change: ChangeFact, effect: Effect) -> Fix:
    where = change.component or change.ref
    raising = effect.kind.startswith("limit_lowered")
    risks = [f"Returning {effect.target} to {effect.before} also undoes the reason it was changed" + (f" by {change.actor}." if change.actor else ".")]
    if effect.kind == "limit_lowered.memory":
        risks.append("The larger limit needs free capacity on the nodes, or new instances will wait to be scheduled.")
    return Fix(
        strategy="restore_setting", action_type="config_patch_proposal", title=f"Restore {effect.target} to {effect.before}",
        description=f"Set {effect.target} on {where} back from {effect.after} to {effect.before}, in the repository that manages it.",
        command=f"{NOT_EXECUTED}\n# {where}\n- {effect.target}: {effect.after}\n+ {effect.target}: {effect.before}", target=where, owner=f"Owner of {where}",
        approvers=["Platform or service owner"], undo=f"Set {effect.target} back to {effect.after}.",
        undo_command=f"{NOT_EXECUTED}\n# {where}\n- {effect.target}: {effect.before}\n+ {effect.target}: {effect.after}",
        change_impact=f"{effect.target} on {where} returns to {effect.before}. Instances may restart to pick it up.", risk=RiskLevel.LOW if raising else RiskLevel.MEDIUM, minutes=15,
        risks=risks, mitigations=["Restart instances one at a time.", "Make the change where the setting is managed, or the next release will overwrite it."],
        precheck=("The setting has not moved", f"Read the current value of {effect.target} on {where}.", f"It is still {effect.after}.", f"# Read-only: show the running configuration of {where} and find {effect.target}"),
        advantages=["Returns to a value that was working"], disadvantages=["The reason for the change still has to be met another way"],
        alternatives=[Option("Choose a new value from measurements", f"Set {effect.target} from the measured peak plus headroom.", ["Meets the reason for the change"], ["Needs usage data"], RiskLevel.MEDIUM, "Hours")],
    )


def _for_flag(change: ChangeFact, effect: Effect) -> Fix:
    state = "off" if effect.kind == "enabled" else "on"
    now = "on" if state == "off" else "off"
    return Fix(
        strategy="restore_flag", action_type="feature_flag_proposal", title=f"Switch flag {change.ref} {state}", description=f"Return the flag to its state before the incident. It was switched {now}.",
        command=f"{NOT_EXECUTED}\n# {change.component or 'feature flags'}\n- {change.ref}: {now}\n+ {change.ref}: {state}", target=change.ref, owner=f"Owner of flag {change.ref}",
        approvers=["Flag owner"], undo=f"Switch the flag {now} again.", undo_command=f"{NOT_EXECUTED}\n- {change.ref}: {state}\n+ {change.ref}: {now}",
        change_impact=f"Behaviour controlled by {change.ref} returns to what it was. No release is needed.", minutes=5,
        risks=[f"Users who already used the behaviour behind {change.ref} will see it change back."], mitigations=["Change a small share of traffic first if the flag supports it."],
        precheck=("The flag has not moved", f"Read the current state of {change.ref}.", f"It is still {now}.", f"# Read-only: show flag {change.ref} in the flag service"),
        advantages=["Fastest option, with no release"], disadvantages=["The feature stays unavailable until it is corrected"],
        alternatives=[Option("Correct the code behind the flag", "Fix the failing path and release it, then restore the flag.", ["Keeps the feature"], ["Takes longer"], RiskLevel.MEDIUM, "Hours")],
    )


def _for_deployment(change: ChangeFact, effect: Effect) -> Fix:
    name, previous = change.component or effect.target, effect.before
    return Fix(
        strategy="roll_back_release", action_type="deployment_rollback_proposal", title=f"Return {name} to {previous or 'its previous release'}",
        description=f"Release {effect.after} of {name} preceded the failure. Send traffic back to {previous or 'the last release that passed its health checks'}.",
        command=f"{NOT_EXECUTED}\n# {name}\n- version: {effect.after}\n+ version: {previous}" if previous else f"{NOT_EXECUTED}\n# Redeploy the release of {name} that ran before {effect.after}. Its version is not in the retrieved evidence.",
        target=name, owner=f"Owner of {name}", approvers=["Service owner"], undo=f"Send traffic to {effect.after} again.", undo_command=f"{NOT_EXECUTED}\n# {name}\n+ version: {effect.after}",
        change_impact=f"{name} runs {previous or 'its previous release'} again. Connections are drained during the switch.", risk=RiskLevel.MEDIUM, minutes=15,
        risks=["Data or schema changes made by the newer release may not be readable by the older one."], mitigations=["Check for migrations in the newer release first.", "Move a small share of traffic before the rest."],
        precheck=("The release is still live", f"Read the version of {name} that is serving traffic.", f"It is still {effect.after}.", f"# Read-only: list the revisions of {name} and their traffic share"),
        advantages=["Restores the whole service to a working state"], disadvantages=["Withdraws everything else in the release"],
        alternatives=[Option("Fix forward", "Correct the defect and release a new version.", ["Keeps the rest of the release"], ["Takes longer"], RiskLevel.MEDIUM, "Hours")],
        prerequisites=[] if previous else [f"The version of {name} that ran before {effect.after}."],
    )


def _for_admin_action(change: ChangeFact, effect: Effect, project: str) -> Fix:
    """An audited action whose earlier value was not recorded. The proposal says what to recover, not a made-up value."""
    where = change.component or change.ref
    network = effect.kind == "network_rule_changed"
    deleted = effect.kind == "resource_deleted"
    flag = f" --project={project}" if project else ""
    noun = "rule" if network else "resource" if deleted else "setting"
    rule = re.search(r"firewalls?/([\w-]+)", where)
    read = f"gcloud compute firewall-rules describe {rule.group(1)}{flag}" if rule else f"gcloud logging read 'protoPayload.resourceName:\"{where}\"'{flag} --limit=5 --format=json"
    title = f"Restore {where}" if deleted else f"Return {where} to its earlier {'rule' if network else 'configuration'}"
    return Fix(
        strategy="restore_network_rule" if network else "restore_resource" if deleted else "reverse_admin_action",
        action_type="network_policy_proposal" if network else "infrastructure_proposal", title=title,
        description=f"{change.title or change.ref}. The audit log records the action but not the earlier value, so take it from the infrastructure repository or the full audit entry.",
        command=f"{NOT_EXECUTED}\n# 1. Read the current state and the audit entry (read-only):\n{read}\n# 2. Restore the earlier definition of {where} in the infrastructure repository and attach the plan.",
        target=where, owner="Network team" if network else "Cloud platform team", approvers=["Network and security owner"] if network else ["Platform owner"],
        undo=f"Reapply the present definition of {where}.", undo_command=f"{NOT_EXECUTED}\n# Revert the pull request that restored {where}.",
        change_impact=f"{where} returns to its earlier definition. Other workloads that use it are affected too.", risk=RiskLevel.HIGH if network else RiskLevel.MEDIUM, minutes=30,
        risks=[f"The earlier {noun} may have been changed on purpose" + (f" by {change.actor}." if change.actor else ".")] + (["A rule that is too wide would expose the target to other sources."] if network else []) + (["Data written since the deletion may not match the restored copy."] if deleted else []),
        mitigations=["Confirm the purpose of the change with whoever made it."] + (["Allow only the failing service's address range and port."] if network else []),
        precheck=(f"The {noun} is still changed", f"Read the current definition of {where}.", "It matches the audited change, and nobody has already corrected it.", read),
        advantages=["Returns to a definition that was working"], disadvantages=["The earlier value must first be recovered"],
        prerequisites=[f"The definition of {where} from before the change."],
    )


# ---------------------------------------------------------------------------------------------- no change to reverse


def _for_condition(lead: Candidate, analysis: CausalAnalysis, playbook: Playbook, fill: Any) -> Fix:
    condition = lead.condition
    assert condition is not None
    fix = _from_playbook(analysis, playbook, fill)
    fix.target = condition.component
    if condition.kind == "platform_degraded":
        fix.strategy, fix.changes_production, fix.risk = "wait_for_provider", False, RiskLevel.LOW
        fix.owner, fix.approvers = "On-call engineer", ["Incident commander"]
        fix.command = f"{NOT_EXECUTED}\n# No change to '{analysis.service}' repairs {condition.component}.\n# Open a provider support case that cites: {condition.detail}"
        fix.change_impact, fix.minutes = f"None. '{analysis.service}' stays as it is until {condition.component} recovers.", 10
        fix.undo, fix.undo_command = "Nothing to undo, because nothing is changed.", "# No change is proposed."
        fix.risks = ["Recovery time depends on the provider.", "Queued work may arrive in a burst when the service returns."]
    elif condition.kind == "certificate_expired":
        fix.strategy, fix.risk, fix.minutes = "renew_certificate", RiskLevel.MEDIUM, 30
        fix.owner, fix.approvers = "Security or platform team", ["Certificate owner"]
        fix.command = f"{NOT_EXECUTED}\n# Issue a certificate for {condition.component} from the approved authority, install it on the endpoint and reload the listener."
        fix.precheck = ("The certificate has expired", f"Read the certificate served by {condition.component}.", "Its notAfter date is in the past.", f"echo | openssl s_client -connect {condition.component}:443 -servername {condition.component} 2>&1 | openssl x509 -noout -dates")
        fix.change_impact = f"{condition.component} presents a new certificate. Existing connections are not affected."
        fix.undo, fix.undo_command = "Reinstall the previous certificate files. They have expired, so clients would fail again.", f"{NOT_EXECUTED}\n# Restore the previous listener configuration of {condition.component}."
        fix.risks = ["Clients that pin the old certificate, or lack the new issuer, will still refuse to connect."]
    elif condition.kind == "quota_exhausted":
        fix.strategy, fix.owner, fix.approvers = "raise_quota", "Cloud platform team", ["Platform owner", "Budget owner"]
        fix.command = f"{NOT_EXECUTED}\n# Request an increase for {condition.component}. Evidence for the request: {condition.detail}"
        fix.precheck = ("The quota is still used up", f"Read usage of {condition.component} against its limit.", "Usage is at the limit.", f"# Read-only: open the Quotas page and filter by {condition.component}")
        fix.change_impact = f"The limit for {condition.component} rises. Workloads are not restarted."
        fix.undo, fix.undo_command = "Return the quota to its present limit.", f"{NOT_EXECUTED}\n# Request the present limit for {condition.component} again."
        fix.risks = ["A higher quota allows higher spend.", "The increase may need the provider's approval."]
    return fix


def _from_playbook(analysis: CausalAnalysis, playbook: Playbook, fill: Any) -> Fix:
    owner = fill("{fault}")
    return Fix(
        strategy=f"playbook_{playbook.mechanism_id or 'default'}", action_type="operational_proposal", title=fill(playbook.resolve.title), description=fill(playbook.resolve.description),
        command=f"{NOT_EXECUTED}\n# No responsible change was found, so there is nothing to revert. Work for the owner of {owner}:\n# {fill(playbook.resolve.description)}",
        target=owner, owner=f"Owner of {owner}", approvers=["Service owner"], undo=f"Return {owner} to its present configuration.",
        undo_command=f"{NOT_EXECUTED}\n# Redeploy the present release and configuration of {owner}.", change_impact=f"Limited to '{owner}'.", risk=RiskLevel.MEDIUM, minutes=60,
        risks=["What triggered the failure is not known, so it may return after the fix."], mitigations=["Keep the evidence listed as missing, and review this diagnosis once it is available."],
        advantages=["Addresses the fault that was observed"], disadvantages=["Does not remove an unknown trigger"],
    )
