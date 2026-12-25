"""The human approval gate.

A decision is recorded. It is never carried out: this codebase has no component that could apply a change. The gate
makes sure that the decision is about the content that was reviewed, is made once, and is made by someone allowed to.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from src.schemas.approval import ApprovalPackage, HumanDecisionRecord
from src.schemas.enums import ApprovalStatus, HumanDecisionAction, RiskLevel, Severity
from src.security.redactor import SecretPIIRedactor
from src.service.digest import package_digest
from src.service.store import AuditLog, StateStore

ROLES = ("viewer", "operator", "approver", "admin")
_STATUS = {
    HumanDecisionAction.APPROVE: ApprovalStatus.APPROVED,
    HumanDecisionAction.REJECT: ApprovalStatus.REJECTED,
    HumanDecisionAction.SEND_BACK: ApprovalStatus.SENT_BACK,
}


@dataclass(frozen=True)
class Identity:
    name: str
    role: str
    authentication: str = "unauthenticated_local"

    def may(self, role: str) -> bool:
        return ROLES.index(self.role) >= ROLES.index(role)


class GateError(Exception):
    """A decision was refused. `status` is the matching HTTP status."""

    status = 409


class PackageTampered(GateError):
    pass


class AlreadyDecided(GateError):
    pass


class NotPermitted(GateError):
    status = 403


class CommentsRequired(GateError):
    status = 422


def needs_second_person(package: ApprovalPackage) -> bool:
    """P1 incidents and high-risk plans need an approver other than the person who asked for the change."""
    risky = package.remediation is not None and package.remediation.risk_assessment.overall_risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}
    return risky or package.diagnosis.severity == Severity.P1


class ApprovalGate:
    def __init__(self, store: StateStore, redactor: SecretPIIRedactor | None = None) -> None:
        self.store = store
        self.audit = AuditLog(store)
        self.redactor = redactor or SecretPIIRedactor()

    def decide(
        self, package_path: str | Path, *, decision: HumanDecisionAction, identity: Identity, comments: str = "", reviewed_digest: str | None = None
    ) -> ApprovalPackage:
        """Record one decision, or refuse it and record why."""
        path = Path(package_path)
        if not path.exists():
            raise FileNotFoundError(f"Approval package not found: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        package = ApprovalPackage.model_validate(data)
        comments = self.redactor.redact_text(comments.strip()).redacted_text[:4000]
        try:
            self._check(package, data, decision, identity, comments, reviewed_digest)
            return self._record(path, package, decision, identity, comments)
        except GateError as exc:
            self.audit.append(identity.name, "decision.refused", package.package_id, {"decision": decision.value, "reason": str(exc), "role": identity.role})
            raise

    def _check(self, package: ApprovalPackage, data: dict, decision: HumanDecisionAction, identity: Identity, comments: str, reviewed: str | None) -> None:
        if not identity.may("approver"):
            raise NotPermitted(f"The role '{identity.role}' cannot decide on a package. The approver role is needed.")
        actual = package_digest(data)
        if not package.content_digest:
            raise PackageTampered("The package has no content digest. Generate it again before deciding.")
        registered = self.store.package(package.package_id)
        if actual != package.content_digest or (registered is not None and registered["digest"] != actual):
            raise PackageTampered("The package content changed after it was generated, so no decision can be recorded on it.")
        if registered is None and identity.authentication == "api_key":
            raise PackageTampered("This platform did not create the package, so it cannot be decided here.")
        if reviewed and reviewed != actual:
            raise PackageTampered("You reviewed a different version of this package. Reload it and review it again.")
        if package.status != ApprovalStatus.PENDING_HUMAN_APPROVAL:
            raise AlreadyDecided(f"This revision was already decided ({package.status.value}). New information needs a new revision.")
        if decision == HumanDecisionAction.SEND_BACK and not comments:
            raise CommentsRequired("Say what needs another look when sending a package back.")
        if decision == HumanDecisionAction.APPROVE and needs_second_person(package) and package.requested_by and package.requested_by.casefold() == identity.name.casefold():
            raise NotPermitted("A P1 or high-risk change cannot be approved by the person who asked for it.")

    def _record(self, path: Path, package: ApprovalPackage, decision: HumanDecisionAction, identity: Identity, comments: str) -> ApprovalPackage:
        from src.agent.packager import refresh_artifacts

        record = HumanDecisionRecord(
            decision=decision, reviewer=identity.name, comments=comments, reviewer_role=identity.role, authentication=identity.authentication, package_digest=package.content_digest,
        )
        with self.store.write() as db:
            if db.execute("SELECT 1 FROM decisions WHERE package_id=?", (package.package_id,)).fetchone():
                raise AlreadyDecided("This revision was already decided. New information needs a new revision.")
            db.execute(
                "INSERT INTO decisions VALUES (?,?,?,?,?,?,?)",
                (package.package_id, decision.value, identity.name, identity.role, identity.authentication, package.content_digest, record.timestamp),
            )
            status = _STATUS[decision]
            db.execute("UPDATE packages SET status=? WHERE package_id=?", (status.value, package.package_id))
            self.audit.append(
                identity.name, f"decision.{decision.value.lower()}", package.package_id,
                {"digest": package.content_digest, "role": identity.role, "authentication": identity.authentication, "comments": comments, "execution_performed": False},
            )
            package.human_decision = record
            package.decision_history.append(record)
            package.status = status
            refresh_artifacts(path.parent, package)  # A failed write undoes the whole transaction.
        return package
