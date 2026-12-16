"""Enumerations and extensible taxonomy normalizers for the Incident Intelligence Framework."""

from __future__ import annotations

import re
from enum import Enum
from typing import Annotated

from pydantic import BeforeValidator


class AccessMode(str, Enum):
    """Strictly read-only access mode enforced on all connectors."""

    READ_ONLY = "READ_ONLY"


class FailureDomain(str, Enum):
    """Canonical 10-class incident failure taxonomy (extensible to unseen custom domains)."""

    DATA_PIPELINE_FAILURE = "data_pipeline_failure"
    SCHEMA_DATA_CONTRACT = "schema_or_data_contract_change"
    SQL_TRANSFORMATION_ERROR = "sql_or_transformation_error"
    GCP_SERVICE_DEGRADATION = "gcp_service_degradation_or_misconfiguration"
    AUTH_IAM_CONNECTIVITY = "auth_iam_and_connectivity_failure"
    INFRA_CONFIG_DRIFT = "infrastructure_or_config_drift"
    API_RATE_LIMIT_UPSTREAM = "api_failure_rate_limit_or_upstream"
    DATA_QUALITY_SOURCE = "data_quality_or_unexpected_source_data"
    APP_FRAMEWORK_DEFECT = "framework_or_application_code_defect"
    FALSE_ALARM_TRANSIENT = "false_alarm_or_transient_noise"
    UNKNOWN = "unknown_insufficient_evidence"


def normalize_failure_domain(value: str | FailureDomain) -> str:
    """Accept canonical FailureDomain values OR any novel custom failure class slug.

    Ensures hidden/unseen failure classes outside the 10 canonical domains are
    supported cleanly without Pydantic validation errors.
    """
    if isinstance(value, FailureDomain):
        return value.value
    raw = str(value or "").strip()
    if not raw:
        return FailureDomain.UNKNOWN.value
    slug = re.sub(r"[^a-z0-9]+", "_", raw.lower()).strip("_")
    for member in FailureDomain:
        if slug == member.value or slug == member.name.lower():
            return member.value
    return slug or FailureDomain.UNKNOWN.value


def is_canonical_domain(domain: str) -> bool:
    return any(domain == m.value for m in FailureDomain)


ExtensibleFailureDomain = Annotated[str, BeforeValidator(normalize_failure_domain)]


class Severity(str, Enum):
    """Incident severity levels aligned with SRE/IR standards."""

    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"
    NONE = "NONE"


class SignalClassification(str, Enum):
    """Stage 1 classification of an incoming abnormal signal."""

    TRUE_INCIDENT = "TRUE_INCIDENT"
    FALSE_ALARM = "FALSE_ALARM"
    INDETERMINATE = "INDETERMINATE"


class HypothesisStatus(str, Enum):
    """Lifecycle status of an investigation hypothesis."""

    PROPOSED = "PROPOSED"
    INVESTIGATING = "INVESTIGATING"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    INCONCLUSIVE = "INCONCLUSIVE"


class EpistemicStatus(str, Enum):
    """Epistemic humility classification for diagnosis confidence."""

    HIGH_CONFIDENCE = "HIGH_CONFIDENCE"
    MODERATE_CONFIDENCE = "MODERATE_CONFIDENCE"
    LOW_CONFIDENCE_NEEDS_DATA = "LOW_CONFIDENCE_NEEDS_DATA"
    CONFLICTING_EVIDENCE = "CONFLICTING_EVIDENCE"
    FALSE_ALARM_VERIFIED = "FALSE_ALARM_VERIFIED"


class ApprovalStatus(str, Enum):
    """Mandatory human approval gate states."""

    PENDING_HUMAN_APPROVAL = "PENDING_HUMAN_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    SENT_BACK = "SENT_BACK"


class HumanDecisionAction(str, Enum):
    """Supported human review actions at the approval gate."""

    APPROVE = "APPROVE"
    REJECT = "REJECT"
    SEND_BACK = "SEND_BACK"


class RiskLevel(str, Enum):
    """Remediation and blast-radius risk rating."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
