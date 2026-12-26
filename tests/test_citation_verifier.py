"""Unit tests for Mandatory Evidence Citation Verification."""

from src.agent.diagnoser import EvidenceCitationVerifier
from src.schemas.evidence import EvidenceItem, EvidenceStore


def _make_store_with_ev001() -> EvidenceStore:
    store = EvidenceStore()
    ev_id = store.next_evidence_id()
    store.add(
        EvidenceItem(
            evidence_id=ev_id,
            tool_name="logs_tool",
            source_system="cloud_logging_sandbox",
            artifact_type="service_logs",
            summary="Log showing KeyError",
            content="KeyError('package_weight_kg')",
            wrapped_for_llm="<<<UNTRUSTED_EVIDENCE_DATA>>>KeyError<<<END_UNTRUSTED_EVIDENCE_DATA>>>",
            content_sha256=EvidenceStore.compute_sha256("KeyError('package_weight_kg')"),
        )
    )
    return store


def test_citation_verifier_passes_valid_citations():
    store = _make_store_with_ev001()
    payload = {
        "is_true_incident": True,
        "confidence_score": 0.90,
        "confidence_rationale": "Grounded in logs.",
        "root_cause_evidence_ids": ["EV-001"],
        "causal_chain": [
            {
                "step_order": 1,
                "stage_label": "TRIGGER",
                "component": "ingestor",
                "description": "Field missing",
                "evidence_ids": ["EV-001"],
            }
        ],
        "incident_timeline": [
            {
                "timestamp": "2026-12-16T08:11:02Z",
                "source": "logs",
                "event_type": "ERROR",
                "summary": "KeyError observed",
                "evidence_ids": ["EV-001"],
            }
        ],
        "alternative_hypotheses": [],
        "unverified_claims": [],
    }
    cleaned, report = EvidenceCitationVerifier.verify_and_sanitize(payload, store)
    assert report.all_claims_cited is True
    assert report.invalid_citations_removed == []
    assert report.valid_citations == 3
    assert cleaned["confidence_score"] == 0.90


def test_citation_verifier_strips_hallucinated_ids_and_penalizes_confidence():
    store = _make_store_with_ev001()
    payload = {
        "is_true_incident": True,
        "confidence_score": 0.92,
        "confidence_rationale": "Model claimed high confidence.",
        "root_cause_evidence_ids": ["EV-001", "EV-999"],
        "causal_chain": [
            {
                "step_order": 1,
                "stage_label": "TRIGGER",
                "component": "phantom",
                "description": "Hallucinated commit caused crash",
                "evidence_ids": ["EV-777"],
            },
            {
                "step_order": 2,
                "stage_label": "SYMPTOM",
                "component": "ingestor",
                "description": "Verified log error",
                "evidence_ids": ["EV-001"],
            },
        ],
        "incident_timeline": [
            {
                "timestamp": "2026-12-16T08:11:02Z",
                "source": "phantom",
                "event_type": "ERROR",
                "summary": "Hallucinated event",
                "evidence_ids": ["EV-888"],
            }
        ],
        "alternative_hypotheses": [],
        "unverified_claims": [],
    }
    cleaned, report = EvidenceCitationVerifier.verify_and_sanitize(payload, store)

    assert sorted(report.invalid_citations_removed) == ["EV-777", "EV-888", "EV-999"]
    assert report.all_claims_cited is False
    assert cleaned["root_cause_evidence_ids"] == ["EV-001"]
    # Hallucinated causal link and timeline event are dropped
    assert len(cleaned["causal_chain"]) == 1
    assert cleaned["causal_chain"][0]["component"] == "ingestor"
    assert len(cleaned["incident_timeline"]) == 0
    # Confidence penalized and security events logged
    assert cleaned["confidence_score"] < 0.92
    assert any(
        ev.event_type == "INVALID_CITATION_BLOCKED" for ev in store.security_events()
    )


def test_a_retrieved_id_inside_the_sentence_is_a_citation_and_an_invented_one_is_not():
    store = _make_store_with_ev001()
    claim = {"primary_root_cause": "Field package_weight_kg is missing (EV-001), see also EV-099.", "root_cause_evidence_ids": ["EV-001"]}
    _, _, _, unsupported = EvidenceCitationVerifier.verify_claims(claim, store, own_names=set())
    assert unsupported == ["ev-099"]
