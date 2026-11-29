"""Independent Validator tests using only in-memory objects; no target or network."""

from __future__ import annotations

from evidence.hashing import build_integrity

from contracts.evidence import Evidence
from contracts.fakes import InMemoryObjectStore
from contracts.interfaces import Validator
from tests.fixtures.samples import sample_evidence, sample_hypothesis
from verification import DeterministicEvidenceValidator

REQUEST_BYTES = b"GET /api/orders/ord_001 HTTP/1.1"
RESPONSE_BYTES = b'{"order_id":"ord_001","owner":"user_a"}'


def _validator(store: InMemoryObjectStore) -> DeterministicEvidenceValidator:
    return DeterministicEvidenceValidator(store)


def _key(ref: str) -> str:
    return ref.removeprefix("object://")


def _evidence(**updates: object) -> Evidence:
    evidence = sample_evidence()
    integrity = build_integrity(REQUEST_BYTES, RESPONSE_BYTES)
    return evidence.model_copy(update={"integrity": integrity, **updates})


async def _with_valid_objects(
    store: InMemoryObjectStore, evidence: Evidence
) -> InMemoryObjectStore:
    await store.put(_key(evidence.artifacts.request_ref), REQUEST_BYTES, "application/http")
    if evidence.artifacts.response_ref is not None:
        await store.put(_key(evidence.artifacts.response_ref), RESPONSE_BYTES, "application/http")
    return store


async def test_validator_satisfies_protocol_and_caps_verdict_at_probable() -> None:
    store = InMemoryObjectStore()
    evidence = _evidence()
    hypothesis = sample_hypothesis()
    validator = _validator(store)
    await _with_valid_objects(store, evidence)

    assert isinstance(validator, Validator)
    assert validator.validator_id == "deterministic-evidence@0.1.0"

    result = await validator.validate(hypothesis, (evidence,))

    assert result.verdict.value == "PROBABLE"
    assert result.evidence_refs == [evidence.evidence_id]


async def test_tampered_object_bytes_are_inconclusive() -> None:
    store = InMemoryObjectStore()
    evidence = _evidence()
    await _with_valid_objects(store, evidence)
    await store.put(_key(evidence.artifacts.response_ref or ""), b"tampered", "application/http")

    result = await _validator(store).validate(sample_hypothesis(), (evidence,))

    assert result.evidence_refs == []
    assert result.checks[f"{evidence.evidence_id}.integrity"] is False
    assert result.verdict.value == "INCONCLUSIVE"


async def test_missing_declared_evidence_is_inconclusive() -> None:
    store = InMemoryObjectStore()
    evidence = _evidence()
    await _with_valid_objects(store, evidence)
    hypothesis = sample_hypothesis().model_copy(update={"evidence_refs": ["ev_missing"]})

    result = await _validator(store).validate(hypothesis, (evidence,))

    assert result.checks["declared_evidence_present"] is False
    assert result.evidence_refs == []
    assert result.verdict.value == "INCONCLUSIVE"


async def test_agent_confirmed_claim_cannot_self_confirm() -> None:
    store = InMemoryObjectStore()
    evidence = _evidence()
    await _with_valid_objects(store, evidence)
    hypothesis = sample_hypothesis().model_copy(update={"status": "CONFIRMED"})

    result = await _validator(store).validate(hypothesis, (evidence,))

    assert result.checks["agent_claim_ignored"] is True
    assert result.checks["independent_control_present"] is False
    assert result.verdict.value == "PROBABLE"


async def test_missing_artifact_is_inconclusive() -> None:
    store = InMemoryObjectStore()
    evidence = _evidence()
    await store.put(_key(evidence.artifacts.request_ref), REQUEST_BYTES, "application/http")

    result = await _validator(store).validate(sample_hypothesis(), (evidence,))

    assert result.checks[f"{evidence.evidence_id}.artifacts_available"] is False
    assert result.verdict.value == "INCONCLUSIVE"


async def test_wrong_scope_evidence_is_inconclusive() -> None:
    store = InMemoryObjectStore()
    evidence = _evidence(assessment_id="asmt_other")
    await _with_valid_objects(store, evidence)

    result = await _validator(store).validate(sample_hypothesis(), (evidence,))

    assert result.checks[f"{evidence.evidence_id}.assessment_scope"] is False
    assert result.evidence_refs == []
    assert result.verdict.value == "INCONCLUSIVE"
