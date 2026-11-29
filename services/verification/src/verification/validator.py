"""Independent, deterministic evidence validation.

This module performs no target I/O. It re-hashes bytes from the ObjectStore and
checks scope consistency before changing a confidence status. An agent's own
claim is never treated as verification, and ``CONFIRMED`` stays unreachable
until an independent differential control exists.
"""

from __future__ import annotations

from evidence.hashing import verify_integrity

from contracts.enums import ConfidenceStatus, EvidenceType
from contracts.evidence import Evidence
from contracts.finding import Hypothesis, ValidationResult
from contracts.interfaces import ObjectStore

DEFAULT_VALIDATOR_ID = "deterministic-evidence@0.1.0"


class DeterministicEvidenceValidator:
    """Validate evidence integrity and scope without trusting an agent claim."""

    SUPPORTED_TYPES = frozenset({EvidenceType.HTTP_EXCHANGE})

    def __init__(self, objects: ObjectStore, *, validator_id: str = DEFAULT_VALIDATOR_ID) -> None:
        self._objects = objects
        self._validator_id = validator_id

    @property
    def validator_id(self) -> str:
        return self._validator_id

    async def validate(
        self, hypothesis: Hypothesis, evidence: tuple[Evidence, ...]
    ) -> ValidationResult:
        """Return a capped verdict derived only from reproducible evidence."""

        checks: dict[str, bool] = {}
        reasons: list[str] = []
        markers: list[str] = []
        by_id = {item.evidence_id: item for item in evidence}
        declared = [ref for ref in hypothesis.evidence_refs if ref in by_id]

        checks["declared_evidence_present"] = bool(hypothesis.evidence_refs) and len(
            declared
        ) == len(hypothesis.evidence_refs)
        if not checks["declared_evidence_present"]:
            reasons.append("declared evidence was not supplied for validation")
        checks["agent_claim_ignored"] = True
        checks["independent_control_present"] = False

        verified: list[Evidence] = []
        for item in evidence:
            prefix = item.evidence_id
            scope_ok = item.assessment_id == hypothesis.assessment_id
            task_ok = item.task_id == hypothesis.task_id
            type_ok = item.type in self.SUPPORTED_TYPES
            checks[f"{prefix}.assessment_scope"] = scope_ok
            checks[f"{prefix}.task_scope"] = task_ok
            checks[f"{prefix}.supported_type"] = type_ok

            request_key = _object_key(item.artifacts.request_ref)
            response_key = (
                None
                if item.artifacts.response_ref is None
                else _object_key(item.artifacts.response_ref)
            )
            request_present = await self._objects.exists(request_key)
            response_present = response_key is None or await self._objects.exists(response_key)
            artifacts_ok = request_present and response_present
            checks[f"{prefix}.artifacts_available"] = artifacts_ok

            integrity_ok = False
            if artifacts_ok and request_present:
                request_bytes = await self._objects.get(request_key)
                response_bytes = (
                    None if response_key is None else await self._objects.get(response_key)
                )
                integrity_ok = verify_integrity(item.integrity, request_bytes, response_bytes)
            checks[f"{prefix}.integrity"] = integrity_ok

            item_ok = all((scope_ok, task_ok, type_ok, artifacts_ok, integrity_ok))
            if item_ok:
                verified.append(item)
                markers.extend(
                    [
                        f"integrity:{prefix}",
                        f"assessment:{prefix}",
                        f"task:{prefix}",
                    ]
                )
            else:
                reasons.append(f"{prefix}: reproducible evidence checks failed")

        declared_and_verified = [item for item in verified if item.evidence_id in declared]
        required_checks_ok = all(
            value for key, value in checks.items() if key != "independent_control_present"
        )
        if not required_checks_ok or not declared_and_verified:
            verdict = ConfidenceStatus.INCONCLUSIVE
            if not reasons:
                reasons.append("no reproducible declared evidence supports the candidate")
        elif checks["independent_control_present"]:
            verdict = ConfidenceStatus.CONFIRMED
        else:
            verdict = ConfidenceStatus.PROBABLE
            reasons.append("evidence integrity verified; independent differential control pending")

        return ValidationResult(
            candidate_id=hypothesis.hypothesis_id,
            validator=self._validator_id,
            checks=checks,
            markers_matched=markers,
            evidence_refs=[item.evidence_id for item in declared_and_verified],
            verdict=verdict,
            reasons=reasons,
        )


def _object_key(ref: str) -> str:
    prefix = "object://"
    if not ref.startswith(prefix):
        raise ValueError(f"not an object reference: {ref!r}")
    return ref[len(prefix) :]
