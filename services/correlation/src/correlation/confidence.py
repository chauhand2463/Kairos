"""Deterministic finding-confidence scoring (blueprint 11.3).

``C = 100 x (0.35E + 0.30R + 0.20D + 0.15S)`` with E evidence quality,
R reproducibility, D differential strength and S scope certainty, plus hard
gates: missing mandatory evidence caps the status at Suspected, and a missing
negative control or failed repeat caps it at Probable regardless of score.

The engine never upgrades a finding by itself. Callers derive the inputs from
what the platform actually stored — integrity-verified evidence references and
the differential validator's verdict — and the score follows mechanically.
Reports show status, score and the individual checks, never a bare number.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from contracts.assessment import EngagementRules
from contracts.enums import ConfidenceStatus

WEIGHT_EVIDENCE = 0.35
WEIGHT_REPRODUCIBLE = 0.30
WEIGHT_DIFFERENTIAL = 0.20
WEIGHT_SCOPE = 0.15


@dataclass(frozen=True, slots=True)
class ConfidenceCheck:
    """One passed/failed component of the confidence assessment."""

    name: str
    passed: bool
    detail: str


@dataclass(frozen=True, slots=True)
class ConfidenceInputs:
    """What the platform actually recorded for one candidate finding."""

    evidence_refs: int = 0
    evidence_verified: bool = False
    reproducible: bool = False
    differential_proven: bool = False
    scope_certainty: float = 1.0


@dataclass(frozen=True, slots=True)
class ConfidenceAssessment:
    status: ConfidenceStatus
    score: float
    checks: tuple[ConfidenceCheck, ...]


def scope_certainty(rules: EngagementRules, url: str) -> float:
    """1.0 for an explicit authorized origin, 0.5 for wildcard-only coverage."""

    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}"
    for candidate in rules.target.origins:
        if "*" not in candidate and candidate.rstrip("/") == origin.rstrip("/"):
            return 1.0
    if rules.allow_wildcard_origins and any(
        "*" in candidate and _wildcard_covers(candidate, parts.hostname or "")
        for candidate in rules.target.origins
    ):
        return 0.5
    return 0.0


def _wildcard_covers(pattern: str, hostname: str) -> bool:
    if not hostname:
        return False
    host = urlsplit(pattern).hostname or ""
    if "*" not in host:
        return False
    prefix, _, suffix = host.partition("*")
    lowered = hostname.lower()
    return lowered.startswith(prefix.lower()) and lowered.endswith(suffix.lower())


def assess_confidence(inputs: ConfidenceInputs) -> ConfidenceAssessment:
    """Score one candidate deterministically and apply the hard gates."""

    evidence_quality = 0.0
    if inputs.evidence_refs > 0 and inputs.evidence_verified:
        evidence_quality = 1.0
    elif inputs.evidence_refs > 0:
        evidence_quality = 0.5
    reproducibility = 1.0 if inputs.reproducible else (0.5 if inputs.evidence_refs > 0 else 0.0)
    differential = 1.0 if inputs.differential_proven else 0.0
    scope = min(1.0, max(0.0, inputs.scope_certainty))

    score = round(
        100.0
        * (
            WEIGHT_EVIDENCE * evidence_quality
            + WEIGHT_REPRODUCIBLE * reproducibility
            + WEIGHT_DIFFERENTIAL * differential
            + WEIGHT_SCOPE * scope
        ),
        1,
    )

    checks = (
        ConfidenceCheck(
            name="mandatory_evidence",
            passed=inputs.evidence_refs > 0 and inputs.evidence_verified,
            detail=(
                f"{inputs.evidence_refs} evidence reference(s), "
                f"integrity {'verified' if inputs.evidence_verified else 'not verified'}"
            ),
        ),
        ConfidenceCheck(
            name="negative_control",
            passed=inputs.differential_proven,
            detail=(
                "paired control proves the signal"
                if inputs.differential_proven
                else "no differential control recorded"
            ),
        ),
        ConfidenceCheck(
            name="reproducible",
            passed=inputs.reproducible,
            detail="repeatable exchange recorded" if inputs.reproducible else "single exchange",
        ),
        ConfidenceCheck(
            name="scope_certainty",
            passed=scope >= 1.0,
            detail=f"scope certainty {scope:.2f}",
        ),
    )

    # Hard gates: a cap regardless of the arithmetic score.
    if inputs.evidence_refs == 0 or not inputs.evidence_verified:
        status = ConfidenceStatus.SUSPECTED
    elif not inputs.differential_proven or not inputs.reproducible:
        status = ConfidenceStatus.PROBABLE
    else:
        status = ConfidenceStatus.CONFIRMED
    return ConfidenceAssessment(status=status, score=score, checks=checks)
