"""Root-cause correlation and duplicate grouping (blueprint phase 12).

Findings merge only when their full root-cause signature matches: endpoint
key, parameter or object, vulnerability class, root-cause hypothesis, evidence
pattern and functionality. Merging on category alone is never allowed — two
reflected-XSS findings on different endpoints are different problems. Merged
duplicates stay linked evidence; nothing is deleted.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from evidence.hashing import canonical_json_bytes, sha256_hex

from contracts.finding import Finding


def _endpoint_key(finding: Finding) -> str:
    parts = urlsplit(finding.affected.url)
    return f"{finding.affected.method.upper()} {parts.netloc}{parts.path}"


def _evidence_pattern(finding: Finding) -> str:
    # What was observed, not which request saw it: every request has its own evidence id.
    return finding.severity.rationale


def root_cause_signature(
    finding: Finding,
    *,
    vulnerability_class: str,
    root_cause_hypothesis: str,
    functionality: str = "web",
) -> str:
    """Hash the full root-cause tuple; never merge on category alone."""

    return sha256_hex(
        canonical_json_bytes(
            [
                _endpoint_key(finding),
                finding.affected.parameter or "",
                vulnerability_class,
                root_cause_hypothesis,
                _evidence_pattern(finding),
                functionality,
            ]
        )
    )


@dataclass(frozen=True, slots=True)
class CorrelationGroup:
    """Findings that share one root-cause signature; all stay linked."""

    signature: str
    findings: tuple[Finding, ...] = field(default_factory=tuple)

    @property
    def is_duplicate_cluster(self) -> bool:
        return len(self.findings) > 1


def correlate_findings(
    findings: list[Finding] | tuple[Finding, ...],
    *,
    vulnerability_class_for: Callable[[Finding], str],
) -> list[CorrelationGroup]:
    """Group findings by root-cause signature; singletons are returned too.

    ``vulnerability_class_for`` maps one finding to its class (for example its
    CWE); the caller decides the vocabulary, the signature decides the merge.
    Groups are ordered by signature for deterministic output.
    """

    groups: dict[str, list[Finding]] = {}
    for finding in findings:
        signature = root_cause_signature(
            finding,
            vulnerability_class=vulnerability_class_for(finding),
            root_cause_hypothesis=finding.title,
        )
        groups.setdefault(signature, []).append(finding)
    return [
        CorrelationGroup(signature=signature, findings=tuple(items))
        for signature, items in sorted(groups.items())
    ]
