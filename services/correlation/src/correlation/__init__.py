"""AI Hacker correlation package: confidence, CVSS, classification, dedup.

Every function here is deterministic plain code. The model may propose a
hypothesis or a metric vector; only this package (and the maintained tables it
owns) turns observations into scores, classifications and correlation groups.
"""

from correlation.classification import CLASSIFICATION_TABLE, ClassificationEntry, classify
from correlation.confidence import (
    ConfidenceAssessment,
    ConfidenceCheck,
    ConfidenceInputs,
    assess_confidence,
    scope_certainty,
)
from correlation.correlation import CorrelationGroup, correlate_findings, root_cause_signature
from correlation.cvss import CHECK_VECTORS, CVSS_VERSION, compute_cvss

__all__ = [
    "CHECK_VECTORS",
    "CLASSIFICATION_TABLE",
    "CVSS_VERSION",
    "ClassificationEntry",
    "ConfidenceAssessment",
    "ConfidenceCheck",
    "ConfidenceInputs",
    "CorrelationGroup",
    "assess_confidence",
    "classify",
    "compute_cvss",
    "correlate_findings",
    "root_cause_signature",
    "scope_certainty",
]
