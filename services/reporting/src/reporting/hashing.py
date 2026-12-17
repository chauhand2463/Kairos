"""Local content hashing for report and replay integrity checks.

The reporting service deliberately does not import the evidence service; it
recomputes the same SHA-256 comparison contract locally so replay integrity is
verified from stored bytes rather than trusted metadata.
"""

from __future__ import annotations

import hashlib
import hmac

from contracts.evidence import EvidenceIntegrity


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_integrity(
    integrity: EvidenceIntegrity,
    request_body: bytes | None,
    response_body: bytes | None,
) -> bool:
    """Return True only when every stored hash matches the supplied bytes."""

    if request_body is None:
        return False
    if not hmac.compare_digest(integrity.request_hash, hashlib.sha256(request_body).hexdigest()):
        return False
    if integrity.response_hash is None:
        return response_body is None
    if response_body is None:
        return False
    return hmac.compare_digest(integrity.response_hash, hashlib.sha256(response_body).hexdigest())
