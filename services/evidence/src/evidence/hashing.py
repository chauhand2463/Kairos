"""Deterministic evidence hashing.

Evidence bytes are hashed before metadata is committed. Verification uses
constant-time comparison. Nothing here trusts an agent's claim about an
artifact; it recomputes from bytes.
"""

from __future__ import annotations

import hashlib
import hmac
import json

from contracts.evidence import EvidenceIntegrity


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_bytes(value: object) -> bytes:
    """Stable JSON encoding for hashing structured payloads."""

    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def hash_payload(value: object) -> str:
    return sha256_hex(canonical_json_bytes(value))


def build_integrity(request_body: bytes, response_body: bytes | None = None) -> EvidenceIntegrity:
    return EvidenceIntegrity(
        request_hash=sha256_hex(request_body),
        response_hash=None if response_body is None else sha256_hex(response_body),
    )


def verify_integrity(
    integrity: EvidenceIntegrity,
    request_body: bytes,
    response_body: bytes | None = None,
) -> bool:
    """Return True only when every stored hash matches the supplied bytes."""

    if not hmac.compare_digest(integrity.request_hash, sha256_hex(request_body)):
        return False
    if integrity.response_hash is None:
        return response_body is None
    if response_body is None:
        return False
    return hmac.compare_digest(integrity.response_hash, sha256_hex(response_body))
