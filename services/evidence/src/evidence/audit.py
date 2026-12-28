"""Tamper-evident hash-chain computation and verification for AuditEvent records."""

from __future__ import annotations

import hmac
from collections.abc import Sequence
from datetime import datetime

from pydantic import JsonValue

from contracts.audit import GENESIS_HASH, AuditEvent
from contracts.validation import require_aware_datetime
from evidence.hashing import canonical_json_bytes, sha256_hex


def compute_audit_hash(
    prev_hash: str,
    *,
    event_id: str,
    assessment_id: str | None,
    event_type: str,
    actor: str,
    action: str,
    decision: str | None,
    policy_version: str | None,
    payload: dict[str, JsonValue],
    timestamp: datetime,
) -> str:
    """Compute SHA-256(prev_hash || canonical_json(event_fields))."""

    body = canonical_json_bytes(
        {
            "event_id": event_id,
            "assessment_id": assessment_id,
            "event_type": event_type,
            "actor": actor,
            "action": action,
            "decision": decision,
            "policy_version": policy_version,
            "payload": payload,
            "timestamp": timestamp.isoformat(),
        }
    )
    return sha256_hex(prev_hash.encode("ascii") + b":" + body)


def build_audit_event(
    *,
    prev_hash: str,
    event_id: str,
    assessment_id: str | None,
    event_type: str,
    actor: str,
    action: str,
    decision: str | None = None,
    policy_version: str | None = None,
    payload: dict[str, JsonValue] | None = None,
    timestamp: datetime,
) -> AuditEvent:
    """Construct a hash-chained AuditEvent contract."""

    resolved_payload = payload or {}
    # The contract stores UTC, so the hash must be taken from the same text.
    timestamp = require_aware_datetime(timestamp)
    digest = compute_audit_hash(
        prev_hash,
        event_id=event_id,
        assessment_id=assessment_id,
        event_type=event_type,
        actor=actor,
        action=action,
        decision=decision,
        policy_version=policy_version,
        payload=resolved_payload,
        timestamp=timestamp,
    )
    return AuditEvent(
        event_id=event_id,
        assessment_id=assessment_id,
        event_type=event_type,
        actor=actor,
        action=action,
        decision=decision,
        policy_version=policy_version,
        payload=resolved_payload,
        timestamp=timestamp,
        prev_hash=prev_hash,
        hash=digest,
    )


def verify_audit_chain(events: Sequence[AuditEvent]) -> tuple[bool, str | None, str | None]:
    """Walk an ordered audit chain and return (valid, broken_event_id, reason)."""

    expected_prev = GENESIS_HASH
    for event in events:
        if not hmac.compare_digest(event.prev_hash, expected_prev):
            return (
                False,
                event.event_id,
                f"prev_hash mismatch at {event.event_id}: "
                f"expected {expected_prev[:12]}, got {event.prev_hash[:12]}",
            )
        recomputed = compute_audit_hash(
            event.prev_hash,
            event_id=event.event_id,
            assessment_id=event.assessment_id,
            event_type=event.event_type,
            actor=event.actor,
            action=event.action,
            decision=event.decision,
            policy_version=event.policy_version,
            payload=event.payload,
            timestamp=event.timestamp,
        )
        if not hmac.compare_digest(event.hash, recomputed):
            return (
                False,
                event.event_id,
                f"hash mismatch at {event.event_id}: content was modified",
            )
        expected_prev = event.hash
    return (True, None, None)
