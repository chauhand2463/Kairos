"""Atomic HTTP evidence capture with hashing and redacted views."""

from __future__ import annotations

from datetime import datetime

from policy_engine.redaction import redact_bytes

from contracts.enums import EvidenceType
from contracts.evidence import (
    Evidence,
    EvidenceArtifacts,
    EvidenceContext,
    EvidenceIntegrity,
    EvidenceTarget,
)
from contracts.interfaces import ObjectStore
from evidence.hashing import build_integrity


async def capture_http_evidence(
    object_store: ObjectStore,
    *,
    evidence_id: str,
    assessment_id: str,
    task_id: str,
    url: str,
    method: str,
    auth_profile: str,
    raw_request: bytes,
    raw_response: bytes | None,
    observed_at: datetime,
    skill_id: str | None = None,
    skill_version: str | None = None,
) -> Evidence:
    """Store request, response, and redacted view in ObjectStore and return Evidence."""

    integrity: EvidenceIntegrity = build_integrity(raw_request, raw_response)
    req_key = f"assessments/{assessment_id}/evidence/{evidence_id}/request.http"
    req_obj = await object_store.put(req_key, raw_request, "application/http")
    if req_obj.sha256 != integrity.request_hash:
        raise OSError(f"stored request digest does not match captured bytes: {req_key}")

    resp_ref: str | None = None
    if raw_response is not None:
        resp_key = f"assessments/{assessment_id}/evidence/{evidence_id}/response.http"
        resp_obj = await object_store.put(resp_key, raw_response, "application/http")
        if resp_obj.sha256 != integrity.response_hash:
            raise OSError(f"stored response digest does not match captured bytes: {resp_key}")
        resp_ref = resp_obj.object_ref

    redacted_req = redact_bytes(raw_request)
    redacted_resp = redact_bytes(raw_response) if raw_response is not None else b""
    combined = (
        b"=== REQUEST (REDACTED) ===\n"
        + redacted_req
        + b"\n\n=== RESPONSE (REDACTED) ===\n"
        + redacted_resp
    )
    redacted_key = f"assessments/{assessment_id}/evidence/{evidence_id}/redacted.txt"
    redacted_obj = await object_store.put(redacted_key, combined, "text/plain; charset=utf-8")

    return Evidence(
        evidence_id=evidence_id,
        assessment_id=assessment_id,
        task_id=task_id,
        type=EvidenceType.HTTP_EXCHANGE,
        target=EvidenceTarget(url=url, method=method),
        context=EvidenceContext(
            auth_profile=auth_profile,
            skill_id=skill_id,
            skill_version=skill_version,
        ),
        artifacts=EvidenceArtifacts(
            request_ref=req_obj.object_ref,
            response_ref=resp_ref,
        ),
        integrity=integrity,
        observed_at=observed_at,
        redacted_ref=redacted_obj.object_ref,
    )
