"""Short-lived signed tokens for worker-to-proxy authentication.

Tokens are HMAC-signed (HS256) and carry ``job_id``, ``scope`` (the authorized
destination origin), and ``exp`` (expiry). Workers present them in the
``Proxy-Authorization`` header; the proxy verifies signature, expiry, and scope
before forwarding any request.

Token format (base64url, no padding):

    header.payload.signature

where header and payload are canonical JSON and signature is
HMAC-SHA256(signing_key, header + "." + payload).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any


class TokenError(ValueError):
    """Raised when a token is malformed, expired, or invalid."""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def sign_token(
    *,
    signing_key: str,
    job_id: str,
    scope: str,
    ttl_seconds: float = 300.0,
    now: float | None = None,
) -> str:
    """Sign a short-lived worker token.

    Args:
        signing_key: HMAC secret shared between the token issuer and the proxy.
        job_id: Opaque identifier for the assessment/job the token is bound to.
        scope: The authorized destination origin (e.g. ``https://target.example:443``).
        ttl_seconds: Token lifetime in seconds.
        now: Clock override for testing (epoch seconds).
    """
    issued_at = int(now if now is not None else time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "job_id": job_id,
        "scope": scope,
        "iat": issued_at,
        "exp": issued_at + int(ttl_seconds),
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header_b64}.{payload_b64}".encode()
    signature = hmac.new(signing_key.encode(), signing_input, hashlib.sha256).digest()
    signature_b64 = _b64url_encode(signature)
    return f"{header_b64}.{payload_b64}.{signature_b64}"


def verify_token(
    *,
    signing_key: str,
    token: str,
    now: float | None = None,
) -> dict[str, Any]:
    """Verify and decode a worker token.

    Returns the payload dict (with ``job_id``, ``scope``, ``iat``, ``exp``)
    when valid. Raises :class:`TokenError` for any invalid token.
    """
    now = time.time() if now is None else now
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenError("token must have three segments")
    header_b64, payload_b64, signature_b64 = parts
    try:
        signing_input = f"{header_b64}.{payload_b64}".encode()
        expected = hmac.new(signing_key.encode(), signing_input, hashlib.sha256).digest()
        actual = _b64url_decode(signature_b64)
    except (ValueError, Exception):  # base64 decode errors
        raise TokenError("invalid token signature") from None
    if not hmac.compare_digest(expected, actual):
        raise TokenError("invalid token signature")
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode())
    except (ValueError, UnicodeDecodeError) as exc:
        raise TokenError("invalid token payload") from exc
    if not isinstance(payload, dict):
        raise TokenError("token payload is not an object")
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or now >= exp:
        raise TokenError("token expired")
    job_id = payload.get("job_id")
    scope = payload.get("scope")
    if not isinstance(job_id, str) or not job_id:
        raise TokenError("token missing job_id")
    if not isinstance(scope, str) or not scope:
        raise TokenError("token missing scope")
    return {
        "job_id": job_id,
        "scope": scope,
        "iat": payload.get("iat"),
        "exp": exp,
    }
