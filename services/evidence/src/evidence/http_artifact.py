"""Decode the worker's HTTP-exchange artifact envelope.

The egress proxy stores response bytes as ``{"bytes": "<canonical-json-string>"}``
where the inner object carries ``status``, ``headers`` and base64 ``body_b64``.
Plain body bytes are accepted as well so deterministic parsers and validators
remain usable in direct unit tests. Nothing here performs network I/O.
"""

from __future__ import annotations

import base64
import binascii
import json
from contextlib import suppress

MAX_ARTIFACT_BYTES = 8_000_000


def decode_http_artifact(artifact_bytes: bytes) -> tuple[int | None, dict[str, str], bytes]:
    """Return ``(status, lowercase headers, body bytes)`` for one artifact."""

    if len(artifact_bytes) > MAX_ARTIFACT_BYTES:
        return None, {}, b""
    raw = artifact_bytes
    with suppress(UnicodeDecodeError, json.JSONDecodeError):
        outer = json.loads(raw.decode("utf-8"))
        if isinstance(outer, dict) and isinstance(outer.get("bytes"), str):
            raw = str(outer["bytes"]).encode("utf-8")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, {}, raw
    if not isinstance(payload, dict):
        return None, {}, raw
    raw_headers = payload.get("headers")
    headers = (
        {str(key).lower(): str(value) for key, value in raw_headers.items()}
        if isinstance(raw_headers, dict)
        else {}
    )
    raw_status = payload.get("status")
    status = raw_status if isinstance(raw_status, int) else None
    encoded = payload.get("body_b64")
    if not isinstance(encoded, str):
        return status, headers, raw
    try:
        return status, headers, base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        return status, headers, b""
