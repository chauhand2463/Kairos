"""Evidence hashing and integrity verification tests."""

from __future__ import annotations

import json

from evidence.hashing import (
    build_integrity,
    canonical_json_bytes,
    hash_payload,
    sha256_hex,
    verify_integrity,
)
from hypothesis import given, settings
from hypothesis import strategies as st


def test_sha256_known_vectors() -> None:
    assert sha256_hex(b"") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_canonical_json_is_key_order_independent() -> None:
    first = {"b": [1, 2], "a": {"y": True, "x": None}}
    second = {"a": {"x": None, "y": True}, "b": [1, 2]}
    assert canonical_json_bytes(first) == canonical_json_bytes(second)
    assert hash_payload(first) == hash_payload(second)
    assert json.loads(canonical_json_bytes(first)) == first


def test_build_and_verify_integrity() -> None:
    integrity = build_integrity(b"GET / HTTP/1.1", b"HTTP/1.1 200 OK")
    assert integrity.algorithm == "sha256"
    assert verify_integrity(integrity, b"GET / HTTP/1.1", b"HTTP/1.1 200 OK")
    assert not verify_integrity(integrity, b"GET /evil HTTP/1.1", b"HTTP/1.1 200 OK")
    assert not verify_integrity(integrity, b"GET / HTTP/1.1", b"HTTP/1.1 403 Forbidden")


def test_missing_response_must_stay_missing() -> None:
    integrity = build_integrity(b"request only")
    assert integrity.response_hash is None
    assert verify_integrity(integrity, b"request only")
    assert not verify_integrity(integrity, b"request only", b"unexpected response")
    assert not verify_integrity(build_integrity(b"request", b"response"), b"request")


@given(request=st.binary(max_size=512), response=st.binary(max_size=512))
@settings(max_examples=100, deadline=None)
def test_integrity_roundtrip_property(request: bytes, response: bytes) -> None:
    integrity = build_integrity(request, response)
    assert verify_integrity(integrity, request, response)
    assert not verify_integrity(integrity, request + b"x", response)
