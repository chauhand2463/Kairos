"""Credential storage and redaction tests; no target or real credential is used."""

from __future__ import annotations

import asyncio
import json
import threading
from pathlib import Path

import pytest
from evidence.object_store import LocalContentObjectStore
from policy_engine.redaction import REDACTED, redact_bytes, redact_mapping, redact_text
from policy_engine.secrets import EncryptedLocalSecretStore


@pytest.fixture(autouse=True)
def _clear_vault_key_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KAIROS_VAULT_KEY", raising=False)


async def test_secret_store_round_trips_refs_without_leaking_values(tmp_path: Path) -> None:
    vault = tmp_path / "vault.bin"
    key = tmp_path / "vault.key"
    ref = "secret://assessments/asmt_1/profile/password"
    value = "unit-test-only-value"

    store = EncryptedLocalSecretStore(vault, key)
    assert await store.exists(ref) is False

    await store.put(ref, value)

    assert await store.exists(ref) is True
    assert await store.resolve(ref) == value
    assert value not in vault.read_bytes().decode("utf-8", errors="replace")
    assert value not in repr(store)


async def test_secret_store_rejects_non_reference_and_missing_refs(tmp_path: Path) -> None:
    store = EncryptedLocalSecretStore(tmp_path / "vault.bin", tmp_path / "vault.key")

    with pytest.raises(ValueError, match="secret"):
        await store.put("plain-password", "value")
    with pytest.raises(KeyError, match="not found"):
        await store.resolve("secret://assessments/asmt_1/missing")


async def test_two_store_instances_share_one_vault_without_losing_writes(
    tmp_path: Path,
) -> None:
    vault = tmp_path / "vault.bin"
    key = tmp_path / "vault.key"
    writer = EncryptedLocalSecretStore(vault, key)
    reader = EncryptedLocalSecretStore(vault, key)
    refs = [
        "secret://assessments/asmt_1/user/username",
        "secret://assessments/asmt_1/user/password",
        "secret://assessments/asmt_1/user/session",
    ]

    await asyncio.gather(
        *(writer.put(ref, f"value-{index}") for index, ref in enumerate(refs)),
        *(reader.put(f"{ref}-extra", f"extra-{index}") for index, ref in enumerate(refs)),
    )

    for index, ref in enumerate(refs):
        assert await reader.resolve(ref) == f"value-{index}"
        assert await writer.resolve(f"{ref}-extra") == f"extra-{index}"
    assert not (tmp_path / "vault.bin.lock").exists()


def test_redaction_covers_headers_bearer_json_and_query_strings() -> None:
    raw = (
        b"Authorization: Bearer abc123\n"
        b'{"password":"hunter2","note":"token=xyz789&ok=1"}\n'
        b"GET /login?token=s3cr3t HTTP/1.1\n"
    )

    redacted = redact_bytes(raw).decode("utf-8")

    assert "abc123" not in redacted
    assert "hunter2" not in redacted
    assert "xyz789" not in redacted
    assert "s3cr3t" not in redacted
    assert "ok=1" in redacted
    assert redacted.count(REDACTED) >= 4


def test_redaction_mapping_masks_sensitive_keys_recursively() -> None:
    payload = {
        "username": "alice",
        "password": "hunter2",
        "nested": {"api_key": "abc123", "safe": "visible"},
        "items": [{"session_token": "xyz789"}, "plain"],
    }

    cleaned = redact_mapping(payload)

    assert cleaned["username"] == "alice"
    assert cleaned["password"] == REDACTED
    assert cleaned["nested"]["api_key"] == REDACTED
    assert cleaned["nested"]["safe"] == "visible"
    assert cleaned["items"][0]["session_token"] == REDACTED
    assert cleaned["items"][1] == "plain"
    assert "hunter2" not in redact_text(json.dumps(payload))


def test_redaction_covers_gemini_x_goog_api_key_header() -> None:
    from policy_engine.redaction import redact_headers

    headers = redact_headers(
        {
            "x-goog-api-key": "AIza-gemini-secret-1234",
            "X-Goog-Api-Key": "AIza-gemini-secret-5678",
            "Authorization": "Bearer tok-secret",
            "Proxy-Authorization": "Bearer ptok-secret",
            "Cookie": "sid=cookie-secret",
            "Set-Cookie": "sid=setcookie-secret",
            "Content-Type": "application/json",
        }
    )
    assert headers["x-goog-api-key"] == REDACTED
    assert headers["X-Goog-Api-Key"] == REDACTED
    assert headers["Authorization"] == REDACTED
    assert headers["Proxy-Authorization"] == REDACTED
    assert headers["Cookie"] == REDACTED
    assert headers["Set-Cookie"] == REDACTED
    assert headers["Content-Type"] == "application/json"


@pytest.mark.parametrize(
    "text",
    [
        '{"authorization": "s3cr3t-value"}',
        '{"cookie": "sessionid=s3cr3t-value"}',
        '{"password": "one\\"s3cr3t-value"}',
        "GET /x?apiKey=s3cr3t-value",
        "https://user:s3cr3t-value@host.example.test/path",
    ],
)
def test_redaction_covers_other_places_for_credentials(text: str) -> None:
    redacted = redact_text(text)
    assert "s3cr3t-value" not in redacted
    assert REDACTED in redacted


def test_stores_work_from_several_threads_at_once(tmp_path: Path) -> None:
    # The worker answers each request in its own thread, with its own event loop.
    vault = EncryptedLocalSecretStore(tmp_path / "vault.bin", tmp_path / "vault.key")
    objects = LocalContentObjectStore(tmp_path / "objects")
    asyncio.run(vault.put("secret://a/b", "value"))
    results: list[object] = []

    def work(number: int) -> None:
        for index in range(25):
            results.append(asyncio.run(vault.resolve("secret://a/b")))
            asyncio.run(objects.put(f"{number}/{index}", b"x" * 100_000, "text/plain"))

    threads = [threading.Thread(target=work, args=(number,), daemon=True) for number in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)

    assert not any(thread.is_alive() for thread in threads)
    assert results == ["value"] * 100
