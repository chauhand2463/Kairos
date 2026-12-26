"""The vault never replaces a key it cannot find (ADR 022)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from policy_engine.secrets import EncryptedLocalSecretStore

REF = "secret://eng_1/user_a/password"


@pytest.fixture(autouse=True)
def _no_key_in_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KAIROS_VAULT_KEY", raising=False)


def test_a_missing_key_is_an_error_and_the_vault_survives(tmp_path: Path) -> None:
    vault, key = tmp_path / "vault" / "secrets.bin", tmp_path / "keys" / "vault_key"
    asyncio.run(EncryptedLocalSecretStore(vault, key).put(REF, "canary"))
    before = vault.read_bytes()
    saved = key.read_bytes()
    key.unlink()

    with pytest.raises(ValueError, match="is missing") as error:
        EncryptedLocalSecretStore(vault, key)
    assert "canary" not in str(error.value)
    assert not key.exists(), "a new key would hide the loss of the old one"
    assert vault.read_bytes() == before

    key.write_bytes(saved)
    assert asyncio.run(EncryptedLocalSecretStore(vault, key).resolve(REF)) == "canary"


def test_a_given_key_works_from_another_folder(tmp_path: Path) -> None:
    key = tmp_path / "vault_key"
    key.write_bytes(Fernet.generate_key() + b"\n")
    vault = tmp_path / "vault" / "secrets.bin"
    asyncio.run(EncryptedLocalSecretStore(vault, key).put(REF, "canary"))
    assert [path.name for path in vault.parent.iterdir()] == ["secrets.bin"]
    assert asyncio.run(EncryptedLocalSecretStore(vault, key).resolve(REF)) == "canary"


def test_a_new_vault_still_gets_a_key(tmp_path: Path) -> None:
    EncryptedLocalSecretStore(tmp_path / "secrets.bin", tmp_path / "secrets.key")
    assert (tmp_path / "secrets.key").exists()
