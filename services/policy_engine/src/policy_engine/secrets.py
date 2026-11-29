"""Encrypted local SecretStore vault implementing contracts.interfaces.SecretStore."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from contracts.validation import validate_secret_ref


class EncryptedLocalSecretStore:
    """Fernet-encrypted file-backed SecretStore.

    Secret values never leave via ``repr`` or error messages. References must
    always conform to ``secret://...``.
    """

    def __init__(self, vault_path: Path, key_path: Path | None = None) -> None:
        self._vault_path = vault_path
        self._key_path = key_path or vault_path.with_suffix(".key")
        self._lock = asyncio.Lock()
        self._fernet = Fernet(self._load_or_create_key())

    def _load_or_create_key(self) -> bytes:
        env_key = os.environ.get("KAIROS_VAULT_KEY")
        if env_key:
            return env_key.encode("utf-8")
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        if self._key_path.exists():
            return self._key_path.read_bytes().strip()
        key = Fernet.generate_key()
        self._key_path.write_bytes(key)
        with contextlib.suppress(OSError):  # Windows ACL differences
            os.chmod(self._key_path, 0o600)
        return key

    def _read_map(self) -> dict[str, str]:
        if not self._vault_path.exists():
            return {}
        ciphertext = self._vault_path.read_bytes()
        if not ciphertext:
            return {}
        try:
            plaintext = self._fernet.decrypt(ciphertext)
        except InvalidToken as exc:
            raise ValueError("vault decryption failed; check KAIROS_VAULT_KEY") from exc
        data = json.loads(plaintext.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("corrupted vault format")
        return {str(k): str(v) for k, v in data.items()}

    def _write_map(self, data: dict[str, str]) -> None:
        self._vault_path.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(data, sort_keys=True).encode("utf-8")
        encrypted = self._fernet.encrypt(raw)
        tmp_path = self._vault_path.with_suffix(".tmp")
        tmp_path.write_bytes(encrypted)
        tmp_path.replace(self._vault_path)

    async def resolve(self, ref: str) -> str:
        validate_secret_ref(ref)
        async with self._lock:
            mapping = self._read_map()
            if ref not in mapping:
                raise KeyError(f"secret reference not found: {ref}")
            return mapping[ref]

    async def put(self, ref: str, value: str) -> None:
        validate_secret_ref(ref)
        async with self._lock:
            mapping = self._read_map()
            mapping[ref] = value
            self._write_map(mapping)

    async def delete(self, ref: str) -> None:
        validate_secret_ref(ref)
        async with self._lock:
            mapping = self._read_map()
            if ref in mapping:
                del mapping[ref]
                self._write_map(mapping)

    async def exists(self, ref: str) -> bool:
        validate_secret_ref(ref)
        async with self._lock:
            return ref in self._read_map()

    def __repr__(self) -> str:
        refs = sorted(self._read_map()) if self._vault_path.exists() else []
        return f"EncryptedLocalSecretStore(vault={str(self._vault_path)!r}, refs={refs!r})"
