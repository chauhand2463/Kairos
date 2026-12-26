"""Encrypted local SecretStore vault implementing contracts.interfaces.SecretStore."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from contracts.validation import validate_secret_ref

_LOCK_TIMEOUT_SECONDS = 10.0
_STALE_LOCK_SECONDS = 30.0


class EncryptedLocalSecretStore:
    """Fernet-encrypted file-backed SecretStore.

    A single vault file may be shared by multiple processes (e.g. the API that
    seeds credentials and the isolated worker that resolves them). Writes are
    serialized both in-process and across processes with an atomic lock file.
    Secret values never leave via ``repr`` or error messages; references must
    always conform to ``secret://...``.

    By default the encryption key is created next to the vault. For production
    deployments set ``KAIROS_VAULT_KEY`` so the key is not stored beside the
    ciphertext it protects; on Windows the key file's permissions are limited by
    the OS and cannot be tightened with ``chmod``.
    """

    def __init__(self, vault_path: Path, key_path: Path | None = None) -> None:
        self._vault_path = vault_path
        self._key_path = key_path or vault_path.with_suffix(".key")
        self._lock_path = vault_path.with_name(f"{vault_path.name}.lock")
        self._lock = asyncio.Lock()
        self._fernet = Fernet(self._load_or_create_key())
        # The key can be in another folder, so this one may not exist yet.
        self._vault_path.parent.mkdir(parents=True, exist_ok=True)

    def _load_or_create_key(self) -> bytes:
        env_key = os.environ.get("KAIROS_VAULT_KEY")
        if env_key:
            return env_key.encode("utf-8")
        if self._key_path.exists():
            return self._key_path.read_bytes().strip()
        if self._vault_path.exists() and self._vault_path.stat().st_size:
            raise ValueError(
                f"the vault key {self._key_path} is missing. A new key could not read the "
                "stored credentials, so none was made: put the old key back"
            )
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        key = Fernet.generate_key()
        self._key_path.write_bytes(key)
        with contextlib.suppress(OSError):  # Windows ACL differences
            os.chmod(self._key_path, 0o600)
        return key

    @asynccontextmanager
    async def _exclusive(self) -> AsyncIterator[None]:
        """Serialize vault access across processes via an atomic lock file."""

        async with self._lock:
            deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
            while True:
                try:
                    fd = os.open(self._lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                    os.write(fd, str(os.getpid()).encode("ascii"))
                    os.close(fd)
                    break
                except FileExistsError:
                    self._clear_stale_lock()
                    if time.monotonic() >= deadline:
                        raise TimeoutError("timed out acquiring the vault lock") from None
                    await asyncio.sleep(0.01)
            try:
                yield
            finally:
                with contextlib.suppress(OSError):
                    self._lock_path.unlink()

    def _clear_stale_lock(self) -> None:
        """Recover a lock left behind by a crashed process."""

        try:
            age = time.time() - self._lock_path.stat().st_mtime
        except OSError:
            return
        if age > _STALE_LOCK_SECONDS:
            with contextlib.suppress(OSError):
                self._lock_path.unlink()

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
        tmp_path = self._vault_path.with_name(f"{self._vault_path.name}.tmp")
        tmp_path.write_bytes(encrypted)
        tmp_path.replace(self._vault_path)

    async def resolve(self, ref: str) -> str:
        validate_secret_ref(ref)
        async with self._exclusive():
            mapping = self._read_map()
            if ref not in mapping:
                raise KeyError(f"secret reference not found: {ref}")
            return mapping[ref]

    async def put(self, ref: str, value: str) -> None:
        validate_secret_ref(ref)
        async with self._exclusive():
            mapping = self._read_map()
            mapping[ref] = value
            self._write_map(mapping)

    async def delete(self, ref: str) -> None:
        validate_secret_ref(ref)
        async with self._exclusive():
            mapping = self._read_map()
            if ref in mapping:
                del mapping[ref]
                self._write_map(mapping)

    async def exists(self, ref: str) -> bool:
        validate_secret_ref(ref)
        async with self._exclusive():
            return ref in self._read_map()

    def __repr__(self) -> str:
        refs = sorted(self._read_map()) if self._vault_path.exists() else []
        return f"EncryptedLocalSecretStore(vault={str(self._vault_path)!r}, refs={refs!r})"
