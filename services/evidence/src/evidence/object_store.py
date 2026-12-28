"""Content-addressed local ObjectStore implementing contracts.interfaces.ObjectStore."""

from __future__ import annotations

import json
import threading
import uuid
from pathlib import Path

from contracts.interfaces import StoredObject
from evidence.hashing import sha256_hex


class LocalContentObjectStore:
    """Atomic temp-write + hash-verify + content-addressed promotion store.

    Satisfies ADR 005 atomic ordering: bytes are written to a staging file,
    hashed and verified, then moved atomically into place.
    """

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()
        self._root.mkdir(parents=True, exist_ok=True)
        # The worker calls from several threads, each with its own event loop.
        self._lock = threading.Lock()

    def _safe_path(self, key: str) -> Path:
        clean = key.lstrip("/").replace("\\", "/")
        candidate = (self._root / clean).resolve()
        if candidate != self._root and self._root not in candidate.parents:
            raise ValueError(f"object key escapes store root: {key!r}")
        return candidate

    async def put(self, key: str, data: bytes, content_type: str) -> StoredObject:
        target = self._safe_path(key)
        meta_path = Path(f"{target}.meta.json")
        digest = sha256_hex(data)
        with self._lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = target.with_name(f".tmp.{uuid.uuid4().hex}")
            tmp_path.write_bytes(data)
            written_digest = sha256_hex(tmp_path.read_bytes())
            if written_digest != digest:  # pragma: no cover - filesystem integrity guard
                tmp_path.unlink(missing_ok=True)
                raise OSError("object checksum verification failed during write")
            tmp_path.replace(target)
            meta_tmp = meta_path.with_name(f".tmp.{uuid.uuid4().hex}.meta.json")
            meta_tmp.write_text(
                json.dumps({"sha256": digest, "content_type": content_type}),
                encoding="utf-8",
            )
            meta_tmp.replace(meta_path)
        return StoredObject(
            object_ref=f"object://{key.lstrip('/')}",
            sha256=digest,
            size_bytes=len(data),
            content_type=content_type,
        )

    async def get(self, key: str) -> bytes:
        target = self._safe_path(key)
        if not target.is_file():
            raise KeyError(f"object not found: {key}")
        return target.read_bytes()

    async def exists(self, key: str) -> bool:
        return self._safe_path(key).is_file()
