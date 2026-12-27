"""Atomic content-addressed object store crash behaviour (ADR 005)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from evidence.object_store import LocalContentObjectStore


def test_failed_promotion_leaves_no_partial_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = LocalContentObjectStore(tmp_path)
    data = b'{"ok": true}'
    key = "raw/request.json"
    original_replace = Path.replace

    def fail_before_promote(self: Path, target: Path) -> Path:
        if self.name.startswith(".tmp.") and not self.name.endswith(".meta.json"):
            raise OSError("simulated crash before promote")
        return original_replace(self, target)

    monkeypatch.setattr(Path, "replace", fail_before_promote)
    with pytest.raises(OSError, match="simulated crash before promote"):
        asyncio.run(store.put(key, data, "application/json"))

    assert not (tmp_path / key).exists()
    assert asyncio.run(store.exists(key)) is False
    # Only hidden staging files remain; nothing is ever visible at the object key.
    leftovers = sorted(path.name for path in (tmp_path / "raw").iterdir())
    assert leftovers
    assert all(name.startswith(".tmp.") for name in leftovers)
