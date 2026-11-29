"""Deterministic JSON Schema export and the schema-compatibility gate.

A model change is only allowed when either:

* its ``schema_version`` changes, or
* a compatibility note for the current version is recorded.

CI runs ``export_schemas.py --check`` and ``check_schema_compat.py``; a
change that skips both the bump and the note fails the build.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from contracts.base import CURRENT_SCHEMA_VERSION
from contracts.enums import ALL_ENUMS
from contracts.registry import SCHEMA_MODELS

COMPATIBILITY_FILE = "compatibility.json"


def snake_case(name: str) -> str:
    first_pass = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", first_pass).lower()


def generate_schemas() -> dict[str, dict[str, Any]]:
    """Generate every schema in memory, keyed by file stem."""

    schemas: dict[str, dict[str, Any]] = {
        snake_case(name): model.model_json_schema() for name, model in SCHEMA_MODELS.items()
    }
    schemas["enums"] = {
        "x-schema-version": CURRENT_SCHEMA_VERSION,
        "enums": {name: [member.value for member in enum] for name, enum in ALL_ENUMS.items()},
    }
    return schemas


def canonical_json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_hex(value: object) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def schema_version_of(schema: dict[str, Any]) -> str:
    version = schema.get("x-schema-version")
    if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+", version):
        raise ValueError("schema is missing a valid x-schema-version")
    return version


def render_schema(schema: dict[str, Any]) -> str:
    return json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_schemas(target_dir: Path) -> list[Path]:
    target_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for stem, schema in generate_schemas().items():
        path = target_dir / f"{stem}.json"
        path.write_text(render_schema(schema), encoding="utf-8")
        written.append(path)
    return written


def check_schemas_current(target_dir: Path) -> list[str]:
    """Return errors when checked-in schemas differ from the models."""

    errors: list[str] = []
    current = generate_schemas()
    for stem, schema in current.items():
        path = target_dir / f"{stem}.json"
        if not path.exists():
            errors.append(f"{stem}: schema file is missing; run scripts/export_schemas.py")
            continue
        try:
            checked_in = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{stem}: schema file is not valid JSON: {exc}")
            continue
        if canonical_json_bytes(checked_in) != canonical_json_bytes(schema):
            errors.append(f"{stem}: schema is stale; run scripts/export_schemas.py")
    known = set(current)
    for path in sorted(target_dir.glob("*.json")):
        if path.stem not in known and path.name != COMPATIBILITY_FILE:
            errors.append(f"{path.stem}: schema file has no matching model")
    return errors


def load_compatibility(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("schemas"), dict):
        raise ValueError("compatibility file must contain a 'schemas' object")
    return data


def evaluate_compatibility(
    current: dict[str, dict[str, Any]],
    checked_in: dict[str, dict[str, Any]],
    compatibility: dict[str, Any],
) -> list[str]:
    """Pure compatibility-gate evaluation over already-loaded schemas."""

    errors: list[str] = []
    entries = compatibility.get("schemas")
    if not isinstance(entries, dict):
        return ["compatibility file is missing the 'schemas' object"]

    for stem, schema in current.items():
        if stem not in checked_in:
            errors.append(f"{stem}: checked-in schema is missing; run export")
            continue
        if canonical_json_bytes(checked_in[stem]) != canonical_json_bytes(schema):
            errors.append(f"{stem}: checked-in schema is stale; run export")
            continue
        entry = entries.get(stem)
        if not isinstance(entry, dict):
            errors.append(f"{stem}: no compatibility baseline recorded")
            continue
        released_version = entry.get("schema_version")
        released_hash = entry.get("sha256")
        current_version = schema_version_of(schema)
        current_hash = sha256_hex(schema)
        if current_hash == released_hash:
            continue
        if current_version != released_version:
            continue
        notes = entry.get("notes")
        note = notes.get(current_version) if isinstance(notes, dict) else None
        if isinstance(note, str) and note.strip():
            continue
        errors.append(
            f"{stem}: schema changed without a schema_version bump or a recorded "
            f"compatibility note (version {current_version})"
        )

    for stem in checked_in:
        if stem not in current:
            errors.append(f"{stem}: checked-in schema has no matching model")
    for stem in entries:
        if stem not in current:
            errors.append(f"{stem}: compatibility entry has no matching model")
    return errors


def check_compatibility(schemas_dir: Path, compatibility_path: Path) -> list[str]:
    errors = check_schemas_current(schemas_dir)
    if errors:
        return errors
    current = generate_schemas()
    checked_in = {
        stem: json.loads((schemas_dir / f"{stem}.json").read_text(encoding="utf-8"))
        for stem in current
    }
    compatibility = load_compatibility(compatibility_path)
    return evaluate_compatibility(current, checked_in, compatibility)


def record_compatibility(schemas_dir: Path, compatibility_path: Path) -> None:
    """Record the current schemas as the released baseline.

    Run only as part of an intentional release after export; CI never
    writes this file.
    """

    existing: dict[str, Any] = {"schema_version": CURRENT_SCHEMA_VERSION, "schemas": {}}
    if compatibility_path.exists():
        existing = load_compatibility(compatibility_path)
    old_entries = existing.get("schemas", {})
    entries: dict[str, Any] = {}
    for stem, schema in generate_schemas().items():
        version = schema_version_of(schema)
        previous = old_entries.get(stem) if isinstance(old_entries, dict) else None
        notes = previous.get("notes", {}) if isinstance(previous, dict) else {}
        entries[stem] = {
            "schema_version": version,
            "sha256": sha256_hex(schema),
            "notes": notes if isinstance(notes, dict) else {},
        }
    document = {"schema_version": CURRENT_SCHEMA_VERSION, "schemas": entries}
    compatibility_path.write_text(render_schema(document), encoding="utf-8")
