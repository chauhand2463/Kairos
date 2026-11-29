"""Schema export and compatibility-gate tests."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

from contracts.schema_export import (
    COMPATIBILITY_FILE,
    canonical_json_bytes,
    check_schemas_current,
    evaluate_compatibility,
    generate_schemas,
    record_compatibility,
    sha256_hex,
    write_schemas,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = REPO_ROOT / "contracts" / "schemas"


def _checked_in() -> dict[str, dict[str, Any]]:
    return {
        path.stem: json.loads(path.read_text(encoding="utf-8"))
        for path in SCHEMAS_DIR.glob("*.json")
        if path.name != COMPATIBILITY_FILE
    }


def _compatibility() -> dict[str, Any]:
    return cast(
        "dict[str, Any]", json.loads((SCHEMAS_DIR / COMPATIBILITY_FILE).read_text(encoding="utf-8"))
    )


def test_checked_in_schemas_are_current() -> None:
    assert check_schemas_current(SCHEMAS_DIR) == []


def test_checked_in_schemas_match_models_and_baseline() -> None:
    current = generate_schemas()
    checked_in = _checked_in()
    assert set(checked_in) == set(current)
    assert evaluate_compatibility(current, checked_in, _compatibility()) == []


def test_every_schema_carries_a_version() -> None:
    for stem, schema in generate_schemas().items():
        assert schema.get("x-schema-version") == "1.0", stem


def test_stale_schema_is_detected(tmp_path: Path) -> None:
    write_schemas(tmp_path)
    assert check_schemas_current(tmp_path) == []
    path = tmp_path / "target.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    schema["title"] = "Tampered"
    path.write_text(json.dumps(schema), encoding="utf-8")
    errors = check_schemas_current(tmp_path)
    assert any("target" in error and "stale" in error for error in errors)


def test_unversioned_change_is_rejected() -> None:
    current = generate_schemas()
    checked_in = _checked_in()
    compatibility = _compatibility()
    compatibility["schemas"]["target"]["sha256"] = "0" * 64
    errors = evaluate_compatibility(current, checked_in, compatibility)
    assert any("target" in error and "without a schema_version bump" in error for error in errors)


def test_recorded_note_allows_same_version_change() -> None:
    current = generate_schemas()
    checked_in = _checked_in()
    compatibility = _compatibility()
    entry = compatibility["schemas"]["target"]
    entry["sha256"] = "0" * 64
    entry["notes"] = {entry["schema_version"]: "clarified target description only"}
    assert evaluate_compatibility(current, checked_in, compatibility) == []


def test_version_bump_allows_change() -> None:
    current = generate_schemas()
    checked_in = _checked_in()
    compatibility = _compatibility()
    entry = compatibility["schemas"]["target"]
    entry["sha256"] = "0" * 64
    entry["schema_version"] = "0.9"
    assert evaluate_compatibility(current, checked_in, compatibility) == []


def test_missing_baseline_is_rejected() -> None:
    current = generate_schemas()
    checked_in = _checked_in()
    compatibility = _compatibility()
    del compatibility["schemas"]["target"]
    errors = evaluate_compatibility(current, checked_in, compatibility)
    assert any("target" in error and "baseline" in error for error in errors)


def test_record_compatibility_writes_current_hashes(tmp_path: Path) -> None:
    write_schemas(tmp_path)
    compatibility_path = tmp_path / COMPATIBILITY_FILE
    record_compatibility(tmp_path, compatibility_path)
    recorded = json.loads(compatibility_path.read_text(encoding="utf-8"))
    current = generate_schemas()
    assert set(recorded["schemas"]) == set(current)
    for stem, schema in current.items():
        assert recorded["schemas"][stem]["sha256"] == sha256_hex(schema)
        assert canonical_json_bytes(schema) == canonical_json_bytes(_checked_in()[stem])
