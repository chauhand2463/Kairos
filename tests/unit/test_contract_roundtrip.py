"""Golden-file round-trip tests for every exported contract."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from tests.fixtures.samples import sample_contracts

from contracts.base import CURRENT_SCHEMA_VERSION
from contracts.enums import ErrorCode
from contracts.registry import SCHEMA_MODELS
from contracts.schema_export import snake_case

GOLDEN_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "golden"


@pytest.mark.parametrize(("stem", "model"), sorted(sample_contracts().items()))
def test_golden_roundtrip(stem: str, model: Any) -> None:
    path = GOLDEN_DIR / f"{stem}.json"
    assert path.exists(), f"missing golden fixture {path}"
    golden = json.loads(path.read_text(encoding="utf-8"))

    assert json.loads(model.model_dump_json()) == golden
    rebuilt = type(model).model_validate(golden)
    assert rebuilt == model
    assert json.loads(rebuilt.model_dump_json()) == golden
    assert model.schema_version == CURRENT_SCHEMA_VERSION


def test_every_exported_model_has_a_golden_fixture() -> None:
    expected = {snake_case(name) for name in SCHEMA_MODELS}
    actual = {path.stem for path in GOLDEN_DIR.glob("*.json")}
    assert actual == expected


def test_unknown_fields_are_rejected() -> None:
    payload = json.loads((GOLDEN_DIR / "action_intent.json").read_text(encoding="utf-8"))
    payload["smuggled"] = True
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        SCHEMA_MODELS["ActionIntent"].model_validate(payload)


def test_contracts_are_frozen() -> None:
    model: Any = SCHEMA_MODELS["Target"].model_validate(
        {"origin": "https://shop.example.test:443", "path": "/", "method": "GET"}
    )
    with pytest.raises(ValidationError, match="frozen"):
        model.origin = "https://evil.example.test:443"


def test_error_taxonomy_has_sixteen_codes() -> None:
    assert len(ErrorCode) == 16
