"""Skill manifest lint: valid packages pass, invalid fixtures fail for the right reason."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from contracts.skill import SkillManifest
from skills.lint import LintCode, lint_manifest_data, lint_manifest_file, load_manifest

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = REPO_ROOT / "skills" / "packages"
INVALID_DIR = REPO_ROOT / "skills" / "fixtures" / "invalid"

EXPECTED_FAILURES = {
    "missing_provenance": LintCode.MISSING_PROVENANCE,
    "shell_string_step": LintCode.SHELL_STRING_STEP,
    "wrong_risk_level": LintCode.RISK_MISMATCH,
    "unsigned": LintCode.MISSING_SIGNATURE,
    "bad_semver": LintCode.INVALID_SEMVER,
}


def test_three_valid_sample_packages_exist() -> None:
    manifests = sorted(PACKAGES_DIR.glob("*/manifest.yaml"))
    assert len(manifests) == 3


@pytest.mark.parametrize(
    "manifest_path", sorted(PACKAGES_DIR.glob("*/manifest.yaml")), ids=lambda path: path.parent.name
)
def test_valid_sample_packages_lint_clean(manifest_path: Path) -> None:
    issues = lint_manifest_file(manifest_path)
    assert issues == [], issues
    manifest = SkillManifest.model_validate(load_manifest(manifest_path))
    assert manifest.signature is not None
    assert manifest.ref == f"{manifest.metadata.skill_id}@{manifest.metadata.version}"


def test_exactly_five_invalid_fixtures_exist() -> None:
    manifests = sorted(INVALID_DIR.glob("*/manifest.yaml"))
    assert {path.parent.name for path in manifests} == set(EXPECTED_FAILURES)


@pytest.mark.parametrize(("fixture", "expected"), sorted(EXPECTED_FAILURES.items()))
def test_invalid_fixture_rejected_for_expected_reason(fixture: str, expected: LintCode) -> None:
    issues = lint_manifest_file(INVALID_DIR / fixture / "manifest.yaml")
    assert issues, f"{fixture} should not lint clean"
    assert expected in {issue.code for issue in issues}, issues


def test_unapproved_manifest_may_be_unsigned() -> None:
    manifest = load_manifest(PACKAGES_DIR / "web.authz.object-access" / "manifest.yaml")
    assert isinstance(manifest, dict)
    manifest["metadata"]["status"] = "DRAFT"
    del manifest["signature"]
    assert lint_manifest_data(manifest) == []


def test_step_parameters_are_typed() -> None:
    manifest = load_manifest(PACKAGES_DIR / "web.authz.object-access" / "manifest.yaml")
    assert isinstance(manifest, dict)
    manifest["workflow"]["steps"][0]["parameters"] = {"nested": {"not": "allowed"}}
    with pytest.raises(ValidationError):
        SkillManifest.model_validate(manifest)


def test_extra_manifest_fields_are_rejected() -> None:
    manifest = load_manifest(PACKAGES_DIR / "web.authz.object-access" / "manifest.yaml")
    assert isinstance(manifest, dict)
    manifest["unexpected"] = True
    issues = lint_manifest_data(manifest)
    assert LintCode.SCHEMA_INVALID in {issue.code for issue in issues}
