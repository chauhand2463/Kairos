"""Unit tests for Phase 1 API input contracts."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from contracts.api_models import (
    AssetMappingSnapshot,
    AuthProfileDraft,
    CreateAssessmentRequest,
)
from contracts.asm import Asset, asset_id_for
from contracts.assessment import DiscoveryScope, EngagementConstraints
from contracts.enums import AssetKind, ScanProfile


def _request(**overrides: object) -> CreateAssessmentRequest:
    payload: dict[str, object] = {
        "name": "Aegis baseline",
        "target_origins": ["http://aegis-shop:8000"],
        "allowed_paths": ["/"],
        "approved_by": "security-owner",
        "expires_at": datetime.now(UTC) + timedelta(hours=1),
    }
    payload.update(overrides)
    return CreateAssessmentRequest.model_validate(payload)


def test_create_request_accepts_explicit_origin() -> None:
    request = _request()
    assert request.target_origins == ["http://aegis-shop:8000"]
    assert request.permitted_profiles == ["anonymous"]


def test_create_request_validates_and_preserves_discovery_scope() -> None:
    request = _request(
        discovery={
            "root_domains": ["Example.com"],
            "excluded_hosts": ["staging.example.com"],
        }
    )
    assert request.discovery == DiscoveryScope(
        root_domains=["example.com"],
        excluded_hosts=["staging.example.com"],
    )


def test_create_request_rejects_exclusions_outside_discovery_roots() -> None:
    with pytest.raises(ValidationError, match="not inside any root domain"):
        _request(
            discovery={
                "root_domains": ["example.com"],
                "excluded_hosts": ["unrelated.test"],
            }
        )


def test_asset_mapping_snapshot_rejects_cross_engagement_assets() -> None:
    now = datetime.now(UTC)
    asset = Asset(
        asset_id=asset_id_for("eng_other", AssetKind.HOSTNAME, "other.example"),
        engagement_id="eng_other",
        kind=AssetKind.HOSTNAME,
        canonical_key="other.example",
        first_seen_at=now,
        last_seen_at=now,
    )
    with pytest.raises(ValidationError, match="must belong to the snapshot engagement"):
        AssetMappingSnapshot(
            assessment_id="asmt_1",
            engagement_id="eng_current",
            assets=[asset],
            total_assets=1,
            unknown_assets=1,
            progress={
                "jobs_total": 0,
                "jobs_queued": 0,
                "jobs_running": 0,
                "jobs_finished": 0,
                "non_successful_runs": 0,
            },
        )


def test_create_request_defaults_allow_every_active_probe_category() -> None:
    request = _request(scan_profile="ACTIVE")
    assert {"injection", "access_control"} <= set(request.constraints.allowed_categories)
    assert not {"injection", "access_control"} & set(request.constraints.prohibited_categories)


@pytest.mark.parametrize("profile", ["ACTIVE", "DEEP", "WEAPONIZED"])
def test_create_request_rejects_deep_profiles_without_matching_active_categories(
    profile: str,
) -> None:
    overrides: dict[str, object] = {
        "scan_profile": profile,
        "constraints": EngagementConstraints(
            allowed_categories=["reconnaissance", "authorization"],
            prohibited_categories=["denial_of_service", "persistence"],
        ),
    }
    if profile == "WEAPONIZED":
        overrides["allow_weaponized"] = True
    with pytest.raises(ValueError, match="matching its active checks"):
        _request(**overrides)


def test_create_request_rejects_active_profile_when_matching_category_is_prohibited() -> None:
    constraints = EngagementConstraints(
        allowed_categories=["injection", "access_control"],
        prohibited_categories=["injection", "access_control"],
    )
    with pytest.raises(ValueError, match="matching its active checks"):
        _request(scan_profile="ACTIVE", constraints=constraints)


def test_passive_profile_does_not_require_active_categories() -> None:
    constraints = EngagementConstraints(allowed_categories=["reconnaissance"])
    request = _request(scan_profile="PASSIVE", constraints=constraints)
    assert request.scan_profile is ScanProfile.PASSIVE


def test_create_request_rejects_wildcard_without_opt_in() -> None:
    with pytest.raises(ValidationError):
        _request(target_origins=["http://*.aegis.test:8000"])


def test_create_request_accepts_wildcard_with_opt_in() -> None:
    request = _request(target_origins=["http://*.aegis.test:8000"], allow_wildcard_origins=True)
    assert request.allow_wildcard_origins is True


def test_auth_profile_draft_repr_hides_credentials() -> None:
    draft = AuthProfileDraft(
        profile_id="user_a",
        name="User A",
        role="user",
        login_type="UI_FORM",
        login_url="http://shop.test:8000/login",
        session_probe_path="/api/me",
        username_field="username",
        password_field="password",
        session_header="cookie",
        session_token_source="COOKIE",
        session_token_name="aegis_session",
        username="alice",
        password="super-secret-value",
    )
    rendered = repr(draft)
    assert "alice" not in rendered
    assert "super-secret-value" not in rendered
    assert "user_a" in rendered


def test_authenticated_draft_requires_a_reusable_session_source() -> None:
    with pytest.raises(ValidationError, match="session token source"):
        AuthProfileDraft(
            profile_id="user_a",
            name="User A",
            role="user",
            login_type="UI_FORM",
            login_url="http://shop.test:8000/login",
            session_probe_path="/api/me",
            username_field="username",
            password_field="password",
            session_header="cookie",
            username="alice",
            password="super-secret-value",
        )


def test_anonymous_profile_rejects_credentials() -> None:
    with pytest.raises(ValidationError):
        AuthProfileDraft(
            profile_id="anonymous",
            name="Anonymous",
            role="anonymous",
            login_type="NONE",
            password="must-not-be-here",
        )
