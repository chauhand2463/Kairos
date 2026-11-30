"""Unit tests for Phase 1 API input contracts."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from contracts.api_models import AuthProfileDraft, CreateAssessmentRequest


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
