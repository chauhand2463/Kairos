"""The egress proxy carries its own token and cannot start or read assessments."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from api.app import create_app
from api.deps import get_assessment_service
from api.settings import Settings
from fastapi.testclient import TestClient

from contracts.api_models import AssessmentDetail
from tests.fixtures.samples import sample_assessment, sample_engagement_rules

_AUTH_PAYLOAD: dict[str, Any] = {
    "name": "scan",
    "target_origins": ["http://aegis-shop:8000"],
    "allowed_paths": ["/"],
    "approved_by": "security-owner",
    "permitted_profiles": ["anonymous"],
    "expires_at": "2027-12-28T00:00:00+00:00",
}


class _AcceptingAssessmentService:
    """No persistence here: this test covers credentials and request validation."""

    def create(self, _request: Any) -> AssessmentDetail:
        return AssessmentDetail(
            assessment=sample_assessment(),
            rules=sample_engagement_rules(),
        )


class _NoopEventHub:
    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None


def _client() -> TestClient:
    settings = Settings(
        database_url="postgresql+psycopg://user:pass@localhost/db",
        api_token="operator-token",
        proxy_api_token="proxy-token",
        token_file=Path("unused-token"),
        vault_path=Path("unused-vault"),
        vault_key_path=Path("unused-key"),
        object_root=Path("unused-objects"),
        worker_url="http://127.0.0.1:9",
        worker_token=None,
    )
    app = create_app(settings)
    app.dependency_overrides[get_assessment_service] = lambda: _AcceptingAssessmentService()
    app.state.event_hub = _NoopEventHub()
    return TestClient(app)


def test_proxy_token_cannot_start_assessments() -> None:
    with _client() as client:
        proxy_headers = {"Authorization": "Bearer proxy-token"}
        operator_headers = {"Authorization": "Bearer operator-token"}
        # The proxy token cannot create an assessment.
        create = client.post(
            "/assessments",
            json=_AUTH_PAYLOAD,
            headers=proxy_headers,
        )
        assert create.status_code == 401
        # The operator token can.
        created = client.post(
            "/assessments",
            json=_AUTH_PAYLOAD,
            headers=operator_headers,
        )
        assert created.status_code == 201, created.text
        assert created.json()["assessment"]["assessment_id"] == "asmt_001"


def test_the_proxy_token_must_differ_from_the_operator_token() -> None:
    with pytest.raises(ValueError, match="proxy_api_token must differ"):
        Settings(
            database_url="postgresql+psycopg://user:pass@localhost/db",
            api_token="same-token",
            proxy_api_token="same-token",
            token_file=Path("unused-token"),
            vault_path=Path("unused-vault"),
            vault_key_path=Path("unused-key"),
            object_root=Path("unused-objects"),
            worker_url="http://127.0.0.1:9",
            worker_token=None,
        )
