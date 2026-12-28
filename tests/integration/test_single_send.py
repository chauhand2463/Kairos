"""PostgreSQL lets exactly one sender take a form action (ADR 022)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from api.app import create_app
from api.deps import get_uow_factory
from api.settings import Settings
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from aihacker_database import UnitOfWorkFactory, make_session_factory
from aihacker_database.repositories import record_intent
from contracts.action import ActionIntent, Target
from contracts.assessment import Assessment
from contracts.enums import (
    ActionType,
    AssessmentState,
    EvidenceType,
    RiskLevel,
    TaskStatus,
)
from contracts.task import Task
from tests.fixtures.samples import sample_engagement_rules

pytestmark = pytest.mark.integration

ASSESSMENT_ID = "asmt_send_1"
ACTION_ID = "act_send_1"
AUTH = {"Authorization": "Bearer test-token"}
PROXY_AUTH = {"Authorization": "Bearer proxy-test-token"}


@pytest.fixture
def factory(migrated_engine: Engine) -> UnitOfWorkFactory:
    factory = UnitOfWorkFactory(make_session_factory(migrated_engine))
    now = datetime.now(UTC)
    rules = sample_engagement_rules()
    grant = rules.authorization.model_copy(update={"expires_at": now + timedelta(hours=1)})
    with factory() as unit:
        unit.assessments.create(
            Assessment(
                assessment_id=ASSESSMENT_ID,
                name="single send",
                state=AssessmentState.EXECUTION,
                engagement_id=rules.engagement_id,
                created_at=now,
                updated_at=now,
            ),
            rules.model_copy(update={"authorization": grant}),
        )
        unit.tasks.create(
            Task(
                task_id="tsk_send_1",
                assessment_id=ASSESSMENT_ID,
                status=TaskStatus.PENDING,
                objective="submit a form",
                auth_profile_id="anonymous",
                risk_level=RiskLevel.STATE_CHANGING,
                expected_evidence=[EvidenceType.HTTP_EXCHANGE],
                created_at=now,
                updated_at=now,
            )
        )
        record_intent(
            unit,
            ActionIntent(
                action_id=ACTION_ID,
                assessment_id=ASSESSMENT_ID,
                task_id="tsk_send_1",
                action_type=ActionType.HTTP_REQUEST,
                target=Target(
                    origin="https://shop.example.test:443", path="/api/orders", method="POST"
                ),
                auth_profile="anonymous",
                risk_level=RiskLevel.STATE_CHANGING,
                purpose="submit a form",
                expected_evidence=["http_exchange"],
            ),
            now=now,
        )
    return factory


def test_only_one_of_many_senders_gets_the_action(factory: UnitOfWorkFactory) -> None:
    def claim(_: int) -> bool | None:
        with factory() as unit:
            return unit.assessments.claim_send(ASSESSMENT_ID, ACTION_ID)

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(claim, range(24)))
    assert sorted(outcomes, key=bool) == [False] * 23 + [True]
    with factory() as unit:
        assert unit.assessments.claim_send(ASSESSMENT_ID, "act_missing") is None
        assert unit.assessments.claim_send("asmt_other", ACTION_ID) is None


def test_the_budget_route_sends_a_form_once(factory: UnitOfWorkFactory, tmp_path: Path) -> None:
    app = create_app(
        Settings(
            database_url="postgresql+psycopg://unused@127.0.0.1:9/unused",
            api_token="test-token",
            proxy_api_token="proxy-test-token",
            token_file=tmp_path / "token",
            vault_path=tmp_path / "vault.bin",
            vault_key_path=tmp_path / "vault.key",
            object_root=tmp_path / "objects",
            worker_url="http://127.0.0.1:9",
            worker_token=None,
        )
    )
    app.dependency_overrides[get_uow_factory] = lambda: factory
    client = TestClient(app)

    def ask(action_id: str = ACTION_ID, *, budget: int = 5, single: bool = True) -> int:
        return client.post(
            f"/proxy/assessments/{ASSESSMENT_ID}/requests",
            headers=PROXY_AUTH,
            json={"action_id": action_id, "max_total": budget, "single_use": single},
        ).status_code

    assert ask("act_missing") == 404
    # No request left: the action was not sent, so it must stay available.
    assert ask(budget=0) == 429
    assert ask() == 200
    assert ask() == 409
    assert ask(single=False) == 200
    with factory() as unit:
        row = unit.assessments.get(ASSESSMENT_ID)
        assert row is not None
        assert row.requests_used == 2
