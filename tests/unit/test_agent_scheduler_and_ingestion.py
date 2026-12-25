"""Routing-key mapping and CLI contract for the two previously empty packages."""

from __future__ import annotations

import pytest
from agent_scheduler import DEFAULT_TASK_KIND, ROLE_TASK_KINDS, task_kind_for_role
from knowledge_ingestion import IngestionReport, main

from contracts.enums import AgentRole


def test_every_agent_role_has_a_routing_key_and_the_tester_is_the_pentester() -> None:
    assert set(ROLE_TASK_KINDS) == set(AgentRole)
    assert task_kind_for_role(AgentRole.TESTER) == DEFAULT_TASK_KIND == "pentester"


def test_unknown_or_missing_roles_fall_back_to_the_pentester_route() -> None:
    assert task_kind_for_role(None) == "pentester"
    assert task_kind_for_role("not-a-role") == "pentester"
    assert task_kind_for_role("recon") == ROLE_TASK_KINDS[AgentRole.RECON]


def test_refresh_cli_requires_a_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AIHACKER_DATABASE_URL", raising=False)
    assert main([]) == 2


def test_ingestion_report_is_not_ok_when_any_product_failed() -> None:
    clean = IngestionReport(refreshed=("nginx",), failed=(), skipped=0, finished_at=_now())
    broken = IngestionReport(refreshed=(), failed=("apache",), skipped=0, finished_at=_now())
    assert clean.ok is True
    assert broken.ok is False


def _now():  # type: ignore[no-untyped-def]
    from datetime import UTC, datetime

    return datetime(2026, 12, 25, tzinfo=UTC)
