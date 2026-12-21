"""Control-plane side of the tool gateway (ADR 016).

Every answer re-reads the grant, the assessment and the engagement rules, so a
cancelled assessment or an expired authorization stops a running tool.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from policy_engine.evaluator import POLICY_VERSION
from policy_engine.gateway import (
    TOOL_CAPABILITIES,
    dns_violations,
    tool_grant_violations,
    web_violations,
)

from aihacker_database import RecordNotFound, UnitOfWork, UnitOfWorkFactory
from aihacker_database.asm_repositories import ToolGrantRecord
from contracts.assessment import EngagementRules
from contracts.enums import AssessmentState, Decision, ErrorCode
from contracts.gateway import GatewayQuestion, GatewayResult, GatewaySession, GatewayVerdict

MAX_GRANT_SECONDS = 3600
MAX_RATE_WAIT_SECONDS = 20.0
_ACTOR = "tool-gateway"
# Not before the operator starts the assessment, and not once it is wrapping up.
_TOOL_STATES = frozenset({AssessmentState.DISCOVERY, AssessmentState.EXECUTION})


class GrantRejected(PermissionError):
    """The grant is unknown, expired or revoked, or policy refused to issue it."""


@dataclass(frozen=True, slots=True)
class GrantDecision:
    """An audited answer to "may this tool run?". ``issued`` is None for no."""

    decision_id: str
    reasons: tuple[str, ...]
    issued: IssuedGrant | None


@dataclass(frozen=True, slots=True, repr=False)
class IssuedGrant:
    """``token`` is returned once and never stored."""

    grant_id: str
    decision_id: str
    token: str
    expires_at: datetime

    def __repr__(self) -> str:
        return f"IssuedGrant(grant_id={self.grant_id!r}, expires_at={self.expires_at!r})"


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class GatewayService:
    def __init__(
        self,
        uow_factory: UnitOfWorkFactory,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._uow_factory = uow_factory
        self._clock = clock or (lambda: datetime.now(UTC))

    def issue_grant(
        self, assessment_id: str, task_id: str, tool_id: str, *, ttl_seconds: int = 900
    ) -> IssuedGrant:
        """Authorize one tool run. The decision id belongs on its ``ToolRun``."""

        with self._uow_factory() as unit:
            decision = self.decide_grant(
                unit, assessment_id, task_id, tool_id, ttl_seconds=ttl_seconds
            )
        # Raised after commit so that the denial stays in the audit chain.
        if decision.issued is None:
            raise GrantRejected("; ".join(decision.reasons))
        return decision.issued

    def decide_grant(
        self, unit: UnitOfWork, assessment_id: str, task_id: str, tool_id: str, *, ttl_seconds: int
    ) -> GrantDecision:
        """``issue_grant`` inside a caller's transaction, with refusals as a value."""

        if not 1 <= ttl_seconds <= MAX_GRANT_SECONDS:
            raise ValueError(f"ttl_seconds must be between 1 and {MAX_GRANT_SECONDS}")
        now = self._clock()
        decision_id = f"dec_{uuid.uuid4().hex}"
        issued: IssuedGrant | None = None
        row = unit.assessments.get(assessment_id)
        rules = unit.assessments.get_rules(assessment_id)
        task = unit.tasks.get(task_id)
        if row is None or rules is None or task is None or task.assessment_id != assessment_id:
            raise RecordNotFound(f"assessment {assessment_id!r} or task {task_id!r} not found")
        reasons = self._activity_reasons(unit, assessment_id, rules, now)
        reasons += [
            f"{item.code.value}: {item.message}"
            for item in tool_grant_violations(rules, tool_id, now=now)
        ]
        self._audit(
            unit, assessment_id, decision_id, reasons, now, {"tool_id": tool_id}, "tool_grant"
        )
        if not reasons:
            token = secrets.token_urlsafe(32)
            grant = ToolGrantRecord(
                grant_id=f"grt_{uuid.uuid4().hex}",
                engagement_id=row.assessment.engagement_id,
                assessment_id=assessment_id,
                task_id=task_id,
                tool_id=tool_id,
                capability=TOOL_CAPABILITIES[tool_id],
                created_at=now,
                # A grant never outlives the authorization behind it.
                expires_at=min(
                    now + timedelta(seconds=ttl_seconds), rules.authorization.expires_at
                ),
                revoked_at=None,
            )
            unit.tool_grants.create(grant, token_sha256=token_digest(token))
            issued = IssuedGrant(grant.grant_id, decision_id, token, grant.expires_at)
        return GrantDecision(decision_id, tuple(reasons), issued)

    def revoke_grant(self, grant_id: str) -> None:
        with self._uow_factory() as unit:
            unit.tool_grants.revoke(grant_id, now=self._clock())

    def session(self, token: str) -> GatewaySession:
        with self._uow_factory() as unit:
            grant = self._live_grant(unit, token, self._clock())
            rules = self._rules(unit, grant)
            return GatewaySession(
                grant_id=grant.grant_id,
                assessment_id=grant.assessment_id,
                tool_id=grant.tool_id,
                capability=grant.capability,
                max_concurrent_requests=rules.constraints.max_concurrent_requests,
                expires_at=grant.expires_at,
            )

    def decide(self, token: str, question: GatewayQuestion) -> GatewayVerdict:
        now = self._clock()
        decision_id = f"dec_{uuid.uuid4().hex}"
        with self._uow_factory() as unit:
            grant = self._live_grant(unit, token, now)
            rules = self._rules(unit, grant)
            reasons = self._activity_reasons(unit, grant.assessment_id, rules, now)
            if question.dns is not None:
                violations = dns_violations(rules, grant.capability, question.dns, now=now)
            elif question.web is not None:
                violations = web_violations(rules, grant.capability, question.web, now=now)
            else:  # pragma: no cover - the contract requires exactly one
                raise ValueError("empty gateway question")
            reasons += [f"{item.code.value}: {item.message}" for item in violations]
            wait = 0.0
            if question.web is not None and not question.web.resolved_ips and not reasons:
                # Permission to resolve only. The connection is asked for, counted
                # and audited separately once its addresses are known.
                return GatewayVerdict(
                    decision_id=decision_id,
                    decision=Decision.ALLOW,
                    reasons=["LOOKUP_ONLY: ask again with resolved addresses"],
                )
            if not reasons:
                wait, reasons = self._reserve(unit, grant.assessment_id, rules)
            self._audit(
                unit,
                grant.assessment_id,
                decision_id,
                reasons,
                now,
                {
                    "question": question.model_dump(mode="json", exclude_none=True),
                    "grant_id": grant.grant_id,
                    "tool_id": grant.tool_id,
                },
                "tool_egress",
            )
        return GatewayVerdict(
            decision_id=decision_id,
            decision=Decision.DENY if reasons else Decision.ALLOW,
            reasons=reasons or ["WITHIN_SCOPE: destination and limits verified"],
            wait_ms=0 if reasons else round(wait * 1000),
        )

    def record(self, token: str, result: GatewayResult) -> None:
        """Audit what happened, even when the grant ended in the meantime."""

        with self._uow_factory() as unit:
            grant = unit.tool_grants.find(token_digest(token))
            if grant is None:
                raise GrantRejected("unknown tool grant")
            unit.audit.append(
                event_type="GATEWAY_RESULT",
                actor=_ACTOR,
                action="tool_egress",
                timestamp=self._clock(),
                assessment_id=grant.assessment_id,
                payload={
                    **result.model_dump(mode="json", exclude={"schema_version"}),
                    "grant_id": grant.grant_id,
                },
            )

    @staticmethod
    def _live_grant(unit: UnitOfWork, token: str, now: datetime) -> ToolGrantRecord:
        grant = unit.tool_grants.find(token_digest(token))
        if grant is None or grant.revoked_at is not None or grant.expires_at <= now:
            raise GrantRejected("unknown, expired or revoked tool grant")
        return grant

    @staticmethod
    def _rules(unit: UnitOfWork, grant: ToolGrantRecord) -> EngagementRules:
        rules = unit.assessments.get_rules(grant.assessment_id)
        if rules is None:
            raise GrantRejected("assessment has no engagement rules")
        return rules

    @staticmethod
    def _activity_reasons(
        unit: UnitOfWork, assessment_id: str, rules: EngagementRules, now: datetime
    ) -> list[str]:
        row = unit.assessments.get(assessment_id)
        if row is None or row.paused or row.assessment.state not in _TOOL_STATES:
            return [f"{ErrorCode.ASSESSMENT_INTERRUPTED.value}: assessment is not active"]
        started_at = row.started_at or row.assessment.created_at
        if (now - started_at).total_seconds() >= rules.constraints.max_total_duration_seconds:
            return [f"{ErrorCode.RESOURCE_LIMIT_EXCEEDED.value}: total duration exceeded"]
        return []

    @staticmethod
    def _reserve(
        unit: UnitOfWork, assessment_id: str, rules: EngagementRules
    ) -> tuple[float, list[str]]:
        """Take a rate slot, then one request from the assessment's budget."""

        code = ErrorCode.RESOURCE_LIMIT_EXCEEDED.value
        wait = unit.tool_grants.reserve_rate(
            assessment_id,
            rate=rules.constraints.max_requests_per_second,
            max_wait=MAX_RATE_WAIT_SECONDS,
        )
        if wait is None:
            return 0.0, [f"{code}: rate limit queue is full"]
        used = unit.assessments.increment_requests(
            assessment_id, max_total=rules.constraints.max_total_requests
        )
        if used is None:
            return 0.0, [f"{code}: request budget exhausted"]
        return wait, []

    @staticmethod
    def _audit(
        unit: UnitOfWork,
        assessment_id: str,
        decision_id: str,
        reasons: list[str],
        now: datetime,
        payload: dict[str, Any],
        action: str,
    ) -> None:
        decision = Decision.DENY if reasons else Decision.ALLOW
        unit.audit.append(
            event_type="POLICY_DECISION",
            actor=_ACTOR,
            action=action,
            timestamp=now,
            assessment_id=assessment_id,
            decision=decision.value,
            policy_version=POLICY_VERSION,
            payload={**payload, "decision_id": decision_id, "reasons": reasons},
        )
