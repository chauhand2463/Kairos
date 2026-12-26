"""Deterministic policy evaluation returning signed PolicyDecision contracts."""

from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from contracts.action import ActionIntent
from contracts.assessment import AuthProfile, EngagementRules
from contracts.enums import Decision, RiskLevel
from contracts.policy import PolicyDecision
from policy_engine.validators import Violation, intent_violations, is_declared_login

POLICY_VERSION = "policy-1.2.0"


@dataclass(frozen=True, slots=True)
class NetFacts:
    """Resolved network observations provided by preflight or the egress proxy."""

    resolved_ips: tuple[str, ...] = ()
    redirect_depth: int = 0


@dataclass(frozen=True, slots=True)
class UsageState:
    """Current usage counters tracked deterministically outside the model."""

    requests_used: int = 0


def evaluate(
    intent: ActionIntent,
    rules: EngagementRules,
    usage: UsageState,
    net: NetFacts,
    now: datetime,
    *,
    decision_id: str | None = None,
    max_redirect_depth: int = 5,
    require_approval_for: Iterable[RiskLevel] = (),
    login: AuthProfile | None = None,
) -> PolicyDecision:
    """Evaluate an ActionIntent deterministically against EngagementRules and NetFacts."""

    violations: list[Violation] = []
    if net.redirect_depth > max_redirect_depth:
        from contracts.enums import ErrorCode

        violations.append(
            Violation(
                code=ErrorCode.SCOPE_VIOLATION,
                message=f"redirect depth {net.redirect_depth} exceeds limit {max_redirect_depth}",
            )
        )

    if net.resolved_ips:
        for ip in net.resolved_ips:
            violations.extend(
                intent_violations(
                    rules,
                    intent,
                    now=now,
                    resolved_address=ip,
                    requests_used=usage.requests_used,
                    login=login,
                )
            )
    else:
        violations.extend(
            intent_violations(
                rules,
                intent,
                now=now,
                resolved_address=None,
                requests_used=usage.requests_used,
                login=login,
            )
        )

    deduped_reasons = list(
        dict.fromkeys(f"{item.code.value}: {item.message}" for item in violations)
    )
    resolved_id = decision_id or f"dec_{uuid.uuid4().hex[:16]}"
    if deduped_reasons:
        return PolicyDecision(
            decision_id=resolved_id,
            intent_id=intent.action_id,
            assessment_id=intent.assessment_id,
            decision=Decision.DENY,
            reasons=deduped_reasons,
            policy_version=POLICY_VERSION,
            decided_at=now,
        )

    approval_levels = frozenset(require_approval_for)
    if intent.risk_level in approval_levels:
        return PolicyDecision(
            decision_id=resolved_id,
            intent_id=intent.action_id,
            assessment_id=intent.assessment_id,
            decision=Decision.NEEDS_APPROVAL,
            reasons=[f"APPROVAL_REQUIRED: risk level {intent.risk_level.value} requires approval"],
            policy_version=POLICY_VERSION,
            decided_at=now,
        )

    reasons = ["WITHIN_SCOPE: origin, path, range, profile, and budget verified"]
    if is_declared_login(intent, login):
        reasons.append(f"DECLARED_LOGIN: recorded by the operator for {intent.auth_profile!r}")
    return PolicyDecision(
        decision_id=resolved_id,
        intent_id=intent.action_id,
        assessment_id=intent.assessment_id,
        decision=Decision.ALLOW,
        reasons=reasons,
        policy_version=POLICY_VERSION,
        decided_at=now,
    )
