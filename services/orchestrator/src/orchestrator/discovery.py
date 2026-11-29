"""Pure, bounded discovery of passive HTTP targets from authorized rules.

This module never resolves DNS, opens a socket, or reads a target body. It only
turns already-authorized engagement rules into a deterministic, capped set of
GET targets. The worker and egress proxy remain the sole target-network path.
"""

from __future__ import annotations

from policy_engine.validators import path_allowed

from contracts.action import Target
from contracts.assessment import EngagementRules

MAX_DISCOVERY_TARGETS = 8


def discover_passive_targets(
    rules: EngagementRules, *, limit: int = MAX_DISCOVERY_TARGETS
) -> list[Target]:
    """Return a sorted, capped set of in-scope passive GET targets.

    Excluded paths win over allowed paths through the same ``path_allowed``
    predicate used by the policy engine. Wildcard origins are ignored here:
    the runner only probes a concrete origin that preflight has already checked.
    """

    if limit < 1:
        return []
    origins = sorted({origin for origin in rules.target.origins if "*" not in origin})
    if not origins:
        return []
    paths = sorted(
        {path for path in rules.target.allowed_paths if path and path_allowed(rules, path)}
    )
    return [Target(origin=origins[0], path=path, method="GET") for path in paths[:limit]]
