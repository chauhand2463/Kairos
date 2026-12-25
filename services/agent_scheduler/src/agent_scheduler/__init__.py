"""Agent scheduling: which model-routing task kind serves which agent role.

Agents propose, never execute. The scheduler's job here is deliberately
narrow and deterministic: map an ``AgentRole`` (or a skill reference) to the
``task_models`` routing key used by the model gateway, so an operator can
route, say, ``pentester`` to one provider and ``triage`` to another without
any code change.

No sockets, no worker imports, no execution: this package is scheduling
policy only.
"""

from __future__ import annotations

from contracts.enums import AgentRole

__all__ = ["DEFAULT_TASK_KIND", "ROLE_TASK_KINDS", "task_kind_for_role"]

# The platform's default model-routing task kind. The hypothesis/probe agent
# is the pentester role; providers.json ``task_models.pentester`` therefore
# controls which provider serves it.
DEFAULT_TASK_KIND = "pentester"

# Per-role routing keys. Roles without an entry fall back to DEFAULT_TASK_KIND.
ROLE_TASK_KINDS: dict[AgentRole, str] = {
    AgentRole.PLANNER: "planning",
    AgentRole.RECON: "recon",
    AgentRole.RESEARCHER: "research",
    AgentRole.TESTER: DEFAULT_TASK_KIND,
    AgentRole.VALIDATOR: "validation",
    AgentRole.REPORTER: "reporting",
}


def task_kind_for_role(role: AgentRole | str | None) -> str:
    """Resolve the routing task kind for an agent role.

    Unknown or None roles resolve to the default pentester kind so a missing
    mapping can never silently drop an agent from its configured route.
    """

    if role is None:
        return DEFAULT_TASK_KIND
    if isinstance(role, AgentRole):
        return ROLE_TASK_KINDS.get(role, DEFAULT_TASK_KIND)
    try:
        return ROLE_TASK_KINDS.get(AgentRole(str(role).upper()), DEFAULT_TASK_KIND)
    except ValueError:
        return DEFAULT_TASK_KIND
