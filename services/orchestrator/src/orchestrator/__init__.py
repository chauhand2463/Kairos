"""Phase 1 workflow runner package.

Exports are resolved lazily so the deterministic Temporal workflow module can
be imported inside the workflow sandbox without pulling in the database,
HTTP client or runner dependencies.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from orchestrator.runner import Phase1Runner, build_intent, deterministic_id
    from orchestrator.state_machine import can_transition, next_phase1_state
    from orchestrator.worker_client import WorkerClient, WorkerUnavailable

__all__ = [
    "Phase1Runner",
    "WorkerClient",
    "WorkerUnavailable",
    "build_intent",
    "can_transition",
    "deterministic_id",
    "next_phase1_state",
]

_EXPORTS: dict[str, str] = {
    "Phase1Runner": "orchestrator.runner",
    "build_intent": "orchestrator.runner",
    "deterministic_id": "orchestrator.runner",
    "can_transition": "orchestrator.state_machine",
    "next_phase1_state": "orchestrator.state_machine",
    "WorkerClient": "orchestrator.worker_client",
    "WorkerUnavailable": "orchestrator.worker_client",
}


def __getattr__(name: str) -> Any:
    module_name = _EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    return getattr(importlib.import_module(module_name), name)
