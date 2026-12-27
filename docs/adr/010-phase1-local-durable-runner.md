# ADR 010: Phase 1 Local Durable Runner Before Temporal Integration

- Status: Accepted
- Date: 2026-11-29
- Deciders: Architecture owner (Phase 1 walking skeleton)

## Context

ADR 002 selected Temporal as the sole owner of durable assessment lifecycle state and made it a Phase 1 obligation. The Phase 1 build in this repository has a narrower immediate goal: deliver a truthful, end-to-end walking skeleton that creates and authorizes an assessment, runs a bounded set of policy-approved passive HTTP GETs through the isolated worker/proxy, stores hashed evidence, emits ordered events, and never renders incomplete work as clean.

The local environment does not yet have a Temporal server deployment, namespace policy, workflow-versioning policy, or a tested Temporal container in `docker-compose.dev.yml`. Claiming Temporal is implemented without those pieces would make `STATUS.md` and the TUI show a workflow capability that does not exist. It would also violate the standing rule that a failed or partial run must never look clean.

The lifecycle requirements that matter for the walking skeleton are already expressible as a deterministic state machine over committed PostgreSQL state:

`CREATED → PREFLIGHT → AUTHORIZED → EXECUTION → COMPLETED`

with `BLOCKED`, `FAILED` and `CANCELLED` as explicit terminal states. The database repository layer provides advisory-locked audit and outbox appends, and the runner can use idempotency keys plus expected-state transitions to avoid duplicating tasks or executions after a restart.

This ADR records a conflict with ADR 002's Phase 1 timing, as required by `CLAUDE.md`, rather than silently reinterpreting that decision.

## Decision

The Phase 1 walking skeleton uses a **local durable runner** (`services/orchestrator`) as the provisional lifecycle owner:

1. PostgreSQL is the durable record of assessment state, tasks, executions, audit events and outbox events.
2. `services/orchestrator/src/orchestrator/state_machine.py` is the pure, deterministic transition authority. It owns no I/O, clock, randomness or network access.
3. `services/orchestrator/src/orchestrator/runner.py` polls non-terminal, unpaused assessments and advances each stage through one transaction per committed transition. A restart resumes from the last committed state.
4. Deterministic IDs derived from assessment ID, target origin/path and stage are used for every passive task/action so a retried runner cannot create duplicate work.
5. The runner talks only to the worker control API. Target traffic still traverses the scope-aware egress proxy exclusively.
6. Temporal remains the target architecture from ADR 002. The local runner is explicitly labelled `local-durable-runner`, not Temporal, in the API health response (`workflow_engine`), documentation and TUI.
7. A future Temporal adapter must reuse the same contracts, state machine, repository boundary and idempotency keys. It requires a new deployment decision (namespace, versioning, retention, recovery tests) before any status or UI claim changes.

## Alternatives considered

- **Deploy Temporal for the walking skeleton now.** Rejected for this increment because it adds infrastructure that is not yet validated in this repo and would make the local gate misleading. It remains the planned production direction.
- **Use an in-memory runner with no durable state.** Rejected because a crash or restart would leave an assessment ambiguous, and an incomplete run could render as clean.
- **Let the API advance the workflow inline.** Rejected because it couples lifecycle progress to a client request, obscures pause/resume semantics, and makes recovery harder to reason about.

## Consequences

**Positive**

- The Phase 1 vertical slice can be verified honestly on this machine before new infrastructure is introduced.
- Lifecycle rules are pure and testable; state, audit and outbox writes remain in one transaction.
- The API health response and UI report `local-durable-runner` rather than `Temporal`, so no capability is overstated.
- The runner can be replaced by a Temporal adapter without changing the API contract or TUI.

**Negative**

- Timers, durable workflow history, native signals, retry policies and workflow versioning are not available yet.
- Operational recovery has been demonstrated only at the database/idempotency level, not with Temporal replay.
- ADR 002's Phase 1 obligation is deferred; closing it requires the Temporal deployment follow-up and a revision to this ADR or a new superseding ADR.

## Follow-up obligations

- Add a Temporal adapter and development-server deployment behind the same workflow interface.
- Test pause mid-run, kill/restart recovery, and no duplicated committed actions against the real workflow runtime.
- Keep workflow code free of I/O, clock calls and randomness.
- Update `STATUS.md`, API health and the TUI only when Temporal is actually running.

## Implementation status (2026-12-27)

**Reconciled for the dev stack.** `docker-compose.dev.yml` sets
`KAIROS_WORKFLOW_ENGINE: local-durable-runner`, matching the settings default and
ADR 010, so the health response no longer reports a Temporal capability that is
not implemented. A Temporal dev container is present in the compose file, but no
Temporal workflow adapter exists; the runner remains the local durable runner.
Deploying a Temporal-backed adapter still requires the follow-up obligations
above and a revision to this ADR or a new superseding ADR.
