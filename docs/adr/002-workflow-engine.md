# ADR 002: Temporal as the Durable Assessment Workflow Engine

- Status: Accepted
- Date: 2026-11-28
- Deciders: Architecture owner (Phase 0)

## Context

The blueprint defines an assessment as a durable state machine rather than a single long-running process. Each task moves through explicit statuses, every transition is persisted, and an interrupted assessment resumes from the last committed workflow event instead of repeating prior actions. Pause, resume, cancellation, retries, and recovery are product requirements, not operational niceties, because assessments can run for a long time and may interact with state-changing endpoints.

The blueprint recommends Temporal for this lifecycle and draws a strict division of responsibility: Temporal controls when a task executes and whether it completed; the agent reasoning component decides what to investigate next; the policy engine decides whether an operation is permitted; the worker performs the authorized operation; and the evidence engine determines what was observed. The build plan reinforces that Temporal must be the only owner of the lifecycle and that LangGraph, if used at all, is limited to bounded reasoning inside a task.

Phase 1 introduces a Temporal workflow with `pause`, `resume`, and `cancel` signals. Activities perform all I/O, including policy evaluation, worker execution, evidence capture, and the persistence of state transitions. The plan requires that a state transition and its outbox event are committed together, that workflow code contains no clock, randomness, or network access, and that secrets enter workflow payloads only as references. The risk register notes Temporal's operational overhead for a small team, which is why workflows must stay thin and be wrapped behind an interface.

## Decision

Temporal is the sole owner of assessment and task lifecycle state. Assessment workflows encode the state machine, ordering, timers, retries, signals, and cancellation. Workflow code is deterministic and free of direct I/O, clock reads, randomness, and provider calls. Every external effect runs in an activity.

Activities perform policy evaluation, worker dispatch, evidence capture, database writes, and outbox publication. A transition activity commits the domain state change and its outbox event in one PostgreSQL transaction. Activity retries are bounded and paired with idempotency keys so that a retried activity cannot duplicate a state-changing operation. Pause and resume are signals that gate progression; cancellation is cooperative and leaves an explicit terminal state. An assessment never ends in an implicit or ambiguous status.

Agent frameworks do not own the lifecycle. LangGraph may be used later for a bounded reasoning graph invoked from inside an activity, but it may not schedule tasks, persist assessment state, or decide completion. The workflow engine is accessed through a `WorkflowEngine` protocol so domain services and tests do not depend directly on the Temporal client. Phase 1 uses the Temporal development server locally. Production topology, high availability, and capacity planning are follow-up obligations, not assumptions embedded in the domain code.

## Alternatives considered

- **Celery.** Celery is a mature task queue with broad adoption and simple deployment. It provides task retries and scheduling, but not durable workflow history, deterministic replay, first-class long-running workflow state, or the same model of signals and cancellation. Building assessment recovery on Celery would mean rebuilding orchestration semantics on top of task-level retries, with a higher risk of duplicated actions after a crash.
- **LangGraph owning the lifecycle.** LangGraph is well suited to bounded agent graphs and stateful reasoning. Letting it own the assessment lifecycle would conflate probabilistic reasoning with durable execution, make recovery and audit harder to reason about, and violate the blueprint's rule that one workflow engine owns state. It is retained only as an optional implementation detail inside an activity.
- **Custom database state machine.** A hand-built state machine over PostgreSQL would avoid a new infrastructure dependency and give complete control. It would also require implementing scheduling, timers, retries, worker heartbeats, cancellation, recovery, workflow versioning, and operational visibility. That is a large correctness burden for a small team, and the result would likely be a less capable Temporal.
- **Cloud-only workflow service.** A managed workflow service would reduce operational load but introduce provider coupling, a network dependency for local lab work, and a second authorization boundary. It is not required for Phase 0 or Phase 1 and can be reconsidered with the production topology.

## Consequences

**Positive**

- Durable history, deterministic replay, retries, timeouts, signals, and recovery are provided by the engine rather than hand-built.
- Lifecycle ownership is unambiguous: agents propose, Temporal orchestrates, policy authorizes, workers execute, and evidence decides.
- Pause, resume, cancel, and resume-after-crash can be tested against a real workflow runtime.
- The database plus outbox remains the domain record; Temporal history explains orchestration and supports recovery.
- Thin workflows keep most logic in testable activities and domain services.

**Negative**

- Temporal adds a server, worker processes, a namespace, and operational knowledge to a small team.
- Workflow determinism constrains how code can evolve; in-flight workflow versioning needs a documented policy.
- Payload size limits and history visibility require care: credentials must never enter workflow payloads or history, only `secret://` references.
- The development server is suitable for local work but is not a production high-availability deployment.
- Activity retries can duplicate side effects unless idempotency is designed explicitly.

**Follow-up obligations**

- Phase 1: implement the assessment workflow, signals, activity timeouts, retry policies, and idempotency keys; wrap Temporal behind `WorkflowEngine` with an in-memory fake for unit tests; add the commit-transition activity that writes database state and outbox together.
- Phase 1 tests: pause mid-run, kill a worker, restart, and confirm the assessment resumes without repeating committed steps; verify that no secret value appears in workflow history.
- Phase 1 onward: keep workflow code free of I/O and enforce that rule in review and tests; pass only references and contract objects across activity boundaries.
- Phase 7: chaos and recovery tests that kill workers, the API, and the Temporal worker at defined points; define workflow versioning, namespace, retention, and production topology.
- Any proposal to let another framework own lifecycle state requires a new ADR and must explain how recovery, audit, and single-owner semantics are preserved.
