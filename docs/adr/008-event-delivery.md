# ADR 008: Transactional Outbox and Temporal History for Event Delivery

- Status: Accepted
- Date: 2026-11-28
- Deciders: Architecture owner (Phase 0)

## Context

The TUI and API clients need a live, ordered view of assessment progress: task status changes, policy decisions, evidence captures, and workflow transitions. The blueprint requires that the TUI receive real events and never fabricate progress. The build plan specifies a transactional outbox: in the same database transaction that changes state, insert an outbox row containing an event identifier, assessment identifier, per-assessment monotonic sequence number, event type, and payload. A relay publishes outbox rows to a WebSocket hub, and clients reconnect with `?since_seq=N` so they do not miss events. Emitting events from memory only, or updating the database and publishing as two separate steps, is explicitly prohibited.

Temporal history provides durable workflow execution records, retries, signals, and recovery. It is authoritative for orchestration, but it is not a general client event bus: its visibility model, retention, and payload semantics serve workflow recovery rather than UI fan-out. The blueprint recommends Temporal events plus a transactional outbox, with NATS considered later. The build plan scopes the outbox and WebSocket hub to Phase 1 and defers NATS and other brokers beyond the MVP.

Phase 0 freezes the outbox schema and its ordering rules so Phase 1 can implement the relay without rework. The design must survive a crash between database commit and publish, a relay restart, a client disconnect, and multiple readers. It must also avoid a dual-write architecture in which the database and an event broker can disagree about what happened.

## Decision

For Phase 0 and Phase 1, the transactional outbox in PostgreSQL is the sole source of client-facing domain events. Every state change that clients must observe writes its domain rows and one or more outbox rows in the same transaction. Each outbox row carries `event_id`, `assessment_id`, a per-assessment monotonic `seq`, event type, schema version, payload, and creation time. The pair `(assessment_id, seq)` is unique. Sequence allocation happens inside the transaction under a per-assessment counter or lock so concurrent writers cannot reuse or skip a sequence in a way that breaks ordering.

A relay reads unpublished outbox rows in assessment and sequence order, publishes them to the WebSocket hub, and marks them published. Delivery is at least once; consumers deduplicate by `event_id`. Ordering is guaranteed per assessment by `seq`, not globally across assessments. A client that reconnects with `since_seq=N` receives every event after `N` before live delivery resumes. If a gap is detected or the retained window no longer covers the requested sequence, the client refetches an API snapshot and continues from a known sequence rather than assuming continuity.

Temporal history is authoritative for workflow orchestration and recovery. It is not the client event bus, and clients do not read Temporal visibility directly. Workflow activities persist state changes and their outbox rows together, so Temporal's view of completion and the domain record cannot diverge silently. The outbox is not written from workflow memory, and the database and a broker are never updated as two independent steps.

The event publisher and subscriber are defined behind an `EventBus` or `EventPublisher` protocol. Phase 1 uses a PostgreSQL-backed relay and a single API instance with a WebSocket hub. NATS is the considered next step for multi-instance fan-out and higher event volume; it would consume the same outbox rows with the same event identifiers and sequences, and consumers would remain unchanged. Kafka and Redis Streams are not introduced in Phase 0 or Phase 1.

## Alternatives considered

- **Direct in-memory publish/subscribe.** This is the simplest design and has the lowest latency. It loses events on process crash, cannot replay after reconnect, and violates the requirement that the TUI never fabricates progress. It is rejected for domain events, though in-process callbacks may still be used inside a single service for non-durable notifications.
- **Kafka.** Kafka provides a durable, replayable log with high throughput and a mature ecosystem. It requires a cluster, schema and consumer management, retention tuning, and another authorization boundary. For per-assessment UI events in Phase 0 and Phase 1, that operational cost is not justified. It could be reconsidered if event volume, analytics, or cross-service replay requirements grow.
- **Redis Streams.** Redis Streams offer a lightweight append-only log, consumer groups, and low latency. They add another stateful service and introduce persistence and retention questions. Using Redis as the event source would create a dual-write risk with PostgreSQL unless it is fed from the outbox, in which case it provides less benefit than NATS for the intended fan-out role.
- **NATS immediately.** NATS is lightweight and well suited to publish/subscribe and request/reply. Introducing it in Phase 0 would add a service before the outbox and WebSocket path is proven, and would not remove the need for a durable outbox. It remains the preferred later fan-out layer behind the same protocol.

## Consequences

**Positive**

- Domain state and client events commit atomically, eliminating the classic lost-event or phantom-event failure modes.
- Clients can reconnect with `since_seq` and replay missed events in order.
- The design works with the existing PostgreSQL deployment and requires no new broker in Phase 0 or Phase 1.
- At-least-once delivery plus consumer deduplication is simple to reason about and test.
- The outbox and Temporal history have distinct, documented responsibilities.

**Negative**

- The relay adds latency compared with in-memory publication, and polling or change notification must be tuned.
- The outbox table grows and requires retention, archival, and vacuum management.
- A single relay and a single WebSocket hub limit throughput and availability until a fan-out layer is added.
- Delivery is at least once, so every consumer must be idempotent by `event_id`.
- Event schema evolution requires versioning, compatibility checks, and consumer updates.
- Running both Temporal history and an outbox means two records exist; their roles must remain clearly separated to avoid treating either as a second source of truth for client state.

**Follow-up obligations**

- Phase 0: include the outbox table, sequence constraints, and event schema in schema v1 and the schema compatibility gate.
- Phase 1: implement the relay, WebSocket hub, `since_seq` resume, and consumer deduplication; add tests that kill the relay between commit and publish, that reconnect after disconnect, and that prove no event is delivered without a committed state change.
- Phase 1 onward: emit audit events and outbox events in the same transaction where both are required; never publish from memory or dual-write to a broker.
- Phase 7: measure relay lag and outbox growth; add retention, partitioning, and load tests; define the multi-instance hub strategy.
- Introduce NATS only behind the event protocol, with a backfill or replay plan, unchanged event identifiers and sequences, and a new ADR. Do not run PostgreSQL and a broker as independent writers.
