# ADR 003: PostgreSQL as the System of Record

- Status: Accepted
- Date: 2026-11-28
- Deciders: Architecture owner (Phase 0)

## Context

The platform needs a system of record for assessments, scope entries, authentication profiles, discovered assets and routes, tasks and agent runs, action intents and executions, skills and skill versions, CVE records, evidence metadata, hypotheses and findings, model calls, audit events, and report artifacts. The blueprint specifies PostgreSQL for this role because the domain is relational, the audit trail must be append-only and hash-linked, and several services need transactional consistency across multiple rows.

The build plan makes database schema v1 a Phase 0 deliverable: SQLAlchemy 2 models and Alembic migrations for the blueprint's table set, plus an `outbox` table for events and an `objects` table for discovered object identifiers and their owning authentication profile. `audit_events` and `evidence` must be append-only, enforced by a database trigger that rejects `UPDATE` and `DELETE`, with a test proving the trigger fires. The migration must pass `upgrade`, `downgrade`, and `upgrade` again on an empty database. The same PostgreSQL instance also hosts pgvector for retrieval, while large evidence artifacts live in object storage.

Concurrency and integrity are central. The blueprint calls for transactions, optimistic versioning, and scoped resource locks, and warns that two workers must never assume they can safely mutate the same application account. The audit hash chain detects modification but does not prove that the original event was genuine; that distinction must remain visible in the design. The database must therefore provide strong constraints and durable ordering, while services remain responsible for authorization, redaction, and semantic correctness.

## Decision

PostgreSQL is the system of record for all relational domain state. Phase 0 targets a current supported PostgreSQL release with the pgvector extension available; the exact image tag is pinned in the development compose file and in deployment manifests. SQLAlchemy 2 is the persistence toolkit, Alembic owns schema migrations, and every migration must be reversible.

Schema v1 contains the blueprint's tables plus `outbox` and `objects`. Trust-critical fields use typed columns, foreign keys, uniqueness constraints, and check constraints. Flexible payloads that are versioned contracts use `JSONB`, but the database is not used as an untyped dumping ground. Identifiers are opaque strings or UUIDs; timestamps are timezone-aware.

`audit_events` and `evidence` are append-only. A database trigger rejects `UPDATE` and `DELETE` on both tables, and a test proves the rejection. Audit rows carry `prev_hash` and `hash` so the audit service can verify a SHA-256 hash chain. Corrections are made by appending compensating records, never by mutating history.

The `outbox` table is written in the same transaction as the domain state change it describes. Per-assessment monotonic sequence numbers and unique constraints make ordering explicit. Evidence metadata and integrity hashes live in PostgreSQL; evidence bytes live in object storage as defined by ADR 005. pgvector columns and indexes live in the same database as the registry metadata, as defined by ADR 004.

Phase 0 and Phase 1 use a single primary. Read replicas, partitioning, and connection pooling are introduced only when measurements justify them. Database access belongs to services and workers, never to the TUI or agents. Optimistic concurrency columns and scoped locks protect shared resources such as test accounts.

## Alternatives considered

- **SQLite.** SQLite is zero-operations, embedded, and excellent for unit tests. It cannot provide the multi-service concurrency, server-side roles and permissions, robust backup and recovery, or extension ecosystem this platform needs. Its trigger support exists but the operational model does not fit multiple services and workers writing concurrently, and it has no equivalent of pgvector or PostgreSQL full-text search at the required level.
- **MySQL.** MySQL is mature, widely operated, and has strong replication. Its JSON support and extension ecosystem are weaker for this use case, pgvector is unavailable, and transactional DDL and trigger behavior differ from PostgreSQL. Adopting it would also diverge from the documented architecture without a compensating benefit.
- **Document database (for example MongoDB).** A document store offers flexible schemas and horizontal scaling. The domain is highly relational: findings link to evidence, evidence links to executions, executions link to policy decisions, and skills have immutable versions with provenance. Enforcing these relationships in application code would weaken the integrity that deterministic policy and evidence handling depend on. Multi-document transactions exist but are not the natural model here.
- **Event-sourced store as the primary database.** An event store would align with the audit-first design, but it would move every query, constraint, and report into projections that must be rebuilt and operated. PostgreSQL already provides an append-only audit table, an outbox, and relational queries in one system. A dedicated event store is not justified in Phase 0 or Phase 1.

## Consequences

**Positive**

- ACID transactions, foreign keys, uniqueness, and check constraints enforce domain integrity close to the data.
- One database supports relational state, audit records, outbox events, full-text search, and pgvector, reducing operational surface.
- Append-only triggers make history tampering a database-level failure rather than a convention.
- Reversible migrations and a clean `upgrade`, `downgrade`, `upgrade` test give the team a safe schema workflow.
- `JSONB` supports versioned contract payloads without abandoning relational structure for core entities.

**Negative**

- PostgreSQL adds operational work: backups, upgrades, connection management, monitoring, and capacity planning.
- A single primary limits write scaling, and large audit or outbox tables will eventually need partitioning or archival.
- Append-only triggers complicate legitimate corrections; the team must use compensating records and accept that some fixes cannot be edits.
- Running vector search and transactional workloads in one instance creates resource contention that must be monitored.
- Schema migrations require discipline because services, workers, and Temporal activities may be running different code versions during a rollout.

**Follow-up obligations**

- Phase 0: implement schema v1 with SQLAlchemy 2 and Alembic; add `outbox` and `objects`; add the append-only triggers and their test; prove `upgrade`, `downgrade`, `upgrade`; include the schema compatibility gate in CI.
- Phase 1: implement the transactional outbox write path, the audit hash chain and verification command, optimistic concurrency, and scoped resource locks for accounts.
- Phase 2: commit evidence metadata and its audit event in one transaction after the object is stored and verified.
- Phase 7: run backup and restore drills, define retention and archival for audit and outbox data, test migration rollback under load, and review partitioning and connection pooling against measured growth.
- Any change to append-only behavior, table ownership, or the migration policy requires an ADR and a compatibility note.
