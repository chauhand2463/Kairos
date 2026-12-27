# ADR 005: MinIO / S3-Compatible Object Storage for Evidence and Skill Packages

- Status: Accepted
- Date: 2026-11-28
- Deciders: Architecture owner (Phase 0)

## Context

Evidence is a first-class subsystem, not a reporting feature. The blueprint separates evidence metadata from evidence bytes: PostgreSQL holds identifiers, relationships, status, hashes, and searchable attributes, while object storage holds full captures, browser traces, screenshots, large attachments, and report artifacts. Evidence must support encryption in transit and at rest, content hashing, access control, retention policies, audit events, redacted reporting views, and immutable or versioned published artifacts. Sensitive bodies must never be placed directly into model traces.

The build plan puts MinIO in the Phase 0 compose environment as the S3-compatible object store. The ingestion design stores raw source documents by the SHA-256 of their bytes, keyed and deduplicated by content. The evidence capture design writes bytes to a temporary key, computes the hash, copies to a content-addressed key, verifies the copy, and only then commits the metadata row and audit event in one transaction. An item is not complete until it is stored and verified. Skill packages are built as tarballs, hashed, signed, and stored immutably; the registry verifies the signature on every load.

The platform must work locally against isolated labs and be deployable to an S3-compatible service without changing application code. Object storage is not a substitute for the system of record, and a stored hash proves integrity of the bytes, not the truth of the observation. Those responsibilities stay with PostgreSQL, the evidence service, and the validator.

## Decision

MinIO is the local and development object store, and the platform uses the S3 API as its storage contract. Production deployments may use MinIO or another S3-compatible service behind the same interface. An `ObjectStore` protocol provides put, get, stat, copy, delete, and presigned-URL operations, with an in-memory fake for unit tests.

Buckets are separated by data class: evidence, skill packages, report artifacts, and raw knowledge sources. Bucket policies follow least privilege per service. No bucket is publicly readable. Access uses short-lived credentials from the SecretStore and short-lived presigned URLs for controlled downloads.

Immutable objects are content-addressed by SHA-256. The write path streams to a temporary key, computes and verifies the hash and size, promotes the object to its content-addressed key, and only then commits metadata and the audit event in one PostgreSQL transaction. Unreferenced or incomplete objects are never presented as evidence and are removed by a controlled orphan sweep. Mutable references, status, and retention decisions live in PostgreSQL.

Encryption is required in transit with TLS and at rest with server-side encryption and encrypted volumes. Object metadata and keys never contain credentials, session values, or personal data. Redacted derivatives are stored under separate keys and never overwrite originals. Versioning and object lock or retention controls are enabled where the storage backend supports them, especially for published skill packages and finalized evidence. Retention follows the engagement and data-lifecycle policy; deletion is an audited, policy-driven operation, not an ad hoc bucket cleanup.

Skill packages are stored as immutable, content-addressed tarballs with their signatures and hashes recorded in the registry. The registry verifies both hash and signature on load and refuses tampered or revoked packages. Report artifacts may be regenerated, but a published report version is retained with the evidence it cites.

### Implementation note (2026-11-29): container image distribution

The architecture decision is unchanged: the platform speaks the S3 API and treats the object store as a replaceable service. The *distribution* of the local MinIO image changed upstream. MinIO removed `minio/minio` from Docker Hub in September 2026, and anonymous pulls from `quay.io/minio/minio` now return `401 UNAUTHORIZED`. The Phase 0 compose file therefore runs `pgsty/silo:RELEASE.2026-11-12T00-00-00Z`, a maintained fork of the archived MinIO community server that preserves the `MINIO_*` environment variables, on-disk format, S3 routes, and console on `:9001`. The pinned image was started and its `/minio/health/live` healthcheck passed on 2026-11-29. This is a local-development distribution substitution, not a change to the `ObjectStore` contract; a production deployment may use any S3-compatible service behind that interface.

## Alternatives considered

- **Local filesystem.** A local filesystem is simple and fast and needs no service. It provides no durable replication, no object-level access control, no presigned access, no object lock or lifecycle policy, and poor isolation between services. Path traversal, permission mistakes, and shared volumes make it unsuitable for tamper-evident evidence. It is acceptable only for ephemeral test scratch space.
- **Direct cloud S3.** Managed S3 offers durability, lifecycle policies, key management, and object lock. It introduces egress cost, vendor coupling, and a network dependency that conflicts with local, offline lab work. It remains a valid production target behind the S3 API, but it is not the Phase 0 default.
- **Database blobs.** Storing evidence bytes in PostgreSQL `bytea` or large objects would make metadata and bytes transactional in one system. It would also bloat the system of record, make large traces and screenshots expensive to stream, couple evidence growth to database backup and restore time, and complicate retention. This is rejected for captures and artifacts.
- **Shared network filesystem.** An NFS or SMB share would provide a familiar file interface across workers. It lacks the S3 access model, content-addressed immutability, presigned URLs, and lifecycle controls, and it creates a broad shared trust boundary. It does not reduce operational work compared with MinIO.

## Consequences

**Positive**

- Large evidence artifacts are stored outside the transactional database while metadata remains queryable and relational.
- Content addressing provides natural deduplication and a simple integrity check.
- The S3 API allows local MinIO development and a production service without application changes.
- Encryption, retention, versioning, and object lock can be applied per bucket and per data class.
- Atomic capture ordering prevents half-committed evidence from appearing in findings.

**Negative**

- Two systems must be kept consistent: an object may be written before the metadata transaction commits, or metadata may reference an object whose verification failed. Ordering, verification, and orphan cleanup are mandatory.
- MinIO adds an operational service to run, secure, back up, and monitor.
- Object lock, versioning, and encryption semantics vary across S3-compatible implementations and must be tested per deployment.
- Key management and rotation add operational complexity.
- Retention and deletion are difficult to reverse and require policy and audit discipline.

**Follow-up obligations**

- Phase 0: add MinIO to the development compose file, initialize buckets and policies, and provide the `ObjectStore` protocol with an in-memory fake.
- Phase 2: implement the temporary-write, hash, promote, verify, and transactional-commit path; add the crash test that kills the process between temporary write and metadata commit and proves no half-committed evidence exists; implement redacted derivatives.
- Phase 3: store signed skill packages immutably and verify hash and signature on every load.
- Phase 7: run backup and restore drills for object storage, define retention and legal-hold behavior, rotate encryption keys, scan uploads for size and content limits, and implement the orphan reaper with audit.
- Do not claim that a stored hash proves an observation occurred. Integrity verification and evidence validation are separate controls.

## Implementation status (2026-12-27)

**Partially implemented.** MinIO is configured in `docker-compose.dev.yml` (via the
`pgsty/silo` fork, per the 2026-11-29 implementation note) and the `ObjectStore` protocol with
an in-memory fake exists in `contracts.interfaces.ObjectStore`. The local content-addressed store
(`evidence.object_store.LocalContentObjectStore`) is used for evidence bytes in production-like
local runs; MinIO remains the development S3 target.

- Phase 2 capture path: `LocalContentObjectStore.put` writes to a hidden temporary file,
  re-reads and verifies the SHA-256, promotes it atomically (`replace`), then writes the
  metadata sidecar; the worker writes objects before the runner commits execution, evidence
  and audit rows in one PostgreSQL transaction.
- Crash tests: `tests/unit/test_object_store.py` proves a failed promotion leaves no partial
  object at the object key; `tests/integration/test_evidence_capture_crash.py` kills a child
  process after object promotion and flushed metadata writes but before commit, and proves
  there are no `evidence` or `audit_events` rows and no leftover temporary files.
- Redacted derivatives are stored under separate keys.

**Not completed:** the `ObjectStore` protocol is still local-filesystem backed in production
deployments; an S3/MinIO implementation and the controlled orphan sweep are not implemented.

**Current replacement decision:** MinIO remains the development object store behind the S3 API.
Production uses the local content-addressed store on a named volume; swapping to S3 requires an
S3-backed `ObjectStore` implementation.
