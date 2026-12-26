# ADR 004: pgvector as the Initial Vector Store

- Status: Accepted
- Date: 2026-11-28
- Deciders: Architecture owner (Phase 0)

## Context

Skill and knowledge retrieval must connect what reconnaissance observed about a target with the skills that are relevant to that surface. The blueprint rejects retrieving the top few similar skills and running them all. It requires hard filtering, relevance scoring, conflict resolution, and an execution budget. The build plan specifies a hybrid retrieval design: filter in SQL, run PostgreSQL full-text search and pgvector cosine search, fuse the results with Reciprocal Rank Fusion, then apply the weighted score and conflict rules. Query text is built from features, technologies, and observed behaviors, not from free-form model prose.

The blueprint recommends pgvector as the initial vector store because the skill registry metadata already lives in PostgreSQL. The ingestion design embeds a short generated skill card rather than the whole skill text, and stores the embedding model name and version alongside each vector. A model change triggers a re-embed job, and old vectors are kept until the replacement is evaluated and swapped. The illustrative schema uses a `vector(1024)` column, but the dimension follows whichever embedding model is selected.

Embedding model choice is deliberately not fixed in Phase 0. The build plan calls for selecting a local multilingual embedding model by benchmark on a labelled set of reconnaissance contexts, recording model name and dimension in every row, and treating a model swap as a re-embedding job rather than a migration crisis. Retrieval quality is gated by recall@5 on that labelled set. Embeddings are derived data: they can always be regenerated from the registry and its skill cards.

## Decision

pgvector, running as an extension in the platform PostgreSQL instance, is the initial vector store. Embeddings are stored in dedicated tables keyed by skill identity, skill version, and embedding model identifier. Each row records the model name, model version, dimension, normalization convention, and the hash of the source skill card that was embedded. The active embedding model is selected by configuration and recorded in the registry, not inferred from the table.

Retrieval uses cosine distance for vector similarity and PostgreSQL full-text search for keyword ranking. Hard eligibility filters run first in SQL: approved and not stale, not revoked or deprecated, signature valid, compatible schema and framework version, permitted risk and step operations, available tools, and satisfied account requirements. Full-text and vector candidates are then fused with Reciprocal Rank Fusion, scored with the blueprint formula, and resolved for conflicts under an execution budget. Vector similarity never overrides a hard filter.

The column dimension is fixed for a given embedding model and table. Changing models means writing a new set of rows under the new model identifier, running a re-embedding job over all active skill cards, evaluating retrieval on the labelled set, and switching the active model pointer. Old vectors remain until the switch is accepted, after which they are removed on a defined schedule. Ingestion is responsible for embedding at publication time; retrieval never embeds untrusted text on the fly as a shortcut around the registry.

A `VectorStore` or `Retriever` protocol isolates the retrieval engine from pgvector specifics and provides an in-memory fake for tests. If scale, filtering, or operational isolation later justify a dedicated vector database, Qdrant can be added behind that protocol. The migration path is a backfill from the registry, a shadow-read comparison, an evaluation gate, and a cutover. pgvector remains the fallback until decommissioning. Two stores are never treated as co-equal writers, and embeddings are never the system of record.

## Alternatives considered

- **Qdrant.** Qdrant is a purpose-built vector database with strong payload filtering, snapshotting, and horizontal scaling. It adds a service to deploy, secure, back up, and monitor, and it separates vector state from registry metadata that must remain transactionally consistent. At Phase 0 and Phase 3 registry sizes, that complexity is not justified. Qdrant is the preferred migration target if pgvector stops meeting measured retrieval or operational needs.
- **Weaviate.** Weaviate offers a rich schema, hybrid search, and modular vectorization. It duplicates part of the ontology and metadata model, introduces a second authorization and backup boundary, and carries a heavier operational footprint. The platform already owns a controlled ontology and registry; duplicating them in another schema increases drift risk.
- **No vector search.** Keyword and full-text search alone are deterministic, simple, and require no embedding pipeline. They also fail on the vocabulary mismatch between skill authors and reconnaissance output, which the build plan identifies as a primary retrieval problem. Keyword search remains part of the hybrid design, but it is not sufficient on its own.
- **OpenSearch or Elasticsearch.** These provide hybrid search and mature operational tooling. They add a large separate cluster, a second index consistency problem, and another trust boundary. The platform's retrieval volume in Phase 0 through Phase 3 does not justify that footprint.

## Consequences

**Positive**

- Vector search lives in the same database as registry metadata, so eligibility filters, version status, and embeddings can be queried together.
- No additional datastore, backup process, or authorization boundary is introduced in Phase 0.
- Hybrid retrieval with SQL hard filters, full-text search, vector search, and rank fusion is straightforward to implement and test.
- Embeddings are explicitly derived and rebuildable, which keeps the registry authoritative.
- The retrieval protocol preserves a credible migration path to Qdrant.

**Negative**

- pgvector index builds can require significant memory, and index maintenance competes with transactional workloads.
- Recall and latency depend on index type, parameters, and dataset size; these must be measured rather than assumed.
- A fixed vector dimension ties each embedding table to a model, so a model change requires a re-embedding job and an evaluation cycle.
- pgvector offers fewer specialized filtering and scaling features than a dedicated vector database.
- Running vector queries in the system-of-record database makes capacity planning and noisy-neighbor control more important.

**Follow-up obligations**

- Phase 0: enable the pgvector extension in the development compose file and in migrations; include the extension in the schema compatibility check.
- Phase 3: build the labelled reconnaissance-context set; select an embedding model by evaluation; record model name, version, dimension, and card hash in every embedding row; implement the re-embedding job and active-model switch; gate retrieval changes on recall@5 and irrelevant-result rate.
- Phase 3 and Phase 7: monitor index size, build time, query latency, and database contention; define backup and restore or rebuild procedures for embeddings.
- Do not claim a retrieval quality level until it is measured on the labelled set. The blueprint's weights and targets are hypotheses, not established facts.
- Revisit a dedicated vector store only with measured evidence and a new ADR. Any migration must preserve event and registry consistency and must not create dual writers.

## Implementation status (2026-12-26)

**Superseded in part.** The Phase 0 follow-up obligation to enable the pgvector extension in
the development compose file and migrations was **not completed**. No migration creates the
`pgvector` extension, no `vector` column exists, and no skill retrieval uses vector search.

- `docker-compose.dev.yml` uses `pgvector/pgvector:pg16` as the Postgres image, but the image
  alone does not activate the extension; the extension must be created via `CREATE EXTENSION`
  in a migration.
- The registry/skill metadata tables exist (`skills`, `skill_versions`, `skill_sources`), but
  no embedding tables or vector columns were added.

**Current replacement decision:** pgvector remains the intended initial vector store, but it is
not operational in this increment. Skill retrieval is not vector-backed. The `VectorStore`/`Retriever`
protocol and an in-memory fake (per ADR 004 decision) are not yet implemented. When pgvector is
enabled, add a migration that runs `CREATE EXTENSION IF NOT EXISTS pgvector` and creates the
embedding tables, then include the extension in the schema compatibility check.
