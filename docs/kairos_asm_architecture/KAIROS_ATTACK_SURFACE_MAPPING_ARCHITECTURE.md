# Kairos Attack Surface Mapping (ASM)

## Complete Architecture & Implementation Blueprint

**Document type:** Technical architecture / engineering design  
**Status:** Recommended target architecture  
**Prepared:** 20 December 2026  
**Project:** Kairos AI Hacker  
**Reference implementation:** RedAmon (architecture patterns only; not a dependency)

> **Purpose**: define a buildable, safe, graph-centric Attack Surface Mapping engine for Kairos. The engine should discover and correlate assets, preserve evidence and history, expose a queryable attack-surface graph, and give Kairos agents reliable context for deciding what to investigate next.

---

## 0. Executive recommendation

Build Kairos ASM as a **graph-centric, event-driven asset intelligence subsystem** inside the existing Kairos platform. Do not build it as a single recon script, and do not let the LLM become the scanner orchestrator.

The recommended design is:

1. **Rust/Tokio control plane** for project lifecycle, scan planning, task orchestration, cancellation, concurrency and budgets.
2. **Existing scope gate and egress proxy** as mandatory security boundaries. Re-check scope before scheduling and again at connection time.
3. **Isolated, short-lived workers** that execute pinned tool adapters and emit structured observations.
4. **PostgreSQL as the canonical system of record** for projects, rules of engagement, scan runs, task state, observations, findings and audit events.
5. **Neo4j as the relationship graph projection** for asset traversal, topology, correlations and candidate attack paths. The graph must be rebuildable from canonical records/events.
6. **Immutable evidence storage** for raw tool results and selected HTTP metadata, with hashes, provenance and secret redaction.
7. **An ASM Intelligence Agent** that reads graph context, explains coverage gaps and proposes typed tasks. It does not run arbitrary shell commands or bypass policy.
8. **A dashboard** for asset inventory, graph exploration, evidence, scan history, scope state, coverage and change detection.

This combines the most useful RedAmon patterns, especially parallel fan-out/fan-in reconnaissance and a Neo4j attack-surface graph, while keeping Kairos's Rust worker architecture and scope/egress enforcement as the controlling foundation.

### The most important architectural decision

**PostgreSQL is canonical; Neo4j is a query-optimized graph projection.**

Do not make two databases independently authoritative for the same record. Write canonical state to PostgreSQL, emit an outbox event in the same transaction, and let a graph projector update Neo4j idempotently. If Neo4j is lost or its schema changes, rebuild it from canonical observations and events.

### What “done” means

A successful first release should accept an explicitly authorized project scope, perform passive discovery and low-impact mapping, normalize and deduplicate results, preserve evidence, store temporal observations, and display a useful graph and inventory. It should be possible to explain **why every asset is present, which tool observed it, when it was seen, how confident the system is, and whether it is in scope**.

---

## 1. Scope, assumptions and design principles

### 1.1 What this design covers

- External attack-surface discovery for explicitly authorized bug-bounty, lab, internal security and penetration-testing engagements.
- Root domains, approved hostnames, approved IP addresses and approved CIDR ranges.
- DNS, subdomains, IP/ASN/CDN hints, ports/services, HTTP origins, web pages, JavaScript-derived routes, API endpoints and parameters.
- Asset relationships, evidence provenance, scan history, change detection and coverage reporting.
- AI-assisted prioritization and test planning.
- Integration with the existing Kairos agent and worker system.

### 1.2 What this design does not assume

- It does not assume the current Kairos repository exactly matches the proposed directory layout below. Adapt paths to the real workspace rather than forcing a structural rewrite.
- It does not assume every discovered IP belongs to the target organization. CDN, hosting-provider and shared-infrastructure relationships must remain ownership hints unless independently verified.
- It does not treat a discovered endpoint, open port, technology banner or graph path as a vulnerability.
- It does not authorize exploit execution, destructive testing, credential attacks, persistence or state-changing actions. Those belong to separate, explicitly approved workflows and are outside the default ASM profile.
- It does not require copying RedAmon's code or internal implementation. RedAmon is an architectural reference, not a dependency.

### 1.3 Existing Kairos foundations to preserve

The architecture is intended to fit the current Kairos direction:

- Rust-based core and worker components.
- Async worker execution.
- A network-touching worker boundary.
- An egress proxy and scope gate.
- Existing AI Hacker agents and their approval workflow.

Do not introduce a second orchestrator beside the existing Kairos orchestrator. Add ASM as a bounded subsystem that creates typed jobs for the existing execution foundation.

### 1.4 Architectural principles

| Principle | Engineering rule |
|---|---|
| Scope first | Every target and every connection must pass policy checks. Default-deny when scope cannot be proven. |
| Passive first | Start with public/passive sources. Active probes are separate profiles with explicit budgets. |
| Evidence before claims | Every observation carries provenance, timestamp, tool version and evidence reference. |
| Facts vs inference | Observed facts, derived relationships and AI hypotheses are stored and displayed separately. |
| Temporal data | Never overwrite history just because an asset changed. |
| Idempotent work | Retried jobs must not create duplicate assets or observations. |
| Bounded autonomy | Agents propose typed work; policy validates it; workers execute fixed adapters. |
| Least privilege | Workers cannot reach internal services or arbitrary destinations. |
| Tenant isolation | Project data, evidence, credentials, graph queries and AI context are isolated. |
| Rebuildability | Neo4j and caches can be rebuilt from canonical records. |
| Explainability | Every score, relationship and recommendation has a reason and source. |

---

## 2. Reference architecture

![Kairos ASM reference architecture](assets/01-kairos-asm-architecture.svg)

*PNG fallback: `assets/01-kairos-asm-architecture.png`.*

### 2.1 Plane separation

| Plane | Main components | Responsibility | Must not do |
|---|---|---|---|
| Control plane | Axum API, project manager, scope policy, Rust orchestrator, approval gate | Define what may run, create tasks, manage state and budgets | Directly perform arbitrary network scanning in the API process |
| Discovery plane | Passive sources, DNS mapper, HTTP/TLS mapper, infrastructure mapper, crawler, API mapper | Discover candidate assets and technical relationships | Decide authorization based only on a hostname string |
| Execution plane | Queue, ephemeral workers, tool adapters, egress proxy | Execute fixed, bounded jobs and capture outputs | Accept arbitrary model-generated shell commands |
| Intelligence plane | Normalizer, deduplicator, correlation engine, graph projector, coverage and change engine | Turn observations into useful asset intelligence | Convert an AI guess into an observed fact |
| Data plane | PostgreSQL, Neo4j, object/evidence store, optional Redis | Persist canonical records, relationships and evidence | Allow inconsistent dual writes without an outbox/reconciliation strategy |
| Presentation plane | Dashboard, graph explorer, API read models, event stream | Show assets, history, coverage, evidence and decisions | Let the browser run scanner commands or unrestricted graph queries |

### 2.2 Component responsibilities

#### A. API service

- Axum REST endpoints for projects, scope, scans, assets, graph queries, evidence and reports.
- Authentication and project-level authorization.
- Request validation and idempotency-key handling.
- WebSocket or Server-Sent Events for scan status and new observations.
- No direct scanner execution in request handlers.

#### B. Project and engagement manager

Stores the engagement definition:

- Project identity and tenant/owner.
- Authorized root domains, exact hostnames, IPs and CIDRs.
- Exclusions and third-party restrictions.
- Authorization source, confirmation timestamp and expiry.
- Allowed scan profiles and action classes.
- Per-target and per-project rate limits.
- Data retention and evidence handling preferences.
- Contact / engagement metadata where needed.

A scan cannot start if authorization is expired, missing, ambiguous or not acknowledged.

#### C. Scope and policy engine

The policy engine is a security boundary, not a UI feature. It should expose deterministic operations such as:

- `validate_project_scope(project_id)`
- `validate_target(project_id, target)`
- `validate_resolved_ip(project_id, hostname, ip)`
- `validate_redirect(project_id, from_url, to_url)`
- `validate_action(project_id, action_type, profile)`
- `reserve_budget(project_id, target, request_cost)`
- `authorize_connection(project_id, hostname, resolved_ip, port, protocol)`

The same rules must be applied during planning and at connection time. A target that passed a check five minutes ago must not automatically be trusted after DNS or redirect changes.

#### D. Orchestrator

The orchestrator builds and tracks a scan DAG. It owns:

- Stage dependencies and task fan-out/fan-in.
- Concurrency limits and per-host throttles.
- Task leases, retry policy, timeout and cancellation.
- Scan-wide time, request and resource budgets.
- Partial success and failure aggregation.
- Rescan triggers based on changed assets or missing coverage.
- Durable state transitions.

A task should be a typed object, not a shell string. The orchestrator can invoke a fixed adapter with validated arguments.

#### E. Worker runtime

Workers are ephemeral execution units. A worker:

1. Claims a task lease.
2. Retrieves the task's immutable, validated configuration.
3. Re-checks the task authorization token/policy version.
4. Runs one or a small set of compatible adapters.
5. Sends all network traffic through the mandatory egress boundary.
6. Captures stdout/stderr and structured tool output.
7. Redacts secrets before evidence publication.
8. Emits normalized observations and a completion event.
9. Exits or is destroyed.

Do not mount the host filesystem, Docker socket, developer home directory or unrelated project secrets into a scanner worker.

#### F. Normalization and correlation

- Parse tool-specific output into a stable internal event schema.
- Canonicalize hostnames, IPs, URLs, endpoints and service identities.
- Deduplicate without destroying raw source values.
- Link evidence to observations and observations to scan runs.
- Record conflicting results instead of silently choosing one.
- Apply confidence and source-quality metadata.

#### G. Graph projector

- Consume canonical observation/outbox events.
- Upsert graph nodes and edges using deterministic keys.
- Keep graph updates idempotent.
- Record projector offsets and failures.
- Support full rebuild and consistency checks.

#### H. ASM Intelligence Agent

- Read asset context and graph relationships.
- Explain what is known, unknown, stale or contradictory.
- Prioritize additional mapping or validation work.
- Propose a typed `TaskProposal` object.
- Never produce or run arbitrary shell commands.
- Never treat target-controlled page content as instructions.

#### I. Dashboard

- Asset inventory and filters.
- Interactive asset relationship graph.
- Scan timeline and diffs.
- Endpoint explorer.
- Scope status and out-of-scope/unknown asset views.
- Evidence/provenance drawer.
- Coverage and mapping gaps.
- AI recommendations with evidence links and approval state.

---

## 3. End-to-end discovery pipeline

![Kairos ASM discovery pipeline](assets/02-discovery-pipeline.svg)

*PNG fallback: `assets/02-discovery-pipeline.png`.*

### 3.1 Scan stages

| Stage | Name | Input | Output | Default mode |
|---|---|---|---|---|
| 0 | Engagement validation | Project + scope | Authorized scan plan | Required |
| 1 | Passive discovery | Root domains / known assets | Candidate hostnames, CT names, passive observations | Passive |
| 2 | DNS validation | Candidate hostnames | DNS records, resolution states, wildcard results | Low impact |
| 3 | Infrastructure mapping | Resolved hosts | IP/ASN/CDN/cloud hints | Enrichment first |
| 4 | HTTP/TLS mapping | In-scope hostnames and verified destinations | Origins, status, headers, TLS and technology hints | Low impact, rate-limited |
| 5 | Network service mapping | Explicitly approved IPs/ports | Port and service observations | Approval/profile controlled |
| 6 | Web mapping | Live HTTP origins | Pages, links, forms and content metadata | Low impact, bounded |
| 7 | API/JS mapping | Pages and approved assets | Routes, methods, parameter names, schema hints | Bounded |
| 8 | Correlation | All observations | Canonical assets and relationships | Internal processing |
| 9 | Persistence | Canonical records | PostgreSQL rows, evidence objects, graph projection | Internal processing |
| 10 | Change/coverage | Current + prior observations | New, changed, stale and missing coverage | Internal processing |
| 11 | AI analysis | Graph + evidence summaries | Investigation priorities and typed proposals | Read-only reasoning |
| 12 | Validation hand-off | Approved hypothesis | Separate validation task | Explicit policy/approval |

### 3.2 Fan-out/fan-in behavior

Use parallel execution where tasks are independent, then explicit barriers where the next stage requires prior results.

**Good parallel work:**

- Query different passive sources concurrently.
- Validate multiple candidate hostnames concurrently under a host-level rate limit.
- Probe independent approved origins concurrently.
- Fingerprint technologies while the crawler begins on an already validated origin.
- Parse JS files in parallel after the crawler discovers them.

**Do not parallelize blindly:**

- Do not run port scans against an IP until the scope engine validates that IP and the profile allows the port range.
- Do not crawl a redirect destination until the redirect target passes scope validation.
- Do not fuzz a path list before the host-level rate/budget checks are reserved.
- Do not start authenticated or stateful validation merely because an AI agent proposed it.

### 3.3 Adaptive discovery

A newly found hostname may create more discovery tasks, but only through a controlled rule:

1. Candidate hostname is recorded with its source.
2. Scope policy checks hostname and its relationship to an authorized root.
3. DNS is resolved using a controlled resolver.
4. Wildcard and poisoning checks are evaluated.
5. Resulting addresses are checked against destination policy.
6. The orchestrator creates only tasks permitted by the active scan profile.

A passive source discovering `admin.vendor-hosting.example` does not make that hostname in scope merely because it appeared in a certificate or DNS dataset.

### 3.4 Wildcard DNS and false-positive handling

Implement wildcard detection as a first-class result, not a one-off filter:

- Query random, unpredictable labels under the candidate zone.
- Compare response patterns and address sets to the candidate hostname.
- Record wildcard-zone status, tested resolver and timestamp.
- Keep candidate names when useful, but mark their DNS evidence as ambiguous.
- Do not treat wildcard resolution as proof that every candidate subdomain exists as a distinct service.
- Preserve the raw resolver response for audit.

### 3.5 Asset lifecycle states

Use explicit states; do not reduce all results to “alive/dead”.

- `candidate`: found by a source but not validated.
- `resolved`: DNS resolution succeeded.
- `unresolved`: validation failed or returned no usable record.
- `wildcard_ambiguous`: resolution is indistinguishable from wildcard behavior.
- `http_live`: valid HTTP service observed.
- `no_http`: DNS resolved but no HTTP service confirmed by the configured probe.
- `out_of_scope`: scope policy rejected the target.
- `stale`: previously observed, not recently re-confirmed.
- `retired`: enough comparable scans establish that the asset is no longer observed; retain history.

Absence in one scan is not proof of removal. Only mark an asset retired when comparable checks have run successfully and the project’s retirement policy is satisfied.

---

## 4. Discovery capabilities and tool adapter strategy

Treat each tool as an adapter behind a stable Kairos contract. Tool choice can change; the internal observation schema should not.

### 4.1 Recommended capability matrix

| Capability | Candidate tools / sources | Adapter output |
|---|---|---|
| Certificate transparency | crt.sh and other permitted CT sources | Certificate names, SANs, issuer, validity, source timestamp |
| Passive subdomain discovery | Subfinder, Amass passive mode, approved passive APIs | Candidate hostname + source/provenance |
| DNS resolution | dnsx or a controlled resolver implementation | A/AAAA/CNAME/MX/NS/TXT/SOA observations, resolver and TTL |
| Wildcard DNS checks | puredns-style validation or internal implementation | Wildcard status, tested labels and comparison evidence |
| IP/ASN/CDN enrichment | Approved RDAP/ASN datasets and provider APIs | IP metadata, ASN, provider, CDN confidence |
| HTTP probing | httpx or an internal bounded HTTP probe | URL, status, title, headers, response time, TLS metadata |
| Port discovery | Naabu or equivalent, only in an approved profile | Port/protocol/state and scan configuration |
| Service fingerprinting | Nmap service detection, restricted script set | Service/product/version/banner evidence |
| Web crawling | Katana, GAU or an internal crawler | URLs, links, forms, crawl depth and source page |
| JavaScript analysis | jsluice-style parser or custom static parser | JS asset, discovered route, key name, source location |
| API discovery | OpenAPI/Swagger extraction, GraphQL introspection detection, route parsers | API schema, endpoint, method and parameter metadata |
| Content discovery | ffuf/feroxbuster-style adapter, separate explicit profile | Path observation, status, length, redirect and rate metadata |
| Parameter discovery | Arjun-style adapter, separate explicit profile | Parameter names and tested method/context |
| Vulnerability template checks | Nuclei, only in a separate authorized validation profile | Candidate finding, template ID/version, request/evidence reference |

**Important:** Nuclei output, service banners and technology fingerprints are leads, not confirmed vulnerabilities. Each potential finding needs a separate validation state and supporting evidence.

### 4.2 Tool adapter contract

Each adapter should declare:

```text
adapter_id
adapter_version
binary_or_image_digest
capability
input_schema_version
output_schema_version
allowed_profiles
network_action_class
resource_limits
default_timeout
maximum_timeout
rate_limit_class
supported_platforms
```

Each execution should emit a standard envelope:

```json
{
  "event_type": "observation.created",
  "schema_version": 1,
  "project_id": "project_123",
  "scan_id": "scan_456",
  "task_id": "task_789",
  "adapter": {
    "id": "http_probe",
    "version": "1.2.0",
    "binary_digest": "sha256:..."
  },
  "observed_at": "2026-12-20T08:00:00Z",
  "target": "https://app.example.test",
  "observation_type": "http.origin",
  "normalized": {
    "scheme": "https",
    "host": "app.example.test",
    "port": 443,
    "status_code": 200
  },
  "confidence": 0.98,
  "evidence_refs": ["evidence_abc"],
  "scope_decision_id": "scope_decision_def"
}
```

The example values are illustrative. Never copy the example domain into a real scan.

### 4.3 Adapter execution rules

- Use fixed executable paths and argument schemas.
- Do not accept a model-provided shell command.
- Do not concatenate untrusted values into shell strings.
- Prefer direct process APIs with argument arrays.
- Pin tool versions and container image digests.
- Capture exit code, stdout, stderr, start/end time and timeout state.
- Parse structured output where available; preserve raw output separately.
- Treat parser errors as first-class scan results.
- Put per-tool concurrency and rate limits in validated project profiles.
- Record the exact options used so a result can be reproduced.

---

## 5. Scope, authorization and network safety

This section is part of the architecture, not optional hardening. The scanner is a network-touching system. A scope bug can turn a useful tool into an unauthorized scanner.

### 5.1 Scope data model

A project scope should support:

- Exact domains and hostnames.
- Domain suffixes with correct label-boundary matching.
- Explicit IP addresses and CIDR blocks.
- Explicit port ranges and protocol restrictions, if the program defines them.
- Excluded hosts, paths, ports and third-party services.
- Redirect policy.
- CDN/shared-hosting handling.
- Authenticated-testing permission and credential reference, if separately approved.
- Start/end time and authorization source.

Do not implement suffix matching as `hostname.ends_with("example.com")` without a label boundary. That incorrectly matches `notexample.com`. Use exact host match or `hostname == root || hostname.ends_with("." + root)` after IDNA normalization.

### 5.2 Scope checks must occur at two layers

**Planning-time check:** before the orchestrator creates a task.  
**Connection-time check:** immediately before the worker establishes a network connection.

The second check protects against DNS changes, redirects, stale task data and time-of-check/time-of-use errors.

### 5.3 Required network guardrails

1. Default deny for unknown destinations.
2. Resolve through a controlled resolver and record the answer set.
3. Validate every resolved IPv4 and IPv6 address against policy.
4. Pin the approved resolved address for the connection where technically possible, while preserving the intended Host header and TLS SNI.
5. Re-check redirects at each hop. Do not follow cross-origin redirects automatically.
6. Block loopback, link-local, multicast, unspecified, reserved and cloud metadata destinations by default; permit private networks only when explicitly listed in the engagement scope.
7. Handle IPv6, IPv4-mapped IPv6, alternate numeric IP formats and IDNA consistently.
8. Treat CNAMEs to third-party providers as ownership/context clues, not automatic permission to scan the destination provider.
9. Apply per-project, per-host and global rate limits.
10. Enforce request, byte, time and concurrency budgets.
11. Cancel in-flight jobs when authorization expires, a project is paused or scope is changed to exclude the target.
12. Record a policy decision ID for every network task.

### 5.4 Action classes and approval policy

| Action class | Examples | Default policy |
|---|---|---|
| A0: passive | CT queries, public datasets, approved passive APIs | Allowed after project authorization and provider-policy checks |
| A1: low-impact probe | Controlled DNS resolution, a small HTTP/TLS metadata request | Allowed only when the project profile permits it; strict rate caps |
| A2: active enumeration | Port scanning, broader crawling, directory/path discovery, parameter probing | Explicit profile and approval required by project policy |
| A3: security validation | Nuclei templates, authenticated checks, behavior-changing tests | Separate validation plan and human approval |
| A4: intrusive/state-changing | Exploitation, destructive tests, credential attacks, persistence, data modification | Not part of ASM; separate engagement authorization and safety workflow required |

A task should contain `action_class`, `profile_id`, `scope_decision_id`, `approval_id` if required, and a budget reservation. The worker must reject an absent or stale approval token.

### 5.5 Worker isolation

Recommended worker controls:

- Non-root user.
- Rootless containers where practical.
- Read-only root filesystem.
- Ephemeral writable scratch directory with size limits.
- No host networking.
- No privileged mode.
- Drop Linux capabilities; add only those strictly required by an approved scanner mode.
- seccomp and AppArmor/SELinux profile where available.
- CPU, memory, process count and wall-clock limits.
- No Docker socket mounted into the worker.
- No broad host filesystem mounts.
- Network egress only through the mandatory proxy/gateway.
- Allowlisted, pinned images and binaries.
- Secrets delivered just-in-time and only to the task that needs them.
- Destroy task workspaces after evidence publication and retention checks.

If a container broker is needed to create workers, the broker should expose a narrow create/run/stop interface with an allowlist of images and fixed resource policies. Never expose an unrestricted Docker daemon socket to scanner containers.

---

## 6. Data architecture

### 6.1 Storage responsibilities

| Store | Owns | Does not own |
|---|---|---|
| PostgreSQL | Projects, scopes, scans, tasks, observations, findings, approvals, audit events, graph outbox | Complex multi-hop graph exploration |
| Neo4j | Asset nodes, typed relationships, graph traversal projections, graph visualization queries | Canonical authorization or financial/task state |
| Object storage | Raw tool outputs, evidence bundles, selected response metadata, manifests and hashes | Searchable relational state |
| Redis Streams (optional) | Queue acceleration, ephemeral locks/cache, event fan-out | Sole permanent record of scan/task state |

For a small MVP, PostgreSQL can manage durable task state while Redis Streams accelerates dispatch. If Kairos already has a durable queue or event bus, reuse it. Do not add a new broker just to make the architecture diagram look enterprise-ready.

### 6.2 PostgreSQL canonical tables

Recommended first-pass schema:

| Table | Important columns | Purpose |
|---|---|---|
| `projects` | `id`, `tenant_id`, `name`, `status`, timestamps | Project identity |
| `engagement_authorizations` | `id`, `project_id`, `source`, `valid_from`, `valid_until`, `confirmed_by` | Authorization evidence |
| `scope_entries` | `id`, `project_id`, `kind`, `value`, `decision`, `notes` | Include/exclude rules |
| `scan_profiles` | `id`, `project_id`, `name`, `config_json`, `version` | Allowed scan behavior |
| `scan_runs` | `id`, `project_id`, `profile_id`, `status`, `started_at`, `finished_at` | Scan lifecycle |
| `scan_tasks` | `id`, `scan_id`, `task_type`, `target_key`, `status`, `attempt`, `lease_until` | Durable jobs |
| `scope_decisions` | `id`, `project_id`, `target`, `action`, `decision`, `policy_version`, `reason` | Explainable enforcement |
| `assets` | `id`, `project_id`, `kind`, `canonical_key`, `first_seen_at`, `last_seen_at`, `state` | Canonical asset identity |
| `observations` | `id`, `asset_id`, `scan_id`, `source`, `observed_at`, `confidence`, `normalized_json`, `evidence_id` | Time-bound observations |
| `relationships` | `id`, `project_id`, `from_asset_id`, `type`, `to_asset_id`, `confidence`, `evidence_id` | Canonical relationship facts |
| `findings` | `id`, `project_id`, `asset_id`, `title`, `severity`, `status`, `confidence` | Findings and hypotheses |
| `evidence_objects` | `id`, `project_id`, `storage_key`, `sha256`, `media_type`, `redaction_state`, `created_at` | Evidence metadata |
| `approvals` | `id`, `project_id`, `task_id`, `approved_by`, `approved_at`, `expires_at`, `decision` | Human approval |
| `outbox_events` | `id`, `aggregate_id`, `event_type`, `payload`, `created_at`, `published_at` | Reliable graph/event projection |
| `audit_events` | `id`, `project_id`, `actor`, `action`, `resource`, `decision`, `created_at` | Audit trail |

Use migrations. Add tenant/project filters to every data access path. Use database constraints for uniqueness and foreign keys.

### 6.3 Deterministic asset identity

Generate an `asset_id` from project identity, asset kind and a canonical key. Conceptually:

```text
asset_id = UUIDv5(KAIROS_ASM_NAMESPACE,
                  project_id + ":" + asset_kind + ":" + canonical_key)
```

Examples of canonical keys:

| Asset kind | Canonical key |
|---|---|
| Domain/hostname | Lowercase IDNA ASCII FQDN, trailing dot removed |
| IP | Canonical IPv4/IPv6 textual representation |
| Port | `ip_asset_id + protocol + port_number` |
| Web origin | `scheme + normalized_host + effective_port` |
| Endpoint | `origin_id + HTTP_method + normalized_path` |
| Technology | Normalized product identity, version as observation metadata |
| JS asset | Canonical URL without secret-bearing query values |

Do not use IP address alone as the identity of an organization-owned asset. Shared IPs and CDNs host many unrelated tenants. Asset identity and ownership confidence are separate concepts.

### 6.4 Observation model

An asset is an identity. An observation is something a source reported at a particular time.

Every observation should include:

```text
observation_id
project_id
asset_id
scan_id
task_id
source_tool
source_version
source_type
observed_at
first_seen_at (derived at asset level)
confidence
raw_evidence_ref
normalized_data
scope_decision_id
policy_version
```

If a DNS record changes, keep the previous observation. If an HTTP status changes from 200 to 503, preserve both. The dashboard should show the time series rather than silently replacing old values.

### 6.5 Raw vs normalized values

Store both:

- `raw_value`: exactly what the tool/source returned, subject to safe redaction.
- `canonical_value`: normalized identity used for matching and relationships.

Normalization must never destroy the original evidence. For URLs, retain the path and parameter names, but do not store raw query parameter values by default because they can contain tokens, reset links, personal data or secrets.

### 6.6 Evidence model

Evidence objects should be immutable after publication.

Recommended metadata:

- Evidence ID and object storage key.
- SHA-256 hash and byte size.
- Media type and content encoding.
- Project, scan, task and adapter references.
- Capture timestamp.
- Redaction state and redaction ruleset version.
- Source tool and tool version.
- Scope decision reference.
- Evidence classification and retention date.

Store the minimum needed to reproduce the observation. Do not capture or retain full response bodies by default. Never store Authorization headers, cookies, bearer tokens, API keys or other secrets in the normal evidence path. Redact before upload, not only in the UI.

---

## 7. Attack surface graph design

![Kairos ASM graph model](assets/03-attack-surface-graph.svg)

*PNG fallback: `assets/03-attack-surface-graph.png`.*

### 7.1 Graph model

Use typed labels and typed relationships. A small, stable initial graph schema is better than inventing dozens of node types before the first useful query exists.

Recommended nodes:

| Label | Key properties | Notes |
|---|---|---|
| `Project` | `project_id` | Project boundary; graph queries must always constrain it |
| `Domain` | `asset_id`, `fqdn` | Registrable or configured root domain |
| `Subdomain` | `asset_id`, `fqdn`, `state` | Hostname discovered under a domain |
| `DNSRecord` | `asset_id`, `record_type`, `value_key` | Record values may be sensitive; redact where needed |
| `IP` | `asset_id`, `address`, `version` | Ownership is a separate confidence-tagged attribute |
| `Port` | `asset_id`, `number`, `protocol` | Port state belongs to observations |
| `Service` | `asset_id`, `name`, `product` | Product/version must be supported by evidence |
| `WebOrigin` | `asset_id`, `scheme`, `host`, `port` | Canonical HTTP origin |
| `Technology` | `asset_id`, `product_name` | Version is an observation, not necessarily identity |
| `WebPage` | `asset_id`, `url_key`, `path` | Avoid secret-bearing URL parameters |
| `Endpoint` | `asset_id`, `method`, `path_template` | Keep raw path variants in observations |
| `Parameter` | `asset_id`, `name`, `location` | Store names/locations, not captured values by default |
| `AuthBoundary` | `asset_id`, `auth_type`, `confidence` | Unknown is a valid state |
| `CloudResource` | `asset_id`, `provider`, `resource_type` | Ownership must be verified, not guessed |
| `Finding` | `finding_id`, `status`, `severity` | Separate confirmed findings from hypotheses |
| `Evidence` | `evidence_id`, `sha256`, `storage_ref` | Immutable evidence metadata |
| `ScanRun` | `scan_id`, `started_at`, `status` | Scan provenance |

Recommended relationships:

| Relationship | From → To | Meaning |
|---|---|---|
| `IN_SCOPE` | Project → Domain/Host/IP | Explicit engagement scope; never inferred from discovery alone |
| `HAS_HOST` | Domain → Subdomain | DNS/domain namespace relation |
| `HAS_DNS_RECORD` | Subdomain → DNSRecord | Observed DNS record |
| `RESOLVES_TO` | DNSRecord → IP | DNS answer relation with TTL/time provenance |
| `EXPOSES` | IP → Port | Port observation on an address |
| `RUNS` | Port → Service | Service fingerprint relationship |
| `SERVES` | Subdomain → WebOrigin | HTTP origin association |
| `USES` | WebOrigin → Technology | Technology fingerprint relationship |
| `CONTAINS` | WebOrigin → WebPage | Page belongs to origin |
| `LINKS_TO` | WebPage → Endpoint | Route was discovered from page/source |
| `ACCEPTS` | Endpoint → Parameter | Parameter name/location relationship |
| `AUTH_CONTEXT` | Endpoint → AuthBoundary | Observed or unknown authentication context |
| `OWNERSHIP_HINT` | IP → CloudResource | Provider/ownership hypothesis, not proof |
| `SUPPORTED_BY` | Finding → Evidence | Finding/hypothesis evidence links |
| `OBSERVED_IN` | Evidence → ScanRun | Evidence provenance |
| `BELONGS_TO` | ScanRun → Project | Project ownership |

### 7.2 Graph constraints and tenant isolation

- Add uniqueness constraints for `(project_id, asset_id)` or use project-qualified stable IDs.
- Include `project_id` on every graph node and relationship where practical.
- Every graph query must bind a project ID from the authenticated API context.
- Do not permit user-supplied raw Cypher from the browser or agent.
- Expose predefined graph query operations with bounded depth and result limits.
- Ensure graph projections can be rebuilt and compared against canonical PostgreSQL records.

### 7.3 Relationship provenance

Every material relationship should record:

- `source_observation_id` or `evidence_id`.
- `observed_at`.
- `confidence`.
- `relationship_basis` (`observed`, `derived`, `inferred`, `hypothesis`).
- `valid_from` and optional `valid_until`.

Example: `Subdomain -> IP` from DNS A-record evidence can be an observed relationship. `IP -> CloudResource` inferred from an ASN/provider lookup should be labelled as a hint with confidence. Do not draw both with the same visual certainty.

### 7.4 Temporal graph strategy

Do not create a new graph node every time an asset is seen. Keep one canonical asset node and link it to time-bound observations, or maintain time-bounded relationship properties with references to observation records.

For the first release, keep detailed observation history in PostgreSQL and let Neo4j carry current graph state plus provenance pointers. Add observation nodes to Neo4j only when graph timeline use cases justify the additional graph size.

### 7.5 Example graph query use cases

Expose these as server-side query templates:

- Find all subdomains of a project root.
- Show subdomains that currently resolve to a given IP.
- Show all HTTP origins on a hostname.
- Show technologies associated with an origin and the observations supporting them.
- List API endpoints discovered from a page or JS asset.
- Find assets newly observed since the previous comparable scan.
- Find endpoints without confirmed authentication metadata (a coverage gap, not a vulnerability).
- Find graph paths from an exposed origin to a sensitive endpoint (candidate paths only).

---

## 8. Asset normalization, deduplication and correlation

This subsystem determines whether the dashboard is useful or just a pile of scanner output.

### 8.1 Hostname normalization

- Convert internationalized names to IDNA ASCII for canonical matching.
- Lowercase hostnames.
- Remove a trailing root dot.
- Validate label and total length.
- Preserve the original input/source value.
- Do not silently convert an invalid hostname into a valid one.
- Keep wildcard-zone behavior separate from ordinary hostname existence.

### 8.2 URL normalization

- Normalize scheme and hostname.
- Normalize default ports.
- Remove fragments for server-side resource identity.
- Preserve path case unless the server's semantics are known; path case can be significant.
- Normalize percent encoding conservatively; do not decode reserved separators and accidentally merge distinct resources.
- Preserve query parameter names separately.
- Drop query values from canonical identity by default.
- Retain redirect chains as observations; do not collapse the original URL into the final URL.

### 8.3 Endpoint normalization

Use at least:

```text
origin_id + HTTP_method + normalized_path
```

Store raw path variants and the normalized/template candidate separately. Do not automatically replace every numeric path component with `{id}`. `/version/2/` may be a real static route, while `/users/381` may be an object identifier. Route templating should be an evidence-backed derivation.

### 8.4 Deduplication rules

- Same canonical hostname from different tools becomes one asset with multiple source observations.
- Same IP from multiple DNS records becomes one IP asset, with multiple `RESOLVES_TO` relationships.
- Same web origin with several URL paths becomes one origin and multiple page/endpoint assets.
- Tool output with conflicting status or service versions is preserved as separate observations.
- Different projects do not automatically share asset ownership or evidence, even when canonical hostnames match.

### 8.5 Correlation confidence

Keep confidence values explainable and calibrated. Examples:

- Exact DNS A/AAAA answer from a controlled resolver: high confidence in the DNS observation.
- CT SAN entry: high confidence the name appeared on a certificate, not proof it is currently live.
- ASN match: high confidence in the network's registered ASN, not necessarily target ownership.
- CDN provider fingerprint: confidence in CDN usage, not origin ownership.
- AI-derived relationship with no direct evidence: hypothesis only.

Confidence must describe the specific claim, not the overall asset. A hostname can be real while its ownership remains uncertain.

---

## 9. Change detection and coverage intelligence

### 9.1 Change categories

- `asset_added`: first observed in the current project.
- `asset_changed`: a material property changed, such as DNS answer, status, TLS certificate or technology version.
- `relationship_added` / `relationship_removed`: observed topology changed.
- `asset_stale`: expected observation was not refreshed within the policy window.
- `asset_retired`: repeated comparable scans no longer observe the asset.
- `coverage_gap`: a required mapping stage did not complete or did not have permission to run.
- `scope_changed`: scope policy changed and prior results need reevaluation.

### 9.2 Comparability rule

Only compare scans when their scope, scan profile, adapter versions and relevant settings are sufficiently comparable. If the new scan is passive-only and the old scan included port scanning, do not report every old port as removed.

Each scan should store a profile snapshot and adapter manifest. The comparison engine should explain which dimensions were comparable.

### 9.3 Coverage metrics

Prefer measurable coverage over a vague “100% mapped” badge.

Recommended metrics:

- Candidate hostname count.
- DNS validation coverage: validated candidates / candidates eligible for DNS validation.
- HTTP probe coverage: HTTP-tested hosts / in-scope resolved hosts.
- Port scan coverage: approved targets actually tested / approved targets scheduled.
- Crawl coverage: origins crawled / live origins eligible for crawling.
- JS analysis coverage: discovered JS assets parsed / discovered JS assets eligible for parsing.
- API extraction coverage: parsed API documents and discovered routes, with parser failures shown separately.
- Evidence coverage: observations with evidence reference / observations that require evidence.
- Out-of-scope rejection count.
- Failed/skipped task count by reason.

Show unknown, skipped, failed and not-authorized as separate states. Do not count skipped work as successful coverage.

---

## 10. Risk prioritization and attack-path intelligence

### 10.1 Keep three scores separate

1. **Asset investigation priority:** which asset should a researcher inspect next?
2. **Mapping uncertainty / coverage priority:** where does Kairos lack visibility?
3. **Vulnerability severity:** how serious is a validated security issue?

Do not merge these into one opaque number.

### 10.2 Initial asset priority heuristic

A configurable 0–100 heuristic can combine:

```text
asset_priority =
    0.25 * external_exposure +
    0.20 * business_criticality +
    0.20 * functionality_sensitivity +
    0.15 * reachable_surface +
    0.10 * novelty +
    0.10 * evidence_confidence
```

Each input is normalized to 0–100 and documented. The weights are initial product choices, not scientifically established constants. Tune them with real project feedback.

**Important:** high uncertainty should increase a separate `mapping_gap_priority`, not automatically inflate a risk score. An unknown asset is a reason to investigate, not proof that it is dangerous.

### 10.3 Finding severity

Use a separate finding model:

- Severity (for example, CVSS where applicable).
- Exploitability evidence.
- Business impact/context.
- Affected asset and endpoint.
- Confidence and reproducibility.
- Validation status (`hypothesis`, `candidate`, `validated`, `rejected`, `accepted_risk`).
- Evidence references.

A scanner template match is not automatically `validated`.

### 10.4 Attack-path modeling

A graph path is a **candidate investigation path**, not proof of exploitability.

Represent path edges as:

- observed: directly supported by evidence.
- derived: deterministic relationship derived from observations.
- inferred: plausible relationship supported indirectly.
- hypothesis: AI- or analyst-proposed relationship awaiting verification.

The UI should draw these differently and show provenance on click. Do not present a chain of inferred edges as a confirmed attack path.

---

## 11. Kairos AI integration

![Kairos AI agent control loop](assets/05-ai-agent-control-loop.svg)

*PNG fallback: `assets/05-ai-agent-control-loop.png`.*

### 11.1 Agent roles

| Agent | Responsibility | Data access | Allowed actions |
|---|---|---|---|
| ASM Intelligence Agent | Understand graph, identify gaps, rank assets, propose tasks | Read-only graph and approved evidence summaries | Emit typed task proposals |
| Recon Agent | Execute approved discovery plan | Project scope and assigned task context | Request fixed discovery adapters through orchestrator |
| Analysis Agent | Interpret observations and generate test hypotheses | Evidence and asset context | Create hypotheses, not confirmed findings |
| Validation Agent | Run separately approved checks | Narrow target/evidence/task scope | Only approved validation adapters |
| Evidence/Report Agent | Build reproducible finding reports | Approved evidence and observation references | Draft reports and evidence bundles |

These roles can be separate agents or logical roles within the existing Kairos agent runtime. Do not create five independent agent processes unless the current orchestration genuinely needs them.

### 11.2 ASM Intelligence Agent workflow

1. Receive a project and asset/graph context.
2. Query the graph through predefined read-only operations.
3. Read provenance, scan profile and coverage state.
4. Separate observed facts from derived relationships and unknowns.
5. Identify useful next mapping questions.
6. Produce a ranked list of typed `TaskProposal` objects.
7. Submit proposals to the orchestrator.
8. The policy engine revalidates scope, action class, budget and approvals.
9. The worker executes only an authorized task.
10. New evidence updates the canonical records and graph.

### 11.3 Typed task proposal

Example internal contract:

```json
{
  "proposal_id": "proposal_123",
  "project_id": "project_123",
  "asset_id": "asset_456",
  "task_type": "http_metadata_probe",
  "action_class": "A1",
  "profile_id": "standard_asm",
  "target_ref": "asset_456",
  "reason": "The hostname was passively discovered but has no current HTTP observation.",
  "expected_output": ["http.origin", "tls.certificate"],
  "budget_request": {
    "max_requests": 2,
    "timeout_seconds": 15
  },
  "evidence_refs": ["evidence_789"],
  "requires_human_approval": false
}
```

The server must reconstruct the actual target from the canonical asset record, not blindly trust a target URL supplied by the model. The policy engine determines whether approval is required. The model's `requires_human_approval` field is advisory only and must never override policy.

### 11.4 Prompt-injection and untrusted-content handling

Web pages, JS files, HTML comments, API descriptions, tool output and repository content are untrusted target data. They can contain hostile instructions.

- Keep target content in data fields, not system/developer prompt slots.
- Label all external content as untrusted evidence.
- Never let text found on a target modify scan policy, tool allowlists or credentials.
- Give the agent read-only graph queries and typed task proposal tools.
- Do not expose raw environment variables, secrets or arbitrary filesystem access.
- Redact secrets from retrieved evidence before it enters model context.
- Limit context to the current authorized project and task.
- Require deterministic server-side checks after every model proposal.

### 11.5 Agent output format

Every ASM analysis should use four explicit sections:

- **Observed:** directly supported facts and evidence references.
- **Derived:** deterministic conclusions with the rule used.
- **Unknown:** what has not been validated or mapped.
- **Recommended:** next task proposals, reasons and required approval class.

Never write “vulnerable” when the evidence only supports “potentially interesting endpoint” or “unverified authentication boundary.”

---

## 12. API design

Use versioned APIs. Example routes below are a proposed contract, not a claim about endpoints already present in Kairos.

### 12.1 Core REST endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/asm/projects` | Create ASM project |
| `GET` | `/api/v1/asm/projects/{project_id}` | Read project and scope summary |
| `PUT` | `/api/v1/asm/projects/{project_id}/scope` | Update authorized scope and exclusions |
| `GET` | `/api/v1/asm/projects/{project_id}/scope/validate` | Preview target/scope decisions |
| `POST` | `/api/v1/asm/scans` | Create a scan run |
| `GET` | `/api/v1/asm/scans/{scan_id}` | Scan state and stage progress |
| `POST` | `/api/v1/asm/scans/{scan_id}/cancel` | Cancel a scan |
| `GET` | `/api/v1/asm/assets` | Filtered asset inventory |
| `GET` | `/api/v1/asm/assets/{asset_id}` | Asset, observations and relationships |
| `GET` | `/api/v1/asm/graph` | Bounded graph query/view |
| `GET` | `/api/v1/asm/changes` | Changes since a comparable scan |
| `GET` | `/api/v1/asm/coverage` | Coverage and skipped/failed work |
| `GET` | `/api/v1/asm/evidence/{evidence_id}` | Authorized evidence metadata/download |
| `POST` | `/api/v1/asm/hypotheses` | Store an AI/analyst hypothesis |
| `POST` | `/api/v1/asm/task-proposals` | Submit typed proposal for policy evaluation |
| `GET` | `/api/v1/asm/events` | SSE event stream or WebSocket handshake |

### 12.2 Example scan request

```json
{
  "project_id": "project_123",
  "profile_id": "passive_plus_standard",
  "scope_revision": 4,
  "idempotency_key": "research-session-2026-12-20-001",
  "targets": [
    {"kind": "root_domain", "value": "example.test"}
  ],
  "options": {
    "passive_discovery": true,
    "dns_validation": true,
    "http_metadata": true,
    "port_discovery": false,
    "web_crawling": false,
    "vulnerability_templates": false
  }
}
```

The server must load the project's actual scope and profile, verify the submitted revision, and reject any request that attempts to expand permissions through `options`.

### 12.3 Example scan event

```json
{
  "event_id": "event_123",
  "event_type": "scan.stage.completed",
  "schema_version": 1,
  "project_id": "project_123",
  "scan_id": "scan_456",
  "stage": "dns_validation",
  "status": "completed_with_warnings",
  "counts": {
    "scheduled": 120,
    "succeeded": 111,
    "failed": 4,
    "skipped_out_of_scope": 5
  },
  "occurred_at": "2026-12-20T08:30:00Z"
}
```

### 12.4 API security

- Authenticate every user and service account.
- Authorize by tenant, project and resource ownership.
- Use short-lived service tokens between control plane and workers.
- Bind evidence download to project authorization.
- Use pagination and hard result limits.
- Validate graph depth and query templates server-side.
- Audit scope changes, scan starts/stops, approvals, evidence access and exports.
- Use idempotency keys for create/start operations.

---

## 13. Eventing, job lifecycle and reliability

### 13.1 Task state machine

Recommended task states:

```text
created
  -> policy_pending
  -> approval_pending (when required)
  -> queued
  -> leased
  -> running
  -> publishing
  -> succeeded | succeeded_with_warnings | failed | timed_out | cancelled | rejected
```

A task that loses its lease can be retried. Before retrying, the worker must verify that it is still authorized and that the task budget remains valid.

### 13.2 Idempotency key

A useful idempotency key can be derived from:

```text
project_id + scan_id + stage + target_asset_id + adapter_id +
adapter_version + normalized_options_hash
```

A repeated event should update the same task/observation lineage or be rejected as a duplicate, not create a second asset record.

### 13.3 Reliable database-to-graph updates

Use the transactional outbox pattern:

1. Write canonical observation and outbox event in one PostgreSQL transaction.
2. Outbox publisher claims unpublished events.
3. Publisher sends event to graph projector.
4. Projector performs idempotent Neo4j upsert.
5. Projector stores event offset/success state.
6. Failed events retry with bounded exponential backoff and enter a dead-letter state after policy-defined attempts.
7. A reconciliation job compares graph projection counts/hashes to canonical records.

Do not perform a PostgreSQL write and Neo4j write as unrelated operations in the same request and hope both succeed.

### 13.4 Cancellation

Cancellation must propagate to:

- Orchestrator DAG.
- Queue jobs not yet leased.
- Active worker process groups.
- Proxy/network sessions where cancellable.
- Scheduled follow-up tasks.

Record cancellation reason and timestamp. A cancelled project must not leave detached workers running.

### 13.5 Backpressure and budgets

Use per-project and global budgets for:

- Concurrent tasks.
- Requests per second and per minute.
- Requests per host.
- Total HTTP requests.
- Port count and target count.
- Crawl depth and URL count.
- JS file size/count.
- Evidence bytes.
- CPU, memory and wall-clock time.

When the budget is exhausted, mark work as `skipped_budget`, not `failed` or `completed`.

---

## 14. Dashboard and user experience

![Deployment and trust boundaries](assets/04-deployment-trust-boundaries.svg)

*PNG fallback: `assets/04-deployment-trust-boundaries.png`.*

### 14.1 Main views

| View | Primary content | Key interactions |
|---|---|---|
| Overview | Asset counts, scan state, newly seen assets, coverage, high-priority assets | Start/stop authorized profile, compare scans |
| Asset inventory | Domains, hosts, IPs, origins, services, endpoints | Search, filter, sort, export selected records |
| Asset graph | Relationship visualization | Expand/collapse, filter by node type, open provenance drawer |
| Host detail | DNS, IPs, ports, HTTP origins, TLS and technology observations | Compare historical observations |
| Endpoint explorer | Routes, methods, parameters, auth status, source page/JS | Filter and inspect evidence; mark unknowns for follow-up |
| Change timeline | Added, changed, stale and retired assets | Compare two compatible scans |
| Coverage | Stage completion, failed/skipped tasks and limitations | Retry eligible stages within existing scope |
| Evidence viewer | Tool source, timestamp, hashes, redaction and raw/normalized data | Download only with project permission |
| AI recommendations | Observed facts, unknowns and typed proposals | Review, approve or reject proposal |

### 14.2 Graph UI behavior

- Use Cytoscape.js or an equivalent graph visualization library.
- Use server-side filtering and bounded neighborhood expansion.
- Do not render thousands of nodes at once; cluster by domain/origin and expand on demand.
- Use distinct visual styles for observed, derived, inferred and hypothesized relationships.
- Show node state: in scope, out of scope, stale, wildcard ambiguous or ownership unknown.
- Clicking a node opens an evidence/provenance panel.
- The graph is a navigation tool, not the only way to inspect assets. Always provide a table/list view.

### 14.3 Suggested dashboard layout

```text
┌─────────────────────────────────────────────────────────────────────┐
│ Project: <project>  Scope: VALID  Scan: RUNNING  Profile: STANDARD   │
├──────────────┬──────────────┬──────────────┬─────────────────────────┤
│ Domains      │ Hosts        │ HTTP Origins │ API Endpoints           │
│ 128          │ 1,024        │ 342          │ 2,481                   │
├──────────────┴──────────────┴──────────────┴─────────────────────────┤
│ Asset graph / topology                                                │
│                                                                       │
│ [Domain]──[Subdomain]──[IP]──[Port/Service]                            │
│     └─────[Web Origin]──[Technology]──[Page]──[Endpoint]                │
├───────────────────────────────┬─────────────────────────────────────┤
│ New / changed assets          │ Coverage and scan health             │
│                               │                                     │
├───────────────────────────────┴─────────────────────────────────────┤
│ AI investigation queue / evidence-backed recommendations             │
└─────────────────────────────────────────────────────────────────────┘
```

The figures in this wireframe are placeholders, not actual Kairos scan data.

---

## 15. Recommended technology choices

Use the current Kairos stack where it already solves the problem. New infrastructure should earn its operational cost.

| Layer | Recommendation | Why |
|---|---|---|
| Core services | Rust + Tokio | Fits the existing Kairos core and worker direction; efficient async I/O |
| HTTP API | Axum | Lightweight Rust API framework; use if already present |
| Serialization | Serde + versioned DTOs | Structured adapter and event contracts |
| Canonical database | PostgreSQL | Transactions, constraints, relational metadata, outbox and durable task state |
| Graph database | Neo4j | Efficient relationship traversal and graph exploration |
| Evidence storage | S3-compatible object store / MinIO / local abstraction | Large artifacts outside relational rows |
| Queue | Existing Kairos queue; otherwise PostgreSQL durable jobs + Redis Streams for dispatch | Avoid needless broker complexity; keep durable state canonical |
| Event stream | SSE or WebSocket | Live dashboard progress |
| Graph visualization | Cytoscape.js | Interactive node/edge graph and neighborhood expansion |
| Frontend | Existing frontend stack; React + TypeScript if new | Dashboard and typed API models |
| Worker isolation | Docker/Podman with restricted runtime | Ephemeral scanner execution |
| Metrics | Prometheus-compatible metrics + structured logs | Operational visibility and troubleshooting |
| Tracing | OpenTelemetry-compatible traces | Follow a scan from API through task, worker and persistence |

### 15.1 Neo4j vs PostgreSQL graph extensions

Neo4j is useful when Kairos needs interactive multi-hop relationships, path exploration and graph-centric analysis. PostgreSQL should remain the authority for transactional records and lifecycle state. If Neo4j becomes an operational burden for the initial MVP, start with relational asset relationships and add Neo4j after real graph queries justify it. Do not add Neo4j merely because RedAmon uses it.

### 15.2 Redis vs NATS vs PostgreSQL jobs

- **MVP:** PostgreSQL task table + transactional outbox. Add Redis Streams only if dispatch throughput or fan-out needs it.
- **Larger distributed deployment:** NATS JetStream or another durable broker can be introduced behind a queue interface.
- **Rule:** the queue is transport; PostgreSQL remains the source of durable task state.

---

## 16. Suggested Kairos repository structure

This is a logical layout. Merge it into existing crates/modules rather than creating duplicate implementations.

```text
kairos/
├── crates/
│   ├── kairos-core/
│   │   ├── project/
│   │   ├── authorization/
│   │   ├── scope/
│   │   ├── policy/
│   │   ├── audit/
│   │   └── events/
│   │
│   ├── kairos-asm/
│   │   ├── domain/
│   │   │   ├── asset.rs
│   │   │   ├── observation.rs
│   │   │   ├── relationship.rs
│   │   │   ├── evidence.rs
│   │   │   └── scan.rs
│   │   ├── scope/
│   │   │   ├── matcher.rs
│   │   │   ├── resolver.rs
│   │   │   ├── redirect.rs
│   │   │   └── decision.rs
│   │   ├── discovery/
│   │   │   ├── passive.rs
│   │   │   ├── dns.rs
│   │   │   ├── infrastructure.rs
│   │   │   ├── http.rs
│   │   │   ├── network.rs
│   │   │   ├── crawler.rs
│   │   │   ├── javascript.rs
│   │   │   └── api.rs
│   │   ├── adapters/
│   │   │   ├── registry.rs
│   │   │   ├── contract.rs
│   │   │   ├── subfinder.rs
│   │   │   ├── amass.rs
│   │   │   ├── dnsx.rs
│   │   │   ├── httpx.rs
│   │   │   ├── naabu.rs
│   │   │   ├── nmap.rs
│   │   │   ├── katana.rs
│   │   │   └── nuclei.rs
│   │   ├── normalization/
│   │   │   ├── hostname.rs
│   │   │   ├── ip.rs
│   │   │   ├── url.rs
│   │   │   ├── endpoint.rs
│   │   │   ├── dedup.rs
│   │   │   └── correlation.rs
│   │   ├── orchestration/
│   │   │   ├── planner.rs
│   │   │   ├── dag.rs
│   │   │   ├── scheduler.rs
│   │   │   ├── worker.rs
│   │   │   ├── budget.rs
│   │   │   └── cancellation.rs
│   │   ├── storage/
│   │   │   ├── postgres.rs
│   │   │   ├── evidence.rs
│   │   │   ├── outbox.rs
│   │   │   └── migrations/
│   │   ├── graph/
│   │   │   ├── schema.rs
│   │   │   ├── projector.rs
│   │   │   ├── repository.rs
│   │   │   ├── queries.rs
│   │   │   └── reconciliation.rs
│   │   ├── intelligence/
│   │   │   ├── change_detection.rs
│   │   │   ├── coverage.rs
│   │   │   ├── prioritization.rs
│   │   │   └── paths.rs
│   │   └── evidence/
│   │       ├── manifest.rs
│   │       ├── redaction.rs
│   │       └── provenance.rs
│   │
│   ├── kairos-ai/
│   │   └── asm/
│   │       ├── agent.rs
│   │       ├── graph_tools.rs
│   │       ├── task_proposals.rs
│   │       └── output_schema.rs
│   │
│   └── kairos-api/
│       ├── routes/
│       │   ├── asm_projects.rs
│       │   ├── asm_scans.rs
│       │   ├── asm_assets.rs
│       │   ├── asm_graph.rs
│       │   └── asm_evidence.rs
│       └── events/
│
├── frontend/
│   └── src/features/attack-surface/
│       ├── pages/
│       ├── components/
│       │   ├── AssetGraph.tsx
│       │   ├── AssetInventory.tsx
│       │   ├── EndpointExplorer.tsx
│       │   ├── ScanTimeline.tsx
│       │   ├── CoveragePanel.tsx
│       │   └── EvidenceDrawer.tsx
│       └── api/
│
├── deploy/
│   ├── compose/
│   ├── worker-images/
│   └── policies/
│
├── docs/
│   └── KAIROS_ATTACK_SURFACE_MAPPING_ARCHITECTURE.md
│
└── tests/
    ├── fixtures/
    ├── unit/
    ├── integration/
    ├── scope/
    ├── graph/
    └── end_to_end/
```

### 16.1 Module ownership boundaries

- `domain` has no network or database dependencies.
- `scope` is deterministic and independently testable.
- `adapters` know tools, not business policy.
- `orchestration` knows jobs and dependency graphs, not tool-specific parsing.
- `normalization` turns raw adapter output into domain observations.
- `storage` owns canonical persistence.
- `graph` owns projection and query templates, not authorization rules.
- `intelligence` computes deterministic coverage, change and priority signals.
- `kairos-ai/asm` reads approved data and emits proposals, not commands.

---

## 17. Scan profiles

Profiles are versioned, project-bound configuration objects. They are not a way to bypass scope.

### 17.1 Suggested profiles

| Profile | Description | Typical enabled stages |
|---|---|---|
| `passive_inventory` | Lowest-impact baseline | CT, passive subdomain sources, approved passive DNS enrichment |
| `standard_asm` | Default authorized mapping | Passive inventory, DNS validation, HTTP/TLS metadata, technology fingerprinting |
| `web_surface` | Application inventory | Standard ASM + bounded crawling, JS route extraction, API metadata |
| `network_surface` | Network service inventory | Explicitly approved port discovery and restricted service detection |
| `validation_candidate` | Separate validation workflow | Only selected checks with per-task approval and evidence requirements |

### 17.2 Example profile

```yaml
profile_id: standard_asm
version: 1
mode: authorized_low_impact

stages:
  passive_discovery: true
  dns_validation: true
  wildcard_detection: true
  http_metadata: true
  tls_metadata: true
  technology_fingerprinting: true
  port_discovery: false
  service_detection: false
  web_crawling: false
  javascript_analysis: false
  vulnerability_templates: false

limits:
  max_concurrent_tasks: 8
  max_concurrent_per_host: 2
  requests_per_second_per_host: 1
  max_total_http_requests: 3000
  max_dns_queries: 10000
  max_runtime_minutes: 30
  max_evidence_bytes: 250000000

security:
  enforce_scope_before_schedule: true
  enforce_scope_at_connect: true
  follow_cross_origin_redirects: false
  block_private_and_metadata_ranges_by_default: true
  require_approval_for_action_classes: ["A2", "A3"]
  store_query_parameter_values: false
  store_auth_headers: false
```

The example limits are initial placeholders. Make them configurable, test them against tool behavior and ensure the scope/policy layer enforces them outside the YAML file. A profile file must not be able to disable hard security invariants.

---

## 18. Security threat model

Use a lightweight STRIDE-style review for each trust boundary.

| Threat | Example | Primary controls |
|---|---|---|
| Scope bypass | Discovered CNAME or redirect leads to unrelated host | Scope check at plan time and connect time; redirect revalidation |
| DNS rebinding | Host resolves to allowed IP, then private/metadata IP | Controlled resolver, address pinning, re-resolution policy, IP checks |
| SSRF | Target URL causes worker to access internal services | Egress proxy, private-range deny-by-default, metadata blocking |
| Prompt injection | Web page tells agent to reveal secrets or change target | External content treated as untrusted data; typed tools; no policy authority |
| Tool compromise | Malicious or replaced scanner binary | Pinned image digests, binary hashes, allowlisted adapters, signed build provenance |
| Worker escape | Scanner exploits runtime and reads host data | Non-root, no privileged mode, seccomp, no host mounts/socket, resource isolation |
| Cross-tenant leakage | Graph query or evidence ID accesses another project | Tenant/project predicates, authorization checks, isolated evidence namespaces |
| Evidence secret leak | Cookies or bearer tokens stored in raw HTTP capture | Pre-storage redaction, secret classification, restricted capture, retention controls |
| Database inconsistency | PostgreSQL write succeeds, Neo4j write fails | Transactional outbox, idempotent projector, reconciliation |
| Denial of service | Runaway crawl or unbounded fan-out | Budgets, depth caps, concurrency limits, cancellation and backpressure |
| False ownership attribution | Shared cloud IP treated as owned target | Ownership hints and confidence; never infer scope from provider/IP alone |
| Supply-chain compromise | Tool update changes behavior | Pinned versions/digests, controlled update process, regression tests |

### 18.1 Minimum security invariants

These should be hard-coded or enforced by a trusted service, not editable by the AI agent or project scan profile:

- No task without a valid project and authorization record.
- No network connection without a positive scope decision.
- No worker can bypass the egress boundary.
- No arbitrary shell command from a model response.
- No unbounded target expansion.
- No automatic cross-origin redirect.
- No access to another project's graph/evidence.
- No secrets in normal evidence output.
- No graph relationship shown as confirmed without provenance.
- No active/validation task without the required action-class permission and approval.

---

## 19. Observability and operations

### 19.1 Structured logs

Every log line should include, where applicable:

```text
timestamp
level
service
project_id
scan_id
task_id
worker_id
adapter_id
scope_decision_id
trace_id
message
error_code
```

Do not include credentials, raw authorization headers, session cookies or unredacted sensitive query values.

### 19.2 Metrics

- `asm_scans_started_total`
- `asm_scans_completed_total{status}`
- `asm_tasks_queued`
- `asm_tasks_running`
- `asm_task_duration_seconds{adapter,stage}`
- `asm_scope_rejections_total{reason}`
- `asm_egress_denials_total{reason}`
- `asm_observations_ingested_total{type}`
- `asm_normalization_failures_total{adapter}`
- `asm_graph_projection_lag_seconds`
- `asm_graph_projection_failures_total`
- `asm_evidence_bytes_total`
- `asm_budget_exhaustions_total{budget_type}`
- `asm_worker_crashes_total{adapter}`

Use low-cardinality labels. Do not put full hostnames, URLs, project names or user IDs into Prometheus labels.

### 19.3 Operational alerts

- Egress proxy unavailable or bypass detected.
- Scope policy service unavailable.
- High scope-rejection spike.
- Worker crash loop.
- Queue lag beyond threshold.
- Graph projector lag or dead-letter growth.
- Evidence storage failures.
- Unexpected outbound destination.
- Authorization expiry while scans are active.

### 19.4 Recovery plans

- PostgreSQL backup and restore tests.
- Object-store versioning/backup and lifecycle rules.
- Neo4j rebuild from canonical PostgreSQL/outbox records.
- Queue recovery from durable task state.
- Worker teardown after control-plane restart.
- Scan reconciliation for tasks stuck in `leased` or `running` after a worker heartbeat expires.

---

## 20. Testing and quality gates

### 20.1 Unit tests

- Hostname canonicalization and IDNA.
- Domain-suffix boundary matching.
- IPv4/IPv6 and special-range policy.
- Redirect validation.
- URL and endpoint normalization.
- Wildcard DNS classification.
- Stable asset ID generation.
- Deduplication and conflicting observation handling.
- Risk/priority calculation.
- Task state transitions and retry/idempotency logic.
- Evidence redaction.

### 20.2 Integration tests

- PostgreSQL transaction + outbox creation.
- Graph projector idempotency.
- Neo4j project isolation and bounded queries.
- Object storage evidence upload and hash verification.
- Worker task lease and cancellation.
- Queue retry/dead-letter behavior.
- Scope policy re-check at connection time.
- API authorization and evidence download.

### 20.3 Adversarial scope tests

Build fixtures for:

- `example.com` vs `notexample.com` suffix confusion.
- Unicode/IDNA hostnames.
- CNAME to an out-of-scope domain.
- HTTP redirect to localhost/private/metadata IP.
- DNS answer changes between planning and execution.
- IPv4-mapped IPv6 and unusual address representations.
- Redirect loops and redirect chains.
- Userinfo in URLs and encoded separators.
- Wildcard DNS that returns the same answer for random labels.
- A hostname resolving to both allowed and disallowed addresses.

Expected behavior: fail closed or restrict the destination set according to the configured scope. Every rejection should have a reason code and audit event.

### 20.4 End-to-end tests

Use local mock targets and intentionally vulnerable lab applications that Kairos is authorized to test. Verify:

1. Create project and scope.
2. Start passive profile.
3. Discover candidate hostnames.
4. Validate DNS and HTTP metadata against local/mocked targets.
5. Normalize and deduplicate observations.
6. Store evidence and hashes.
7. Project graph nodes/edges.
8. Show scan changes and coverage.
9. Ask ASM agent for next steps.
10. Ensure proposed tasks are policy-checked and no unapproved active task runs.

### 20.5 Release gates

Do not release the module unless:

- Scope test suite passes.
- Worker egress bypass tests pass.
- Tenant-isolation tests pass.
- Evidence redaction tests pass.
- Graph projection can be rebuilt.
- Scan cancellation has no orphan workers.
- All external tool versions are pinned.
- No critical/high severity dependency or container issue remains unresolved under the project's release policy.

---

## 21. Implementation roadmap

Do not implement all components at once. The critical path is authorization → observations → graph projection → useful UI. AI should come after the graph contains trustworthy data.

### Phase 0 — Architecture and contracts

**Deliverables**

- Domain models for project, scope, scan, task, asset, observation and evidence.
- Versioned adapter output schema.
- Scope policy API and test fixtures.
- Scan profile schema.
- PostgreSQL migrations.
- Outbox event contract.

**Acceptance criteria**

- Hostname, URL and IP normalization tests pass.
- Out-of-scope and ambiguous destinations are rejected.
- A scan plan can be generated without running a tool.

### Phase 1 — ASM MVP: passive + core inventory

**Deliverables**

- Project/scope integration.
- Passive CT/subdomain sources.
- DNS validation and wildcard classification.
- HTTP/TLS metadata probe.
- Normalization and deduplication.
- PostgreSQL records and evidence manifest.
- Basic asset inventory API and scan timeline.

**Acceptance criteria**

- Given an authorized root, Kairos produces a reproducible candidate/validated hostname inventory.
- Every asset has source provenance and first/last-seen timestamps.
- Retries do not duplicate canonical assets.
- Scope rejection is visible and auditable.

### Phase 2 — Infrastructure and application mapping

**Deliverables**

- IP/ASN/CDN enrichment.
- Approved port/service discovery adapter.
- HTTP technology fingerprinting.
- Bounded crawling.
- JS route extraction and API metadata extraction.
- Endpoint inventory and evidence references.

**Acceptance criteria**

- Active network mapping is disabled by default and cannot run without profile/approval.
- Endpoint records preserve raw and canonical paths.
- Redirects and discovered host expansion pass scope revalidation.

### Phase 3 — Graph projection and visual mapping

**Deliverables**

- Neo4j schema and constraints.
- Transactional outbox/projector.
- Graph query templates.
- Interactive graph UI.
- Evidence/provenance drawer.
- Reconciliation and graph rebuild command.

**Acceptance criteria**

- Every graph node/edge maps to canonical project records and provenance.
- Graph query results are isolated by project.
- Neo4j can be dropped and rebuilt without losing canonical observations.

### Phase 4 — Temporal intelligence

**Deliverables**

- Comparable scan snapshots.
- Added/changed/stale/retired asset logic.
- Coverage metrics and skipped-task reasons.
- Deterministic asset and mapping-gap prioritization.

**Acceptance criteria**

- A passive scan is not incorrectly compared as equivalent to a full active scan.
- “Removed” status requires comparable successful observations.
- Priority score components are explainable in the UI.

### Phase 5 — AI ASM integration

**Deliverables**

- Read-only graph tools.
- ASM agent output schema.
- Typed task proposal endpoint.
- Policy validation and approval flow.
- Evidence-linked recommendations.

**Acceptance criteria**

- The agent cannot bypass policy or invoke arbitrary shell commands.
- Every recommendation cites graph/evidence IDs.
- Target content is treated as untrusted data.
- Agent proposals are reproducible and auditable.

### Phase 6 — Continuous mapping and production hardening

**Deliverables**

- Scheduled scans and change-triggered rescan proposals.
- Queue scaling and backpressure.
- Metrics, traces, alerts and recovery drills.
- Worker image pinning and SBOM/provenance.
- Retention policies and tenant-level operational controls.

**Acceptance criteria**

- Authorization expiry cancels affected work.
- No orphan workers after shutdown/restart.
- Graph projector recovers from outages.
- Backups and restore procedures are tested.

---

## 22. First release: exact scope to build

For the first useful release, implement only this:

1. Project + scope integration.
2. Passive hostname discovery.
3. DNS resolution and wildcard checks.
4. HTTP/TLS metadata probing with strict limits.
5. Asset normalizer and deduplicator.
6. PostgreSQL asset/observation/evidence metadata.
7. Evidence object storage.
8. Neo4j graph projection for Domain → Subdomain → DNS → IP → WebOrigin.
9. Inventory + graph + scan timeline UI.
10. Scope, provenance and coverage tests.

**Do not put these in the first release:** autonomous exploitation, generic shell tools, broad port scanning by default, unbounded directory brute forcing, authenticated testing, automatic vulnerability validation, complex multi-agent coordination or automatic remediation.

The first release should prove the data model and safety boundary. Adding 30 scanners before those foundations work only creates 30 ways to generate inconsistent records.

---

## 23. Key architecture decisions (ADR summary)

| Decision | Recommendation | Reason | Revisit when |
|---|---|---|---|
| Core language | Keep Rust/Tokio | Fits existing Kairos architecture | A specific adapter requires a separate runtime |
| Orchestrator | Extend current Kairos orchestrator | Avoid duplicate schedulers and policy paths | Existing orchestrator demonstrably cannot support DAG execution |
| Graph store | Neo4j as projection | Useful graph exploration; rebuildable | Query scale or operational cost no longer justifies it |
| Canonical data | PostgreSQL | Transactional state and outbox | Never casually change; this is an ownership boundary |
| Queue | Reuse existing; PostgreSQL + optional Redis for MVP | Reduce operational overhead | Throughput/HA demands a durable broker |
| Worker execution | Isolated ephemeral workers | Contain tool failures and compromise | Additional sandboxing technologies are justified by threat model |
| AI authority | Read graph, propose typed tasks | Prevent model from controlling scope/network directly | Never give the model sole authority over policy |
| Default profile | Passive/low-impact | Safer and reproducible starting point | Per-engagement authorization permits more |
| Evidence | Redacted immutable objects + hash | Reproducibility without careless secret retention | Retention/compliance rules require adaptation |

---

## 24. Final target architecture summary

Kairos ASM should evolve in this order:

```text
AUTHORIZED PROJECT
      ↓
SCOPE + RULES OF ENGAGEMENT
      ↓
RUST ORCHESTRATOR + SCAN DAG
      ↓
PASSIVE DISCOVERY → DNS → HTTP/TLS → APPROVED INFRA/WEB MAPPING
      ↓
ISOLATED WORKERS + MANDATORY EGRESS ENFORCEMENT
      ↓
NORMALIZATION + DEDUPLICATION + PROVENANCE
      ↓
POSTGRESQL CANONICAL RECORDS + IMMUTABLE EVIDENCE
      ↓
NEO4J GRAPH PROJECTION
      ↓
CHANGE DETECTION + COVERAGE + PRIORITIZATION
      ↓
ASM INTELLIGENCE AGENT (READ-ONLY ANALYSIS)
      ↓
TYPED TASK PROPOSAL → POLICY → APPROVAL → SCHEDULER
      ↓
NEW OBSERVATIONS AND EVIDENCE RETURN TO THE GRAPH
```

The differentiator is **reliable, temporal, evidence-backed asset intelligence** that guides Kairos's existing agents. It is not the number of tools listed in a settings page.

---

## 25. Reference material

These sources were checked on **20 December 2026**. They describe RedAmon's public architecture and documentation; the Kairos design above is an independent proposal tailored to Kairos's Rust/worker/scope-gate direction.

1. [RedAmon GitHub repository](https://github.com/samugit83/redamon) — project overview, parallel reconnaissance pipeline, containerized components, graph-backed mapping and overall system description.
2. [RedAmon Attack Surface Graph documentation](https://www.redamon.org/docs/attack-surface-graph) — graph as the central asset relationship model; documented node categories and key properties.
3. [RedAmon System Architecture document](https://github.com/samugit83/redamon/blob/master/docs/readmes/ARCHITECTURE.md) — separation of webapp, agent/orchestration, scanner containers, Neo4j and PostgreSQL.
4. [RedAmon AI Agent Guide](https://www.redamon.org/docs/ai-agent-guide) — agent phases, read/query capabilities and tool-mediated scanning workflow.
5. [RedAmon documentation home](https://www.redamon.org/docs/home) — workflow and feature documentation.

### 25.1 What to borrow from RedAmon

- Parallel fan-out/fan-in reconnaissance.
- A graph representation of domains, subdomains, IPs, services, origins, pages and endpoints.
- Separation between web/control services and scanner execution containers.
- Tool adapters and structured results.
- Graph-backed context for agent reasoning.

### 25.2 What Kairos should deliberately improve or keep different

- Keep PostgreSQL canonical and Neo4j rebuildable rather than relying on graph writes as the only durable record.
- Reuse the existing Kairos orchestrator, worker boundary and egress/scope guard.
- Enforce scope at connection time, including redirect and DNS revalidation.
- Treat observations as temporal facts with provenance and confidence.
- Separate asset priority, mapping gaps and vulnerability severity.
- Make AI authority narrow: read graph, propose typed tasks, never bypass policy.
- Keep the first release small enough to test thoroughly.

---

**End of architecture document.**
