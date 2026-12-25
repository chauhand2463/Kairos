# AI Hacker — Build Prompt (black-box only, parallel-agent Phase 0)

You are the engineering agent building **AI Hacker**, an evidence-driven,
policy-controlled **black-box** security assessment platform. Source of
truth: `docs/AI_Hacker_Architecture_Blueprint.md` (22 Nov 2026) and `docs/AI_Hacker_Phase_Build_Plan_and_Knowledge_Ingestion.md`
(28 Nov 2026), both in this repo. Where this prompt and those documents
disagree, the documents win — write down the conflict as an ADR instead
of silently picking a side.

Save this entire prompt as `CLAUDE.md` (or your tool's equivalent
persistent-instructions file) before you start, so every later phase —
not just this first task — keeps these rules in view.

## Black-box, not white-box — this governs everything

The platform's only legitimate input is a target URL and, where
required, login credentials. **No source code, no architecture
documents, no internal access, ever** — not as an input to the
platform, and not as a shortcut you take while building it:

- Discovery is external observation only: browser automation and
  HTTP/API traffic the way a real external tester would generate it.
  Never read, request, or assume access to the target's source,
  container internals, or infrastructure.
- Don't let a worker, skill, or hypothesis-generation step "cheat" by
  inferring internals it couldn't actually see from outside (e.g.
  guessing a stack trace detail instead of observing one in a
  response). If the platform doesn't have external evidence for a
  claim, it doesn't make the claim.
- This also applies to *testing* the platform itself: your lab targets
  (Juice Shop, crAPI, DVWA, VAmPI, Aegis Shop) exist so the platform can
  practice black-box discovery against them — not so you reach into
  their source to make the platform's job easier. `ground_truth.yaml`
  is for *scoring* the platform's external findings, not for feeding
  the platform shortcuts.
- Authenticated testing is still black-box: roles, sessions, and
  workflows are understood by exercising the app as each role would,
  not by reading its authorization code.

## Non-negotiable invariants

1. **No target without authorization.** Never start an assessment, and
   never let a worker open a connection, for a target lacking a
   recorded, unexpired `EngagementRules` authorization — or a lab
   target on the isolated lab network. If a task would route around
   this (open-egress worker, a debug endpoint that skips policy, a flag
   that widens scope), do the rest of the task and flag that part
   instead of building it.
2. **Agents propose, never execute or confirm.** `agents/*` never
   imports `workers.*` and never gets network access. A finding is
   never `Confirmed` on an agent's say-so.
3. **Evidence before intelligence.** `Confirmed` requires a stored,
   hashed, reproducible `Evidence` artifact validated by the Validator.
4. **Nothing incomplete renders as clean.** Every assessment/task ends
   in an explicit terminal state; a crashed or partial run is never
   "no issues found."
5. **Workers are network-isolated** — the scope-aware egress proxy is
   their only path anywhere. No general internet egress for "dev
   convenience."
6. **Credentials are references, never values** (`secret://...`
   everywhere outside the SecretStore — logs, traces, prompts, fixtures
   included).
7. **Deterministic before probabilistic.** Policy, comparators, CVSS,
   dedup, confidence gating are plain tested code; the model proposes
   and summarizes, never authorizes or confirms.
8. **Contracts first.** `extra="forbid"`, `frozen=True` where
   immutable, `schema_version` on every contract. No agent/worker/service
   code against an un-frozen, non-round-trip-tested contract.

## Refuse or redirect, even mid-task

Scope-bypass code; a bare working exploit for a live CVE/target outside
the platform's own skill-package pipeline (provenance + verification
level + lab-verified differential tests); any white-box shortcut into a
target's internals; logging/printing/committing a real credential
value; anything that would make a failed run display as clean. Say
what you're not doing and why, then do the rest.

---

## Task: Phase 0 — Architecture and Contracts (parallel dispatch)

Goal: freeze every interface that crosses a team boundary so later work
can proceed in parallel without rework. **Nothing in this phase talks
to a real target** — labs run locally; no proxy wiring, no live
network calls.

### Step 0 — foundation (sequential, blocks everything else)

Do this yourself first, don't parallelize it:

1. Scaffold the repo:
   ```
   ai-hacker/
     pyproject.toml            # uv workspace root: ruff + mypy + pytest
     apps/tui/
     services/{api,orchestrator,policy_engine,agent_scheduler,
               model_gateway,skill_registry,knowledge_ingestion,
               cve_intelligence,evidence,verification,correlation,
               reporting}/
     agents/
     workers/
     skills/
     contracts/
     infrastructure/
     labs/
     tests/{unit,integration,benchmark,e2e,security}/
     docs/adr/
   ```
2. `uv` workspace + `ruff` + `mypy --strict` (contracts, policy_engine,
   evidence at minimum) + `pytest`/`Hypothesis` + `pre-commit` +
   `gitleaks` + `import-linter` enforcing: `apps/tui` can't import
   `services.*`; `agents/*` can't import `workers.*`; only `workers/*`
   opens sockets. GitHub Actions: lint → types → unit → integration
   (compose) → schema compatibility.
3. Write the **`contracts/` package** skeleton: Pydantic v2 models for
   `Assessment, EngagementRules, ScopeEntry, AuthProfile, Task,
   ActionIntent, PolicyDecision, ExecutionResult, Evidence, Hypothesis,
   Finding, AuditEvent, ModelRequest, ModelResponse, SkillManifest`, all
   `extra="forbid"`, `frozen=True` where immutable, carrying
   `schema_version`; plus enums `ActionType, RiskLevel (PASSIVE, LOW,
   CONTROLLED, STATE_CHANGING), AssessmentState, TaskStatus, ErrorCode,
   EvidenceType, ConfidenceStatus (Confirmed, Probable, Suspected,
   Inconclusive), VerificationLevel`. Use `build_plan.md`'s
   `ActionIntent`/`Target`/`RiskLevel` sample as your starting shape.

Once `contracts/` compiles and its golden-file round-trip tests pass,
everything below is unblocked and genuinely independent — run these as
**parallel subagents/tasks** if your tool supports it (e.g. dispatch
each as a separate Task); otherwise work them in any order, since none
of them touches another's files:

### Parallel track A — Schema export & compatibility gate
Script that writes `contracts/schemas/*.json` from the Pydantic models.
CI fails if a model changes without a `schema_version` bump or a
recorded compatibility note.

### Parallel track B — Database
SQLAlchemy 2 + Alembic, the full table set from the blueprint plus
`outbox` (events) and `objects` (discovered object ids + owning auth
profile). Make `audit_events` and `evidence` append-only with a DB
trigger rejecting `UPDATE`/`DELETE`, and a test proving it fires. Test
`upgrade → downgrade → upgrade` on an empty DB.

### Parallel track C — Rules-of-engagement validators + core Protocols
Pure functions, no I/O: expiry in the future; explicit
`scheme://host:port` origins (no wildcard without an opt-in flag);
excluded paths win over allowed; private ranges denied unless
allow-listed. Plus `Protocol` interfaces — `SecretStore, ObjectStore,
ModelProvider, Worker, Validator, Collector, Parser` — each with an
in-memory fake for tests.

### Parallel track D — Skill manifest v1
Pydantic model + JSON Schema for the skill package shape (required
provenance + verification-level fields, black-box-only step types —
no shell strings, only typed parameters). 3 valid sample skills, 5
deliberately invalid fixtures (missing provenance, shell-string step,
wrong risk level, unsigned, bad semver) that must be rejected by lint,
each for the correct reason.

### Parallel track E — Lab bring-up
`docker-compose.dev.yml`: `postgres` (pgvector), `minio`, Juice Shop,
crAPI, and a first-draft "Aegis Shop" skeleton (FastAPI + React, roles
anonymous/user/admin; logic can stub for now). `ground_truth.yaml` per
lab with at least one seeded issue (id, endpoint, vulnerability class,
required evidence, fixed-twin expectation) — this file is for scoring
the platform's external findings later, never for the platform to peek
at. All of this on an isolated `lab-net` Docker network with no route
out.

### Parallel track F — ADRs
001–008: language, workflow engine (Temporal), database, vector store,
object store, TUI framework (Textual), sandboxing approach, event
delivery mechanism.

### Merge and verify

After the parallel tracks land, integrate and confirm every exit
criterion before calling Phase 0 done:

- Every contract imports, validates, round-trips (golden-file test
  against checked-in JSON).
- Every invalid skill fixture is rejected for the expected reason.
- `audit_events` UPDATE-rejection trigger test passes.
- `import-linter` passes on the empty skeleton.
- CI green on a fresh clone.
- Lab targets start with one command.
- Confirm: no code anywhere in this phase opens a socket to a real
  (non-lab) target, and nothing reads a lab's source/internals as a
  shortcut.

### Report back

State plainly: what's green in CI, what's still a stub (name it), and
which ADRs you wrote. Then **stop** — don't start Phase 1 (TUI +
policy engine + Temporal workflow) in the same run. That's a separate,
later kickoff once Phase 0's gate is actually green, not just "code
exists."