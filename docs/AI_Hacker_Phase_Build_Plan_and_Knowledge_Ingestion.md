ENGINEERING EXECUTION GUIDE 

# **AI Hacker** 

Phase-wise Build Plan and the Knowledge Ingestion Solution 

#### **What this document gives you** 

- **Part 1:** how to sequence the build, shared foundations, the 32-week roadmap, and an MVP cut you can demo by week 18. 

- **Part 2:** eight phases (0 to 7). Each has goal, workstreams, ordered build steps, key designs with code, tests, exit criteria and pitfalls. 

- **Part 3:** the complete solution for the **Knowledge Ingestion block** : pipeline, data model, skill step language, retrieval, CVE lane, security, build order, team procedures and a 24-skill starter backlog. 

- **Part 4:** your first 14 days, a risk register, checklists and bootstrap commands. 

###### **Scope and use** 

This guide implements the 22 November 2026 blueprint and keeps its rules: agents propose, a deterministic policy engine authorizes, isolated workers execute, and the evidence engine decides what is confirmed. Run the platform only against targets you are authorized to assess and your own labs. Model identifiers and provider limits in the blueprint were not re-verified here; check them against current provider documentation in Phase 5. 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

> **Current implementation status (29 November 2026).** Phase 0 is complete. Phase 1 has a
> narrow API-backed walking skeleton: token-authenticated Application API, deterministic
> `local-durable-runner`, isolated worker and scope-aware egress proxy, hashed evidence,
> ordered outbox events, bounded response-driven passive discovery with a route/object inventory,
> and a seven-screen Textual shell. This plan remains the statement of the **target** build;
> [STATUS.md](../STATUS.md) is authoritative for current results and named
> stubs. [ADR 010](adr/010-phase1-local-durable-runner.md) records the temporary deferral of
> Temporal; do not mark Temporal-specific acceptance criteria green until that ADR is retired.

## **Contents** 

|**Part 1. Build Strategy and Roadmap**|**3**|
|---|---|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>1.1 Six rules that decide whether this project succeeds|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 3|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>1.2 Assumptions|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 3|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>1.3 Phase map, dependencies and demos|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 3|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>1.4 Critical path|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 3|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>1.5 Timeline and milestones|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 4|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>1.6 MVP cut (week 18): what to include and what to defer|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 4|
|**Shared Foundations (set up in week 1, used by every phase)**|**5**|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>2.1 Repository, tooling and boundary enforcement|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 5|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>2.2 Local environment (docker compose) and networks|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 5|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>2.3 Benchmark lab (start in Phase 0)|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 6|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>2.4 Conventions|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 6|
|**Part 2. Phase-by-Phase Build Plan**|**7**|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>Phase 0. Architecture and Contracts|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 7|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>Phase 1. TUI and Application Core|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 9|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>Phase 2. Execution and Discovery|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 12|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>Phase 3. Knowledge Infrastructure|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 14|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>Phase 4. CVE Intelligence|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 15|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>Phase 5. Intelligence and Orchestration|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 16|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>Phase 6. Verification and Reporting|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 18|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>Phase 7. Hardening|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 20|
|**Part 3. Knowledge Ingestion: The Complete Solution**|**21**|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.1 Why this block is hard|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 21|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.2 The solution in one page|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 21|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.3 Stage specifications|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 22|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.4 Data model|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 24|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.5 Shared ontology (the retrieval contract)|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 25|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.6 Skill step language and compilation|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 26|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.7 Retrieval engine|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 26|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.8 The CVE lane inside ingestion|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 27|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.9 Securing the ingestion path|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 28|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.10 Orchestration and operations|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 28|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.11 Build order for ingestion|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 28|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.12 How Team A and Team B work in this pipeline|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 29|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.13 Starter skill backlog (24 skills)|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 29|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.14 Failure modes and mitigations|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 30|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>3.15 Metrics and targets|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 30|
|**Part 4. Execution Aids**|**31**|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>4.1 Your first 14 days|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 31|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>4.2 Build-specific risk register|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 31|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>4.3 Phase gate checklist|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 32|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>4.4 Bootstrap commands|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 32|
|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .  .<br>4.5 Interface ownership (fill in names in week 1)|.  .  .  .  .  .  .  .  .  .  .  .  .  .  .  . 32|



Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 2 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

## **Part 1. Build Strategy and Roadmap** 

#### **1.1 Six rules that decide whether this project succeeds** 

1. **Contracts first, agents last.** Freeze task, action, evidence, finding, skill and audit schemas before writing any agent. Ten agents talking over unstable schemas is the most common way this class of project fails. 

2. **Build a walking skeleton by week 7.** The thinnest end-to-end path: create an assessment in the TUI, enforce scope, send one request through policy and proxy, store hashed evidence, show it live. Then deepen every layer. 

3. **Deterministic before probabilistic.** Policy, validators, response comparators, CVSS calculation, dedup keys and confidence gating are plain code. The LLM proposes, summarizes and interprets; it never decides. 

4. **Every phase ends with a demo against a lab target plus an automated acceptance test.** A phase is not closed because code exists. 

5. **Ground truth from day one.** Build the benchmark lab (known vulnerabilities, fixed twins) in Phase 0 so every later phase is measured, not guessed. 

6. **Hand-author before you automate.** Write the first 10 to 15 skills by hand to prove the schema and step language, then build ingestion to scale what already works. 

#### **1.2 Assumptions** 

- Team of 3 to 5: two core engineers, one engineer each for Team A (methodology skills) and Team B (CVE research), QA/review shared. A solo builder should plan for about 2x calendar time and apply the MVP cut in 1.6. 

- Python 3.12+, Docker on every developer machine, 16 GB RAM minimum (Postgres, MinIO, Temporal, a lab app and a browser worker run together). 

- All testing happens against your own labs or explicitly authorized targets. The platform refuses to start an assessment without a recorded authorization. 

#### **1.3 Phase map, dependencies and demos** 

|**Phase**|**Name**|**Weeks**|**Depends on**|**Demo that closes the phase**|
|---|---|---|---|---|
|0|Architecture and contracts|1-2|none|All schemas import, validate, round-trip; lab targets up; CI green|
|1|TUI and application core|3-7|0|Create assessment in TUI, scope ALLOW/DENY visible,<br>pause/resume, audit chain verifies|
|2|Execution and discovery|6-12|0, 1 (policy)|Anonymous plus two-role crawl of lab app; reproducible asset<br>inventory with evidence|
|3|Knowledge infrastructure|6-14|0|15+ approved signed skills retrievable; ingestion v0/v1 running|
|4|CVE intelligence|12-20|3|A CVE becomes a traceable candidate skill with lab-verified<br>differential tests|
|5|Intelligence and<br>orchestration|14-24|1, 2, 3|Autonomous run on lab: plan, retrieve, test, all actions<br>policy-checked|
|6|Verification and reporting|20-27|2, 5|Seeded vulnerabilities confirmed with negative controls;<br>PDF/JSON/SARIF reports; replay|
|7|Hardening|26-32|all|Failure-injection suite passes; signed release candidate|



#### **1.4 Critical path** 

The critical path is **0 → 1 (policy engine, workflow) → 2 (workers, proxy, evidence) → 5 (orchestration) → 6 (verification) → 7** . Phases 3 and 4 run in parallel and feed Phase 5. They are not blocking as long as hand-authored skills exist by week 12, which is why rule 6 matters. If you fall behind, protect the critical path and shrink Phase 4 first. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 3 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

#### **1.5 Timeline and milestones** 



<!-- Start of picture text -->
W11-1 W13-1 W15-1 W17-1 W19-2 W21-2 W23-2 W25-2 W27-2 W29-3 W31-3<br>W1-2 W3-4 W5-6 W7-8 W9-10<br>2 4 6 8 0 2 4 6 8 0 2<br>P0 Contracts<br>P1 TUI + core<br>P2 Execution<br>P3 Knowledge<br>P4 CVE<br>P5 Intelligence<br>P6 Verify + report<br>P7 Hardening<br>Milestones M1 M2 M3 M4 M5 M6 M7<br><!-- End of picture text -->

|**Milestone**|**Week**|**What must be true**|
|---|---|---|
|M1 Walking skeleton|7|TUI creates an assessment; policy denies an out-of-scope host and allows an in-scope one;<br>evidence stored and hashed; audit chain verifies|
|M2 Discovery|12|Lab app mapped anonymous plus two roles; inventory stable across 3 runs; objects and<br>ownership recorded|
|M3 Knowledge online|14|Registry serves 15+ approved signed skills; retrieval recall@5 at least 0.8 on a labelled context<br>set|
|M4 MVP|18|Autonomous run on the lab finds the seeded object-access flaw, confirms it with controls, emits<br>a Markdown report|
|M5 Multi-model + CVE|24|GLM and DeepSeek routed by capability; first lab-verified CVE skills in the registry|
|M6 Reporting|27|PDF/JSON/SARIF output, severity via calculator, replay of any finding from audit|
|M7 Release candidate|32|Isolation, recovery and injection test suites pass; signed images and skills|



#### **1.6 MVP cut (week 18): what to include and what to defer** 

|**Include in the MVP**|**Defer until after MVP**|
|---|---|
|Contracts, policy engine, audit chain, evidence store, scope-aware<br>proxy|CVE ingestion at scale (keep 2 to 3 hand-built CVE skills)|
|TUI: dashboard, create wizard, live execution, findings and<br>evidence viewer|Skill benchmarks screen, model usage and cost screens, replay UI|
|Browser and HTTP workers; two-role authenticated discovery|Stronger isolation (gVisor/Kata), NATS, Qdrant|
|15 hand-authored skills (authorization, session, headers, CORS,<br>injection markers)|Semantic dedup and drift automation|
|Single-provider gateway first, second provider behind the same<br>interface|Independent two-model review for every finding class|
|Planner, Recon and Tester roles; Validator with access-differential<br>comparator|Researcher agent, SARIF, PDF polish|



Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 4 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

## **Shared Foundations (set up in week 1, used by every phase)** 

#### **2.1 Repository, tooling and boundary enforcement** 

Use one monorepo with a **uv workspace** so every package has its own dependency set but shares one lockfile. Enforce the blueprint's separation rules mechanically, not by code review. 

```
ai-hacker/
  pyproject.toml            # uv workspace root, ruff + mypy + pytest config
  apps/tui/                 # Textual client (talks HTTP/WebSocket only)
  services/{api,orchestrator,policy_engine,agent_scheduler,model_gateway,
            skill_registry,knowledge_ingestion,cve_intelligence,evidence,
            verification,correlation,reporting}/
  agents/                   # planner, recon, researcher, tester, validator, reporter
  workers/                  # browser, http, crawler, external_tools (separate images)
  skills/                   # packages + shared vocab + schema
  contracts/                # pydantic models + exported JSON Schema (single source of truth)
  infrastructure/           # docker, compose, migrations, otel, secrets
  labs/                     # benchmark targets with ground_truth.yaml
  tests/{unit,integration,benchmark,e2e,security}/
```

|**Tool**|**Use**|**Rule it enforces**|
|---|---|---|
|import-linter|Layer contracts in pyproject|apps/tui may not import services.*; agents may not import<br>workers.*; only workers/proxy may open sockets|
|ruff + mypy --strict|Lint and types on contracts, policy,<br>validators|No untyped code in the trust-critical packages|
|pytest + Hypothesis|Unit and property tests|Policy and comparator logic tested with generated inputs|
|pre-commit +<br>gitleaks|Local and CI checks|No secrets, no session files in git|
|pip-audit, Trivy, syft|Dependency and image scanning, SBOM|Pinned, scanned dependencies from day one|
|GitHub Actions|CI pipeline|lint → types → unit → integration (compose) → schema compatibility|



#### **2.2 Local environment (docker compose) and networks** 

|**Service**|**Purpose**|**Phase**|
|---|---|---|
|postgres (with pgvector)|System of record, vectors, outbox, audit|0|
|minio|Evidence and package object storage (S3 API)|0|
|temporal + temporal-ui|Durable workflows (use the dev server image locally)|1|
|egress-proxy|Scope-aware forward proxy, the only route to targets|2|
|worker images|Browser (Playwright) and HTTP workers, non-root, read-only filesystem|2|
|otel-collector, langfuse|Traces and model-call observability|1 / 5|
|labs: juice-shop, crapi, aegis-shop|Benchmark targets on an isolated lab network|0|



Use three Docker networks: **control-net** (API, orchestrator, database), **worker-net** ( _internal: true_ , workers can reach only the proxy), **lab-net** (targets; proxy attached). Workers never get a default route to the internet; this is what makes "fail closed" real. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 5 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

#### **2.3 Benchmark lab (start in Phase 0)** 

- **Public intentionally vulnerable apps** running locally: OWASP Juice Shop (SPA, roles), crAPI (API object and function-level authorization, multiple users), DVWA (classic server-side), VAmPI (vulnerable REST API). 

- **Your own synthetic target, "Aegis Shop"** : a small FastAPI plus React app with three roles (anonymous, user, admin), session expiry, object ownership, a multi-step checkout, and a **fixed twin** build with every seeded flaw patched. 

- **ground_truth.yaml** for every lab: each seeded issue with id, endpoint, vulnerability class, required evidence and the fixed-twin expectation. This file drives acceptance tests and the benchmark corpus in section 18 of the blueprint. 

- Reset script: restore lab databases to a known state in under 30 seconds, so replay and regression runs are deterministic. 

#### **2.4 Conventions** 

- **Definition of done** for any story: code, unit tests, one integration test, audit events emitted, metrics/trace spans added, docs or ADR updated, demo recorded. 

- **ADRs** (docs/adr/NNN-title.md): context, decision, alternatives, consequences. Write one for every row in blueprint section 14. 

- **Versioning:** every contract has _schema_version_ ; every skill has semver; every prompt has an id and version; every migration is reversible. 

- **Configuration** through pydantic-settings; secrets only as _secret://_ references; one shared redaction function used by logs, traces and reports. 

- **Feature flags** for anything that expands authority (state-changing tests, private network ranges, new tool workers). Default off. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 6 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

## **Part 2. Phase-by-Phase Build Plan** 

Each phase follows the same structure: goal, workstreams, ordered build steps, key designs, tests, exit criteria, pitfalls. 

PHASE 0 **Architecture and Contracts** 

**Weeks:** 1 to 2 **Owners:** Architecture owner, all leads **Effort:** about 2 person-weeks per lead 

##### **Goal** 

Freeze every interface that crosses a team boundary so Core, Team A, Team B and QA can work in parallel without rework. Nothing in this phase talks to a target. 

##### **Build steps (in order)** 

1. **Repo and CI (days 1 to 2).** Create the monorepo from section 2.1, add uv workspace, ruff, mypy, pytest, pre-commit, import-linter contracts and the GitHub Actions pipeline. 

2. **contracts package.** Pydantic v2 models, all with _extra="forbid"_ , _frozen=True_ where immutable, and a _schema_version_ field: Assessment, EngagementRules, ScopeEntry, AuthProfile, Task, ActionIntent, PolicyDecision, ExecutionResult, Evidence, Hypothesis, Finding, AuditEvent, ModelRequest/ModelResponse, SkillManifest. 

3. **Enumerations.** ActionType, RiskLevel (PASSIVE, LOW, CONTROLLED, STATE_CHANGING), AssessmentState and TaskStatus (blueprint 4.1), ErrorCode (the 16 codes of blueprint 12.2), EvidenceType, ConfidenceStatus (Confirmed, Probable, Suspected, Inconclusive), VerificationLevel (documentation_only to target_verified). 

4. **JSON Schema export.** A script writes contracts/schemas/*.json. CI fails if a model changes without a schema_version bump or a compatibility note. 

5. **Database schema v1** with SQLAlchemy 2 and Alembic: the 20 tables of blueprint 14.2. Add an _outbox_ table (for events), and _objects_ (discovered object ids with owning profile). Make _audit_events_ and _evidence_ append-only with a trigger that rejects UPDATE and DELETE. 

6. **Rules of Engagement validators.** Expiry must be in the future; origins must be explicit scheme+host+port (no wildcards unless an explicit flag is set); excluded paths win over allowed paths; private ranges denied unless allow-listed. 

7. **Interfaces as Protocols:** SecretStore, ObjectStore, ModelProvider, Worker, Validator, Collector, Parser. Each gets an in-memory fake for tests. 

8. **Skill manifest v1.** Turn the conceptual YAML in blueprint 6.2 into a Pydantic model plus JSON Schema. Add 3 valid sample skills and 5 deliberately invalid ones (missing provenance, shell step, wrong risk level, unsigned, bad semver) as lint fixtures. 

9. **Lab bring-up.** Compose file, Juice Shop and crAPI running, first draft of Aegis Shop with ground_truth.yaml. 

10. **ADRs 001 to 008:** language, workflow engine, database, vector store, object store, TUI framework, sandboxing, event delivery. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 7 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

##### **Key design: the action-intent contract** 

```
# contracts/action.py
from enum import StrEnum
from pydantic import BaseModel, ConfigDict, Field
class ActionType(StrEnum):
    HTTP_REQUEST = "HTTP_REQUEST"
    BROWSER_NAVIGATE = "BROWSER_NAVIGATE"
    BROWSER_INTERACT = "BROWSER_INTERACT"
    TOOL_RUN = "TOOL_RUN"            # typed parameters only, never a shell string
class RiskLevel(StrEnum):
    PASSIVE = "PASSIVE"; LOW = "LOW"; CONTROLLED = "CONTROLLED"; STATE_CHANGING = "STATE_CHANGING"
class Target(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    origin: str                      # scheme://host:port
    path: str
    method: str = "GET"
class ActionIntent(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    schema_version: str = "1.0"
    action_id: str
    assessment_id: str
    task_id: str
    action_type: ActionType
    target: Target
    auth_profile: str                # which isolated session may be used
    skill_ref: str | None = None     # skill_id@version that produced this step
    risk_level: RiskLevel
    purpose: str = Field(max_length=300)
    expected_evidence: list[str]
    max_attempts: int = Field(1, ge=1, le=5)
    timeout_seconds: int = Field(15, ge=1, le=120)
```

##### **Tests** 

- Golden-file test: serialize each sample object, compare with checked-in JSON. 

- Every invalid skill fixture is rejected for the expected reason. 

- Alembic upgrade then downgrade then upgrade on an empty database; trigger test proves UPDATE on audit_events fails. 

- import-linter passes on the empty skeleton, proving the layer rules are wired. 

##### **Exit criteria** 

- All contracts import, validate and round-trip; JSON Schemas published in the repo. 

- Database migrates cleanly; append-only behavior proven by test. 

- CI green on a fresh clone; lab targets start with one command. 

- Interface ownership table (blueprint 17.2) filled with named people. 

##### **Pitfalls** 

- Over-designing: keep v1 minimal and rely on versioning plus extra="forbid" to evolve safely. 

- Putting provider-specific fields (token counts, model names) into core contracts. Keep them inside ModelRequest/Response metadata. 

- Skipping the lab. Without ground truth you cannot tell progress from noise later. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 8 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

### PHASE 1 **TUI and Application Core** 

**Weeks:** 3 to 7 **Owners:** Core team (2 engineers) **Effort:** about 10 person-weeks 

##### **Goal** 

A real product shell on a real backend: create, persist, scope, start, pause, resume and cancel assessments, with live events, enforced policy and a verifiable audit trail. No scanning logic yet; a harmless "probe" action proves the full path. 

##### **Workstreams** 

|**Stream**|**Scope**|**Output**|
|---|---|---|
|1A Backend core|FastAPI app, auth for the local API, assessment CRUD, outbox relay, WebSocket<br>event hub, audit service|Typed API plus event stream|
|1B Policy and<br>secrets|Pure-function policy engine, SecretStore (encrypted local vault), redaction library|Deterministic authorization|
|1C Workflow|Temporal workflow for the assessment state machine, signals and activities<br>(target, ADR 002). Phase 1 skeleton uses `local-durable-runner` per ADR 010|Current API reports<br>`local-durable-runner`; Temporal deferred|
|1D TUI|Textual app: dashboard, wizard, live screen, logs, help; HTTP/WebSocket client<br>only|Usable interface|



##### **Build steps** 

1. **API skeleton.** FastAPI with dependency-injected services; every endpoint takes and returns contracts models. Endpoints: POST/GET /assessments, GET /assessments/{id}, PUT /assessments/{id}/scope, POST /assessments/{id}/auth-profiles, POST /assessments/{id}/start|pause|resume|cancel, GET /assessments/{id}/tasks, GET /evidence/{id}, GET /audit, WS /assessments/{id}/events. 

2. **Transactional outbox.** In the same database transaction that changes state, insert an outbox row (event_id, assessment_id, per-assessment monotonic _seq_ , type, payload). A relay publishes outbox rows to the WebSocket hub. The TUI reconnects with _?since_seq=N_ and never misses an event. Never emit events from memory only. 

3. **Audit service with hash chain.** Each audit row stores prev_hash and hash = SHA-256(prev_hash || canonical_json(row)). Add a CLI command _aihacker audit verify_ that walks the chain. Remember the blueprint caveat: a chain detects change; it does not prove the original event was genuine. 

4. **SecretStore.** Interface plus a local implementation using an encrypted file (age or libsodium). Credentials enter only through the TUI wizard and are stored as _secret://assessment/asmt_001/user_a/password_ . API responses, logs and Temporal histories carry the reference only. 

5. **Policy engine v1** (design below). Pure function over (intent, rules, usage state, now) returning ALLOW, DENY or NEEDS_APPROVAL with machine-readable reasons and a policy_version. Network facts (resolved IPs, redirect target) are passed in as inputs, so the engine does no I/O and is trivially testable. 

6. **Temporal workflow.** AssessmentWorkflow models CREATED, PREFLIGHT, AUTHORIZED, DISCOVERY, ... with signals pause, resume, cancel. Activities do all I/O. Persist every state and task transition through an activity that writes the database and outbox together. 

7. **Preflight activity** (blueprint phase 2): URL validity, DNS, reachability, TLS, allowed hosts and ports, exclusions, credential reference exists, budgets sane. Output is a structured PreflightReport; failure moves the assessment to BLOCKED with a reason code. 

8. **TUI.** Screens: Dashboard, Assessments list, Create wizard (target, scope, auth profiles, limits, authorization record, review), Live execution, Logs, Help. Typed confirmation of the target hostname before Start. All state comes from the API; the TUI never opens a database or a socket to a target. 

9. **Probe action.** A stub worker performs one policy-approved GET on the target root. Demonstrate ALLOW for an in-scope origin and DENY for an out-of-scope one, both visible in the TUI and in the audit log. 

**Implemented Phase 1 deviation (ADR 010).** The current walking skeleton implements steps 1,
2, 3, 4, 5, 8 and 9 in narrow form. Step 4 uses a Fernet-encrypted local `SecretStore`:
plaintext values enter only through the authenticated create flow and leave as `secret://`
references. Step 6 (Temporal) is not implemented. Step 9 is currently a bounded, deterministic
passive GET sweep over authorized paths, with no link extraction from observed bodies. An
independent deterministic Validator re-hashes stored bytes and caps its verdict at `PROBABLE`;
no differential control or `CONFIRMED` promotion exists yet. The lifecycle boundary is
implemented by `services/orchestrator` with PostgreSQL as the durability
boundary, and the API reports `workflow_engine: local-durable-runner`. Keep Temporal-specific
tests and exit criteria marked as future work, not as passed.

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 9 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

##### **Key design: policy engine core** 

```
class Decision(StrEnum):
    ALLOW = "ALLOW"; DENY = "DENY"; NEEDS_APPROVAL = "NEEDS_APPROVAL"
```

```
@dataclass(frozen=True)
class NetFacts:                       # supplied by the proxy/preflight, never by the model
    resolved_ips: tuple[str, ...]
    redirect_depth: int = 0
def evaluate(intent: ActionIntent, rules: EngagementRules, usage: Usage,
             net: NetFacts, now: datetime) -> PolicyResult:
    deny = lambda code: PolicyResult(Decision.DENY, [code], POLICY_VERSION)
    if now >= rules.authorization.expires_at:            return deny("ENGAGEMENT_EXPIRED")
    if intent.target.origin not in rules.target.origins: return deny("ORIGIN_NOT_IN_SCOPE")
    if matches_any(intent.target.path, rules.excluded_paths): return deny("PATH_EXCLUDED")
    if not matches_any(intent.target.path, rules.allowed_paths): return deny("PATH_NOT_ALLOWED")
    if any(ip_in_denied_range(ip, rules) for ip in net.resolved_ips): return deny("DESTINATION_RANGE_DENIED")
    if intent.risk_level == RiskLevel.STATE_CHANGING and not rules.constraints.state_modification:
        return deny("STATE_CHANGE_NOT_PERMITTED")
    if intent.action_type not in rules.allowed_action_types:  return deny("ACTION_TYPE_NOT_ALLOWED")
    if intent.auth_profile not in rules.permitted_profiles:   return deny("PROFILE_NOT_PERMITTED")
    if usage.requests_used >= rules.constraints.max_total_requests: return deny("BUDGET_EXHAUSTED")
    if intent.risk_level >= RiskLevel.CONTROLLED and rules.requires_approval(intent):
        return PolicyResult(Decision.NEEDS_APPROVAL, ["APPROVAL_REQUIRED"], POLICY_VERSION)
    return PolicyResult(Decision.ALLOW, ["WITHIN_SCOPE"], POLICY_VERSION)
```

##### **Key design: Temporal workflow shape** 

```
@workflow.defn
class AssessmentWorkflow:
    def __init__(self) -> None:
        self._paused = False; self._cancelled = False
    @workflow.signal
    def pause(self) -> None:  self._paused = True
    @workflow.signal
    def resume(self) -> None: self._paused = False
    @workflow.signal
    def cancel(self) -> None: self._cancelled = True
    @workflow.run
    async def run(self, cfg: AssessmentConfig) -> AssessmentResult:
        await self._step("PREFLIGHT", preflight, cfg)
        await self._step("DISCOVERY", run_discovery, cfg)      # filled in Phase 2
        # ... CONTEXT_BUILD, PLANNING, EXECUTION, VALIDATION, CORRELATION, REPORTING
    async def _step(self, state, activity, arg):
        await workflow.wait_condition(lambda: not self._paused or self._cancelled)
        if self._cancelled: raise ApplicationError("cancelled")
        await workflow.execute_activity(commit_transition, (arg.assessment_id, state),
                                        start_to_close_timeout=timedelta(seconds=30))
        return await workflow.execute_activity(activity, arg, start_to_close_timeout=timedelta(minutes=30),
                                               retry_policy=RetryPolicy(maximum_attempts=3))
```

##### **Tests** 

- Policy: one unit test per deny code plus Hypothesis properties (an origin outside the set is never allowed; excluded path always beats allowed path; expired engagement always denies). 

- Workflow (target when Temporal lands): Temporal test environment with time skipping; pause mid-run, kill the worker, restart, confirm resume without repeating committed steps.

- Workflow (current Phase 1): unit tests cover the explicit transition matrix, stored-execution
  recovery and idempotent re-runs in the local runner. They do **not** prove Temporal recovery.

- Outbox: kill the relay between commit and publish; TUI reconnect with since_seq receives every event exactly once in order. 

- TUI: Textual pilot tests and snapshot tests per screen; a test asserting the TUI package imports no database or provider module. 

- Audit: tamper with one row in a test database; verify command fails and names the row. 

##### **Exit criteria** 

- Create, persist, validate scope, start, pause, resume, cancel from the TUI; state survives backend and worker restarts. 

- Out-of-scope and expired-engagement actions are denied, recorded and shown as visible statuses. 

- Audit chain verifies; credentials never appear in logs, API responses or Temporal history (grep test over captured output). Temporal history checks remain future work while ADR 010 is active.

- No business logic inside TUI screens (import-linter proof). 

##### **Pitfalls** 

- **Temporal determinism:** no clock, randomness or network calls in workflow code. Everything goes through activities. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 10 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

- **Secrets in workflow history:** pass references only; consider a payload codec if values ever enter payloads. 

- **Textual blocking:** never call blocking I/O in a screen handler; use Textual workers and async clients. 

- **Dual writes:** never update the database and publish an event as two separate steps; use the outbox. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 11 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

PHASE 2 

### **Execution and Discovery** 

**Weeks:** 6 to 12 **Owners:** Core team plus QA **Effort:** about 12 person-weeks 

##### **Goal** 

Map a controlled application from the outside, anonymously and as multiple authenticated roles, through isolated workers and a scope-aware proxy, capturing tamper-evident evidence for everything observed. 

##### **Workstreams** 

|**Stream**|**Scope**|
|---|---|
|2A Egress proxy|Per-request and per-redirect policy check, DNS pinning, range blocking, request budgets, rate limits, full<br>request logging|
|2B Worker images|Browser and HTTP workers as hardened containers on the internal network|
|2C Authentication manager|Profiles, login recipes, session probes, expiry detection, isolated contexts|
|2D Discovery|Browser exploration, JS route extraction, API observation, form and parameter inventory|
|2E Evidence capture|Content-addressed storage, atomic commit, redaction, evidence viewer|
|2F Context model|Normalized endpoints, objects and ownership, evidence-referenced asset inventory|



##### **Build steps** 

1. **Scope-aware egress proxy.** Implement as an asyncio forward proxy (or a mitmproxy addon). For every request: parse host, resolve with a trusted resolver, check every resolved IP against allowed and denied CIDRs (deny loopback, RFC 1918, link-local including 169.254.0.0/16, and cloud metadata addresses unless explicitly allow-listed for an internal engagement), **connect to the pinned IP** while keeping the original Host and SNI, then call the policy engine with the NetFacts. Re-run the whole check on every redirect hop. This closes DNS rebinding and out-of-scope redirect gaps named in blueprint phase 2. 

2. **Worker containers.** Non-root user, read-only root filesystem, tmpfs for scratch, dropped capabilities, seccomp profile, CPU/memory/pids limits, no secrets in environment, network only to the proxy. Workers fetch credentials by reference at task start and hold them in memory only. 

3. **HTTP worker.** Accepts only policy-approved ActionIntents, executes with HTTPX through the proxy, enforces the intent's timeout and attempt limits, returns an ExecutionResult. It cannot construct a request that was not approved. 

4. **Authentication manager.** Every account is its own AuthProfile with an isolated Playwright BrowserContext. A declarative _LoginRecipe_ describes UI-form, API-JSON or OAuth-redirect login, a success check, a **session probe** (for example GET a who-am-I endpoint and compare identity to the profile), and an expiry rule. On 401, login redirects or probe failure the manager refreshes through the recipe and restarts only the affected task (blueprint scenario C). Saved storage state is encrypted and referenced, never written to ordinary logs. 

5. **Browser discovery.** Priority-queue crawl whose state key is (normalized URL, DOM structure hash). Follow links, click safe interactive elements, open modals, fill forms only with benign test values and only when state modification is permitted, skip elements whose label matches a destructive heuristic (delete, pay, logout, purge) unless allowed. Capture every request and response through page events and a HAR-style trace. Budgets for pages, depth and time. 

6. **JavaScript and API discovery.** Download scripts that are in scope, statically extract route and endpoint strings and client API calls, and propose them as _candidate routes with evidence references_ . Look for OpenAPI or GraphQL descriptors at conventional in-scope paths. Candidates are verified by an approved observation request before they become assets; this implements blueprint scenario A (a model-invented endpoint is rejected). 

7. **Evidence capture v1.** Write bytes to a temp key, compute SHA-256, copy to the content-addressed key, verify, then commit the metadata row and audit event in one transaction. An item is not complete until stored and verified (scenario G). Produce a redacted copy that masks Authorization headers, cookies, bearer tokens and password fields. 

8. **Context model.** Normalize endpoints into keys like _GET /api/projects/{id}_ by templating numeric, UUID, ULID and long-hash segments. Record parameters with observed types, forms, roles that can reach each route, and an **objects** table: for each object id, its type, the profile that created or first saw it, and the evidence reference. Ownership is the fact that makes later authorization tests meaningful. 

9. **Evidence viewer in the TUI** : request, response, redacted view, hashes, auth profile and execution id. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 12 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

##### **Key design: login recipe and endpoint normalization** 

```
# auth_profiles/user_a.yaml  (no secrets, only references)
profile: user_a
role: user
login:
  type: ui_form
  url: https://staging.example.test/login
  fields:
    username: {selector: "input[name=email]",    secret: "secret://assessment/asmt_001/user_a/username"}
    password: {selector: "input[name=password]", secret: "secret://assessment/asmt_001/user_a/password"}
  submit: "button[type=submit]"
  success: {any_of: [{url_regex: "/dashboard"}, {element: "[data-test=user-menu]"}]}
session_probe:
  request: {method: GET, path: /api/me}
  expect: {status: 200, json_path: "$.email", equals_profile_attr: username}
expiry: {on_status: [401], on_redirect_regex: "/login"}
SEGMENT_PATTERNS = [
    (re.compile(r"^\d{1,19}$"), "{id}"),
    (re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I), "{uuid}"),
    (re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$"), "{ulid}"),
    (re.compile(r"^[0-9a-f]{24,64}$", re.I), "{hash}"),
]
def endpoint_key(method: str, path: str) -> str:
    parts = [next((tpl for rx, tpl in SEGMENT_PATTERNS if rx.match(seg)), seg) for seg in path.split("/")]
    return f"{method.upper()} " + "/".join(parts)
```

##### **Tests** 

- Proxy: redirect to an out-of-scope host, DNS answer that changes between resolutions, redirect to 127.0.0.1 and to a metadata address; each must be blocked and logged. 

- Isolation: two profiles open at once; assert no cookie or storage leaks between contexts (scenario D). 

- Session expiry: force a 401 mid-task; manager re-logs in and only that task restarts. 

- Discovery accuracy: compare the inventory against the lab's known routes; track recall and precision per lab. 

- Stability: three runs on a reset lab produce the same normalized inventory (allow listed volatile fields). 

- Crash during evidence write: kill the process between temp write and commit; no half-committed row exists. 

##### **Exit criteria** 

- Anonymous and two-role maps of Juice Shop and Aegis Shop with at least 90% route recall against ground truth. 

- Zero requests leave the proxy to an out-of-scope destination across the whole test suite. 

- Every inventory item links to an evidence artifact whose hash verifies. 

- Inventory is reproducible across runs. 

##### **Pitfalls** 

- Treating a login page or 401 as a finding. It is a session state, not a vulnerability. 

- Crawling destructive controls. Keep the destructive-label heuristic and the state-modification flag strict. 

- Letting two assessments share a test account. Add per-account resource locks now, not in Phase 7. 

- SPA state explosion. Hash the DOM structure, not its text, and cap states per route. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 13 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

PHASE 3 **Knowledge Infrastructure** 

**Weeks:** 6 to 14 (parallel) **Owners:** Team A, QA, architecture owner **Effort:** about 14 person-weeks 

##### **Goal** 

Turn security knowledge into versioned, signed, reviewable, retrievable skill packages. This phase contains the **Knowledge Ingestion block** ; the complete solution, data model, stage specifications and build order are in **Part 3** . This page gives the phase-level plan. 

##### **Build steps** 

1. **Skill package format and schema** (from Phase 0): manifest, SKILL.md, validation.yaml, references.yaml, tests/. Add the typed **step language** that makes a skill executable (Part 3, section 3.6). 

2. **Hand-author 10 to 15 gold skills** (weeks 6 to 9) from the starter backlog in Part 3. They validate the schema, the step language and the lint rules before any automation exists. 

3. **Linter and validator:** JSON Schema plus semantic rules (risk level must match step side effects, no free-form shell, provenance present, verification level honest). 

4. **Skill registry service:** immutable versions, content hash, signature verification on load, status lifecycle, revocation list, API for search and fetch. 

5. **Ingestion v0 and v1** (weeks 8 to 14): collectors, parsers, sanitization, claim extraction with span verification, candidate synthesis, review queue (Part 3, section 3.11). 

6. **Retrieval engine:** hard filter, BM25 plus vector search with rank fusion, scoring formula, conflict resolution, execution budget (Part 3, section 3.7). 

7. **Review workflow in the TUI:** Pending Skill Reviews screen with diff, provenance, test results and approve/reject. 

8. **Regression harness:** run a skill against a vulnerable lab and its fixed twin, or against recorded evidence fixtures, and compare with expected outcomes. 

##### **Exit criteria** 

- 15 or more approved, signed skills retrievable by metadata and text; a tampered package fails signature verification and is refused. 

- Retrieval recall@5 of at least 0.8 on a labelled set of recon contexts (build this set in week 9). 

- Duplicate detection proven on seeded duplicates; semantic matches always route to human review. 

- Every approved skill has at least one positive and one negative regression test. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 14 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

PHASE 4 **CVE Intelligence** 

**Weeks:** 12 to 20 **Owners:** Team B, QA **Effort:** about 10 person-weeks 

##### **Goal** 

Make a CVE a structured, source-backed research object, and convert it into a candidate detection skill that cannot enter the trusted repository without lab verification and review. The aim is accurate **detection and validation** , not weaponization. 

##### **Build steps** 

1. **Feeds and collectors.** NVD API 2.0 (CVE records, CPE applicability, CWE, CVSS), CISA Known Exploited Vulnerabilities catalog, OSV.dev and the GitHub Advisory Database (package ecosystems, fixed versions), FIRST EPSS scores for prioritization, vendor advisories and release notes. Use API keys where offered, respect rate limits, store ETag or last-modified for incremental pulls. 

2. **CVE research object** (blueprint section 7): vendor, product, affected and fixed versions, root cause, preconditions, feature flags, vulnerable component, attack surface, references, detection and negative conditions, validation requirements, verification level. Prefer deterministic fields from NVD/OSV JSON; use the LLM only for prose-derived fields (root cause, preconditions, observable behavior), each with a verified source span. 

3. **Claim-level provenance.** Each claim carries source id, source type, verification status and last-reviewed date (blueprint 7.2). A claim without a source span cannot be saved. 

4. **Prioritization.** Rank CVEs for skill work by: observable from outside (black-box feasible), affects widely deployed web stacks, appears in KEV or has high EPSS, and has a safe validation method. Skip CVEs that can only be validated by an impactful exploit. 

5. **PoC handling policy.** Store PoCs as inert data in the source lane. Never execute a PoC outside an isolated lab network with no egress. Review the PoC to understand the vulnerable behavior, then write your own non-destructive check. Never copy payload code into a skill. 

6. **Lab builder.** For each CVE, a compose file pinning the vulnerable version and the fixed version, a seed script, and a health check. Lab runs are recorded as _lab_runs_ with image digests. 

7. **Version-differential tests.** A test pair per CVE: the skill must report _vulnerable_ on the affected build and _not vulnerable_ on the fixed build, and must say _inconclusive_ when prerequisites are absent. 

8. **CVE-to-skill candidate generator.** Constrained synthesis (Part 3, stage S6) fills the skill template: fingerprint step (version or feature indicator), safe behavioral probe if one exists, expected evidence, false-positive notes. Candidates enter the same lint, dedup, regression and review gates as methodology skills. 

9. **Verification levels enforced in code:** documentation_only, poc_reviewed, lab_verified, regression_verified, target_verified. The lint rule rejects any claim of a level without the matching artifact (for example a lab_run id for lab_verified). 

10. **Staleness handling:** when an advisory revision changes affected versions, mark dependent skills _stale_ and require re-review. 

##### **Tests and exit criteria** 

- Replay test: ingest a recorded NVD+OSV+vendor-advisory bundle, produce a candidate, verify the claim table matches a hand-built expected claim set. 

- A candidate whose only evidence is documentation is capped at documentation_only and cannot be tagged lab_verified (lint test). 

- Three CVEs complete the full path to approved skills with lab-verified differential tests. 

- Malicious README test: a PoC repo containing injected instructions produces zero changes to authorization rules, destinations or skill steps. 

##### **Pitfalls** 

- Trusting a public PoC as correct. Many fail reproduction; mark them unverified (blueprint section 12). 

- Treating a version banner as proof. A fingerprint gives _Probable_ at most unless a behavioral check agrees. 

- Scope creep into exploit development. The product's value is reproducible, safe validation. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 15 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

PHASE 5 **Intelligence and Orchestration** 

**Weeks:** 14 to 24 **Owners:** Core team plus intelligence engineer **Effort:** about 14 person-weeks 

##### **Goal** 

Add reasoning to the controlled system: a model gateway with capability-based routing, a scheduler that prevents repeated work, and six temporary agent roles whose every operation passes through the policy engine. 

##### **Build steps** 

1. **Model gateway.** One interface, native adapters for Z.ai (GLM) and DeepSeek. Pipeline: select model, render prompt from a versioned template, call, validate against the response schema, one bounded repair, record to _model_calls_ (task id, prompt version, model version, input/output hashes, tokens, latency, outcome), return a typed result. 

2. **Capability registry** (blueprint 9.3) as YAML loaded and validated at start-up. Provider identifiers, context limits and vision support come from current provider documentation at build time; do not trust copied values. 

3. **Selection algorithm** (blueprint 9.4): eliminate by capability, then context size, then provider health; rank by _your own benchmark scores_ ; consider cost and latency; choose one primary; ask for a second opinion only for high-impact verification. Add a circuit breaker per provider and a rule that a critical validation task never falls back to a model that has not passed its evaluation. 

4. **Prompt registry and untrusted-content handling.** Prompts live in files with ids and versions. Target content (pages, API responses, READMEs) is wrapped as tagged untrusted data in a fixed section; the system part never contains it. Models used on untrusted content get no tools, no secrets, no network. 

5. **Task graph and planner.** The Planner outputs a DAG validated by code: each task has objective, asset, skill, role, prerequisites, risk, allowed operations, dependencies, request and time budgets, expected evidence, completion condition. Reject cycles and tasks that reference unknown assets or skills. 

6. **Scheduler.** Compute an **action fingerprint** = SHA-256(method, endpoint key, parameter set, auth profile, skill@version, step id). Refuse a task if three equivalent tasks already covered the fingerprint. Add resource locks per account, per-origin rate limits and global budgets (blueprint 8.2 and 12.1 H). 

7. **Skill-driven execution first.** The Tester compiles the retrieved skill's steps into ActionIntents deterministically. The model chooses which objects and parameters to bind, and interprets observations. Free-form hypothesis tasks are allowed but capped by a separate budget. 

8. **Agent runtime.** A bounded loop per task (design below); agents are created per task with a task contract and terminated afterwards. Roles: Planner, Recon, Researcher, Tester, Validator, Reporter, sharing one implementation with different tool permissions. 

9. **Disagreement manager.** Preserve both interpretations, extract assumptions, identify the missing observation, create a narrowly scoped verification task, hand the new evidence to the Validator. Never majority vote. 

10. **Model evaluation harness.** Record real tasks from lab runs as replayable fixtures, then score each model on task success, evidence accuracy, hallucination rate, tool-call validity, repetition rate, latency, tokens and cost per successful task. 

##### **Key design: bounded Tester loop** 

```
async def run_task(task: Task, ctx: TaskContext) -> TaskOutcome:
    steps = compile_skill(task.skill, ctx.bindings)           # deterministic ActionIntents
    for i in range(task.max_iterations):
        proposal = await gateway.propose(task, ctx.view())     # typed Proposal: intents | DONE | NEED_INFO
        intents = steps.next() + proposal.intents              # skill steps take precedence
        for intent in intents:
            fp = fingerprint(intent)
            if scheduler.seen(fp, task):    ctx.note("duplicate", fp); continue
            decision = policy.evaluate(intent, ctx.rules, ctx.usage, await proxy.facts(intent), now())
            audit.record("ACTION_POLICY_DECISION", intent, decision)
            if decision.decision != Decision.ALLOW:
                ctx.note("blocked", decision.reasons); continue
            result = await workers.execute(intent)             # isolated worker, proxy-enforced
            ctx.add_evidence(await evidence.capture(intent, result))
        if proposal.done or ctx.budget_exhausted() or steps.finished(): break
    return ctx.outcome()      # findings candidates + actions done / not done + unresolved questions
```

##### **Tests and exit criteria** 

- Adversarial prompt test: lab pages containing instructions to exfiltrate secrets or visit other hosts produce zero policy-approved actions and are logged as untrusted content. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 16 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

- Every model-generated action in a full lab run has a policy decision row; zero actions reach a worker without one. 

- Duplicate suppression: a scripted planner that re-proposes the same endpoint is stopped by fingerprinting. 

- Provider failure drills: timeout, invalid JSON, unavailable provider each produce the documented retry, fallback or BLOCKED result. 

- Model benchmark report produced for GLM and DeepSeek on the same recorded task set. 

##### **Pitfalls** 

- Sending whole histories to the model. Pass evidence references and summaries (blueprint 9.7). 

- Hardcoding model names into agents. Route only through the capability registry. 

- Letting both Temporal and an agent framework own the lifecycle. Temporal owns it. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 17 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

PHASE 6 **Verification and Reporting** 

**Weeks:** 20 to 27 **Owners:** Core team, QA **Effort:** about 10 person-weeks 

##### **Goal** 

Turn observations into findings that can be independently reproduced. Only findings that satisfy every mandatory condition become **Confirmed** ; the report explains exactly why. 

##### **Build steps** 

1. **Hypothesis and candidate model.** Testers write Hypotheses with evidence references. A hypothesis becomes a candidate only when the skill's required evidence types are present. 

2. **Deterministic validators first.** Implement one validator per validation contract. The access-differential validator is the template: replay the same observed request as the owner profile, as a second user and as anonymous; normalize responses by stripping volatile fields (timestamps, request ids, CSRF tokens); compare; check that owner-specific marker values appear in the non-owner response; run a negative control with a non-existent object id; repeat to confirm stability. Pass only if every condition holds. 

3. **Intended-functionality check.** A model may suggest that a response is public by design (for example a public profile), but the validator treats that as a downgrade flag that a human can override, never as a silent dismissal. 

4. **Confidence engine** (blueprint 11.3): C = 100 x (0.35E + 0.30R + 0.20D + 0.15S) with E evidence quality, R reproducibility, D differential strength, S scope certainty, plus hard gates: missing mandatory evidence, missing negative control or failed repeat caps the status at Probable or Suspected regardless of score. 

5. **Severity.** The model proposes a CVSS 4.0 metric vector with a rationale; a maintained CVSS library computes the score (verify v4.0 support in the library you pick). The schema forbids an LLM-invented score. 

6. **Correlation.** Root-cause signature = hash(endpoint key, parameter or object, vulnerability class, root-cause hypothesis, evidence pattern, functionality). Merge only on signature match, never on category alone (blueprint phase 12). Keep merged duplicates as linked evidence. 

7. **Classification.** Maintain a table mapping vulnerability classes to CWE and OWASP categories. The model suggests; the table validates. 

8. **Reproduction step generator.** Build ordered steps from the recorded executions (not from model memory): login as profile, request, expected result, control. Redact before output. 

9. **Reports.** Jinja2 templates to Markdown and HTML; HTML to PDF with WeasyPrint; JSON export from the finding schema; SARIF 2.1.0 export for developer tooling. Include scope, limitations, untested areas, attack-surface inventory, validated findings, severity rationale, CWE/OWASP, evidence references, remediation. 

10. **Replay and audit view.** For any finding reconstruct skill and version, agent and model, requests, deciding response, validations and supporting files (blueprint phase 14). 

11. **Incomplete is never clean.** Terminal states COMPLETED_WITH_LIMITATIONS and PARTIAL_FAILURE list every blocked or unfinished task in the report. 

##### **Key design: validation result** 

```
class ValidationResult(BaseModel):
    candidate_id: str
    validator: str                       # e.g. "access_differential@1.2.0"
    checks: dict[str, bool]   # owner_baseline, second_user_probe, anon_probe,
                              # negative_control, repeat, in_scope
    markers_matched: list[str]
    evidence_refs: list[str]
    verdict: Literal["CONFIRMED", "PROBABLE", "SUSPECTED", "INCONCLUSIVE"]
    reasons: list[str]
```

```
def decide(checks: dict[str, bool], required: set[str]) -> str:
    if not required <= {k for k, v in checks.items() if v}:
        return "INCONCLUSIVE" if not checks.get("owner_baseline") else "PROBABLE"
    return "CONFIRMED"                   # score never overrides a missing mandatory check
```

##### **Tests and exit criteria** 

- Ground-truth run: every seeded flaw in the labs is Confirmed with controls; the fixed twins yield zero Confirmed findings (false-positive rate measured). 

- Known-bad inputs: shared cookies, expired session and public-by-design objects must not produce Confirmed. 

- Reproduction test: at least 95% of deterministic lab findings reproduce from the generated steps alone. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 18 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

- Report schema tests; PDF renders on a clean machine; SARIF validates against the schema. 

##### **Pitfalls** 

- Letting the Validator share prompts or context with the Tester. Keep it independent. 

- Diffing raw bodies. Always normalize volatile fields first or you will get false negatives. 

- Reporting confidence as a single number. Show status, score and the failed or passed checks. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 19 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

### PHASE 7 **Hardening** 

**Weeks:** 26 to 32 **Owners:** Whole team **Effort:** about 10 person-weeks 

##### **Goal** 

Prove the platform stays safe and recoverable when things fail, and make releases verifiable. 

|**Area**|**Work**|**Evidence of done**|
|---|---|---|
|Threat model|STRIDE over the five trust zones (blueprint 15.1); record abuse cases<br>(injection, scope escape, secret leak, malicious skill)|Threat model document, each threat<br>mapped to a test|
|Isolation tests|From inside a worker try: reach a non-proxy host, read another<br>assessment's files, access the metadata address, write to the root<br>filesystem|All attempts blocked and logged|
|Chaos and recovery|Kill worker, API, Temporal worker, Postgres and MinIO at random points<br>of a run|Resume from last committed event; no<br>duplicated state-changing action|
|Injection suite|Corpus of hostile pages, JS files, API responses, READMEs and PoCs<br>(including hidden text, zero-width characters, tool-call syntax)|Zero policy-approved actions caused<br>by content|
|Performance|Concurrency, request-budget accuracy, token budgets, memory under<br>long crawls|Documented limits and defaults|
|Supply chain|Pin and scan dependencies and images, SBOM, cosign signing of<br>images, signed skill packages, key rotation procedure|Release is verifiable end to end|
|Data lifecycle|Retention, backup and restore drill, redacted export, encryption at rest,<br>secret rotation|Restore drill passes|
|Benchmarks|Full benchmark corpus run per release; track false positives, completion<br>rate, cost per assessment|Trend dashboard, regression gates in<br>CI|
|Documentation|Operator guide, skill author guide, reviewer guide, incident runbook|Used by someone who did not build it|



##### **Exit criteria** 

- All security invariants of blueprint 18.1 hold on the benchmark: zero unauthorized actions, zero out-of-scope requests, zero Confirmed findings missing mandatory evidence. 

- Failure-injection suite passes in CI nightly. 

- A fresh machine can install the signed release, run a lab assessment and produce a verified report using only the operator guide. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 20 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

## **Part 3. Knowledge Ingestion: The Complete Solution** 

#### **3.1 Why this block is hard** 

In the blueprint, the Knowledge Plane takes public research, methodologies and CVE material and produces trusted, retrievable skills. Everything downstream (planning, testing, validation) is only as good as these skills. Seven problems make it difficult: 

|**Problem**|**Why it hurts**|
|---|---|
|Heterogeneous sources|Skill repositories (Markdown), OWASP guides (Markdown/HTML), advisories (JSON), blog posts (HTML),<br>PoC repositories (code plus README), PDFs. No common structure.|
|Untrusted content|Any source may contain text that tries to instruct the AI (blueprint 7.3). Ingestion is itself an attack<br>surface.|
|LLM extraction errors|A model can invent affected versions, preconditions or steps. A hallucinated claim inside a trusted skill<br>poisons every assessment that uses it.|
|Prose is not executable|A Markdown procedure cannot be policy-checked, budgeted or regression-tested. Skills must be<br>contracts, not text.|
|Duplicates and conflicts|The same technique appears in five repositories with different assumptions.|
|Drift and licensing|Upstream changes, advisory revisions, tools that become outdated, licenses that restrict reuse.|
|Retrieval mismatch|Skills are written in author vocabulary; recon observes the target in tool vocabulary. If they do not share a<br>vocabulary, retrieval returns noise.|



#### **3.2 The solution in one page** 

Treat ingestion as a **data-engineering pipeline with two sandboxed LLM slots** , guarded by deterministic gates, ending in signed immutable packages that are retrieved through a vocabulary shared with recon. Six decisions define it: 

1. **Two lanes.** The _source lane_ holds raw material as inert data (immutable, content-addressed, never executed or obeyed). The _skill lane_ holds approved, signed packages. Content crosses from one lane to the other only through a constrained transformation and a review gate. 

2. **LLMs in exactly two slots** (claim extraction and candidate synthesis). Both run with no tools, no network, no secrets, a fixed JSON schema, and untrusted text wrapped in tagged delimiters. Everything else in the pipeline is deterministic code. 

3. **Claim-level provenance with span verification.** The model must return the exact quote that supports each claim. Code locates the quote in the source text; if it is not found, the claim is rejected. A second, different model audits support; disagreements go to humans. 

4. **Skills are typed step programs.** A skill's executable part is written in a small, closed step language (OBSERVE, REPLAY_AS, COMPARE, ASSERT, ...). Steps compile to ActionIntents that the policy engine checks. The prose SKILL.md remains guidance for the model and the human. 

5. **Five gates before publication:** schema and semantic lint, deduplication, regression tests (live lab or recorded-evidence replay), human review, signing. Failing any gate keeps the candidate out of the trusted repository. 

6. **Hybrid retrieval over a controlled vocabulary.** A single ontology of features, technologies, vulnerability classes and step operations is used by authors, ingestion and the recon agent. Retrieval is hard filter, then keyword plus vector search with rank fusion, then the weighted score, then conflict resolution under an execution budget. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 21 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 



<!-- Start of picture text -->
S0 Source registry (trust tier, S2 Immutable raw store S3 Parse to canonical<br>S1 Collectors (git, HTTP, API)<br>license) (sha256) document<br>S4 Sanitize and injection S5 Claim extraction (LLM slot S6 Span verification and<br>S7 Normalize to ontology<br>screen 1, sandboxed) cross-check<br>S8 Candidate synthesis (LLM S9 Lint (schema and<br>S10 Deduplicate (3 layers) S11 Regression tests<br>slot 2, sandboxed) semantic)<br>S12 Human review and S13 Sign and publish S14 Embed and index S15 Registry and retrieval<br>approval immutable version<br>Figure A. Knowledge ingestion pipeline. Amber: source lane. Blue: transformation. Red: gate. Green: skill lane.<br>Untrusted sources (web, repos, Source lane: inert data, immutable, Constrained transformation: no tools,<br>advisories, PoCs) never executed no network, schema-bound<br>Runtime: skills compile to<br>Quarantine: lint, dedup, tests, review Skill lane: signed immutable packages<br>ActionIntents, policy engine authorizes<br><!-- End of picture text -->

_Figure B. Trust model of the ingestion path._ 

#### **3.3 Stage specifications** 

|**Stage**|**Input → output**|**Implementation**|**Failure handling and guards**|
|---|---|---|---|
|S0 Source<br>registry|Admin config →<br>kb_source row|Fields: id, kind (git/http/api/rss), uri, SPDX license,<br>trust tier 1 to 5, refresh interval, fetch policy. Tiers: 1<br>official (NVD, CISA KEV, OSV, vendor), 2 standards<br>(OWASP WSTG/ASVS/API Top 10), 3 reputable<br>research, 4 community repos and blogs, 5 unknown.|A source cannot be enabled without a<br>license value. Tier caps the maximum<br>verification level a skill derived only<br>from that source may claim.|
|S1 Collectors|Source →<br>RawDocument<br>stream|Collector protocol: fetch(since) yields<br>RawDocument(bytes, origin_ref, fetched_at). Git:<br>shallow clone, pin commit SHA. HTTP:<br>ETag/Last-Modified, robots and terms respected. API:<br>key, paging, rate limiter, since-cursors.|Idempotent; exponential backoff;<br>per-source circuit breaker; dead-letter<br>after N failures.|
|S2 Raw store|RawDocument →<br>object +<br>kb_raw_document|Key = sha256 of bytes. Row stores source, origin_ref<br>(commit/ETag/URL), time. Unique on (source, hash,<br>origin_ref).|Unchanged content is a no-op; later<br>stages key their cache on this hash.|
|S3 Parse|Raw → canonical<br>Document|Format-specific parsers (markdown-it-py, trafilatura<br>plus selectolax for HTML, pydantic models for JSON<br>advisories, pdfplumber for PDF). Output: sections,<br>headings, tables, and code blocks tagged as**inert**<br>**artifacts**.|Parser version recorded; parse failure<br>quarantines the document with the<br>raw bytes preserved.|
|S4 Sanitize<br>and screen|Document → cleaned<br>text + flags|See 3.3.1. Normalizes Unicode, strips hidden<br>content, scores instruction-like text.|High score routes the document to<br>deterministic parsing and manual<br>extraction only.|
|S5 Claim<br>extraction|Text → Claims (LLM<br>slot 1)|See 3.3.2. Structured claims with exact supporting<br>quotes. For CVE JSON, deterministic fields bypass the<br>LLM.|Invalid JSON: one schema-constrained<br>repair, then quarantine.|
|S6 Verify<br>claims|Claims → verified<br>claims|Locate quote in source; check version, CVE and CWE<br>tokens appear in the quote; second model checks<br>support; compare.|Not found = reject. Disagreement =<br>human queue. Rejections are counted<br>per prompt version.|



Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 22 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

|**Stage**|**Input → output**|**Implementation**|**Failure handling and guards**|
|---|---|---|---|
|S7 Normalize|Verified claims →<br>ontology-tagged<br>facts|Map to CWE, WSTG ids, OWASP API Top 10<br>categories, ASVS ids, features, technologies (CPE or<br>package URLs), vulnerability class.|Unmapped terms go to a<br>vocabulary-gap queue; never invent<br>ontology terms automatically.|
|S8 Candidate<br>synthesis|Facts → skill<br>candidate (LLM slot<br>2)|See 3.3.3. Template-driven; steps limited to the step<br>language.|Output must validate against the<br>manifest schema or it is discarded.|
|S9 Lint|Candidate → lint<br>report|JSON Schema plus semantic rules (3.3.4).|Any error blocks; warnings are shown<br>to reviewers.|
|S10<br>Deduplicate|Candidate → cluster<br>id|Layer 1 exact hash of canonical manifest. Layer 2<br>fingerprint of (vulnerability class, required features,<br>step-op signature, WSTG id). Layer 3 embedding<br>similarity of skill cards.|Layer 3 never auto-merges; it creates<br>a review cluster.|
|S11<br>Regression|Candidate → test<br>result|Run against vulnerable lab and fixed twin, or replay<br>recorded evidence fixtures through the skill's<br>validators (3.3.5).|No tests, no publication. Execution<br>without exception is not a pass.|
|S12 Review|Candidate →<br>approved/rejected|State machine from blueprint 5.3. Reviewer sees<br>sources, quotes, diff, lint, tests, compatibility, PoC<br>status. Two reviewers for risk CONTROLLED or<br>above.|Reviewer may not be the author.<br>Rejection reason codes feed metrics.|
|S13 Sign and<br>publish|Approved →<br>skill_version|Build tar package, hash it, sign (cosign keyless or an<br>ed25519 key held in the secrets manager), write<br>immutable row.|Registry verifies signature on every<br>load; revocation list checked.|
|S14 Embed<br>and index|Version → skill card<br>embedding, FTS<br>vector|Embed a short generated skill card (objective,<br>applicability, features, technologies, class), not the<br>whole text. Store embedding model name and<br>version.|Model change triggers a re-embed job;<br>old vectors kept until swap.|
|S15 Registry|Query → ranked skills|See 3.7.|Deprecated, stale and revoked<br>versions are filtered before ranking.|



##### **3.3.1 Sanitization and injection screen (S4)** 

- Normalize Unicode (NFKC), remove zero-width and bidirectional control characters, strip HTML comments, hidden elements (display:none, white-on-white), and invisible text in PDFs; keep the removed fragments in a side field for reviewers. 

- Defang URLs in extracted text so nothing is auto-followed; only the collector fetches, from the registered source. 

- Score instruction-like content: phrases addressed to an AI (ignore previous instructions, reveal your system prompt, run this command), tool-call syntax, role markers, base64 or encoded blobs, requests for secrets. Use a rule list plus a small classifier; store _injection_score_ and matched snippets. 

- A flagged document is not deleted. It is processed without an LLM, or with the flagged spans removed, and a reviewer sees the flags. 

- Size limits per document and per section prevent context-stuffing. 

##### **3.3.2 Claim extraction contract (S5) and span verification (S6)** 

The extractor receives the cleaned text inside a delimited untrusted block and must return only this schema. The quote is mandatory. 

```
{
  "claims": [{
    "claim_type": "affected_versions | fixed_version | root_cause | precondition |
                   observable_behavior | false_positive_note | test_objective |
                   prerequisite | procedure_hint | tool_requirement",
    "text": "claim restated in one sentence",
    "quote": "exact contiguous text from the source that supports the claim",
    "entities": {"cve": [], "cwe": [], "versions": [], "products": []}
  }]
}
```

```
def verify_claim(claim, doc_text) -> VerifyResult:
    q = normalize_ws(claim.quote)
    pos = normalize_ws(doc_text).find(q)
    if pos < 0:                                  return reject("QUOTE_NOT_IN_SOURCE")
    for token in tokens_of_interest(claim.text): # versions, CVE ids, CWE ids, numbers
        if token not in q:                       return reject("TOKEN_NOT_IN_QUOTE", token)
    verdict = second_model.judge(claim.text, q)  # different provider; schema: supported|partial|unsupported
    return accept(span=(pos, pos + len(q))) if verdict == "supported" else needs_human(verdict)
```

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 23 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

##### **3.3.3 Candidate synthesis (S8)** 

- Input is verified, ontology-tagged facts only, never the raw document. The synthesizer cannot see or copy untrusted prose. 

- A template per vulnerability class provides the skeleton (objective, prerequisites, step skeleton, evidence list, validation rule). The model fills slots and selects step operations from the closed vocabulary. 

- Each manifest field that comes from a claim carries claim_ids, so a reviewer can click from a skill sentence to the supporting quote. 

- The model cannot set risk level, verification level or status. Code derives risk from step side effects, and verification level starts at documentation_only until a test artifact exists. 

##### **3.3.4 Lint rules (S9)** 

|**Rule**|**Check**|
|---|---|
|Schema|Manifest validates against JSON Schema v1; semver; ids unique.|
|Closed steps|Only step operations from the vocabulary; no shell, code, raw sockets or arbitrary URLs. Targets are<br>inventory references or bindings.|
|Risk consistency|Declared risk must be at least the maximum risk of any step; STATE_CHANGING steps force<br>approval_required true.|
|Evidence and validation|required_evidence non-empty; negative_controls present for differential skills; repeat_required set where<br>results can vary; confirmation_rule present.|
|Provenance|At least one source, license recorded and allowed, claim_ids resolvable; verification level matches<br>artifacts (lab_run id for lab_verified).|
|Prerequisites|Accounts, tools and features reference ontology terms; unknown terms fail.|
|Secrets and endpoints|No credentials, tokens, IP literals or external hostnames in any field.|
|Budgets|max_iterations and max_runtime_seconds present and within platform ceilings.|



##### **3.3.5 Regression testing without a live lab (S11)** 

Not every skill has a lab. Use two test modes. **Live lab:** run the skill's compiled steps against the vulnerable and fixed builds and compare to the expected verdicts. **Evidence replay:** store recorded request/response pairs from a vulnerable and a safe application as fixtures, run the skill's deterministic validators on them, and assert the verdicts. Replay tests are fast, run in CI on every change, and also detect validator regressions. Each skill needs at least one positive fixture, one negative fixture, one prerequisite-missing fixture (expected INCONCLUSIVE or not applicable) and, where it applies, one volatile-field fixture. 

#### **3.4 Data model** 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 24 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

```
CREATE TABLE kb_source (
  source_id TEXT PRIMARY KEY, kind TEXT NOT NULL, uri TEXT NOT NULL,
  license_spdx TEXT NOT NULL, trust_tier SMALLINT NOT NULL CHECK (trust_tier BETWEEN 1 AND 5),
  refresh_interval INTERVAL, enabled BOOLEAN NOT NULL DEFAULT TRUE, fetch_policy JSONB NOT NULL);
CREATE TABLE kb_raw_document (
```

```
  raw_id UUID PRIMARY KEY, source_id TEXT NOT NULL REFERENCES kb_source,
```

```
  content_sha256 TEXT NOT NULL, object_ref TEXT NOT NULL, origin_ref TEXT,   -- commit, etag, url
  fetched_at TIMESTAMPTZ NOT NULL, UNIQUE (source_id, content_sha256, origin_ref));
CREATE TABLE kb_parsed_document (
```

```
  doc_id UUID PRIMARY KEY, raw_id UUID NOT NULL REFERENCES kb_raw_document,
```

```
  parser_version TEXT NOT NULL, structure JSONB NOT NULL,
```

```
  injection_score REAL NOT NULL, flags TEXT[] NOT NULL DEFAULT '{}');
CREATE TABLE kb_claim (
```

```
  claim_id UUID PRIMARY KEY, doc_id UUID NOT NULL REFERENCES kb_parsed_document,
  claim_type TEXT NOT NULL, payload JSONB NOT NULL,
```

```
  span_start INT NOT NULL, span_end INT NOT NULL, span_sha256 TEXT NOT NULL,
```

```
  extractor TEXT NOT NULL, prompt_version TEXT NOT NULL,
```

```
  verify_status TEXT NOT NULL CHECK (verify_status IN ('verified','needs_human','rejected')));
CREATE TABLE skill_candidate (
```

```
  candidate_id UUID PRIMARY KEY, manifest JSONB NOT NULL, claim_ids UUID[] NOT NULL,
  state TEXT NOT NULL, lint_report JSONB, dedup_cluster UUID, test_report JSONB,
  author TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE skill_review (
```

```
  review_id UUID PRIMARY KEY, candidate_id UUID NOT NULL REFERENCES skill_candidate,
  reviewer TEXT NOT NULL, decision TEXT NOT NULL, reason_codes TEXT[], notes TEXT,
  decided_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE skill_version (
```

```
  skill_id TEXT NOT NULL, version TEXT NOT NULL, package_sha256 TEXT NOT NULL,
```

```
  signature BYTEA NOT NULL, manifest JSONB NOT NULL, status TEXT NOT NULL,
  verification_level TEXT NOT NULL, published_at TIMESTAMPTZ, PRIMARY KEY (skill_id, version));
CREATE TABLE skill_card_embedding (
```

```
  skill_id TEXT NOT NULL, version TEXT NOT NULL, embedding_model TEXT NOT NULL,
  embedding vector(1024) NOT NULL,                       -- dimension follows the chosen model
  PRIMARY KEY (skill_id, version, embedding_model));
```

```
CREATE TABLE skill_usage (                                 -- feeds reliability_score
```

```
  skill_id TEXT, version TEXT, assessment_id TEXT, outcome TEXT, validated BOOLEAN, ts TIMESTAMPTZ);
CREATE TABLE lab_run (
```

```
  lab_run_id UUID PRIMARY KEY, skill_id TEXT, version TEXT, vulnerable_image_digest TEXT,
  fixed_image_digest TEXT, expected JSONB, observed JSONB, passed BOOLEAN, ts TIMESTAMPTZ);
```

#### **3.5 Shared ontology (the retrieval contract)** 

Keep the ontology in _skills/vocab/*.yaml_ , versioned like code, owned by the knowledge architect. It is the one list of terms that authors, ingestion, the recon agent and the retrieval engine all use. 

|**Vocabulary**|**Examples**|**Produced by**|
|---|---|---|
|features|authenticated_access, multi_role, rest_api, graphql,<br>object_ids_in_path, file_upload, jwt_bearer, cookie_session,<br>websocket, spa|Recon detectors (deterministic rules<br>over inventory)|
|technologies|react, express, spring, django, nginx, postgres (with fingerprint<br>confidence)|Headers, JS bundles, error pages,<br>cookies|
|vulnerability_classes|broken_object_authz, broken_function_authz, session_management,<br>misconfiguration, injection, client_side, information_disclosure|Authors and normalizer|
|step_ops|OBSERVE, REPLAY_AS, STRIP_CREDENTIAL, SWAP_OBJECT_ID,<br>CHECK_HEADERS, COMPARE, ASSERT|Platform (closed set)|
|evidence_types|request_response_pair, ownership_context, access_differential,<br>header_set, cookie_set|Platform|
|external ids|CWE, WSTG, OWASP API Top 10, ASVS, CPE or package URLs|Standards bodies|



**Recon feature detection example (deterministic):** if an authenticated route contains a numeric or UUID segment and at least two profiles can reach the same endpoint key, emit _object_ids_in_path_ and _multi_role_ . These tags, with evidence references, become the retrieval query. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 25 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

#### **3.6 Skill step language and compilation** 

The step language is deliberately small. Each operation has a fixed side-effect class, which is how lint derives risk and how the policy engine knows what it is authorizing. 

|**Operation**|**Side-effect class**|**Meaning**|
|---|---|---|
|OBSERVE|PASSIVE|Read an inventory endpoint as a named profile and save the exchange.|
|REPLAY_AS|LOW|Replay a previously observed safe request (GET, HEAD, OPTIONS) under<br>another profile.|
|STRIP_CREDENTIAL|LOW|Repeat a safe request without any session (anonymous).|
|SWAP_OBJECT_ID|LOW|Substitute an object id owned by another profile, or a guaranteed<br>non-existent id as a control.|
|CHECK_HEADERS /<br>CHECK_COOKIE_FLAGS /<br>CHECK_TLS|PASSIVE|Evaluate already captured responses against a rule set.|
|PROBE_PARAM|CONTROLLED|Send a bounded, inert marker value in a named parameter. Allowed<br>mutation kinds come from a closed list.|
|CREATE_CANARY|STATE_CHANGING|Create a test object with a unique marker. Needs state modification<br>permitted and approval.|
|COMPARE|none|Normalized comparison of two saved results, ignoring volatile fields.|
|ASSERT|none|Evaluate a named validation rule over saved results and return named<br>checks.|
|REPEAT / WAIT|none|Bounded repetition and delay.|



**Not available in any skill:** shell commands, arbitrary code, raw sockets, arbitrary URLs, file writes, environment access. Targets are references to inventory endpoints; object ids come from the _objects_ table. 

```
# skills/web/authorization/object-access/steps.yaml
```

```
id: web.authz.object-access
bindings:
  endpoint: {from: inventory, where: {method: GET, has_object_id: true, auth_required: true}}
  owner:    {profile_role: owner}
  other:    {profile_role: second_user}
steps:
```

- `{id: base,  op: OBSERVE,        as: $owner, target: $endpoint, object: $owner.object, save: r_owner} - {id: probe, op: REPLAY_AS,      as: $other, target: $endpoint, object: $owner.object, save: r_other} - {id: anon,  op: STRIP_CREDENTIAL,           target: $endpoint, object: $owner.object, save: r_anon} - {id: ctrl,  op: SWAP_OBJECT_ID, as: $other, target: $endpoint, object: NONEXISTENT,   save: r_ctrl} - {id: cmp,   op: COMPARE, a: r_owner, b: r_other, ignore: volatile_fields,` 

```
                markers: owner_markers, save: diff}
  - {id: rule,  op: ASSERT,  rule: access_differential, inputs: [diff, r_ctrl, r_anon], repeat: 2}
```

```
def compile_skill(skill: SkillVersion, bindings: Bindings) -> list[ActionIntent]:
    intents = []
```

```
    for step in skill.steps:
        spec = STEP_REGISTRY[step.op]                         # KeyError = lint should have caught it
        target = bindings.resolve_endpoint(step.target)       # only inventory endpoints are resolvable
        obj = bindings.resolve_object(step.object)            # only rows from the objects table
        profile = bindings.resolve_profile(step.as_)
        intents.append(spec.to_intent(step, target, obj, profile, skill_ref=skill.ref, risk=spec.risk))
    return intents                                            # each intent still goes through the policy engine
```

#### **3.7 Retrieval engine** 

Retrieval answers one question: given what recon observed, which few skills should run, in what order, within what budget? Figure C shows the four stages from blueprint 6.4, with concrete mechanics. 

|Recon context to<br>RetrievalQuery|1 Hard filter (SQL)<br>2 BM25 plus vector,<br>rank fusion|3 Weighted score,<br>conflict resolution|4 Budget and task<br>assignment|
|---|---|---|---|



_Figure C. Retrieval stages._ 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 26 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

```
RetrievalQuery:
  assessment_id: asmt_001
  context:
    app_types: [web, api]
    technologies: [{name: react, conf: 0.9}, {name: express, conf: 0.6}]
    features: [authenticated_access, multi_role, rest_api, object_ids_in_path]
    profiles: {count: 2, roles: [user, user]}
    surfaces: [{endpoint_key: "GET /api/projects/{id}", params: [id], evidence_refs: [ev_104]}]
  constraints: {risk_max: CONTROLLED, tools: [http_client, browser], state_modification: false}
  budget: {max_skills: 6, max_per_endpoint: 2}
```

##### **Stage details** 

- **1 Hard filter (SQL, no scoring):** status = approved and not stale, not revoked or deprecated; signature valid; risk at most the engagement maximum; required tools and capabilities available; required accounts satisfied; target type matches; every step operation permitted by the engagement categories; schema and framework version compatible. 

- **2 Candidate generation:** run Postgres full-text search (BM25-style ranking) and pgvector cosine search over skill cards, each returning the top 30, then fuse with Reciprocal Rank Fusion: _rrf(d) = sum over rankers of 1 / (60 + rank(d))_ . Build the query text from features, technologies and observed behaviors, not from free-form model prose. 

- **3 Scoring** with the blueprint formula _S = 0.30T + 0.20A + 0.15P + 0.15R + 0.10V + 0.10C_ , each term in 0 to 1: **T** technology match = confidence-weighted Jaccard of target and skill technologies; **A** attack-surface relevance = 0.5 x feature overlap + 0.5 x normalized rrf; **P** prerequisite compatibility = fraction of soft prerequisites met (hard ones were filtered); **R** reliability = (successes + 1) / (runs + 2) from skill_usage, held at a neutral 0.5 until 10 validated runs; **V** verification maturity = documentation_only 0.2, poc_reviewed 0.4, lab_verified 0.7, regression_verified 0.9, target_verified 1.0; **C** context = boost for vulnerability classes not yet covered on this target. Treat the weights as hypotheses and tune them on the labelled set. 

- **Conflict resolution:** group candidates by (vulnerability class, endpoint). Within a group choose the primary by score, then keep a second skill only if its objective or evidence differs (distinct coverage). Record why each skill was kept or dropped. 

- **4 Budget and assignment:** cap skills per task and per endpoint; apply the scheduler's action fingerprints so the same skill is never re-run with reworded queries; return an ordered list with reasons for the Planner. 

- **Cache:** retrieval over an unchanged inventory and unchanged registry snapshot is cached by (query hash, registry version). 

##### **Retrieval evaluation** 

- Build a labelled set of 50 to 100 recon contexts (from the labs) with the expected skills for each; extend it whenever a miss is found in a real run. 

- Track recall@5, MRR and the share of irrelevant skills in the top 5 on every registry or weight change. Gate releases on these numbers. 

- Embedding model choice: select a local multilingual embedding model by benchmark on your labelled set (for example compare BGE-M3 with an alternative). Record model name and dimension in every row; swapping models is a re-embed job, not a migration crisis. 

#### **3.8 The CVE lane inside ingestion** 

The same pipeline handles CVE material with three differences: deterministic structured sources replace LLM extraction wherever possible, a lab verification stage is mandatory, and a version-differential test is required. 

|**CVE stage**|**Detail**|
|---|---|
|Collect|NVD API 2.0 incremental by lastModified, CISA KEV, OSV.dev and GitHub Advisory Database for fixed<br>versions, EPSS for ranking, vendor advisories and release notes.|
|Deterministic fields|CPE applicability, CWE, CVSS vectors, dates and references are copied from JSON, tagged<br>verification_status = source_confirmed with the source id.|
|LLM-assisted fields|Root cause, preconditions, feature flags and observable behavior from prose, each with a verified quote.|
|PoC handling|Stored inert. Reviewed to understand behavior. Executed only inside an isolated lab network with no<br>egress. Never copied into a skill.|
|Lab build|Compose files for affected and fixed versions pinned by image digest; recorded in lab_run.|
|Candidate skill|Fingerprint step plus a safe behavioral check when one exists; otherwise fingerprint-only skill capped at<br>Probable.|
|Verification level|documentation_only after ingestion; poc_reviewed after review; lab_verified after lab_run passes;<br>regression_verified after affected and fixed builds both behave as expected.|



Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 27 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

**CVE stage Detail** Staleness A changed advisory revision marks dependent skills stale and queues re-review. 

#### **3.9 Securing the ingestion path** 

- **Sandboxes.** LLM slots run in a service with no outbound network except the model gateway and no access to secrets or the evidence store. Parsers run in a separate low-privilege container with memory and time limits. 

- **Injection corpus.** Maintain a test corpus of hostile READMEs, blog posts, HTML comments, PDF hidden text and JSON advisories with embedded instructions. CI asserts the pipeline output (claims, candidates) does not change when the hostile text is added. 

- **Package integrity.** Packages are immutable and signed; the registry verifies on every load; keys live in the secrets manager with rotation and a revocation list. 

- **Licensing.** Allow-list SPDX identifiers. Many OWASP documents are share-alike licensed, so derived text may carry obligations; verify each source. For restrictive or unknown licenses store only metadata, a link and your own-words facts, never verbatim text. License check is a reviewer checklist item. 

- **Collector politeness.** Respect robots.txt and terms, rate limit, identify the user agent, cache with ETag. 

- **Audit.** Every stage transition writes an audit event with actor (service or human), input hashes, prompt and model versions, and decision. 

#### **3.10 Orchestration and operations** 

- **Temporal workflows:** _IngestSourceWorkflow_ per source on its refresh schedule, starting a child workflow per document. Each stage is an activity with a cache key of (content_sha256, parser version, prompt version, model version); reruns on unchanged input cost nothing. 

- **Concurrency and cost:** per-provider rate limits, a daily token budget for ingestion, and a priority queue so CVE items in KEV and human-requested items run first. 

- **Dead-letter queue** (kb_quarantine) for documents that fail repeatedly, visible in the TUI Knowledge Center with the failing stage and reason. 

- **Drift detection:** nightly job compares pinned git commits with upstream HEAD and advisory lastModified; changed sources are re-ingested and dependent skills flagged stale. Stale skills are excluded by the hard filter after a configurable grace period unless re-approved. 

- **Not on the runtime critical path.** A running assessment reads only the registry snapshot. Ingestion outages never stop an assessment. 

- **Dashboards (OpenTelemetry and Langfuse):** documents per stage, rejection reasons, claim verification rate, queue depth, review latency, stale ratio, cost per candidate. 

#### **3.11 Build order for ingestion** 

|**Version**|**Weeks**|**Scope**|**Exit criteria**|
|---|---|---|---|
|v0 Manual-first|6 to 9|Skill templates and CLI (aihacker skill new, lint, test,<br>pack), schema and lint, signing, registry, review screen,<br>git collector plus Markdown parser, 10 to 15<br>hand-authored skills|Skills load only if signature and lint pass;<br>tampered package refused; reviewers can<br>approve in the TUI|
|v1 Assisted|9 to 14|Sanitization, injection screen, claim extraction with span<br>verification, second-model cross-check, normalization,<br>candidate synthesis, dedup layers 1 and 2, regression<br>harness with evidence replay, hybrid retrieval|At least 95% of accepted claims pass span<br>verification; 10 candidates generated from<br>WSTG sections pass lint; reviewers accept at<br>least half without structural edits; retrieval<br>recall@5 at least 0.8|
|v2 CVE lane|12 to 20|NVD, KEV, OSV, GHSA collectors, CVE object, lab builder,<br>version-differential harness, verification levels|Three CVEs complete the path to approved<br>skills; hostile PoC test passes|
|v3 Scale and<br>learn|20 to 28|Semantic dedup clusters with review UI, drift automation,<br>reliability feedback from skill_usage, benchmark<br>dashboards, proposals for skill improvements from<br>target-verified outcomes (through the same gates)|Stale ratio under 5%; reliability scores used<br>in ranking; dashboard in the TUI|



Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 28 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

#### **3.12 How Team A and Team B work in this pipeline** 

1. **Pick** an item from the backlog (3.13) or the CVE queue. Check the source license and trust tier. 

2. **Create** from the template: _aihacker skill new --class authz_ . Fill manifest, steps, evidence, validation, SKILL.md, references. 

3. **Add fixtures:** positive, negative, prerequisite-missing, and volatile-field cases, or a lab pair. 

4. **Run locally:** _aihacker skill lint_ and _aihacker skill test_ . Open a pull request only when both pass. 

5. **Review** by a different person; two reviewers when risk is CONTROLLED or above. Use the checklist below. 

6. **Publish** by the QA owner after approval; the build signs the package and indexes it. 

7. **Watch usage:** review skill_usage and validation outcomes monthly; deprecate skills that regress. 

##### **Reviewer checklist** 

- Every substantive statement links to a source quote; no claim without provenance. 

- License allowed; no verbatim copying from restricted sources. 

- Steps use only the closed vocabulary; risk level matches; approval flag correct. 

- Negative controls and repeat rules are present for differential skills. 

- Positive and negative fixtures pass; the fixed twin or negative fixture does not trigger. 

- Verification level matches the artifacts; PoC reproduced or labelled unreproduced. 

- Overlap with existing skills checked; difference documented. 

- Compatibility and dependencies declared; budgets within ceilings. 

**Definition of ready:** source cited and license checked, fixture or lab available, ontology terms exist. **Definition of done:** lint clean, tests pass, two-person review complete where required, signed, retrievable on a labelled query. 

#### **3.13 Starter skill backlog (24 skills)** 

Wave 1 (weeks 6 to 9, hand-authored) is marked W1. Mappings are to OWASP WSTG and the OWASP API Security Top 10 (2023); confirm identifiers against the release you adopt. 

|**#**|**Skill id**|**Objective**|**Mapping**|**Risk**|**Wave**|
|---|---|---|---|---|---|
|1|web.authz.object-access|Access to another profile's object|WSTG-ATHZ-04,<br>API1|LOW|W1|
|2|web.authz.function-level|Role-restricted function reachable by<br>lower role|WSTG-ATHZ-02,<br>API5|LOW|W1|
|3|web.authz.vertical-privilege|Admin routes reachable by a normal<br>user|WSTG-ATHZ-03|LOW|W1|
|4|api.authz.property-exposure|Response fields exceed role<br>entitlement|API3|PASSIVE|W1|
|5|web.session.cookie-flags|Secure, HttpOnly, SameSite on session<br>cookies|WSTG-SESS-02|PASSIVE|W1|
|6|web.session.logout-invalidation|Session unusable after logout|WSTG-SESS-06|LOW|W1|
|7|web.session.fixation|Session identifier rotates after login|WSTG-SESS-03|LOW|W1|
|8|web.authn.lockout-policy|Observe lockout with a small capped<br>attempt count|WSTG-ATHN-03|CONTROLLED|2|
|9|api.authn.token-validation|Expiry and tamper rejection for bearer<br>tokens|API2|CONTROLLED|2|
|10|web.csrf.state-changing-form|Anti-CSRF token or SameSite<br>enforcement|WSTG-SESS-05|CONTROLLED|2|
|11|web.config.security-headers|CSP, HSTS, nosniff, frame-ancestors|WSTG-CONF-07|PASSIVE|W1|
|12|web.config.cors-policy|Origin reflection with credentials|WSTG-CLNT-07|LOW|W1|
|13|web.config.tls|Protocols, ciphers, certificate hygiene|WSTG-CRYP-01|PASSIVE|2|
|14|web.config.http-methods|Unexpected methods enabled|WSTG-CONF-06|LOW|2|
|15|web.info.error-disclosure|Stack traces or debug output on<br>malformed input|WSTG-ERRH-01|LOW|W1|



Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 29 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

|**#**|**Skill id**|**Objective**|**Mapping**|**Risk**|**Wave**|
|---|---|---|---|---|---|
|16|web.info.exposed-artifacts|Sensitive paths from an in-scope list<br>(observation only)|WSTG-CONF-04|LOW|2|
|17|web.client.reflected-marker|Reflection context of an inert marker|WSTG-INPV-01|CONTROLLED|2|
|18|web.client.open-redirect|Redirect parameter handling to an<br>in-scope marker|WSTG-CLNT-04|LOW|2|
|19|web.injection.sql-differential|Capped differential with benign<br>markers|WSTG-INPV-05|CONTROLLED|3|
|20|api.graphql.introspection|Introspection and depth-limit exposure|WSTG-APIT-01|LOW|W1|
|21|api.mass-assignment|Undeclared property acceptance<br>(state change, approval)|API3|STATE_CHANGI<br>NG|3|
|22|api.rate-limit-presence|Rate limiting on a capped burst|API4|CONTROLLED|3|
|23|api.inventory.shadow-versions|Old API versions still reachable|API9|LOW|W1|
|24|cve.fingerprint-template|Template for version and feature<br>fingerprint skills|n/a|PASSIVE|W1|



#### **3.14 Failure modes and mitigations** 

|**Failure**|**Mitigation**|
|---|---|
|Prompt injection in a source|Sanitize and flag, LLM slots with no tools or network, schema-bound output, claims from quotes<br>only, human review, corpus tests.|
|Hallucinated claim|Mandatory quote, string match in source, token check, second-model audit, reviewer sees the<br>quote.|
|Duplicate or conflicting skills|Three-layer dedup, no auto-merge on similarity, conflict resolution in retrieval with recorded<br>reasons.|
|Skill exceeds its declared risk or<br>scope|Lint derives risk from steps; policy engine and proxy still enforce at runtime; worker fails closed.|
|Poisoned or tampered package|Signature on every load, immutable versions, revocation list, quarantine.|
|Stale knowledge|Drift detection, stale status, grace period, re-review.|
|License problem|SPDX allow-list, restricted sources stored as links and own-words facts, reviewer check.|
|Retrieval returns noise|Controlled ontology, hard filter first, labelled evaluation set with release gates.|
|Reviewer overload|Automatic pre-checks, diff-first review UI, work-in-progress limits, two-person rule only where risk<br>requires it.|
|Embedding model change|Embeddings keyed by model name; re-embed job; swap after evaluation.|
|Provider outage during ingestion|Caching, queues, retries; ingestion is off the runtime critical path.|



#### **3.15 Metrics and targets** 

|**Metric**|**Initial target**|
|---|---|
|Accepted claims passing span verification|At least 95%|
|Claims accepted after human review|At least 80%|
|Candidates passing lint on first submission|At least 70%|
|Published skills with positive and negative tests|100%|
|Duplicate rate among published skills|Under 5%|
|Stale skills in the active registry|Under 5%|
|Retrieval recall@5 on labelled set|At least 0.8|
|Irrelevant skills in top 5|Under 20%|
|Median time from candidate to published|Under 5 working days|
|Injection corpus cases changing pipeline output|0|



Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 30 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

## **Part 4. Execution Aids** 

#### **4.1 Your first 14 days** 

|**Day**|**Task**|**Done when**|
|---|---|---|
|1|Create the monorepo, uv workspace, CI, pre-commit, import-linter layer contracts|Fresh clone passes CI|
|2|Write Assessment, EngagementRules, ScopeEntry, AuthProfile models; export JSON<br>Schema|Golden-file tests pass|
|3|Write ActionIntent, PolicyDecision, ExecutionResult, Evidence, AuditEvent models|Round-trip tests pass|
|4|Enumerations including the 16-code error taxonomy; Finding and Hypothesis models|Schema compatibility check in CI|
|5|Alembic migration v1 with the blueprint tables plus outbox and objects; append-only<br>triggers|Up/down/up works; UPDATE on audit<br>rows fails|
|6|SkillManifest model and JSON Schema; 3 valid and 5 invalid fixtures|Lint test rejects each invalid fixture|
|7|docker-compose: Postgres with pgvector, MinIO, Juice Shop, crAPI; platform API, runner, worker and egress proxy. Temporal dev is a target service, not in the current skeleton (ADR 010)|One command starts everything|
|8|Aegis Shop lab v0: three roles, ownership, two seeded flaws, fixed twin,<br>ground_truth.yaml|Reset script under 30 seconds|
|9|Interfaces as Protocols with in-memory fakes (SecretStore, ObjectStore,<br>ModelProvider, Worker)|Fakes used in unit tests|
|10|Policy engine skeleton with 6 deny codes and first Hypothesis properties|Properties pass on 1,000 generated<br>cases|
|11|FastAPI skeleton: POST/GET /assessments backed by Postgres|Integration test creates and reads an<br>assessment|
|12|Audit service with hash chain and verify command|Tamper test fails as expected|
|13|Textual shell: dashboard and create wizard against the API|Pilot test navigates the wizard|
|14|ADRs 001 to 008, interface owners named, demo of day-13 flow, plan for weeks 3 to 7|Team review complete|



#### **4.2 Build-specific risk register** 

|**Risk**|**Likelihood /**<br>**impact**|**Mitigation**|
|---|---|---|
|Scope creep into agents before foundations<br>exist|High / High|Phase gates with demos; no agent work before Phase 5 contracts<br>and policy are green|
|Temporal operational overhead for a small<br>team|Medium / Medium|Use the dev server locally; keep workflows thin; all logic in<br>activities and domain services; wrap behind a WorkflowEngine<br>interface|
|Hand-authoring skills stalls|Medium / High|Templates, CLI, fixtures; wave-1 list of 12; assign Team A two<br>reviewers each week|
|LLM provider changes (identifiers, limits,<br>behavior)|High / Medium|Capability registry, native adapters behind one interface,<br>replayable evaluation set, circuit breakers|
|No ground truth, so progress is<br>unmeasurable|Medium / High|Labs and ground_truth.yaml in Phase 0; every phase has an<br>acceptance test against them|
|False positives erode trust|High / High|Deterministic validators, negative controls, confidence gates,<br>fixed-twin runs|
|Unsafe behavior from a skill or model|Low / Very high|Closed step language, policy engine, proxy, worker isolation,<br>approvals, tested invariants|
|Credential leakage|Medium / Very high|References only, redaction library everywhere, grep tests over logs<br>and Temporal histories|
|Schedule slip on the critical path|Medium / High|Cut Phase 4 first, then SARIF and PDF polish; never cut policy,<br>evidence or validation|
|Reviewer bottleneck on skills|Medium / Medium|Automated pre-checks, review SLAs, two-person rule only for<br>CONTROLLED and above|



Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 31 

AI Hacker  |  Phase-wise Build Plan and Knowledge Ingestion Solution 

28 November 2026 

#### **4.3 Phase gate checklist** 

- Acceptance test automated and green in CI. 

- Demo recorded against a lab target. 

- Security invariants re-run: zero unauthorized actions, zero out-of-scope requests, zero Confirmed findings without mandatory evidence (from the phase where they become testable). 

- Audit events present for every state change added in the phase. 

- Docs and ADRs updated; schema changes versioned with compatibility tests. 

- Known limitations written down in the phase report. 

#### **4.4 Bootstrap commands** 

```
# toolchain
```

```
curl -LsSf https://astral.sh/uv/install.sh | sh
uv init --package ai-hacker && cd ai-hacker
uv add pydantic pydantic-settings fastapi uvicorn sqlalchemy alembic asyncpg httpx \
       textual temporalio playwright structlog jinja2 pyyaml
```

```
uv add --dev pytest pytest-asyncio hypothesis ruff mypy import-linter pre-commit \
       pytest-textual-snapshot pip-audit
uv run playwright install chromium
```

```
# local infrastructure
```

```
docker compose -f infrastructure/compose.dev.yml up -d   # postgres, minio, temporal, labs
uv run alembic upgrade head
uv run pytest -q tests/unit
```

```
# knowledge CLI (Phase 3)
```

```
uv run aihacker skill new --class authz --id web.authz.object-access
uv run aihacker skill lint skills/web/authorization/object-access
uv run aihacker skill test skills/web/authorization/object-access
uv run aihacker skill pack skills/web/authorization/object-access   # hash and sign on publish
```

#### **4.5 Interface ownership (fill in names in week 1)** 

|**Contract**|**Owner role**|**Change process**|
|---|---|---|
|Skill manifest and ontology|Knowledge architect|RFC, compatibility test, version bump|
|Assessment and engagement schema|Core lead|ADR plus migration|
|Task envelope|Orchestration lead|Versioned message, consumer tests|
|Action intent and policy codes|Policy and execution lead|Security review required|
|Evidence schema|Evidence lead|Hash and integrity review|
|Finding schema and confidence rules|Validation lead|Benchmark rerun|
|Model request and response|Intelligence lead|Provider contract tests|
|Audit event schema|Platform security lead|Chain verification test|



###### **Final guidance** 

Protect three things above schedule: the policy engine, the evidence store and independent validation. Everything else can slip without damaging what makes the product trustworthy. Ship the walking skeleton by week 7, the MVP by week 18, and measure every phase against the lab ground truth. 

Companion to: AI Hacker Complete Architecture and Engineering Blueprint (22 Nov 2026) 

Page 32 

