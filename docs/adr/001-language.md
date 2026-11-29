# ADR 001: Python 3.12+ as the Implementation Language

- Status: Accepted
- Date: 2026-11-28
- Deciders: Architecture owner (Phase 0)

## Context

The architecture blueprint fixes Python 3.12+ for the platform because browser automation, AI integration, security tooling, typed contracts, the TUI, and the workflow SDK all have mature Python libraries. The stack named in the blueprint is Playwright for browser work, HTTPX for asynchronous HTTP, Pydantic v2 for validation, FastAPI for the application API, Textual for the terminal interface, and Temporal for durable workflows. Choosing a different language for the core would either duplicate these integrations or force cross-language contracts before the Phase 0 interfaces are stable.

The build plan establishes a single `uv` workspace with one lockfile, `ruff` for linting and formatting, `pytest` and Hypothesis for tests, and `mypy --strict` for the trust-critical packages. The policy engine, contracts, and evidence handling are deterministic code that must be reviewed and tested as security-sensitive components. Strict typing is therefore not a style preference; it is part of the control that keeps model output from becoming executable authority.

Phase 0 does not talk to a target. It freezes contracts, validates skill fixtures, proves database append-only behavior, and brings up isolated labs. Those activities depend more on shared models and fast iteration than on raw runtime performance. The black-box requirement constrains where the platform may connect, not which language implements it. Operational simplicity for a small team also matters, because the same people must maintain the API, TUI, workers, and ingestion pipeline.

## Decision

Python 3.12 or newer is the implementation language for all first-party code in `apps/tui`, `services/`, `agents/`, `workers/`, `skills/`, `contracts/`, and `tests/`. The repository uses one `uv` workspace and one lockfile. Every package declares its own dependencies, and shared development tooling is configured at the workspace root.

`ruff` is the linter and formatter. `mypy --strict` is mandatory for `contracts`, `policy_engine`, and `evidence` from Phase 0, and coverage expands to other trust-critical packages as they are written. Pydantic v2 models are used at service boundaries and for persisted structured payloads. No untyped code is accepted in a trust-critical package, and no `Any` is used to bypass a contract without an explicit, reviewed justification.

Asynchronous I/O is the default for the API, event hub, workers, and provider adapters. Boundary rules are enforced mechanically with `import-linter`, not by review alone. A second implementation language is not introduced during Phases 0 through 6. If a component later proves CPU-bound or needs kernel-level isolation, it is extracted behind a process or network contract with its own tests rather than causing a platform-wide rewrite.

## Alternatives considered

- **Go.** Go offers predictable performance, straightforward concurrency, static binaries, and a strong fit for a scope-aware proxy or execution-control service. It would, however, split the ecosystem: Playwright, Pydantic-style contracts, the Temporal Python workflow SDK, and Textual would not be shared, and the team would maintain two toolchains and two contract surfaces. Go remains a reasonable later choice for a narrowly scoped execution-control service behind a defined interface.
- **Rust.** Rust provides memory safety, strong performance, and attractive properties for a proxy or sandbox supervisor. The development cost is highest for the fast-moving integration work this platform needs, and the browser automation, workflow, and TUI ecosystems are less mature than Python's. The safety benefit does not justify the schedule and staffing cost in Phase 0 or Phase 1.
- **TypeScript / Node.js.** TypeScript has a strong web and API ecosystem and would share type definitions with a future web dashboard. It is a weaker fit for security tooling and Python-based automation, requires additional build discipline to retain runtime safety, and would fragment the contract layer. It also does not remove the need for Python workers for Playwright-based discovery.
- **Polyglot Python plus Go from the start.** This could give the proxy and scheduler a faster runtime while keeping Python for intelligence and workers. It was rejected for Phase 0 because two build systems, two dependency policies, and two deployment paths would slow the walking skeleton before there is evidence that Python is the bottleneck.

## Consequences

**Positive**

- One toolchain, one lockfile, and one contract vocabulary across the TUI, API, services, agents, and workers.
- Direct access to the libraries the blueprint already selects for browser automation, HTTP, validation, workflow, and terminal UI.
- Strict typing can be concentrated where it matters most: contracts, policy, and evidence.
- Contributors can move between packages without learning a second language, which matters for a small Phase 0 and Phase 1 team.
- The platform can be tested end to end in Python, including property tests for policy and comparator logic.

**Negative**

- Python's runtime performance and global interpreter lock are poor fits for CPU-bound parsing, high-concurrency proxying, or very large vector operations. These workloads must be measured and, if necessary, isolated.
- The dependency supply chain is large, and a security platform must pin, scan, and audit it continuously.
- `mypy --strict` covers selected packages only; discipline is still required to prevent untyped code from leaking into trust-critical paths.
- Asynchronous code introduces blocking-call and cancellation hazards, especially in the TUI and workflow activities.
- A terminal UI built in Python has performance and rendering limits compared with native alternatives.

**Follow-up obligations**

- Phase 0: pin Python 3.12+ and all dependencies in `uv.lock`; configure `ruff`, `mypy`, `pytest`, `pre-commit`, `gitleaks`, and `import-linter`; make CI run lint, types, unit, integration, and schema compatibility in that order.
- Phase 0 onward: keep `contracts`, `policy_engine`, and `evidence` fully typed, and extend strict typing to new trust-critical packages before they handle credentials, policy decisions, or evidence.
- Phase 2: measure proxy and worker throughput under the expected concurrency; if Python is insufficient, isolate the bottleneck behind an interface rather than rewriting the platform.
- Phase 7: include dependency scanning, SBOM generation, and performance testing in the release gate.
- Any proposal to add a second language requires a new ADR that defines the process boundary, contract ownership, deployment impact, and test strategy.
