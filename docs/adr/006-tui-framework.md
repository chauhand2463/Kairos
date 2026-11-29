# ADR 006: Textual as the TUI Framework

- Status: Accepted
- Date: 2026-11-28
- Deciders: Architecture owner (Phase 0)

## Context

The blueprint treats the terminal user interface as a complete product, not a wrapper around a script. It recommends Textual and defines the screen hierarchy: dashboard, assessments, knowledge center, models, evidence and reports, system, and help. The live assessment screen must show real worker activity, real task status, request budgets, and evidence counts. Irreversible or consequential actions require explicit confirmation, and scope violations, model failures, and evidence errors must be visible statuses rather than debug-log lines.

The TUI/backend separation is a hard architectural boundary. The TUI never touches database tables, runs tools, or calls model providers. It communicates over HTTP and WebSocket with the local Application API, which uses domain services, the workflow engine, and workers. A future web dashboard can reuse the same backend. The build plan makes this boundary mechanical with `import-linter`: `apps/tui` may not import `services.*`, and a test asserts that the TUI imports no database or provider module.

Phase 1 delivers the first usable shell: dashboard, assessment list, creation wizard, live execution, logs, and help. All state comes from the API. The TUI receives real events such as task status changes and never fabricates progress. It reconnects to the event stream with `?since_seq=N` and must not lose events across a restart. Textual's async model and worker facilities fit this design, but blocking I/O in a screen handler would freeze the interface and is explicitly called out as a pitfall.

## Decision

Textual is the TUI framework. The TUI lives in `apps/tui` and is a client of the Application API only. It may import `contracts` and its own client, screens, widgets, and navigation modules. It may not import `services.*`, `agents.*`, `workers.*`, database drivers, provider SDKs, or any module that opens a socket to a target. Its only network destination is the configured API base URL.

The TUI uses a typed API client that validates requests and responses against the shared contracts. Live updates arrive over a WebSocket event stream and are resumed with `since_seq` after reconnect. The UI state is derived from API snapshots plus ordered events; the TUI does not invent progress, percentages, or status transitions. Consequential actions require typed confirmation, including confirmation of the target hostname before starting an assessment.

Screens are presentation only. Business rules, authorization decisions, and workflow transitions belong to services. Background work uses Textual workers or async clients, never blocking calls in a screen handler. The import boundary is enforced in CI, and the TUI has pilot tests and snapshot tests per screen. A future web dashboard reuses the Application API and contracts, not the TUI internals.

## Alternatives considered

- **Rich.** Rich provides excellent terminal rendering and is a dependency of Textual, but it is a rendering library rather than an application framework. Choosing it would mean building screen navigation, focus management, widget composition, background workers, and a test harness. Textual supplies these and is the blueprint's recommendation.
- **Go Bubble Tea.** Bubble Tea produces polished terminal interfaces with a single static binary and strong performance. It would add a second language and toolchain, duplicate contract types outside Python, and split the team's velocity. Because the TUI is only a client, the performance benefit does not justify a language boundary.
- **Web dashboard first.** A web interface would offer richer visuals, accessibility, and remote access. It also requires a frontend build pipeline, browser authentication, static asset hosting, and more Phase 1 work before the walking skeleton exists. The blueprint prioritizes the TUI, and the API-first boundary means a web dashboard can follow without rework.
- **Direct curses or a minimal terminal library.** A low-level library would minimize dependencies and maximize control. It would also push focus handling, layout, event routing, and testing onto the team, increasing the chance that the UI becomes coupled to backend logic. This is the opposite of the desired boundary.

## Consequences

**Positive**

- Textual is Python-native and integrates with the existing workspace, contracts, and async client stack.
- Built-in screens, widgets, workers, and a test harness shorten the Phase 1 path to a usable product.
- The client-only rule keeps business logic out of the UI and makes a future web dashboard feasible.
- Live events with `since_seq` give the TUI a deterministic, replayable view of assessment progress.
- Import-linter and pilot tests turn the architectural boundary into an enforced rule.

**Negative**

- Terminal interfaces are constrained by terminal size, font, color, and accessibility support.
- Textual's API and widget behavior may evolve, creating upgrade work.
- Async mistakes, such as blocking calls in a handler, can freeze the UI and are easy to introduce.
- High event volumes may require batching or throttling to keep rendering responsive.
- Snapshot tests can be brittle across terminal and library versions.

**Follow-up obligations**

- Phase 1: implement the dashboard, assessment list, creation wizard, live execution, logs, and help screens; add the typed API client and WebSocket reconnect with `since_seq`; add typed confirmation for consequential actions.
- Phase 1 tests: Textual pilot tests and snapshots per screen; an import test proving the TUI imports no database or provider module; a reconnect test proving no event is missed or reordered.
- Phase 1 onward: keep screens free of business logic and blocking I/O; put orchestration and policy in services.
- Phase 2: add the evidence viewer showing request, response, redacted view, hashes, authentication profile, and execution identifier.
- Phase 6: add report and replay views sourced from the API.
- Revisit a web dashboard only after the API is stable. If it changes the client boundary or authentication model, record a new ADR.
