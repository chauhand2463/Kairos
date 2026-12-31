# Kairos Rust TUI — Implementation Plan

## Phase 0 — Audit (complete)

- Audited existing Python Textual TUI (`apps/tui`), `contracts/api_models.py`,
  `contracts/*`, API routers/auth/events/providers/proxy, tests, CI and the
  existing Rust crates (`workers/tool-gateway`, `workers/tool-runner`).
- Confirmed clean tree on `recovery/runner-failure-handling`; existing Python
  TUI and tests left untouched. Decision recorded in ADR 026.

## Phase 1 — Crate & docs

- Standalone crate `apps/tui-rs` (package `kairos-tui`) matching existing Rust
  conventions: edition 2024, rust 1.100.1 toolchain, strict clippy lints
  (`unwrap_used`/`expect_used`/`panic`/`indexing_slicing` denied), unsafe forbid.
- Docs: `ARCHITECTURE.md`, `FEATURE_MAPPING.md`, `IMPLEMENTATION_PLAN.md`.

## Phase 2 — Foundation modules

- `config.rs`: TOML + env + CLI config, token resolution, redacted `SecretToken`.
- `error.rs`: safe API/transport/config error messages.
- `logging.rs`: tracing file logger; never stdout, never secrets.
- `models.rs`: serde API DTOs matching the frozen contracts.
- `client.rs`: HTTP + WebSocket client with bearer auth and safe error mapping.
- `validation.rs`: pure client-side validators mirroring contract rules.

## Phase 3 — State, events, navigation, theme

- `state.rs` resources/lists/form/text-input primitives.
- `events.rs` input + API event types.
- `app.rs` state machine, background task spawning, key handling, modal stack.
- `theme.rs` palette, semantic mappings, Unicode/ASCII glyph sets.

## Phase 4 — Responsive UI shell & widgets

- `ui/mod.rs`: breakpoints, header, tab bar, footer, toasts, main dispatch.
- `widgets.rs`: sanitization, width-aware truncation, virtualized tables,
  text wrapping/scrolling, progress bars, modal frame helpers.
- Render tests at 40x12, 60x20, 80x24, 120x40, 160x50.

## Phase 5 — Dashboard & Assessments

- Dashboard health/readiness/summary screen.
- Assessments table, filters, search, inspector, lifecycle keys, create wizard.

## Phase 6 — Core screens

- Detail sections (overview, scope & rules, recon, tasks, auth/preflight).
- Findings + replay, Evidence list + verified view, Events replay + live WS.
- Audit + hash-chain verify, Gateway activity, Proxy traffic, Reports,
  Providers, Settings/Help/Notifications.

## Phase 7 — Modals & actions

- Typed-hostname start confirm, cancel/revoke forms, delete-provider confirm.
- Policy-check form + result, scope-edit form, provider add/edit forms,
  report format generation, evidence/replay/report/proxy/audit/event info modals.

## Phase 8 — Tests

- Unit tests per module (validation, models, config, error, text input, forms,
  navigation bounds, clean/truncate, theme, responsive layout).
- Client integration tests against in-process HTTP/WebSocket test servers.
- Rendering tests on `TestBackend` for all screens/modals/states/sizes.
- App workflow tests (unavailable backend, create validation, confirmations,
  live event dedupe, resize, cancellation/stale responses).

## Phase 9 — Verification & docs

- Run `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
  `cargo test`, `cargo check`, build binary, run `--check` headless smoke.
- Run relevant existing backend tests (TUI contract/client tests, policy and
  auth tests that do not require external services).
- Write `USER_GUIDE.md` and `TEST_REPORT.md` with actual command output.
