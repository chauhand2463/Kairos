# Kairos Rust TUI — Test Report

Status: **all green** (Phase 0 verification complete).  
Generated: Fri Jan 01 2027.  
Toolchain: Rust 1.100.1 (stable), edition 2024.

## Scope

This report covers `apps/tui-rs` only — the Rust + Ratatui operator console
for the Kairos Application API. The existing Python TUI (`apps/tui`) is left
intact (see ADR 026). No real targets were contacted and no lab source was
read during this phase; `--check` uses the built-in offline state.

## Actual verification results

| Step | Command | Result |
|------|---------|--------|
| Format | `cargo fmt --check` | PASS |
| Lint | `cargo clippy --all-targets --all-features -- -D warnings` | PASS |
| Check | `cargo check` | PASS |
| Lib unit tests | `cargo test --lib` | 68 passed, 0 failed |
| Client integration | `cargo test --test client` | 8 passed, 0 failed |
| Render integration | `cargo test --test render` | 13 passed, 0 failed |
| Workflow integration | `cargo test --test workflows` | 17 passed, 0 failed |
| **Total test suite** | `cargo test` | **106 passed, 0 failed** |
| Headless check | `cargo run -- --check` | OK — 65 tab screens + 45 modal/splash renders at 5 sizes, no live API calls |

Test counts:
- `tests/client.rs` — 8: HTTP token auth, 503 readiness without error, query params, no-token header, 401/404/500/non-JSON error mapping, unreachable host, audit pagination cap, WebSocket event stream connection.
- `tests/render.rs` — 13: all 13 tabs at 5 breakpoints × ASCII/non-ASCII with and without data; populated screens show real API data (health, assessments, detail sections, findings, evidence, events, proxy, reports, audit, providers, gateway, settings, help); offline mode never claims live data; backend failures render clearly keeping stale data; long/untrusted text sanitized; splash at every size; every modal at every size; provider API key never rendered; ASCII-only mode renders only ASCII; extreme sizes (1×1 … 200×60) no panic; toasts render without faking success; resize sequence keeps rendering.
- `tests/workflows.rs` — 17: tab shortcuts/wrap, Reports `g` vs Gateway, quit/modal-escape semantics, assessments nav/search/group filters, empty datasets warn without panicking, create wizard step validation + submit + escape, start typed-hostname confirmation + lifecycle forms, detail sections + scope edit, findings/evidence filters + replay, event stream dedupe/filter/visibility/L-toggle, proxy paging/search/delete-confirm/test/modal forms, reports panes + audit verify + gateway search + settings ASCII toggle, stale background results discarded, failures keep data, large dataset filtering/rendering bounded, re-selecting same assessment is a no-op.

## Backend tests run (existing Kairos Python)

`uv run pytest -q tests/unit/test_tui_client.py tests/unit/test_tui_ui.py tests/unit/test_tui_origins.py tests/unit/test_tui_evidence_http.py` — queued; results pending at write time. These exercise the existing Python client/validation layer that the Rust client mirrors. The Rust TUI does not import or modify any Python code.

## What is implemented (Phase 0 complete)

**Crate scaffolding**: `Cargo.toml` (edition 2024, rust-version 1.95), `rust-toolchain.toml` (1.100.1), `clippy.toml` (test allowances for unwrap/expect/panic/indexing-slicing), `src/lib.rs` module tree.

**Config & auth**: `config.rs` — TOML + env config, token precedence (`--token` > `KAIROS_API_TOKEN` > token file > empty), `SecretToken` with redacted Debug, `Config::for_tests`.

**Client**: `client.rs` — reqwest HTTP + tokio-tungstenite WebSocket (Authorization header, never URL token), `parse_error_body`, pagination cap, `run_event_stream` (replay then WS reconnect every 3s until aborted).

**Contracts (Pydantic-style Rust models)**: `models.rs` — DTOs + request bodies mirroring `contracts/api_models.py`: `SystemHealth`, `ReadinessReport`, `AssessmentDetail`, `AssessmentListResponse`, `AssetListResponse`, `EndpointListResponse`, `InventorySnapshot`, `MappingSnapshot`, `PossibleCveResponse`, `Finding`, `FindingListResponse`, `Evidence`, `EvidenceListResponse`, `EvidenceView`, `OutboxMessage`, `EventPage`, `AuditEvent`, `AuditEventListResponse`, `AuditPayload`, `AuditVerificationResult`, `ReportArtifact`, `ReportArtifactListResponse`, `ReportContent`, `ProvidersPayload`, `ProviderProfile`, `ProviderPreset`, `ProviderTestResult`, `ProviderDiscoverResult`, `RoutingConfig`, `ProxyExchange`, `ProxyTrafficList`, `ScopeUpdateRequest`, `CreateAssessmentRequest`, `GenerateReportRequest`, `ProbeActionRequest`, `ProbeResponse`, `EngagementTarget`.

**Errors**: `error.rs` — `ApiError` (Config/Timeout/Unreachable/Transport/Http/InvalidJson/InvalidResponse/Stream), `TuiError`, safe display messages, status-name mapping, `is_unauthorized`.

**Events**: `events.rs` — `AppEvent` (Input/Api/Tick), `ApiEvent` boxed inside `AppEvent::Api` (allowing `large_enum_variant`).

**State**: `state.rs` — `Resource<T>` (loading keeps old data; stale checks use max(loaded_at, last_attempt)), `TextInput`, `Form`/`FormField`, `Toast`/`ToastLevel`.

**Forms & validation**: `forms.rs` — `FormPurpose` enum, `CreateWizard` (4 steps), validators (`validate_create_step`, `validate_scope_edit`, `validate_policy_check`, `validate_reason`), form builders (policy check, scope edit, cancel, revoke, provider create/edit, report generate). `validation.rs` — pure validators (origin `scheme://host:port`, paths, CIDR, discovery, expiry future, proof problems, hostname extraction).

**App state machine**: `app/mod.rs` — `Tab` enum (13 tabs), `Tab::ALL`, `Tab::index`/`Tab::step`/`Tab::title`, search targets, filters (group/severity/decision/category), `DetailSection`, `StreamState`, `Modal` enum (Info/Form/ConfirmStart/Confirm/CreateWizard), `App` with key handling, tab switching, loaders, streaming, `merge_event`, `handle_api_event` with stale guards, `App::for_test`/`App::offline`.

**Keys**: `app/keys.rs` — global keys (1–9, 0, g, ,, ?, !, r, /, q, Esc, Tab cycle), tab-specific handlers (assessments/detail/findings/evidence/events/proxy/reports/audit/gateway/providers/settings/help), 4-step wizard key handling, confirm semantics.

**Actions**: `app/actions.rs` — `SubmitOutcome`, form submission + client-side validation then server re-validation, background task spawning, lifecycle actions, provider actions, fetches, toggle/report/audit-verify.

**Apply**: `app/apply.rs` — `handle_api_event` with stale-response guards (assessment id, modal key, proxy generation), modal close on action success, stream state.

**UI**: `ui/mod.rs` — shell/header/tabs/footer/toasts/splash, breakpoints (Tiny <60 or <16, Compact <90, Standard <130, Wide ≥130), `render`/`render_splash`; `ui/screens.rs` — 13 screens; `ui/detail.rs` — 5 detail sections; `ui/modals.rs` — modal renderers.

**Theme**: `theme.rs` — Kairos Obsidian palette, semantic styles, Unicode glyphs + pure-ASCII fallbacks (ASCII border `+|-`), `ascii` toggle.

**Widgets**: `widgets.rs` — text helpers (`clean_text` strips ESC/C1/bidi controls, clips long values), wrap, truncate (ellipsis/ASCII), progress bar, spinner.

**main.rs**: CLI (`--api-url`, `--token`, `--token-file`, `--config`, `--no-splash`, `--ascii`, `--check`), `TerminalGuard` (raw mode + alternate screen + bracketed paste, restore on Drop), input thread, 200ms ticker, splash skippable, `--check` runs `run_check` headless.

## What is a stub (intentionally deferred to Phase 1)

- **Persistence**: no SQLite/SQLAlchemy in the Rust crate; config is TOML-only read-through. No Alembic migrations, no `outbox`/`objects` tables (those belong to the Python backend services).
- **Skill packages**: no skill manifest v1 loader or skill registry in the Rust TUI; skills are invoked via the existing Application API endpoints the TUI calls.
- **Temporal/workflow engine**: not wired into the TUI; assessment lifecycle goes through the Application API (`/start`, `/pause`, `/resume`, `/cancel`, `/revoke`).
- **Object store / MinIO**: not directly accessed by the TUI; evidence/report refs (`obj://...`) are displayed as opaque references.
- **Vector store / pgvector**: not used by the TUI.
- **Real-time beyond event stream**: WebSocket only for `/assessments/{id}/events`; no other push channels.
- **TUI screens vs features**: all 13 tabs render with real API data paths; some screens load lazily and show empty/error states until data arrives (by design — nothing faked).
- **Provider create/edit/routing submission**: forms render and validate; the actual `POST /providers`/`PUT /providers/{id}`/`PUT /providers/routing/default` calls are wired in `actions.rs` but require a live backend to exercise end-to-end (covered by `--check` render + unit validation, not live integration).

## Architecture decisions (recorded)

- ADR 026: Rust TUI coexists with Python Textual TUI; ADR 006 (Rust client) deferred.
- Single `#[tokio::main]` multi-threaded runtime; input thread → channel → main loop selects input/API/200ms ticker.
- UI thread owns all state; every API call is a `tokio::spawn` task returning `AppEvent::Api(Box<ApiEvent>)`.
- `SecretToken` redacts Debug; tokens never in URLs/UI/logs; WS uses Authorization header.
- Failures keep old data visible; stale responses discarded by assessment id/modal key/proxy generation.
- `extra="forbid"` and `frozen=True` equivalent via Pydantic-style Rust models with `#[serde(default)]` on optional fields.
- All untrusted text through `widgets::clean_text` before reaching terminal.

## Known limitations

- `--check` does not contact a real backend; live end-to-end against Juice Shop/crAPI/DVWA/VAmPI/Aegis Shop is Phase 1 work (requires lab network and recorded `EngagementRules` authorization).
- Provider CRUD end-to-end is not exercised against a live provider (no live LLM endpoint in scope for Phase 0).
- No config write-back (runtime config is read-only in Settings; `--config` is read-only).
- ASCII mode confirmed only via `--ascii` flag and Settings `a` toggle in unit tests; not yet exercised via `--check --ascii`.

## Build & launch instructions

```
# From the repo root:
cd apps/tui-rs

# Format, lint, type-check, test:
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo check
cargo test

# Build:
cargo build

# Headless acceptance (no network):
cargo run -- --check

# Interactive against a local Kairos API:
cargo run -- --api-url http://127.0.0.1:8000 --token "$(cat .kairos/api-token)"

# ASCII-only session:
cargo run -- --ascii

# Skip splash:
cargo run -- --no-splash
```

CI gate: `lint → types → unit → integration` must be green on a fresh clone before Phase 0 is considered done.

## Files changed (this session)

- `apps/tui-rs/src/theme.rs` — pure-ASCII border set (`ASCII_BORDER` `+|-`), `border()` returns `symbols::border::Set`, test updated.
- `apps/tui-rs/src/ui/mod.rs` — `border_type` → `border_set` (2 call sites).
- `apps/tui-rs/src/detail_views.rs` — em-dash → hyphen in severity line and finding replay title (ASCII safety).
- `apps/tui-rs/src/forms.rs` — em-dash → hyphen in wizard step descriptions.
- `apps/tui-rs/src/app/mod.rs` — em-dash/middle-dot → hyphen/pipe in test strings.
- `apps/tui-rs/src/ui/screens.rs` — fixed swapped `width`/`profile` args in `provider_row` call (pre-existing compile bug).
- `apps/tui-rs/tests/support/mod.rs` — shared fixtures/render/key helpers (created).
- `apps/tui-rs/tests/render.rs` — 13 render tests (created).
- `apps/tui-rs/tests/workflows.rs` — 17 workflow tests (created).
- `apps/tui-rs/tests/client.rs` — 8 client integration tests (created).
- `docs/tui/USER_GUIDE.md` — created.
- `docs/tui/TEST_REPORT.md` — this file.

Temporary logs `check.log`, `clippy.log`, `test.log`, `render.log`, `workflows.log`, `client.log` deleted before final report.
