# Kairos Rust TUI — Architecture

Status: implemented in `apps/tui-rs` (binary `kairos-tui`). This document describes
the Rust + Ratatui operator console added alongside the existing Python Textual
shell (`apps/tui`). See ADR 026 for why both exist.

## Boundary

```
┌──────────────────────────── apps/tui-rs (single process) ────────────────────────────┐
│ main.rs        CLI, terminal lifecycle, panic-safe restore, tokio::select! loop       │
│ config.rs      TOML + env config, token resolution (never logged), SecretToken       │
│ client.rs      reqwest HTTP + tokio-tungstenite WS; only outbound boundary            │
│ models.rs      serde DTOs mirroring contracts/api_models.py + contracts/*             │
│ validation.rs  pure client-side validators (origins, paths, CIDR, discovery, proof)   │
│ app/state.rs   App state machine, resources, modals, key handling, background tasks   │
│ events.rs      AppEvent / ApiEvent messages                                           │
│ theme.rs       Kairos Obsidian palette, semantic styles, Unicode/ASCII glyphs         │
│ ui/            responsive screens + modal overlays (ratatui)                         │
│ logging.rs     tracing file subscriber; no tokens/secrets, never touches stdout       │
└───────────────────────────────────────────────────────────────────────────────────────┘
                     │ HTTP /health /readyz /assessments /audit /evidence
                     │      /reports /proxy/traffic* /providers
                     │ WS /assessments/{id}/events (Authorization header)
                     ▼
            Application API (services/api) — existing Python backend
```

Rules preserved from `CLAUDE.md` and the Python TUI boundary:

- The TUI never contacts a target, never imports platform services, and never
  uses the proxy token or gateway internal endpoints.
- `Authorization: Bearer <token>` is sent on every protected request and on the
  WebSocket handshake header. Tokens never appear in URLs, UI frames, or logs.
- `SecretToken` has a redacted `Debug`; the API key field in provider forms is
  masked and cleared after submit; `AuthProfileDraft` credentials are write-only.
- Backend failures are safe messages (`Transport`, HTTP status/code, validation)
  and never include request headers or bodies.
- No dummy findings, stats, or synthetic "healthy" states exist in the production
  binary. Empty and failed states render explicitly.
- All untrusted API text passes through `widgets::clean_text` (control characters,
  ESC, C1 controls removed) before reaching the terminal.

## Threading and async model

- One `#[tokio::main]` multi-threaded runtime.
- A dedicated blocking input thread reads crossterm events and pushes
  `AppEvent::Input(..)` onto an unbounded channel. No terminal I/O happens on
  Tokio worker threads.
- Every API call runs in its own `tokio::spawn` task with a cloned
  `Arc<ApiClient>`; results return as `AppEvent::Api(Box<ApiEvent>)`. The UI
  thread (the main loop) owns all state and never awaits network I/O inline.
- The main loop selects over input/API events plus a 200 ms ticker for spinner
  animation, periodic refresh, and toast expiry, then redraws.
- Live events: opening the Events screen loads the durable outbox replay
  (`GET /assessments/{id}/events?since_seq=N`), then starts a WebSocket task
  replaying from `next_seq`. Events are deduplicated by `seq`; the task retries
  with a delay until aborted (tab/assessment change, `L` toggle, or quit).
- Stale responses are discarded by assessment id, modal key, or proxy request
  generation.

## State and resources

`state::Resource<T>` holds `data: Option<T>`, `loading`, `error`, and
`loaded_at`. A refresh keeps old data visible with an error banner on failure;
a first-load failure shows the error and a retry hint. `App` owns:

- global config/client/theme/ascii flag/active tab/selected assessment id;
- resources: health, readiness, assessments, detail, mapping, inventory,
  endpoints, assets, possible CVEs, findings, evidence, reports, proxy traffic,
  providers, audit;
- per-screen UI state: list cursors/offsets/viewport sizes, search queries,
  filter selections, scroll offsets, event stream buffer/status, audit verify
  result, create wizard, modal stack (single modal), notifications/toasts;
- modal state machine: `Info` (scrollable text/details/help/settings), `Form`
  (generic text/masked/toggle/choice fields), `Start` (typed hostname
  confirmation), `Confirm` (destructive confirm), `Create` (multi-step wizard).

Background tasks are only spawned when a sender is attached; unit tests build an
`App::for_test` with no sender and drive state transitions deterministically.

## Input model

- Global: `1`–`9`, `0` tabs; `g` Gateway; `,` Settings; `?` Help; `!`
  notifications; `Tab`/`Shift+Tab` and `Left`/`Right` cycle tabs; `r` refresh;
  `/` search (active list screens); `f` cycle filter; `Esc` close modal / clear
  search; `q` / `Ctrl+C` quit.
- Lists: `Up/Down`, `j/k`, `PgUp/PgDn`, `Home/End`; `Enter` opens detail/action.
- Assessments: `n` create wizard, `s` start (hostname confirmation), `p` pause,
  `u` resume, `c` cancel (confirm form), `x` revoke (reason form), `k` policy
  check dry-run.
- Detail: `[`/`]` cycle sections; scrolling keys move the section view.
- Evidence: `Enter` load verified evidence view; Findings/Reports: `Enter` on a
  finding opens replay, on an artifact previews content; Reports: `g` generate.
- Providers: `n` add, `e` edit, `d` delete (confirm), `t` test connection, `D`
  discover models, `Enter` set default routing, `Space` toggle enabled.
- Audit/Gateway: `v` verify hash chain, `Enter` inspect full event.
- Events: `L` toggle live stream, `c` cycle category filter, `Enter` inspect payload.
- Proxy: `f` cycles ALL/ALLOW/DENY, `a` toggles "this assessment" scope, `/`
  server-side search (applied on Enter), `Enter` loads exchange detail.

Modal keys: text editing (characters, Backspace, Delete, Left/Right, Home/End),
`Tab`/`Shift+Tab`/`Up`/`Down` move focus including the submit button, `Space`/
`Enter` toggle/cycle non-text fields, `Enter` on submit triggers validation,
`Esc` cancels. Search mode borrows printable characters until `Enter`/`Esc`.

## Rendering and responsive layout

Centralized `theme::Theme` ("Kairos Obsidian"): canvas `#0a0e14`, surfaces
`#111722`/`#161e2e`, accents cyan/teal/indigo, semantic success/warning/danger.
Semantic mappings color assessment states, decisions, severities, confidence,
task statuses and audit outcomes consistently. `Glyphs` supplies Unicode symbols
(`●`, `✓`, `✗`, `▲`, `→`, `│`, rounded borders, spinner) with ASCII fallbacks
(`*`, `OK`, `X`, `!`, `->`, `|`, plain borders) selected by `--ascii`,
`KAIROS_TUI_ASCII=1`, or config `ascii = true`.

Breakpoints (from terminal size):

| Breakpoint | Condition | Behavior |
|---|---|---|
| Tiny | width < 60 or height < 16 | 1-line header/footer, no tab labels (shows `n/13`), borderless content, modals full-screen, condensed columns |
| Compact | width < 90 | 1-line header, condensed tab labels, table-only lists, 2-line footer |
| Standard | width < 130 | 2-line header, abbreviated tabs, split views disabled below 110 cols |
| Wide | width >= 130 | full header/status, full tab names, list+inspector splits |

All layout math uses saturating arithmetic and skips zero-sized rects; tables
render only the visible window (virtualization) and truncate by Unicode display
width. Detail/info modals wrap text and scroll. Modal rects clamp to any terminal
size down to 1x1. Tests render every screen and representative modals at
40x12, 60x20, 80x24, 120x40 and 160x50.

## Security and auditability

- Start requires typing the exact first concrete hostname; REAL_WORLD
  engagements also display recorded proof fields before confirmation.
- Cancel/revoke/delete provider require confirmation; revoke requires a reason.
- Scope edits/creation mirror engagement validation: explicit ports, explicit
  origin forms, excluded paths, private ranges only with CIDR allow-list,
  wildcard/weaponized opt-ins, REAL_WORLD proof fields, active scan profiles
  require allowed active categories.
- Audit screens show hash-chain fields and only claim validity after
  `POST /audit/verify`; `/health` `audit_chain_valid: null` renders as
  "NOT CHECKED".
- Provider API keys are write-only: masked display, never echoed back, never
  logged; edit leaves blank to keep.
- Evidence/report integrity status comes from the API (`integrity_verified`);
  binary PDFs are not rendered in the terminal.

## Testing strategy

- Unit: state transitions, navigation/cursor bounds, key handling, text input,
  validation, formatting/truncation/sanitization, theme mappings, responsive
  geometry.
- Client integration: in-process TCP HTTP/WS test servers exercise auth headers,
  error parsing, pagination, readyz 503, proxy filters, providers, and event
  replay/streaming without a live Kairos service.
- Rendering: `TestBackend` snapshots/assertions at all five breakpoints for every
  screen, loading/error/empty states, long text, and modals.
- Workflow: scripted app-level transitions (backend unavailable → API UNAVAILABLE;
  create/start gating; destructive confirmations; live event dedupe; resize).
