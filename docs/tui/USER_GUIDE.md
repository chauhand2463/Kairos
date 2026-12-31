# Kairos Rust TUI — User Guide

This guide covers the standalone Rust + Ratatui operator console
(`apps/tui-rs`, binary `kairos-tui`), which runs alongside the existing
Python Textual shell (`apps/tui`). See ADR 026 for why both exist.

It is a black-box operator console for the Kairos Application API
(real backend, not a mock). Every screen queries the live API; nothing is
faked and no data is hardcoded.

## Launch

```
cargo run -- kairos-tui [--api-url http://127.0.0.1:8000] \
       [--token TOKEN] [--token-file PATH] [--config PATH] \
       [--no-splash] [--ascii] [--check]
```

Token precedence: `--token` > `KAIROS_API_TOKEN` env > token file
(default `.kairos/api-token`, overridable by `--token-file` or
`KAIROS_TUI_TOKEN_FILE`). An empty token is allowed: `/healthz` works
and protected calls show `UNAUTHORIZED`.

- `--check`: headless acceptance mode. Renders all 13 tabs, the splash,
  and 5 modal types at five terminal sizes using the built-in offline
  state — no network calls. Prints config/URL/token source/result OK.
  Use this for CI and for smoke-testing without a backend.
- `--ascii`: pure-ASCII borders/glyphs for this session (also toggled at
  runtime with `a` on Settings).
- `--no-splash`: skip the 900 ms splash screen.
- Requires an interactive stdout unless `--check` is given.

## Key navigation

| Key | Action |
|-----|--------|
| `1`–`9`, `0` | Jump to tab 1..Providers (`0`=Providers) |
| `Tab` / `Shift+Tab` | Cycle tabs forward / backward |
| `Left` / `Right` | Previous / next tab |
| `F1` / `?` | Help screen |
| `,` | Settings (runtime config, ASCII toggle) |
| `r` | Refresh current tab |
| `q` / `Ctrl+C` | Quit (closes modal first) |
| `Esc` | Close modal / clear search |
| `!` | Open notifications history |
| `/` | Open search/filter on the current tab |

Tab order: Dashboard → Assessments → Detail → Findings → Evidence →
Events → Proxy → Reports → Audit → Providers → Gateway → Settings → Help
→ (wrap).

### In a list

| Key | Action |
|-----|--------|
| `Up`/`Down`/`j`/`k` | Move selection |
| `PgUp`/`PgDn` | Page by 10 |
| `Home`/`End` | Jump to first / last |
| `Enter` | Open detail / replay / exchange |

## Tabs

**Dashboard (1)** — System health (`/health`), readiness (`/readyz`),
active assessments, request quotas. Null health fields render as
`NOT CHECKED` — never guessed.

**Assessments (2)** — List of engagements. `n` opens the create wizard,
`s` start, `p` pause, `u` resume, `c` cancel (reason form), `x` revoke
(reason form), `k` policy check, `f` cycle group filter (ALL/ACTIVE/
PAUSED/DONE/FAILED), `/` live search.

**Detail (3)** — Five sections cycled with `[` / `]`: Overview, Rules,
Scope, Auth profiles, Preflight. `e` opens the scope-edit form.

**Findings (4)** — Findings list. `f` cycles severity filter
(ALL/CRITICAL/HIGH/MEDIUM/LOW), `/` searches title. `Enter` replays a
finding into an info modal.

**Evidence (5)** — Evidence exchanges. `/` searches id. `Enter` opens a
verified evidence view (redacted request/response preview only).

**Events (6)** — Outbox + live stream. `L` toggles live streaming
(replay then WebSocket reconnect loop). `c` cycles category filter.
`Enter` opens an event payload modal.

**Proxy (7)** — Proxy traffic. `f` cycles decision filter, `a` toggles
this-assessment scope, `[`/`]` page, `/` applies server-side search on
`Enter`, `Enter` opens exchange detail.

**Reports (8)** — Two panes switched with `[`/`]`: Findings (active) and
Report artifacts. `g` opens the report-generate form. `Enter` on an
artifact fetches report content; `Enter` on a finding replays it.

**Audit (9)** — Audit log entries with hash chain. `v` verifies the
chain (result modal). `Enter` opens an event detail modal.

**Providers (0)** — AI providers. `n` create, `e` edit, `d` delete
(confirm), `t` test (result modal), `D` discover models, `Space` toggle
enabled, `Enter` set default routing. Stored API keys are masked and
never shown in the UI or logs.

**Gateway (g)** — Derived from audit events (gateway result rows). `v`
verifies, `Enter` opens an event detail, `/` searches.

**Settings (,)** — Read-only runtime configuration; secrets never shown.
`a` toggles ASCII glyphs for the session.

**Help (?)** — Keys and behaviour summary; scrollable.

## Modals

Single modal stack. Confirmations require explicit input:

- **Start** (`s`): type the first concrete authorized hostname
  (case-insensitive). Typing the wrong hostname shows an error and does
  not submit.
- **Cancel** (`c`): reason form, prefilled.
- **Revoke** (`x`): reason form; empty reason is rejected.
- **Scope edit** (`e`): origins/paths/CIDRs re-validated client-side
  before submit.
- **Create wizard**: 4 steps — engagement (name/type/approval/expiry/
  REAL_WORLD proof), scope (origins/paths/profile/CIDR/discovery),
  optional auth profile, review. `Enter` validates and advances; `Left`/
  `BackTab` goes back; `Esc` closes without side effects.

## Security behaviours preserved

- Target origins require `scheme://host:port`; wildcard and private
  origins need explicit opt-in; loopback/link-local/multicast/reserved
  ranges are always blocked.
- Destructive actions require a confirmation modal; nothing runs until
  confirmed.
- Untrusted API text passes through `clean_text` (ESC, C1 controls,
  bidi overrides removed) before reaching the terminal; long values are
  clipped, never overflowing the screen.
- No secrets in UI frames, logs, or traces (`SecretToken` redacts its
  `Debug`).

## Empty / error states

- When the backend is unavailable, last-loaded data stays visible and a
  "Request failed" banner appears; pressing `r` retries.
- Empty datasets render "No assessments / findings / ..." explicitly.
- Null health fields render `NOT CHECKED`, never "healthy".
- Failed refreshes keep old data and record the error; stale background
  results are discarded by assessment id / modal key / proxy generation.

## Headless verification

```
cargo run -- --check
```
Renders every tab, modal, and splash at 40×12 / 60×20 / 80×24 / 120×40 /
160×50 using the built-in offline state, no network. Exit code 0 means
all screens render without panicking.
