# ADR 026 — Rust + Ratatui operator console alongside the Textual TUI

- Status: Accepted
- Date: 2026-12-31

## Context

ADR 006 chose Python Textual for the operator TUI. The repository now also ships
Rust services (`workers/tool-gateway`, `workers/tool-runner`) and needs a
production-quality Ratatui console that integrates with the same Application API
contracts, bearer-token auth, scope enforcement, and approval workflow.

Removing the Python TUI would break existing `kairos` console-script users and
the existing `tests/unit/test_tui_*.py` suite. Rewriting platform services in
Rust is out of scope: the TUI is a client boundary only.

## Decision

1. Add a standalone Rust crate at `apps/tui-rs` (binary `kairos-tui`) that talks
   **only** to the Application API over HTTP and the events WebSocket. It never
   imports or links a platform service, never contacts a target, and never uses
   proxy/gateway service tokens.
2. Keep `apps/tui` (Textual) intact as the existing `kairos` entry point until a
   separate migration decision retires it. Both clients share the same REST/WS
   contracts.
3. The Rust TUI reuses the same credentials (`KAIROS_API_TOKEN` or
   `KAIROS_API_TOKEN_FILE` / `.kairos/api-token`), the same default API URL
   (`http://127.0.0.1:8000`), and the same safety rules:
   - `Authorization: Bearer` header everywhere, including the WebSocket; never a
     token in the URL or logs.
   - No fabricated operational data: unavailable backend renders as
     `API UNAVAILABLE`, empty lists render explicit empty states.
   - Destructive actions (start, cancel, revoke, delete provider) require
     explicit confirmation; start requires typing the exact authorized hostname.
   - Untrusted API strings are sanitized for terminal control characters before
     rendering.
4. Module layout: `config`, `error`, `logging`, `models`, `client`, `validation`,
   `app`, `state`, `events`, `theme`, `widgets`, `ui/{screens,modals}`.

## Consequences

- Two TUI implementations exist temporarily; contract changes must be checked
  against both. The Rust client's model tests cover the API DTO shapes it uses.
- CI can run `cargo fmt/clippy/test` for `apps/tui-rs` independently of the Python
  workspace; the crate is standalone like the existing Rust workers.
- ADR 006 remains historically accurate for the Python shell; this ADR records
  the coexistence decision rather than silently overwriting it.
