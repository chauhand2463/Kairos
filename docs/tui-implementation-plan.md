# TUI Update Implementation Plan

**Branch:** `feat/tui-update`
**Base:** `origin/main` at `b6fcc8c`
**Status:** Implementation verified; publication pending.

## Scope and safeguards

- Keep work isolated from the staged and unstaged changes in the original `main` worktree.
- Limit the feature work to the TUI and its directly related tests and navigation documentation.
- Preserve the existing authorization, policy, evidence-integrity, audit, and redaction controls.
- Validate inputs server-side; escape untrusted values when rendering; surface failures without leaking secrets or stack traces.
- Do not remove tests or demo files until their references and purpose have been checked. Keep tests that protect active behavior.
- Keep README changes to a concise TUI navigation section.
- Publish only reviewed feature-branch commits to `feat/tui-update`; do not push to `main` or create a pull request.

## Progress

- [x] Fetch latest `origin/main` and verify the feature branch base.
- [x] Create isolated `feat/tui-update` worktree from `origin/main`.
- [x] Review `.env.example`; it contains example settings and a blank API key. Stage it on the feature branch.
- [x] Read the relevant secure-coding guidance on validation, output encoding, access control, error handling, logging, data protection, file handling, and general coding.
- [x] Get approval before changing TUI behavior.

## Implementation phases

1. **Baseline and coverage** — complete
   - Map each screen to its API/client/backend path and existing tests.
   - Compare the current implementation with the RedAmon interaction patterns from the report.
   - Record gaps and retain existing user changes on the original worktree.

2. **TUI improvements** — complete
   - Add a confirmation modal before cancelling an assessment; keep cancellation unchanged when dismissed.
   - Mask URL credentials, query strings, fragments, non-allowlisted headers, and request/response bodies in proxy traffic views.
   - Surface client errors explicitly in proxy traffic views and correct the legacy proxy-table selector.
   - Keep existing authorization, scope, and backend policy controls unchanged.

3. **Documentation** — complete
   - Update only the existing README TUI navigation entry to note cancellation confirmation.
   - Keep detailed implementation progress in this plan rather than expanding the README.

4. **Demo/test-file audit** — complete
   - No obsolete demo or test scripts were identified; no files were removed.
   - The TUI tests remain part of the CI unit-test suite, and the headless TUI smoke check is also run in CI.

5. **Verification and publication** — in progress
   - Focused tests: `tests/unit/test_tui_client.py` and `tests/unit/test_tui_ui.py` pass (25 tests).
   - `ruff check` and `ruff format --check` pass for all changed Python files.
   - `kairos --check` passes: 10 screens mounted with the fake client and no network access.
   - Review and publish only to `feat/tui-update`; never push to `main` and do not open a pull request.

## Progress log

- Branch preparation and baseline feature mapping are complete.
- `.env.example` is staged on the feature branch; it contains example settings and no populated API key.
- Implementation adds cancellation confirmation and masks sensitive proxy data in both proxy views.
- No demo or test files were removed; the active TUI test suite provides regression coverage.
- Focused TUI tests, Ruff lint/format checks, and the headless smoke check all pass.
