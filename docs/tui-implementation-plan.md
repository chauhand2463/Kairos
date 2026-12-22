# TUI Update Implementation Plan

**Branch:** `feat/tui-overhaul`
**Base:** `feat/tui-update` at `bbb6888` (itself based on `origin/main` at `b6fcc8c`)
**Status:** Proposal updated; awaiting approval before UI overhaul implementation.

## Scope and safeguards

- Keep work isolated from the staged and unstaged changes in the original `main` worktree.
- Limit the feature work to the TUI and its directly related tests and navigation documentation.
- Preserve the existing authorization, policy, evidence-integrity, audit, and redaction controls.
- Validate inputs server-side; escape untrusted values when rendering; surface failures without leaking secrets or stack traces.
- Do not remove tests or demo files until their references and purpose have been checked. Keep tests that protect active behavior.
- Keep README changes to a concise TUI navigation section.
- Keep the overhaul isolated on `feat/tui-overhaul`; never push to `main`.
- Push only to the named feature branch; do not create a pull request.
- Do not begin the proposed redesign until the user approves its scope.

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

2. **Safety and interaction improvements** — complete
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

5. **Verification and publication of initial changes** — complete
   - Focused tests: `tests/unit/test_tui_client.py` and `tests/unit/test_tui_ui.py` pass (25 tests).
   - `ruff check` and `ruff format --check` pass for all changed Python files.
   - `kairos --check` passes: 10 screens mounted with the fake client and no network access.
   - Commit `bbb6888` is on the new overhaul branch; it has not previously been published.

6. **Proposed visual and UX overhaul** — awaiting user approval
   - **Visual direction:** use an “Obsidian Mission Control” dark theme as the default: deep graphite/navy surfaces, restrained cyan/teal highlights, and consistent semantic status colors. Consider optional Solarized Dark and high-contrast variants only if the user wants theme switching.
   - **App frame:** establish a consistent header with app name, current screen, API connectivity, and selected-assessment context; use a compact navigation rail on wide terminals and a keyboard-first tab/list fallback on narrow terminals.
   - **Overview:** redesign the assessments landing screen as a dashboard with compact health/status summaries, a clear assessment table, useful empty/loading/error states, and a visible last-refresh indicator.
   - **Screen consistency:** align panel spacing, table density, typography, section titles, status badges, selection/focus treatment, and detail layouts across all nine screens.
   - **Discoverability:** provide a searchable command/help palette, contextual key hints, consistent `/` filtering, and predictable Esc/back behavior while retaining existing shortcuts where practical.
   - **Responsive/accessibility:** verify small-terminal layouts, keyboard-only navigation, readable contrast, and status cues that do not rely on color alone.
   - **Scope boundary:** prioritize Textual styles/layout and interaction polish; do not change backend workflows, policy decisions, API contracts, or operational permissions without separate approval.
   - **Validation:** add focused UI tests for navigation, responsive layouts, focus/keyboard behavior, and meaningful loading/empty/error states; rerun the TUI unit tests, Ruff, and `kairos --check`.

## Progress log

- Branch preparation and baseline feature mapping are complete; `feat/tui-overhaul` is a new branch at `bbb6888`, based on `feat/tui-update`.
- `.env.example` is included in the initial feature commit; it contains example settings and no populated API key.
- Implementation adds cancellation confirmation and masks sensitive proxy data in both proxy views.
- No demo or test files were removed; the active TUI test suite provides regression coverage.
- Focused TUI tests, Ruff lint/format checks, and the headless smoke check all pass.
- The user requested a broader visual redesign. This proposal is recorded here; implementation is paused pending approval.
