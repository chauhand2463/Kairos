# Interface Ownership (Blueprint 17.2)

Phase 0 was executed by a single engineering agent, so the owners below are
accountable **roles**, not individual names. Staff the roles with named people
before Phase 1 dispatch; the contract boundaries, review rules, and
compatibility gate do not change.

| Contract | Owner role | Required reviewers | Compatibility gate |
|---|---|---|---|
| Skill manifest (`SkillManifest`, `skills/lint.py`) | Knowledge architecture | Platform security, skill registry | Semver + provenance + signature fixtures |
| Assessment schema (`Assessment`, `EngagementRules`, `ScopeEntry`, `AuthProfile`) | Core platform | Policy engine, platform security | Golden round-trip + JSON Schema baseline |
| Task envelope (`Task`) | Orchestration | Core platform, agent scheduler | Golden round-trip + JSON Schema baseline |
| Action intent (`ActionIntent`, `Target`) | Policy and execution | Platform security, worker owner | Golden round-trip + explicit-origin tests |
| Policy decision (`PolicyDecision`) | Policy and execution | Platform security | Golden round-trip + deterministic validator tests |
| Execution result (`ExecutionResult`) | Policy and execution | Worker owner, evidence engineering | Golden round-trip + JSON Schema baseline |
| Evidence schema (`Evidence`) | Evidence engineering | Validation, reporting | Golden round-trip + hash/integrity tests |
| Finding schema (`Finding`, `Hypothesis`, `ValidationResult`) | Validation and reporting | Evidence engineering, platform security | Golden round-trip + confirmed-requires-evidence tests |
| Model request/response (`ModelRequest`, `ModelResponse`) | Intelligence engineering | Core platform, model gateway | Golden round-trip + provider-neutrality review |
| Audit event schema (`AuditEvent`) | Platform security | Core platform, database owner | Golden round-trip + append-only trigger test |

## Change process

1. Change the Pydantic model, never the generated JSON by hand.
2. Bump `schema_version` for any wire-visible change and add a compatibility
   note in `contracts/schemas/compatibility.json`.
3. Regenerate with `uv run python scripts/export_schemas.py --record`, update
   the golden fixture, and run `uv run pytest tests/unit`.
4. The CI schema job fails when checked-in schemas are stale or when a model
   changes without a recorded baseline.
5. Cross-team changes require the owner role and at least one required
   reviewer. No agent or worker may bypass a contract by importing another
   layer's internals; `import-linter` enforces the boundaries.
