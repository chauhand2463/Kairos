# ADR 015: Attack-Surface Storage

- Status: Accepted (storage only; nothing writes to these tables yet)
- Date: 2026-12-20
- Deciders: Architecture owner (ASM increment, step 2)

## Context

ADR 014 froze the contracts for assets, observations, relationships and tool
runs. The `assets` table from schema v1 was never written by any code, and it
tied each asset to one assessment. ADR 014 scopes an asset to an engagement, so
repeated assessments of one engagement share its history.

## Decision

1. **Reshape `assets` in place.** It now matches the `Asset` contract. The
   migration stops if old rows exist: they have no derived id, and guessing one
   could merge unrelated assets. `routes.asset_id` still points to this table.
2. **`tool_runs`, `asset_observations` and `asset_relationship_observations` are
   append-only**, using the existing trigger. Repeating an identical tool run or
   observation is a no-op. Reusing its id for different content is an error.
3. **`assets` and `asset_relationships` hold current state** and can be updated.
   Their history is in the append-only tables.
4. **Merging never loses knowledge.**
   - `CANDIDATE` and `UNKNOWN` mean "not reported" and replace nothing.
   - State and scope each keep their own report time, so a late report cannot
     override a newer one, and a bare sighting cannot hide a scope verdict.
   - A stronger relationship basis replaces a weaker one. A weaker one changes
     nothing, so a guess cannot refresh or relabel an observed fact.
5. **The database keeps engagements apart.** Foreign keys between these tables
   include `engagement_id`, so a row cannot link into another engagement.
   Repository reads also require the engagement, except listing tool runs, which
   is by assessment.
6. **The database rejects a false success.** Check constraints require a
   `SUCCEEDED` run to have exit code 0 and complete, hashed output, and any other
   status to state a limitation. Observations need a run with stored output; that
   rule is in the repository because a check constraint cannot see another table.

## Alternatives considered

- **New tables beside the old `assets`.** Rejected: two asset tables would leave
  `routes.asset_id` pointing at the dead one.
- **Observation references as JSONB on the relationship.** Rejected: the database
  could not verify that a cited observation exists.

## Consequences

- `scope_status` is a stored result, not an authorization. Rules can change or
  expire, so the gateway must evaluate policy again before every connection.
- `policy_decision_id` is not a foreign key, because decisions are kept in the
  audit chain and have no table.
- Downgrading stops while assets or tool runs exist, instead of deleting them.
- An engagement's assets cannot be deleted once observed. A retention policy
  needs its own decision (ADR 003, Phase 7).

## Follow-up obligations

- Step 4: write each tool run and its audit event in one transaction.
- Step 5 (done, ADR 018): adapters reject NUL characters in tool output, which PostgreSQL cannot
  store, and upsert in id order to avoid deadlocks.
