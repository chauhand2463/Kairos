# ADR 025: The Recorded Rules Are the Approval

- Status: Accepted
- Date: 2026-12-28
- Deciders: Architecture owner

## Context

Two safety switches looked real but did nothing:

- The policy check of the API answered `NEEDS_APPROVAL` for a state-changing action. The
  egress proxy, which decides about real requests, never asked for an approval, and there
  is no way to give one.
- `destructive_testing` was stored and shown, but no code read it.

The build plan has a `NEEDS_APPROVAL` answer for risky actions (`rules.requires_approval`).

## Decision

1. **No approval per action for now.** A state-changing action needs `state_modification`
   in the recorded rules and the `WEAPONIZED` profile, which the operator allows
   separately. That record is the approval. The policy check now gives the same answer as
   the proxy.
2. **`destructive_testing: true` is refused when an assessment is created.** Kairos has no
   destructive tests, so nobody should believe they were allowed.
3. **The contracts stay as they are.** `NEEDS_APPROVAL` and `destructive_testing` remain, so
   stored records can still be read. The tool gateway treats every answer except `ALLOW`
   as a refusal.

## Consequences

- This differs from the build plan. Skill steps that create data (`CREATE_CANARY`) need an
  approval per action there. Build that, with a screen to give it, before such skills run.
