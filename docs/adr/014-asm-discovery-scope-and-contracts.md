# ADR 014: Attack-Surface Discovery Scope and Contracts

- Status: Accepted (contracts and scope rules only; no discovery runs yet)
- Date: 2026-12-20
- Deciders: Architecture owner (ASM increment, step 1)

## Context

`docs/kairos_asm_architecture/KAIROS_ATTACK_SURFACE_MAPPING_ARCHITECTURE.md`
describes discovery that starts from a root domain. Engagements could only name
explicit origins, so a discovered hostname could not be judged at all. That
document also conflicts with this repository: it assumes Rust/Axum (ADR 001
chose Python) and a Neo4j projection.

ADR 013 is skipped on purpose: `docker-compose.dev.yml` already cites that
number for a Temporal decision that has not been written.

## Decision

1. **Python and PostgreSQL.** ASM extends the existing packages. Neo4j, port
   scanning and Nuclei are out of this increment.
2. **`EngagementRules.discovery` is the opt-in.** It is `None` by default, which
   denies all hostname discovery. `DiscoveryScope` names root domains and
   excluded hosts. An exclusion covers the host and everything below it, and
   always beats a root domain.
3. **Discovery scope never authorizes a connection.** `intent_violations` is
   unchanged and still requires an authorized origin. Step 3 (the tool gateway)
   must decide, in its own ADR, how an in-scope hostname becomes connectable.
4. **Hostnames match on label boundaries after normalization.** Unicode names
   are rejected rather than converted: IDNA variants disagree on some
   characters, and a silent conversion could authorize a different domain.
   Operators supply punycode (`xn--...`). IP-like names such as `127.1` are
   rejected as hostnames.
5. **Scope is a separate axis from lifecycle.** The ASM document lists
   `out_of_scope` as an asset state. An asset can be both resolved and out of
   scope, so `Asset` carries `state` and `scope_status`.
6. **Identity is derived, not assigned.** Asset and relationship ids are hashes
   of engagement, kind and canonical key. The contracts reject any other id, so
   a retry cannot create a duplicate. Ids are per engagement, never global.
7. **`ToolRun` carries the evidence for ASM observations.** `Evidence` requires
   an HTTP target URL, which a certificate or DNS lookup does not have. Every
   observation names a `ToolRun`; a run that produced results must reference
   stored, hashed output and the policy decision that allowed it.
8. **A partial run is never a success.** Truncated or partly unparsed output is
   `PARTIAL` and must state a limitation.

## Alternatives considered

- **Reuse wildcard origins (`https://*.example.test:443`).** Rejected: they
  exclude the apex, fix one scheme and port, and do authorize connections.
- **Relax `Evidence.target`.** Rejected: it weakens a rule every existing
  finding depends on.

## Consequences

- Existing engagements are unaffected; the new field defaults to `None`.
- Observations can be traced to exact tool versions and stored output.
- Public suffixes with several labels (`co.uk`, `github.io`) are **not** detected
  as root domains. Only single-label roots are rejected.

## Follow-up obligations

- Step 2 (done, ADR 015): tables, append-only observations and repositories for
  these contracts.
- Step 3 (done, ADR 016): the tool gateway ADR; deny loopback and link-local addresses even with
  a private-range opt-in (ADR 009) before any DNS answer feeds a connection.
- Before discovery can run: check root domains against the Public Suffix List.
- Step 6 (done, ADR 019): accept `discovery` through the API and TUI.
