# ADR 016: Tool Gateway for Reconnaissance Tools

- Status: Accepted (its step 4 obligations are settled in ADR 017)
- Date: 2026-12-21
- Deciders: Architecture owner (ASM increment, step 3)

## Context

Subfinder, dnsx, httpx and Katana open their own connections. The egress proxy
cannot carry them: it accepts one `ActionIntent` at a time over JSON, while these
tools need an ordinary HTTP proxy and a DNS resolver. Without a gateway they
would need open network access, which invariant 5 forbids.

ADR 001 chose Python. The owner asked for this component in Rust. It is a
separate network service that parses hostile input, so the split is contained.

## Decision

1. **Rust enforces, Python decides.** `workers/tool-gateway` holds no engagement
   rules. It asks the API's `/gateway/decisions` before every lookup and every
   connection, and does nothing when the API does not answer. The rules live in
   `policy_engine.gateway`. The two sides share the contracts in
   `contracts/gateway.py`; the Rust tests parse the same golden fixtures.
2. **One grant per tool run.** `GatewayService.issue_grant` authorizes a run and
   returns a random token once. The database keeps only its SHA-256. A grant
   expires, can be revoked, and works only while the assessment is in
   `DISCOVERY` or `EXECUTION`. Each tool has exactly one capability: Subfinder
   `PASSIVE_SOURCE`, dnsx `DNS`, httpx and Katana `WEB`. Other tools get none.
3. **Discovery scope still never authorizes a connection.** This settles the
   question ADR 014 left open. A discovered host becomes connectable only when
   an authorized origin matches it, which may be a wildcard origin the operator
   opted into. A discovery exclusion beats a wildcard. Discovery scope alone
   allows DNS lookups only.
4. **TLS is opened at the gateway.** Path exclusions cannot be enforced on
   traffic the gateway cannot read. The CA is created at start, lives in memory
   and is trusted only by tool containers. Target certificates are verified.
5. **Read-only traffic.** Only `GET` and `HEAD` without a body.
6. **Policy comes before DNS.** The gateway asks once before resolving a host and
   again with its addresses, then connects to one of those addresses without
   resolving again. One forbidden address rejects the whole answer.
7. **Paths are checked as a server might read them.** `/%61dmin`, `//admin`,
   `/x/../admin` and `/admin;a=1` all match an excluded `/admin`.
8. **A fixed list of passive sources.** They are not targets, so an engagement
   cannot extend the list. This follows ADR 011: the destination is reviewed
   configuration, never data.
9. **A denial closes the connection.** An error page from the gateway would be
   recorded by httpx as the target's answer.
10. **Incomplete traffic is visible.** Oversized, slow or broken responses fail
    for the tool. Closing a session returns counters and `complete: false` if
    anything was denied, failed, cut off or not recorded.
11. **The gateway has its own credential.** It is not the API token, so a
    compromised gateway cannot start assessments or read evidence.

## Alternatives considered

- **Extend the Python egress proxy.** Rejected: it would become two different
  servers in one process, and it no longer has database access for budgets.
- **Copy the rules into Rust.** Rejected: two implementations of scope drift.
- **`CONNECT` without opening TLS.** Rejected: excluded paths would be reachable.
- **A flag that lets discovery scope authorize connections.** Rejected: it widens
  scope, and wildcard origins already express that consent.

## Consequences

- Every request costs API calls and audit rows. The engagement's rate limit
  bounds this, and DNS queries count towards its request budget.
- Tools see the gateway's certificate, not the target's. The target's certificate
  hash is in the `GATEWAY_RESULT` audit event; adapters must not record TLS
  details that a tool reports.
- Hosts with invalid certificates fail instead of being mapped.
- Audit events hold the path but not the query string, which may contain secrets.
- DNS clients cannot send a credential, so each DNS session has its own port.
- Assessments must allow `TOOL_RUN` in `allowed_action_types`.

## Follow-up obligations

- Step 4 (done, ADR 017) must:
  - give each tool run its own network with no route except the gateway, because
    a DNS port is the only thing that identifies a DNS client;
  - open and close the session itself, and record the run as `PARTIAL` unless the
    closing report says `complete: true` (a missing report is not complete);
  - keep dnsx within the engagement's rate, so that its retries do not queue.
  - decide per tool which denials are expected. In a trial with the real tools,
    httpx also tried `https` for each `http` URL, and that was denied. Such a run
    reports `complete: false` even though nothing in scope was missed.
- Before production: add the service to `docker-compose.prod.yml` with a secret
  file and a deny list for the control-plane networks.
