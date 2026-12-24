# ADR 019: Asset Mapping as a Stage of the Assessment

- Status: Accepted
- Date: 2026-12-22
- Deciders: Architecture owner (ASM increment, step 6)

## Context

Tools can run (ADR 017) and their output becomes assets (ADR 018), but nothing
started a run. Mapping has to begin by itself, survive restarts and pauses, stay
within the engagement's limits, and never look finished when it is not.

## Decision

1. **Mapping is the `DISCOVERY` state**, between `AUTHORIZED` and `EXECUTION`. It is
   used only when the engagement names root domains; other assessments skip it.
2. **One task per tool, in order: Subfinder, dnsx, httpx.** Each starts from the
   assets of the one before. The orchestrator advances one step at a time and
   keeps all progress in Postgres, so a restart continues where it stopped.
3. **A gap does not stop the scan.** The next stage and the web scan still run. The
   gap is stored on the task (`Task.limitation`), and the assessment ends as
   `COMPLETED_WITH_LIMITATIONS`. Reports, API and TUI show the reason.
4. **Finding is not authorizing.** Only origins in the engagement's scope are
   visited. Other hosts are listed with their scope status and left alone.
   Excluded hosts now also bind the web scan and the egress proxy, even below a
   wildcard origin.
5. **Limits.** Mapping may use half of the requests and time that are left, so the
   scan keeps the rest. At most 5000 names are looked up. Whatever is left out is
   counted and shown.
6. **Waiting is bounded.** If no runner takes a job for ten minutes, mapping ends
   as incomplete and says so. A pause holds queued jobs back; a run that a pause
   interrupted is repeated, up to three attempts in total.
7. **Wildcard DNS is checked with every dnsx run.** The runner (Rust) adds two
   random names below each parent domain and reports their answers apart. The
   control plane (Python) marks a host `WILDCARD_AMBIGUOUS` when it shares an
   address or alias with a random name, when the random answers differ from each
   other, or when the check itself failed. Such hosts are not visited unless
   they are named as targets. Nothing above a root domain is ever asked.

8. **A silent public source is a gap.** Subfinder ends well when its sources are
   down. The control plane therefore also counts sources without an address and
   HTTP errors in the gateway's audit events, and marks the run `PARTIAL`.

9. **Refused is an answer, silence is not.** When every address of a host refuses
   the connection, the gateway reports `REFUSED` and the origin becomes `NO_HTTP`.
   A silent address is tried once more. Any other failure leaves the origin
   unknown and is named in the limitation. If the gateway's audit events explain
   every gap of a run, the other origins count as usual; otherwise silence proves
   nothing for any of them.
10. **Shared domains cannot be mapped.** Requests are checked against a copy of the
    Public Suffix List (`co.uk`, `github.io`). Recorded engagements stay readable
    when the list grows, but policy refuses their tools.
11. **A missing runner is shown before the start.** Every poll of a runner updates a
    heartbeat, `GET /health` reports it, and the TUI warns. The heartbeat is a hint
    only: a runner that polls but never gets a job must not extend the wait.

## Alternatives considered

- **Mapping next to the scan instead of before it.** Rejected: both would compete
  for the same request budget, and results would depend on timing.
- **Fail the assessment when mapping fails.** Rejected: the scan of the authorized
  target is still valid.
- **dnsx's own wildcard filter.** Rejected: it drops hosts silently.

## Consequences

- A real host that shares its address with a wildcard is `WILDCARD_AMBIGUOUS`. This
  is common behind a CDN, and it is stated as uncertainty, not as absence.
- Mapping needs a running tool runner. In development this is Compose profile
  `asm`; without it mapping waits ten minutes and ends as incomplete.
- A host that never answers still makes the httpx run `PARTIAL`, so an engagement
  behind a silent firewall ends with limitations. From outside, nobody can tell a
  dead host from a blocked one. A firewall that refuses actively reads as `NO_HTTP`.
- A host with an IPv6 address stays unknown when the gateway has no IPv6 route.
- Owners of a domain on the Public Suffix List cannot map it as a whole. They can
  name the domains below it. The copy of the list must be updated by hand.
- A source that answers 200 with a quota message cannot be recognised.
- Subfinder's sources are public services. When one fails, the run is `PARTIAL` and
  the assessment ends with limitations.

## Follow-up obligations

- Done in ADR 020: Katana, starting from the live origins.
- `STALE` and `RETIRED` still need a rule for repeated runs.
- Before production: the gateway and runner are missing from
  `docker-compose.prod.yml`.
