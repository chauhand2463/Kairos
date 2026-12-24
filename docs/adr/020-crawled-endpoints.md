# ADR 020: Crawling Live Sites with Katana

- Status: Accepted
- Date: 2026-12-24
- Deciders: Architecture owner (ASM increment, step 7)

## Context

Mapping (ADR 019) ends with a list of live web origins. What is on them is unknown.
Katana can crawl them, but by default it leaves the scope, hides pages and ends with
exit code 0 whatever stopped it. The scan plans active probes for every parameter in
the route inventory, so crawled addresses must not simply be added there.

## Decision

1. **Katana is the fourth mapping stage.** It visits only origins that answered
   httpx and are in the engagement's scope, one run for each origin. It has no
   login, sends no forms and runs no browser.
2. **Crawled addresses get their own table, `web_endpoints`.** API and TUI show them.
   The scan does not read them. Connecting the two needs limits of its own and is a
   separate decision.
3. **Names, never values.** An endpoint has a method, a path, and the names of its
   parameters or form fields. Query values are dropped in the runner (Rust). The
   stored raw output still contains the addresses as they were found, so a token in
   a link is in that file. Headers, cookies and page content are left out of it.
4. **The scope is enforced twice.** Katana gets the origin, the allowed and the
   excluded paths as patterns, so it does not ask for more. The gateway (ADR 016)
   decides about every request regardless.
5. **Destructive links are not opened.** The build plan asks for this. Addresses with
   a word such as delete, remove, purge, cancel, pay or logout are skipped. They are
   not listed either, and the TUI says so.
6. **Redirects are followed, and refusals they cause are excused.** Without redirects
   Katana ends at a front page that redirects and calls it a success. It cannot see
   where a redirect leads, so the gateway refuses those that leave the scope. Such a
   refusal hides nothing of the site and is no gap. This amends ADR 017, decision 8.
   The control plane checks each refused request in the audit events again; any
   refusal it cannot explain by scope remains a gap.
7. **The status comes from the gateway.** Katana reports the last page of a redirect
   under the first address. The audit events hold what the address itself answered.
   Forms on a page reached by redirect are taken from that page only.
8. **Limits.** At most 50 sites, 500 pages each and 5 steps from the start, within
   mapping's half of the budget. A site gets at least 20 pages or is not crawled.
   Reaching a limit, links that are too deep, skipped sites and a crawl without a
   readable page make the stage incomplete.

## Alternatives considered

- **Write into `routes`.** Rejected: the scan would probe hundreds of new parameters
  that nobody reviewed.
- **Katana's own crawl time limit and duplicate filter.** Rejected: both drop pages
  without a clear sign. The runner's timeout ends a run visibly.
- **Headless mode.** Rejected for now: it needs a browser in the runner image and a
  sandbox of its own.

## Consequences

- Pages that only JavaScript builds are not found, apart from addresses that appear
  in script files.
- Forms that send to another origin are not listed.
- A destructive link behind a harmless address, or behind a redirect, is still
  opened. Nothing external shows it beforehand. Exclude such paths in the scope.
- A harmless page such as `/cancellation-policy` is skipped.
- A site with more than 500 pages, or deeper than 5 steps, always ends with
  limitations. That is intended.
- The page a redirect leads to is requested twice.

## Follow-up obligations

- Done in ADR 021: link technologies to CVEs, labelled as possible.
- Let the scan test crawled endpoints, with limits of its own.
- Crawl with a login.
