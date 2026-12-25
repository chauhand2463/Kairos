# ADR 021: Possible CVEs for Recognised Technologies

- Status: Accepted
- Date: 2026-12-24
- Deciders: Architecture owner (ASM increment, step 8)

## Context

httpx recognises technologies, often with a version ("Nginx:1.25.3"). Public lists say
which versions have known vulnerabilities. Putting the two together gives useful
leads, but a matching version proves nothing: distributions fix problems without
changing the version, and a server can announce whatever it likes.

## Decision

1. **A match is a lead, never a finding.** It is called "possible", creates no
   `Finding` or `Hypothesis`, and starts no test. Every record has the verification
   level `documentation_only`.
2. **The CVE list is local.** `kairos-api update-cves` copies the CVEs of known
   products from the NVD API into Postgres. An assessment only reads that copy, so
   nothing about a target leaves the platform, and it works offline.
3. **Only the operator's command downloads.** `cve_intelligence` joins the designated
   HTTP clients of ADR 011. The address is a constant, the only thing sent is the name
   of a product from a fixed table, and redirects are not followed. `import-linter`
   keeps the API's routes and services, the orchestrator, agents and workers from
   importing the collector.
   Added 2026-12-25: `kairos-knowledge-refresh` (`knowledge_ingestion`) is a second
   operator command for the same download, through the same client. Only that one
   import is allowed; no other service may reach the collector, directly or through it.
4. **Product names are a checked table.** `products.py` maps the fingerprint names to
   NVD names. The mapping that comes with the fingerprints is partly out of date
   (`zeit:next.js`), and a wrong name finds nothing, which would look clean. Each name
   was checked against NVD. A product for which NVD suddenly knows no CVE makes the
   update fail for that product.
5. **Not compared is never shown as clean.** Each technology ends as `CHECKED`, or as
   `NO_VERSION`, `UNREADABLE_VERSION`, `UNKNOWN_PRODUCT` or `NO_DATA`. CVEs that name
   the product without a usable version are counted and shown.
6. **An incomplete number means the whole branch.** "2.4" can be any 2.4.x, so the
   CVEs of all of them are listed, and the result says so.
7. **A product is updated completely or not at all.** A failed download keeps the old
   list and its old date. A list older than 30 days is marked as old.
8. **Matches are computed when they are read.** They follow the list without another
   scan, and always carry its date. The observations they rest on are stored.
9. **Exploited first.** The order is: known to be exploited (CISA's list, which NVD
   repeats), then CVSS score, then date. At most 100 are listed for one technology;
   the total is always given.

## Alternatives considered

- **Ask NVD during the assessment.** Rejected: it tells a third party what a target
  runs, is limited to five requests in thirty seconds, and fails when NVD is down.
- **Copy all of NVD.** Rejected: hundreds of thousands of records, most of them for
  products that cannot be recognised from outside.
- **Nuclei templates.** Not part of this increment. They test, which needs policy,
  budgets and evidence of its own.
- **Let a model decide whether a version is affected.** Rejected: invariant 7.

## Consequences

- NVD needs days or weeks to add versions to a new CVE. Until then it cannot match. The
  TUI says that new CVEs join the list late.
- Most matches on a distribution's packages are already fixed there.
- Mistakes of the source are copied. NVD lists WordPress 4.7.2 for CVE-2017-1001000,
  although its own text says "before 4.7.2".
- WordPress plugins, themes and most JavaScript packages are not covered.
- The build plan also names OSV, the GitHub Advisory Database, EPSS and vendor
  advisories. Only NVD is used so far.
- A server that announces no version, which is good practice, cannot be compared.

## Follow-up obligations

- Confirm or refute a possible CVE with a lab-verified skill (build plan, phase 4).
- Use OSV or the GitHub Advisory Database for JavaScript and PHP packages.
- Show mapped technologies and possible CVEs in reports.
- Update the list on a schedule.
