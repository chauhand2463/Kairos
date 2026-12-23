# ADR 018: From Tool Output to Assets

- Status: Accepted (runs are started by ADR 019)
- Date: 2026-12-22
- Deciders: Architecture owner (ASM increment, step 5)

## Context

The tool runner (ADR 017) stores what Subfinder, dnsx and httpx print. Assets,
observations and relationships have contracts (ADR 014) and tables (ADR 015).
Something has to read the first and write the second. The output is partly
written by the target, and each tool has habits that make it easy to misread.

## Decision

1. **Rust reads, Python judges and saves.** The runner turns each output line
   into a `ToolRecord` (`records.rs`). The control plane maps records to assets
   (`asset_mapping.py`), decides scope and writes them. The runner still has no
   rules, and Python never parses raw output.
2. **Every line is accounted for.** A line is one record or one rejected line. The
   control plane counts the lines of the stored output itself and refuses a
   report that does not add up. A rejected line makes the run `PARTIAL`.
3. **Only answers to the question.** A line about a host or origin that the job
   did not ask for is rejected.
4. **Known habits of the tools.**
   - dnsx reports the status of its last query only. A host with addresses is
     `RESOLVED` whatever the status says. A host without any is `UNRESOLVED` only
     on `NXDOMAIN` or after a complete run; otherwise it stays `CANDIDATE`.
   - httpx sees the gateway instead of the target, so its addresses and TLS
     details are ignored (ADR 016).
   - httpx guesses technologies, some only because another one implies them.
     `USES` links are therefore `INFERRED`, with confidence 0.7.
   - Passive sources list names that may be long gone. Subfinder's names stay
     `CANDIDATE`, with confidence 0.5.
5. **Silence is an answer only after a complete run.** Then an input that dnsx or
   httpx left out becomes `UNRESOLVED` or `NO_HTTP`.
6. **Scope is judged for the moment the run was allowed**, with the same policy
   functions as the gateway. Excluded and foreign names are kept as
   `OUT_OF_SCOPE`. Addresses and products are `UNKNOWN`: an address may be shared
   hosting.
7. **Target text is data.** Control characters are removed and lengths limited.
   Redirect targets lose their query and fragment, which may hold a token.
   Whatever displays these fields must escape them.
8. **A failed tool adds nothing.** Its output is stored, but no assets are saved
   from it. A run that was only cut short keeps what it saw.
9. **One transaction.** The `ToolRun`, its assets and its audit event are saved
   together. Merges run inside PostgreSQL in batches and in id order.

## Alternatives considered

- **Parse in the control plane.** Rejected: hostile bytes would be parsed next to
  the database credentials.
- **Let the runner decide scope or write assets.** Rejected: it would need the
  rules and a database connection, both of which it must not have.
- **Merge row by row.** Rejected: 1000 names took 17 seconds.

## Consequences

- A report holds at most 20 000 records; more lines are counted as rejected.
  Saving that many took 37 seconds on a development machine, so the relay waits
  up to two minutes for a report.
- Versions are kept on observations of a technology, not on the technology, so
  step 8 must read them from there.
- **Wildcard DNS was not detected** until ADR 019. If `*.example.com` resolves, every candidate
  below it looks `RESOLVED`. `WILDCARD_AMBIGUOUS` existed but nothing set it.

## Follow-up obligations

- Step 6 (done, ADR 019): start runs in order (Subfinder, dnsx, httpx) and feed each from the
  assets of the last one.
- Step 6 (done, ADR 019): probe a random name below each parent domain and
  mark matching hosts `WILDCARD_AMBIGUOUS`.
- `STALE` and `RETIRED` are not set yet. They need a rule for repeated runs.
