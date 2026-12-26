# ADR 022: Target Proof, Single Send, and Who Holds Which Key

- Status: Accepted
- Date: 2026-12-25
- Deciders: Architecture owner

## Context

A review of the platform found places where its own rules were weaker than promised:

- a `LAB` assessment could name a public website, and a `REAL_WORLD` one accepted "x"
  as proof of permission;
- a form whose answer was lost could be submitted a second time;
- the live event stream carried the operator token in its URL, where servers log it;
- anyone could call `/health` and `/readyz`, and each call re-read the whole audit log;
- in production the vault key lay next to the vault, and the worker, which handles the
  answers of targets, held the key that signs permission to reach them.

## Decision

1. **`LAB` reaches the lab only.** Public addresses are refused, and private ones must
   lie in `KAIROS_LAB_NETWORKS`. That is a setting of the server, so a request cannot
   widen it. It is checked at creation, scope change and start, and the egress proxy
   refuses a public address again after resolving the name.
2. **`REAL_WORLD` needs a checkable proof:** a link, or the reference of a document.
   This only stops empty answers. No program can tell whether a permission is genuine,
   so the TUI shows the proof before the start, and the audit log keeps it.
3. **A state-changing action is sent at most once.** The egress proxy claims it in
   PostgreSQL before sending. If the answer is lost, the result is
   `VALIDATION_INCONCLUSIVE` and the assessment ends as `COMPLETED_WITH_LIMITATIONS`.
   An action that certainly never left, because no connection was made, is a
   `NETWORK_FAILURE`; it is not repeated either.
4. **Every caller waits longer than the one it calls:** target 15 s, proxy 30 s, worker
   40 s, claim on the task 45 s. The 15 s cover the whole answer, so a slow target
   cannot stretch them.
5. **The token travels in a header only.** The API refuses it in a URL.
6. **Only `/healthz` is public.** `/health` and `/readyz` need the token and use cheap
   reads. The audit log is checked by `POST /audit/verify`; `/health` answers "not
   checked" instead of guessing. The post-deploy check and the monitor call it.
7. **Stored previews carry their content's hash in their name,** like the request and
   the response. Stored files are never overwritten, so a second, different answer
   used to make the worker fail.
8. **Keys go only where they are used.** The runner signs tokens and the egress proxy
   checks them. The production vault key is a Docker secret of the API and the worker.
   A vault without its key is an error; a new key is made only for a new vault.

## Consequences

- Breaking for clients: `?token=` on the event stream and unauthenticated `/health` and
  `/readyz` stop working.
- Existing production installs must copy the vault key first (`deploy/README.md`).
- Stored `LAB` assessments with a public target, or outside the lab network, no longer
  start. Their scope can be corrected, and they stay readable.
- Unfinished form actions from before the upgrade count as sent.
- "At most once" can also mean "not at all": if the proxy stops between the claim and
  the sending, the form is never sent and reported as inconclusive.
- The development compose file still keeps the vault key on the vault's volume. It holds
  lab accounts only.

## Alternatives considered

- **Retry with an idempotency key.** Rejected: a black-box target does not know it.
- **A signed one-time ticket for the event stream.** Rejected: the TUI can send headers,
  so a second kind of token would only add code.
- **Verify the audit log in the background and show the last result.** Possible later,
  when the log is too long to be read on request.
