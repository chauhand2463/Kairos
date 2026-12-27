# ADR 011: Model-Provider Egress Is a Designated, Metered Exception

- Status: Accepted
- Date: 2026-12-04
- Deciders: Architecture owner (model gateway increment)
- Extended by: ADR 021 (an operator command may download CVE lists)

## Context

Invariant 5 says workers are network-isolated and the scope-aware egress proxy
is their only path anywhere. Invariant 2 says agents propose and never execute.
Neither invariant says the platform may not call a model provider: the model
gateway is a control-plane service that turns a `ModelRequest` into a
`ModelResponse`, and it must reach the provider over HTTPS.

The risk is that "call an LLM" becomes an unbounded egress path that can also
reach a target. That would bypass the proxy, the policy engine and the scope
checks. The implementation must therefore make the exception explicit, small
and structurally enforced.

`services/model_gateway` uses `httpx` to call a configured OpenAI-compatible
endpoint (including GLM/Zhipu). It does not receive target URLs, it is not
called by workers, and it is not reachable from lab networks.

## Decision

1. **One designated egress service.** Only `services/model_gateway` may contact
   an external model provider. `workers` remains the only package allowed to
   contact assessment targets, and it does so only through the egress proxy.
2. **The destination is configuration, never data.** The provider base URL
   comes from `KAIROS_MODEL_*` settings. No `ModelRequest`, agent output, prompt
   or tool result can supply or override a destination URL.
3. **Credentials are secret references.** API keys are read from
   `secret://...` references via the `SecretStore`. They are never logged,
   stored in a contract, embedded in a prompt or returned in an error.
4. **No target content shortcuts.** The gateway does not perform discovery,
   probing or validation. It only summarizes context that the caller already
   holds as evidence references. A model response can propose a hypothesis; it
   cannot confirm a finding.
   Changed 2026-12-27: after a scan the model gets a summary made by
   `orchestrator.ai_context`: page paths, field names, login roles and weakness
   classes (CWE). Site addresses, query values, page contents, login names and
   passwords are left out, and path parts that look like ids, codes or people's
   names are replaced. The summary is stored under `model-context/` before it is
   sent, and the gateway can read nothing else. Text from the site is marked as
   untrusted. An idea about a page, field or evidence file that is not in the
   summary is dropped, and a model's idea stays `SUSPECTED`.
5. **Bounded failure.** Retries, timeouts, fallback and capability filtering are
   deterministic configuration. A failed or unavailable provider produces an
   explicit `ModelOutcome` failure, never a fabricated success.
6. **Tracing and usage metering are metadata.** Langfuse receives prompt
   identifiers, versions, token counts, latency, cost and outcome metadata. Raw
   secrets and unredacted credentials are not sent. The gateway also keeps an
   in-process `UsageLedger` for cost accounting; it is **not** persisted to the
   database in this increment. Tracing failure does not change a model response
   or a finding.
   Changed 2026-12-27: the runner sends the traces, not the gateway, whose version
   also sent the prompt and the answer. It sends one trace per finished scan, made of
   database records: ids, states, counts, models and times. Target addresses, user
   names, prompts, answers and reason texts are never sent. The address is
   `LANGFUSE_BASE_URL`, never data from a scan.
7. **Structural guard.** `import-linter` forbids `httpx` in packages that have
   no business making outbound calls (contracts, policy, evidence, agents,
   skills, database, verification, correlation, reporting). The allowed
   clients are `workers`, `api`, `orchestrator`, `tui` and `model_gateway`,
   each for a documented control-plane or client reason.

## Alternatives considered

- **Route model calls through the egress proxy.** Rejected for this increment:
  the proxy's contract is scope-aware target traffic. Model providers are not
  assessment targets and must not be added to an engagement's scope. Reusing
  the proxy would blur two different authorization models.
- **Let agents call providers directly.** Rejected: it violates "agents propose,
  never execute", scatters secrets across processes and removes the single
  place where routing, cost and tracing are enforced.
- **Allow any service to use `httpx`.** Rejected: it makes accidental egress
  invisible. The current import rule and this ADR keep the exception named.

## Consequences

**Positive**

- The only external egress outside `workers` is named, has no target-scope
  capability, and meters its own usage.
- Provider routing, fallback, retries, cost and tracing are centralized.
- Agents remain structurally unable to execute or reach the network.

**Negative**

- The model gateway needs its own network path and its own secret handling.
- A misconfigured provider URL is an operator error with a clear blast radius:
  it can send prompts and metadata to the wrong provider, but it still cannot
  reach an assessment target.
- Prompt redaction and provider data-retention policy remain operational
  obligations, not something this repository can prove.

## Follow-up obligations

- Add a deny-by-default provider allow-list if multi-provider routing expands.
- Record a data-processing note for each provider (retention, training opt-out).
- Keep `httpx` out of every package listed in the import contract.
- Verify in review that no model request carries a literal credential or a
  target URL that the caller did not already have in scope.
