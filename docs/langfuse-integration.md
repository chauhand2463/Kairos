# Langfuse

When a scan ends, the runner sends one trace to Langfuse. It is made from the database
records of the scan, so it works for an AI saved in the app, an AI set in `.env`, and no AI.

```
scan                     state, number of tasks, actions, evidence and findings
+-- task                 status, risk level, error code
|   +-- <action type>    status, HTTP status, error code, amount of evidence
+-- <agent role>         proposals, rejected proposals
    +-- model-call       model, tokens, cost, outcome, prompt id and version
```

A scan that failed or was blocked is marked as an error, and one with gaps as a warning.

## Turn it on

In `.env`:

```env
LANGFUSE_ENABLED=true
LANGFUSE_PUBLIC_KEY=...     # the public key (pk-lf-...) or the project id
LANGFUSE_SECRET_KEY=...     # never commit
LANGFUSE_BASE_URL=https://cloud.langfuse.com
LANGFUSE_ENVIRONMENT=development
```

Other regions have their own address, for example `https://us.cloud.langfuse.com`. The
blueprint asks for a self-hosted Langfuse: use its address, version 3.22 or newer.
Start the runner again after a change. In production the secret key is a file, see
`deploy/README.md`.

To check it, scan the lab and open Traces in Langfuse. If nothing arrives, look for
"no Langfuse trace" in the runner's log.

## What is never sent

Target addresses, the scan's name, user names, prompts, answers, page contents and reason
texts. A new field must follow the same rule (ADR 011, point 6).

## Limits

- A scan that somebody cancels sends no trace.
- A trace that could not be delivered is logged and not sent again. The scan is not affected.
- It was tested with a stand-in for Langfuse, not yet with a real account.

The code is `services/orchestrator/src/orchestrator/tracing.py`.
