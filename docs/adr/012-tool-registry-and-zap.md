# ADR 012: Tool Registry and ZAP Integration Shape

- Status: Accepted (registry + offline adapter); live execution deferred
- Date: 2026-12-04
- Deciders: Architecture owner (tooling increment)

## Context

The platform needs third-party scanners without giving them the ability to
bypass the policy engine, the worker isolation boundary or the evidence rules.
Two questions had to be answered:

1. How is an external tool described and discovered?
2. How does OWASP ZAP fit, and which ZAP interface should be used?

The wrong answer is a generic "run this command" field. It turns a skill or a
model suggestion into arbitrary execution and defeats invariants 1, 2 and 5.

## Decision

### 1. Declarative registry, no execution

`contracts.ToolManifest` records:

- identity (`tool_id`, name, semver version, `ToolKind`)
- capabilities and a risk level capped below `STATE_CHANGING`
- an adapter key and a normalized output format
- a process-free install check: bare executable names resolved with
  `shutil.which` plus version arguments
- concurrency, timeout and default-enabled flags

The registry (`services/skill_registry/src/skill_registry/tools.py`) can list,
look up and probe availability. It **cannot execute** a tool. A manifest has no
shell-string field, no target URL, no credential and no arbitrary arguments.
`risk_level=STATE_CHANGING` is rejected at validation time; a tool that needs to
change state must go through an `ActionIntent`, not a registry default.

Actual execution, when wired, must still be an orchestrator task, pass the
policy engine, and run inside the isolated worker path. The registry only
answers "what is this tool and is it present?".

### 2. Normalized output, never a confirmed finding

`contracts.ToolIssue` is the common observation shape (tool, check id, title,
severity, confidence, URL, method, parameter, CWE, description, remediation,
evidence excerpt). Two rules are enforced by the contract:

- `confidence="CONFIRMED"` is rejected. A tool report is at most `PROBABLE`.
- A conversion without a CWE raises `UnmappedToolIssueError` rather than
  guessing a classification.

`tool_issues_to_findings` produces evidence-linked `Finding` objects with
`proof.verified=False`. Evidence references are mandatory. The Validator and a
future differential control remain the only path toward confirmation.

### 3. ZAP: Automation Framework JSON, offline parsing first

ZAP offers two practical interfaces:

| Interface | Pros | Cons |
|---|---|---|
| **Automation Framework** (`zap.yaml` plan, `-autorun`) | Declarative, reproducible, one report file, no long-lived API daemon, designed for CI | Requires a full ZAP install; plan can express jobs that are too aggressive if not reviewed |
| **Traditional CLI** (`zap-baseline.py`, `zap-full-scan.py`) | Simple wrappers, familiar | Less reproducible, script defaults vary by version, harder to constrain precisely |
| **ZAP API / daemon** | Fine-grained control | Long-lived network service, extra attack surface, lifecycle management |

**Decision:** target the **Automation Framework JSON report** as the integration
contract and start with an offline parser. `zap_manifest()` describes it as a
`WEB_SCANNER` with `execution_wired: false`. `parse_zap_report` accepts the
Automation Framework report shape and the traditional `site`/`sites`/`alerts`
shapes, normalizes alerts, and skips alerts without a positive CWE. No ZAP
process is started, and no ZAP API is exposed.

Live ZAP execution is deliberately **not implemented** in this increment. When
it is added it must:

1. run in the isolated worker path, with the target reached only through the
   egress proxy (never a direct socket from the orchestrator);
2. consume a reviewed automation plan whose jobs are bounded by the engagement
   (no active scan beyond the authorized risk ceiling, no destructive jobs);
3. write the report as evidence (hashed, stored), then parse the stored bytes
   with `parse_zap_report`;
4. keep `enabled_by_default=False` until a lab-verified run exists.

## Alternatives considered

- **Shell-command tool definitions.** Rejected: arbitrary execution, no
  contract, impossible to authorize or audit meaningfully.
- **Embed ZAP as a library in the platform process.** Rejected: huge dependency,
  target sockets inside a control-plane process, no isolation.
- **Let agents choose and run tools.** Rejected by invariant 2.
- **Trust ZAP's own "confirmed" flags.** Rejected: tool output is not evidence
  validation and must not become `CONFIRMED`.

## Consequences

**Positive**

- Tools are describable, discoverable and comparable without any execution
  path.
- ZAP output can be normalized today from a report the platform already holds.
- Tool findings are evidence-linked and cannot be auto-confirmed.

**Negative**

- No third-party scanner actually runs yet; only the built-in deterministic
  HTTP analyzer and the offline parser are active.
- A live ZAP adapter still needs a worker-side runner, an automation plan, a
  version pin and lab verification.
- Alerts without a CWE are skipped, so some ZAP output is intentionally lost
  rather than guessed.

## Follow-up obligations

- Add a worker-side ZAP runner using the Automation Framework, through the
  proxy, with a bounded plan.
- Record a lab-verified differential run before enabling ZAP by default.
- Add registry entries for any additional tool only with the same cap: no shell
  strings, no `STATE_CHANGING` default, install check by executable name.
