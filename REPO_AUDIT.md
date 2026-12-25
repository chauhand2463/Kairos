What this repo does: Kairos checks a web app for security holes from the outside, the way a tester would. It checks every request against written rules before sending it. It saves each request and response as evidence with a hash. It only marks a finding as "probable" unless a second control test proves it.

Load I assumed: one operator at a time, on a local machine or one production host. The production compose file runs one runner, one worker and one egress proxy. A few assessments run at once. Each assessment is capped at 8 discovery targets and 8 observed targets for passive GET requests, plus a total request budget (default 10,000). The repo has no money flows and no user accounts. Access is one shared API token.

Test status I checked: unit tests 851 passed, 1 skipped (PDF rendering needs native libraries). API, mapping and credential integration tests 28 of 28 passed against PostgreSQL. The tool-gateway integration tests skip without a gateway binary. I did not rerun the full database suite after the last planner change. Ruff with the bug and security rules (F, B, S) is clean except three `assert` statements in model_gateway.

## Must fix

**1. Evidence preview can show a different response than the one hashed — workers/src/workers/control.py:251, 280-285**
- **What this is:** When the worker runs an action, it saves the full response and a redacted copy for reports. The evidence id comes from the action id only. The redacted copy is saved under a fixed name per action.
- **Problem:** Run the same action twice (for example after a lease expires) and the second run overwrites `raw/<assessment>/<action>/redacted.txt`. The first evidence record keeps its old hash. Its preview now shows the second response. The runner then skips the new evidence record (orchestrator/src/orchestrator/runner.py:813), so nothing warns about it.
- **Fix:** Name the redacted copy by the response hash, the same way the raw files are named (control.py:245-248). Keep the reference on the evidence record.
- **If we skip it:** Reports can show a preview that does not match its hash. That breaks "every finding is replayable".

**2. A POST probe can reach the target twice — services/orchestrator/src/orchestrator/runner.py:770-843 and 105-117**
- **What this is:** The execute step claims the task (sets it to RUNNING with a lease), calls the worker, then saves the result in a second transaction. Only the worker call is covered by the error handler that releases the claim (lines 794-801). The save (lines 803-843) is not.
- **Problem:** If the save fails after the worker already sent the request, the task stays RUNNING. When the lease expires (timeout plus 30 seconds), the same action is sent again. For GET requests that is harmless. A POST canary is state-changing now. It only runs under WEAPONIZED with state modification on, but when it does, the target gets the form submitted twice. The blueprint says never repeat state-changing work.
- **Fix:** Before sending, check the proxy traffic log for this action id. The proxy stores each exchange with its action id. If the exchange exists, use it instead of sending again.
- **If we skip it:** A database hiccup can submit a form twice on a real target.

**3. The API token may be written to the log through the WebSocket URL — services/api/src/api/auth.py:31-32; services/api/src/api/routers/events.py:44; services/api/src/api/cli.py:64-68**
- **What this is:** WebSocket clients send the API token in the URL (`?token=`). The server runs uvicorn with `log_level="info"`.
- **Problem:** uvicorn's access log usually prints the request path with its query string. If it does here, the full API token is written to the log each time a client connects. Anyone who can read the log gets full API control. I have not confirmed this on the installed uvicorn version. Check it first: start the API, connect the TUI, and look at the log.
- **Fix:** Send the token in a header instead. The TUI is Python, so it can set `Authorization` on the WebSocket handshake. Then remove `token_from_query` (auth.py:31-32).
- **If we skip it:** Anyone who reads the log, or any log shipper, gets the token.

## Should fix

**4. Public health routes call the worker and skip the rate limiter — services/api/src/api/routers/health.py:30-31, 52-53, 87-88, 103-111; services/api/src/api/middleware.py:25-26, 246**
- **What this is:** `/health`, `/healthz` and `/readyz` need no token. `/health` and `/readyz` each call the worker's health URL (1-second timeout). The middleware exempts these paths from the rate limiter.
- **Problem:** Anyone who can reach port 8000 can call `/health` in a loop, and every call makes an outbound request to the worker. `/health` also tells anyone the version and the workflow engine name.
- **Fix:** Remove the worker call from `/health` and keep it in `/readyz`. Stop exempting `/health` from the rate limiter.
- **If we skip it:** A small denial-of-service path against the worker, and a version leak. Low impact on loopback, higher on a shared host.

**5. Dead evidence module holds the digest check I added. The live path has no such check — services/evidence/src/evidence/capture.py:21-77**
- **What this is:** `capture_http_evidence` is imported by one test only. The live path is `workers/src/workers/control.py:190-288`, which writes its own evidence.
- **Problem:** The digest check I added earlier is in code that never runs in production. The live path does not check what the object store returned. The practical risk is low, because the local store verifies its own writes. But two copies of the same evidence logic will keep drifting apart (see finding 1).
- **Fix:** Delete `capture.py` and the capture test I added in `tests/unit/test_evidence_hashing.py`. If you want the check, add it in `control.py` after the two `put` calls.
- **If we skip it:** Readers believe a check exists that does not run.

**6. The vault key is stored next to the encrypted vault by default — services/policy_engine/src/policy_engine/secrets.py:32-49; services/api/src/api/settings.py:65-66**
- **What this is:** The encryption key is written to `.kairos/secrets.key`, next to `.kairos/secrets.bin`, which is the encrypted vault. The `os.chmod(..., 0o600)` call does nothing on Windows.
- **Problem:** Anyone who copies the `.kairos` folder gets both the lock and the key. The encryption then protects nothing. The blueprint asks for an encrypted vault with its key kept apart.
- **Fix:** In production, set `KAIROS_VAULT_KEY_PATH` to a path outside the data folder, using a secret mount like the other secrets in the compose file. This is a deployment change, not a code change.
- **If we skip it:** Any copy or backup of `.kairos` leaks every stored secret.

**7. The runner has two copies of "create the intent tasks", and they already differ — services/orchestrator/src/orchestrator/runner.py:447-489 and 663-689**
- **What this is:** `_ensure_intent_tasks` and the loop inside `_prepare_execution` both create the task, record the intent, and write status events.
- **Problem:** `_ensure_intent_tasks` also writes `OBSERVED_TARGET_DISCOVERED`. The inline copy does not. So the same task creation writes different events depending on which path ran. The UI replays different histories for the same kind of task.
- **Fix:** Make `_prepare_execution` call `_ensure_intent_tasks`. Decide once whether the observed-target event applies to every task. This removes about 23 lines.
- **If we skip it:** The two paths drift apart again with the next change.

## Nice to have

**8. The dev database password is the fallback in code — services/api/src/api/settings.py:73-76**
- **What this is:** If `AIHACKER_DATABASE_URL` is not set, the API connects with the dev password `aihacker_dev_only`.
- **Problem:** Production compose sets the URL, so this is not hit today. A badly deployed host would quietly use the dev password.
- **Fix:** Make the URL required outside dev. Raise an error if it is missing. About three lines.
- **If we skip it:** Low risk while the production config is correct.

**9. The egress token scope ignores the port — workers/src/workers/egress_proxy.py:874-888**
- **What this is:** `_scope_matches_origin` accepts a request when scheme and host match. The port may differ.
- **Problem:** A worker token for `https://shop:443` also passes for `https://shop:8443`. The main policy still checks the exact origin (`origin_violations` in policy_engine/validators.py), so the impact is small. But this second check is weaker than its docstring says.
- **Fix:** Compare the full origin, including the port.
- **If we skip it:** A defense-in-depth gap. I found no exploit.

**10. Two unused dev dependencies — pyproject.toml:46-47**
- **What this is:** `pg8000` and `httpx2` are listed as dev dependencies.
- **Problem:** No code, test, config or script imports them. A grep of the whole tree, including the lock file, finds only the two declarations. They add install size and audit surface.
- **Fix:** Delete both lines and run `uv lock`.
- **If we skip it:** Nothing breaks. You carry extra supply-chain surface.

**11. Three orphan fixtures in the repo root — test_assessment.json, test_assessment2.json, test_assessment3.json**
- **What this is:** Tracked JSON files with an expiry date of 2026-12-18, which has already passed.
- **Problem:** No code, test, script or doc reads them. They look like config and hold expired data.
- **Fix:** Delete all three.
- **If we skip it:** Confusion only.

**12. Two empty packages in the workspace — services/agent_scheduler, services/knowledge_ingestion**
- **What this is:** Each has a one-line `__init__.py` and its own pyproject. They appear in the root dependency list and in the import-linter rules.
- **Problem:** They add workspace members that do nothing. Their import rules guard nothing yet.
- **Fix:** Keep them if these phases start soon, as the docs say. Otherwise remove them from the workspace and the dependency list. This is a decision, not a bug.
- **If we skip it:** A small build cost.

**13. The runner re-reads every stored response at every step — services/orchestrator/src/orchestrator/runner.py:324-358, 730, 833**
- **What this is:** Each execute step calls `_build_intents` twice. Each call re-reads and re-hashes every stored response for the assessment.
- **Problem:** The cost grows with evidence times steps. With the current caps (8 plus 8 targets, and capped probes) it is small. This is a suggestion, not a problem today.
- **Fix:** Record observed targets once, when the evidence is stored. Do not add this now.
- **If we skip it:** Fine at the current caps. It gets slower only if the caps rise.

Verdict: The design is careful at the trust boundaries. Scope is checked before each connection, the worker connection is pinned to the approved address, stored traffic is redacted, and the worker uses a separate token. It is fine for lab work and single-operator use. Fix findings 1, 2 and 3 before anyone uses it on a real client system.

Lean: -150 lines, -2 dependencies possible.
(Line counts are estimates: `capture.py` 77 lines, its dead test about 33, the duplicate runner block about 23, the root fixtures about 15.)

Not checked:
- `apps/tui` (only the imports and the test names; I did not read the screens).
- `workers/tool-gateway` and `workers/tool-runner` (Rust code; I only saw that CI runs clippy and cargo audit).
- `labs/` (only the Dockerfile and requirements names).
- `skills/`, `agents/`, `infrastructure/database` migrations, `scripts/`, `deploy/`, `docs/` (names only).
- `services/reporting`, `services/skill_registry`, `services/cve_intelligence` (not read in full).
- The three `assert` statements in `services/model_gateway` (`providers.py:222`, `registry.py:553`, `registry.py:926`). I did not check what they guard. If they check input, `python -O` removes them.
- `.github/workflows/monitor.yml`, `post-deploy-verify.yml`, `.gitleaks.toml`, `docker-compose.dev.yml` (only grep).
- The full test suite quality. I ran it; I did not review the tests.
- No performance measurement and no running stack. Scale findings come from reading the code.
