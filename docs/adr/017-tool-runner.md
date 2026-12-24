# ADR 017: Tool Runner for Reconnaissance Tools

- Status: Accepted (runner and queue; nothing starts a tool run until step 6)
- Date: 2026-12-21
- Deciders: Architecture owner (ASM increment, step 4)

## Context

ADR 016 gives every tool run its own grant and asks step 4 to run the tools with
no route except the gateway. Something has to start those containers. The usual
way is a service that holds the Docker socket, but the socket is root on the
host, and ADR 007 forbids it for workers.

## Decision

1. **One container life per run.** `workers/tool-runner` (Rust) takes one job,
   runs one tool, reports and exits. Docker's restart policy starts it again
   with an empty scratch folder and no left-over process. Nothing needs the
   Docker socket. The runner refuses to start when its scratch folder is not
   empty. More runs at once means more replicas.
2. **The gateway is the only route.** The runner is only on `tool-net`, which is
   internal and has no address on the Docker host. It cannot reach the API
   either: the gateway relays its two calls (claim a job, report a result) and
   nothing else. The API requires the gateway's and the runner's credential.
3. **A session belongs to one address.** ADR 016 asked for one network per run,
   because a DNS port is all that identifies a DNS client. Docker networks cannot
   be created without the socket, so the gateway instead accepts a session's
   traffic only from the address that opened it. A closed session cannot be
   opened again: a tool holds its own grant and could otherwise reset the
   counters that show what it was denied.
4. **Landlock inside the container.** Tool and runner share a user, so the tool
   could read the runner's credential from `/proc`. The runner starts each tool
   through itself: it applies Landlock and then becomes the tool. The tool can
   read system folders, write only to scratch, execute nothing from there,
   connect only to the gateway's ports and signal nobody outside. A kernel
   without Landlock stops the runner before it claims a job.
5. **No command lines in contracts.** A job holds a tool id, inputs and limits.
   The arguments are fixed in the runner's `tools.rs`. Inputs go to the tool
   through a file, and the grant through a configuration file.
6. **Pinned tools.** Subfinder 2.17.0, dnsx 1.2.2 and httpx 1.13.1, by image
   digest. The digests are in the Dockerfile, in `tools.json` and in
   `policy_engine.gateway`, and a unit test compares them. Katana 1.9.0 was added
   later (ADR 020).
7. **The runner reports, the control plane judges.** `ToolRunService` turns a
   report into one append-only `ToolRun`. `SUCCEEDED` needs exit code 0, valid
   records, output within its limit and a gateway report with `complete: true`.
   Anything less is `PARTIAL`, `FAILED`, `TIMED_OUT`, `CANCELLED` or `BLOCKED`,
   with a limitation. A runner that disappears leaves a `FAILED` run once its
   deadline passes.
8. **No denial is excused.** ADR 016 asked which denials are expected. None is:
   the arguments avoid the known ones (httpx does not try a second scheme), so a
   denial always means that something was not covered. ADR 020 makes one exception
   for crawls: redirects that lead out of scope.

## Alternatives considered

- **A service with the Docker socket.** Rejected: control of the host.
- **A long-lived runner with a cleanup step.** Rejected: cleanup can miss a file
  or a process; a new container cannot.
- **A second user or a user namespace for the tool.** Rejected: both need a
  capability or a wider seccomp profile, which ADR 007 allows only by exception.
- **Runner attached to the API's network.** Rejected: the tool shares the
  runner's network, so it would reach the API too.

## Consequences

- Docker waits longer after each run shorter than ten seconds, up to a minute.
  Many short runs in a row are slow; add replicas.
- Linux only. TCP rules need Linux 6.7 and signal rules 6.12. On an older kernel
  the container's network and process limits still apply.
- Subfinder asks only crt.sh and HackerTarget. The other reviewed sources need an
  API key, or use plain HTTP, which policy refuses.
- Engagements limited to less than one request per second cannot run tools.
- Cancelling an assessment makes the gateway deny everything at once, but the
  tool process ends only by itself or at its time limit.
- The output limit is 8 MB per run and an input list holds up to 1000 values.

## Follow-up obligations

- Step 5 (done, ADR 018): parse each tool's output before the `ToolRun` is
  recorded.
- Step 6 (done, ADR 019) must treat a run without a `ToolRun` as unfinished, and must show runs
  that wait because no runner is up.
- Before production: add both services to `docker-compose.prod.yml` with secret
  files, and build and publish the runner image in CI.
