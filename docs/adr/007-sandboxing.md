# ADR 007: Docker Sandboxing with Hardened Workers and Scope-Aware Egress

- Status: Accepted
- Date: 2026-11-28
- Deciders: Architecture owner (Phase 0)

## Context

Workers are where the platform touches a target. They run browser automation, HTTP requests, crawling, and approved external tools, and they may process hostile content returned by the target. The blueprint requires isolated workers and a scope-aware egress proxy as the only network path. It recommends Docker for worker isolation and names gVisor or Kata for stronger isolation in shared or higher-risk deployments. It also states plainly that Docker is a practical start but is not complete isolation against malicious tools.

The build plan defines three networks: `control-net` for the API, orchestrator, and database; `worker-net` as an internal network where workers can reach only the proxy; and `lab-net` for targets, with the proxy attached. Worker containers run as non-root, with a read-only root filesystem, tmpfs scratch, dropped capabilities, a seccomp profile, CPU, memory, and process limits, no secrets in the environment, and network access only to the proxy. Credentials are fetched by reference at task start and held in memory only.

The scope-aware egress proxy re-evaluates every request and every redirect hop. It resolves through a trusted resolver, checks every resolved address against allowed and denied ranges, connects to the pinned address while preserving the original Host and SNI, and denies loopback, private ranges, link-local addresses including the metadata address, and out-of-scope destinations unless an internal engagement explicitly allow-lists them. Workers fail closed when policy or the proxy rejects an action. Phase 7 tests attempts to reach a non-proxy host, the metadata address, another assessment's files, and the root filesystem.

## Decision

Docker containers are the Phase 0 through Phase 2 worker sandbox. Each worker image is minimal, pinned by digest, and built for a single role: browser, HTTP, crawler, or external tools. Containers run as a non-root user with a read-only root filesystem, tmpfs for scratch, all Linux capabilities dropped, `no-new-privileges`, a seccomp profile, and CPU, memory, and process limits. Host mounts, the Docker socket, privileged mode, and host networking are prohibited.

Workers join `worker-net`, which is internal and has no default route. The only reachable service is the scope-aware egress proxy. The proxy alone is attached to the lab network and to any authorized external route, and it enforces per-request and per-redirect policy with DNS pinning and denied-range checks. Workers accept only policy-approved `ActionIntent` objects and cannot construct an unapproved request. Credentials are fetched by reference at task start, used in memory, and never written to images, environment variables, command lines, or logs.

Worker state is ephemeral. A task gets a fresh container or a reset scratch state, and session material is isolated per authentication profile. Images are scanned and signed before release, and the deployment verifies signatures. The Docker daemon is treated as a high-value control-plane component and is never exposed to workers or the target network.

Docker shares the host kernel. It is not a complete isolation boundary against malicious code, and this ADR does not claim otherwise. gVisor or Kata Containers are the planned stronger isolation options when workers process higher-risk content or when the platform serves multiple tenants. That evaluation belongs to Phase 7 and requires its own decision and tests. Until then, the combination of hardened containers, a minimal image, a single network choke point, and fail-closed policy is the accepted residual risk.

## Alternatives considered

- **Bare-metal workers.** Running workers directly on a host offers the best performance and simplest debugging. It provides no containment, exposes the host and its credentials to target-influenced code, and makes network scope enforcement dependent on host firewall rules. This is unacceptable for a platform that processes hostile responses.
- **Firecracker microVMs.** Firecracker provides strong isolation with a small device surface and fast startup. It requires a VM supervisor, image and kernel management, and a more complex operational model. It is a credible later option for high-assurance or multi-tenant deployments, but it is disproportionate for Phase 0 through Phase 2.
- **Kubernetes.** Kubernetes provides scheduling, scaling, network policies, and a mature ecosystem. It still relies on a shared kernel unless paired with gVisor or Kata, and it adds a control plane, admission policies, and a large attack surface. A single-host compose environment is sufficient until multi-node operation is a real requirement.
- **Rootless Podman.** Rootless Podman reduces daemon privilege and offers a Docker-compatible workflow. It does not remove the shared-kernel limitation, and it introduces tooling differences across developer machines. It is a reasonable fallback if Docker daemon exposure becomes a problem, but it is not the primary decision.

## Consequences

**Positive**

- Workers are contained by default, with a narrow network path and explicit resource limits.
- The egress proxy provides a single enforcement point for scope, redirects, DNS rebinding, and denied ranges.
- Ephemeral containers and per-profile sessions reduce cross-assessment contamination.
- Images are reproducible, scannable, and signable, which supports supply-chain controls.
- Fail-closed behavior is real because workers have no route around the proxy.

**Negative**

- Docker shares the host kernel, so a kernel or runtime escape remains a residual risk.
- Browser workers need more memory and writable scratch than simple HTTP workers, which complicates limits.
- Seccomp and capability restrictions can break tools and require per-image tuning.
- The proxy is a critical path and a single point of failure; its availability and correctness directly affect every assessment.
- The Docker daemon is a high-value target and must be isolated from workers and the target network.
- Image build, scanning, signing, and rotation add operational work.

**Follow-up obligations**

- Phase 2: build the worker images and proxy; enforce the three-network topology; implement per-request and per-redirect policy checks with DNS pinning and range denial; add isolation tests for non-proxy hosts, the metadata address, cross-assessment files, and root filesystem writes.
- Phase 2 onward: keep credentials out of images, environment variables, command lines, and logs; fetch them by reference only; reset worker state between tasks.
- Phase 7: evaluate gVisor or Kata for stronger isolation; add chaos tests, image signing and SBOM checks, seccomp tuning, and key rotation; document the threat model per trust zone.
- Any relaxation of these controls, such as a host mount, an added capability, a broader network, or a privileged container, requires a security review, a feature flag defaulting to off, and a new ADR.
