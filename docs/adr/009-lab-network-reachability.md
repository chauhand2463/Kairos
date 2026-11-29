# ADR 009: Internal-Only Lab Network Reachability via Scope-Aware Egress Proxy

- Status: Accepted
- Date: 2026-11-29
- Deciders: Architecture owner (Phase 1 kickoff)

## Context

During Phase 0 verification (documented in `STATUS.md` §7.1), `docker-compose.dev.yml` declared host port mappings (`8080:8000`, `8081:8000`, `3000:3000`, `8888:80`, `8025:8025`) on benchmark lab containers while attaching those containers exclusively to `lab-net` (`internal: true`). Because Docker does not install host DNAT or port-forwarding rules for containers attached only to an `internal: true` network, host requests such as `curl http://127.0.0.1:8080/api/health` failed with connection refused even while every container was healthy internally.

At the same time, `labs/*/ground_truth.yaml`, `labs/aegis-shop/README.md`, and `labs/reset.{ps1,sh}` listed `http://localhost:*` base URLs, creating a direct contradiction with ADR 007 and Invariant 5 (workers are network-isolated; labs have no route out). Per `CLAUDE.md`, this conflict cannot be silently resolved one way or the other.

Two options were evaluated:

1. **Keep labs strictly internal-only** on `lab-net` (`internal: true`) with zero host port publishing and zero internet egress, address targets by their canonical `lab-net` service names (`http://aegis-shop:8000`, `http://aegis-shop-fixed:8000`, `http://juice-shop:3000`, `http://crapi-web:80`), and route all worker traffic through a dual-homed scope-aware `egress-proxy` container.
2. **Publish lab ports to the host** by attaching lab containers to a non-internal bridge network alongside `lab-net`, giving lab targets an outbound default route and weakening Invariant 5.

## Decision

Adopt **Option 1**:

1. All benchmark lab containers (`juice-shop`, `crapi-*`, `mailhog`, `aegis-shop`, `aegis-shop-fixed`) remain attached exclusively to `lab-net` (`internal: true`). Misleading host `ports:` entries on `lab-net`-only services are removed from `docker-compose.dev.yml`.
2. `worker-net` (`internal: true`, per ADR 007) is added to `docker-compose.dev.yml`.
3. A scope-aware `egress-proxy` service (`workers.egress_proxy`) runs on `control-net` (bound only to `127.0.0.1:8118` for local developer API/worker control), `worker-net`, and `lab-net`. It is the sole network bridge into `lab-net`.
4. `egress-proxy` fails closed: every request and every redirect hop is checked against active, unexpired `EngagementRules` via `policy_engine`, resolves target hostnames inside `lab-net`, verifies resolved IPs against `allowed_private_cidrs`, and connects to the pinned IP preserving the original `Host` header.
5. All `labs/*/ground_truth.yaml`, `labs/aegis-shop/README.md`, and `labs/reset.{ps1,sh}` references use the canonical `lab-net` service URLs (`http://aegis-shop:8000`, `http://aegis-shop-fixed:8000`, `http://juice-shop:3000`, `http://crapi-web:80`, `http://mailhog:8025`) with explicit `allowed_private_cidrs` in lab engagement configs.

## Alternatives considered

- **Option 2 (dual-home labs onto a host-bridged network).** Rejected because giving intentionally vulnerable containers a non-internal bridge network grants them an outbound network path and exposes vulnerable lab services on host ports, weakening Invariant 5 and contradicting ADR 007.
- **Per-container `docker exec` probes without a proxy.** Rejected because platform workers must execute over standard HTTP through a policy-enforcing egress proxy rather than shell commands into Docker containers.

## Consequences

**Positive**

- Preserves Invariant 5 and ADR 007: lab targets have zero outbound internet route and zero host-exposed vulnerable ports.
- Eliminates the compose/documentation contradiction: `docker-compose.dev.yml`, `ground_truth.yaml`, READMEs, and reset scripts agree on canonical `lab-net` URLs.
- Forces real end-to-end validation of the scope-aware egress proxy starting in Phase 1 rather than deferring enforcement until later.

**Negative**

- Manual browser inspection of lab UIs from the host requires routing through the authorized proxy or an explicit temporary developer tunnel rather than hitting `localhost:8080` directly.
- Lab engagement rules must explicitly enable `allow_private_ranges: true` with Docker's `lab-net` subnet in `allowed_private_cidrs` (while still denying `127.0.0.0/8` and `169.254.0.0/16`).
