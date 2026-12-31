# Kairos Rust TUI — Feature Mapping

Legend: **Full** = interactive against the real Application API; **Partial** =
read-only or subset of the Python shell, explicitly noted; **Not implemented** =
not present in the Rust console.

| Requested feature | Rust TUI location | Backend endpoint(s) | Status |
|---|---|---|---|
| Dashboard | Tab `1` Dashboard | `GET /health`, `GET /readyz`, `GET /assessments` | Full: system health, readiness checks, counts, active assessments, audit-chain "not checked here" note |
| Assessments list/search/filter | Tab `2` Assessments | `GET /assessments` | Full: filter ALL/ACTIVE/PAUSED/DONE/FAILED, text search, budget bar, inspector |
| Create assessment wizard | `n` on Assessments | `POST /assessments` | Full core wizard: engagement, scope options, REAL_WORLD proof, optional auth profile, review; includes scan profile PASSIVE/ACTIVE/DEEP/WEAPONIZED, discovery roots/exclusions, lab CIDRs |
| Scope view | Tab `3` Detail → Scope & Rules | `GET /assessments/{id}` | Full read-only: origins, allowed/excluded paths, CIDR allow-list, wildcard/weaponized flags, discovery, permitted profiles, constraints, grant expiry, REAL_WORLD proof |
| Scope edit | `e` on Detail | `PUT /assessments/{id}/scope` | Full for target origins/paths, wildcard/private/CIDR; discovery fields preserved unchanged (omitted) |
| Lifecycle: start/pause/resume/cancel/revoke | `s`, `p`, `u`, `c`, `x` | `POST .../start|pause|resume|cancel|revoke` | Full; start requires typing the exact authorized hostname; cancel/revoke require confirmation (revoke requires reason) |
| Policy dry-run / testing workflow | `k` on Assessments/Detail | `POST /assessments/{id}/policy-check` | Full: origin, path, method, auth profile, risk level, purpose → decision/reasons/version/intent result (nothing executed) |
| Recon / attack surface | Tab `3` Detail → Recon | `GET /mapping`, `/assets`, `/endpoints`, `/inventory`, `/possible-cves` | Full read-only: mapping stages, assets, crawled endpoints, routes, parameters, forms, objects, possible CVEs (labelled as leads) |
| Tasks & executions | Tab `3` Detail → Tasks & Executions | `GET /assessments/{id}` | Full read-only: tasks, statuses, errors, limitations, executions, evidence counts |
| Auth profiles & preflight | Tab `3` Detail → Auth & Preflight | `GET /assessments/{id}` | Read-only: profiles (secret references only), sessions/status, preflight checks; adding profiles requires create wizard |
| Findings | Tab `4` Findings | `GET /assessments/{id}/findings` | Full: severity filter, search, detail, replay with evidence/validations/limitations/audit trail |
| Vulnerability details | Tab `4` Findings → `Enter` | `GET .../findings/{finding_id}/replay` | Full read-only replay view |
| Evidence | Tab `5` Evidence | `GET /assessments/{id}/evidence`, `GET /evidence/{id}` | Full: list + integrity verification, redacted request/response previews, hashes and object refs |
| Logs / audit history | Tab `9` Audit | `GET /audit` (paginated 500, cap 5000), `POST /audit/verify` | Full: search/filter, hash-chain verify on demand, event detail |
| Gateway activity | Tab `g` Gateway | `GET /audit` filtered client-side | Full: gateway/policy/tool-run events with decision/tool/target detail |
| Live event stream | Tab `6` Events | `GET .../events?since_seq=N`, WS `.../events` | Full: durable replay + live WS (Authorization header), seq dedupe, category filter, search, payload inspector, `L` toggle, reconnect status |
| Worker/pipeline/orchestrator status | Tab `1` Dashboard, Tab `3` Detail | `/health`, `/readyz`, detail tasks/executions | Full for exposed fields (workflow engine, egress proxy, tool runner online, active assessments, journal counts); no queue internals exposed by API |
| Proxy / HTTP history | Tab `7` Proxy | `GET /proxy/traffic`, `GET /proxy/traffic/{id}` | Full: server-side filters (decision, assessment scope, search), redacted headers, safe decoded body previews |
| Reports | Tab `8` Reports | `GET/POST /assessments/{id}/reports`, `GET .../reports/{report_id}` | Full: findings list, generate JSON/Markdown/HTML/PDF/SARIF, preview text content, artifact metadata/integrity; PDF shown as binary metadata (not rendered) |
| AI providers / model config | Tab `0` Providers | `/providers*` | Full: list/routing, add/edit (masked API key), delete confirm, test connection, discover models, set default, toggle enabled; task-model/fallback editing not implemented |
| Config / API config | `,` Settings | local config + `/health`, `/readyz` | Full read-only effective config (no secrets), ASCII toggle; editing config file happens through config file/env |
| Projects | Tab `2` Assessments | `GET /assessments` | Assessments carry `engagement_id`; grouping by engagement is shown in detail, no separate projects screen (API has no projects endpoint) |
| History / reports | Tabs `8`, `9` | reports + audit | Full as above |
| Notifications | `!` + footer toast | client-side only | Full: operation results/errors, history drawer, auto-expiring toasts |
| Help / shortcuts | `?` | none | Full: scrollable shortcut reference and safety notes |
| Splash animation | startup | none | Short ANSI-free text splash skipped by `--no-splash`/`--check`; real health state is not faked during splash |
| Command palette / mouse | — | — | Not implemented (keyboard shortcuts cover actions) |
| Update scope via TUI including discovery edit | `e` Detail | `PUT .../scope` | Partial: discovery roots/exclusions can be set in create wizard but not edited after creation |
| Auth profile management post-create | — | `POST .../auth-profiles` | Partial: only in create wizard; no post-create add/remove UI |
| HAR export | — | `GET /proxy/traffic/export.har` | Not implemented (Python TUI doesn't expose it either) |
