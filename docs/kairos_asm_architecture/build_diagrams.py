from pathlib import Path

from graphviz import Digraph

ROOT = Path("/mnt/data/kairos_asm_architecture")
ASSETS = ROOT / "assets"
SRC = ROOT / "diagrams_src"
ASSETS.mkdir(exist_ok=True)
SRC.mkdir(exist_ok=True)

# Shared visual system: light canvas, restrained color, high contrast.
C = {
    "navy": "#14263D",
    "blue": "#DCEBFA",
    "blue2": "#2F6B9A",
    "teal": "#DDF3EE",
    "teal2": "#24796B",
    "purple": "#EEE5FA",
    "purple2": "#7450A5",
    "amber": "#FFF0D4",
    "amber2": "#9A6500",
    "red": "#FBE2E2",
    "red2": "#A83A3A",
    "gray": "#EEF1F5",
    "gray2": "#526171",
    "green": "#E3F2DC",
    "green2": "#4E7A3D",
    "white": "#FFFFFF",
    "line": "#8090A0",
}


def base(name, direction="TB"):
    g = Digraph(name, format="svg")
    g.attr(
        rankdir=direction,
        bgcolor="white",
        pad="0.25",
        nodesep="0.32",
        ranksep="0.52",
        splines="polyline",
        fontname="Inter,Arial",
        label=name,
        labelloc="t",
        fontsize="20",
        fontcolor=C["navy"],
    )
    g.attr(
        "node",
        shape="box",
        style="rounded,filled",
        fontname="Inter,Arial",
        fontsize="10",
        margin="0.14,0.09",
        color="#A8B4C2",
        fontcolor=C["navy"],
        penwidth="1.1",
    )
    g.attr(
        "edge",
        color=C["line"],
        penwidth="1.1",
        arrowsize="0.7",
        fontname="Inter,Arial",
        fontsize="8",
        fontcolor=C["gray2"],
    )
    return g


def cluster(g, name, label, color):
    c = Digraph(name)
    c.attr(
        label=label,
        style="rounded,filled",
        color=color,
        fillcolor="#FAFBFD",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        penwidth="1.2",
        margin="12",
    )
    return c


def add(g, id, label, fill, border=None, shape="box"):
    g.node(id, label, fillcolor=fill, color=border or "#A8B4C2", shape=shape)


def render(g, filename):
    src = SRC / f"{filename}.dot"
    src.write_text(g.source, encoding="utf-8")
    out = ASSETS / filename
    g.format = "svg"
    g.render(filename=str(out), cleanup=True)
    # Also export PNG for previewers that do not render SVG.
    g.format = "png"
    g.render(filename=str(out), cleanup=True)


# 1. High-level architecture
G = base("Kairos ASM — reference architecture", "TB")
with G.subgraph(name="cluster_control") as c:
    c.attr(
        label="CONTROL PLANE  •  policy, orchestration, lifecycle",
        style="rounded,filled",
        color=C["blue2"],
        fillcolor="#F7FAFE",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy",] if False else C["navy"],
        penwidth="1.2",
        margin="12",
    )
    add(c, "ui", "Researcher UI / CLI / API", C["blue"])
    add(c, "project", "Project + engagement settings", C["blue"])
    add(
        c,
        "scope",
        "Scope & rules-of-engagement engine\nallowlists • exclusions • rate limits",
        C["amber"],
        C["amber2"],
    )
    add(c, "orch", "Rust/Tokio orchestrator\nscan DAG • budgets • retries", C["blue"])
    add(c, "approval", "Human approval gate\nactive / intrusive actions", C["amber"], C["amber2"])
    c.edges([("ui", "project"), ("project", "scope"), ("scope", "orch")])
with G.subgraph(name="cluster_discovery") as c:
    c.attr(
        label="DISCOVERY PLANE  •  passive first, active only by policy",
        style="rounded,filled",
        color=C["teal2"],
        fillcolor="#F7FCFA",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        penwidth="1.2",
        margin="12",
    )
    add(c, "passive", "Passive sources\nCT logs • public DNS • approved APIs", C["teal"])
    add(c, "dns", "DNS & hostname mapping\nA / AAAA / CNAME / MX / NS / TXT", C["teal"])
    add(c, "infra", "Infrastructure mapping\nIP • ASN • CDN • cloud hints", C["teal"])
    add(c, "web", "HTTP / TLS fingerprinting\norigins • status • headers • tech", C["teal"])
    add(c, "crawl", "Web crawling & endpoint inventory\npaths • forms • parameters • JS", C["teal"])
    add(c, "service", "Approved port / service discovery", C["amber"], C["amber2"])
    c.edges(
        [
            ("passive", "dns"),
            ("dns", "infra"),
            ("dns", "web"),
            ("web", "crawl"),
            ("infra", "service"),
        ]
    )
with G.subgraph(name="cluster_execution") as c:
    c.attr(
        label="EXECUTION PLANE  •  isolated workers",
        style="rounded,filled",
        color=C["purple2"],
        fillcolor="#FBF9FE",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        penwidth="1.2",
        margin="12",
    )
    add(c, "queue", "Durable job queue / task state", C["purple"])
    add(
        c,
        "workers",
        "Ephemeral scanner workers\nnon-root • resource limits • no host mounts",
        C["purple"],
    )
    add(c, "adapters", "Tool adapters\nJSON / JSONL normalization", C["purple"])
    add(
        c,
        "egress",
        "Egress proxy + scope re-check\nDNS / redirect / IP enforcement",
        C["red"],
        C["red2"],
    )
    c.edges([("queue", "workers"), ("workers", "adapters"), ("adapters", "egress")])
with G.subgraph(name="cluster_intel") as c:
    c.attr(
        label="INTELLIGENCE PLANE  •  correlate, explain, prioritize",
        style="rounded,filled",
        color=C["green2"],
        fillcolor="#F9FCF7",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        penwidth="1.2",
        margin="12",
    )
    add(c, "normalize", "Canonicalization + deduplication", C["green"])
    add(c, "correlate", "Relationship correlation\nprovenance + confidence", C["green"])
    add(c, "graph", "Attack surface graph projection", C["green"])
    add(c, "change", "Temporal change detection", C["green"])
    add(c, "priority", "Coverage + asset prioritization", C["green"])
    c.edges(
        [
            ("normalize", "correlate"),
            ("correlate", "graph"),
            ("graph", "change"),
            ("graph", "priority"),
        ]
    )
with G.subgraph(name="cluster_data") as c:
    c.attr(
        label="DATA PLANE  •  canonical records + graph + immutable evidence",
        style="rounded,filled",
        color=C["gray2"],
        fillcolor="#FAFBFC",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        penwidth="1.2",
        margin="12",
    )
    add(c, "pg", "PostgreSQL\nprojects • scope • jobs • observations", C["gray"])
    add(c, "neo", "Neo4j\nasset relationships • graph traversal", C["gray"])
    add(c, "obj", "Evidence store\nraw outputs • manifests • hashes", C["gray"])
    add(c, "redis", "Redis Streams / queue cache\noptional MVP accelerator", C["gray"])
G.edge("orch", "passive", label="creates scoped tasks")
G.edge("orch", "queue")
G.edge("approval", "service", label="required for active profile")
for x in ["passive", "dns", "infra", "web", "crawl", "service"]:
    G.edge(x, "queue", style="dashed", color=C["purple2"])
G.edge("egress", "normalize")
G.edge("normalize", "pg")
G.edge("graph", "neo")
G.edge("normalize", "obj")
G.edge("queue", "redis", style="dashed")
G.edge("pg", "graph", label="outbox / projector", style="dashed")
G.edge("priority", "orch", label="bounded rescan suggestions", style="dashed", constraint="false")
render(G, "01-kairos-asm-architecture")

# 2. Pipeline fan-out/fan-in
G = base("Kairos ASM — discovery pipeline", "LR")
add(G, "input", "Engagement input\nroot domain / approved hosts / CIDRs", C["blue"])
add(
    G,
    "validate",
    "Validate authorization + scope\nnormalize targets • exclusions",
    C["amber"],
    C["amber2"],
)
add(G, "seed", "Seed inventory\nknown assets + prior observations", C["blue"])
with G.subgraph(name="cluster_parallel") as c:
    c.attr(
        label="FAN-OUT: independent discovery tasks",
        style="rounded,filled",
        color=C["teal2"],
        fillcolor="#F7FCFA",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        penwidth="1.2",
        margin="12",
    )
    add(c, "ct", "Certificate transparency", C["teal"])
    add(c, "osint", "Passive DNS / approved OSINT", C["teal"])
    add(c, "sub", "Passive subdomain tools", C["teal"])
    add(c, "dns", "DNS validation + wildcard checks", C["teal"])
    add(c, "http", "HTTP / TLS probe", C["teal"])
    add(c, "ports", "Approved port discovery", C["amber"], C["amber2"])
G.edge("input", "validate")
G.edge("validate", "seed")
for n in ["ct", "osint", "sub"]:
    G.edge("seed", n)
for n in ["ct", "osint", "sub"]:
    G.edge(n, "dns")
G.edge("dns", "http")
G.edge("dns", "ports")
with G.subgraph(name="cluster_web") as c:
    c.attr(
        label="FAN-OUT: application mapping after HTTP discovery",
        style="rounded,filled",
        color=C["blue2"],
        fillcolor="#F7FAFE",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        penwidth="1.2",
        margin="12",
    )
    add(c, "crawl", "Crawler + archived URLs", C["blue"])
    add(c, "js", "JavaScript route extraction", C["blue"])
    add(c, "api", "API schema / GraphQL discovery", C["blue"])
    add(c, "tech", "Technology fingerprinting", C["blue"])
G.edge("http", "crawl")
G.edge("crawl", "js")
G.edge("crawl", "api")
G.edge("http", "tech")
add(G, "normalize", "Normalize + deduplicate\nretain raw + canonical values", C["green"])
add(G, "correlate", "Correlate entities + provenance\nconfidence + ownership hints", C["green"])
add(G, "graph", "Persist observations + graph projection", C["green"])
add(G, "quality", "Quality gates\ncoverage • contradictions • errors", C["amber"], C["amber2"])
add(G, "report", "Inventory + diff + coverage report", C["purple"])
for n in ["ports", "js", "api", "tech"]:
    G.edge(n, "normalize")
G.edge("normalize", "correlate")
G.edge("correlate", "graph")
G.edge("graph", "quality")
G.edge("quality", "report")
render(G, "02-discovery-pipeline")

# 3. Graph conceptual data model
G = base("Kairos ASM — attack surface graph model", "LR")
add(G, "project", "Project / Engagement", C["gray"])
add(G, "domain", "Domain", C["blue"])
add(G, "sub", "Subdomain / Hostname", C["blue"])
add(G, "dns", "DNS Record", C["teal"])
add(G, "ip", "IP Address", C["teal"])
add(G, "port", "Port", C["teal"])
add(G, "svc", "Service", C["teal"])
add(G, "origin", "Web Origin", C["purple"])
add(G, "tech", "Technology", C["purple"])
add(G, "page", "Page / Resource", C["purple"])
add(G, "endpoint", "API Endpoint", C["purple"])
add(G, "param", "Parameter", C["purple"])
add(G, "auth", "Auth Boundary", C["amber"], C["amber2"])
add(G, "cloud", "Cloud Resource", C["teal"])
add(G, "finding", "Finding / Hypothesis", C["red"], C["red2"])
add(G, "evidence", "Evidence Artifact", C["gray"])
add(G, "scan", "Scan Run", C["gray"])
G.edge("project", "domain", label="IN_SCOPE")
G.edge("domain", "sub", label="HAS_HOST")
G.edge("sub", "dns", label="HAS_DNS_RECORD")
G.edge("dns", "ip", label="RESOLVES_TO")
G.edge("ip", "port", label="EXPOSES")
G.edge("port", "svc", label="RUNS")
G.edge("sub", "origin", label="SERVES")
G.edge("origin", "tech", label="USES")
G.edge("origin", "page", label="CONTAINS")
G.edge("page", "endpoint", label="LINKS_TO")
G.edge("endpoint", "param", label="ACCEPTS")
G.edge("endpoint", "auth", label="AUTH_CONTEXT")
G.edge("ip", "cloud", label="OWNERSHIP_HINT")
G.edge("endpoint", "finding", label="MAY_RELATE_TO")
G.edge("finding", "evidence", label="SUPPORTED_BY")
G.edge("evidence", "scan", label="OBSERVED_IN")
G.edge("scan", "project", label="BELONGS_TO")
render(G, "03-attack-surface-graph")

# 4. Trust boundaries / deploy topology
G = base("Kairos ASM — deployment and trust boundaries", "LR")
with G.subgraph(name="cluster_user") as c:
    c.attr(
        label="USER TRUST ZONE",
        style="rounded,filled",
        color=C["blue2"],
        fillcolor="#F7FAFE",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        margin="12",
    )
    add(c, "browser", "Browser / CLI", C["blue"])
with G.subgraph(name="cluster_app") as c:
    c.attr(
        label="KAIROS CONTROL ZONE",
        style="rounded,filled",
        color=C["teal2"],
        fillcolor="#F7FCFA",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        margin="12",
    )
    add(c, "api", "Axum API", C["teal"])
    add(c, "policy", "Scope policy service", C["amber"], C["amber2"])
    add(c, "orchestrator", "Rust orchestrator", C["teal"])
    add(c, "agent", "AI agent\nread graph / propose tasks only", C["purple"])
    c.edge("api", "policy")
    c.edge("policy", "orchestrator")
    c.edge("agent", "api", label="proposal / query")
with G.subgraph(name="cluster_data") as c:
    c.attr(
        label="DATA TRUST ZONE",
        style="rounded,filled",
        color=C["gray2"],
        fillcolor="#FAFBFC",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        margin="12",
    )
    add(c, "postgres", "PostgreSQL", C["gray"])
    add(c, "neo", "Neo4j", C["gray"])
    add(c, "storage", "Evidence object store", C["gray"])
with G.subgraph(name="cluster_exec") as c:
    c.attr(
        label="ISOLATED EXECUTION ZONE",
        style="rounded,filled",
        color=C["purple2"],
        fillcolor="#FBF9FE",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        margin="12",
    )
    add(c, "queue", "Durable jobs", C["purple"])
    add(c, "worker", "Ephemeral non-root worker", C["purple"])
    add(
        c,
        "proxy",
        "Mandatory egress proxy\nallowlist + DNS pin + redirect checks",
        C["red"],
        C["red2"],
    )
    c.edge("queue", "worker")
    c.edge("worker", "proxy")
with G.subgraph(name="cluster_target") as c:
    c.attr(
        label="EXTERNAL TARGET ZONE",
        style="rounded,filled",
        color=C["amber2"],
        fillcolor="#FFFCF5",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor=C["navy"],
        margin="12",
    )
    add(
        c,
        "target",
        "Authorized target assets\nonly explicitly in-scope destinations",
        C["amber"],
        C["amber2"],
    )
G.edge("browser", "api")
G.edge("orchestrator", "queue")
G.edge("orchestrator", "postgres")
G.edge("worker", "storage", style="dashed", label="artifact upload only")
G.edge("proxy", "target", label="policy-checked egress")
G.edge("neo", "agent", style="dashed", label="read-only graph context", constraint="false")
G.edge("postgres", "neo", style="dashed", label="outbox projector")
render(G, "04-deployment-trust-boundaries")

# 5. Agent authority and feedback loop
G = base("Kairos ASM — AI-assisted decision loop", "TB")
add(G, "graph", "Evidence-backed attack surface graph", C["green"])
add(G, "asm", "ASM Intelligence Agent\nread-only asset context", C["purple"])
add(G, "hyp", "Prioritized knowledge gaps + test hypotheses", C["purple"])
add(G, "review", "Policy engine\nvalidate scope • action class • budget", C["amber"], C["amber2"])
add(G, "human", "Human approval\nrequired by action policy", C["amber"], C["amber2"])
add(G, "scheduler", "Scheduler creates a typed task\nno model-generated shell command", C["blue"])
add(G, "worker", "Isolated worker + tool adapter", C["blue"])
add(G, "egress", "Egress enforcement at connect time", C["red"], C["red2"])
add(G, "evidence", "Normalized observation + evidence", C["gray"])
add(G, "update", "Graph / timeline update", C["green"])
G.edge("graph", "asm", label="query context")
G.edge("asm", "hyp", label="reason over facts / unknowns")
G.edge("hyp", "review", label="typed task proposal")
G.edge("review", "human", label="only when required")
G.edge("review", "scheduler", label="low-risk allowed task")
G.edge("human", "scheduler", label="approved task")
G.edge("scheduler", "worker")
G.edge("worker", "egress")
G.edge("egress", "evidence")
G.edge("evidence", "update")
G.edge("update", "graph", label="new observation")
render(G, "05-ai-agent-control-loop")

print("Generated diagrams:")
for p in sorted(ASSETS.iterdir()):
    print(p.name, p.stat().st_size)
