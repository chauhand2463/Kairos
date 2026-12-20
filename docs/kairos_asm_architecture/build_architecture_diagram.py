"""Build the Kairos ASM reference architecture diagram."""

from pathlib import Path

from graphviz import Digraph

A = Path("/mnt/data/kairos_asm_architecture/assets")
S = Path("/mnt/data/kairos_asm_architecture/diagrams_src")

g = Digraph("Kairos ASM — reference architecture", format="svg")
g.attr(
    rankdir="LR",
    bgcolor="white",
    pad="0.3",
    nodesep="0.35",
    ranksep="0.58",
    splines="polyline",
    fontname="Inter,Arial",
    label="Kairos ASM — reference architecture",
    labelloc="t",
    fontsize="20",
    fontcolor="#14263D",
)
g.attr(
    "node",
    shape="box",
    style="rounded,filled",
    fontname="Inter,Arial",
    fontsize="10",
    margin="0.15,0.10",
    color="#A8B4C2",
    fontcolor="#14263D",
    penwidth="1.1",
)
g.attr(
    "edge",
    color="#8090A0",
    penwidth="1.1",
    arrowsize="0.7",
    fontname="Inter,Arial",
    fontsize="8",
    fontcolor="#526171",
)

# Control chain
with g.subgraph(name="cluster_control") as c:
    c.attr(
        label="CONTROL PLANE",
        style="rounded,filled",
        color="#2F6B9A",
        fillcolor="#F7FAFE",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor="#14263D",
        margin="12",
    )
    for name, label, fill in [
        ("ui", "Researcher UI / CLI / API", "#DCEBFA"),
        ("project", "Project + engagement\nconfiguration", "#DCEBFA"),
        (
            "scope",
            "Scope & policy engine\nallowlist • exclusions • budgets",
            "#FFF0D4",
        ),
        (
            "orch",
            "Rust/Tokio orchestrator\nDAG • retries • cancellation",
            "#DCEBFA",
        ),
    ]:
        c.node(name, label, fillcolor=fill)
    c.edges([("ui", "project"), ("project", "scope"), ("scope", "orch")])

# Execution zone
with g.subgraph(name="cluster_exec") as c:
    c.attr(
        label="ISOLATED EXECUTION PLANE",
        style="rounded,filled",
        color="#7450A5",
        fillcolor="#FBF9FE",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor="#14263D",
        margin="12",
    )
    c.node("queue", "Durable task queue\njob state + lease", fillcolor="#EEE5FA")
    c.node(
        "workers",
        "Ephemeral non-root workers\npassive • DNS/HTTP • network • web/API",
        fillcolor="#EEE5FA",
    )
    c.node(
        "egress",
        "Mandatory egress proxy\nre-check scope at connect time",
        fillcolor="#FBE2E2",
        color="#A83A3A",
    )
    c.node(
        "adapters",
        "Pinned tool adapters\nstructured output + provenance",
        fillcolor="#EEE5FA",
    )
    c.edges([("queue", "workers"), ("workers", "egress"), ("egress", "adapters")])

# Intelligence and data
with g.subgraph(name="cluster_data") as c:
    c.attr(
        label="DATA + INTELLIGENCE PLANE",
        style="rounded,filled",
        color="#526171",
        fillcolor="#FAFBFC",
        fontname="Inter,Arial",
        fontsize="11",
        fontcolor="#14263D",
        margin="12",
    )
    c.node("normalize", "Canonicalization + dedup\nraw value retained", fillcolor="#E3F2DC")
    c.node("pg", "PostgreSQL\ncanonical projects, scans, observations", fillcolor="#EEF1F5")
    c.node("projector", "Outbox / graph projector", fillcolor="#E3F2DC")
    c.node("neo", "Neo4j\nasset relationship graph", fillcolor="#EEF1F5")
    c.node(
        "evidence",
        "Evidence object store\nraw output • hashes • redaction",
        fillcolor="#EEF1F5",
    )
    c.node("change", "Change + coverage + priority\nread models", fillcolor="#E3F2DC")
    c.edge("normalize", "pg")
    c.edge("pg", "projector", style="dashed")
    c.edge("projector", "neo")
    c.edge("neo", "change")
    c.edge("normalize", "evidence")

# AI and app read side
g.node(
    "agent",
    "ASM Intelligence Agent\nread graph • propose typed tasks",
    fillcolor="#EEE5FA",
    color="#7450A5",
)
g.node(
    "api",
    "Dashboard / API read models\nassets • graph • timeline • evidence",
    fillcolor="#DCEBFA",
)
g.edge("orch", "queue", label="approved task plan")
g.edge("adapters", "normalize", label="normalized observations")
g.edge("change", "api")
g.edge(
    "neo",
    "agent",
    label="read-only graph context",
    style="dashed",
    constraint="false",
)
g.edge(
    "agent",
    "scope",
    label="typed task proposal only",
    style="dashed",
    constraint="false",
)
g.edge(
    "evidence",
    "api",
    label="authorized evidence access",
    style="dashed",
    constraint="false",
)
g.edge(
    "api",
    "ui",
    label="live status / results",
    style="dashed",
    constraint="false",
)

for fmt in ["svg", "png"]:
    g.format = fmt
    g.render(filename=str(A / "01-kairos-asm-architecture"), cleanup=True)

(S / "01-kairos-asm-architecture.dot").write_text(g.source, encoding="utf-8")
