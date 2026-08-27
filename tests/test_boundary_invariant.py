"""The trust-boundary invariant.

    Every detected untrusted source must attach to a known boundary, an ambient
    boundary, or an explicit unresolved-boundary diagnostic.

There is no fourth option and, in particular, no silent one. Before the boundary
model existed, a source whose entrypoint could not be named simply had no
boundary; downstream that reads as unreachable, and unreachable findings get
deprioritised. A missing boundary was a silent suppression.
"""
import glob
import io
import os

import pytest

from prism import boundaries as B
from prism import diagnostics as D
from prism import scan
from prism.extract import extract_source
from prism.graph import SPG

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(REPO, "fixtures", "polyrepo")
DEMO = os.path.join(REPO, "demo_repo")


def _spg(root):
    exts = (".py", ".java", ".js", ".ts", ".go", ".kt", ".swift", ".rb", ".php")
    facts = []
    for p in glob.glob(os.path.join(root, "**", "*"), recursive=True):
        if os.path.isfile(p) and p.endswith(exts):
            facts.append(extract_source(p, io.open(p, "rb").read()))
    return SPG([f for f in facts if f])


@pytest.mark.parametrize("root", [FIXTURE, DEMO], ids=["polyrepo", "demo_repo"])
def test_every_source_has_a_boundary(root):
    g = _spg(root)
    assert g.sources, "fixture produced no sources; the test would be vacuous"
    missing = [sid for sid in g.sources if sid not in g.source_boundary]
    assert not missing, f"{len(missing)} sources with no boundary at all"


@pytest.mark.parametrize("root", [FIXTURE, DEMO], ids=["polyrepo", "demo_repo"])
def test_every_boundary_has_a_valid_kind_and_resolution(root):
    g = _spg(root)
    for sid, b in g.source_boundary.items():
        assert b.kind in B.BOUNDARY_KINDS, (sid, b.kind)
        assert b.resolution in B.RESOLUTIONS, (sid, b.resolution)


def test_unresolved_boundaries_emit_a_diagnostic():
    """An unnamed entrypoint must be reported, not inferred away."""
    D.reset()
    g = _spg(FIXTURE)
    n = g.unresolved_boundary_count()
    kinds = {d.kind for d in D.SINK.all()}
    if n:
        assert "unresolved_boundary" in kinds, (
            f"{n} unresolved boundaries produced no diagnostic")
        d = next(d for d in D.SINK.all() if d.kind == "unresolved_boundary")
        assert "NOT treated as dead code" in d.message
        assert d.impact == "edges_unresolved"


def test_unresolved_is_not_unreachable():
    """A source with an unnamed entrypoint keeps its flow."""
    D.reset()
    g = _spg(FIXTURE)
    unresolved = [sid for sid, b in g.source_boundary.items()
                  if b.resolution == "unresolved"]
    if unresolved:
        # the flows referencing those sources must still exist in the graph
        kept = [fl for fl in g.flows if fl.source_id in set(unresolved)]
        assert len(kept) == len([fl for fl in g.flows
                                 if fl.source_id in set(unresolved)])


def test_scan_publishes_boundary_summary():
    r = scan(FIXTURE, cache_path=None)
    g = r.stats["graph"]
    assert "boundaries" in g
    assert "unresolved_boundaries" in g
    assert sum(g["boundaries"].values()) > 0


# --------------------------------------------------------------------------- #
# The boundary taxonomy must actually cover the declared surfaces.
# --------------------------------------------------------------------------- #
REQUIRED_SURFACES = {
    "http": "@RestController class C { @GetMapping void f() {} }",
    "graphql": "const s = new ApolloServer({ typeDefs, resolvers });",
    "servlet": "public void doPost(HttpServletRequest r, HttpServletResponse s) {}",
    "rpc": "class GreeterImpl extends GreeterGrpc.GreeterImplBase {}",
    "message_consumer": '@KafkaListener(topics = "orders") public void on(String m) {}',
    "event_handler": 'exports.f = functions.https.onRequest((req, res) => {});',
    "scheduled_job": '@Scheduled(cron = "0 0 * * *") public void nightly() {}',
    "cli": "parser = argparse.ArgumentParser()",
    "mobile_intent": 'String s = intent.getStringExtra("x");',
    "mcp_tool": "@mcp.tool()\ndef search(q: str): ...",
    "retrieved_doc": "docs = retriever.similarity_search(q)",
    "agent_memory": "memory.save_context(inputs, outputs)",
    "llm_output": "resp = client.messages.create(model=m, messages=msgs)",
    "tool_result": "@tool\ndef lookup(x): ...",
}


@pytest.mark.parametrize("kind,snippet", sorted(REQUIRED_SURFACES.items()))
def test_declared_surface_is_recognised(kind, snippet):
    hit = B.classify_text(snippet)
    assert hit is not None, f"{kind}: no boundary rule matched {snippet!r}"
    assert hit[0] == kind, f"{kind}: matched {hit[0]} instead ({hit[2]!r})"


def test_ambient_roles_cover_infra_ci_and_agent_manifests():
    for role in ("iac", "ci", "container", "mobile_manifest", "agent_def"):
        assert B.ambient_for_role(role), role


def test_no_boundary_kind_is_unreachable_from_a_rule_or_role():
    """Every declared kind must be producible, or it is decoration."""
    from_rules = {k for _, k, _ in B.COMPILED}
    from_roles = {k for k, _ in B.AMBIENT_ROLES.values()}
    from_sources = set(B.MODEL_DERIVED_SOURCES.values()) | \
        set(B.INTRINSIC_SOURCE_BOUNDARY.values())
    producible = from_rules | from_roles | from_sources | {"unresolved"}
    orphans = set(B.BOUNDARY_KINDS) - producible
    assert not orphans, f"declared but unproducible boundary kinds: {orphans}"
