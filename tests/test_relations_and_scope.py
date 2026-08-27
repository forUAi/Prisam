"""Security relationships and dependency-scoped confidence.

PRISM had a call graph with security facts hung off symbols. That finds a flow
and cannot justify one: "which guard protects which operation" is a relationship
between entities, and blocking promotion could not consult guard scope because
nothing connected a guard to what it protects.
"""
import pytest

from prism import relations as R
from prism import scan
from prism import tiers as T
from prism.model import Finding, Loc


# --------------------------------------------------------------------------- #
# The relationship model
# --------------------------------------------------------------------------- #
def test_every_declared_relation_kind_is_constructible():
    st = R.RelationStore()
    for k in R.RELATION_KINDS:
        st.add(R.Relation(k, "a", "b"))
    assert len(st) == len(R.RELATION_KINDS)


def test_unknown_kind_resolution_or_basis_is_rejected():
    st = R.RelationStore()
    for bad in (R.Relation("teleports", "a", "b"),
                R.Relation("calls", "a", "b", resolution="vibes"),
                R.Relation("calls", "a", "b", confidence_basis="astrology")):
        with pytest.raises(ValueError):
            st.add(bad)


def test_only_observed_and_resolved_count_as_verified():
    assert R.VERIFIED_RESOLUTIONS == {"observed", "resolved"}
    for r in ("inferred", "assumed", "ambiguous", "unresolved"):
        assert not R.Relation("calls", "a", "b", resolution=r).verified
    for r in ("observed", "resolved"):
        assert R.Relation("calls", "a", "b", resolution=r).verified


def test_relation_carries_the_evidence_for_its_own_existence():
    r = R.Relation("guards", "g", "op", evidence="@PreAuthorize", scope="method",
                   effect="restrict", contexts=["response_body"],
                   uncertainty="", provenance="graph.guards",
                   loc_file="A.java", loc_line=12)
    d = r.dict()
    for k in ("kind", "src", "dst", "resolution", "confidence_basis",
              "evidence", "scope", "effect", "contexts", "uncertainty",
              "provenance", "loc_file", "loc_line", "id", "verified"):
        assert k in d, k


def test_relation_id_is_stable_and_distinguishing():
    a = R.Relation("calls", "x", "y", loc_file="f", loc_line=1)
    b = R.Relation("calls", "x", "y", loc_file="f", loc_line=1)
    c = R.Relation("calls", "x", "z", loc_file="f", loc_line=1)
    assert a.id == b.id and a.id != c.id


# --------------------------------------------------------------------------- #
# The questions the graph must answer
# --------------------------------------------------------------------------- #
def test_guards_are_queryable_by_operation_and_context():
    st = R.RelationStore()
    st.add(R.Relation("guards", "html-encoder", "op1", contexts=["response_body"]))
    st.add(R.Relation("guards", "authz", "op1"))          # not context-specific
    assert len(st.guards_on("op1")) == 2
    assert len(st.guards_on("op1", "response_body")) == 2
    # an HTML encoder does not protect an LDAP sink
    assert [g.src for g in st.guards_on("op1", "ldap")] == ["authz"]


def test_boundary_and_transaction_are_queryable():
    st = R.RelationStore()
    st.add(R.Relation("introduces", "boundary:http", "src1"))
    st.add(R.Relation("in_transaction", "op1", "tx1"))
    assert st.boundary_of("src1").src == "boundary:http"
    assert st.transaction_of("op1").dst == "tx1"
    assert st.boundary_of("nope") is None


def test_store_summary_separates_verified_from_unverified():
    st = R.RelationStore()
    st.add(R.Relation("calls", "a", "b", resolution="resolved"))
    st.add(R.Relation("calls", "a", "c", resolution="assumed"))
    s = st.summary()
    assert s["verified"] == 1 and s["unverified"] == 1
    assert s["by_resolution"] == {"resolved": 1, "assumed": 1}


# --------------------------------------------------------------------------- #
# Dependency-scoped confidence
# --------------------------------------------------------------------------- #
def test_a_local_conclusion_depends_on_one_thing():
    es = R.EvidenceScope("local_property",
                         [R.Dependency("observed construct", "observed")])
    assert es.complete
    assert "every dependency verified" in es.explain()


def test_an_unverified_dependency_makes_the_scope_incomplete():
    es = R.EvidenceScope("taint_path", [
        R.Dependency("boundary", "observed"),
        R.Dependency("call bindings", "ambiguous", "2 candidates")])
    assert not es.complete
    assert [d.name for d in es.unverified] == ["call bindings"]
    assert "ambiguous" in es.explain()


def test_declared_dependency_sets_cover_each_conclusion_shape():
    for shape in ("local_property", "object_configuration", "taint_path",
                  "absence"):
        assert R.DEPENDENCY_SETS[shape]


def test_taint_path_depends_on_the_whole_chain():
    deps = R.DEPENDENCY_SETS["taint_path"]
    for needed in ("boundary", "source", "transfers", "call bindings",
                   "sanitizers", "guards", "sink", "adjudication"):
        assert needed in deps


# --------------------------------------------------------------------------- #
# Wiring: the tier decision consumes the scope
# --------------------------------------------------------------------------- #
def _f(tier="structural-proof", verdict="structurally_injectable"):
    f = Finding(id="1", class_id=1, class_name="c", owasp="A03", title="t",
                loc=Loc("a.java", 1), evidence_tier=tier, confidence=0.9)
    f.proof = {"verdict": verdict}
    return f


def test_incomplete_scope_demotes_and_explains():
    es = R.EvidenceScope("taint_path", [
        R.Dependency("boundary", "unresolved", "no boundary attached")])
    d, why = T.classify(_f(), scope=es)
    assert d == "investigative"
    assert any("boundary is unresolved" in w for w in why)


def test_complete_scope_permits_blocking():
    es = R.EvidenceScope("taint_path",
                         [R.Dependency("boundary", "observed"),
                          R.Dependency("sink", "observed")])
    assert T.classify(_f(), scope=es)[0] == "blocking"


def test_a_local_conclusion_is_not_penalised_for_path_concepts():
    """The failure mode a naive weakest-link rule would introduce."""
    es = R.EvidenceScope("local_property",
                         [R.Dependency("observed construct", "observed")])
    assert T.classify(_f(), scope=es)[0] == "blocking"


# --------------------------------------------------------------------------- #
# End to end
# --------------------------------------------------------------------------- #
def test_scan_publishes_relations_and_every_finding_declares_its_scope():
    r = scan("fixtures/polyrepo", cache_path=None)
    rel = r.stats["graph"]["relations"]
    assert rel["total"] > 0
    assert rel["by_kind"] and rel["by_resolution"]
    for f in r.findings:
        assert f.evidence_scope is not None, f.id
        assert f.evidence_scope["shape"] in R.DEPENDENCY_SETS
        assert "explanation" in f.evidence_scope


def test_every_blocking_finding_has_a_complete_dependency_set():
    """The gate: blocking requires every dependency the conclusion USES."""
    r = scan("fixtures/polyrepo", cache_path=None)
    bad = [f.id for f in r.findings
           if f.disposition == "blocking" and not f.evidence_scope["complete"]]
    assert not bad, f"blocking with an unverified dependency: {bad}"


def test_relationships_record_guard_context_from_a_real_scan():
    r = scan("fixtures/polyrepo", cache_path=None)
    kinds = r.stats["graph"]["relations"]["by_kind"]
    assert "introduces" in kinds, "boundary -> source must be a relationship"
    assert "flows_to" in kinds, "transfers must be relationships"
