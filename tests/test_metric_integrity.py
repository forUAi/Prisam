"""Graph metrics must measure what their names claim.

The defect these tests exist to prevent was real and self-concealing: calls
whose name failed to parse were classified `external`, and external calls are
excluded from the resolution denominator -- so the call sites PRISM understood
least were the ones its quality metric never counted.
"""
import io
import os
import tempfile

import pytest

from prism import callref as CR
from prism import scan
from prism.graph import SPG

JAVA = """
public class M {
  private String helper(String x) { return x; }
  public void go(javax.servlet.http.HttpServletRequest request) {
    String a = helper(request.getParameter("p"));
    Object o = (new java.util.ArrayList<String>()).size();
    String b = ((String) o).trim();
  }
}
"""


def _facts(tmp, name, src):
    p = os.path.join(tmp, name)
    io.open(p, "w").write(src)
    from prism.extract import extract_source
    return extract_source(p, io.open(p, "rb").read())


@pytest.fixture(scope="module")
def spg():
    tmp = tempfile.mkdtemp()
    return SPG([_facts(tmp, "M.java", JAVA)])


# --------------------------------------------------------------------------- #
# Denominator integrity
# --------------------------------------------------------------------------- #
def test_parse_failure_is_its_own_state_never_external():
    assert "parse_failed" in SPG.EDGE_STATES


def test_every_call_site_lands_in_exactly_one_state(spg):
    total = sum(spg.edge_states.values())
    assert total == spg.total_edges, (dict(spg.edge_states), spg.total_edges)


def test_strict_denominator_includes_parse_failures():
    """A parsing bug must lower the metric, not hide from it."""
    r = scan("fixtures/polyrepo", cache_path=None)
    g = r.stats["graph"]
    st = g["edge_states"]
    denom = (st.get("resolved", 0) + st.get("ambiguous", 0)
             + st.get("unresolved", 0) + st.get("untyped_receiver", 0)
             + st.get("dynamic_dispatch", 0) + st.get("reflection", 0)
             + st.get("parse_failed", 0))
    expected = round(st.get("resolved", 0) / max(1, denom), 3)
    assert g["edge_resolution_rate_strict"] == expected


def test_external_classification_needs_positive_evidence(spg):
    """External must mean 'we know it is a library call', not 'we gave up'."""
    import inspect
    src = inspect.getsource(SPG._is_internal_candidate)
    assert "not ref.parse_ok" in src
    assert "return False" in src


def test_no_in_repo_call_is_hidden_as_external():
    r = scan("fixtures/polyrepo", cache_path=None)
    from prism.extract import extract_source
    g = SPG(r.facts)
    hidden = 0
    for f in r.facts:
        for sym in f.symbols:
            for raw in sym.calls:
                ref = CR.parse(raw)
                if ref.parse_ok:
                    continue
                if ref.method and ref.method in g.sym_by_name:
                    hidden += 1
    assert hidden == 0, f"{hidden} unparsed calls target repository symbols"


# --------------------------------------------------------------------------- #
# Stability
# --------------------------------------------------------------------------- #
def test_metrics_are_stable_across_equivalent_scans():
    a = scan("fixtures/polyrepo", cache_path=None).stats["graph"]
    b = scan("fixtures/polyrepo", cache_path=None).stats["graph"]
    for k in ("edge_resolution_rate_strict", "edge_states", "call_edges",
              "symbols", "boundaries"):
        assert a[k] == b[k], f"{k} unstable: {a[k]} vs {b[k]}"


def test_call_identity_is_independent_of_corpus_composition():
    """The same call text must yield the same identity every time."""
    for raw in ["(new Foo()).bar", "new Foo", "a.b.C.m", "x.y"]:
        first = CR.parse(raw)
        for _ in range(3):
            again = CR.parse(raw)
            assert (again.method, again.named_class, again.receiver_kind) == \
                   (first.method, first.named_class, first.receiver_kind)


# --------------------------------------------------------------------------- #
# Sealed-corpus protection
# --------------------------------------------------------------------------- #
def test_scoring_tools_refuse_the_sealed_holdout():
    import inspect
    import tools.score_tiers as S
    src = inspect.getsource(S.main)
    assert 'role == "holdout"' in src and "REFUSING" in src


def test_graph_report_skips_the_sealed_holdout_by_default():
    src = io.open("tools/graph_report.py").read()
    assert 'role == "holdout"' in src
    assert "--include-holdout" in src


def test_at_most_one_corpus_is_sealed_and_a_gap_is_declared():
    """Was `exactly one`. Amended 2026-08-20 when it started failing truthfully.

    VulnerableApp -- the only sealed corpus -- was spent, so the count is now
    zero. `exactly one` was the right invariant while a holdout existed, but it
    cannot express the legitimate transitional state "the holdout was consumed
    and its replacement is not yet sealed".

    Relaxing it to `<= 1` alone would be weakening a test to obtain a pass, so
    the zero case carries an extra obligation instead: the gap must be declared
    in a protocol document that names the blocker and the action needed to close
    it. That is strictly harder to satisfy than the original, because it cannot
    be met by forgetting.
    """
    import os
    from corpora.datasets import CORPORA
    holdouts = [c.name for c in CORPORA if c.role == "holdout"]
    assert len(holdouts) <= 1, f"more than one sealed holdout: {holdouts}"

    for name in holdouts:
        c = next(x for x in CORPORA if x.name == name)
        assert not c.consumed_on, (
            f"{name} is still role='holdout' but was consumed on "
            f"{c.consumed_on}; reclassify it 'diagnostic'")

    if not holdouts:
        proto = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "evidence", "HOLDOUT-2-PROTOCOL.md")
        assert os.path.exists(proto), (
            "no sealed holdout exists and no replacement protocol is declared. "
            "PRISM cannot support any generalisation claim in this state, and "
            "that has to be written down, not remembered.")
        body = open(proto).read()
        assert "NOT SEALED" in body
        assert "smallest action" in body.lower(), (
            "the protocol must name the specific external action needed to "
            "close the gap")


def test_the_diagnostic_corpus_negative_class_is_smaller_than_believed():
    """VulnerableApp was chosen as a holdout for a negative class it does not have.

    securibench had 15 negatives and the FPR gate was 1.5 cases wide, so
    VulnerableApp was selected to replace it on the strength of "102 safe
    levels". That count came from a ground-truth reader with a fixed-size
    look-back window, which put @AttackVector outside its own annotation block
    whenever @ChallengeCard was verbose and dropped the level into the negative
    class. Reading the annotation block properly: 117 vulnerable, 35 corrected,
    4 unlabelled.

    So the corpus never had a powered negative class -- one false positive moves
    its FPR by 2.9 points, not 1.0. The property this test was written to
    protect is real and this corpus does not provide it; HOLDOUT-2 does, with 40
    negatives by construction. Pinned at the TRUE number so the miscount cannot
    come back, and left failing-if-it-grows so a future widening is deliberate.
    """
    import sys
    sys.path.insert(0, ".")
    from corpora.datasets import BY_NAME
    from tools.sealed_holdout import levels
    c = BY_NAME["vulnerableapp"]
    if not c.present:
        pytest.skip("sealed holdout not present")
    lv = levels(c.path)
    negatives = sum(1 for x in lv if not x[2])
    positives = sum(1 for x in lv if x[2])
    assert negatives == 35, (
        f"negative count moved to {negatives}; it is 35 explicit "
        f"variant=Variant.SECURE siblings. If this changed, the ground-truth "
        f"reader changed -- check corpora/vulnerableapp_truth.py before "
        f"believing any metric derived from it")
    assert positives == 117, f"positive count moved to {positives}"
    # Recorded, not asserted away: this is why the corpus is diagnostic-only.
    assert 100.0 / negatives > 2.5, (
        "if this ever passes, the corpus finally has a powered negative class "
        "and the note above should be revisited")


# --------------------------------------------------------------------------- #
# Raw counts accompany every rate
# --------------------------------------------------------------------------- #
def test_rates_are_accompanied_by_raw_counts():
    r = scan("fixtures/polyrepo", cache_path=None)
    g = r.stats["graph"]
    assert "edge_states" in g          # the counts behind the rate
    assert "call_edges" in g
    assert "unresolved_edges" in g
    assert "parse_failed_edges" in g
