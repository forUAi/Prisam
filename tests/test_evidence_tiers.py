"""Evidence-tiered output: what blocks, what informs, and what is unknown.

A single global precision/recall trade-off forces one number to serve two
incompatible jobs. Gating a build needs precision; finding vulnerabilities needs
recall. These tests pin the separation and, more importantly, the invariant that
makes it safe: **demotion never deletes**.
"""
import pytest

from prism import scan
from prism import tiers as T
from prism.model import Finding, Loc


def _f(tier="structural-proof", conf=0.9, verdict="structurally_injectable",
       sev="high"):
    f = Finding(id="1", class_id=1, class_name="c", owasp="A03", title="t",
                loc=Loc("a.java", 1), evidence_tier=tier, confidence=conf,
                severity=sev)
    f.proof = {"verdict": verdict} if verdict else {}
    return f


# --------------------------------------------------------------------------- #
# The contract
# --------------------------------------------------------------------------- #
def test_three_dispositions_exist():
    assert T.DISPOSITIONS == ("blocking", "investigative", "coverage_gap")


def test_only_blocking_gates_ci():
    c = T.contract()["dispositions"]
    assert c["blocking"]["gates_ci"] is True
    assert c["investigative"]["gates_ci"] is False
    assert c["coverage_gap"]["gates_ci"] is False


def test_blocking_carries_an_fpr_ceiling_and_target():
    assert T.FPR_CEILING["blocking"] == 0.10
    assert T.FPR_TARGET["blocking"] == 0.05
    assert T.FPR_CEILING["investigative"] is None, (
        "the investigative tier exists so recall is not traded against FPR")


def test_contract_states_that_demotion_never_deletes():
    assert "never deletes" in T.contract()["invariant"]


# --------------------------------------------------------------------------- #
# Promotion requires evidence
# --------------------------------------------------------------------------- #
def test_proven_finding_blocks():
    assert T.classify(_f())[0] == "blocking"


@pytest.mark.parametrize("verdict", [
    "inconclusive", "not_reproduced", "structurally_protected", "failed",
])
def test_unproven_adjudication_cannot_block(verdict):
    d, why = T.classify(_f(verdict=verdict))
    assert d == "investigative"
    assert why, "a demotion must record its reason"


def test_low_confidence_cannot_block():
    d, why = T.classify(_f(conf=0.4))
    assert d == "investigative"
    assert any("confidence" in w for w in why)


def test_graph_uncertainty_cannot_block():
    d, why = T.classify(_f(), graph_uncertain=True)
    assert d == "investigative"
    assert any("unresolved or ambiguous edges" in w for w in why)


def test_unresolved_boundary_cannot_block():
    d, why = T.classify(_f(), boundary_unresolved=True)
    assert d == "investigative"
    assert any("trust boundary" in w for w in why)


@pytest.mark.parametrize("tier", [
    "static-inference", "convention-anomaly", "baseline-expectation",
    "model-assisted",
])
def test_weak_tiers_cannot_block(tier):
    assert T.ceiling_for(tier) == "investigative"


def test_model_evidence_alone_never_blocks():
    """A model may rank and enrich; it may not gate a build on its own."""
    assert T.ceiling_for("model-assisted") == "investigative"


# --------------------------------------------------------------------------- #
# The invariant: demotion never deletes
# --------------------------------------------------------------------------- #
def test_unsupported_adjudication_keeps_the_finding():
    """A flow is evidence whether or not an oracle understands the sink.

    Collapsing 'no oracle' into 'no finding' removed 2,039 real findings from
    the recall denominator on the development corpus.
    """
    d, why = T.classify(_f(verdict="unsupported"))
    assert d == "investigative", d
    assert any("coverage gap" in w for w in why)


def test_low_priority_demotes_rather_than_suppresses():
    import inspect
    from prism import pipeline
    src = inspect.getsource(pipeline.pass4_triage)
    assert 'f.disposition = "investigative"' in src
    assert "DEMOTES, it does not delete" in src


def test_scan_reports_every_finding_in_some_tier():
    r = scan("fixtures/polyrepo", cache_path=None)
    d = r.stats["dispositions"]
    total = d["blocking"] + d["investigative"] + d["coverage_gap"] + d["suppressed"]
    assert total == len(r.findings), (d, len(r.findings))


def test_investigative_coverage_is_the_union():
    r = scan("fixtures/polyrepo", cache_path=None)
    d = r.stats["dispositions"]
    assert d["investigative_coverage"] == d["blocking"] + d["investigative"]


# --------------------------------------------------------------------------- #
# The CI gate
# --------------------------------------------------------------------------- #
def test_gate_fails_only_on_blocking_by_default():
    b = _f(); b.disposition = "blocking"
    i = _f(); i.disposition = "investigative"
    assert T.gate_exit_code([i], fail_on="high") == 0
    assert T.gate_exit_code([b], fail_on="high") == 1


def test_gate_can_opt_into_investigative():
    i = _f(); i.disposition = "investigative"
    assert T.gate_exit_code([i], fail_on="high",
                            include_investigative=True) == 1


def test_gate_ignores_suppressed_findings():
    b = _f(); b.disposition = "blocking"; b.suppressed = True
    assert T.gate_exit_code([b], fail_on="high") == 0


def test_no_fail_on_never_gates():
    b = _f(); b.disposition = "blocking"
    assert T.gate_exit_code([b], fail_on=None) == 0


# --------------------------------------------------------------------------- #
# Coverage gaps are never conclusions
# --------------------------------------------------------------------------- #
def test_coverage_gaps_are_reported_and_labelled():
    r = scan("fixtures/polyrepo", cache_path=None)
    cg = T.coverage_gaps(r)
    assert cg["total"] > 0
    assert "never be read as safe conclusions" in cg["note"]
    for g in cg["gaps"]:
        assert g["kind"] and g["scope"]


def test_unsupported_sink_families_appear_as_gaps():
    r = scan("fixtures/polyrepo", cache_path=None)
    cg = T.coverage_gaps(r)
    assert "adjudication_unsupported" in cg["by_kind"]


def test_graph_and_boundary_holes_appear_as_gaps():
    r = scan("fixtures/polyrepo", cache_path=None)
    kinds = T.coverage_gaps(r)["by_kind"]
    assert "graph_incomplete" in kinds or "boundary_unresolved" in kinds


def test_coverage_gaps_reach_the_certificate():
    from prism import report
    from prism.certificate import finalise, verify
    r = scan("fixtures/polyrepo", cache_path=None)
    c = finalise(report.certificate(r), r)
    assert c["coverage_gaps"]["total"] > 0
    assert verify(c) == []
