"""The product loop, and the ways it must refuse to be helpful."""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from prism import evidence_slice as ES      # noqa: E402
from prism import loop as L                 # noqa: E402


@pytest.fixture(scope="module")
def _repo_dir():
    import tempfile
    d = tempfile.mkdtemp(prefix="loop-")
    with open(os.path.join(d, "A.java"), "w") as fh:
        fh.write("\n".join(f"// line {i}" for i in range(1, 40)))
    return d


_REPO = {}


def _repo():
    if "d" not in _REPO:
        import tempfile
        d = tempfile.mkdtemp(prefix="loop-")
        with open(os.path.join(d, "A.java"), "w") as fh:
            fh.write("\n".join(f"// line {i}" for i in range(1, 40)))
        _REPO["d"] = d
    return _REPO["d"]


def _slice(**kw):
    s = ES.Slice(claim_id="c1", claim="SQL Injection: http_param reaches sql sink",
                 class_id=1, class_name="SQL Injection", language="java",
                 location={"file": "A.java", "line": 10, "func": "m"})
    s.facts.append(ES.Fact("sink_kind", "sql", "extract", "A.java", 10))
    s.facts.append(ES.Fact("source_precision", "value", "extract"))
    s.source_excerpts.append({"file": "A.java", "start_line": 8,
                              "text": "a\nb\nc\nd", "why": "body",
                              "label_lines_redacted": 0})
    for k, v in kw.items():
        setattr(s, k, v)
    return s


class _F:
    """A finding, with only the fields the loop is entitled to read."""
    def __init__(self, cid=1, sup=False):
        self.id, self.class_id, self.suppressed = "c1", cid, sup
        self.class_name = "SQL Injection"
        self.title = "SQL Injection: http_param reaches sql sink"
        self.disposition, self.evidence_tier = "investigative", "static-inference"
        self.evidence_scope, self.proof = {}, {}
        class _L:
            file, line, func, end_line = "A.java", 10, "m", 20
        self.loc = _L()


# --------------------------------------------------------------------------- #
# Validation: an invented citation voids the response
# --------------------------------------------------------------------------- #
def test_a_citation_to_a_fact_the_slice_does_not_carry_voids_the_response():
    """The one thing a closed slice buys is detectability of invention.

    A model citing `taint_path_verified` when PRISM emitted no such fact was not
    reasoning over this evidence. One unsupported citation is enough: a response
    that needed an invented fact is not partially right.
    """
    s = _slice()
    interp = L.Interpretation(verdict=L.VULNERABLE, confidence=0.9,
                              cites=["sink_kind", "taint_path_verified"])
    v = L.validate(interp, s)
    assert v["valid"] is False
    assert "taint_path_verified" in v["citations_unsupported"]


def test_citations_to_real_facts_files_and_lines_are_honoured():
    s = _slice()
    interp = L.Interpretation(verdict=L.VULNERABLE, confidence=0.8,
                              cites=["sink_kind", "A.java", "line 9"])
    v = L.validate(interp, s)
    assert v["valid"] is True, v["citations_unsupported"]
    assert v["citations_honoured"] == 3


def test_an_unsupported_citation_produces_no_verdict_at_all():
    lp = L.Loop(oracle=lambda sl: L.Interpretation(
        verdict=L.VULNERABLE, confidence=0.99, cites=["invented_fact_xyz"]))
    r = lp.run_one(_F(), _Res(), _repo())
    assert r.verdict == L.UNSUPPORTED_CITATION
    assert r.confidence == 0.0


# --------------------------------------------------------------------------- #
# The model cannot promote, and cannot make anything safe
# --------------------------------------------------------------------------- #
def test_model_confidence_is_capped_until_something_deterministic_raises_it():
    """A model saying 0.99 is a model saying 0.99. It is an input."""
    lp = L.Loop(oracle=lambda sl: L.Interpretation(
        verdict=L.VULNERABLE, confidence=0.99, cites=["evidence_tier"]))
    r = lp.run_one(_F(), _Res(), _repo())
    assert r.verdict == L.VULNERABLE
    assert r.confidence <= 0.6, "a model answer alone reached blocking confidence"


def test_a_probe_that_does_not_reproduce_never_becomes_safe():
    """`not_reproduced` bounds the harness, not the application."""
    lp = L.Loop(
        oracle=lambda sl: L.Interpretation(
            verdict=L.VULNERABLE, confidence=0.6, cites=["evidence_tier"],
            runtime_hypothesis="shell metacharacters reach the sink"),
        executor=lambda f, s, i: {"outcome": "not_reproduced"})
    r = lp.run_one(_F(cid=1), _Res(), _repo())
    assert r.verdict == L.VULNERABLE, "a failed reproduction flipped the verdict"
    assert r.confidence <= 0.4
    assert "bounds this harness" in r.validation["runtime_note"]


def test_executor_unavailable_is_not_safe_and_not_a_verdict():
    lp = L.Loop(
        oracle=lambda sl: L.Interpretation(
            verdict=L.VULNERABLE, confidence=0.5, cites=["evidence_tier"],
            runtime_hypothesis="h"),
        executor=lambda f, s, i: {"outcome": "executor_unavailable",
                                  "detail": "vm down"})
    r = lp.run_one(_F(cid=1), _Res(), _repo())
    assert r.verdict == L.VULNERABLE
    assert "never as safe" in r.validation["runtime_note"]


def test_only_a_candidate_bound_reproduction_with_matched_controls_reaches_high_confidence():
    lp = L.Loop(
        oracle=lambda sl: L.Interpretation(
            verdict=L.VULNERABLE, confidence=0.3, cites=["evidence_tier"],
            runtime_hypothesis="h"),
        executor=lambda f, s, i: {
            "outcome": "proven_vulnerable",
            "proves_this_finding": True,
            "candidate_bound": True,
            "matched_controls_verified": True})
    r = lp.run_one(_F(cid=1), _Res(), _repo())
    assert r.confidence >= 0.9
    assert r.stage_reached == "verdict"


def test_unbound_reproduction_cannot_promote_a_finding():
    lp = L.Loop(
        oracle=lambda sl: L.Interpretation(
            verdict=L.VULNERABLE, confidence=0.3, cites=["evidence_tier"],
            runtime_hypothesis="h"),
        executor=lambda f, s, i: {"outcome": "proven_vulnerable"})
    r = lp.run_one(_F(cid=1), _Res(), _repo())
    assert r.confidence == 0.3
    assert "not both candidate-bound" in r.validation["runtime_note"]


# --------------------------------------------------------------------------- #
# Refusals
# --------------------------------------------------------------------------- #
def test_no_oracle_means_insufficient_not_defended():
    lp = L.Loop(oracle=None)
    r = lp.run_one(_F(), _Res(), ROOT)
    assert r.verdict == L.INSUFFICIENT
    assert r.stage_reached == "sufficiency"


def test_a_class_with_no_runtime_experiment_says_so():
    from prism import evidence_slice as _ES
    out = L.crucible_executor(_F(cid=40), _slice(), L.Interpretation("x", 0.5))
    assert out["outcome"] == "executor_unsupported"
    assert "no runtime experiment defined" in out["detail"]


def test_an_unimplemented_probe_shape_is_declared_not_silently_skipped():
    """RUNTIME_SHAPES lists sqli/ssrf/pathtraver and only cmdi is built.

    A gap that shows up as `executor_unsupported` is a gap someone can act on;
    one that shows up as an empty mapping looks like a decision.
    """
    out = L.crucible_executor(_F(cid=1), _slice(), L.Interpretation("x", 0.5))
    assert out["outcome"] == "executor_unsupported"
    assert "declared but not" in out["detail"]


# --------------------------------------------------------------------------- #
class _Res:
    """Minimal scan result carrying one real file, so a slice has source.

    An empty result makes the loop refuse to ask -- which is correct, and is
    tested separately -- so a fixture that wants to exercise the later stages
    has to give it something to read.
    """
    findings = []
    frameworks = []
    coverage = []
    stats = {}

    class _FA:
        file = "A.java"
        language = "java"
        symbols = []
        flows = []
        guards = []
        sources = []
    facts = [_FA()]


# --------------------------------------------------------------------------- #
# A canonical probe is not proof about a particular finding
# --------------------------------------------------------------------------- #
def test_a_generic_probe_never_becomes_proof_about_a_finding(tmp_path):
    """The probe runs a CANONICAL instance of the shape, not the finding's code.

    So a reproduction says the shape is exploitable in this language and
    sandbox, and nothing about whether this finding is reachable. Writing
    `proven_vulnerable` onto the finding and raising confidence to 0.95 would be
    manufacturing runtime proof for code that was never executed -- which is
    exactly the false-safe's mirror image and just as dishonest.
    """
    import json as _json
    import subprocess as _sp
    f = tmp_path / "f.json"
    out = tmp_path / "out.json"
    _json.dump([{"class_id": 17, "language": "python", "confidence": 0.5,
                 "evidence_tier": "static-inference", "loc": {"file": "a.py",
                 "line": 1}, "fingerprint": "x", "disposition": "investigative",
                 "suppressed": False}], open(f, "w"))
    r = _sp.run([sys.executable, os.path.join(ROOT, "tools", "run_loop.py"),
                 "--crucible", "--findings", str(f), "--out", str(out),
                 "--budget", "1"],
                capture_output=True, text=True, cwd=ROOT, timeout=900)
    assert r.returncode == 0, r.stderr[-400:]
    got = _json.load(open(out))[0]
    rt = got.get("runtime", {})
    assert rt.get("outcome") != "proven_vulnerable", (
        "a canonical probe was recorded as proof about this finding")
    assert rt.get("proves_this_finding") is False
    assert got["confidence"] == 0.5, "a generic probe moved the confidence"
    assert got["evidence_tier"] == "static-inference"
    if rt.get("outcome") == "shape_reproduces":
        assert "did not run this code" in rt.get("means", "")


# --------------------------------------------------------------------------- #
# A slice-derived harness DOES prove something, and refuses when it cannot
# --------------------------------------------------------------------------- #
def test_a_slice_derived_harness_separates_a_function_from_its_fix():
    """The vulnerable function reproduces; its fixed sibling does not.

    This is the difference between a canonical probe and evidence: the code that
    ran is the code the finding is about.
    """
    from prism import slice_harness as SH
    from prism import evidence_slice as ES
    from prism import crucible_transport as CT
    if os.environ.get("PRISM_CRUCIBLE_SRC"):
        os.environ.setdefault(
            "PRISM_HARNESS_STAGE",
            os.path.join(os.environ["PRISM_CRUCIBLE_SRC"], ".harness-stage"))

    def sl(src):
        s = ES.Slice(claim_id="c", claim="?", class_id=17, class_name="",
                     language="python",
                     location={"file": "a.py", "line": 1, "func": "read_file"})
        s.source_excerpts = [{"file": "a.py", "start_line": 1, "text": src,
                              "why": "region", "label_lines_redacted": 0}]
        return s

    vuln = 'def read_file(name):\n    return open(os.path.join("served", name)).read()\n'
    safe = ('def read_file(name):\n'
            '    full = os.path.realpath(os.path.join("served", name))\n'
            '    if not full.startswith(os.path.realpath("served") + os.sep):\n'
            '        return "denied"\n'
            '    return open(full).read()\n')
    ok, _ = CT.vm_available()
    if not ok:
        pytest.skip("CRUCIBLE VM not available")

    hv = SH.build(sl(vuln), "path_traversal", "python")
    hs = SH.build(sl(safe), "path_traversal", "python")
    assert hv.ok and hs.ok, (hv.reason, hs.reason)
    rv = CT.execute(hv.language, hv.files, hv.marker, experiment_id="t-sh-v",
                    timeout_sec=300, budget=1)
    rs = CT.execute(hs.language, hs.files, hs.marker, experiment_id="t-sh-s",
                    timeout_sec=300, budget=1)
    assert rv["outcome"] == "proven_vulnerable", rv
    assert rs["outcome"] == "not_reproduced", rs


def test_an_undriveable_function_fails_to_BUILD_rather_than_reporting_safe():
    """harness_build_failed is PRISM failing, not the code being fine.

    Collapsing it into `not_reproduced` would turn every function with a
    framework dependency into a clean bill of health.
    """
    from prism import slice_harness as SH
    from prism import evidence_slice as ES
    s = ES.Slice(claim_id="c", claim="?", class_id=17, class_name="",
                 language="python", location={"file": "a.py", "line": 1})
    s.source_excerpts = [{"file": "a.py", "start_line": 1, "why": "region",
                          "label_lines_redacted": 0,
                          "text": "def handler(req):\n"
                                  "    return render_template(sanitise(req.path))\n"}]
    h = SH.build(s, "path_traversal", "python")
    assert h.ok is False
    assert "unresolved names" in h.reason
    assert "render_template" in str(h.unresolved)
