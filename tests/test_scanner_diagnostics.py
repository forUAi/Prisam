"""A statement about the scanner is not a finding about the application.

Class 46 reported

    671 of 909 symbols are not reachable from any entrypoint

on a Spring Boot application, dispositioned `investigative` -- i.e. as a
finding. In a Spring application most symbols are invoked by the framework:
controller dispatch, JPA repository proxies, Jackson accessors, DI-constructed
beans. A 74% unreachable rate measures PRISM's entrypoint model.

Three things gave it away, all present in the output at the time:

  * the finding's own detail conceded it -- "Includes framework-invoked code;
    treat as a review queue, not a delete list";
  * the numbers moved with scan scope -- 671/909, 992/1279, 1523/1868 -- which
    is not how a fact about an application behaves;
  * PRISM already defines the correct channel, `coverage_gap`, documented as
    "what was NOT analysed... never a safe conclusion".

The information is not dropped. It moves channel, which is the difference
between honesty and silence.
"""
from __future__ import annotations

import os
import tempfile
import textwrap

import pytest

from prism import tiers as T
from prism.pipeline import scan
from prism.taxonomy import BY_ID, TAXONOMY


APP = """
package demo;
import org.springframework.web.bind.annotation.*;

@RestController
public class Demo {
    @GetMapping("/a")
    public String a(@RequestParam String q) { return helper(q); }
    private String helper(String s) { return s; }
    // Framework-invoked at runtime, unreachable in a static call graph.
    public void onEvent() { orphanOne(); }
    private void orphanOne() { orphanTwo(); }
    private void orphanTwo() {}
    private void orphanThree() {}
    private void orphanFour() {}
    private void orphanFive() {}
    private void orphanSix() {}
}
"""


@pytest.fixture(scope="module")
def scanned():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "Demo.java"), "w") as fh:
            fh.write(textwrap.dedent(APP))
        yield scan(d, prove_findings=False)


def test_class_46_is_declared_a_scanner_diagnostic():
    assert BY_ID[46].diagnostic
    assert "coverage channel" in BY_ID[46].note


def test_a_diagnostic_class_never_gates_a_build():
    """The property that matters: it cannot reach blocking."""
    for vc in TAXONOMY:
        if not vc.diagnostic:
            continue
        assert T.TIER_CEILING.get("incomplete") == "coverage_gap"


def test_the_reachability_finding_lands_in_the_coverage_channel(scanned):
    c46 = [f for f in scanned.findings if f.class_id == 46]
    if not c46:
        pytest.skip("fixture did not trip the unreachability threshold")
    for f in c46:
        assert f.disposition == "coverage_gap", f.disposition
        assert f.evidence_tier == "incomplete"


def test_it_is_still_visible_not_deleted(scanned):
    """Demotion never deletes. A coverage gap that vanishes is worse than one
    that is mislabelled: the user loses the information entirely."""
    c46 = [f for f in scanned.findings if f.class_id == 46]
    if not c46:
        pytest.skip("fixture did not trip the unreachability threshold")
    assert not c46[0].suppressed
    assert c46[0].detail, "a coverage gap with no explanation is not actionable"


def test_it_does_not_inflate_the_application_finding_count(scanned):
    """A coverage gap is not a finding, by PRISM's own definition."""
    app = [f for f in scanned.findings
           if not f.suppressed and f.disposition in ("blocking", "investigative")]
    gaps = [f for f in scanned.findings
            if not f.suppressed and f.disposition == "coverage_gap"]
    assert all(f.class_id != 46 for f in app)
    if gaps:
        assert all(BY_ID[f.class_id].diagnostic or f.evidence_tier in
                   ("incomplete", "unresolved", "unsupported", "runtime-required")
                   for f in gaps)


def test_the_title_says_whose_limitation_it_is(scanned):
    c46 = [f for f in scanned.findings if f.class_id == 46]
    if not c46:
        pytest.skip("fixture did not trip the unreachability threshold")
    title = c46[0].title.lower()
    assert "analysis coverage" in title
    assert "entrypoint prism resolved" in title or "prism" in title


def test_no_diagnostic_class_is_scored_as_a_detection():
    """The frozen holdout spec excludes class 46 from scoring; the taxonomy tag
    and that exclusion must not drift apart."""
    from corpora.holdout_spec import SCORING_EXCLUSIONS
    for vc in TAXONOMY:
        if vc.diagnostic:
            assert f"class:{vc.id}" in SCORING_EXCLUSIONS, (
                f"class {vc.id} is tagged diagnostic but is not excluded from "
                f"holdout scoring")


# --------------------------------------------------------------------------- #
# Silent partial coverage is the repository-scope version of a harness that
# reports `not_reproduced` without executing: a negative that describes the
# TOOL rather than the code.
#
# Measured before this: a Rust crate with 3 .rs files scanned as its Cargo.toml
# and README -- 42 LOC, zero findings, no diagnostic. That output is
# indistinguishable from a clean repository.
# --------------------------------------------------------------------------- #
def test_unparseable_source_is_declared_not_dropped(tmp_path):
    from prism import scan
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "lib.rs").write_text(
        "pub fn read_it(path: &str) -> String {\n"
        "    std::fs::read_to_string(path).unwrap()\n}\n")
    (tmp_path / "src" / "main.rs").write_text("fn main() { println!(\"x\"); }\n")
    (tmp_path / "Cargo.toml").write_text("[package]\nname = \"x\"\nversion = \"0.1.0\"\n")

    r = scan(str(tmp_path), cache_path=None)
    u = r.stats["unsupported_source"]

    # The source was seen and counted, not silently skipped.
    assert u["by_language"].get("rust") == 2, u
    assert u["analysable_source_files"] == 0, u
    assert u["share_of_source_files"] == 1.0, u

    # And the scan says so loudly enough that an empty result set cannot be
    # read as a clean repository.
    assert r.stats["analysis_degraded"] is True
    assert "lang:rust" in r.stats["lost_capabilities"]
    kinds = [d for d in r.stats["diagnostics"] if d.get("kind") == "language_unsupported"]
    assert kinds and kinds[0]["severity"] == "degraded", kinds
    assert kinds[0]["impact"] == "language_unavailable"


def test_a_minor_unparseable_file_does_not_read_as_a_broken_scan(tmp_path):
    """Severity carries magnitude; impact stays truthful either way.

    One shell script beside a parseable application is a real coverage hole and
    is recorded as one, but it must not present like a repository whose every
    source file is invisible.
    """
    from prism import scan
    for i in range(20):
        (tmp_path / f"m{i}.py").write_text(f"def f{i}(x):\n    return x\n")
    (tmp_path / "deploy.sh").write_text("#!/bin/sh\necho deploying\n")

    r = scan(str(tmp_path), cache_path=None)
    u = r.stats["unsupported_source"]
    assert u["by_language"].get("shell") == 1
    assert u["analysable_source_files"] == 20
    assert u["share_of_source_files"] < 0.10
    kinds = [d for d in r.stats["diagnostics"] if d.get("kind") == "language_unsupported"]
    assert kinds and kinds[0]["severity"] == "warning", kinds
    # Still counted as lost analysis -- the flag means what it says.
    assert kinds[0]["impact"] == "language_unavailable"
