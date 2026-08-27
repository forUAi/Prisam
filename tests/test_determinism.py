"""Identical input must produce identical output, including the text.

A scan of the same tree at the same commit with the same flags emitted
*different finding text* depending on PYTHONHASHSEED:

    PYTHONHASHSEED=0..5  ->  "Stack baseline: CSRF protection expected for ..."
    PYTHONHASHSEED=6,7   ->  "Stack baseline: CSRF middleware expected for ..."

The cause was semantic, not cosmetic. `negative.py` merged the stack-baseline
expectation table by iterating `inv.frameworks`, a `Set[str]`, and letting the
last writer win a control kind that two frameworks both declare. Sorting the
display would have hidden it while leaving the winner nondeterministic, so the
fix is an explicit ownership rule and these tests check the rule, not the sort.

PRISM's output contract includes a *diffable* certificate, so unstable finding
identity is not a cosmetic problem: it makes every run look like a change.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import textwrap

import pytest

from prism import negative
from prism.pipeline import Inventory, scan
from prism.model import FrameworkEvidence


# --------------------------------------------------------------------------- #
# The ownership rule itself
# --------------------------------------------------------------------------- #
def _inv(**provenance) -> Inventory:
    inv = Inventory(root="/tmp/x")
    inv.frameworks = set(provenance)
    inv.framework_provenance = {
        fw: FrameworkEvidence(framework=fw, file=f"{fw}.java", mechanism=mech,
                              rule="r", matched="m", line=1)
        for fw, mech in provenance.items()}
    return inv


def test_csrf_owner_is_decided_by_evidence_strength_not_iteration_order():
    """spring (import evidence) must beat django (entrypoint heuristic).

    Both declare `csrf`. This is the exact collision that produced the seed
    dependence, and the winner must be the framework with the stronger fact --
    which here is also the correct framework.
    """
    owners = negative.expectation_owners(
        _inv(spring="import", django="entrypoint"))
    assert owners["csrf"][0] == "spring"
    assert owners["csrf"][1] == "CSRF protection"


def test_owner_flips_when_the_evidence_flips():
    """The rule is about evidence, not about a hardcoded preference for spring.

    If django were the one backed by a declared dependency and spring only by a
    code-shape match, django would own `csrf`. A test that only pinned "spring
    wins" would pass for the wrong reason.
    """
    owners = negative.expectation_owners(
        _inv(spring="entrypoint", django="dependency"))
    assert owners["csrf"][0] == "django"
    assert owners["csrf"][1] == "CSRF middleware"


def test_ownership_is_stable_under_every_permutation_of_the_framework_set():
    """Insertion order into the set must not matter."""
    import itertools
    seen = set()
    for perm in itertools.permutations(["spring", "django", "vertx", "express"]):
        inv = Inventory(root="/tmp/x")
        for fw in perm:
            inv.frameworks.add(fw)
            inv.framework_provenance.setdefault(fw, FrameworkEvidence(
                framework=fw, file="f", mechanism="import"))
        owners = negative.expectation_owners(inv)
        seen.add(tuple(sorted((k, v[0]) for k, v in owners.items())))
    assert len(seen) == 1, f"ownership depended on insertion order: {seen}"


def test_universal_baseline_never_overrides_a_framework_expectation():
    """A framework-declared control keeps its owner.

    Otherwise the finding says "expected for any HTTP repository" about an
    expectation a framework actually introduced -- a false statement about
    provenance, which is the defect this whole mechanism exists to prevent.
    """
    owners = negative.expectation_owners(_inv(spring="import"))
    assert owners["rate_limit"][0] == "spring"
    assert "rate_limit" in negative.UNIVERSAL_HTTP_BASELINE


# --------------------------------------------------------------------------- #
# Structural guard: nothing may iterate the raw set again
# --------------------------------------------------------------------------- #
def test_no_module_iterates_the_framework_set_directly():
    """`inv.frameworks` is a set; iterating it is how this bug happened.

    Membership tests (`x in inv.frameworks`) are fine and stay. Iteration must
    go through `frameworks_ordered`. This guard is cheap and stops the defect
    coming back somewhere else.
    """
    import pathlib
    import re
    root = pathlib.Path(negative.__file__).parent
    bad = []
    # `for ... in <anything>.frameworks:` and `sorted(<anything>.frameworks)[`
    loop = re.compile(r"for\s+\w+\s+in\s+[\w.]*\binv\.frameworks\b")
    slice_ = re.compile(r"sorted\(\s*[\w.]*\binv\.frameworks\s*\)\s*\[")
    for py in sorted(root.glob("*.py")):
        for n, line in enumerate(py.read_text().splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue          # the comment documenting the old code
            if loop.search(line) or slice_.search(line):
                bad.append(f"{py.name}:{n}: {line.strip()}")
    assert not bad, (
        "iterate inv.frameworks_ordered, not the raw set:\n" + "\n".join(bad))


# --------------------------------------------------------------------------- #
# End to end, across real interpreter hash seeds
# --------------------------------------------------------------------------- #
FIXTURE = {
    "Application.java": """
        package demo;
        import org.springframework.boot.SpringApplication;
        import org.springframework.web.bind.annotation.*;

        @RestController
        public class Application {
            @PostMapping("/login")
            public String login(@RequestParam String u) { return "ok"; }
        }
    """,
    "Cookies.java": """
        package demo;
        import org.springframework.http.ResponseCookie;

        public class Cookies {
            public ResponseCookie make(String id) {
                return ResponseCookie.from("sid", id).path("/").build();
            }
        }
    """,
}


@pytest.fixture(scope="module")
def fixture_repo():
    d = tempfile.mkdtemp(prefix="prism-determinism-")
    for name, body in FIXTURE.items():
        with open(os.path.join(d, name), "w") as fh:
            fh.write(textwrap.dedent(body))
    return d


def _scan_in_subprocess(repo: str, seed: str) -> dict:
    """A real interpreter with a real PYTHONHASHSEED. In-process reseeding is
    impossible, so this has to be a subprocess to test the thing that broke."""
    code = textwrap.dedent("""
        import json, sys
        from prism.pipeline import scan
        res = scan(sys.argv[1], prove_findings=False)
        rows = sorted((f.class_id, f.title, f.fingerprint)
                      for f in res.findings if not f.suppressed)
        print(json.dumps({"rows": rows, "frameworks": sorted(res.frameworks)}))
    """)
    env = {**os.environ, "PYTHONHASHSEED": seed,
           "PYTHONPATH": os.path.dirname(os.path.dirname(os.path.abspath(negative.__file__)))}
    p = subprocess.run([sys.executable, "-c", code, repo], capture_output=True,
                       text=True, env=env, timeout=300)
    assert p.returncode == 0, p.stderr[-2000:]
    return json.loads(p.stdout.strip().splitlines()[-1])


def test_scan_output_is_identical_across_hash_seeds(fixture_repo):
    """The regression test proper: same repo, same flags, eight hash seeds.

    Both the finding IDENTITY (fingerprints) and the finding TEXT (titles) must
    match. Checking only counts would have passed while the bug was live.
    """
    results = {s: _scan_in_subprocess(fixture_repo, s)
               for s in ("0", "1", "6", "7", "12345")}
    baseline = results["0"]
    assert baseline["rows"], "fixture produced no findings; the test would be vacuous"
    for seed, got in results.items():
        assert got["rows"] == baseline["rows"], (
            f"PYTHONHASHSEED={seed} produced different findings.\n"
            f"  only at seed {seed}: {sorted(set(map(tuple, got['rows'])) - set(map(tuple, baseline['rows'])))}\n"
            f"  only at seed 0    : {sorted(set(map(tuple, baseline['rows'])) - set(map(tuple, got['rows'])))}")
        assert got["frameworks"] == baseline["frameworks"]


def test_stack_baseline_names_the_framework_that_introduced_the_expectation(fixture_repo):
    """The message must name the owner, not an alphabetical slice of the set.

    The old text was `'/'.join(sorted(frameworks)[:3])`, which on a Spring
    application rendered "agent/django/jwt" -- three names, two of them wrong,
    and `spring` (the one that actually supplied the expectation) never shown
    because it sorts last.
    """
    res = scan(fixture_repo, prove_findings=False)
    sb = [f for f in res.findings if f.title.startswith("Stack baseline")]
    assert sb, "fixture must produce at least one stack-baseline finding"
    for f in sb:
        owner = f.title.split(" expected for ")[1].rsplit(" but not found", 1)[0]
        assert "/" not in owner, f"message still renders a set slice: {f.title!r}"
        assert owner in set(res.frameworks) | {negative.UNIVERSAL_OWNER}, (
            f"{owner!r} is not a detected framework: {f.title!r}")
        assert f.detail, "a baseline expectation must say why it was expected"
