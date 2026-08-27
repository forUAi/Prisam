"""Tier B harnesses must run hermetically and never emit a false 'safe'.

Two properties are pinned here because both failed during development:

1. The harness executed a real shell binary on the host, because `subprocess`
   was not shimmed. A verification tool that runs the thing it is verifying is
   not a verification tool.
2. It adjudicated a shell command line with a SQL parser, which parses cleanly
   and therefore returned "safe" for a live command injection.
"""
import os
import subprocess
import sys

import pytest

from prism import scan
from prism import prove

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "fixtures", "polyrepo")


@pytest.fixture(scope="module")
def harnesses(tmp_path_factory):
    out = tmp_path_factory.mktemp("harness")
    res = scan(FIXTURE, cache_path=None)
    from prism.graph import SPG
    spg = SPG(res.facts)
    paths = []
    for f in res.findings:
        if f.suppressed or f.evidence_tier != "structural-proof":
            continue
        oc = prove.emit_harness(str(out), f, spg, res.facts, repo_root=FIXTURE)
        assert oc is not None, "emit_harness must never return None"
        assert oc.status in ("generated", "unsupported", "failed"), oc.status
        assert not oc.is_safe_claim, "no harness status may assert safety"
        if oc.path:
            paths.append(oc.path)
    return paths


def test_harnesses_are_emitted(harnesses):
    assert harnesses, "no Tier B harness was generated"


def test_harnesses_run_without_executing_real_binaries(harnesses):
    for h in harnesses:
        r = subprocess.run([sys.executable, h], capture_output=True, text=True,
                           timeout=120, cwd=os.path.dirname(h))
        blob = r.stdout + r.stderr
        # ImageMagick is what the fixture's shell sink would invoke for real.
        assert "convert-im6" not in blob, f"{h} executed a real binary:\n{blob[:400]}"
        assert "Traceback" not in blob, f"{h} crashed:\n{blob[:400]}"


def test_no_false_safe_on_non_sql_sinks(harnesses):
    """A shell artifact must not be cleared by the SQL parser."""
    for h in harnesses:
        r = subprocess.run([sys.executable, h], capture_output=True, text=True,
                           timeout=120, cwd=os.path.dirname(h))
        if "sink kind 'exec'" in r.stdout:
            assert r.stdout.startswith("inconclusive"), (
                "shell sink was adjudicated by the SQL oracle")


def test_sql_harness_proves_injection(harnesses):
    """At least one harness must reach a real verdict, or Tier B is decorative."""
    verdicts = []
    for h in harnesses:
        r = subprocess.run([sys.executable, h], capture_output=True, text=True,
                           timeout=120, cwd=os.path.dirname(h))
        verdicts.append(r.stdout)
    assert any(v.startswith("injectable") for v in verdicts), verdicts


def test_unsupported_languages_are_explicit_not_silent():
    """A missing harness must be reported as unsupported, never as nothing."""
    from prism.graph import SPG
    res = scan(FIXTURE, cache_path=None)
    spg = SPG(res.facts)
    lang = {f.file: f.language for f in res.facts}
    seen = {}
    import tempfile
    d = tempfile.mkdtemp()
    for f in res.findings:
        if f.suppressed or f.evidence_tier != "structural-proof":
            continue
        oc = prove.emit_harness(d, f, spg, res.facts, repo_root=FIXTURE)
        assert oc is not None
        seen[oc.status] = seen.get(oc.status, 0) + 1
        # This used to require every non-Python language to be `unsupported`,
        # which encoded the old limitation as a requirement. Generators now
        # exist for Node, Java and Go, so the invariant that actually matters is
        # that the outcome is always structured and never silently absent.
        l = lang.get(f.loc.file)
        if l in ("kotlin", "swift", "ruby", "php"):
            assert oc.status == "unsupported", (
                f"{l} silently produced {oc.status}")
        if oc.status == "unsupported":
            assert oc.reason, "unsupported outcome must carry a reason"
        assert oc.is_safe_claim is False
    assert seen.get("unsupported", 0) > 0
