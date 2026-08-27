"""The custodian seal must actually work, and must actually withhold.

Two failure modes are being guarded against, and they pull in opposite
directions:

  * a seal that leaks -- the implementation session learns something about the
    holdout and can tune toward it;
  * a seal that is theatre -- a document describing a process nobody can run,
    which is how the previous holdout ended up sealed in prose and spent in
    practice without anyone noticing.

So these tests drive the real tool end to end against a real fixture
repository, and then assert that what the non-custodian commands printed
contains nothing usable.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "seal_holdout2.py")


def _run(args, home, stub, cwd=ROOT):
    env = {**os.environ, "PRISM_HOLDOUT_HOME": home, "PRISM_HOLDOUT_STUB": stub,
           "PYTHONPATH": ROOT}
    return subprocess.run([sys.executable, TOOL, *args], capture_output=True,
                          text=True, env=env, cwd=cwd, timeout=600)


@pytest.fixture
def sandbox():
    """A minimal but VALID pool in the current schema.

    Rewritten when ground truth became executable: the previous fixture handed
    `seal` a bare list with `name`/`commit` and a `ground_truth_rule` of
    "fixture", which the repaired seal refuses -- correctly, because a rule it
    cannot execute cannot score anything. The fixture now builds a real
    two-commit repository so both scan units exist on disk.
    """
    with tempfile.TemporaryDirectory() as d:
        home = os.path.join(d, "home")
        stub = os.path.join(d, "seal.json")
        checkout = os.path.join(home, "checkouts")
        origin = os.path.join(d, "origin")
        os.makedirs(origin)

        # Written out in full rather than derived by string replacement: a
        # substitution that silently failed to match left the two revisions
        # identical and `git commit` then failed with "nothing to commit".
        vuln = textwrap.dedent("""
            package demo;
            import java.sql.*;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class Vuln {
                @GetMapping("/q")
                public void q(@RequestParam String id, Connection c) throws Exception {
                    Statement s = c.createStatement();
                    s.executeQuery("SELECT * FROM t WHERE id='" + id + "'");
                }
            }
        """)
        fixed = textwrap.dedent("""
            package demo;
            import java.sql.*;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class Vuln {
                @GetMapping("/q")
                public void q(@RequestParam String id, Connection c) throws Exception {
                    PreparedStatement s = c.prepareStatement("SELECT * FROM t WHERE id=?");
                    s.setString(1, id);
                    s.executeQuery();
                }
            }
        """)
        assert vuln != fixed
        subprocess.run(["git", "init", "-q"], cwd=origin, check=True)
        with open(os.path.join(origin, "pad.java"), "w") as fh:
            fh.write("// pad\n" * 12_000)
        with open(os.path.join(origin, "Vuln.java"), "w") as fh:
            fh.write(vuln)
        subprocess.run(["git", "add", "-A"], cwd=origin, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "initial"], cwd=origin, check=True)
        vsha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=origin,
                              capture_output=True, text=True).stdout.strip()
        with open(os.path.join(origin, "Vuln.java"), "w") as fh:
            fh.write(fixed)
        subprocess.run(["git", "add", "-A"], cwd=origin, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "fix"], cwd=origin, check=True)
        fsha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=origin,
                              capture_output=True, text=True).stdout.strip()

        cand = {"id": "fixture-app", "repo": "https://example.invalid/fixture-app",
                "vuln_commit": vsha, "fix_commit": fsha, "language": "java",
                "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair",
                "license": "MIT", "path": "Vuln.java", "line": 9,
                "selected": True, "selection_rank": 0, "rejected_for": "",
                "order_key": "0" * 64, "loc": 12_000}
        pool = os.path.join(d, "pool.json")
        with open(pool, "w") as fh:
            json.dump({"format": "prism-holdout-pool/2",
                       "spec_digest": "", "measured": True, "unmet_quotas": [],
                       "source_index_sha256": "a" * 64,
                       "normalised_index_sha256": "b" * 64,
                       "column_map": {}, "dataset_source": "synthetic",
                       "dataset_revision": "v1", "pool_size": 1, "eligible": 1,
                       "candidates": [cand]}, fh)

        for role, sha in (("vulnerable", vsha), ("fixed", fsha)):
            dest = os.path.join(checkout, f"fixture-app__{role}")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            subprocess.run(["git", "clone", "--quiet", origin, dest], check=True)
            subprocess.run(["git", "-C", dest, "checkout", "--quiet", sha], check=True)

        yield {"home": home, "stub": stub, "pool": pool, "repo": origin,
               "sha": vsha, "fix": fsha, "checkout": checkout}


def test_status_before_sealing_says_there_is_no_blind_corpus(sandbox):
    r = _run(["status"], sandbox["home"], sandbox["stub"])
    assert r.returncode == 1
    assert "NOT SEALED" in r.stdout
    assert "no corpus that can support a generalisation claim" in r.stdout


def test_seal_then_status_then_run_then_unseal(sandbox):
    """The whole custodian flow, for real."""
    r = _run(["seal", "--pool", sandbox["pool"], "--custodian", "tester"],
             sandbox["home"], sandbox["stub"])
    assert r.returncode == 0, r.stderr
    assert os.path.exists(sandbox["stub"])

    stub = json.load(open(sandbox["stub"]))
    assert stub["selected_count"] == 1
    assert stub["languages"] == ["java"]
    # Ground truth is derived at seal time and frozen with everything else.
    assert stub["assertion_count"] == 2         # vulnerable + fixed
    assert stub["negative_assertion_count"] == 1
    assert stub["groundtruth_digest"]

    r = _run(["status"], sandbox["home"], sandbox["stub"])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SEALED" in r.stdout and "spec digest matches" in r.stdout

    r = _run(["run", "--checkout", sandbox["checkout"]], sandbox["home"], sandbox["stub"])
    assert r.returncode == 0, r.stderr
    assert "withheld" in r.stdout
    assert "raw digest" in r.stdout and "scored digest" in r.stdout

    r = _run(["unseal"], sandbox["home"], sandbox["stub"])
    assert r.returncode == 0, r.stderr
    assert "UNSEALING" in r.stdout
    # unseal reveals NUMBERS, not identities: at the checkpoint the scored
    # result is what is being disclosed, and candidate names never need to be.
    assert "scored digest" in r.stdout
    assert "investigative_coverage" in r.stdout
    assert "sqli" in r.stdout                       # the per-family breakdown
    assert "TP" in r.stdout and "FN" in r.stdout


def test_run_output_leaks_nothing_about_the_corpus(sandbox):
    """The property the whole design exists for.

    `run` is the command a custodian executes while the implementation session
    is watching. Its output must not contain candidate names, file names, class
    ids or finding counts.
    """
    _run(["seal", "--pool", sandbox["pool"], "--custodian", "tester"],
         sandbox["home"], sandbox["stub"])
    r = _run(["run", "--checkout", sandbox["checkout"]], sandbox["home"], sandbox["stub"])
    assert r.returncode == 0, r.stderr
    blob = r.stdout + r.stderr
    for leak in ("fixture-app", "Vuln.java", "SELECT", "sqli", "class_id",
                 "blocking", "investigative", "TP", "FN"):
        assert leak not in blob, f"run output leaked {leak!r}:\n{blob}"


def test_seal_refuses_to_overwrite_an_existing_seal(sandbox):
    _run(["seal", "--pool", sandbox["pool"], "--custodian", "tester"],
         sandbox["home"], sandbox["stub"])
    r = _run(["seal", "--pool", sandbox["pool"], "--custodian", "tester"],
             sandbox["home"], sandbox["stub"])
    assert r.returncode == 2
    assert "REFUSING" in r.stderr


def test_consultation_budget_is_enforced(sandbox):
    _run(["seal", "--pool", sandbox["pool"], "--custodian", "tester"],
         sandbox["home"], sandbox["stub"])
    first = _run(["run", "--checkout", sandbox["checkout"]], sandbox["home"], sandbox["stub"])
    assert first.returncode == 0
    second = _run(["run", "--checkout", sandbox["checkout"]], sandbox["home"], sandbox["stub"])
    assert second.returncode == 2
    assert "spent" in second.stderr


def test_a_spec_change_voids_the_seal(sandbox):
    """If the scorer or thresholds move, the comparison is meaningless.

    Simulated by rewriting the digest recorded in the stub, which is equivalent
    to the live spec having changed underneath it.
    """
    _run(["seal", "--pool", sandbox["pool"], "--custodian", "tester"],
         sandbox["home"], sandbox["stub"])
    stub = json.load(open(sandbox["stub"]))
    stub["spec_digest"] = "0" * 64
    with open(sandbox["stub"], "w") as fh:
        json.dump(stub, fh)
    r = _run(["status"], sandbox["home"], sandbox["stub"])
    assert r.returncode == 1
    assert "SPEC HAS CHANGED" in r.stdout and "VOID" in r.stdout


def test_run_refuses_when_the_pinned_commit_moved(sandbox):
    _run(["seal", "--pool", sandbox["pool"], "--custodian", "tester"],
         sandbox["home"], sandbox["stub"])
    # Move the CHECKOUT, not the origin: the checkouts are independent clones,
    # and it is drift in what will actually be scanned that must be caught.
    drifted = os.path.join(sandbox["checkout"], "fixture-app__vulnerable")
    with open(os.path.join(drifted, "extra.java"), "w") as fh:
        fh.write("class Extra {}\n")
    subprocess.run(["git", "add", "-A"], cwd=drifted, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "drift"], cwd=drifted, check=True)
    _run(["run", "--checkout", sandbox["checkout"]], sandbox["home"], sandbox["stub"])
    runs = os.path.join(sandbox["home"], "results")
    payload = json.load(open(os.path.join(runs, sorted(os.listdir(runs))[-1])))
    errs = [u.get("error", "") for u in payload["units"].values()]
    assert any(e.startswith("at ") and "pinned" in e for e in errs), errs
