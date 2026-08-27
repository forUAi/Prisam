"""Five defects found by adversarial review, each pinned so it cannot return.

Every one was demonstrated against the implementation before being fixed. The
demonstrations are kept as the tests, because a regression test written from the
fix tends to test the fix, while one written from the exploit tests the property.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELECT = os.path.join(ROOT, "tools", "holdout2_select.py")
from corpora import holdout_groundtruth as GT      # noqa: E402
from corpora import holdout_score as SC            # noqa: E402


def run(args, env_extra=None):
    env = {**os.environ, "PYTHONPATH": ROOT, **(env_extra or {})}
    return subprocess.run([sys.executable, SELECT, *args], capture_output=True,
                          text=True, env=env, cwd=ROOT, timeout=900)


def F(cid=1, disp="blocking", path="src/T.java", line=10, fp="x"):
    return {"class_id": cid, "disposition": disp,
            "evidence_tier": "structural-proof",
            "loc": {"file": path, "line": line}, "fingerprint": fp,
            "suppressed": False}


# --------------------------------------------------------------------------- #
# 1. A refilled replacement must be cloned, pinned and measured before sealing
# --------------------------------------------------------------------------- #
def _pool_of(n, d, home):
    rows = [{"id": f"c{i:03d}", "repo": f"https://example.invalid/repo{i:03d}",
             "vuln_commit": hashlib.sha1(f"v{i}".encode()).hexdigest(),
             "fix_commit": hashlib.sha1(f"f{i}".encode()).hexdigest(),
             "language": ["java", "python", "go", "javascript"][i % 4],
             "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair",
             "license": "MIT", "path": "A.java", "line": 5} for i in range(n)]
    idx = os.path.join(d, "index.jsonl")
    with open(idx, "w") as fh:
        fh.write("\n".join(json.dumps(r) for r in rows))
    E = {"PRISM_HOLDOUT_HOME": home, "PRISM_HOLDOUT_STUB": os.path.join(d, "s.json")}
    run(["precommit", "--index", idx, "--source", "adv", "--revision", "v1",
         "--custodian", "t"], E)
    run(["normalise", "--index", idx, "--out", os.path.join(d, "n.json")], E)
    run(["select", "--index", os.path.join(d, "n.json"),
         "--out", os.path.join(d, "pool.json")], E)
    return os.path.join(d, "pool.json"), E


def _clone_units(pool_path, co, only=None, tiny=()):
    """Create a pinned checkout for every scan unit of every selected candidate."""
    pool = json.load(open(pool_path))
    for c in pool["candidates"]:
        if not c.get("selected"):
            continue
        if only is not None and c["id"] not in only:
            continue
        for a in GT.derive(c).assertions:
            p = os.path.join(co, a.unit_id.replace("@", "__"))
            if os.path.isdir(p):
                continue
            os.makedirs(p)
            subprocess.run(["git", "init", "-q"], cwd=p, check=True)
            n = 5 if c["id"] in tiny else 12_000
            with open(os.path.join(p, "A.java"), "w") as fh:
                fh.write(f"// {a.role}\n" + "// x\n" * n)
            subprocess.run(["git", "add", "-A"], cwd=p, check=True)
            subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                            "commit", "-qm", a.role], cwd=p, check=True)
            head = subprocess.run(["git", "-C", p, "rev-parse", "HEAD"],
                                  capture_output=True, text=True).stdout.strip()
            if a.role == "vulnerable":
                c["vuln_commit"] = head
            else:
                c["fix_commit"] = head
    with open(pool_path, "w") as fh:
        json.dump(pool, fh)


def test_a_refilled_replacement_is_not_sealable_until_it_is_cloned():
    """The exploit: reject one by size, and the replacement is never checked out.

    Observed before the fix -- c029 rejected by size_bound, c003 refilled in,
    `measured: true`, `unmet_quotas: []`, and c003 had no checkout on disk. The
    pool was sealable with a candidate nobody had ever fetched.
    """
    with tempfile.TemporaryDirectory() as d:
        home = os.path.join(d, "home")
        co = os.path.join(home, "checkouts")
        os.makedirs(co)
        pool_path, E = _pool_of(45, d, home)
        pool = json.load(open(pool_path))
        sel = sorted((c for c in pool["candidates"] if c["selected"]),
                     key=lambda c: c["selection_rank"])
        assert len(sel) == 40, len(sel)
        victim = sel[0]["id"]
        _clone_units(pool_path, co, only={c["id"] for c in sel}, tiny={victim})

        r = run(["measure", "--pool", pool_path, "--checkout", co], E)
        pool = json.load(open(pool_path))
        assert r.returncode == 3, r.stdout
        assert pool["measured"] is False
        assert pool["pending_checkout"], "a refill was taken and not flagged"
        assert "PENDING CHECKOUT" in r.stdout
        # and the replacement genuinely has no checkout
        for cid in pool["pending_checkout"]:
            assert not os.path.isdir(os.path.join(co, f"{cid}__vulnerable"))

        # custodian clones what it asked for; now it completes
        _clone_units(pool_path, co)
        r2 = run(["measure", "--pool", pool_path, "--checkout", co], E)
        pool = json.load(open(pool_path))
        assert r2.returncode == 0, r2.stdout
        assert pool["measured"] is True
        assert not pool["pending_checkout"]
        assert all(c.get("loc") is not None
                   for c in pool["candidates"] if c.get("selected"))


def test_refill_cannot_hand_back_the_candidate_it_just_rejected():
    """Found while fixing the above: `eligible` was computed once, before the
    rejections, so the rule could re-select c029 immediately after rejecting it."""
    with tempfile.TemporaryDirectory() as d:
        home = os.path.join(d, "home")
        co = os.path.join(home, "checkouts")
        os.makedirs(co)
        pool_path, E = _pool_of(45, d, home)
        pool = json.load(open(pool_path))
        sel = sorted((c for c in pool["candidates"] if c["selected"]),
                     key=lambda c: c["selection_rank"])
        victim = sel[0]["id"]
        _clone_units(pool_path, co, only={c["id"] for c in sel}, tiny={victim})
        run(["measure", "--pool", pool_path, "--checkout", co], E)
        pool = json.load(open(pool_path))
        rejected = {c["id"] for c in pool["candidates"] if c.get("rejected_for")}
        refilled = {c["id"] for c in pool["candidates"] if c.get("refilled_at_round")}
        assert victim in rejected
        assert not (rejected & refilled), rejected & refilled


def test_an_underivable_candidate_does_not_pass_the_checkout_gate_vacuously():
    """Also found while fixing: with no derivable ground truth the unit list is
    empty, both loops iterate nothing, and the gate returned ok."""
    import importlib.util as u
    spec = u.spec_from_file_location("h", SELECT)
    m = u.module_from_spec(spec)
    spec.loader.exec_module(m)
    ok, detail = m._checkout_state({"id": "x", "ground_truth_rule": "banana"}, "/tmp")
    assert ok is False
    assert "ground truth" in detail


# --------------------------------------------------------------------------- #
# 2. An assertion with no location is not "matches anywhere"
# --------------------------------------------------------------------------- #
def test_an_unlocated_assertion_cannot_be_satisfied_by_an_unrelated_defect():
    """The exploit: the declared defect is in Target.java and is never detected;
    an UNRELATED same-family defect sits in Other.java in both revisions.

    Before the fix that scored TP=1, FP=1 -- a true positive awarded for a
    vulnerability PRISM did not find, and a false positive charged for one the
    fix never claimed to remove.
    """
    A = [{"unit_id": "c@vulnerable", "family": "sqli", "expect_finding": True,
          "path": "", "line": 0},
         {"unit_id": "c@fixed", "family": "sqli", "expect_finding": False,
          "path": "", "line": 0}]
    unrelated = F(path="src/Other.java", line=900, fp="u")
    s = SC.score(A, {"c@vulnerable": [unrelated], "c@fixed": [unrelated]})
    b = s["tiers"]["blocking"]
    assert (b["tp"], b["fn"], b["fp"], b["tn"]) == (0, 0, 0, 0)
    assert s["completeness"]["assertions_unlocated"] == 2
    assert s["complete"] is False
    assert s["valid_for_gating"] is False


def test_a_located_assertion_still_scores_normally():
    """Matched control: the fix must not disable targeting, only unlocated ones."""
    A = [{"unit_id": "c@vulnerable", "family": "sqli", "expect_finding": True,
          "path": "src/T.java", "line": 10},
         {"unit_id": "c@fixed", "family": "sqli", "expect_finding": False,
          "path": "src/T.java", "line": 10}]
    s = SC.score(A, {"c@vulnerable": [F()], "c@fixed": []})
    b = s["tiers"]["blocking"]
    assert (b["tp"], b["fn"], b["fp"], b["tn"]) == (1, 0, 0, 1)
    assert s["complete"] is True


def test_a_finding_in_the_right_file_but_far_away_does_not_count():
    A = [{"unit_id": "c@vulnerable", "family": "sqli", "expect_finding": True,
          "path": "src/T.java", "line": 10}]
    s = SC.score(A, {"c@vulnerable": [F(line=5000)]})
    assert s["tiers"]["blocking"]["tp"] == 0


# --------------------------------------------------------------------------- #
# 3. The metric must say what it measures
# --------------------------------------------------------------------------- #
def test_unrelated_noise_cannot_move_the_targeted_metric_and_is_reported():
    """20,000 unrelated findings score identically -- which is correct for a
    TARGETED metric and catastrophic if that metric is called precision.

    The numbers are unchanged; what changed is that the report names itself
    `targeted_pair_accuracy`, states that findings elsewhere cannot move it, and
    reports the volume separately.
    """
    A = [{"unit_id": "c@vulnerable", "family": "sqli", "expect_finding": True,
          "path": "src/T.java", "line": 10},
         {"unit_id": "c@fixed", "family": "sqli", "expect_finding": False,
          "path": "src/T.java", "line": 10}]
    noise = [F(cid=8, path=f"src/N{i}.java", line=1, fp=f"n{i}") for i in range(10_000)]
    clean = SC.score(A, {"c@vulnerable": [F()], "c@fixed": []})
    noisy = SC.score(A, {"c@vulnerable": [F()] + noise, "c@fixed": noise},
                     loc_by_unit={"c@fixed": 50_000})

    assert clean["tiers"] == noisy["tiers"]              # targeted, by design
    assert noisy["metric_name"] == "targeted_pair_accuracy"
    assert "NOT whole-repository precision" in noisy["metric_scope"]

    v = noisy["whole_repository_volume"]
    assert v["findings_on_fixed_revisions"] == 10_000
    assert v["findings_per_kloc"] == 200.0
    assert "not a precision measurement" in v["scope"]
    assert clean["whole_repository_volume"]["findings_on_fixed_revisions"] == 0
    assert "NOT precision" in SC.render(noisy)


# --------------------------------------------------------------------------- #
# 5. Scanning less must not look better
# --------------------------------------------------------------------------- #
def test_failed_scan_units_invalidate_the_run_and_bound_the_result():
    """The exploit: four vulnerable units, one detected. Scanning all four gives
    recall 25%; "failing" three gives recall 100%."""
    A = [{"unit_id": f"c{i}@vulnerable", "family": "sqli", "expect_finding": True,
          "path": "src/T.java", "line": 10} for i in range(4)]
    full = SC.score(A, {f"c{i}@vulnerable": ([F()] if i == 0 else [])
                        for i in range(4)})
    partial = SC.score(A, {"c0@vulnerable": [F()]})

    assert full["complete"] is True and full["valid_for_gating"] is True
    assert full["tiers"]["blocking"]["recall"] == 0.25

    assert partial["complete"] is False
    assert partial["valid_for_gating"] is False
    assert partial["completeness"]["assertions_unsupported"] == 3
    # The headline still reads 100% -- and is explicitly bounded at the truth.
    assert partial["tiers"]["blocking"]["recall"] == 1.0
    assert partial["bounds"]["blocking"]["recall_lower_bound"] == 0.25
    assert "NOT VALID FOR GATING" in SC.render(partial)


def test_a_failed_negative_unit_raises_the_fpr_upper_bound():
    """The mirror case: losing a fixed revision must not flatter the FPR."""
    A = [{"unit_id": "c0@fixed", "family": "sqli", "expect_finding": False,
          "path": "src/T.java", "line": 10},
         {"unit_id": "c1@fixed", "family": "sqli", "expect_finding": False,
          "path": "src/T.java", "line": 10}]
    partial = SC.score(A, {"c0@fixed": []})
    assert partial["tiers"]["blocking"]["fpr"] == 0.0
    assert partial["bounds"]["blocking"]["fpr_upper_bound"] == 0.5
    assert partial["valid_for_gating"] is False


# --------------------------------------------------------------------------- #
# 4. Ignored files are checked; vendored ones are not
# --------------------------------------------------------------------------- #
def _repo_with(d, name, files, gitignore=None):
    p = os.path.join(d, name)
    os.makedirs(p, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=p, check=True)
    if gitignore:
        with open(os.path.join(p, ".gitignore"), "w") as fh:
            fh.write(gitignore)
    for rel, body in files.items():
        full = os.path.join(p, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(body)
    subprocess.run(["git", "add", "-A"], cwd=p, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "x"], cwd=p, check=True)
    return p


@pytest.fixture
def tiny_pool():
    with tempfile.TemporaryDirectory() as d:
        pool = os.path.join(d, "pool.json")
        with open(pool, "w") as fh:
            json.dump({"format": "prism-holdout-pool/2", "selected": 1,
                       "candidates": [{
                           "id": "c000",
                           "repo": "https://github.com/distinctiveorg/distinctiveproject",
                           "vuln_commit": "3f9a1c7e5b2d8046",
                           "fix_commit": "7e2b4d9a1c6f3058", "language": "java",
                           "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair",
                           "license": "MIT", "selected": True}]}, fh)
        yield {"dir": d, "pool": pool}


def test_an_ignored_non_vendored_file_is_checked(tiny_pool):
    """The exploit: `.gitignore`d `holdout-notes.txt` holding a candidate URL.

    `--exclude-standard` excluded gitignored paths, so this passed as no leak
    while the handoff claimed ignored files were checked.
    """
    repo = _repo_with(tiny_pool["dir"], "ignored", {}, gitignore="holdout-notes.txt\n")
    with open(os.path.join(repo, "holdout-notes.txt"), "w") as fh:
        fh.write("candidate: https://github.com/distinctiveorg/distinctiveproject\n")
    r = run(["leakcheck", "--pool", tiny_pool["pool"], "--repo", repo])
    assert r.returncode == 1, r.stdout
    assert "holdout-notes.txt" in r.stderr


def test_a_vendored_directory_does_not_make_the_check_unusable(tiny_pool):
    """The reason `--exclude-standard` was there. Vendored trees are excluded by
    PATH, which is the actual source of noise, not by ignore status."""
    repo = _repo_with(tiny_pool["dir"], "vendored", {},
                      gitignore=".venv/\nnode_modules/\n")
    for rel in (".venv/lib/x.py", "node_modules/y/index.js", "__pycache__/z.pyc"):
        full = os.path.join(repo, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write("distinctiveproject distinctiveorg\n")
    r = run(["leakcheck", "--pool", tiny_pool["pool"], "--repo", repo])
    assert r.returncode == 0, r.stdout + r.stderr
    assert "INCLUDING" in r.stdout and "gitignored" in r.stdout


def test_a_forge_hostname_is_not_treated_as_an_owner(tiny_pool):
    """`github.com` appears throughout PRISM's own documentation. A check that
    fires on it is one nobody can use."""
    repo = _repo_with(tiny_pool["dir"], "hostname",
                      {"README.md": "clone from https://github.com/ as usual\n"})
    r = run(["leakcheck", "--pool", tiny_pool["pool"], "--repo", repo])
    assert r.returncode == 0, r.stdout + r.stderr


def test_a_degenerate_commit_prefix_is_not_a_needle():
    """`aaaaaaaaaaaa` matched padding and binary runs. Real prefixes have
    variety; a needle without it is noise."""
    with tempfile.TemporaryDirectory() as d:
        pool = os.path.join(d, "pool.json")
        with open(pool, "w") as fh:
            json.dump({"format": "prism-holdout-pool/2", "selected": 1,
                       "candidates": [{"id": "c", "repo": "https://github.com/o/n",
                                       "vuln_commit": "a" * 40, "fix_commit": "b" * 40,
                                       "language": "java", "cwe": "CWE-89",
                                       "ground_truth_rule": "vuln_fix_pair",
                                       "license": "MIT", "selected": True}]}, fh)
        repo = _repo_with(d, "degenerate", {"pad.txt": "a" * 4000 + "\n"})
        r = run(["leakcheck", "--pool", pool, "--repo", repo])
        assert r.returncode == 0, r.stdout + r.stderr


# --------------------------------------------------------------------------- #
# 6. A location must be derived, or the candidate rejected -- never guessed
# --------------------------------------------------------------------------- #
def _pair_repo(d, name, files_v, files_f):
    """A two-commit repository with an arbitrary vulnerable/fixed diff."""
    p = os.path.join(d, name)
    os.makedirs(p)
    subprocess.run(["git", "init", "-q"], cwd=p, check=True)
    for rel, body in files_v.items():
        full = os.path.join(p, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(body)
    subprocess.run(["git", "add", "-A"], cwd=p, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "v"], cwd=p, check=True)
    v = subprocess.run(["git", "rev-parse", "HEAD"], cwd=p,
                       capture_output=True, text=True).stdout.strip()
    for rel, body in files_f.items():
        full = os.path.join(p, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(body)
    subprocess.run(["git", "add", "-A"], cwd=p, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "f"], cwd=p, check=True)
    f = subprocess.run(["git", "rev-parse", "HEAD"], cwd=p,
                       capture_output=True, text=True).stdout.strip()
    return p, v, f


def test_a_single_changed_source_file_and_hunk_gives_a_line():
    with tempfile.TemporaryDirectory() as d:
        body = "class A {\n" + "  // x\n" * 40 + "  int q() { return 1; }\n}\n"
        fixed = body.replace("int q() { return 1; }", "int q() { return 2; }")
        p, v, f = _pair_repo(d, "one", {"src/A.java": body, "README.md": "hi\n"},
                             {"src/A.java": fixed})
        path, line, prec, why = GT.derive_location_from_diff(p, v, f)
        assert path == "src/A.java", (path, why)
        assert prec == "line" and line > 0, (prec, line, why)


def test_a_single_file_with_several_hunks_gives_a_file_level_location():
    """Real, but weaker -- and recorded as such rather than dressed up."""
    with tempfile.TemporaryDirectory() as d:
        body = "class A {\n" + "".join(f"  int m{i}() {{ return {i}; }}\n"
                                       for i in range(40)) + "}\n"
        fixed = body.replace("int m0() { return 0; }", "int m0() { return 99; }") \
                    .replace("int m30() { return 30; }", "int m30() { return 98; }")
        p, v, f = _pair_repo(d, "hunks", {"src/A.java": body}, {"src/A.java": fixed})
        path, line, prec, why = GT.derive_location_from_diff(p, v, f)
        assert path == "src/A.java"
        assert prec == "file" and line == 0, (prec, line, why)


def test_two_changed_source_files_are_ambiguous_and_produce_nothing():
    """Choosing one would be a guess. A convenient location is worse than none:
    it yields a targeted metric targeted at nothing."""
    with tempfile.TemporaryDirectory() as d:
        p, v, f = _pair_repo(d, "two",
                             {"src/A.java": "class A {}\n", "src/B.java": "class B {}\n"},
                             {"src/A.java": "class A { int x; }\n",
                              "src/B.java": "class B { int y; }\n"})
        path, line, prec, why = GT.derive_location_from_diff(p, v, f)
        assert path == "" and prec == ""
        assert "without guessing" in why, why


def test_a_fix_touching_only_tests_or_docs_is_ambiguous():
    with tempfile.TemporaryDirectory() as d:
        p, v, f = _pair_repo(d, "docs",
                             {"src/A.java": "class A {}\n", "README.md": "a\n"},
                             {"README.md": "b\n",
                              "src/test/ATest.java": "class ATest {}\n"})
        path, _, _, why = GT.derive_location_from_diff(p, v, f)
        assert path == "", why


def test_measure_derives_a_location_or_rejects_the_candidate():
    """End to end through the real tool, both outcomes in one pool."""
    with tempfile.TemporaryDirectory() as d:
        home = os.path.join(d, "home")
        co = os.path.join(home, "checkouts")
        os.makedirs(co)
        good_body = "class A {\n" + "// x\n" * 12_000 + "}\n"
        good, gv, gf = _pair_repo(d, "good", {"src/A.java": good_body},
                                  {"src/A.java": good_body + "// fixed\n"})
        amb, av, af = _pair_repo(d, "amb",
                                 {"src/A.java": good_body, "src/B.java": good_body},
                                 {"src/A.java": good_body + "// f\n",
                                  "src/B.java": good_body + "// f\n"})
        rows = [{"id": "good", "repo": "https://example.invalid/good",
                 "vuln_commit": gv, "fix_commit": gf, "language": "java",
                 "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair",
                 "license": "MIT"},
                {"id": "amb", "repo": "https://example.invalid/amb",
                 "vuln_commit": av, "fix_commit": af, "language": "java",
                 "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair",
                 "license": "MIT"}]
        idx = os.path.join(d, "i.jsonl")
        with open(idx, "w") as fh:
            fh.write("\n".join(json.dumps(r) for r in rows))
        E = {"PRISM_HOLDOUT_HOME": home, "PRISM_HOLDOUT_STUB": os.path.join(d, "s.json")}
        run(["precommit", "--index", idx, "--source", "adv", "--revision", "v1",
             "--custodian", "t"], E)
        run(["normalise", "--index", idx, "--out", os.path.join(d, "n.json")], E)
        pool = os.path.join(d, "pool.json")
        run(["select", "--index", os.path.join(d, "n.json"), "--out", pool], E)

        for origin, cid in ((good, "good"), (amb, "amb")):
            for role, sha in (("vulnerable", None), ("fixed", None)):
                dest = os.path.join(co, f"{cid}__{role}")
                subprocess.run(["git", "clone", "--quiet", origin, dest], check=True)
                target = (gv if cid == "good" else av) if role == "vulnerable" \
                    else (gf if cid == "good" else af)
                subprocess.run(["git", "-C", dest, "checkout", "--quiet", target],
                               check=True)

        run(["measure", "--pool", pool, "--checkout", co], E)
        p = json.load(open(pool))
        by = {c["id"]: c for c in p["candidates"]}
        assert by["good"]["path"] == "src/A.java", by["good"]
        assert by["good"]["location_precision"] in ("line", "file")
        assert by["amb"]["rejected_for"] == "location_underivable", by["amb"]
        assert by["amb"].get("path", "") == "", "an ambiguous case was given a location"


def test_seal_refuses_an_unlocated_assertion():
    """The exploit: a corpus the scorer will necessarily mark ungateable sealed
    cleanly, and `run` then spent the single-run consultation budget on it.
    Verified before the fix: valid_for_gating False, 2 unlocated assertions."""
    with tempfile.TemporaryDirectory() as d:
        SEAL = os.path.join(ROOT, "tools", "seal_holdout2.py")
        pool = os.path.join(d, "pool.json")
        with open(pool, "w") as fh:
            json.dump({"format": "prism-holdout-pool/2", "measured": True,
                       "unmet_quotas": [], "selected": 1,
                       "candidates": [{
                           "id": "nopath", "repo": "https://github.com/o/n",
                           "vuln_commit": "3f9a1c7e5b2d8046",
                           "fix_commit": "7e2b4d9a1c6f3058", "language": "java",
                           "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair",
                           "license": "MIT", "selected": True, "loc": 12_000}]}, fh)
        r = subprocess.run(
            [sys.executable, SEAL, "seal", "--pool", pool, "--custodian", "t"],
            capture_output=True, text=True, cwd=ROOT,
            env={**os.environ, "PYTHONPATH": ROOT,
                 "PRISM_HOLDOUT_HOME": os.path.join(d, "home"),
                 "PRISM_HOLDOUT_STUB": os.path.join(d, "s.json")})
        assert r.returncode == 2, r.stdout
        assert "no location" in r.stderr
        assert "invalid for gating before it started" in r.stderr
        assert not os.path.exists(os.path.join(d, "s.json")), "a seal was written"
