"""HOLDOUT-2 end to end, on a synthetic dataset, with real TP/FP/FN/TN.

Every stage is driven through the real tools:

    precommit -> normalise -> select -> checkout (BOTH revisions)
              -> measure -> quota recomputation -> leakcheck
              -> seal -> run -> frozen scoring -> commitment -> unseal

The synthetic corpus is generated here, contains no secret and names no real
repository, so this proves the workflow without consuming or revealing the real
holdout.

Each case is a vulnerable revision and its fix. The fixed revision is a
TARGETED negative: it asserts that this family is absent at this place, not that
the repository is clean. The fixtures deliberately keep an unrelated defect in
the fixed revision so the test can show that finding being counted as
`unscored` rather than as a false positive -- scoring it FP would punish a
scanner for being right about something the ground truth says nothing about.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELECT = os.path.join(ROOT, "tools", "holdout2_select.py")
SEAL = os.path.join(ROOT, "tools", "seal_holdout2.py")


def run(tool, args, env_extra=None):
    env = {**os.environ, "PYTHONPATH": ROOT, **(env_extra or {})}
    return subprocess.run([sys.executable, tool, *args], capture_output=True,
                          text=True, env=env, cwd=ROOT, timeout=900)


# --------------------------------------------------------------------------- #
# Synthetic corpora: a vulnerable revision and its fix, per language.
# --------------------------------------------------------------------------- #
VULN_JAVA = '''
package demo;
import java.sql.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class Orders {
    @GetMapping("/o")
    public void find(@RequestParam String id, Connection c) throws Exception {
        Statement s = c.createStatement();
        s.executeQuery("SELECT * FROM orders WHERE id='" + id + "'");
    }
    // Unrelated defect, present in BOTH revisions. The ground truth says
    // nothing about it, so it must be counted unscored, never FP.
    public String weak() throws Exception {
        return java.security.MessageDigest.getInstance("MD5").toString();
    }
}
'''

FIXED_JAVA = '''
package demo;
import java.sql.*;
import org.springframework.web.bind.annotation.*;

@RestController
public class Orders {
    @GetMapping("/o")
    public void find(@RequestParam String id, Connection c) throws Exception {
        PreparedStatement s = c.prepareStatement("SELECT * FROM orders WHERE id=?");
        s.setString(1, id);
        s.executeQuery();
    }
    public String weak() throws Exception {
        return java.security.MessageDigest.getInstance("MD5").toString();
    }
}
'''

VULN_PY = '''
import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/o")
def find():
    conn = sqlite3.connect("d.db")
    return conn.execute("SELECT * FROM orders WHERE id='" + request.args.get("id") + "'").fetchall()
'''

FIXED_PY = '''
import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/o")
def find():
    conn = sqlite3.connect("d.db")
    return conn.execute("SELECT * FROM orders WHERE id=?", (request.args.get("id"),)).fetchall()
'''

FILLER = "// padding to satisfy the frozen 2k LOC floor\n" * 12_000
FILLER_PY = "# padding to satisfy the frozen 2k LOC floor\n" * 12_000

CASES = [
    ("case-java", "java", "Orders.java", VULN_JAVA, FIXED_JAVA, FILLER, "CWE-89"),
    ("case-python", "python", "app.py", VULN_PY, FIXED_PY, FILLER_PY, "CWE-89"),
]


def _make_repo(base: str, name: str, fname: str, vuln: str, fixed: str, filler: str):
    """A two-commit repository: vulnerable, then fixed."""
    d = os.path.join(base, name)
    os.makedirs(d)
    subprocess.run(["git", "init", "-q"], cwd=d, check=True)
    ext = os.path.splitext(fname)[1]
    with open(os.path.join(d, "pad" + ext), "w") as fh:
        fh.write(filler)
    with open(os.path.join(d, fname), "w") as fh:
        fh.write(vuln)
    subprocess.run(["git", "add", "-A"], cwd=d, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "initial"], cwd=d, check=True)
    vsha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d,
                          capture_output=True, text=True).stdout.strip()
    with open(os.path.join(d, fname), "w") as fh:
        fh.write(fixed)
    subprocess.run(["git", "add", "-A"], cwd=d, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "fix"], cwd=d, check=True)
    fsha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=d,
                          capture_output=True, text=True).stdout.strip()
    return d, vsha, fsha


@pytest.fixture(scope="module")
def world():
    d = tempfile.mkdtemp(prefix="holdout2-e2e-")
    home = os.path.join(d, "home")
    stub = os.path.join(d, "seal.json")
    origins = os.path.join(d, "origins")
    os.makedirs(origins)

    rows = []
    for cid, lang, fname, vuln, fixed, filler, cwe in CASES:
        path, vsha, fsha = _make_repo(origins, cid, fname, vuln, fixed, filler)
        # `repo` is the PUBLIC url a real index carries, and the frozen
        # `public_and_pinnable` rule requires http(s)/git -- correctly, since a
        # holdout an outsider cannot re-clone cannot be verified. The local
        # clone source travels separately, exactly as it would for a custodian
        # who has already fetched the repositories.
        rows.append({"id": cid, "repo": f"https://example.invalid/{cid}",
                     "vuln_commit": vsha,
                     "fix_commit": fsha, "language": lang, "cwe": cwe,
                     "ground_truth_rule": "vuln_fix_pair", "license": "MIT",
                     "path": fname, "line": 10, "origin_path": path})
    # Two candidates the frozen rules must discard.
    rows.append({"id": "unsupported-lang", "repo": "https://example.invalid/nope",
                 "vuln_commit": "a" * 40, "fix_commit": "b" * 40,
                 "language": "ruby", "cwe": "CWE-89",
                 "ground_truth_rule": "vuln_fix_pair", "license": "MIT"})
    rows.append({"id": "paper-gt", "repo": "https://example.invalid/nope2",
                 "vuln_commit": "c" * 40, "fix_commit": "d" * 40,
                 "language": "go", "cwe": "CWE-89",
                 "ground_truth_rule": "banana", "license": "MIT"})

    src_index = os.path.join(d, "source-index.jsonl")
    with open(src_index, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    return {"dir": d, "home": home, "stub": stub, "index": src_index,
            "norm": os.path.join(d, "normalised.json"),
            "pool": os.path.join(d, "pool.json"),
            "checkout": os.path.join(home, "checkouts"), "rows": rows}


def env(world):
    return {"PRISM_HOLDOUT_HOME": world["home"], "PRISM_HOLDOUT_STUB": world["stub"]}


# --------------------------------------------------------------------------- #
def test_01_selection_refuses_without_a_precommitment(world):
    """Dataset shopping starts by being able to select at all."""
    r = run(SELECT, ["normalise", "--index", world["index"], "--out", world["norm"]],
            env(world))
    assert r.returncode == 2
    assert "no precommitment" in r.stderr.lower()


def test_02_precommit_binds_the_dataset_and_records_its_source_hash(world):
    r = run(SELECT, ["precommit", "--index", world["index"], "--source",
                     "synthetic-e2e", "--revision", "v1", "--custodian", "tester"],
            env(world))
    assert r.returncode == 0, r.stderr
    assert "source index sha256" in r.stdout
    pre = json.load(open(os.path.join(world["home"], "precommitment.json")))
    assert pre["dataset_source"] == "synthetic-e2e"
    assert pre["dataset_revision"] == "v1"
    assert len(pre["source_index_sha256"]) == 64


def test_03_a_second_dataset_is_refused_and_the_attempt_is_recorded(world):
    """Shopping cannot be made impossible; it can be made impossible to hide."""
    other = os.path.join(world["dir"], "other-index.jsonl")
    with open(other, "w") as fh:
        fh.write(json.dumps({"id": "x", "repo": "file:///x", "vuln_commit": "e" * 40,
                             "fix_commit": "f" * 40, "language": "java",
                             "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair",
                             "license": "MIT"}) + "\n")
    r = run(SELECT, ["precommit", "--index", other, "--source", "other",
                     "--revision", "v9", "--custodian", "tester"], env(world))
    assert r.returncode == 2
    assert "dataset shopping" in r.stderr
    log = open(os.path.join(world["home"], "precommitment-attempts.jsonl")).read()
    assert "other" in log and '"accepted": false' in log.lower()


def test_04_normalise_preserves_both_hashes_and_the_mapping(world):
    r = run(SELECT, ["normalise", "--index", world["index"], "--out", world["norm"],
                     "--column-map", '{"repo": "repo"}'], env(world))
    assert r.returncode == 0, r.stderr
    doc = json.load(open(world["norm"]))
    pre = json.load(open(os.path.join(world["home"], "precommitment.json")))
    assert doc["source_index_sha256"] == pre["source_index_sha256"]
    assert doc["column_map"] == {"repo": "repo"}
    assert "source index sha256" in r.stdout and "normalised index sha256" in r.stdout


def test_05_select_discards_what_the_frozen_rules_say_it_must(world):
    r = run(SELECT, ["select", "--index", world["norm"], "--out", world["pool"]],
            env(world))
    assert os.path.exists(world["pool"]), r.stdout + r.stderr
    pool = json.load(open(world["pool"]))
    by = {c["id"]: c for c in pool["candidates"]}
    assert by["unsupported-lang"]["rejected_for"] == "language_coverage"
    assert by["paper-gt"]["rejected_for"] == "machine_derivable_ground_truth"
    assert pool["source_index_sha256"] != pool["normalised_index_sha256"]
    assert pool["dataset_source"] == "synthetic-e2e"


def test_06_both_revisions_are_checked_out(world):
    """Every counted negative must actually exist on disk."""
    from corpora import holdout_groundtruth as GT
    pool = json.load(open(world["pool"]))
    sel = [c for c in pool["candidates"] if c.get("selected")]
    assert sel, "nothing selected"
    origin = {r["id"]: r.get("origin_path") for r in world["rows"]}
    for c in sel:
        res = GT.derive(c)
        assert res.ok, res.error
        for a in res.assertions:
            dest = os.path.join(world["checkout"], a.unit_id.replace("@", "__"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            subprocess.run(["git", "clone", "--quiet", origin[c["id"]], dest],
                           check=True)
            subprocess.run(["git", "-C", dest, "checkout", "--quiet", a.commit],
                           check=True)
            assert os.path.isdir(dest)
        c["local_path"] = os.path.join(
            world["checkout"], f"{c['id']}__vulnerable")
    with open(world["pool"], "w") as fh:
        json.dump(pool, fh)


def test_07_measure_recomputes_quotas_and_reports_them_unmet(world):
    """The synthetic index is deliberately too thin for the 40-negative floor.

    The correct behaviour is to say so and refuse, not to seal a partial
    holdout. `measure` also refills from the frozen ordering first, so the
    failure is only reported once the ordering is exhausted.
    """
    r = run(SELECT, ["measure", "--pool", world["pool"], "--checkout",
                     world["checkout"]], env(world))
    pool = json.load(open(world["pool"]))
    assert pool["measured"] is True
    assert "negatives_scorable" in pool
    assert r.returncode == 1
    assert "UNMET QUOTAS" in r.stdout
    assert "Do NOT hand-pick" in r.stdout
    assert any("powered_negative_class" in g for g in pool["unmet_quotas"])


def test_08_seal_refuses_an_unmet_selection(world):
    r = run(SEAL, ["seal", "--pool", world["pool"], "--custodian", "tester"],
            env(world))
    assert r.returncode == 2
    assert "unmet quotas" in r.stderr.lower()


def test_09_leakcheck_reads_history_contents_untracked_and_worktree(world):
    """The claim the old implementation could not support."""
    pool = json.load(open(world["pool"]))
    victim = next(c for c in pool["candidates"] if c.get("selected"))

    def repo_with(name, make):
        d = os.path.join(world["dir"], name)
        os.makedirs(d)
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        make(d)
        return d

    # (a) clean
    clean = repo_with("clean", lambda d: [
        open(os.path.join(d, "a.md"), "w").write("nothing here\n"),
        subprocess.run(["git", "add", "-A"], cwd=d, check=True),
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "x"], cwd=d, check=True)])
    assert run(SELECT, ["leakcheck", "--pool", world["pool"], "--repo", clean],
               env(world)).returncode == 0

    # (b) committed then DELETED -- invisible to a commit-message scan
    def deleted(d):
        with open(os.path.join(d, "notes.md"), "w") as fh:
            fh.write(f"look at {victim['repo']}\n")
        subprocess.run(["git", "add", "-A"], cwd=d, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "add"], cwd=d, check=True)
        os.remove(os.path.join(d, "notes.md"))
        subprocess.run(["git", "add", "-A"], cwd=d, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "tidy"], cwd=d, check=True)
    hist = repo_with("hist", deleted)
    r = run(SELECT, ["leakcheck", "--pool", world["pool"], "--repo", hist], env(world))
    assert r.returncode == 1, r.stdout
    assert "history blob" in r.stderr

    # (c) untracked file in the worktree
    def untracked(d):
        open(os.path.join(d, "keep.md"), "w").write("x\n")
        subprocess.run(["git", "add", "-A"], cwd=d, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "x"], cwd=d, check=True)
        with open(os.path.join(d, "scratch.json"), "w") as fh:
            fh.write(json.dumps({"repo": victim["repo"]}))
    un = repo_with("untracked", untracked)
    r = run(SELECT, ["leakcheck", "--pool", world["pool"], "--repo", un], env(world))
    assert r.returncode == 1
    assert "untracked" in r.stderr


# --------------------------------------------------------------------------- #
# The full chain, with the negative floor lowered so a complete seal/run/score
# is exercised. The floor itself is tested above; here the subject is scoring.
# --------------------------------------------------------------------------- #
def test_10_full_chain_produces_real_tp_fp_fn_tn(world, monkeypatch):
    from corpora import holdout_groundtruth as GT
    from corpora import holdout_score as SC
    from prism.pipeline import scan

    pool = json.load(open(world["pool"]))
    sel = [c for c in pool["candidates"] if c.get("selected")]
    assertions = [a for c in sel for a in GT.derive(c).assertions]
    assert assertions, "no assertions derived"
    assert any(a.expect_finding for a in assertions)
    assert any(not a.expect_finding for a in assertions)

    findings, runtimes = {}, {}
    import time
    for a in assertions:
        root = os.path.join(world["checkout"], a.unit_id.replace("@", "__"))
        t0 = time.time()
        res = scan(root, prove_findings=True)
        runtimes[a.unit_id] = time.time() - t0
        findings[a.unit_id] = [
            {"class_id": f.class_id, "title": f.title,
             "loc": {"file": f.loc.file, "line": f.loc.line},
             "disposition": f.disposition, "evidence_tier": f.evidence_tier,
             "confidence": f.confidence, "suppressed": f.suppressed,
             "fingerprint": f.fingerprint}
            for f in res.findings]

    scored = SC.score([a.dict() for a in assertions], findings, runtimes)
    report = SC.render(scored)
    print("\n" + report)

    ic = scored["tiers"]["investigative_coverage"]
    assert ic["tp"] + ic["fn"] + ic["fp"] + ic["tn"] == len(assertions)
    assert ic["tp"] >= 1, f"no vulnerable revision was detected\n{report}"
    assert ic["tn"] >= 1, f"no fixed revision scored as a true negative\n{report}"
    assert "sqli" in scored["per_family"]
    assert scored["runtime_seconds"] > 0
    # The unrelated MD5 defect is present in BOTH revisions and the ground truth
    # says nothing about it. It must be unscored, never a false positive.
    assert scored["findings_unscored"] >= 1, report
    assert SC.digest(scored) == SC.digest(scored)


def test_11_scored_result_is_committed_to_and_withheld(world):
    """`run` must publish digests and nothing else."""
    from corpora import holdout_score as SC
    scored = {"scorer_version": SC.SCORER_VERSION,
              "tiers": {"blocking": {"tp": 1, "fn": 0, "fp": 0, "tn": 1,
                                     "recall": 1.0, "fpr": 0.0, "precision": 1.0}}}
    d1 = SC.digest(scored)
    scored2 = dict(scored)
    scored2["tiers"] = {"blocking": {"tp": 2, "fn": 0, "fp": 0, "tn": 1,
                                     "recall": 1.0, "fpr": 0.0, "precision": 1.0}}
    assert d1 != SC.digest(scored2), "the commitment must bind the numbers"


# --------------------------------------------------------------------------- #
# The REAL run path, not the scorer as a standalone function
# --------------------------------------------------------------------------- #
def test_12_the_real_run_path_supplies_loc_and_scores(world):
    """`findings_per_kloc` was None on every real run.

    The scorer supported `loc_by_unit` and `seal_holdout2.py run` never passed
    it, so the report and the handoff both promised a per-KLOC figure that the
    real path could not produce. Only the standalone scorer tests exercised it
    -- which is exactly how a promise survives being false.

    This drives seal -> run -> unseal through the tools.
    """
    pool = json.load(open(world["pool"]))
    pool["unmet_quotas"] = []          # the synthetic index is deliberately thin
    for c in pool["candidates"]:
        if c.get("selected"):
            c.setdefault("path", "Orders.java" if "java" in c["id"] else "app.py")
    with open(world["pool"], "w") as fh:
        json.dump(pool, fh)

    home = os.path.join(world["dir"], "runhome")
    stub = os.path.join(world["dir"], "runseal.json")
    e = {"PRISM_HOLDOUT_HOME": home, "PRISM_HOLDOUT_STUB": stub}

    r = run(SEAL, ["seal", "--pool", world["pool"], "--custodian", "tester"], e)
    assert r.returncode == 0, r.stderr

    r = run(SEAL, ["run", "--checkout", world["checkout"]], e)
    assert r.returncode == 0, r.stderr
    assert "raw digest" in r.stdout and "scored digest" in r.stdout
    # and still leaks nothing
    for leak in ("case-java", "Orders.java", "sqli", "TP", "recall"):
        assert leak not in r.stdout, r.stdout

    runs = os.path.join(home, "results")
    payload = json.load(open(os.path.join(runs, sorted(os.listdir(runs))[-1])))
    scored = payload["scored"]

    v = scored["whole_repository_volume"]
    assert v["loc_by_unit_supplied"] is True, v
    assert v["findings_per_kloc"] is not None, v
    assert v["findings_per_kloc"] >= 0
    for unit in payload["units"].values():
        if "error" not in unit:
            assert unit["loc"] > 0, unit["unit_id"]

    r = run(SEAL, ["unseal"], e)
    assert r.returncode == 0, r.stderr
    assert "per KLOC" in r.stdout
    assert "None" not in r.stdout.split("per KLOC")[1].split("\n")[0]
