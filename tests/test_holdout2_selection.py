"""The custodian must not be able to choose, and neither must PRISM.

A holdout selected by someone who read the candidates is not blind, and a
holdout selected by a well-meaning custodian applying taste is blind only until
the taste correlates with something. Two holdouts have already been consumed;
the cost of a third being quietly non-independent is that no generalisation
number PRISM produces means anything.

So selection is executable: given the same dataset index, the same candidates
come out, on any machine, with no seed and no clock. These tests drive the real
tool end to end on a synthetic index and then check the two properties that
matter -- the result is reproducible, and nothing about it reaches PRISM.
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
SEAL = os.path.join(ROOT, "tools", "seal_holdout2.py")


def run(tool, args, env_extra=None, cwd=ROOT):
    env = {**os.environ, "PYTHONPATH": ROOT, **(env_extra or {})}
    return subprocess.run([sys.executable, tool, *args], capture_output=True,
                          text=True, env=env, cwd=cwd, timeout=600)


def _index_rows():
    """A synthetic index. Deliberately mixed: eligible entries, entries that
    fail each frozen rule, and one previously-used corpus that must be excluded
    however attractive it looks."""
    rows = []
    for i in range(60):
        rows.append({
            "id": f"case{i:03d}",
            "repo": f"https://github.com/synthorg{i:03d}/synthproject{i:03d}",
            "vuln_commit": hashlib.sha1(f"v{i}".encode()).hexdigest(),
            "fix_commit": hashlib.sha1(f"f{i}".encode()).hexdigest(),
            "language": ["java", "python", "javascript", "go"][i % 4],
            "cwe": f"CWE-{[89, 79, 22, 78][i % 4]}",
            "ground_truth_rule": "vuln_fix_pair",
            "license": ["MIT", "Apache-2.0", "BSD-3-Clause"][i % 3],
            # Supplied explicitly: this file's subject is selection and sealing,
            # not location derivation. The derivation rule and its refusals are
            # exercised in test_holdout2_adversarial.py against real diffs.
            "path": "src/A.java", "line": 10,
            "source": "synthetic",
        })
    rows += [
        {"id": "used", "repo": "https://github.com/WebGoat/WebGoat",
         "vuln_commit": "a" * 40, "fix_commit": "b" * 40, "language": "java",
         "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair", "license": "GPL-2.0",
         "source": "synthetic"},
        {"id": "nogt", "repo": "https://github.com/example/nogt",
         "vuln_commit": "c" * 40, "fix_commit": "", "language": "go",
         "cwe": "", "ground_truth_rule": "none", "license": "MIT",
         "source": "synthetic"},
        {"id": "nopin", "repo": "not-a-url",
         "vuln_commit": "HEAD", "fix_commit": "", "language": "python",
         "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair", "license": "MIT",
         "source": "synthetic"},
        {"id": "badlic", "repo": "https://github.com/example/badlic",
         "vuln_commit": "d" * 40, "fix_commit": "e" * 40, "language": "java",
         "cwe": "CWE-79", "ground_truth_rule": "vuln_fix_pair",
         "license": "Proprietary", "source": "synthetic"},
    ]
    return rows


@pytest.fixture
def workspace():
    with tempfile.TemporaryDirectory() as d:
        idx = os.path.join(d, "index.jsonl")
        with open(idx, "w") as fh:
            for r in _index_rows():
                fh.write(json.dumps(r) + "\n")
        yield {"dir": d, "index": idx,
               "norm": os.path.join(d, "normalised.json"),
               "pool": os.path.join(d, "pool.json"),
               "home": os.path.join(d, "home"),
               "stub": os.path.join(d, "seal.json")}


def _precommit(ws, home=None, stub=None):
    return run(SELECT, ["precommit", "--index", ws["index"], "--source",
                        "synthetic", "--revision", "v1", "--custodian", "t"],
               {"PRISM_HOLDOUT_HOME": home or ws["home"],
                "PRISM_HOLDOUT_STUB": stub or ws["stub"]})


def _normalise_and_select(ws, out=None, env_extra=None):
    e = env_extra or {"PRISM_HOLDOUT_HOME": ws["home"], "PRISM_HOLDOUT_STUB": ws["stub"]}
    _precommit(ws, e["PRISM_HOLDOUT_HOME"], e["PRISM_HOLDOUT_STUB"])
    r = run(SELECT, ["normalise", "--index", ws["index"], "--out", ws["norm"]], e)
    assert r.returncode == 0, r.stderr
    r = run(SELECT, ["select", "--index", ws["norm"], "--out", out or ws["pool"]], e)
    return r


# --------------------------------------------------------------------------- #
def test_the_frozen_rules_reject_exactly_what_they_say(workspace):
    r = _normalise_and_select(workspace)
    assert r.returncode == 0, r.stdout + r.stderr
    payload = json.load(open(workspace["pool"]))
    by_id = {c["id"]: c for c in payload["candidates"]}
    assert by_id["used"]["rejected_for"] == "not_previously_used"
    assert by_id["nogt"]["rejected_for"] == "machine_derivable_ground_truth"
    assert by_id["nopin"]["rejected_for"] == "public_and_pinnable"
    assert by_id["badlic"]["rejected_for"] == "license_permits_local_analysis"


def test_a_previously_used_corpus_cannot_be_selected(workspace):
    """A holdout overlapping a tuned corpus measures memorisation."""
    _normalise_and_select(workspace)
    payload = json.load(open(workspace["pool"]))
    for c in payload["candidates"]:
        if c.get("selected"):
            assert "webgoat" not in c["repo"].lower()


def test_selection_is_reproducible_across_runs_and_hash_seeds(workspace):
    """The property the whole design buys.

    Two runs, different PYTHONHASHSEED, must produce the same candidates in the
    same order. If selection moved with the process, "deterministic" would be a
    claim rather than a mechanism.
    """
    a = os.path.join(workspace["dir"], "a.json")
    b = os.path.join(workspace["dir"], "b.json")
    e = {"PRISM_HOLDOUT_HOME": workspace["home"],
         "PRISM_HOLDOUT_STUB": workspace["stub"]}
    _precommit(workspace)
    run(SELECT, ["normalise", "--index", workspace["index"], "--out",
                 workspace["norm"]], e)
    for out, seed in ((a, "0"), (b, "31337")):
        r = run(SELECT, ["select", "--index", workspace["norm"], "--out", out],
                {**e, "PYTHONHASHSEED": seed})
        assert r.returncode == 0, r.stderr
    pa, pb = json.load(open(a)), json.load(open(b))
    sel = lambda p: [c["id"] for c in p["candidates"] if c.get("selected")]
    assert sel(pa) == sel(pb)
    assert sel(pa), "selection must not be empty or the test is vacuous"
    assert pa["source_index_sha256"] == pb["source_index_sha256"]
    assert pa["normalised_index_sha256"] == pb["normalised_index_sha256"]


def test_the_ordering_depends_only_on_the_candidate(workspace):
    """sha256(repo@commit). Not on position in the index, not on a seed.

    The pool is written in index order, so the ordering is carried by
    `selection_rank` rather than by list position -- a bare `selected` boolean
    would have lost the one thing that makes the selection auditable.
    """
    _normalise_and_select(workspace)
    payload = json.load(open(workspace["pool"]))
    sel = sorted((c for c in payload["candidates"] if c.get("selected")),
                 key=lambda c: c["selection_rank"])
    keys = [hashlib.sha256(f"{c['repo']}@{c['vuln_commit']}".encode()).hexdigest()
            for c in sel]
    assert keys == sorted(keys), "selection_rank does not follow the ordering rule"
    assert [c["selection_rank"] for c in sel] == list(range(len(sel)))


def test_quotas_are_reported_unmet_rather_than_closed_by_hand(workspace):
    """A thin index must fail loudly.

    The failure mode this prevents is a custodian topping up the selection with
    a repository they like, which is exactly the judgement the tool exists to
    remove.
    """
    thin = os.path.join(workspace["dir"], "thin.jsonl")
    with open(thin, "w") as fh:
        fh.write(json.dumps({
            "id": "only", "repo": "https://github.com/example/only",
            "vuln_commit": "f" * 40, "fix_commit": "0" * 40, "language": "java",
            "cwe": "CWE-89", "ground_truth_rule": "vuln_fix_pair",
            "license": "MIT"}) + "\n")
    norm = os.path.join(workspace["dir"], "thin-norm.json")
    home = os.path.join(workspace["dir"], "thin-home")
    e = {"PRISM_HOLDOUT_HOME": home, "PRISM_HOLDOUT_STUB":
         os.path.join(workspace["dir"], "thin-seal.json")}
    run(SELECT, ["precommit", "--index", thin, "--source", "s", "--revision",
                 "v", "--custodian", "t"], e)
    run(SELECT, ["normalise", "--index", thin, "--out", norm], e)
    r = run(SELECT, ["select", "--index", norm, "--out",
                     os.path.join(workspace["dir"], "thin-pool.json")], e)
    assert r.returncode == 1
    assert "UNMET QUOTAS" in r.stdout
    assert "Do NOT hand-pick" in r.stdout


def test_selection_output_is_redacted_by_default(workspace):
    """A custodian's terminal is often shared or pasted.

    Identities print only with --show, so the default cannot leak by accident.
    """
    r = _normalise_and_select(workspace)
    assert "github.com/synthorg" not in r.stdout, r.stdout
    assert "redacted" in r.stdout
    r2 = run(SELECT, ["select", "--index", workspace["norm"], "--out",
                      workspace["pool"], "--show"],
             {"PRISM_HOLDOUT_HOME": workspace["home"],
              "PRISM_HOLDOUT_STUB": workspace["stub"]})
    assert "github.com/synthorg" in r2.stdout


# --------------------------------------------------------------------------- #
def test_leakcheck_passes_on_a_clean_repository(workspace):
    _normalise_and_select(workspace)
    r = run(SELECT, ["leakcheck", "--pool", workspace["pool"], "--repo", ROOT],
               {"PRISM_HOLDOUT_HOME": workspace["home"]})
    assert r.returncode == 0, r.stdout + r.stderr
    assert "no leak" in r.stdout


def test_leakcheck_catches_an_identity_written_into_the_repo(workspace):
    """The check has to be able to fail, or it proves nothing.

    A repository name is planted in a tracked file of a throwaway git repo and
    must be found.
    """
    _normalise_and_select(workspace)
    payload = json.load(open(workspace["pool"]))
    victim = next(c for c in payload["candidates"] if c.get("selected"))

    fake = os.path.join(workspace["dir"], "fakerepo")
    os.makedirs(fake)
    subprocess.run(["git", "init", "-q"], cwd=fake, check=True)
    with open(os.path.join(fake, "notes.md"), "w") as fh:
        fh.write(f"we should look at {victim['repo']} next\n")
    subprocess.run(["git", "add", "-A"], cwd=fake, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                    "commit", "-qm", "x"], cwd=fake, check=True)

    r = run(SELECT, ["leakcheck", "--pool", workspace["pool"], "--repo", fake],
                {"PRISM_HOLDOUT_HOME": workspace["home"]})
    assert r.returncode == 1
    assert "LEAK DETECTED" in r.stderr
    assert "repository url" in r.stderr or "repository owner/name" in r.stderr


def test_leakcheck_catches_a_commit_sha_in_git_history(workspace):
    """Committing the identity and then deleting the file is not enough."""
    _normalise_and_select(workspace)
    payload = json.load(open(workspace["pool"]))
    victim = next(c for c in payload["candidates"] if c.get("selected"))

    fake = os.path.join(workspace["dir"], "histrepo")
    os.makedirs(fake)
    subprocess.run(["git", "init", "-q"], cwd=fake, check=True)
    with open(os.path.join(fake, "a.txt"), "w") as fh:
        fh.write("hello\n")
    subprocess.run(["git", "add", "-A"], cwd=fake, check=True)
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit",
                    "-qm", f"pin {victim['vuln_commit'][:12]}"], cwd=fake, check=True)
    r = run(SELECT, ["leakcheck", "--pool", workspace["pool"], "--repo", fake],
                {"PRISM_HOLDOUT_HOME": workspace["home"]})
    assert r.returncode == 1
    assert "commit messages" in r.stderr or "history blob" in r.stderr


def _fake_checkouts(workspace, min_loc=12_000):
    """Stand-ins for cloned repositories, one directory per SCAN UNIT.

    `measure` and `run` used to disagree about the layout -- measure looked for
    `<id>`, run for `<id>__vulnerable` and `<id>__fixed` -- so a candidate could
    measure clean and then fail to scan, and the fixed revision (the entire
    negative class) was never checked for existence. Both use scan units now,
    and these fixtures follow.
    """
    import sys as _sys
    _sys.path.insert(0, ROOT)
    from corpora import holdout_groundtruth as GT
    payload = json.load(open(workspace["pool"]))
    co = os.path.join(workspace["dir"], "checkouts")
    for c in payload["candidates"]:
        if not c.get("selected"):
            continue
        for a in GT.derive(c).assertions:
            d = os.path.join(co, a.unit_id.replace("@", "__"))
            if os.path.isdir(d):
                continue
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "a.java"), "w") as fh:
                fh.write(f"// {a.role}\n" + "// x\n" * min_loc)
            subprocess.run(["git", "init", "-q"], cwd=d, check=True)
            subprocess.run(["git", "add", "-A"], cwd=d, check=True)
            subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                            "commit", "-qm", a.role], cwd=d, check=True)
            head = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"],
                                  capture_output=True, text=True).stdout.strip()
            if a.role == "vulnerable":
                c["vuln_commit"] = head
            else:
                c["fix_commit"] = head
    with open(workspace["pool"], "w") as fh:
        json.dump(payload, fh)
    return co


def test_measure_applies_the_size_rule_mechanically(workspace):
    """Size and shape are not decidable from an index, so they are applied after
    cloning -- still by rule, still without judgement."""
    _normalise_and_select(workspace)
    co = _fake_checkouts(workspace, min_loc=500)          # below MIN_LOC
    r = run(SELECT, ["measure", "--pool", workspace["pool"], "--checkout", co])
    payload = json.load(open(workspace["pool"]))
    assert all(c["rejected_for"] == "size_bound"
               for c in payload["candidates"] if c.get("loc") is not None
               and not c.get("selected") and c.get("loc", 0) < 2000)
    # exit 3 = "selected something not yet cloned"; exit 1 = "quotas unmet".
    # Either is a refusal to seal, which is the property under test.
    assert r.returncode in (1, 3), "an undersized selection must fail loudly"
    assert json.load(open(workspace["pool"]))["measured"] is False


def test_seal_refuses_an_unmeasured_or_partial_selection(workspace):
    """Two ways a partial holdout could be sealed quietly; both refused."""
    _normalise_and_select(workspace)
    home = os.path.join(workspace["dir"], "home")
    stub = os.path.join(workspace["dir"], "seal.json")
    r = run(SEAL, ["seal", "--pool", workspace["pool"], "--custodian", "t"],
            {"PRISM_HOLDOUT_HOME": home, "PRISM_HOLDOUT_STUB": stub})
    assert r.returncode == 2 and "measure" in r.stderr


def test_the_sealed_stub_carries_no_candidate_identity(workspace):
    """What enters the PRISM repository is digests and counts, never names.

    Drives the real artefact through the real flow -- select, measure, seal --
    rather than hand-building a list, because hand-editing between selection and
    sealing is the last place judgement could hide without leaving a trace.
    """
    _normalise_and_select(workspace)
    co = _fake_checkouts(workspace)
    # measure drives a loop: it may select replacements that need cloning.
    for _ in range(6):
        r = run(SELECT, ["measure", "--pool", workspace["pool"], "--checkout", co])
        if r.returncode != 3:
            break
        _fake_checkouts(workspace)          # custodian clones what it asked for
    assert r.returncode in (0, 1), r.stdout

    home = os.path.join(workspace["dir"], "home")
    stub = os.path.join(workspace["dir"], "seal.json")
    r = run(SEAL, ["seal", "--pool", workspace["pool"], "--custodian", "tester"],
            {"PRISM_HOLDOUT_HOME": home, "PRISM_HOLDOUT_STUB": stub})
    assert r.returncode == 0, r.stderr

    body = open(stub).read()
    payload = json.load(open(workspace["pool"]))
    for c in payload["candidates"]:
        if not c.get("selected"):
            continue
        assert c["repo"] not in body
        assert c["vuln_commit"] not in body
        assert c["id"] not in body
    assert "github.com" not in r.stdout

    # The stub must still carry enough to verify provenance later.
    stub_doc = json.load(open(stub))
    assert stub_doc["source_index_sha256"] == payload["source_index_sha256"]
    assert stub_doc["normalised_index_sha256"] == payload["normalised_index_sha256"]
    assert stub_doc["spec_digest"] == payload["spec_digest"]
    assert stub_doc["manifest_digest"]


def test_leakcheck_flags_a_class_only_when_stated_about_the_holdout(workspace):
    """A bare CWE id is not a leak; a CWE id stated about the holdout is.

    The first version flagged every occurrence, which fired on PRISM's own
    taxonomy and on this test file. A check that cries wolf on a security
    scanner's own vocabulary is one people learn to ignore, and a check people
    ignore protects nothing.
    """
    _normalise_and_select(workspace)
    payload = json.load(open(workspace["pool"]))
    cwe = next(c["cwe"] for c in payload["candidates"]
               if c.get("selected") and c.get("cwe"))

    def make_repo(name, line):
        d = os.path.join(workspace["dir"], name)
        os.makedirs(d)
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        with open(os.path.join(d, "notes.md"), "w") as fh:
            fh.write(line + "\n")
        subprocess.run(["git", "add", "-A"], cwd=d, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "x"], cwd=d, check=True)
        return d

    benign = make_repo("benign", f"our taxonomy maps class 1 to {cwe}")
    r = run(SELECT, ["leakcheck", "--pool", workspace["pool"], "--repo", benign])
    assert r.returncode == 0, r.stdout + r.stderr

    leaky = make_repo("leaky", f"the holdout is mostly {cwe} cases")
    r = run(SELECT, ["leakcheck", "--pool", workspace["pool"], "--repo", leaky])
    assert r.returncode == 1
    assert "vulnerability class" in r.stderr


def test_leakcheck_flags_a_count_stated_about_the_holdout(workspace):
    """"31 cases" is enough to steer a fix -- but 40 is a published quota.

    MIN_NEGATIVES, MIN_LANGUAGES and the LOC bounds appear in the spec, in the
    handoff and in commit messages. Treating them as leaks made the check fire
    on its own documentation, and a check that cries wolf is one people switch
    off. So a count leaks only when it is not a published constant.
    """
    _normalise_and_select(workspace)
    payload = json.load(open(workspace["pool"]))
    n = int(payload["selected"])

    def repo_saying(name, text):
        d = os.path.join(workspace["dir"], name)
        os.makedirs(d, exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=d, check=True)
        with open(os.path.join(d, "n.md"), "w") as fh:
            fh.write(text + "\n")
        subprocess.run(["git", "add", "-A"], cwd=d, check=True)
        subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-qm", "x"], cwd=d, check=True)
        return run(SELECT, ["leakcheck", "--pool", workspace["pool"],
                            "--repo", d], {"PRISM_HOLDOUT_HOME": workspace["home"]})

    published = repo_saying("pubcount",
                            "the sealed holdout requires 40 negatives")
    assert published.returncode == 0, published.stderr

    from tools_holdout_consts import PUBLISHED
    if str(n) in PUBLISHED:
        pytest.skip(f"selected count {n} is itself a published constant")
    leaked = repo_saying("countrepo", f"the sealed holdout has {n} candidates")
    assert leaked.returncode == 1, leaked.stdout
    assert "candidate count" in leaked.stderr
