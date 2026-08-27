#!/usr/bin/env python
"""Deterministic candidate selection for HOLDOUT-2. Custodian-only.

The property being bought: nobody chooses. Not the implementation session, which
would have to read candidates to judge them, and not the custodian either, whose
good intentions are not a mechanism. Given the same dataset index, this tool
produces the same selection on any machine, and anyone holding the index can
recompute it and get the same answer.

Where judgement could hide, and what removes it:

  which dataset      the custodian names it and records its sha256. Any index is
                     acceptable; the rule does not depend on which.
  which candidates   every eligibility rule is executable code below, frozen in
                     corpora/holdout_spec.py before any candidate was named.
  which order        sha256(repo + "@" + commit), ascending. No seed, no clock,
                     no discretion.
  how many           taken from the ordering until the frozen quotas are met.
  what was dropped   the entire pool is recorded with the rule each candidate
                     failed. A selection whose inputs are unpublished cannot be
                     checked.

Output discipline: nothing identifying is printed unless the custodian passes
--show. The custodian needs the list in order to clone; the implementation
session must not see it, and a terminal is often shared. `leakcheck` proves the
separation held.

    normalise   map an arbitrary dataset index onto the required schema
    select      apply eligibility + ordering, emit the candidate pool
    measure     after cloning, apply the size and shape rules mechanically
    leakcheck   prove no candidate identity reached the PRISM repository
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from corpora.holdout_spec import (CANDIDATE_REQUIREMENTS, PUBLISHED_COUNTS,  # noqa: E402
                                  QUOTAS as SPECQ, REFILL_RULE, SELECTION_RULE,
                                  SPEC, canonical_language, spec_digest)
from corpora import holdout_groundtruth as GT                              # noqa: E402
from corpora.datasets import CORPORA                                        # noqa: E402

HOME = os.environ.get("PRISM_HOLDOUT_HOME",
                      os.path.join(os.path.expanduser("~"), ".prism-holdout"))

#: Required columns. A dataset that cannot supply these cannot be used, because
#: without them the eligibility rules are not decidable.
SCHEMA = ("id", "repo", "vuln_commit", "language", "ground_truth_rule", "license")
# `path` and `line` were in NEITHER list, so `normalise` silently dropped them
# -- and every assertion then had no location, which after the targeting fix
# means every assertion is unlocated and the targeted metric is empty. The
# handoff documented them as recommended columns the whole time.
OPTIONAL = ("fix_commit", "cwe", "family", "path", "line", "annotation_marker",
            "source", "notes")

# Frozen quotas come from the spec, so changing one changes the spec digest and
# voids any seal made under the old value.
MIN_NEGATIVES = SPECQ["min_negatives"]
MIN_LANGUAGES = SPECQ["min_supported_languages"]
MIN_LOC, MAX_LOC = SPECQ["min_loc"], SPECQ["max_loc"]
MIN_APPLICATION_LOC = SPECQ["min_application_loc"]

PRECOMMIT = os.path.join(HOME, "precommitment.json")
PRECOMMIT_LOG = os.path.join(HOME, "precommitment-attempts.jsonl")

#: Every corpus PRISM has ever used, at any role, plus the obvious variants.
#: A holdout that overlaps a tuned corpus measures memorisation.
EXCLUDED_REPOS = tuple(sorted({c.repo.rstrip("/").lower() for c in CORPORA} | {
    "https://github.com/owasp-benchmark/benchmarkjava",
    "https://github.com/owasp/benchmark",
    "https://github.com/webgoat/webgoat",
    "https://github.com/owasp/nodegoat",
    "https://github.com/sasanlabs/vulnerableapp",
    "https://github.com/spring-projects/spring-petclinic",
    "https://github.com/spring-projects/spring-security-samples",
    "https://github.com/too4words/securibench-micro",
    "https://github.com/find-sec-bugs/juliet-test-suite",
}))
EXCLUDED_NAMES = re.compile(
    r"(?i)\b(benchmarkjava|owasp[-_ ]?benchmark|webgoat|nodegoat|vulnerableapp|"
    r"juliet|securibench|petclinic|spring-security-samples)\b")

#: Hosts that appear in the slot a single-segment URL puts the owner in, and
#: which occur throughout ordinary documentation.
FORGE_HOSTS = frozenset({
    "github.com", "gitlab.com", "bitbucket.org", "codeberg.org",
    "git.sr.ht", "gitee.com", "example.com", "example.invalid", "example.org",
})

OSI_LICENSES = re.compile(
    r"(?i)^(mit|apache([- ]?2(\.0)?)?|bsd([- ]?[23])?([- ]clause)?|gpl[- ]?[23]?(\.0)?"
    r"|lgpl[- ]?[23]?(\.[01])?|mpl[- ]?2(\.0)?|epl[- ]?[12](\.0)?|isc|unlicense|cc0)")

#: Coverage is counted over PRISM's DECLARED languages only, via
#: holdout_spec.canonical_language. The previous tuple admitted php, ruby, c,
#: cpp, csharp, rust and scala -- so a Ruby-and-PHP holdout satisfied "two
#: languages, at least one non-Java" while PRISM has no grammar, sink rules or
#: framework rules for either. A near-zero recall on such a corpus would have
#: been attributed to PRISM rather than to the corpus.
NON_JAVA = ("javascript", "go", "python")


# --------------------------------------------------------------------------- #
def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def order_key(rec: Dict[str, Any]) -> str:
    """The whole ordering rule. Deliberately one line and dependent on nothing
    but the candidate itself -- no seed, no clock, no machine identity."""
    return hashlib.sha256(
        f"{rec['repo']}@{rec['vuln_commit']}".encode()).hexdigest()


def _redact(rec: Dict[str, Any]) -> str:
    return f"<{order_key(rec)[:12]}> lang={rec.get('language', '?')}"


# --------------------------------------------------------------------------- #
# Eligibility. Each returns "" for pass, or the requirement key it failed.
# --------------------------------------------------------------------------- #
def check_schema(rec: Dict[str, Any]) -> str:
    for col in SCHEMA:
        if not str(rec.get(col, "")).strip():
            return f"schema:missing_{col}"
    return ""


def check_not_previously_used(rec: Dict[str, Any]) -> str:
    repo = str(rec["repo"]).rstrip("/").lower()
    if repo in EXCLUDED_REPOS or EXCLUDED_NAMES.search(repo):
        return "not_previously_used"
    return ""


def check_ground_truth(rec: Dict[str, Any]) -> str:
    """Execute the derivation. A rule PRISM cannot run cannot score anything.

    This used to reject six literal strings and accept every other non-empty
    value -- "banana" passed. The holdout would then have been scored against a
    claim nobody had checked, which is worse than not scoring it, because the
    number would have looked like a measurement.
    """
    res = GT.derive(rec)
    if not res.ok:
        return "machine_derivable_ground_truth"
    return ""


def check_pinnable(rec: Dict[str, Any]) -> str:
    if not re.match(r"^[0-9a-f]{7,40}$", str(rec["vuln_commit"]).strip().lower()):
        return "public_and_pinnable"
    if not re.match(r"^(https?|git)://", str(rec["repo"]).strip(), re.I):
        return "public_and_pinnable"
    return ""


def check_license(rec: Dict[str, Any]) -> str:
    return "" if OSI_LICENSES.match(str(rec.get("license", "")).strip()) \
        else "license_permits_local_analysis"


def check_supported_language(rec: Dict[str, Any]) -> str:
    """PRISM claims Java, JavaScript/TypeScript/Node, Go and Python. A candidate
    in any other language cannot measure PRISM; it measures the absence of a
    grammar."""
    return "" if canonical_language(rec.get("language", "")) else "language_coverage"


# Structural checks first, derivation last: a malformed commit sha is a more
# basic defect than an underivable ground truth, and reporting the second when
# the first is true sends the custodian looking in the wrong place.
ELIGIBILITY = (check_schema, check_not_previously_used, check_pinnable,
               check_license, check_supported_language, check_ground_truth)


def evaluate(rec: Dict[str, Any]) -> str:
    for fn in ELIGIBILITY:
        why = fn(rec)
        if why:
            return why
    return ""


# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# Quotas, recomputed from a candidate list rather than accumulated
# --------------------------------------------------------------------------- #
# The old code accumulated counters while walking the ordering, and `measure`
# then rejected candidates without ever revisiting them. A holdout selected with
# forty negatives could be sealed with thirty-one. Quotas are now a pure function
# of the current selection, so every rejection is followed by recomputation, and
# the refill rule is declared in corpora/holdout_spec.py BEFORE any real
# candidate is inspected.
def real_negatives(selected: Sequence[Dict[str, Any]]) -> int:
    """Negatives that will actually be checked out, scanned and scored.

    A `fix_commit` in an index is not a negative. It becomes one when a scan
    unit exists for it and the ground truth makes a targeted assertion about it,
    which is what GT.derive produces. Counting the column was how forty
    negatives were reported that had never been checked out.
    """
    n = 0
    for r in selected:
        res = GT.derive(r)
        if not res.ok:
            continue
        n += sum(1 for x in res.assertions if not x.expect_finding)
    return n


def quota_gaps(selected: Sequence[Dict[str, Any]]) -> List[str]:
    """Every unmet quota for this exact selection. Recomputed, never carried."""
    gaps: List[str] = []
    langs = {r.get("canonical_language") or canonical_language(r.get("language", ""))
             for r in selected}
    langs.discard("")
    if len(langs) < MIN_LANGUAGES:
        gaps.append(f"language_coverage: {len(langs)} supported language(s) of "
                    f"{MIN_LANGUAGES} ({sorted(langs) or 'none'})")
    if not (langs & set(NON_JAVA)):
        gaps.append("language_coverage: no supported non-Java language "
                    "(javascript/go/python)")
    neg = real_negatives(selected)
    if neg < MIN_NEGATIVES:
        gaps.append(f"powered_negative_class: {neg} scorable negative(s) of "
                    f"{MIN_NEGATIVES}")
    bad_gt = [r["id"] for r in selected if not GT.derive(r).ok]
    if bad_gt:
        gaps.append(f"machine_derivable_ground_truth: {len(bad_gt)} candidate(s) "
                    f"whose ground truth cannot be derived")
    measured = [r for r in selected if r.get("loc") is not None]
    if measured and max((r.get("loc", 0) for r in measured), default=0) < MIN_APPLICATION_LOC:
        gaps.append("real_application_shape: no measured candidate above 10k LOC")
    return gaps


def _take(eligible: Sequence[Dict[str, Any]],
          already: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extend `already` from the frozen ordering until the quotas are met.

    Walks the ordering and takes the next candidate whenever a quota is still
    unmet. Never skips forward to a more convenient one: the rule takes the
    next, or it stops.
    """
    chosen = list(already)
    taken = {r["id"] for r in chosen}
    for r in eligible:
        if r["id"] in taken:
            continue
        if not quota_gaps(chosen):
            break
        chosen.append(r)
        taken.add(r["id"])
    return chosen


def _load_precommit() -> Optional[Dict[str, Any]]:
    if not os.path.exists(PRECOMMIT):
        return None
    with open(PRECOMMIT) as fh:
        return json.load(fh)


def cmd_precommit(a) -> int:
    """Bind the dataset BEFORE any candidate identity or composition is seen.

    Without this, `--source` and `--revision` were free-text arguments of
    `select` itself. A custodian could run select against one dataset, look at
    what came out, and run it again against another -- and nothing anywhere
    would record that it had happened. "Nobody chooses" was true of individual
    candidates and false of the dataset, which is the same freedom one level up.

    The precommitment records the dataset, its immutable revision, and the
    sha256 of the source index, and refuses to be overwritten. Every attempt to
    replace it is appended to a ledger that is sealed with the manifest, so
    shopping is not impossible -- nothing can make it impossible -- but it is
    impossible to do invisibly.
    """
    os.makedirs(HOME, exist_ok=True)
    src_hash = sha256_file(a.index)
    record = {
        "format": "prism-holdout-precommitment/2",
        "dataset_source": a.source,
        "dataset_revision": a.revision,
        "source_index_path": os.path.abspath(a.index),
        "source_index_sha256": src_hash,
        "spec_digest": spec_digest(),
        "custodian": a.custodian,
        "note": "Recorded before any candidate identity or composition was "
                "inspected. Selection refuses to run against a different index.",
    }
    existing = _load_precommit()
    with open(PRECOMMIT_LOG, "a") as fh:
        fh.write(json.dumps({**record, "accepted": existing is None or a.replace}) + "\n")
    if existing is not None and not a.replace:
        print(f"REFUSING: a precommitment already exists.\n"
              f"  dataset : {existing['dataset_source']} @ "
              f"{existing['dataset_revision']}\n"
              f"  index   : {existing['source_index_sha256'][:16]}\n"
              f"Re-running against a different dataset is dataset shopping. If "
              f"this is a deliberate restart, pass --replace: the attempt is "
              f"already recorded in {PRECOMMIT_LOG} and every attempt is sealed "
              f"with the manifest.", file=sys.stderr)
        return 2
    if existing is not None:
        record["replaces"] = existing["source_index_sha256"]
        record["replacement_number"] = int(existing.get("replacement_number", 0)) + 1
    with open(PRECOMMIT, "w") as fh:
        json.dump(record, fh, indent=2, sort_keys=True)
    print(f"precommitted {a.source} @ {a.revision}")
    print(f"  source index sha256 : {src_hash}")
    print(f"  spec digest         : {record['spec_digest']}")
    if record.get("replacement_number"):
        print(f"  REPLACEMENT #{record['replacement_number']} -- recorded and sealed "
              f"with the manifest")
    return 0


def cmd_normalise(a) -> int:
    """Map an arbitrary dataset index onto the required schema.

    Kept separate from `select` so the mapping is a recorded, reviewable
    artefact rather than an argument buried in a selection command.
    """
    pre = _load_precommit()
    if pre is None:
        print("REFUSING: no precommitment. Run `precommit` first -- the dataset "
              "and its revision must be bound before any candidate is seen.",
              file=sys.stderr)
        return 2
    if sha256_file(a.index) != pre["source_index_sha256"]:
        print(f"REFUSING: this index does not match the precommitment.\n"
              f"  precommitted : {pre['source_index_sha256']}\n"
              f"  supplied     : {sha256_file(a.index)}", file=sys.stderr)
        return 2
    mapping = json.loads(a.column_map) if a.column_map else {}
    rows: List[Dict[str, Any]] = []
    if a.index.endswith(".jsonl"):
        with open(a.index) as fh:
            rows = [json.loads(l) for l in fh if l.strip()]
    elif a.index.endswith(".json"):
        with open(a.index) as fh:
            loaded = json.load(fh)
        rows = loaded if isinstance(loaded, list) else loaded.get("records", [])
    else:
        with open(a.index, newline="") as fh:
            rows = list(csv.DictReader(fh))

    out = []
    for i, r in enumerate(rows):
        rec = {k: r.get(mapping.get(k, k), "") for k in SCHEMA + OPTIONAL}
        if not str(rec.get("id", "")).strip():
            rec["id"] = f"row{i}"
        out.append(rec)
    # Both hashes travel together from here on, with the mapping between them.
    # The old code hashed whichever file `select` was handed -- the NORMALISED
    # one -- and labelled it `index_sha256`, so the source index hash was
    # printed once and discarded and the manifest described one artefact as the
    # other. They are different artefacts and both are needed: the source hash
    # proves which dataset, the normalised hash proves what selection consumed,
    # and the mapping is the only thing that connects them.
    doc = {
        "format": "prism-holdout-normalised/2",
        "dataset_source": pre["dataset_source"],
        "dataset_revision": pre["dataset_revision"],
        "source_index_sha256": pre["source_index_sha256"],
        "column_map": mapping,
        "records": out,
    }
    with open(a.out, "w") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
    print(f"normalised {len(out)} record(s) -> {a.out}")
    print(f"  source index sha256     : {pre['source_index_sha256']}")
    print(f"  normalised index sha256 : {sha256_file(a.out)}")
    print(f"  column map              : {mapping or '(identity)'}")
    print("  (no candidate identities printed; pass --show to select to see them)")
    return 0


def _load_exclusions(path: str) -> tuple:
    """(set_of_ids, sha256, count). Empty when no exclusion file is given."""
    if not path:
        return set(), "", 0
    with open(path, "rb") as fh:
        raw = fh.read()
    ids = set(json.loads(raw.decode()))
    return ids, hashlib.sha256(raw).hexdigest(), len(ids)


def cmd_select(a) -> int:
    pre = _load_precommit()
    if pre is None:
        print("REFUSING: no precommitment.", file=sys.stderr)
        return 2
    with open(a.index) as fh:
        doc = json.load(fh)
    if not isinstance(doc, dict) or doc.get("format") != "prism-holdout-normalised/2":
        print("index must be the output of `normalise`", file=sys.stderr)
        return 2
    if doc["source_index_sha256"] != pre["source_index_sha256"]:
        print("REFUSING: normalised index does not derive from the precommitted "
              "source index.", file=sys.stderr)
        return 2
    records = doc["records"]
    if not records:
        print("index has no records", file=sys.stderr)
        return 2

    excluded_ids, excl_sha, excl_n = _load_exclusions(getattr(a, "exclude", ""))
    n_spent = 0
    for r in records:
        # Spent-elsewhere is checked FIRST, so a candidate already measured on a
        # previous holdout can never re-enter the ordering. Applied before
        # eligibility so the rejection reason is the true one.
        if excluded_ids and (str(r.get("id", "")) in excluded_ids
                             or str(r.get("repo", "")) in excluded_ids):
            r["rejected_for"] = "spent_on_a_previous_holdout"
            n_spent += 1
        else:
            r["rejected_for"] = evaluate(r)
        r["order_key"] = order_key(r)
        r["canonical_language"] = canonical_language(r.get("language", ""))
    if excluded_ids:
        print(f"  excluded {n_spent} candidate(s) spent on a previous holdout "
              f"(exclusion list sha256 {excl_sha[:16]}, {excl_n} entries)")

    eligible = sorted((r for r in records if not r["rejected_for"]),
                      key=lambda r: r["order_key"])

    # Quotas, applied in ordering order. Nothing is skipped to reach them: the
    # first candidate that satisfies an unmet need is taken, never the most
    # convenient one.
    selected = _take(eligible, [])
    unmet = quota_gaps(selected)

    # Record the RANK, not just a boolean. The pool is written in index order,
    # so a bare `selected` flag loses the one thing that makes the selection
    # auditable: which candidate the rule took first. Anyone recomputing
    # sha256(repo@commit) can now check the ranks line up.
    rank = {r["id"]: i for i, r in enumerate(selected)}
    pool = [{k: v for k, v in r.items() if k != "order_key"} for r in records]
    for r in pool:
        r["selected"] = r["id"] in rank
        r["selection_rank"] = rank.get(r["id"], -1)
        r["order_key"] = order_key(r)
    payload = {
        "format": "prism-holdout-pool/2",
        "spec_digest": spec_digest(),
        "selection_rule": SELECTION_RULE,
        # Both artefacts, named for what they are. The old code hashed
        # whichever file select was handed -- the NORMALISED one -- and called
        # it `index_sha256`, so the source hash was printed once and lost.
        "source_index_sha256": pre["source_index_sha256"],
        "normalised_index_sha256": sha256_file(a.index),
        "column_map": doc.get("column_map", {}),
        "dataset_source": pre["dataset_source"],
        "dataset_revision": pre["dataset_revision"],
        "precommitment": pre,
        "pool_size": len(records),
        "eligible": len(eligible),
        "selected": len(selected),
        "unmet_quotas": unmet,
        "candidates": pool,
    }
    with open(a.out, "w") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)

    rejected: Dict[str, int] = {}
    for r in records:
        if r["rejected_for"]:
            rejected[r["rejected_for"]] = rejected.get(r["rejected_for"], 0) + 1
    print(f"pool {len(records)} -> eligible {len(eligible)} -> selected {len(selected)}")
    print(f"  source index     : {payload['source_index_sha256'][:16]}")
    print(f"  normalised index : {payload['normalised_index_sha256'][:16]}")
    print(f"  spec digest  : {payload['spec_digest']}")
    print(f"  rejected by rule: {rejected or 'none'}")
    if unmet:
        print(f"  UNMET QUOTAS: {unmet}")
        print("  Widen the index and re-run. Do NOT hand-pick to close the gap.")
    if a.show:
        print("\n  selected (custodian eyes only):")
        for r in selected:
            print(f"    {r['id']}  {r['repo']}@{r['vuln_commit'][:12]}  {r['language']}")
    else:
        print("\n  selected (redacted):")
        for r in selected:
            print(f"    {_redact(r)}")
    print(f"\nwrote {a.out}")
    return 0 if not unmet else 1


def _unit_dirs(rec: Dict[str, Any]) -> List[tuple]:
    """(unit_id, expected_commit) for every scan unit this candidate implies."""
    res = GT.derive(rec)
    return [(a.unit_id, a.commit) for a in res.assertions] if res.ok else []


def _checkout_state(rec: Dict[str, Any], checkout: str) -> tuple:
    """(ok, detail). Every unit must exist AND be pinned to its own commit.

    `measure` used to look for a single directory named after the candidate id,
    while `run` looks for one directory per SCAN UNIT (`<id>__vulnerable`,
    `<id>__fixed`). They disagreed, so a candidate could measure clean and then
    fail to scan -- and the fixed revision, which is the whole negative class,
    was never checked for existence at all.
    """
    units = _unit_dirs(rec)
    if not units:
        # Ground truth could not be derived. Returning "ok" here let an
        # underivable candidate pass the checkout gate VACUOUSLY -- the loops
        # below simply had nothing to iterate -- and the caller then indexed
        # units[0] and crashed. Silence on an empty check is the failure mode
        # this whole review is about.
        return False, f"ground truth not derivable: {GT.derive(rec).error}"
    missing, drifted = [], []
    for uid, commit in units:
        d = os.path.join(checkout, uid.replace("@", "__"))
        if not os.path.isdir(d):
            missing.append(uid)
            continue
        head = subprocess.run(["git", "-C", d, "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip()
        if not head.startswith(commit) and not commit.startswith(head[:len(commit)]):
            drifted.append(f"{uid} at {head[:12]}, pinned {commit[:12]}")
    if missing:
        return False, f"not checked out: {', '.join(missing)}"
    if drifted:
        return False, f"pin drift: {'; '.join(drifted)}"
    return True, ""


def cmd_measure(a) -> int:
    """Measure, reject, refill -- and keep going until nothing is unmeasured.

    The previous version measured once, THEN refilled, then set measured=True
    unconditionally. An adversarial run showed the consequence: candidate c029
    was rejected by the size rule, c003 was refilled in to restore the quota,
    and c003 was selected, never cloned, never pinned and never LOC-measured --
    with `measured: True`, `unmet_quotas: []` and a sealable pool. Its checkout
    did not exist on disk.

    Now every refill re-enters the measurement loop, and the command exits 3
    asking the custodian to clone whatever it newly selected. `measured` is set
    only when every selected candidate has both scan units checked out, pinned
    and measured.
    """
    with open(a.pool) as fh:
        payload = json.load(fh)

    def selected():
        return [r for r in payload["candidates"] if r.get("selected")]

    def eligible_now():
        """Recomputed every round. Computing it ONCE meant a candidate rejected
        during the measurement loop was still in the pool the refill drew from,
        so the rule could hand back the very candidate it had just rejected --
        observed: c029 rejected by size_bound and refilled in the same run."""
        return sorted((r for r in payload["candidates"] if not r.get("rejected_for")),
                      key=lambda r: r.get("order_key", ""))

    changed = 0
    rounds = 0
    pending: List[str] = []

    while rounds <= REFILL_RULE["max_rounds"]:
        pending = []
        for r in selected():
            if r.get("loc") is not None:
                continue
            ok, detail = _checkout_state(r, a.checkout)
            if not ok:
                if detail.startswith("ground truth"):
                    r["rejected_for"] = "machine_derivable_ground_truth"
                    r["selected"] = False
                    r["reject_detail"] = detail
                    changed += 1
                elif detail.startswith("pin drift"):
                    r["rejected_for"] = "pin_drift"
                    r["selected"] = False
                    r["reject_detail"] = detail
                    changed += 1
                else:
                    pending.append(r["id"])
                continue
            root = os.path.join(a.checkout,
                                _unit_dirs(r)[0][0].replace("@", "__"))

            # Derive a location if the dataset did not supply one. Runs here
            # because it needs the checkout, and BEFORE seal, so a candidate
            # whose location cannot be derived is replaced rather than carried
            # into a run that will come back valid_for_gating: false.
            if not str(r.get("path", "") or "").strip():
                path_, line_, prec_, why = GT.derive_location_from_diff(
                    root, r["vuln_commit"], r["fix_commit"])
                if not path_:
                    r["rejected_for"] = "location_underivable"
                    r["reject_detail"] = why
                    r["selected"] = False
                    changed += 1
                    continue
                r["path"], r["line"] = path_, line_
                r["location_precision"] = prec_
                r["location_basis"] = why

            loc = _count_loc(root)
            r["loc"] = loc
            r["files"] = _count_files(root)
            if not (MIN_LOC <= loc <= MAX_LOC):
                r["rejected_for"] = "size_bound"
                r["selected"] = False
                changed += 1

        if pending:
            break                     # cannot proceed until these are cloned

        gaps = quota_gaps(selected())
        if not gaps:
            break
        grown = _take(eligible_now(), selected())
        newly = [r for r in grown if r["id"] not in {x["id"] for x in selected()}]
        if not newly:
            break                     # ordering exhausted
        rounds += 1
        print(f"  refill round {rounds}: {len(newly)} candidate(s) taken from the "
              f"ordering to restore quotas")
        for r in newly:
            r["selected"] = True
            r["refilled_at_round"] = rounds

    still = selected()
    for i, r in enumerate(sorted(still, key=lambda x: x.get("order_key", ""))):
        r["selection_rank"] = i

    unmeasured = [r["id"] for r in still if r.get("loc") is None]
    payload["refill_rounds"] = rounds
    payload["unmet_quotas"] = quota_gaps(still)
    payload["negatives_scorable"] = real_negatives(still)
    payload["selected"] = len(still)
    # The only place this is ever set, and only when nothing is outstanding.
    payload["measured"] = not unmeasured and not pending
    payload["pending_checkout"] = sorted(set(pending) | set(unmeasured))
    with open(a.pool, "w") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)

    print(f"measured; {changed} candidate(s) rejected, {len(still)} selected "
          f"after {rounds} refill round(s)")
    print(f"  largest candidate  : {max((r.get('loc', 0) for r in still), default=0)} LOC")
    print(f"  scorable negatives : {payload['negatives_scorable']}")
    derived = [r for r in still if r.get("location_basis")]
    if derived:
        prec = collections.Counter(r.get("location_precision") for r in derived)
        print(f"  locations derived from the fix diff: {len(derived)} "
              f"({dict(prec)})")
    underivable = [r["id"] for r in payload["candidates"]
                   if r.get("rejected_for") == "location_underivable"]
    if underivable:
        print(f"  location underivable, rejected: {len(underivable)}")
    if payload["pending_checkout"]:
        print(f"\n  PENDING CHECKOUT ({len(payload['pending_checkout'])}): these were "
              f"selected -- some by refill -- and have no pinned checkout yet.")
        print(f"  Clone BOTH revisions of each, then run `measure` again.")
        print(f"  ids: {', '.join(payload['pending_checkout'][:12])}"
              f"{' ...' if len(payload['pending_checkout']) > 12 else ''}")
        print(f"  measured = False; this pool cannot be sealed.")
        return 3
    if payload["unmet_quotas"]:
        print(f"  UNMET QUOTAS: {payload['unmet_quotas']}")
        print("  Widen the index and re-precommit. Do NOT hand-pick.")
        return 1
    return 0


def _count_loc(path: str) -> int:
    total = 0
    for dp, dn, fn in os.walk(path):
        dn[:] = [d for d in dn if d not in (".git", "node_modules", "vendor",
                                            "target", "build", "dist")]
        for f in fn:
            if os.path.splitext(f)[1].lower() in (
                    ".java", ".py", ".js", ".ts", ".go", ".rb", ".php", ".cs",
                    ".kt", ".rs", ".c", ".cc", ".cpp", ".h"):
                try:
                    with open(os.path.join(dp, f), "rb") as fh:
                        total += fh.read().count(b"\n")
                except OSError:
                    pass
    return total


def _count_files(path: str) -> int:
    n = 0
    for dp, dn, fn in os.walk(path):
        dn[:] = [d for d in dn if d != ".git"]
        n += len(fn)
    return n


# --------------------------------------------------------------------------- #
def cmd_leakcheck(a) -> int:
    """Prove no candidate identity reached the PRISM repository.

    Reads the custodian's pool -- which the implementation session never sees --
    and greps the PRISM working tree AND its git history for every repository
    name, owner, commit SHA, CWE identifier and candidate id. Anything found is
    a leak, and the seal is not valid until it is removed.

    Counts are checked too. Knowing the holdout contains "31 SQL injection
    cases" is enough to steer a fix.
    """
    with open(a.pool) as fh:
        payload = json.load(fh)
    cands = [r for r in payload["candidates"] if r.get("selected")]
    if not cands:
        print("pool has no selected candidates", file=sys.stderr)
        return 2

    needles: Dict[str, str] = {}
    for r in cands:
        repo = str(r["repo"]).rstrip("/")
        owner_name = repo.split("/")[-2:] if "/" in repo else [repo]
        needles[repo] = "repository url"
        # The full owner/name pair, and each part only when it is distinctive
        # enough to mean something. A 5-character fragment like "proj2" matched
        # inside pygments' Scilab builtin tables; a check that fires on
        # unrelated vendored data is one people switch off.
        if len(owner_name) == 2:
            needles["/".join(owner_name)] = "repository owner/name"
        for part in owner_name:
            # A forge hostname is not an owner. `https://github.com/o/r` splits
            # correctly, but a single-segment URL puts the HOST in this slot,
            # and "github.com" appears in PRISM's own documentation on nearly
            # every page -- a check that fires on it is unusable.
            if part.lower() in FORGE_HOSTS:
                continue
            # A BARE name is only a needle when it is distinctive. "example1"
            # is eight characters and occurs by chance in any large blob --
            # it fired on a 6.4 MB scan result and reported a leak that was not
            # one. The owner/name PAIR and the full URL are still matched at any
            # length, and a real leak carries one of those, so this narrows the
            # false-positive surface without narrowing detection.
            if len(part) >= 12:
                needles[part] = "repository owner/name"
        # A degenerate prefix ("aaaaaaaaaaaa", "000000000000") is not a
        # distinctive identifier and matches padding, test fixtures and binary
        # runs. Real prefixes have plenty of variety; require some.
        for key, what in ((r["vuln_commit"], "vulnerable commit"),
                          (r.get("fix_commit", ""), "fix commit")):
            pfx = str(key or "").strip()[:12]
            if len(pfx) >= 8 and len(set(pfx)) >= 4:
                needles[pfx] = what
        needles[str(r["id"])] = "candidate id"

    # Vulnerability classes need a different rule. A bare "CWE-89" appears
    # legitimately in a security scanner's own taxonomy, tests and
    # documentation -- flagging every occurrence would make this check noise,
    # and a check people learn to ignore protects nothing. What actually leaks
    # is a CWE id stated ABOUT the holdout, so those are matched only in
    # proximity to holdout vocabulary on the same line.
    cwes = sorted({str(r.get("cwe", "")).strip() for r in cands
                   if str(r.get("cwe", "")).strip()})
    # A count only leaks if it is the HOLDOUT's count. MIN_NEGATIVES and friends
    # are published constants that appear in the spec, the handoff and commit
    # messages; treating them as leaks made the check fire on its own
    # documentation.
    counts = {c for c in (str(payload.get("selected", "")), str(len(cands)))
              if c and c not in PUBLISHED_COUNTS}

    hits: List[str] = []
    holdout_ctx = re.compile(r"(?i)holdout|sealed|custodian|blind corpus")

    def scan_text(where: str, body: str) -> None:
        low = body.lower()
        for needle, what in needles.items():
            if len(needle) >= 4 and needle.lower() in low:
                hits.append(f"{where}: {what} {needle!r}")
        for line in body.splitlines():
            if not holdout_ctx.search(line):
                continue
            for cwe in cwes:
                if cwe.lower() in line.lower():
                    hits.append(f"{where}: vulnerability class {cwe!r} stated "
                                f"alongside holdout vocabulary")
            for c in counts:
                if c and len(c) >= 2 and re.search(rf"\b{re.escape(c)}\b", line):
                    hits.append(f"{where}: candidate count {c!r} stated alongside "
                                f"holdout vocabulary")

    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", a.repo, *args],
                              capture_output=True, text=True).stdout

    # 1. Tracked files as they are now.
    tracked = git("ls-files").split()
    for rel in tracked:
        try:
            with open(os.path.join(a.repo, rel), "rb") as fh:
                scan_text(rel, fh.read().decode("utf8", "replace"))
        except OSError:
            continue

    # 2. UNTRACKED and ignored files in the worktree. A pool.json or a scratch
    #    note sitting beside the repository leaks exactly as effectively as a
    #    committed one, and `git ls-files` cannot see either.
    # `--others` alone includes IGNORED files, which on this repository means
    # .venv and every __pycache__ -- 30k vendored files whose contents are
    # nothing to do with the holdout. Ignored paths are excluded, and the
    # remaining ones are filtered for vendored directories and binary content.
    skip_dir = re.compile(r"(^|/)(\.venv|venv|node_modules|vendor|__pycache__|"
                          r"\.git|dist|build|target|\.mypy_cache|\.pytest_cache)(/|$)")
    # `--exclude-standard` was here, which excludes GITIGNORED paths -- and an
    # adversarial run showed a `.gitignore`d `holdout-notes.txt` containing a
    # candidate URL passing as "no leak" while the handoff claimed ignored files
    # were checked. Ignored files are now scanned. Noise is controlled by
    # excluding VENDORED directories and binary content, which is the actual
    # problem (.venv, node_modules), rather than by excluding the whole class
    # that most plausibly holds a stray note.
    untracked = [x for x in git("ls-files", "--others").split()
                 if x and not skip_dir.search(x)]
    scanned_untracked = 0
    for rel in untracked:
        pth = os.path.join(a.repo, rel)
        try:
            if os.path.getsize(pth) > 8_000_000:
                continue
            raw = open(pth, "rb").read()
            if b"\x00" in raw[:4096]:
                continue                        # binary
            scanned_untracked += 1
            scan_text(f"(untracked) {rel}", raw.decode("utf8", "replace"))
        except OSError:
            continue

    # 3. HISTORICAL BLOB CONTENTS, not just commit messages.
    #
    #    The previous version ran `git log --all --format=%H%n%B` and described
    #    that as inspecting the full history. It inspects commit messages. A
    #    repository name committed in a file and deleted in the next commit was
    #    invisible to it, which is the single most likely way a leak actually
    #    happens: someone drafts notes, commits, then tidies up.
    objects = git("rev-list", "--objects", "--all").splitlines()
    blobs = []
    for line in objects:
        parts = line.split(maxsplit=1)
        if len(parts) == 2 and parts[1]:
            blobs.append((parts[0], parts[1]))
    scanned_blobs = 0
    seen_sha: set = set()
    for sha, path in blobs:
        if sha in seen_sha:
            continue
        seen_sha.add(sha)
        kind = git("cat-file", "-t", sha).strip()
        if kind != "blob":
            continue
        size = git("cat-file", "-s", sha).strip()
        try:
            if int(size or 0) > 4_000_000:
                continue
        except ValueError:
            continue
        body = subprocess.run(["git", "-C", a.repo, "cat-file", "blob", sha],
                              capture_output=True).stdout.decode("utf8", "replace")
        scanned_blobs += 1
        scan_text(f"(history blob {sha[:10]} as {path})", body)

    # 4. Commit messages, which are also history and also leak.
    scan_text("(commit messages)", git("log", "--all", "--format=%H%n%B"))

    if hits:
        print("LEAK DETECTED -- the seal is not valid:", file=sys.stderr)
        for h in sorted(set(hits)):
            print(f"  {h}", file=sys.stderr)
        return 1
    print(f"no leak: {len(needles)} exact identifier(s) plus {len(cwes)} "
          f"vulnerability class(es) and {len(counts)} count(s) in holdout "
          f"context, from {len(cands)} candidate(s), checked against")
    print(f"  {len(tracked)} tracked file(s)")
    print(f"  {scanned_untracked} untracked worktree file(s), INCLUDING "
          f"gitignored ones (vendored directories and binaries excluded)")
    print(f"  {scanned_blobs} historical blob(s) -- contents, not just messages")
    print(f"  all commit messages on all refs")
    print("  note: a bare CWE id is not treated as a leak on its own -- it "
          "occurs legitimately in PRISM's taxonomy. Classes are matched only "
          "when stated alongside holdout vocabulary.")
    print(f"  repository: {a.repo}")
    print(f"  pool sha256: {sha256_file(a.pool)}")
    return 0


# --------------------------------------------------------------------------- #
def main(argv=None) -> int:
    p = argparse.ArgumentParser("holdout2_select", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("precommit", help="bind the dataset BEFORE selection")
    pc.add_argument("--index", required=True, help="the SOURCE dataset index")
    pc.add_argument("--source", required=True, help="dataset name/URL")
    pc.add_argument("--revision", required=True, help="immutable revision or release tag")
    pc.add_argument("--custodian", required=True)
    pc.add_argument("--replace", action="store_true",
                    help="deliberately restart against a different dataset; the "
                         "attempt is recorded and sealed with the manifest")
    pc.set_defaults(fn=cmd_precommit)

    n = sub.add_parser("normalise", help="map a dataset index onto the schema")
    n.add_argument("--index", required=True)
    n.add_argument("--out", required=True)
    n.add_argument("--column-map", default="",
                   help='JSON, e.g. {"repo":"project_url","vuln_commit":"sha"}')
    n.set_defaults(fn=cmd_normalise)

    s = sub.add_parser("select", help="apply eligibility and ordering")
    s.add_argument("--index", required=True, help="normalised index JSON")
    s.add_argument("--out", required=True)
    s.add_argument("--show", action="store_true",
                   help="print candidate identities (custodian terminal only)")
    s.add_argument("--exclude", default="",
                   help="JSON list of candidate ids/repos already SPENT on a "
                        "previous holdout. A second holdout drawn from the same "
                        "dataset must not reuse them: the first result is "
                        "known, so a repeat candidate is one the system has "
                        "already been measured against and possibly fixed for. "
                        "The list's sha256 is sealed, so the exclusion is "
                        "verifiable without publishing who was excluded.")
    s.set_defaults(fn=cmd_select)

    m = sub.add_parser("measure", help="apply size/shape rules after cloning")
    m.add_argument("--pool", required=True)
    m.add_argument("--checkout", default=os.path.join(HOME, "checkouts"))
    m.set_defaults(fn=cmd_measure)

    l = sub.add_parser("leakcheck", help="prove no identity reached the repo")
    l.add_argument("--pool", required=True)
    l.add_argument("--repo", default=ROOT)
    l.set_defaults(fn=cmd_leakcheck)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
