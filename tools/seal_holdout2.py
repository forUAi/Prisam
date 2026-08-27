#!/usr/bin/env python
"""Custodian tool for the replacement blind holdout (HOLDOUT-2).

The problem this solves: the session that changes PRISM must not see the
holdout. Not its source, not its labels, not its findings, not even a per-class
breakdown -- because a breakdown is enough to steer a fix. But that same session
has to be able to (a) verify the seal exists and is intact, and (b) know at a
checkpoint whether the gate passed.

So the tool separates three roles, and each subcommand is safe for exactly one:

    seal      custodian  pins candidates, freezes the spec, writes the manifest
    run       custodian  scans, writes results OUTSIDE the repo, prints a digest
    status    ANYONE     manifest presence, spec digest, consultations left
    unseal    custodian  at a declared checkpoint, prints the numbers

`run` deliberately prints no counts, no class ids and no file names -- only a
commitment hash of the results and whether the run completed. That hash lets the
implementation session prove later that the revealed numbers are the ones that
were produced then, without learning anything now.

Results are written to $PRISM_HOLDOUT_HOME (default ~/.prism-holdout), never
into the repository, so a `git status` in the implementation session cannot leak
them either.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from corpora.holdout_spec import SPEC, spec_digest                  # noqa: E402
from corpora import holdout_groundtruth as GT                       # noqa: E402
from corpora import holdout_score as SC                             # noqa: E402

HOME = os.environ.get("PRISM_HOLDOUT_HOME",
                      os.path.join(os.path.expanduser("~"), ".prism-holdout"))
MANIFEST = os.path.join(HOME, "manifest.json")
RESULTS = os.path.join(HOME, "results")
LEDGER = os.path.join(HOME, "consultations.jsonl")
#: The one artefact that lives in the repo: proof a seal exists, and nothing else.
PUBLIC_STUB = os.environ.get(
    "PRISM_HOLDOUT_STUB", os.path.join(ROOT, "corpora", "HOLDOUT2-SEAL.json"))


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _git(repo: str, *args: str) -> str:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True,
                          text=True, timeout=300).stdout.strip()


# --------------------------------------------------------------------------- #
def cmd_seal(a) -> int:
    """Pin candidates and freeze the spec. Custodian only.

    Reads a candidate pool JSON the custodian assembled. This tool never chooses
    candidates from the internet and never reads their source; it applies the
    published ordering rule and records the whole pool, accepted and rejected.
    """
    if os.path.exists(MANIFEST) and not a.force:
        print(f"REFUSING: a seal already exists at {MANIFEST}. "
              f"Re-sealing destroys the blindness of the existing one; pass "
              f"--force only when deliberately replacing a spent holdout.",
              file=sys.stderr)
        return 2
    with open(a.pool) as fh:
        loaded = json.load(fh)

    # Accept the selector's own output directly. Requiring a hand-built list was
    # an invitation to hand-editing between selection and sealing, which is the
    # one place a custodian could still exercise judgement without leaving a
    # trace. `tools/holdout2_select.py` emits `prism-holdout-pool/2`.
    if isinstance(loaded, dict) and loaded.get("format") == "prism-holdout-pool/2":
        if loaded.get("unmet_quotas"):
            print(f"REFUSING: the selection has unmet quotas "
                  f"{loaded['unmet_quotas']}. Widen the index and re-select; do "
                  f"not seal a partial holdout.", file=sys.stderr)
            return 2
        if not loaded.get("measured"):
            print("REFUSING: run `holdout2_select.py measure` after cloning. The "
                  "size and shape rules are not decidable from an index alone.",
                  file=sys.stderr)
            return 2
        pool = [{**c, "name": c["id"], "commit": c["vuln_commit"]}
                for c in loaded["candidates"]]
        provenance = {k: loaded.get(k) for k in
                      ("source_index_sha256", "normalised_index_sha256",
                       "column_map", "dataset_source", "dataset_revision",
                       "spec_digest", "pool_size", "eligible",
                       "precommitment", "refill_rounds", "negatives_scorable")}
    elif isinstance(loaded, list) and loaded:
        pool, provenance = loaded, {}
    else:
        print("candidate pool must be a prism-holdout-pool/2 document or a "
              "non-empty JSON list", file=sys.stderr)
        return 2

    for c in pool:
        for k in ("name", "repo", "commit", "language", "ground_truth_rule"):
            if k not in c:
                print(f"candidate missing {k!r}: {c.get('name', c)}", file=sys.stderr)
                return 2
        c.setdefault("rejected_for", "")
        c["order_key"] = hashlib.sha256(
            f"{c['repo']}@{c['commit']}".encode()).hexdigest()

    accepted = sorted((c for c in pool if not c["rejected_for"]
                       and c.get("selected", True)),
                      key=lambda c: c["order_key"])
    if not accepted:
        print("every candidate was rejected; nothing to seal", file=sys.stderr)
        return 2

    # Ground truth is derived and validated HERE, not asserted. A candidate
    # whose rule cannot be executed cannot be sealed, because a holdout scored
    # against an unevaluable claim produces a number that looks like a
    # measurement and is not one.
    assertions = []
    gt_errors = []
    for c in accepted:
        res = GT.derive(c)
        if not res.ok:
            gt_errors.append(f"{c.get('id', c.get('name'))}: {res.error}")
            continue
        assertions.extend(res.assertions)
    if gt_errors:
        print("REFUSING: ground truth could not be derived for "
              f"{len(gt_errors)} candidate(s):", file=sys.stderr)
        for e in gt_errors[:10]:
            print(f"  {e}", file=sys.stderr)
        return 2
    # Every assertion used for targeted gating must have a location. Without
    # one the scorer marks it `unlocated` and the whole run comes back
    # valid_for_gating: false -- and sealing anyway spends the single-run
    # consultation budget on a corpus already known to be ungateable.
    # Demonstrated: a candidate with no path sealed cleanly, `run` consumed the
    # budget, and the scored result reported valid_for_gating: False with 2
    # unlocated assertions.
    unlocated = [a for a in assertions if not str(a.path or "").strip()]
    if unlocated:
        print(f"REFUSING: {len(unlocated)} assertion(s) have no location, so the "
              f"run would be invalid for gating before it started.",
              file=sys.stderr)
        for a in unlocated[:8]:
            print(f"  {a.unit_id} ({a.family})", file=sys.stderr)
        print("  Run `measure` -- it derives a location from the fix diff where "
              "that is unambiguous, and rejects the candidate where it is not.",
              file=sys.stderr)
        return 2

    units = GT.scan_units(assertions)
    negatives = sum(1 for a in assertions if not a.expect_finding)
    if negatives < 1:
        print("REFUSING: no scorable negative assertions.", file=sys.stderr)
        return 2

    os.makedirs(HOME, exist_ok=True)
    manifest = {
        "assertions": [a.dict() for a in assertions],
        "scan_units": units,
        "groundtruth_digest": GT.digest(assertions),
        "assertion_count": len(assertions),
        "negative_assertion_count": negatives,
        "location_precision": dict(collections.Counter(
            a.location_precision or "unspecified" for a in assertions)),
        # Verifiable without publishing WHO was excluded. `loaded` may be the
        # payload dict or a bare candidate list depending on how the pool was
        # assembled, and a bare list has no exclusions to record.
        "exclusions_sha256": (loaded.get("exclusions_sha256", "")
                              if isinstance(loaded, dict) else ""),
        "exclusions_count": (loaded.get("exclusions_count", 0)
                             if isinstance(loaded, dict) else 0),
        "format": "prism-holdout-manifest/2",
        "sealed_at": _now(),
        "spec_version": SPEC.version,
        "spec_digest": spec_digest(),
        "spec": json.loads(SPEC.canonical()),
        "selection_rule": SPEC.selection_rule,
        "pool_size": len(pool),
        "pool": pool,
        "selected": accepted,
        "consultation_budget": SPEC.consultation_budget,
        "custodian": a.custodian,
        "selection_provenance": provenance,
    }
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    manifest["manifest_digest"] = hashlib.sha256(body.encode()).hexdigest()
    with open(MANIFEST, "w") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)

    # The only thing that enters the repository. Deliberately carries no
    # candidate names: knowing WHICH repositories are in the holdout is already
    # enough to tune against them.
    with open(PUBLIC_STUB, "w") as fh:
        json.dump({
            "format": "prism-holdout-seal/2",
            "sealed_at": manifest["sealed_at"],
            "spec_digest": manifest["spec_digest"],
            "manifest_digest": manifest["manifest_digest"],
            "selected_count": len(accepted),
            "languages": sorted({c["language"] for c in accepted}),
            "consultation_budget": SPEC.consultation_budget,
            "custodian": a.custodian,
            "source_index_sha256": provenance.get("source_index_sha256", ""),
            "normalised_index_sha256": provenance.get("normalised_index_sha256", ""),
            "column_map": provenance.get("column_map", {}),
            "dataset_source": provenance.get("dataset_source", ""),
            "dataset_revision": provenance.get("dataset_revision", ""),
            "pool_size": provenance.get("pool_size", 0),
            "groundtruth_digest": manifest["groundtruth_digest"],
            "assertion_count": len(assertions),
            "negative_assertion_count": negatives,
            "precommitment_replacements": (provenance.get("precommitment") or {})
                .get("replacement_number", 0),
            "location_precision": manifest["location_precision"],
            "note": "Proof that a sealed holdout exists. Candidate identities "
                    "live only in the custodian's manifest. Knowing which "
                    "repositories are in the holdout is enough to tune against "
                    "it, so they are not recorded here.",
        }, fh, indent=2, sort_keys=True)
    print(f"sealed {len(accepted)} candidate(s) from a pool of {len(pool)}")
    print(f"  manifest : {MANIFEST}   (custodian only)")
    print(f"  seal stub: {PUBLIC_STUB}  (safe to commit)")
    print(f"  spec digest     : {manifest['spec_digest']}")
    print(f"  manifest digest : {manifest['manifest_digest']}")
    return 0


def cmd_status(a) -> int:
    """Safe for anyone, including the implementation session."""
    if os.path.exists(PUBLIC_STUB):
        with open(PUBLIC_STUB) as fh:
            stub = json.load(fh)
        used = sum(1 for _ in open(LEDGER)) if os.path.exists(LEDGER) else 0
        print(f"{os.environ.get('PRISM_HOLDOUT_NAME', 'HOLDOUT')}: SEALED")
        for k in ("sealed_at", "spec_digest", "manifest_digest",
                  "groundtruth_digest", "source_index_sha256",
                  "normalised_index_sha256", "dataset_source",
                  "dataset_revision", "selected_count", "assertion_count",
                  "negative_assertion_count", "location_precision",
                  "precommitment_replacements", "pool_size", "languages",
                  "custodian"):
            print(f"  {k:16s} {stub.get(k)}")
        print(f"  consultations    {used} of {stub.get('consultation_budget')}")
        live = spec_digest()
        if live != stub.get("spec_digest"):
            print(f"  !! SPEC HAS CHANGED SINCE SEALING\n"
                  f"     sealed {stub.get('spec_digest')}\n"
                  f"     now    {live}\n"
                  f"     The seal is VOID: the scorer, exclusions, dedup rule or "
                  f"thresholds moved, so any comparison would measure the "
                  f"scoring code rather than the product.")
            return 1
        print("  spec digest matches the seal")
        return 0
    print(f"{os.environ.get('PRISM_HOLDOUT_NAME', 'HOLDOUT')}: NOT SEALED")
    print("  PRISM currently has no corpus that can support a generalisation "
          "claim.\n  See evidence/HOLDOUT-2-PROTOCOL.md.")
    return 1


def cmd_run(a) -> int:
    """Scan the sealed corpora. Prints a commitment, never a result."""
    if not os.path.exists(MANIFEST):
        print("no sealed manifest; run `seal` first", file=sys.stderr)
        return 2
    with open(MANIFEST) as fh:
        manifest = json.load(fh)
    if spec_digest() != manifest["spec_digest"]:
        print("REFUSING: the frozen spec changed since sealing. Comparing now "
              "would measure the scorer, not the product.", file=sys.stderr)
        return 2
    used = sum(1 for _ in open(LEDGER)) if os.path.exists(LEDGER) else 0
    if used >= manifest["consultation_budget"] and not a.force:
        print(f"REFUSING: consultation budget {manifest['consultation_budget']} "
              f"already used ({used}). This holdout is spent.", file=sys.stderr)
        return 2

    from prism.pipeline import scan
    os.makedirs(RESULTS, exist_ok=True)
    stamp = _now().replace(":", "").replace("-", "")
    out_path = os.path.join(RESULTS, f"run-{stamp}.json")

    units = manifest["scan_units"]
    payload = {"ran_at": _now(), "prism_commit": _git(ROOT, "rev-parse", "HEAD"),
               "spec_digest": manifest["spec_digest"],
               "groundtruth_digest": manifest["groundtruth_digest"],
               "units": {}}
    findings_by_unit = {}
    runtime_by_unit = {}
    loc_by_unit = {}

    # BOTH revisions of every case are checked out and scanned. The previous
    # version scanned `vuln_commit` only, so every counted negative was
    # fictional: a `fix_commit` column contributed to the 40-negative quota and
    # was never cloned, never scanned and never scored.
    for uid, u in sorted(units.items()):
        root = os.path.join(a.checkout, uid.replace("@", "__"))
        if not os.path.isdir(root):
            payload["units"][uid] = {"error": "not checked out", **_unit_meta(u)}
            continue
        actual = _git(root, "rev-parse", "HEAD")
        if not actual.startswith(u["commit"]):
            payload["units"][uid] = {
                "error": f"at {actual[:12]}, pinned {u['commit'][:12]}",
                **_unit_meta(u)}
            continue
        t0 = time.time()
        res = scan(root, prove_findings=True,
                   drop_below=manifest["spec"]["thresholds"]["drop_below_priority"])
        elapsed = time.time() - t0
        rows = [{"class_id": f.class_id, "title": f.title, "loc": {
                    "file": f.loc.file, "line": f.loc.line},
                 "disposition": f.disposition, "evidence_tier": f.evidence_tier,
                 "confidence": f.confidence, "suppressed": f.suppressed,
                 "fingerprint": f.fingerprint}
                for f in res.findings]
        findings_by_unit[uid] = rows
        runtime_by_unit[uid] = elapsed
        # The scan already counted this. Not passing it made
        # `findings_per_kloc` None on every real run while the report and the
        # handoff both promised it -- the scorer supported it and only the
        # standalone tests ever exercised that path.
        loc_by_unit[uid] = int(res.stats.get("loc", 0) or 0)
        payload["units"][uid] = {**_unit_meta(u), "commit": actual,
                                 "findings": rows, "stats": res.stats,
                                 "loc": loc_by_unit[uid],
                                 "runtime_seconds": round(elapsed, 2)}

    # Scored with the FROZEN scorer, at run time, and committed to along with
    # the raw output. Scoring later would let the scorer move after the result
    # was seen, which is not a measurement.
    scored = SC.score(manifest["assertions"], findings_by_unit, runtime_by_unit,
                      loc_by_unit=loc_by_unit)
    payload["scored"] = scored

    with open(out_path, "w") as fh:
        json.dump(payload, fh, indent=2, sort_keys=True)
    raw_digest = _sha256_file(out_path)
    scored_digest = SC.digest(scored)
    with open(LEDGER, "a") as fh:
        fh.write(json.dumps({"at": payload["ran_at"],
                             "prism_commit": payload["prism_commit"],
                             "raw_digest": raw_digest,
                             "scored_digest": scored_digest}) + "\n")

    # Everything below is deliberately content-free: two commitments and
    # nothing that could steer a fix.
    print("run complete; raw and scored results withheld")
    print(f"  prism commit    : {payload['prism_commit']}")
    print(f"  spec digest     : {manifest['spec_digest']}")
    print(f"  raw digest      : {raw_digest}")
    print(f"  scored digest   : {scored_digest}")
    print(f"  stored at       : {out_path}  (custodian only)")
    print(f"  consultations   : {used + 1} of {manifest['consultation_budget']}")
    print("\nThese two digests commit to the complete raw output and to the "
          "scored result.\nPublish them now; reveal the numbers with `unseal` "
          "at the declared checkpoint.")
    return 0


def _unit_meta(u):
    return {"unit_id": u["unit_id"], "case_id": u["case_id"], "role": u["role"]}


def cmd_unseal(a) -> int:
    """Reveal, at a declared checkpoint. Custodian action."""
    if not os.path.isdir(RESULTS):
        print("no runs recorded", file=sys.stderr)
        return 2
    runs = sorted(os.listdir(RESULTS))
    if not runs:
        print("no runs recorded", file=sys.stderr)
        return 2
    path = os.path.join(RESULTS, a.run or runs[-1])
    print(f"UNSEALING {os.path.basename(path)}")
    print(f"  raw digest (verify against the published commitment): "
          f"{_sha256_file(path)}")
    with open(path) as fh:
        payload = json.load(fh)
    scored = payload.get("scored") or {}
    print(f"  scored digest: {SC.digest(scored) if scored else '(none)'}")
    print(f"  prism commit : {payload['prism_commit']}")
    print(f"  spec digest  : {payload.get('spec_digest', '')}")
    errs = [(k, v["error"]) for k, v in payload["units"].items() if "error" in v]
    if errs:
        print(f"\n  {len(errs)} scan unit(s) did not run:")
        for k, e in errs[:10]:
            print(f"    {k}: {e}")
    print()
    print(SC.render(scored) if scored else "  no scored result recorded")
    print("\nRaw findings for every unit are in the run file. The scorer that "
          "produced these numbers is frozen in corpora/holdout_score.py and "
          "hashed into the spec digest above.")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser("seal_holdout2", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("seal", help="custodian: pin candidates and freeze the spec")
    s.add_argument("--pool", required=True, help="candidate pool JSON")
    s.add_argument("--custodian", required=True, help="who sealed this")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_seal)

    st = sub.add_parser("status", help="anyone: is a seal present and intact")
    st.set_defaults(fn=cmd_status)

    r = sub.add_parser("run", help="custodian: scan and commit to the result")
    r.add_argument("--checkout", default=os.path.join(HOME, "checkouts"))
    r.add_argument("--force", action="store_true")
    r.set_defaults(fn=cmd_run)

    u = sub.add_parser("unseal", help="custodian: reveal at a declared checkpoint")
    u.add_argument("--run", default="")
    u.set_defaults(fn=cmd_unseal)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
