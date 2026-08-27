#!/usr/bin/env python
"""End-to-end: scan -> regions -> slices -> oracle -> validation -> verdict.

Emits region verdicts as scoreable findings so the holdout scorer can line them
up with its assertions on family AND place. A correct judgement that nobody can
match to an assertion scores as a miss, so the mapping is part of the product,
not part of the reporting.

    tools/run_loop.py --repo PATH --out slices.json      # export for reading
    tools/run_loop.py --repo PATH --verdicts v.json --findings f.json

The oracle is deliberately out of process: this exports slices, a reader (a real
provider, or an in-session one) writes verdicts, and this converts them back.
That boundary is what makes the reading step auditable -- the prompts and the
answers are both files with hashes.
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from prism import scan                            # noqa: E402
from prism.graph import SPG                       # noqa: E402
from prism import discovery as D                  # noqa: E402
from prism import evidence_slice as ES            # noqa: E402
from prism import family_map as FM                # noqa: E402

#: Family -> class id, INVERTED FROM THE FROZEN SCORER MAP.
#:
#: This was a hand-written table, and almost every entry disagreed with the
#: scorer: cmdi mapped to class 3, which the scorer calls ldapi; xxe to class 5,
#: which it calls xpathi; ssrf, authz, authn and six more to classes the scorer
#: has no family for at all. A correct judgement, at the right place, emitted
#: under a class the scorer cannot map is unmatchable -- which is precisely the
#: shape of HOLDOUT-2's result: 35% right file, 40% right family, 0% both.
#:
#: There is now one table, the frozen one, and this is derived from it. A family
#: the scorer does not know cannot be emitted, and that shows up as a named gap
#: rather than as a silent miss.
def _family_to_class():
    from corpora.holdout_spec import CLASS_FAMILY_MAP
    out = {}
    for cid, fam in sorted(CLASS_FAMILY_MAP.items()):
        out.setdefault(fam, cid)      # lowest class id wins, deterministically
    return out


FAMILY_CLASS = _family_to_class()

#: Families this pipeline can name but the scorer cannot score. Reported, never
#: silently dropped.
UNSCOREABLE = ("xxe", "ssti", "open_redirect", "session", "cache_poisoning",
               "unknown")


def export(repo: str, out: str, min_score: float, limit: int) -> int:
    res = scan(repo, cache_path=None)
    spg = SPG(res.facts)
    regions = D.regions(res, spg, min_score=min_score)
    rows = []
    for r in regions[:limit] if limit else regions:
        s = ES.build_region(r, res, repo, spg)
        rows.append({**s.render(), "prompt": s.prompt(), "digest": s.digest,
                     "region": r.dict(), "families": FM.families_for(r)})
    with open(out, "w") as fh:
        json.dump(rows, fh, indent=2, sort_keys=True)
    print(f"exported {len(rows)} region slices -> {out}")
    print(f"  avg prompt chars: {round(sum(len(r['prompt']) for r in rows)/max(1,len(rows)))}")
    return 0


def convert(slices_path: str, verdicts_path: str, out: str) -> int:
    """Region verdicts -> findings the scorer can match."""
    rows = {r["claim_id"]: r for r in json.load(open(slices_path))}
    verdicts = json.load(open(verdicts_path))
    verdicts = verdicts.get("v", verdicts)
    findings = []
    skipped = {"defended": 0, "insufficient_evidence": 0, "unmatched_id": 0}
    unscoreable = {}
    for cid, mv in verdicts.items():
        row = rows.get(cid) or next(
            (r for k, r in rows.items() if k.startswith(cid)), None)
        if row is None:
            skipped["unmatched_id"] += 1
            continue
        if mv.get("verdict") != "vulnerable":
            skipped[mv.get("verdict", "insufficient_evidence")] = \
                skipped.get(mv.get("verdict", "insufficient_evidence"), 0) + 1
            continue
        reg = row["region"]
        conf = {"high": 0.85, "medium": 0.6, "low": 0.4}.get(mv.get("conf"), 0.5)
        # Computed on demand when the slice file predates the families field, so
        # a verdict recorded against an older export still round-trips.
        fams = row.get("families") or FM.families_for(type("R", (), reg))
        for fam in fams:
            if fam not in FAMILY_CLASS:
                unscoreable[fam] = unscoreable.get(fam, 0) + 1
                continue
            findings.append({
                "class_id": FAMILY_CLASS.get(fam, 0),
                "family": fam,
                # A region-level claim is a claim about the REGION. The line is
                # the region's start, and the scorer's file-level tolerance is
                # what makes that matchable; pretending to a specific line would
                # be precision the evidence does not carry.
                "loc": {"file": reg["file"], "line": reg["start_line"]},
                "region_end_line": reg["end_line"],
                "language": row.get("language", ""),
                "disposition": "investigative",
                "evidence_tier": "static-inference",
                "confidence": conf,
                "suppressed": False,
                "claim_id": cid,
                "fingerprint": f"{cid}:{fam}",
                "title": f"{fam}: {mv.get('why','')[:120]}",
                "proof": {"source": "region_verdict", "cites": mv.get("cites", []),
                          "reasoning": mv.get("why", "")},
            })
    with open(out, "w") as fh:
        json.dump(findings, fh, indent=2, sort_keys=True)
    print(f"converted {len(findings)} finding(s) from "
          f"{sum(1 for m in verdicts.values() if m.get('verdict')=='vulnerable')} "
          f"vulnerable verdict(s) -> {out}")
    print(f"  not emitted: {skipped}")
    if unscoreable:
        print(f"  NAMED BUT UNSCOREABLE (scorer has no family): {unscoreable}")
    return 0


def crucible(findings_path: str, out: str, budget: int,
             slices_path: str = "") -> int:
    """Run a real runtime probe for every finding whose class has one.

    Only two shapes exist -- command injection and path traversal -- and both
    are DIFFERENTIAL: the marker is a value only successful exploitation
    produces, so a safe implementation that echoes the payload cannot fake it.

    A probe that reproduces raises confidence to proof. Nothing else lowers the
    verdict: `not_reproduced` bounds the harness, `executor_unsupported` bounds
    PRISM, and neither is evidence that the code is safe. Written back onto the
    finding so the certificate carries what was executed, not just what was
    concluded.
    """
    if os.environ.get("PRISM_CRUCIBLE_SRC"):
        os.environ.setdefault(
            "PRISM_HARNESS_STAGE",
            os.path.join(os.environ["PRISM_CRUCIBLE_SRC"], ".harness-stage"))
    from prism import crucible_transport as CT
    from prism import probe_harness as PH
    from prism.loop import RUNTIME_SHAPES, _LANG

    from prism import slice_harness as SH
    from prism import evidence_slice as ES
    findings = json.load(open(findings_path))
    builders = {"command_injection": PH.command_injection,
                "path_traversal": PH.path_traversal}
    # Slices, so a probe can be built from the finding's OWN code. Without them
    # only the canonical shapes are available, and those prove nothing about a
    # particular finding.
    slices = {}
    if slices_path and os.path.exists(slices_path):
        for row in json.load(open(slices_path)):
            slices[row["claim_id"]] = row
    ran = collections.Counter()
    for f in findings:
        shape = RUNTIME_SHAPES.get(f.get("class_id"))
        lang = _LANG.get(str(f.get("language", "")).lower())
        if shape is None:
            f["runtime"] = {"outcome": "executor_unsupported",
                            "detail": f"no runtime experiment for class "
                                      f"{f.get('class_id')}"}
            ran["no_shape"] += 1
            continue
        if lang is None or shape not in builders:
            f["runtime"] = {"outcome": "executor_unsupported",
                            "detail": f"shape={shape} language={f.get('language')!r} "
                                      f"-- declared, not implemented"}
            ran["unsupported"] += 1
            continue
        # PER-FINDING FIRST. A harness lifted from this finding's own code
        # answers the question actually being asked; the canonical shape does
        # not. It only builds for self-contained functions, and when it cannot
        # the reason is recorded -- harness_build_failed is PRISM failing to
        # construct an experiment, which is neither "safe" nor "not reproduced".
        # The claim id, carried explicitly. Recovering it from the fingerprint
        # by splitting on the first colon yielded "region" for every finding --
        # ids are `region:<hash>` and fingerprints are `region:<hash>:<family>`
        # -- so no slice was ever found and the per-finding harness never ran.
        cid = f.get("claim_id") or str(f.get("fingerprint", "")).rsplit(":", 1)[0]
        row = slices.get(cid)
        if row is not None:
            sl = ES.Slice(claim_id=cid, claim=row.get("claim", ""),
                          class_id=f["class_id"], class_name="",
                          language=row.get("language", ""),
                          location=row.get("location", {}))
            sl.source_excerpts = row.get("source_excerpts", [])
            built = SH.build(sl, shape, row.get("language", ""))
            if built.ok:
                try:
                    r = CT.execute(built.language, built.files, built.marker,
                                   experiment_id=f"sh-{cid[:12]}",
                                   timeout_sec=420, budget=budget)
                except Exception as e:
                    r = {"outcome": "executor_unavailable", "detail": str(e)[:200]}
                r["harness"] = "slice_derived"
                r["entry"] = built.entry
                r["proves_this_finding"] = True
                r["means"] = ("this finding's own function was executed with a "
                              "payload; the marker is a value only successful "
                              "exploitation produces")
                if r.get("outcome") == "proven_vulnerable":
                    f["confidence"] = 0.95
                    f["evidence_tier"] = "runtime-proof"
                f["runtime"] = r
                ran[f"slice:{r.get('outcome','?')}"] += 1
                continue
            f["runtime_build"] = {"outcome": "harness_build_failed",
                                  "reason": built.reason,
                                  "proves_this_finding": False,
                                  "means": ("PRISM could not construct an "
                                            "experiment for this finding. Not "
                                            "safe, not not-reproduced")}
            ran["harness_build_failed"] += 1

        probe = builders[shape](lang, vulnerable=True)
        eid = f"e2e-{f['class_id']}-{probe.digest[:10]}"
        try:
            r = CT.execute(lang, probe.files, probe.marker, experiment_id=eid,
                           timeout_sec=420, budget=budget)
        except Exception as e:
            r = {"outcome": "executor_unavailable", "detail": str(e)[:200]}
        r["probe_digest"] = probe.digest
        r["shape"] = shape
        # WHAT THIS PROBE ACTUALLY PROVES.
        #
        # The probe runs a CANONICAL instance of the shape, not the code this
        # finding is about. So a reproduction establishes that the shape is
        # exploitable in this language, inside this sandbox -- and says nothing
        # about whether THIS finding is reachable or exploitable. Writing
        # `proven_vulnerable` onto the finding, and raising its confidence to
        # 0.95, would be manufacturing runtime proof for code that was never
        # executed. It is relabelled, and it does not move confidence.
        #
        # Real per-finding proof needs a harness generated FROM the slice. That
        # is not built, and pretending otherwise is worse than not having it.
        # A canonical probe never executes this finding's code, regardless of
        # whether the executor reproduced, refused, failed, or was unavailable.
        r["proves_this_finding"] = False
        if r.get("outcome") == "proven_vulnerable":
            r["outcome"] = "shape_reproduces"
            r["means"] = ("the canonical form of this shape is exploitable in "
                          "this language and sandbox. NOT evidence about this "
                          "finding: the probe did not run this code")
        elif r.get("outcome") == "not_reproduced":
            r["means"] = ("the canonical shape did not reproduce here. Bounds "
                          "the harness, not the application")
        f["runtime"] = r
        ran[r.get("outcome", "?")] += 1
    with open(out, "w") as fh:
        json.dump(findings, fh, indent=2, sort_keys=True)
    print(f"crucible: {len(findings)} finding(s) -> {out}")
    print(f"  outcomes: {dict(ran)}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser("run_loop")
    ap.add_argument("--repo")
    ap.add_argument("--out", default="slices.json")
    ap.add_argument("--min-score", type=float, default=0.0)
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--slices")
    ap.add_argument("--verdicts")
    ap.add_argument("--findings")
    ap.add_argument("--crucible", action="store_true")
    ap.add_argument("--budget", type=int, default=2)
    a = ap.parse_args(argv)
    if a.crucible:
        return crucible(a.findings, a.out, a.budget, a.slices or "")
    if a.verdicts:
        return convert(a.slices, a.verdicts, a.findings or "findings.json")
    return export(a.repo, a.out, a.min_score, a.limit)


if __name__ == "__main__":
    sys.exit(main())
