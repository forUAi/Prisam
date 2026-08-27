"""The frozen HOLDOUT-2 scorer. TP, FP, FN, TN, and what it refuses to count.

Frozen before sealing and hashed into the manifest, because a scorer that can
move after a result is seen is not a measurement. `run` refuses if the spec
digest changed.

The counting rule, stated so it can be argued with:

    For each assertion (unit, family, path, expect_finding):

      expect_finding and a matching finding exists      -> TP
      expect_finding and none exists                    -> FN
      not expect_finding and a matching finding exists  -> FP
      not expect_finding and none exists                -> TN

`matching` means: same family, on the same scan unit, and -- when the ground
truth supplies a path -- in that file within LOCATION_TOLERANCE_LINES.

Two things this deliberately does NOT do.

It does not score a fixed revision as globally clean. The negative asserts that
ONE family is absent at ONE place. A real application has other defects, and a
fix commit establishes nothing about them.

It does not silently discard the rest of the output. Every finding that no
assertion speaks to is counted as `unscored` and reported. On a real repository
that is most of them, and a scorer that dropped them would let a scanner emit
anything it liked outside the labelled sites at no cost.
"""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Sequence

from .holdout_groundtruth import LOCATION_TOLERANCE_LINES
from .holdout_spec import CLASS_FAMILY_MAP, SCORING_EXCLUSIONS

SCORER_VERSION = "prism-holdout-scorer/2"


def _excluded(finding: Dict[str, Any]) -> str:
    """Why this finding is not scored, or "" if it is."""
    cid = finding.get("class_id")
    if f"class:{cid}" in SCORING_EXCLUSIONS:
        return SCORING_EXCLUSIONS[f"class:{cid}"]
    disp = finding.get("disposition", "")
    if f"disposition:{disp}" in SCORING_EXCLUSIONS:
        return SCORING_EXCLUSIONS[f"disposition:{disp}"]
    tier = finding.get("evidence_tier", "")
    if f"tier:{tier}" in SCORING_EXCLUSIONS:
        return SCORING_EXCLUSIONS[f"tier:{tier}"]
    if finding.get("suppressed"):
        return "suppressed"
    return ""


def _family(finding: Dict[str, Any]) -> str:
    return CLASS_FAMILY_MAP.get(finding.get("class_id"), "")


def _same_place(finding: Dict[str, Any], path: str, line: int) -> bool:
    """Is this finding at the place the ground truth is talking about?

    `not path -> True` used to mean "anywhere in the repository counts". An
    adversarial fixture showed what that buys: a case whose declared defect is in
    Target.java, an UNRELATED same-family defect in Other.java present in both
    revisions, and PRISM never detecting the declared one at all. Scored:
    TP=1, FP=1. A true positive awarded for a vulnerability that was not found,
    and a false positive charged for one the fix never claimed to remove.
    Whatever that is, it is not targeted.

    An assertion with no location is now excluded from the targeted metric
    entirely and reported in its own bucket -- see `score`.
    """
    if not path:
        return False                     # unlocatable: handled before we get here
    loc = finding.get("loc") or {}
    fpath = str(loc.get("file") or "")
    if not fpath:
        return False
    if not (fpath.endswith(path) or path.endswith(fpath)):
        return False
    if not line:
        return True
    try:
        fl = int(loc.get("line") or 0)
    except (TypeError, ValueError):
        return False
    return fl == 0 or abs(fl - line) <= LOCATION_TOLERANCE_LINES


@dataclass
class TierScore:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def fpr(self) -> float:
        return self.fp / (self.fp + self.tn) if (self.fp + self.tn) else 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    def dict(self) -> Dict[str, Any]:
        return {**asdict(self), "recall": round(self.recall, 4),
                "fpr": round(self.fpr, 4), "precision": round(self.precision, 4)}


#: Tiers scored separately, because they are optimised for different things.
TIERS = ("blocking", "investigative_coverage")


def _in_tier(finding: Dict[str, Any], tier: str) -> bool:
    d = finding.get("disposition", "")
    if tier == "blocking":
        return d == "blocking"
    return d in ("blocking", "investigative")


def score(assertions: Sequence[Dict[str, Any]],
          findings_by_unit: Dict[str, List[Dict[str, Any]]],
          runtime_by_unit: Dict[str, float] | None = None,
          loc_by_unit: Dict[str, int] | None = None) -> Dict[str, Any]:
    """Score one holdout run. Pure function of its inputs.

    Returns THREE separate things, deliberately never combined:

      targeted_pair_accuracy       TP/FN/FP/TN at the declared locations
      whole_repository_volume      findings elsewhere, as a rate with no truth
      completeness                 what could not be evaluated, and the bounds
    """
    runtime_by_unit = runtime_by_unit or {}
    loc_by_unit = loc_by_unit or {}
    tiers = {t: TierScore() for t in TIERS}
    per_family: Dict[str, Dict[str, TierScore]] = defaultdict(
        lambda: {t: TierScore() for t in TIERS})
    rows: List[Dict[str, Any]] = []
    matched_ids: Dict[str, set] = defaultdict(set)
    unsupported: List[Dict[str, Any]] = []

    unlocated: List[Dict[str, Any]] = []
    for a in assertions:
        unit = a["unit_id"]
        fam = a["family"]
        found = findings_by_unit.get(unit)
        if found is None:
            unsupported.append({**a, "reason": "scan unit produced no result "
                                               "(not checked out, or scan failed)"})
            continue
        if not a.get("path"):
            # No location, so nothing can be said about WHERE. Counted, named,
            # and kept out of the targeted numbers rather than quietly matching
            # anything of the right family.
            unlocated.append({**a, "reason": "ground truth supplies no path; "
                                             "a same-family finding elsewhere in "
                                             "the repository is not evidence "
                                             "about this defect"})
            continue
        for tier in TIERS:
            hit = [f for f in found
                   if _in_tier(f, tier) and not _excluded(f)
                   and _family(f) == fam
                   and _same_place(f, a.get("path", ""), a.get("line", 0))]
            for f in hit:
                matched_ids[unit].add(f.get("fingerprint") or id(f))
            s, fs = tiers[tier], per_family[fam][tier]
            if a["expect_finding"]:
                if hit:
                    s.tp += 1; fs.tp += 1
                else:
                    s.fn += 1; fs.fn += 1
            else:
                if hit:
                    s.fp += 1; fs.fp += 1
                else:
                    s.tn += 1; fs.tn += 1
            if tier == "investigative_coverage":
                rows.append({"unit_id": unit, "family": fam,
                             "expect_finding": a["expect_finding"],
                             "matched": len(hit),
                             "outcome": ("TP" if a["expect_finding"] and hit else
                                         "FN" if a["expect_finding"] else
                                         "FP" if hit else "TN")})

    # Everything the ground truth does not speak to. Reported as a RATE, not as
    # precision: there is no ground truth for these findings, so calling any
    # function of them "precision" would be inventing one. The rate is still
    # worth having -- it is the only signal here about what a user would
    # actually wade through -- so it is named for what it is.
    unscored = 0
    excluded_counts: Dict[str, int] = defaultdict(int)
    coverage_gaps = 0
    for unit, found in findings_by_unit.items():
        for f in found:
            why = _excluded(f)
            if f.get("disposition") == "coverage_gap":
                coverage_gaps += 1
            if why:
                excluded_counts[why] += 1
                continue
            if (f.get("fingerprint") or id(f)) not in matched_ids.get(unit, set()):
                unscored += 1

    # Conservative bounds. An assertion that could not be evaluated is not
    # neutral: a failed scan of a vulnerable revision silently removes its FN.
    # Demonstrated -- four vulnerable units, one detected: scanning all four
    # gives recall 25%, "failing" three gives recall 100%. So the worst case is
    # reported alongside the observed value.
    bounds = {}
    for t in TIERS:
        s_ = tiers[t]
        miss_pos = sum(1 for a in unsupported + unlocated if a["expect_finding"])
        miss_neg = sum(1 for a in unsupported + unlocated if not a["expect_finding"])
        tp, fn, fp, tn = s_.tp, s_.fn, s_.fp, s_.tn
        bounds[t] = {
            "recall_lower_bound": round(tp / max(1, tp + fn + miss_pos), 4),
            "fpr_upper_bound": round((fp + miss_neg) / max(1, fp + tn + miss_neg), 4),
            "assumes": "every unevaluated positive assertion is a miss and every "
                       "unevaluated negative assertion is a false positive",
        }

    total_units = len({a["unit_id"] for a in assertions})
    scanned_units = len([u for u in findings_by_unit])
    complete = not unsupported and not unlocated

    fixed_units = {a["unit_id"] for a in assertions if not a["expect_finding"]}
    fixed_findings = sum(len(findings_by_unit.get(u, [])) for u in fixed_units)
    volume = {
        "metric_name": "whole_repository_finding_volume",
        "scope": "Findings emitted on FIXED revisions, where the corpus gives no "
                 "per-finding ground truth. This is a volume signal, not a "
                 "precision measurement: a finding here may be a real defect the "
                 "fix never addressed, or noise, and nothing in this corpus can "
                 "tell them apart. Use it to notice a blow-up, never to claim "
                 "precision.",
        "fixed_revision_units": len(fixed_units),
        "findings_on_fixed_revisions": fixed_findings,
        "findings_per_fixed_unit": round(
            fixed_findings / max(1, len(fixed_units)), 2),
        "loc_by_unit_supplied": bool(loc_by_unit),
        "findings_per_kloc": (
            round(fixed_findings / max(1.0, sum(
                loc_by_unit.get(u, 0) for u in fixed_units) / 1000.0), 2)
            if loc_by_unit else None),
    }

    return {
        "scorer_version": SCORER_VERSION,
        "metric_name": "targeted_pair_accuracy",
        "whole_repository_volume": volume,
        "metric_scope":
            "Accuracy at the LOCATIONS the ground truth names, and nowhere "
            "else. TP/FN come from vulnerable revisions at the declared family "
            "and path; FP/TN come from the matching fixed revisions at the same "
            "family and path. These numbers are NOT whole-repository precision "
            "and must never be reported as such: findings elsewhere in the "
            "repository cannot move them, by construction. A scanner emitting "
            "20,000 unrelated findings scores identically to one emitting none "
            "-- measured.",
        "complete": complete,
        "valid_for_gating": complete,
        "completeness": {
            "units_total": total_units,
            "units_scanned": scanned_units,
            "assertions_evaluated": len(assertions) - len(unsupported) - len(unlocated),
            "assertions_unsupported": len(unsupported),
            "assertions_unlocated": len(unlocated),
        },
        "bounds": bounds,
        "unlocated": unlocated,
        "tiers": {t: tiers[t].dict() for t in TIERS},
        "per_family": {fam: {t: v[t].dict() for t in TIERS}
                       for fam, v in sorted(per_family.items())},
        "assertions_total": len(assertions),
        "unsupported": unsupported,
        "findings_unscored": unscored,
        "findings_excluded": dict(excluded_counts),
        "coverage_gaps": coverage_gaps,
        "runtime_seconds": round(sum(runtime_by_unit.values()), 2),
        "runtime_by_unit": {k: round(v, 2) for k, v in sorted(runtime_by_unit.items())},
        "rows": rows,
    }


def render(scored: Dict[str, Any]) -> str:
    c = scored.get("completeness", {})
    out = [f"scorer: {scored['scorer_version']}",
           f"metric: {scored.get('metric_name')}",
           "",
           ("COMPLETE -- valid for gating" if scored.get("complete") else
            "INCOMPLETE -- NOT VALID FOR GATING"),
           f"  assertions {scored['assertions_total']}: "
           f"{c.get('assertions_evaluated', 0)} evaluated, "
           f"{c.get('assertions_unsupported', 0)} unsupported, "
           f"{c.get('assertions_unlocated', 0)} unlocated",
           f"  scan units {c.get('units_scanned', 0)} of {c.get('units_total', 0)}",
           "",
           f"{'tier':26s} {'TP':>5} {'FN':>5} {'FP':>5} {'TN':>5} "
           f"{'recall':>8} {'FPR':>8} {'prec':>8}",
           "-" * 80]
    for tier, s in scored["tiers"].items():
        out.append(f"{tier:26s} {s['tp']:>5} {s['fn']:>5} {s['fp']:>5} {s['tn']:>5} "
                   f"{s['recall']:>8.1%} {s['fpr']:>8.1%} {s['precision']:>8.1%}")
    out += ["", f"{'family':20s} {'tier':26s} {'TP':>4} {'FN':>4} {'FP':>4} {'TN':>4}",
            "-" * 70]
    for fam, tiers in scored["per_family"].items():
        for tier, s in tiers.items():
            out.append(f"{fam:20s} {tier:26s} {s['tp']:>4} {s['fn']:>4} "
                       f"{s['fp']:>4} {s['tn']:>4}")
    b = scored.get("bounds", {})
    if b:
        out += ["", "conservative bounds (unevaluated positives counted as "
                    "misses, unevaluated negatives as false positives)",
                "-" * 70]
        for tier, v in b.items():
            out.append(f"{tier:26s} recall >= {v['recall_lower_bound']:.1%}   "
                       f"FPR <= {v['fpr_upper_bound']:.1%}")
    v = scored.get("whole_repository_volume", {})
    if v:
        out += ["", "whole-repository volume (NOT precision -- no ground truth)",
                "-" * 70,
                f"  findings on fixed revisions : {v['findings_on_fixed_revisions']}",
                f"  per fixed revision          : {v['findings_per_fixed_unit']}",
                f"  per KLOC                    : {v['findings_per_kloc']}"]
    out += ["",
            f"findings not covered by any assertion : {scored['findings_unscored']}",
            f"findings excluded from scoring        : {scored['findings_excluded']}",
            f"coverage gaps                         : {scored['coverage_gaps']}",
            f"runtime (s)                           : {scored['runtime_seconds']}"]
    return "\n".join(out)


def digest(scored: Dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(scored, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
