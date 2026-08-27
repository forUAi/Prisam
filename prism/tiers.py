"""Evidence-tiered output: what blocks, what informs, and what is unknown.

A single global TPR/FPR trade-off forces one number to serve two incompatible
jobs. Gating a build needs precision -- a false block costs a team an afternoon
and, repeated, costs the tool its credibility. Finding vulnerabilities needs
recall -- a missed one is invisible and unbounded. Tuning one dial to satisfy
both guarantees failing at both.

So a finding carries a **disposition**, and each is measured separately:

  blocking       Strong evidence. Gates CI. Precision-first: FPR <= 10% now,
                 below 5% as the standing target. A finding is only here when
                 the evidence would survive an argument with the developer who
                 wrote the code.

  investigative  Real evidence, short of proof. Never gates CI, always visible.
                 Recall-first: this is where uncertainty is allowed to live,
                 which is what lets the blocking tier be strict without
                 discarding anything.

  coverage_gap   Not a finding at all: a statement about what was NOT analysed.
                 Unknown, unsupported, unresolved and incomplete cases land
                 here. They are never a safe conclusion, and no scoring
                 arithmetic can turn them into one.

The rule that makes this safe: **demotion never deletes.** A finding that fails
to qualify as blocking becomes investigative; a finding whose analysis was
incomplete becomes a coverage gap. Nothing is dropped for being uncertain,
because that is how a scanner quietly stops finding things.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

DISPOSITIONS = ("blocking", "investigative", "coverage_gap")

#: FPR ceilings per tier. Only `blocking` has one: the investigative tier exists
#: precisely so that recall does not have to be traded against it.
FPR_CEILING = {"blocking": 0.10, "investigative": None, "coverage_gap": None}
FPR_TARGET = {"blocking": 0.05, "investigative": None, "coverage_gap": None}

#: Evidence tier -> the strongest disposition it can support on its own.
#: `structural-proof` means a Tier A oracle proved the value can leave its slot;
#: `shimmed-execution` and `runtime-proven` mean an executor observed it.
TIER_CEILING: Dict[str, str] = {
    "runtime-proven": "blocking",
    "shimmed-execution": "blocking",
    "structural-proof": "blocking",
    "model-assisted": "investigative",
    "static-inference": "investigative",
    "convention-anomaly": "investigative",
    "baseline-expectation": "investigative",
    # These tiers describe an ANALYSIS STATE, not a flow. A finding carrying
    # one of them is a statement about what was not analysed.
    "runtime-required": "coverage_gap",
    "unsupported": "coverage_gap",
    "unresolved": "coverage_gap",
    "incomplete": "coverage_gap",
}

#: Adjudication verdicts that are compatible with blocking. Anything the oracle
#: could not decide keeps the finding, but not the authority to fail a build.
BLOCKING_VERDICTS = {"structurally_injectable", "proven_vulnerable"}

#: Below this, evidence is not strong enough to gate a build regardless of tier.
BLOCKING_MIN_CONFIDENCE = 0.60


def _rank(d: str) -> int:
    return DISPOSITIONS.index(d) if d in DISPOSITIONS else len(DISPOSITIONS)


def _weaken(current: str, to: str) -> str:
    """Move toward coverage_gap, never back toward blocking."""
    return to if _rank(to) > _rank(current) else current


def disposition_of(finding, *, graph_uncertain: bool = False,
                   boundary_unresolved: bool = False) -> str:
    """Disposition for one finding, with every demotion reason applied.

    Callers that know the graph state pass it in; the pipeline does. Callers
    that do not (a report reading a saved finding) get the tier's own ceiling
    plus whatever the finding records about itself.
    """
    return classify(finding, graph_uncertain=graph_uncertain,
                    boundary_unresolved=boundary_unresolved)[0]


def classify(finding, *, scope=None, graph_uncertain: bool = False,
             boundary_unresolved: bool = False) -> Tuple[str, List[str]]:
    """(disposition, reasons). Reasons explain every demotion that applied.

    Confidence is DEPENDENCY-SCOPED: a conclusion is blocking when every
    dependency it actually uses is verified. A local property depends on one
    observed construct and is not penalised for path concepts it never touched;
    a taint conclusion must verify its boundary, source, transfers, bindings,
    sink and adjudication.
    """
    tier = getattr(finding, "evidence_tier", "static-inference")
    d = TIER_CEILING.get(tier, "investigative")
    reasons: List[str] = []

    proof = getattr(finding, "proof", None) or {}
    verdict = proof.get("verdict", "")

    if d == "blocking":
        if verdict and verdict not in BLOCKING_VERDICTS:
            d = _weaken(d, "investigative")
            reasons.append(
                f"adjudication returned {verdict!r}, which is not proof")
        if getattr(finding, "confidence", 1.0) < BLOCKING_MIN_CONFIDENCE:
            d = _weaken(d, "investigative")
            reasons.append(
                f"confidence {getattr(finding, 'confidence', 0):.2f} below "
                f"{BLOCKING_MIN_CONFIDENCE:.2f}")
        if scope is not None and not scope.complete:
            d = _weaken(d, "investigative")
            reasons.append(scope.explain())
        elif scope is None:
            if graph_uncertain:
                d = _weaken(d, "investigative")
                reasons.append(
                    "the call path contains unresolved or ambiguous edges")
            if boundary_unresolved:
                d = _weaken(d, "investigative")
                reasons.append("the source has no trust boundary")

    if verdict == "unsupported":
        # The finding is still evidence: a flow from an untrusted source to a
        # sink exists whether or not an oracle can adjudicate the sink family.
        # What is missing is the ADJUDICATION, and that is a coverage gap about
        # a capability -- not a reason to stop reporting the flow. Collapsing
        # the two removed 2,039 real findings from the recall denominator.
        d = _weaken(d, "investigative")
        reasons.append(
            "no oracle understands this sink family, so the finding cannot be "
            "promoted to blocking; the missing adjudication is recorded as a "
            "coverage gap against that capability")

    return d, reasons


def ceiling_for(tier: str) -> str:
    return TIER_CEILING.get(tier, "investigative")


def gate_exit_code(findings, *, fail_on: Optional[str] = None,
                   include_investigative: bool = False) -> int:
    """CI gate. Only the blocking tier fails a build unless asked otherwise."""
    if not fail_on:
        return 0
    order = ["info", "low", "medium", "high", "critical"]
    thr = order.index(fail_on)
    want = {"blocking"} | ({"investigative"} if include_investigative else set())
    for f in findings:
        if getattr(f, "suppressed", False):
            continue
        if getattr(f, "disposition", "investigative") not in want:
            continue
        if order.index(getattr(f, "severity", "info")) >= thr:
            return 1
    return 0


def summarise(findings) -> Dict[str, Any]:
    """Counts per disposition, plus the combined investigative coverage."""
    out = {d: 0 for d in DISPOSITIONS}
    suppressed = 0
    for f in findings:
        if getattr(f, "suppressed", False):
            suppressed += 1
            continue
        out[getattr(f, "disposition", "investigative")] = out.get(
            getattr(f, "disposition", "investigative"), 0) + 1
    out["suppressed"] = suppressed
    # What a reviewer sees if they look at everything actionable.
    out["investigative_coverage"] = out["blocking"] + out["investigative"]
    return out


def contract() -> Dict[str, Any]:
    """The published meaning of each tier, carried on the artifact."""
    return {
        "format": "prism-evidence-tiers/1",
        "dispositions": {
            "blocking": {
                "gates_ci": True,
                "optimised_for": "precision",
                "fpr_ceiling": FPR_CEILING["blocking"],
                "fpr_target": FPR_TARGET["blocking"],
                "means": "strong evidence: an oracle proved the value can reach "
                         "the sink, or an executor observed it.",
            },
            "investigative": {
                "gates_ci": False,
                "optimised_for": "recall",
                "means": "real evidence short of proof. Visible, never blocking. "
                         "Uncertainty lives here so the blocking tier can be "
                         "strict without anything being discarded.",
            },
            "coverage_gap": {
                "gates_ci": False,
                "optimised_for": "honesty",
                "means": "not a finding: a statement about what was not "
                         "analysed. Never a safe conclusion.",
            },
        },
        "invariant": "demotion never deletes; a finding that fails to qualify "
                     "as blocking becomes investigative, and one whose analysis "
                     "was incomplete becomes a coverage gap.",
    }


# --------------------------------------------------------------------------- #
# The coverage-gap ledger.
#
# Unknown, unsupported, unresolved and incomplete cases are not findings and
# must never be scored as detections -- but they must not vanish either. They
# are the answer to "what did you NOT look at", which is the question that makes
# an empty findings list meaningful.
# --------------------------------------------------------------------------- #
def coverage_gaps(res) -> Dict[str, Any]:
    """Everything PRISM did not analyse, grouped by why."""
    gaps: List[Dict[str, Any]] = []

    pre = (res.stats.get("preflight") or {})
    for name in pre.get("required_missing", []):
        gaps.append({"kind": "capability_missing", "scope": name,
                     "detail": "a required capability was unavailable; the run "
                               "is incomplete",
                     "severity": "error"})

    for st in (res.stats.get("stages_skipped") or []):
        gaps.append({"kind": "stage_skipped", "scope": st,
                     "detail": "this analysis stage did not run",
                     "severity": "warning"})
    # Extraction health. PRISM already computes these; without them a scan whose
    # extraction collapsed reports the same shape as one that genuinely found
    # nothing -- and on a dead tree it can still emit a BLOCKING finding while
    # printing "coverage gaps 0". A coverage gap is the disposition this file
    # already defines for exactly that: not a finding, a statement about what was
    # NOT analysed. Measured discriminators only; nothing inferred.
    _g = (res.stats.get("graph") or {})
    _files = res.stats.get("files_scanned") or 0
    _syms = _g.get("symbols", 0)
    _resolved = (_g.get("edge_states") or {}).get("resolved", 0)
    if _files >= 10 and _syms / max(1, _files) < 1.0:
        gaps.append({"kind": "extraction_degenerate", "scope": "repository",
                     "detail": f"{_syms} symbols across {_files} files "
                               f"({_syms / max(1, _files):.2f} per file): extraction "
                               "did not meaningfully run, so findings and their "
                               "absence are both uninformative",
                     "severity": "error"})
    elif _files >= 20 and _syms > 0 and _resolved == 0:
        gaps.append({"kind": "call_resolution_empty", "scope": "repository",
                     "detail": f"{_syms} symbols extracted but 0 call edges "
                               "resolved: no interprocedural analysis ran for this "
                               "language, and a clean result says nothing",
                     "severity": "error"})
    if _g.get("entrypoints", 0) == 0 and _syms > 0:
        gaps.append({"kind": "no_entrypoints", "scope": "repository",
                     "detail": "no entrypoint was detected, so reachability and "
                               "every analysis derived from it did not run. Normal "
                               "for a library; it still means the reachability "
                               "question was never asked",
                     "severity": "warning"})

    if res.stats.get("budget_exhausted"):
        gaps.append({"kind": "budget_exhausted", "scope": "analysis",
                     "detail": "a budget ran out before analysis finished",
                     "severity": "warning"})

    # Sink families PRISM saw but cannot adjudicate.
    fam = {}
    for f in res.findings:
        v = (getattr(f, "proof", None) or {})
        if v.get("verdict") == "unsupported":
            k = v.get("sink_family") or "unknown"
            fam[k] = fam.get(k, 0) + 1
    for k, n in sorted(fam.items(), key=lambda x: -x[1]):
        gaps.append({"kind": "adjudication_unsupported", "scope": k, "count": n,
                     "detail": f"{n} finding(s) reach a {k!r} sink that no "
                               f"oracle understands, so none can be promoted to "
                               f"blocking",
                     "severity": "warning"})

    g = res.stats.get("graph", {})
    if g.get("unresolved_boundaries"):
        gaps.append({"kind": "boundary_unresolved", "scope": "trust boundary",
                     "count": g["unresolved_boundaries"],
                     "detail": f"{g['unresolved_boundaries']} untrusted "
                               f"source(s) could not be attached to a boundary; "
                               f"reachability is unknown, not absent",
                     "severity": "warning"})
    strict = g.get("edge_resolution_rate_strict")
    if strict is not None and strict < 0.95:
        gaps.append({"kind": "graph_incomplete", "scope": "call graph",
                     "detail": f"strict call-edge resolution {strict:.1%} is "
                               f"below the 95% target "
                               f"({g.get('untyped_receiver_edges', 0)} untyped "
                               f"receivers); interprocedural conclusions are "
                               f"incomplete by that margin",
                     "severity": "warning"})

    for c in getattr(res, "coverage", []):
        if c.status in ("runtime-required", "partial", "incomplete"):
            gaps.append({"kind": f"class_{c.status.replace('-', '_')}",
                         "scope": f"class {c.class_id} {c.name}",
                         "detail": c.reason, "severity": "info"})

    for d in (res.stats.get("diagnostics") or []):
        if d.get("severity") == "error":
            gaps.append({"kind": d.get("kind", "diagnostic"),
                         "scope": ",".join(d.get("affects", [])) or "analysis",
                         "detail": d.get("message", "")[:200],
                         "severity": "error"})

    by_kind: Dict[str, int] = {}
    for x in gaps:
        by_kind[x["kind"]] = by_kind.get(x["kind"], 0) + 1
    return {
        "format": "prism-coverage-gaps/1",
        "total": len(gaps),
        "by_kind": by_kind,
        "gaps": gaps,
        "note": "These are NOT findings and must never be read as safe "
                "conclusions. They are what PRISM did not analyse.",
    }
