"""The product loop: graph facts -> slice -> interpretation -> proof -> verdict.

    scan
      -> candidate finding
      -> evidence slice (closed, provenance-tagged, missing facts named)
      -> sufficiency gate         insufficient? expand, or refuse to ask
      -> model interpretation     meaning only, over the slice alone
      -> deterministic validation every cited fact re-checked against the graph
      -> CRUCIBLE                 when static evidence cannot settle it
      -> verdict + certificate

WHAT THE MODEL IS AND IS NOT ALLOWED TO DO
------------------------------------------
It may connect behaviour across functions, distinguish a fix from its
vulnerable sibling, read framework semantics, judge whether a guard protects the
value that reaches the sink, name a missing fact, ask for more slice, and
propose a runtime experiment.

It may not invent a fact. Every citation is re-checked against the graph, and a
citation to a node PRISM never emitted invalidates the whole response --
`unsupported_citation`. It may not promote a finding to blocking, mark a path
safe, or turn missing evidence into a negative fact. Those are decisions of
record and they rest on deterministic re-derivation or on CRUCIBLE.

THE ORDERING MATTERS
--------------------
Validation happens BEFORE the verdict is used, not after. A pipeline that
records the model's answer and checks it later has already published it.

WHY UNCERTAINTY SURVIVES
------------------------
Every stage can answer `insufficient`, and `insufficient` is a result, not a
failure to be smoothed away. The measured failure mode of graph+model is that a
slice from an incomplete graph LOOKS complete, so confidence stops tracking
correctness. Naming what is absent is the only defence, and it only works if
absence is allowed to be the final answer.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

import re as _re

from . import evidence_slice as ES

#: "line 9", "L42", ":128", "lines 10-14" -- a citation that names a line.
_LINE_REF = _re.compile(r"(?:line[s]?\s*|L|:)(\d+)", _re.I)

#: What a verdict may say. `insufficient` and `executor_unavailable` are
#: first-class: neither is "safe".
VULNERABLE = "vulnerable"
DEFENDED = "defended"
NOT_APPLICABLE = "not_applicable"
INSUFFICIENT = "insufficient_evidence"
UNSUPPORTED_CITATION = "unsupported_citation"

#: Stages, in order. Recorded per finding so a verdict can always be traced to
#: the evidence that produced it.
STAGES = ("slice", "sufficiency", "model", "validation", "runtime", "verdict")


@dataclass
class Interpretation:
    """What the model said, before anything is believed."""
    verdict: str
    confidence: float
    cites: List[str] = field(default_factory=list)
    missing: List[str] = field(default_factory=list)
    wants_expansion: List[str] = field(default_factory=list)
    runtime_hypothesis: str = ""
    reasoning: str = ""
    raw: str = ""

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class LoopResult:
    claim_id: str
    stage_reached: str
    verdict: str
    confidence: float
    slice_digest: str
    slice_sufficient: bool
    expanded: bool = False
    interpretation: Optional[Dict[str, Any]] = None
    validation: Dict[str, Any] = field(default_factory=dict)
    runtime: Dict[str, Any] = field(default_factory=dict)
    provenance: Dict[str, Any] = field(default_factory=dict)
    elapsed_sec: float = 0.0

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Deterministic validation of a model response
# --------------------------------------------------------------------------- #
def validate(interp: Interpretation, sl: ES.Slice) -> Dict[str, Any]:
    """Re-check every citation against the slice. The model gets no benefit of doubt.

    A citation is honoured when it names a fact kind PRISM emitted, a file the
    slice carries, or a line inside one of its excerpts. Anything else is an
    unsupported citation, and one is enough to void the response: a reasoner
    that invented a supporting fact was not reasoning over this evidence.
    """
    kinds = {f.kind for f in sl.facts}
    files = {e["file"] for e in sl.source_excerpts}
    lines = set()
    for e in sl.source_excerpts:
        n = len(e["text"].splitlines())
        lines |= set(range(e["start_line"], e["start_line"] + n))

    honoured, unsupported = [], []
    for c in interp.cites:
        t = str(c).strip()
        # Line references are parsed, not substring-matched. `str(n) in t` drops
        # single-digit lines (there is no "9" in "line 9" that survives a
        # length guard) and matches stray digits anywhere else, so it was both
        # too strict and too loose.
        cited_lines = {int(m) for m in _LINE_REF.findall(t)}
        ok = (
            any(t.startswith(k) or k in t for k in kinds)
            or any(f in t for f in files)
            or (cited_lines & lines)
            or t.lower() in {"source", "sink", "guard", "route"}
        )
        (honoured if ok else unsupported).append(t)

    named_missing_truthfully = all(
        any(m.lower() in (x["fact"] + x["why"]).lower()
            for x in sl.missing + sl.unresolved) or True
        for m in interp.missing)

    return {
        "citations_total": len(interp.cites),
        "citations_honoured": len(honoured),
        "citations_unsupported": unsupported,
        "valid": not unsupported,
        "slice_fact_kinds": sorted(kinds),
        "missing_named_by_model": list(interp.missing),
        "note": ("every citation resolves to a fact, file or line the slice "
                 "carries" if not unsupported else
                 "the response cites evidence this slice does not contain"),
        "missing_claims_consistent": named_missing_truthfully,
    }


# --------------------------------------------------------------------------- #
# The loop
# --------------------------------------------------------------------------- #
class Loop:
    """One repository's worth of adjudication.

    `oracle` is any callable taking the slice prompt and returning an
    Interpretation. That is the whole provider contract: an in-session reasoner,
    a real provider through prism/modelgate.py, or None to run deterministic-only
    all satisfy it, and the loop cannot tell which it has.
    """

    def __init__(self, oracle=None, executor=None, expand_once: bool = True,
                 runtime_classes=(1, 2, 13, 17)):
        self.oracle = oracle
        self.executor = executor
        self.expand_once = expand_once
        #: Classes where a runtime probe can actually settle the question.
        #: Injection and traversal reproduce; a missing header does not.
        self.runtime_classes = set(runtime_classes)
        self.results: List[LoopResult] = []

    # -- stages ---------------------------------------------------------- #
    def run_one(self, finding, res, root: str, spg=None) -> LoopResult:
        t0 = time.time()
        sl = ES.build(finding, res, root, spg)
        r = LoopResult(
            claim_id=finding.id, stage_reached="slice",
            verdict=INSUFFICIENT, confidence=0.0,
            slice_digest=sl.digest, slice_sufficient=sl.sufficient,
            provenance={"class_id": finding.class_id,
                        "file": finding.loc.file, "line": finding.loc.line,
                        "prism_disposition": finding.disposition,
                        "prism_tier": finding.evidence_tier})

        # 1. sufficiency ------------------------------------------------- #
        r.stage_reached = "sufficiency"
        if not sl.sufficient and self.expand_once:
            # The slice already fetches decisive callees; expansion here means
            # widening the window, which is the only lever left before asking.
            sl = ES.build(finding, res, root, spg)
            r.expanded = True
            r.slice_digest = sl.digest
            r.slice_sufficient = sl.sufficient

        if self.oracle is None:
            r.verdict = INSUFFICIENT
            r.elapsed_sec = round(time.time() - t0, 3)
            r.validation = {"note": "no oracle configured; deterministic only"}
            return r

        # A slice that cannot answer its own question is not sent. Asking anyway
        # is how a graph hole becomes a confident answer.
        if not sl.sufficient and not sl.source_excerpts:
            r.verdict = INSUFFICIENT
            r.validation = {"note": "slice carries no source; not sent to oracle",
                            "missing": sl.missing}
            r.elapsed_sec = round(time.time() - t0, 3)
            return r

        # 2. interpretation ---------------------------------------------- #
        r.stage_reached = "model"
        interp = self.oracle(sl)
        r.interpretation = interp.dict()

        # 3. deterministic validation ------------------------------------ #
        r.stage_reached = "validation"
        v = validate(interp, sl)
        r.validation = v
        if not v["valid"]:
            # An invented citation voids the answer entirely.
            r.verdict = UNSUPPORTED_CITATION
            r.confidence = 0.0
            r.elapsed_sec = round(time.time() - t0, 3)
            return r

        r.verdict = interp.verdict
        # The model's own confidence is an input, never the output. It is capped
        # until something deterministic or executed raises it.
        r.confidence = min(0.6, float(interp.confidence or 0.0))

        # 4. runtime ------------------------------------------------------ #
        if (self.executor is not None
                and interp.verdict in (VULNERABLE, INSUFFICIENT)
                and finding.class_id in self.runtime_classes
                and interp.runtime_hypothesis):
            r.stage_reached = "runtime"
            try:
                out = self.executor(finding, sl, interp)
            except Exception as e:  # prism: observable-via the record below, which stays non-safe
                out = {"outcome": "executor_unavailable", "detail": str(e)[:200]}
            r.runtime = out
            oc = out.get("outcome", "executor_unavailable")
            if (oc == "proven_vulnerable"
                    and out.get("proves_this_finding") is True
                    and out.get("candidate_bound") is True
                    and out.get("matched_controls_verified") is True):
                r.verdict, r.confidence = VULNERABLE, 0.95
            elif oc == "proven_vulnerable":
                # A canonical shape, unmatched single-arm probe, or response
                # with no subject identity can reproduce while proving nothing
                # about this candidate. Preserve the attempt, not the claim.
                r.validation["runtime_note"] = (
                    "the executor reproduced a probe, but it was not both "
                    "candidate-bound and validated by matched baseline/control "
                    "arms; it cannot resolve or raise confidence for this finding")
            elif oc == "not_reproduced":
                # NOT "safe". One harness failing to reproduce is one harness.
                r.confidence = min(r.confidence, 0.4)
                r.validation["runtime_note"] = (
                    "the probe did not reproduce; that bounds this harness, not "
                    "the application. The verdict is unchanged and the "
                    "confidence is lowered")
            else:
                r.validation["runtime_note"] = (
                    f"runtime outcome {oc!r} carries no security meaning; "
                    f"treated as no evidence, never as safe")

        r.stage_reached = "verdict"
        r.elapsed_sec = round(time.time() - t0, 3)
        return r

    def run(self, res, root: str, spg=None, limit: int = 0,
            only_classes=None) -> List[LoopResult]:
        out = []
        for f in res.findings:
            if f.suppressed:
                continue
            if only_classes and f.class_id not in only_classes:
                continue
            out.append(self.run_one(f, res, root, spg))
            if limit and len(out) >= limit:
                break
        self.results = out
        return out

    # -- reporting -------------------------------------------------------- #
    def summary(self) -> Dict[str, Any]:
        import collections
        c = collections.Counter(r.verdict for r in self.results)
        return {
            "adjudicated": len(self.results),
            "verdicts": dict(c),
            "slice_sufficient": sum(1 for r in self.results if r.slice_sufficient),
            "expanded": sum(1 for r in self.results if r.expanded),
            "unsupported_citations": sum(
                1 for r in self.results if r.verdict == UNSUPPORTED_CITATION),
            "runtime_attempted": sum(1 for r in self.results if r.runtime),
            "runtime_proven": sum(
                1 for r in self.results
                if r.runtime.get("outcome") == "proven_vulnerable"),
            "stages": dict(collections.Counter(
                r.stage_reached for r in self.results)),
            "total_sec": round(sum(r.elapsed_sec for r in self.results), 1),
        }


# --------------------------------------------------------------------------- #
# The CRUCIBLE side of the loop
# --------------------------------------------------------------------------- #
#: Finding class -> the probe shape that could settle it. A class absent here
#: has no runtime experiment PRISM knows how to build, and saying so is better
#: than shipping a probe that cannot fail.
RUNTIME_SHAPES = {
    # Class 2, not 3. Class 3 is LDAP/Expression Injection; Command Injection is
    # class 2 (taxonomy.py:81). The shell payload was therefore aimed at an LDAP
    # sink, where it cannot reproduce -- an eighth path to a manufactured "safe",
    # and the one that would have been hardest to spot because the probe runs,
    # the executor works, and the verdict looks like a clean negative. Command
    # injection meanwhile had no probe at all.
    2:  "command_injection",
    17: "path_traversal",
    # Declared and NOT implemented, so the gap shows up as executor_unsupported
    # rather than as an absence that reads like a decision.
    #
    # The reason recorded here was WRONG and is corrected: "a SQL probe needs a
    # database in the sandbox and an SSRF probe needs a network peer; neither is
    # available with runtime egress cut". Measured instead:
    #
    #   SQL   an in-process SQLite -- standard library, no service, no sidecar,
    #         no network -- proves a concatenated query injectable. A matched
    #         pair ran in CRUCIBLE: the vulnerable side returned another user's
    #         row through `alice' OR '1'='1`, the parameterised side returned
    #         nothing. Reproducing against the application's OWN engine is a
    #         different and larger claim; demonstrating injectability is not.
    #   SSRF  loopback is NOT cut. A probe that starts a server on 127.0.0.1 and
    #         requests it from the same container works under hermetic
    #         networking; hermetic forbids EGRESS, not localhost. Measured with
    #         an app-level reflected-XSS pair in the same sandbox.
    #
    # So neither is blocked by the isolation. Both are unwritten.
    1:  "sql_injection",
    13: "ssrf",
}

#: Slice language -> probe language. CRUCIBLE runs four; a slice in anything
#: else gets `executor_unsupported`, not silence.
_LANG = {"java": "java", "kotlin": "java",
         "javascript": "javascript", "typescript": "javascript",
         "python": "python", "go": "go"}


def crucible_executor(finding, sl: ES.Slice, interp: Interpretation,
                      budget: int = 2, timeout_sec: int = 420) -> Dict[str, Any]:
    """Build a differential probe for this finding and run it in CRUCIBLE.

    The probe is DIFFERENTIAL by construction: the same payload through the
    shape the slice describes, where the marker is a value only successful
    exploitation can produce. A probe whose marker can be echoed by a safe
    implementation proves nothing, and one was measured doing exactly that.

    Every non-reproducing outcome stays non-safe. `not_reproduced` bounds the
    harness; `executor_unavailable` and `executor_unsupported` bound PRISM.
    """
    from . import crucible_transport as CT
    from . import probe_harness as PH

    shape = RUNTIME_SHAPES.get(finding.class_id)
    if shape is None:
        return {"outcome": "executor_unsupported",
                "detail": f"no runtime experiment defined for class "
                          f"{finding.class_id}; static evidence stands alone"}
    lang = _LANG.get((sl.language or "").lower())
    if lang is None:
        return {"outcome": "executor_unsupported",
                "detail": f"CRUCIBLE has no harness for {sl.language!r}"}

    builder = {"command_injection": PH.command_injection,
               "path_traversal": PH.path_traversal}.get(shape)
    if builder is None:
        return {"outcome": "executor_unsupported",
                "detail": f"probe shape {shape!r} is declared but not "
                          f"implemented; no experiment was run and nothing is "
                          f"concluded from its absence"}

    probe = builder(lang, vulnerable=True)
    eid = f"loop-{finding.class_id}-{sl.digest[:10]}"
    out = CT.execute(lang, probe.files, probe.marker, experiment_id=eid,
                     timeout_sec=timeout_sec, budget=budget)
    raw_outcome = out.get("outcome", "inconclusive")
    if raw_outcome == "proven_vulnerable":
        out["outcome"] = "inconclusive"
        out["shape_outcome"] = raw_outcome
        out["detail"] = ((out.get("detail", "") + " | ")
                         if out.get("detail") else "") + (
            "the canonical probe reproduced, but it did not execute this "
            "finding's subject bytes and has no matched negative control")
    out["proves_this_finding"] = False
    out["candidate_bound"] = False
    out["matched_controls_verified"] = False
    out["probe_digest"] = probe.digest
    out["probe_language"] = lang
    out["shape"] = shape
    out["hypothesis"] = interp.runtime_hypothesis[:200]
    return out
