"""Candidate regions to READ, for claims no detector made.

WHY THIS EXISTS
---------------
HOLDOUT-2 measured 0/40. The decomposition:

    >=1 finding in the declared file              14/40   35%
    >=1 finding of the right family anywhere      16/40   40%
    right family AND right file                    0/40    0%

An oracle that adjudicates PRISM's findings cannot fix that. Adjudication
operates on things PRISM already emitted, so its recall is bounded above by
PRISM's, and PRISM emitted nothing at the right place. Making the reasoner
better at judging a list it is never on changes nothing.

So the graph stops being the thing that DECIDES and becomes the thing that
NARROWS. PRISM is very good at the part it is actually good at -- parsing four
languages, resolving symbols, finding entrypoints and sinks, computing
reachability -- and that is enough to say WHERE a vulnerability could live, even
where no detector pattern fires. A region is worth reading when attacker-reachable
control meets a dangerous operation, whether or not any rule matched.

    detector-first:  pattern matches -> finding -> adjudicate
    region-first:    reachable entrypoint + sink present -> READ IT -> claim

The second recovers the 26/40 files PRISM never reported on, because the
selection criterion is structural rather than pattern-based.

WHAT THIS IS NOT
----------------
It is not "send the repository to a model". Regions are ranked and bounded, each
carries the graph facts that made it interesting, and every claim that comes back
is validated against those facts exactly as an adjudication would be. The model
gets a reason to look, not a licence to imagine.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence

#: Sink kinds where a vulnerability, if present, is worth a claim. A region with
#: none of these has nothing dangerous in it to reach.
DANGEROUS = {
    "sql", "nosql", "command", "fs_path", "http_out", "ldap", "xpath",
    "deserialization", "template", "response_body", "response_header",
    "redirect", "eval", "xml",
}

#: Why a region was selected. Recorded so a claim can never be more certain
#: than the reason PRISM had for looking.
REASONS = (
    "entrypoint_reaches_sink",     # strongest: reachable control, dangerous op
    "param_reaches_sink",          # a parameter demonstrably reaches a sink
    "entrypoint_untrusted_param",  # attacker-controlled input, no sink resolved
    "sink_in_reachable_symbol",    # dangerous op inside reachable code
    "file_dangerous_operations",   # the FILE holds dangerous ops; symbol unknown
    "sink_only",                   # dangerous op, reachability unknown
)


@dataclass
class Region:
    """A place worth reading, and PRISM's reason for saying so."""
    file: str
    symbol: str
    start_line: int
    end_line: int
    language: str
    reason: str
    sinks: List[str] = field(default_factory=list)
    untrusted_params: List[str] = field(default_factory=list)
    reachable: bool = False
    is_entrypoint: bool = False
    route: str = ""
    guards: List[str] = field(default_factory=list)
    existing_findings: List[int] = field(default_factory=list)
    #: Resolved param -> sink edges inside this symbol.
    param_sinks: List[str] = field(default_factory=list)
    #: True when the region covers a whole FILE rather than one symbol.
    file_scoped: bool = False
    #: Lines holding dangerous operations, for a file-scoped excerpt.
    sink_lines: List[int] = field(default_factory=list)
    score: float = 0.0

    def dict(self) -> Dict[str, Any]:
        from dataclasses import asdict
        return asdict(self)


_UNTRUSTED_ANNOTATION = (
    "@RequestParam", "@PathVariable", "@RequestBody", "@RequestHeader",
    "@CookieValue", "@RequestPart", "@ModelAttribute", "@FormParam",
    "@QueryParam", "@HeaderParam", "@PathParam",
)


def _untrusted(sym) -> List[str]:
    out = []
    for p in getattr(sym, "params", ()) or ():
        t = str(p)
        if any(a in t for a in _UNTRUSTED_ANNOTATION):
            out.append(t[:90])
        elif any(k in t for k in ("request", "req ", "HttpServletRequest")):
            out.append(t[:90])
    return out


def _score(r: Region) -> float:
    """Rank, so a bounded budget reads the most promising regions first.

    Every term is a graph fact. Nothing here is a guess about the code's
    meaning -- that is the reader's job, and it happens after selection.
    """
    s = 0.0
    s += {"entrypoint_reaches_sink": 1.0,
          "param_reaches_sink": 0.9,
          "entrypoint_untrusted_param": 0.6,
          "sink_in_reachable_symbol": 0.5,
          "file_dangerous_operations": 0.35,
          "sink_only": 0.2}[r.reason]
    # A parameter that DEMONSTRABLY reaches a sink is the strongest single fact
    # the graph produces about a symbol, and the ranking ignored it entirely.
    # It is a resolved dataflow, not a co-occurrence: "there is a sink somewhere
    # in this method" and "this argument arrives at that sink" are different
    # claims and were being scored the same.
    s += min(0.4, 0.2 * len(r.param_sinks))
    if r.reachable:
        s += 0.3
    if r.is_entrypoint:
        s += 0.2
    s += min(0.3, 0.1 * len(r.untrusted_params))
    s += min(0.2, 0.05 * len(r.sinks))
    if r.guards:
        s -= 0.1          # a guard is a reason it might be fine, not proof
    if r.existing_findings:
        s -= 0.4          # already reported; adjudication covers it
    return round(s, 3)


def regions(res, spg=None, max_regions: int = 0,
            min_score: float = 0.0) -> List[Region]:
    """Every symbol worth reading, ranked. Pure function of the graph."""
    reach = set()
    if spg is not None:
        try:
            reach = set(spg.entry_reachability())
        except Exception:  # prism: observable-via reachable=False on every region, which lowers every score
            reach = set()

    found_at = {}
    for f in getattr(res, "findings", ()) or ():
        if getattr(f, "suppressed", False):
            continue
        found_at.setdefault((f.loc.file, (f.loc.func or "").split(".")[-1]),
                            []).append(f.class_id)

    out: List[Region] = []
    for fa in res.facts:
        sinks_by_line = {}
        for fl in getattr(fa, "flows", ()) or ():
            if fl.sink_kind in DANGEROUS:
                sinks_by_line.setdefault(fl.loc.line, set()).add(fl.sink_kind)
        # A sink that no flow reached is still a sink. Flows are where PRISM's
        # recall dies, so region selection must not depend on them.
        raw_sinks = {}
        for sk in getattr(fa, "sinks", ()) or ():
            kind = getattr(sk, "kind", "")
            if kind in DANGEROUS:
                raw_sinks.setdefault(getattr(sk.loc, "line", 0), set()).add(kind)

        guards_by_fn = {}
        for g in getattr(fa, "guards", ()) or ():
            guards_by_fn.setdefault(
                (g.loc.func or g.scope_value or "").split(".")[-1], []
            ).append(f"{g.kind}:{g.effect}")

        for sym in getattr(fa, "symbols", ()) or ():
            if sym.name in ("<module>", "<file>"):
                continue
            lo = sym.loc.line
            hi = sym.loc.end_line or lo
            sk = set()
            for line, kinds in list(sinks_by_line.items()) + list(raw_sinks.items()):
                if lo <= line <= hi:
                    sk |= kinds
            unt = _untrusted(sym)
            is_ep = bool(getattr(sym, "is_entrypoint", False))
            in_reach = sym.id in reach

            if is_ep and sk:
                reason = "entrypoint_reaches_sink"
            elif is_ep and unt:
                reason = "entrypoint_untrusted_param"
            elif sk and in_reach:
                reason = "sink_in_reachable_symbol"
            elif sk:
                reason = "sink_only"
            else:
                continue

            ps = [f"{p}->{k}" for p, _i, k, *_ in
                  (getattr(sym, "param_sinks", ()) or ())][:6]
            if ps and reason in ("sink_in_reachable_symbol", "sink_only"):
                reason = "param_reaches_sink"

            r = Region(
                file=fa.file, symbol=sym.name, start_line=lo, end_line=hi,
                language=fa.language or "", reason=reason, sinks=sorted(sk),
                untrusted_params=unt, reachable=in_reach, is_entrypoint=is_ep,
                route=getattr(sym, "route", "") or "",
                guards=guards_by_fn.get(sym.name, [])[:5],
                param_sinks=ps,
                existing_findings=sorted(set(found_at.get((fa.file, sym.name), []))))
            r.score = _score(r)
            if r.score >= min_score:
                out.append(r)

        # A FILE-SCOPED region for every file holding dangerous operations.
        #
        # On the diagnostic corpus a symbol-scoped region was enough, because
        # every route is a handler and the defect is inside it. On real projects
        # it is not: measured on a spent holdout, 7 of 13 matched pairs produced
        # BYTE-IDENTICAL symbol regions, because the fix sat in a different
        # symbol of the same file. A reader shown the same bytes for the
        # vulnerable and the fixed revision cannot answer, however good it is.
        #
        # So the file is offered as its own region. It is ranked below the
        # symbol-scoped ones -- it is weaker evidence, and saying so is the
        # point -- but it exists, which the symbol-only view did not.
        all_sinks = set()
        for kinds in list(sinks_by_line.values()) + list(raw_sinks.values()):
            all_sinks |= kinds
        if all_sinks:
            fr = Region(
                file=fa.file, symbol="(file)", start_line=1,
                end_line=10 ** 7, language=fa.language or "",
                reason="file_dangerous_operations", sinks=sorted(all_sinks),
                untrusted_params=[], reachable=False, is_entrypoint=False,
                route="", guards=[], file_scoped=True,
                sink_lines=sorted(set(list(sinks_by_line) + list(raw_sinks)))[:12],
                existing_findings=sorted({c for (f, _m), cs
                                          in found_at.items() if f == fa.file
                                          for c in cs}))
            fr.score = _score(fr)
            if fr.score >= min_score:
                out.append(fr)

    out.sort(key=lambda r: (-r.score, r.file, r.start_line))
    return out[:max_regions] if max_regions else out
