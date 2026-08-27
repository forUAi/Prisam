"""A minimal causal slice: everything needed to decide one claim, and nothing else.

WHY A SLICE AND NOT THE REPOSITORY
----------------------------------
Handing a model a whole repository makes it a second, slower, less reliable
scanner whose mistakes are unauditable. The point of a slice is the opposite:
PRISM states the facts it actually holds, the model reasons over those facts
only, and every citation can be checked back against the graph. A model that
cites a node PRISM never emitted has hallucinated, and that is detectable
precisely because the slice is closed.

WHAT MAKES A SLICE HONEST
-------------------------
Two things, and the second matters more.

  1. Every fact carries its provenance -- which extractor produced it, from
     which file and line.
  2. Every fact PRISM WANTED and could not get is listed explicitly, by name.

Without (2) a slice is indistinguishable from a complete one, and a model
reading it will reason as though absence of evidence were evidence of absence.
That is the failure mode that makes graph+model worse than graph alone: the
model's confidence becomes uncorrelated with whether the graph knew anything.

So `missing` is a first-class field, and `sufficient` is computed from it. A
slice that cannot answer its own question says so before anyone reads it.
"""
from __future__ import annotations

import hashlib
import json
import os
import re as _re
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from . import constprop as _CP
from . import diagnostics as _D
from . import extract as _EX

try:                                    # pragma: no cover - import shape
    from tree_sitter_language_pack import get_parser as _get_parser
    _TS = True
except Exception:  # prism: observable-via boundary="line-window (no parser)" on every excerpt
    _TS = False

#: Facts a taint-style claim needs before it can be decided either way. Named
#: here so a slice can report which ones it lacks rather than silently omitting
#: them.
REQUIRED_FOR_FLOW = (
    "source", "source_precision", "sink", "sink_receiver_type",
    "path_resolution", "guards", "response_context", "reachability",
)
REQUIRED_FOR_LOCAL = ("construct", "literal_or_resolved_value", "reachability")
REQUIRED_FOR_AUTHZ = (
    "authz_check", "deciding_value_provenance", "resource_access", "reachability",
)


@dataclass
class Fact:
    """One statement, with where it came from."""
    kind: str
    value: Any
    origin: str = ""              # extractor / analysis that produced it
    file: str = ""
    line: int = 0
    resolution: str = "resolved"  # resolved | ambiguous | unresolved

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Slice:
    """The closed evidence set for exactly one claim."""
    claim_id: str
    claim: str
    class_id: int
    class_name: str
    language: str
    location: Dict[str, Any]
    facts: List[Fact] = field(default_factory=list)
    source_excerpts: List[Dict[str, Any]] = field(default_factory=list)
    #: Facts this claim NEEDS and the graph does not have. The whole point.
    missing: List[Dict[str, str]] = field(default_factory=list)
    #: Facts present but not trustworthy -- unresolved edges, ambiguous types.
    unresolved: List[Dict[str, str]] = field(default_factory=list)
    expandable: List[str] = field(default_factory=list)

    @property
    def sufficient(self) -> bool:
        """Can this slice decide its own claim?

        Only when nothing required is missing AND nothing decisive is
        unresolved. Deliberately strict: an insufficient slice is supposed to be
        cheap to produce and cheap to reject, and the alternative -- sending it
        anyway and hoping -- is how a graph gap becomes a confident wrong answer.
        """
        return not self.missing and not self.unresolved

    @property
    def digest(self) -> str:
        return hashlib.sha256(
            json.dumps(self.render(), sort_keys=True).encode()).hexdigest()[:16]

    def fact(self, kind: str, default=None):
        for f in self.facts:
            if f.kind == kind:
                return f.value
        return default

    def render(self) -> Dict[str, Any]:
        return {
            "claim_id": self.claim_id, "claim": self.claim,
            "class_id": self.class_id, "class_name": self.class_name,
            "language": self.language, "location": self.location,
            "facts": [f.dict() for f in self.facts],
            "source_excerpts": self.source_excerpts,
            "missing": self.missing, "unresolved": self.unresolved,
            "expandable": self.expandable,
        }

    def prompt(self) -> str:
        """The slice as the model sees it. No labels, no scores, no hints."""
        L = [f"CLAIM: {self.claim}",
             f"class: {self.class_id} ({self.class_name})   language: {self.language}",
             f"location: {self.location.get('file')}:{self.location.get('line')} "
             f"in {self.location.get('func') or '(file scope)'}", "",
             "GRAPH FACTS"]
        for f in self.facts:
            mark = "" if f.resolution == "resolved" else f"  [{f.resolution.upper()}]"
            where = f" ({os.path.basename(f.file)}:{f.line})" if f.file else ""
            L.append(f"  - {f.kind}: {f.value}{where}{mark}")
        if self.source_excerpts:
            L += ["", "SOURCE"]
            for e in self.source_excerpts:
                L.append(f"  --- {e['file']}:{e['start_line']} "
                         f"({e.get('why', 'context')})")
                for i, ln in enumerate(e["text"].splitlines()):
                    L.append(f"  {e['start_line'] + i:5d}  {ln}")
        if self.unresolved:
            L += ["", "FACTS PRESENT BUT NOT TRUSTWORTHY"]
            L += [f"  - {u['fact']}: {u['why']}" for u in self.unresolved]
        if self.missing:
            L += ["", "FACTS PRISM DOES NOT HAVE"]
            L += [f"  - {m['fact']}: {m['why']}" for m in self.missing]
        if self.expandable:
            L += ["", "EXPANSIONS AVAILABLE ON REQUEST",
                  "  " + ", ".join(self.expandable)]
        return "\n".join(L)


#: Corpus bookkeeping that states the answer. A slice carrying these is not an
#: evidence slice, it is an answer key: the excerpt for one SQL case included
#: `@AttackVector(vulnerabilityExposed = UNION_BASED_SQL_INJECTION)` eleven lines
#: below the sink. Redacted structurally rather than by hoping the window misses
#: them, because a window that happens to exclude the label today will include
#: it after any edit.
_LABEL_MARKERS = _re.compile(
    r"@AttackVector\b|@ChallengeCard\b|Variant\.SECURE|Variant\.VULNERABLE|"
    r"vulnerabilityExposed|VulnerabilityType\.|@VulnerableAppRequestMapping|"
    r"\bBenchmarkTest\d+\b|/\* *(?:BAD|GOOD|OK|FLAW)\b|"
    r"//\s*(?:BAD|GOOD|OK|FLAW|VULNERAB|SECURE)\b", _re.I)


def redact_labels(text: str) -> tuple:
    """(clean_text, n_redacted). Ground-truth markers never reach the model."""
    out, n = [], 0
    for ln in text.splitlines():
        if _LABEL_MARKERS.search(ln):
            out.append(" " * (len(ln) - len(ln.lstrip())) +
                       "[corpus label redacted]")
            n += 1
        else:
            out.append(ln)
    return "\n".join(out), n


# --------------------------------------------------------------------------- #
# Where a slice ends
# --------------------------------------------------------------------------- #
"""A slice boundary is a NODE, not a line count.

The window used to be `n lines around an anchor`, and the anchor was the first
statement of the enclosing method -- chosen so a Java annotation block would not
eat the budget. Both halves of that were measured, and both were wrong in the
same way:

  * anchoring past the signature puts the signature outside the window by
    construction. On the 40 real Java slices the excerpt began 21.7 lines into
    its own callable on average and up to 49; every one of the 40 began
    mid-callable, 25 of them with a `@RequestParam ...) {` continuation line as
    their first line.
  * 22 lines after the anchor is not the length of a method. 15 of the 40 were
    cut before their closing brace, while the other 25 ran PAST the close and
    spent their tail on the NEXT method's annotations.

A reader -- model or harness -- cannot recover a function from bytes that start
in the middle of its parameter list. So the boundary is now the callable node
the grammar reports, taken whole: first byte of its declaration through its
closing brace. Nothing here knows about Java; it knows about `extract.FUNC_KINDS`,
which is the same callable set the rest of PRISM extracts against.
"""

#: Callables with no name of their own. An inline `arr.map(x => sink(x))` is a
#: callable, but a slice consisting of that lambda alone is not something a
#: reader can reason about or a harness can drive -- there is no name to call
#: and no receiver to stand up. When the innermost callable is anonymous AND
#: unbound, the boundary widens to the nearest enclosing NAMED callable.
_ANON_CALLABLE_KINDS = {"lambda", "arrow_function", "func_literal",
                        "function_expression", "function"}

#: Declarations that OWN a callable expression. `const f = (x) => {...}` parses
#: as an arrow_function whose extent begins after the `=`, and `@app.route(...)`
#: sits in a `decorated_definition` ABOVE the `def`. Lifting the callable node
#: alone drops the name in the first case and the route in the second, and the
#: route is the fact that makes the finding reachable. So the boundary widens
#: through these to the outermost one that still starts at or above the callable.
_BINDING_KINDS = {"decorated_definition", "export_statement",
                  "lexical_declaration", "variable_declaration",
                  "variable_declarator", "short_var_declaration",
                  "pair", "assignment", "assignment_expression",
                  "expression_statement", "field_definition",
                  "public_field_definition", "property_declaration",
                  "labeled_statement"}

#: Ceiling on one callable excerpt. A slice feeds a model reader on a per-scan
#: token budget, so an unbounded boundary is a budget with no ceiling: measured
#: across four corpora (12,438 callables) the median callable is 3 lines and the
#: 95th is 40, but the maximum is 2,039. A cap at 120 lines / 8,000 characters
#: elides 1.4% of callables and bounds the worst case at roughly 40x the median
#: rather than 700x. Over the cap the callable is elided IN THE MIDDLE, the
#: elision is announced in the text, in the excerpt's `boundary` field and in
#: the slice's `unresolved` list -- because a boundary that quietly moves is the
#: exact failure this file exists to prevent.
MAX_CALLABLE_LINES = int(os.environ.get("PRISM_SLICE_MAX_CALLABLE_LINES", "120"))
MAX_CALLABLE_CHARS = int(os.environ.get("PRISM_SLICE_MAX_CALLABLE_CHARS", "8000"))

#: How much of an over-budget callable survives, and where. The signature has to
#: survive or the excerpt is the fragment we set out to stop emitting; the close
#: has to survive so the reader can see the callable ended; the sink has to
#: survive because it is what the claim is about.
_ELIDE_HEAD = 12
_ELIDE_TAIL = 6
_ELIDE_FOCUS = 30


@dataclass
class CallableSpan:
    """The complete extent of one callable, 1-based and inclusive."""
    start_line: int
    end_line: int
    kind: str = ""          # the grammar's node type
    name: str = ""          # "" when the callable is anonymous

    @property
    def lines(self) -> int:
        return self.end_line - self.start_line + 1


def _ts_field(node, name):
    try:
        return node.child_by_field_name(name)
    except Exception:  # prism: observable-via the empty callable name in the excerpt's `callable` field
        return None


def _node_name(node) -> str:
    n = _ts_field(node, "name")
    if n is not None:
        return n.text.decode("utf-8", "replace")
    return ""


def _bound_name(node) -> str:
    """The name a callable EXPRESSION was bound to.

    `const extractTarball = function (...)` and `cb = lambda r: ...` are named
    callables whose name is not in the callable node -- it is one level up, in
    the declarator. A slice that reports them as anonymous is describing code
    the reader can see is not anonymous, which costs it the reader's trust on
    everything else it says.
    """
    for d in _descend(node):
        if d.type in ("variable_declarator", "assignment", "pair",
                      "short_var_declaration", "field_definition",
                      "public_field_definition"):
            for f in ("name", "left", "key"):
                t = _ts_field(d, f)
                if t is not None:
                    return t.text.decode("utf-8", "replace")
    return ""


#: Node types that end a statement. Used only for the one shape that has no
#: name anywhere: a lambda passed straight into a call, at module scope, with no
#: enclosing function -- `items.map(x => exec(x))`. The arrow alone is a whole
#: callable but reads as a fragment, so the boundary takes the statement that
#: calls it. Suffix-matched because the spelling differs per grammar and a
#: hand-listed set would silently miss whichever one it forgot.
def _is_statement(node) -> bool:
    return (node.type.endswith("_statement") or node.type.endswith("_declaration")
            or node.type in ("expression_statement", "short_var_declaration"))


def _descend(node):
    """The subtree, parents before children."""
    stack = [node]
    while stack:
        n = stack.pop(0)
        yield n
        stack = list(n.children) + stack


def _widen_to_binding(node):
    """Climb through the declaration that owns this callable expression."""
    cur = node
    while True:
        p = cur.parent
        if p is None or p.type not in _BINDING_KINDS:
            return cur
        # Only widen upward -- never sideways into a sibling declarator that
        # happens to share a `const a = ..., b = ...` statement below us.
        if p.start_point[0] > cur.start_point[0]:
            return cur
        cur = p


def callable_span(path: str, line: int, language: str = "",
                  src: Optional[bytes] = None) -> Optional[CallableSpan]:
    """The complete callable containing `line`, or None at module scope.

    None is a real answer and callers must say it out loud rather than falling
    back to a window and presenting it as a callable.
    """
    return _span_and_reason(path, line, language, src)[0]


def _span_and_reason(path: str, line: int, language: str = "",
                     src: Optional[bytes] = None):
    """(span, reason). The reason separates the two ways of getting no span.

    "module-scope" means PRISM parsed the file and the line is genuinely not
    inside any callable. Everything else means PRISM could not look. Collapsing
    the two would let a parser failure be reported to the reader as a fact about
    their code -- an invented answer, dressed in the vocabulary of a measured
    one, which is the exact substitution this module exists to refuse.
    """
    lang = (language or "").lower() or (_EX.lang_of(path) or "")
    if not line:
        return None, "no-line"
    if not lang:
        return None, "no-parser"
    if not _TS:
        return None, "no-parser"
    if src is None:
        try:
            with open(path, "rb") as fh:
                src = fh.read()
        except OSError:  # prism: observable-via the returned "unreadable" reason, which the caller reports
            return None, "unreadable"
    try:
        tree = _get_parser(lang).parse(src)
    except Exception as e:  # prism: observable-via diagnostics.caught below and the "parse-failed" reason
        _D.caught("evidence_slice", "callable_boundary_parse_failed", e,
                  path=path, line=line, severity="degraded",
                  impact="facts_partial", affects=[lang],
                  remediation="The slice for this location fell back to a line "
                              "window and is labelled as one. It may begin "
                              "mid-signature; do not read it as a whole "
                              "callable, and do not read its boundary as "
                              "evidence about the code.")
        return None, "parse-failed"

    # Every node whose extent covers the line, outermost first.
    node = tree.root_node
    if not (node.start_point[0] + 1 <= line <= node.end_point[0] + 1):
        return None, "module-scope"
    path_nodes = [node]
    while True:
        nxt = None
        for c in node.children:
            if c.start_point[0] + 1 <= line <= c.end_point[0] + 1:
                nxt = c
                break
        if nxt is None:
            break
        node = nxt
        path_nodes.append(node)
    chain = [n for n in path_nodes if n.type in _EX.FUNC_KINDS]

    if not chain:
        # A line on a Python decorator or a JS `export default` is NOT inside
        # the function node -- `decorated_definition` wraps both, and the
        # decorator is its sibling. Reporting module scope there would be a
        # silent lie about a line that is part of a callable's own declaration,
        # and PRISM reports method findings at exactly that line. (Java is not
        # affected: its annotations live in `modifiers`, inside the method.)
        for owner in reversed(path_nodes):
            if owner.type not in _BINDING_KINDS:
                continue
            found = next((d for d in _descend(owner)
                          if d.type in _EX.FUNC_KINDS), None)
            if found is not None:
                chain = [found]
                break
    if not chain:
        return None, "module-scope"

    pick = chain[-1]
    inline = False
    if pick.type in _ANON_CALLABLE_KINDS and not _node_name(pick):
        if _widen_to_binding(pick) is pick:   # a bare callback, not a definition
            named = [n for n in chain[:-1]
                     if n.type not in _ANON_CALLABLE_KINDS or _node_name(n)]
            if named:
                pick = named[-1]
            else:
                inline = True                 # nothing named encloses it

    whole = _widen_to_binding(pick)
    if inline:
        cur = whole
        while cur.parent is not None and not _is_statement(cur):
            cur = cur.parent
        whole = cur
    return CallableSpan(whole.start_point[0] + 1, whole.end_point[0] + 1,
                        pick.type,
                        _node_name(pick) or _bound_name(whole)), ""


def _elide(lines: List[str], lo: int, hi: int, focus: int) -> List[str]:
    """Head + sink neighbourhood + tail, with every gap announced by line count."""
    total = hi - lo + 1
    keep = set(range(lo, min(lo + _ELIDE_HEAD, hi + 1)))
    keep |= set(range(max(lo, hi - _ELIDE_TAIL + 1), hi + 1))
    if lo <= focus <= hi:
        keep |= set(range(max(lo, focus - _ELIDE_FOCUS // 2),
                          min(hi, focus + _ELIDE_FOCUS // 2) + 1))
    out, gap = [], 0
    for i in range(lo, hi + 1):
        if i in keep:
            if gap:
                out.append(f"... [{gap} of {total} lines elided: this callable "
                           f"is over the slice budget -- what you are reading is "
                           f"NOT the whole callable] ...")
                gap = 0
            out.append(lines[i - 1])
        else:
            gap += 1
    if gap:
        out.append(f"... [{gap} of {total} lines elided: this callable is over "
                   f"the slice budget -- what you are reading is NOT the whole "
                   f"callable] ...")
    return out


def _excerpt(path: str, line: int, before: int = 6, after: int = 10,
             why: str = "") -> Optional[Dict[str, Any]]:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:  # prism: observable-via the caller, which records the excerpt as missing
        return None
    if not lines:
        return None
    lo = max(0, (line or 1) - 1 - before)
    hi = min(len(lines), (line or 1) + after)
    body, n = redact_labels("\n".join(lines[lo:hi]))
    return {"file": os.path.basename(path), "start_line": lo + 1,
            "text": body, "why": why, "label_lines_redacted": n,
            "boundary": "line-window", "callable": "", "complete_callable": False}


def callable_excerpt(path: str, line: int, language: str = "", why: str = "",
                     before: int = 2, after: int = 22
                     ) -> Optional[Dict[str, Any]]:
    """The COMPLETE callable around `line`, or an explicitly-labelled window.

    Every excerpt this returns states which of the four it is, in `boundary` and
    in prose in `why`, so a reader is never left to infer from the bytes whether
    it is holding a whole function:

        complete-callable    signature through closing brace, entire
        callable-elided      the callable, over budget, with the gaps counted
        module-scope-window  PRISM parsed the file and no callable encloses this
                             line. A window, and it says so.
        line-window          PRISM could not look. Also a window -- but for a
                             different reason, and the two are never merged: one
                             is a fact about the code, the other is a fact about
                             PRISM, and reporting the second as the first is
                             inventing an answer.
    """
    lang = (language or "").lower() or (_EX.lang_of(path) or "")
    span, reason = _span_and_reason(path, line, lang)
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:  # prism: observable-via the caller, which records the excerpt as missing
        return None
    if not lines:
        return None

    if span is None:
        e = _excerpt(path, line, before=before, after=after, why=why)
        if e is None:
            return None
        if reason == "module-scope":
            e["boundary"] = "module-scope-window"
            e["why"] = (f"{why} -- NO CALLABLE ENCLOSES THIS LINE. It is at "
                        f"module scope, so there is no signature and no closing "
                        f"brace to take; these are the {before} lines before and "
                        f"{after} after it and nothing about them is a boundary.")
        else:
            e["boundary"] = f"line-window ({reason})"
            e["why"] = (f"{why} -- PRISM COULD NOT FIND THE BOUNDARY ({reason}), "
                        f"so this is a line window of {before} before and {after} "
                        f"after. It may begin mid-signature and may stop before "
                        f"the callable closes. This is a limit of PRISM, NOT a "
                        f"statement that the line sits outside a function.")
        return e

    lo = max(1, span.start_line)
    hi = min(len(lines), span.end_line)
    body_lines = lines[lo - 1:hi]
    over = (hi - lo + 1) > MAX_CALLABLE_LINES or \
        sum(len(x) + 1 for x in body_lines) > MAX_CALLABLE_CHARS
    if over:
        body_lines = _elide(lines, lo, hi, line or lo)
        boundary, complete = "callable-elided", False
        note = (f"the complete callable {span.name or '(anonymous)'} is "
                f"{span.lines} lines, over the {MAX_CALLABLE_LINES}-line / "
                f"{MAX_CALLABLE_CHARS}-character slice budget, so it is elided "
                f"in the middle -- the signature, the reported line and the "
                f"close are here, the counted gaps are not")
    else:
        boundary, complete = "complete-callable", True
        note = (f"the complete callable {span.name or '(anonymous)'} "
                f"({span.kind}), signature through closing brace, "
                f"lines {lo}-{hi}")

    text, n = redact_labels("\n".join(body_lines))
    return {"file": os.path.basename(path), "start_line": lo, "text": text,
            "why": f"{why} -- {note}" if why else note,
            "label_lines_redacted": n, "boundary": boundary,
            "callable": span.name, "complete_callable": complete,
            "callable_lines": span.lines}


def _body_start(path: str, decl_line: int, end_line: int) -> int:
    """Line of the first statement after the declaration's opening brace."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:  # prism: observable-via the caller, which falls back to the reported line
        return 0
    depth = 0
    seen_paren = False
    for i in range(decl_line - 1, min(end_line, len(lines))):
        for ch in lines[i]:
            if ch == "(":
                depth += 1
                seen_paren = True
            elif ch == ")":
                depth -= 1
            elif ch == "{" and seen_paren and depth == 0:
                return i + 2
    return 0


def build(finding, res, root: str, spg=None) -> Slice:
    """Assemble the slice for one finding from the scan result.

    Generic: it asks the finding what KIND of claim it is and collects the facts
    that class of claim needs. Nothing here knows about any particular detector,
    which is the point -- a slice builder with per-detector branches would be a
    detector with extra steps.
    """
    loc = finding.loc
    fpath = os.path.join(root, loc.file) if not os.path.isabs(loc.file) else loc.file
    lang = ""
    facts_obj = None
    for fa in res.facts:
        if fa.file == loc.file:
            facts_obj, lang = fa, fa.language
            break

    s = Slice(claim_id=finding.id, claim=finding.title, class_id=finding.class_id,
              class_name=finding.class_name, language=lang or "unknown",
              location={"file": loc.file, "line": loc.line, "func": loc.func})

    ev = finding.evidence_scope or {}
    proof = finding.proof or {}

    # -- what kind of claim is this? ------------------------------------- #
    flow = None
    if facts_obj:
        for fl in facts_obj.flows:
            if fl.loc.line == loc.line or (fl.loc.func and fl.loc.func == loc.func):
                flow = fl
                break

    s.facts.append(Fact("evidence_tier", finding.evidence_tier, "tiers"))
    s.facts.append(Fact("disposition", finding.disposition, "tiers"))
    if proof.get("verdict"):
        s.facts.append(Fact("adjudication", proof["verdict"], "prove"))
    if proof.get("response_context"):
        s.facts.append(Fact("response_context", proof["response_context"],
                            "boundaries"))

    # -- the symbol this lives in ---------------------------------------- #
    # The INNERMOST enclosing symbol, and never the synthetic module symbol.
    # Taking the first match returned `<module>` for every Java finding, so the
    # slice named the file instead of the method and every method-scoped fact --
    # parameters, route, receiver types, reachability -- was looked up against
    # the wrong node.
    sym = None
    if facts_obj:
        cands = [sy for sy in facts_obj.symbols
                 if sy.loc.line <= loc.line <= (sy.loc.end_line or sy.loc.line)
                 and sy.name not in ("<module>", "<file>")]
        if cands:
            sym = min(cands, key=lambda sy: (sy.loc.end_line or sy.loc.line)
                      - sy.loc.line)
    if sym:
        s.facts.append(Fact("enclosing_symbol", sym.qualified, "extract",
                            loc.file, sym.loc.line))
        s.facts.append(Fact("is_entrypoint", sym.is_entrypoint, "extract"))
        if sym.route:
            s.facts.append(Fact("route", f"{sym.http_method or 'ANY'} {sym.route}",
                                "extract"))
        if sym.params:
            s.facts.append(Fact("parameters", [p[:110] for p in sym.params[:6]],
                                "extract"))
        if sym.call_types:
            pairs = [f"{c}:{t or '?'}" for c, t in
                     zip(sym.calls, sym.call_types) if c][:10]
            s.facts.append(Fact("call_receiver_types", pairs, "callref"))
        if sym.unresolved_calls:
            s.unresolved.append({
                "fact": "call_edges",
                "why": f"{len(sym.unresolved_calls)} call(s) in this method could "
                       f"not be resolved to a definition: "
                       f"{sorted(set(sym.unresolved_calls))[:5]}"})

    # -- flow claims ------------------------------------------------------ #
    if flow is not None:
        s.facts.append(Fact("sink_kind", flow.sink_kind, "extract",
                            loc.file, flow.loc.line))
        if getattr(flow, "sink_api", ""):
            s.facts.append(Fact("sink_api", flow.sink_api, "extract"))
        src = next((x for x in facts_obj.sources if x.id == flow.source_id), None)
        if src:
            s.facts.append(Fact("source", f"{src.kind}: {src.expr[:90]}",
                                "extract", loc.file, src.loc.line))
            s.facts.append(Fact("source_precision", src.precision, "extract"))
            if src.precision == "object":
                s.unresolved.append({
                    "fact": "source_precision",
                    "why": "the source is the boundary OBJECT, not a value. "
                           "Reachability evidence only -- no value-level oracle "
                           "can adjudicate an object"})
        else:
            s.missing.append({"fact": "source",
                              "why": "the flow names a source id that is not in "
                                     "this file's fact set"})
        s.facts.append(Fact("sanitizers_on_flow", list(flow.sanitizers) or "none",
                            "extract"))
        s.facts.append(Fact("guards_on_flow", list(flow.guards) or "none",
                            "extract"))
        if getattr(flow, "path", None):
            s.facts.append(Fact("interprocedural_path", list(flow.path)[:8],
                                "graph"))

    # -- guards in scope, with provenance verdicts ------------------------ #
    if facts_obj:
        near = [g for g in facts_obj.guards
                if (g.scope_kind == "class")
                or (sym and (g.scope_value == sym.name
                             or (g.loc.func or "").endswith(sym.name)))]
        for g in near[:8]:
            s.facts.append(Fact(
                f"guard[{g.kind}]",
                f"{g.mechanism[:90]} | effect={g.effect} subject={g.subject}",
                "guards/provenance", g.loc.file, g.loc.line,
                resolution=("resolved" if g.resolution == "resolved"
                            else g.resolution)))
            if g.resolution == "ineffective" and g.ineffective_reason:
                s.facts.append(Fact("guard_defeated_because",
                                    g.ineffective_reason[:220], "provenance"))
            elif g.resolution == "unresolved":
                s.unresolved.append({
                    "fact": f"guard[{g.kind}]",
                    "why": g.ineffective_reason or
                           "provenance of the deciding value is unknown"})

    # -- framework identity ----------------------------------------------- #
    if res.frameworks:
        s.facts.append(Fact("frameworks_detected", sorted(res.frameworks)[:6],
                            "rules"))

    # -- reachability ------------------------------------------------------ #
    if spg is not None and sym is not None:
        try:
            er = spg.entry_reachability()
            s.facts.append(Fact("reachable_from_entrypoint", sym.id in er, "graph"))
        except Exception:  # prism: observable-via the missing fact, recorded below
            s.missing.append({"fact": "reachability",
                              "why": "entry reachability could not be computed"})

    # -- source excerpts --------------------------------------------------- #
    # Bounded by the CALLABLE, not by a line count around an anchor. The old
    # window anchored on the first statement of the enclosing method -- which
    # dodged Java's annotation block and, by construction, put the signature
    # outside the excerpt. Measured on the 40 exported slices: 40 of 40 began
    # mid-callable, on average 21.7 lines in, and 15 of 40 were also cut before
    # their closing brace. See the module comment above `_ANON_CALLABLE_KINDS`.
    #
    # The sink line is the right question to ask -- not the symbol's line. A
    # method-scoped finding reports the line of its first ANNOTATION, and in the
    # grammar the annotation is INSIDE the method node, so asking about it still
    # lands in the right callable.
    e = callable_excerpt(fpath, loc.line, lang, why="the reported location",
                         before=2, after=22)
    if e:
        s.source_excerpts.append(e)
        # Stated as a fact, not left for the reader to infer from the bytes.
        # "This sink is not inside any function" is a real and decidable
        # property of the code, and a slice that omits it looks exactly like a
        # slice whose callable happens to be short.
        if e.get("boundary") == "module-scope-window":
            s.facts.append(Fact(
                "enclosing_callable",
                "none -- the reported location is at module scope; no signature "
                "and no closing brace exist to bound this slice",
                "slice", loc.file, loc.line))
        elif e.get("boundary") == "callable-elided":
            s.facts.append(Fact(
                "enclosing_callable",
                f"{e.get('callable') or '(anonymous)'} "
                f"({e.get('callable_lines')} lines, elided to fit the budget)",
                "slice", loc.file, loc.line, resolution="ambiguous"))
            s.unresolved.append({
                "fact": "enclosing_callable",
                "why": f"{e.get('callable') or 'the enclosing callable'} is "
                       f"{e.get('callable_lines')} lines, over the "
                       f"{MAX_CALLABLE_LINES}-line slice budget. The excerpt "
                       f"carries its signature, the reported line and its close; "
                       f"the elided middle may contain the guard that decides "
                       f"this claim"})
        elif e.get("boundary") == "complete-callable":
            s.facts.append(Fact(
                "enclosing_callable",
                f"{e.get('callable') or '(anonymous)'} "
                f"({e.get('callable_lines')} lines, complete)",
                "slice", loc.file, loc.line))
        else:
            # PRISM could not find the boundary. Not the same sentence as
            # "there is no callable here", and never printed as if it were.
            s.unresolved.append({
                "fact": "enclosing_callable",
                "why": f"PRISM could not determine the callable boundary "
                       f"({e.get('boundary')}); the excerpt is a line window and "
                       f"may begin mid-signature"})
    else:
        s.missing.append({"fact": "source_text",
                          "why": f"could not read {loc.file}"})

    # -- required-fact audit ------------------------------------------------ #
    have = {f.kind for f in s.facts}
    if flow is not None:
        need = REQUIRED_FOR_FLOW
    elif any(k.startswith("guard[authz]") for k in have):
        need = REQUIRED_FOR_AUTHZ
    else:
        need = REQUIRED_FOR_LOCAL
    alias = {
        "sink": "sink_kind", "path_resolution": "interprocedural_path",
        "guards": "guards_on_flow", "reachability": "reachable_from_entrypoint",
        "construct": "evidence_tier", "literal_or_resolved_value": "adjudication",
        "authz_check": "guard[authz]", "resource_access": "sink_kind",
        "deciding_value_provenance": "guard_defeated_because",
        "sink_receiver_type": "call_receiver_types",
    }
    for k in need:
        key = alias.get(k, k)
        if key in have or any(h.startswith(key) for h in have):
            continue
        s.missing.append({"fact": k,
                          "why": "not produced by any extractor for this claim"})

    # -- adaptive expansion ------------------------------------------------ #
    # A call sitting in VALIDATION position decides the claim, and its body was
    # not in the slice. Measured: three cases turned on `isUrlValid`,
    # `MetaDataServiceMock.isPresent` and the argument of `conn.prepareStatement`
    # -- one abstention and two errors, every one of them a body the graph had
    # and the slice withheld. So the slice pulls them in rather than listing
    # them as available on request: an expansion nobody asks for is a fact
    # nobody has.
    expand_names = _decisive_calls(sym, flow)
    pulled = 0
    for name in expand_names:
        callee = _find_symbol(res, name)
        if callee is None:
            s.unresolved.append({
                "fact": f"callee[{name}]",
                "why": "this call decides the claim and no definition for it is "
                       "in the graph, so what it validates cannot be checked"})
            continue
        # Whole, for the same reason as the sink's own callable: a validator
        # read from its third line is a validator whose early `return true` is
        # invisible, and "I could not see a guard" is the sentence this slice is
        # trying not to produce falsely.
        cpath = (os.path.join(root, callee.loc.file)
                 if not os.path.isabs(callee.loc.file) else callee.loc.file)
        ex = callable_excerpt(cpath, callee.loc.line, "",
                              why=f"body of {name}, which decides this claim",
                              before=1, after=18)
        if ex:
            s.source_excerpts.append(ex)
            pulled += 1
    if pulled:
        s.facts.append(Fact("expanded_callees", expand_names[:6], "slice"))

    # -- configuration relevant to the sink -------------------------------- #
    cfg = _sink_config(res, s.fact("sink_kind", ""))
    if cfg:
        s.facts.append(Fact("runtime_configuration", cfg, "constprop"))

    s.expandable = ["caller_chain", "class_fields", "sibling_methods"]
    return s


#: Calls whose RESULT gates the sink. A name-shaped test, used only to decide
#: what to fetch -- never to decide the verdict.
_VALIDATOR_SHAPE = _re.compile(
    r"valid|verify|check|sanit|escape|encode|allow|deny|filter|clean|"
    r"authoris|authoriz|permit|isPresent|matches|prepareStatement", _re.I)


def _decisive_calls(sym, flow) -> List[str]:
    if sym is None:
        return []
    out = []
    for c in getattr(sym, "calls", ())[:40]:
        base = str(c).split("(")[0]
        leaf = base.split(".")[-1]
        if _VALIDATOR_SHAPE.search(leaf) and leaf not in out:
            out.append(leaf)
    return out[:4]


def _find_symbol(res, name: str):
    for fa in res.facts:
        for sy in fa.symbols:
            if sy.name == name:
                return sy
    return None


def _sink_config(res, sink_kind: str) -> Dict[str, str]:
    """Configuration that changes what a sink DOES.

    A quote-stripping filter in front of a single-quoted SQL literal is
    adequate or inadequate depending on whether the engine honours backslash
    escapes -- a fact about the datasource, not about the method. The slice had
    no such fact, and the resulting call was wrong.
    """
    if not sink_kind:
        return {}
    want = {"sql": ("url", "driver", "dialect", "datasource"),
            "http_out": ("proxy", "allowlist", "timeout"),
            "fs_path": ("root", "upload", "dir")}.get(sink_kind, ())
    if not want:
        return {}
    cfg = getattr(_CP, "_LAST_CONFIG", None) or {}
    return {k: v for k, v in cfg.items()
            if any(w in k.lower() for w in want)}


def build_region(region, res, root: str, spg=None) -> Slice:
    """A slice for a place worth READING, where no detector fired.

    Same contract as a finding slice -- closed evidence, provenance on every
    fact, missing facts named -- but the claim is open: "is there a vulnerability
    here", not "is this reported one real". That difference matters, because a
    reader given a proposed answer tends to grade it, while a reader given a
    region has to find one.

    The graph facts that made the region interesting are included verbatim, so
    the reason PRISM had for looking is auditable alongside whatever comes back.
    """
    # The identity must include WHICH CHECKOUT this is. Hashing file+symbol
    # alone gave the same claim_id to a region on the vulnerable revision and
    # the same region on the fixed one, so in a vuln/fix corpus one verdict
    # silently overwrote the other -- 26 slices collapsed to 13 ids. A holdout
    # built entirely from matched pairs cannot tolerate an identity that cannot
    # tell the pair apart.
    _unit = os.path.basename(os.path.abspath(root))
    s = Slice(
        claim_id="region:" + hashlib.sha256(
            (_unit + "|" + region.file + "|" + region.symbol).encode()
        ).hexdigest()[:16],
        claim=(f"Is there a vulnerability in {region.symbol}? PRISM selected "
               f"this region because: {region.reason}."),
        class_id=0, class_name="(open question)",
        language=region.language or "unknown",
        location={"file": region.file, "line": region.start_line,
                  "func": region.symbol})

    s.facts.append(Fact("selection_reason", region.reason, "discovery"))
    s.facts.append(Fact("is_entrypoint", region.is_entrypoint, "extract"))
    s.facts.append(Fact("reachable_from_entrypoint", region.reachable, "graph"))
    if region.route:
        s.facts.append(Fact("route", region.route, "extract"))
    if region.sinks:
        s.facts.append(Fact("dangerous_operations_present", region.sinks,
                            "extract", region.file, region.start_line))
    if region.untrusted_params:
        s.facts.append(Fact("attacker_controlled_parameters",
                            region.untrusted_params, "extract"))
    if region.guards:
        s.facts.append(Fact("guards_in_scope", region.guards,
                            "guards/provenance"))
    if region.existing_findings:
        s.facts.append(Fact("prism_already_reported_classes",
                            region.existing_findings, "queries"))
    else:
        s.facts.append(Fact("prism_reported_nothing_here", True, "queries"))

    fa = next((x for x in res.facts if x.file == region.file), None)
    sym = None
    if fa:
        sym = next((y for y in fa.symbols if y.name == region.symbol), None)
    if sym is not None:
        if sym.call_types:
            s.facts.append(Fact("call_receiver_types",
                                [f"{c}:{t or '?'}" for c, t in
                                 zip(sym.calls, sym.call_types) if c][:14],
                                "callref"))
        if sym.unresolved_calls:
            s.unresolved.append({
                "fact": "call_edges",
                "why": f"{len(sym.unresolved_calls)} call(s) unresolved: "
                       f"{sorted(set(sym.unresolved_calls))[:5]}"})
        if getattr(sym, "param_sinks", None):
            s.facts.append(Fact("parameter_reaches_sink",
                                [f"{p}->{k}" for p, _i, k, *_ in
                                 sym.param_sinks][:6], "graph"))

    fpath = (os.path.join(root, region.file)
             if not os.path.isabs(region.file) else region.file)
    if getattr(region, "file_scoped", False):
        # A file-scoped region carries the LINES AROUND EACH DANGEROUS
        # OPERATION rather than one method body, because the whole point of it
        # is that PRISM does not know which symbol holds the defect. Several
        # small windows beat one large one: the file may be thousands of lines,
        # and a reader given all of it is being asked to do the narrowing PRISM
        # failed to do.
        for ln in sorted(getattr(region, "sink_lines", None) or
                         [region.start_line])[:6]:
            ex = _excerpt(fpath, ln, before=8, after=14,
                          why=f"dangerous operation at line {ln}")
            if ex:
                s.source_excerpts.append(ex)
        if not s.source_excerpts:
            ex = _excerpt(fpath, 1, before=0, after=60, why="head of the file")
            if ex:
                s.source_excerpts.append(ex)
        if res.frameworks:
            s.facts.append(Fact("frameworks_detected", sorted(res.frameworks)[:6],
                                "rules"))
        s.expandable = ["callee_bodies", "caller_chain", "whole_file"]
        return s

    # Bounded by the CALLABLE. This used to anchor on the body -- past the
    # signature, to dodge an annotation block -- and then run a line window from
    # there, which put the signature outside the excerpt by construction and cut
    # the method off mid-expression whenever it outran the window. A region
    # slice asks an OPEN question ("is there a vulnerability here"), and asking
    # it about a function whose parameters the reader cannot see is asking it
    # about nothing.
    anchor = (sorted(getattr(region, "sink_lines", None) or [])
              or [region.start_line])[0]
    e = callable_excerpt(fpath, anchor, region.language or "",
                         why="the region body", before=3,
                         after=min(max(0, region.end_line - region.start_line)
                                   + 3, 120))
    if e:
        s.source_excerpts.append(e)
        if e.get("boundary") == "module-scope-window":
            s.facts.append(Fact(
                "enclosing_callable",
                "none -- this region is at module scope; no signature and no "
                "closing brace exist to bound this slice",
                "slice", region.file, anchor))
        elif e.get("boundary") == "callable-elided":
            s.facts.append(Fact(
                "enclosing_callable",
                f"{e.get('callable') or '(anonymous)'} "
                f"({e.get('callable_lines')} lines, elided to fit the budget)",
                "slice", region.file, anchor, resolution="ambiguous"))
            s.unresolved.append({
                "fact": "enclosing_callable",
                "why": f"{e.get('callable') or 'the enclosing callable'} is "
                       f"{e.get('callable_lines')} lines, over the "
                       f"{MAX_CALLABLE_LINES}-line slice budget; the elided "
                       f"middle is not in this slice"})
        elif e.get("boundary") == "complete-callable":
            s.facts.append(Fact(
                "enclosing_callable",
                f"{e.get('callable') or '(anonymous)'} "
                f"({e.get('callable_lines')} lines, complete)",
                "slice", region.file, anchor))
        else:
            s.unresolved.append({
                "fact": "enclosing_callable",
                "why": f"PRISM could not determine the callable boundary "
                       f"({e.get('boundary')}); the excerpt is a line window and "
                       f"may begin mid-signature"})
    else:
        s.missing.append({"fact": "source_text",
                          "why": f"could not read {region.file}"})

    if res.frameworks:
        s.facts.append(Fact("frameworks_detected", sorted(res.frameworks)[:6],
                            "rules"))
    cfg = _sink_config(res, (region.sinks or [""])[0])
    if cfg:
        s.facts.append(Fact("runtime_configuration", cfg, "constprop"))

    s.expandable = ["callee_bodies", "caller_chain", "class_fields",
                    "sibling_methods"]
    return s
