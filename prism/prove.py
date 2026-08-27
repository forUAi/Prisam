"""Pass 5 -- Prove.

Retires LLM-as-Judge in favour of a deterministic oracle. The model designs the
experiment; the sandbox decides the verdict.

Tier A (implemented here, ZERO third-party dependencies -- no database, no Redis,
no network, no running application):

    Reconstruct the artifact the sink would have received, place a benign marker in
    the variable slot, parse the artifact with a real parser, and ask *where the
    marker landed*.

        marker inside a Literal / bound-parameter node   -> provably safe
        marker in the structural skeleton                -> provably injectable

    A second differential run with a separator-containing marker confirms it: if
    the parse tree changes shape between the two runs, the value is being consumed
    as structure rather than as data.

This is a stronger oracle than firing an exploit at a live service: deterministic,
version-independent, no attack payload, and the proof artifact is just two parse
trees and a diff.

Tier B (shims) is emitted as generated harness files for the caller's sandbox --
see `emit_harness`. The shim surface is derived from the IR, so you stub the 14
methods this codebase actually calls, not a database.
"""
from __future__ import annotations

import html
import json
import os
import re
import shlex
from dataclasses import dataclass, asdict
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import harness as _HG
from . import verdicts as V
from . import diagnostics as _D
from .model import Finding, Loc

MARK_A = "ZQXAA1"            # inert: single bare token
MARK_B = "ZQXAA1 ZQXAB2"     # differential: same token plus a separator

# Escaping a SQL slot means terminating whatever delimiter encloses it, so the
# differential must carry the delimiter itself. A whitespace separator only
# exercises identifier position and reports every quoted-literal injection as
# safe. These probes stay benign -- they are syntax, not payload -- and the one
# that perturbs the parse becomes the proof artefact.
SQL_PROBE_SET_ID = "SQL_ESCAPE_PROBES/v1"
SQL_ESCAPE_PROBES = [
    "ZQXAA1'ZQXAB2",         # terminate a single-quoted string literal
    'ZQXAA1"ZQXAB2',         # terminate a double-quoted identifier (ANSI/Postgres)
    "ZQXAA1`ZQXAB2",         # terminate a backquoted identifier (MySQL)
    "ZQXAA1 ZQXAB2",         # bare separator: identifier / numeric position
    "ZQXAA1--ZQXAB2",        # comment introducer truncates the rest of the statement
]

try:
    import sqlglot
    from sqlglot import exp
    _SQLGLOT = True
except Exception:  # prism: observable-via diagnostics.probe_capabilities (sql_oracle_unavailable)
    _SQLGLOT = False


@dataclass
class Proof:
    """One adjudication outcome.

    `verdict` is drawn from the closed vocabulary in `prism.verdicts`. There is
    deliberately no "safe": a protection claim must be expressed as
    `structurally_protected` *plus* a `basis` naming the strong evidence that
    supports it, and `__post_init__` refuses to construct anything else. An
    oracle that simply failed to find a way in cannot express safety.
    """
    verdict: str
    oracle: str
    reconstructed: str = ""
    marker_position: str = ""
    ast_delta: int = 0
    notes: str = ""
    basis: str = ""               # required iff verdict == structurally_protected
    probe_set: str = ""           # required for basis 'value_is_literal_leaf'
    sink_family: str = ""

    def __post_init__(self):
        V.validate(self.verdict, self.basis, self.probe_set)

    @property
    def is_safety_claim(self) -> bool:
        return V.is_safety_claim(self.verdict)

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


def _protected(oracle: str, basis: str, art: str = "", position: str = "",
               notes: str = "", probe_set: str = "", family: str = "") -> Proof:
    """The only convenient way to build a protection claim -- basis mandatory."""
    return Proof("structurally_protected", oracle, art, position, 0, notes,
                 basis=basis, probe_set=probe_set, sink_family=family)


def _injectable(oracle: str, art: str, position: str, delta: int, notes: str,
                family: str = "") -> Proof:
    return Proof("structurally_injectable", oracle, art, position, delta, notes,
                 sink_family=family)


def _inconclusive(oracle: str, art: str = "", position: str = "", delta: int = 0,
                  notes: str = "", family: str = "") -> Proof:
    return Proof("inconclusive", oracle, art, position, delta, notes,
                 sink_family=family)


def _unsupported(family: str, oracle: str = "none") -> Proof:
    return Proof("unsupported", oracle, notes=V.unsupported_reason(family),
                 sink_family=family)


# --------------------------------------------------------------------------- #
# Does the sanitiser apply to the TAINTED OPERAND, or does it merely appear on
# the same line? Name-matching anywhere in the expression is how an oracle ends
# up clearing `render(escape(a) + userInput)`. Enumerating the operands that
# actually flow into the sink makes the question decidable.
# --------------------------------------------------------------------------- #
def tainted_operands(expr: str) -> List[str]:
    """Code fragments that flow into the sink, in source form.

    Empty list means "could not decompose" -- callers must treat that as
    unknown, never as absence of taint.
    """
    e = _strip_wrapping_parens(_peel_call(expr.strip()))

    # Drop trailing keyword arguments (`shell=True`, `timeout=5`): they are call
    # configuration, not data flowing into the sink. Leaving them attached made
    # `("ping " + h, shell=True)` look like one operand, and any sanitiser
    # anywhere in the call then appeared to cover the tainted part.
    _parts = _split_top_level(e, ",")
    if len(_parts) > 1:
        _kw = [i for i, x in enumerate(_parts)
               if re.match(r"^\s*\w+\s*=[^=]", x)]
        if _kw:
            e = _strip_wrapping_parens(",".join(_parts[:min(_kw)]).strip())

    # f-string / template-literal slots
    slots = re.findall(r"\{([^{}]{1,200})\}", e)
    dollar = re.findall(r"\$\{([^{}]{1,200})\}", e)
    if dollar:
        return [d.strip() for d in dollar if d.strip()]
    if slots and re.search(r"""(^|[^\w])f["']""", e):
        return [x.strip() for x in slots if x.strip()]

    # format-style calls: operands are the arguments after the format string
    m = re.search(r"\b(?:Sprintf|Fprintf|String\.format|format)\s*\(", e)
    if m or ".format(" in e:
        tail = e[e.index("(", m.start() if m else e.index(".format(")) + 1:]
        parts = _split_top_level(tail.rstrip(")"), ",")
        return [x.strip() for x in parts[1:] if x.strip()]

    # `%` formatting: operand is the right-hand side
    pct = re.search(r"[\"\']\s*%\s*", _strip_literals(e))
    if pct and "%" in e:
        rhs = e[e.rindex("%") + 1:].strip()
        if rhs:
            return [rhs.strip("()").strip()]

    # concatenation: non-literal top-level operands
    parts = _split_concat(e)
    if len(parts) > 1:
        return [x for x in (q.strip() for q in parts)
                if x and not re.match(r"""^[fbru]*["'`]""", x)]

    # single operand
    return [e] if e and not re.match(r"""^[fbru]*["'`]""", e) else []


def _static_claim(oracle: str, art: str, family: str, expr: str,
                  what: str) -> Proof:
    """Protection claim for a statement with no reconstructed variable slot.

    `reconstruct()` reports mode='static' whenever it found no interpolation --
    including when it simply failed to find one. `_first_argument()` can hand
    back only the leading literal of a concatenation, and the caller then reads
    "no variable slot" as "constant". That turned
    `check_output("report --for " + name, shell=True)` into a protection claim.

    So a static claim is only made when an independent check agrees the
    expression contains no concatenation or interpolation at all.
    """
    if _has_concatenation(expr):
        return _inconclusive(
            oracle, art, "no-interpolation", 0,
            "Reconstruction found no variable slot, but the expression contains "
            "concatenation or interpolation, so the reconstruction is "
            "incomplete. Absence of a reconstructed slot is not evidence that "
            "the value is a constant.", family=family)
    return _protected(oracle, "value_is_literal_leaf", art, "no-interpolation",
                      what, probe_set="static/no-interpolation-slot",
                      family=family)


def _has_concatenation(expr: str) -> bool:
    """True when the sink expression is built by string concatenation.

    A bind placeholder does not protect text that was concatenated around it.
    """
    e = _strip_literals(_strip_wrapping_parens(_peel_call(expr.strip())))
    return bool(re.search(r"\+|\.concat\(|\|\||&&", e)) or "${" in expr or \
        bool(re.search(r"""(^|[^\w])f["']""", expr))


def _split_top_level(s: str, sep: str) -> List[str]:
    out, buf, depth, quote = [], "", 0, ""
    for ch in s:
        if quote:
            buf += ch
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0:
            out.append(buf)
            buf = ""
            continue
        buf += ch
    out.append(buf)
    return [x for x in out if x.strip()]


def every_operand_matches(expr: str, pattern: str) -> bool:
    """True only if we decomposed the expression AND every operand is wrapped.

    Conservative by construction: an expression we cannot decompose returns
    False, so an undecidable case can never become a protection claim.
    """
    ops = tainted_operands(expr)
    if not ops:
        return False
    rx = re.compile(pattern)
    return all(rx.search(o) for o in ops)


# --------------------------------------------------------------------------- #
# Reconstruction: turn a sink expression from the IR into a concrete artifact
# --------------------------------------------------------------------------- #
_PLACEHOLDER = re.compile(r"\?|:\w+|%s|%\(\w+\)s|\$\d+|@\w+")

from .extract import _strip_literals   # literal-aware operator detection


def reconstruct(expr: str, marker: str) -> Tuple[str, str]:
    """Return (artifact, mode). `mode` records how interpolation was detected."""
    e = _first_argument(expr.strip())

    # f-string / template literal:  f"... {var} ..."  /  `... ${var} ...`
    if re.search(r"""(^|[^\w])f["']""", e) or "${" in e:
        body = _string_body(e)
        if body is not None:
            art = re.sub(r"\{[^{}]{0,80}\}|\$\{[^{}]{0,80}\}", marker, body)
            return art, "interpolated-string"

    # printf style:  "... %s ..." % var        (only when a % operator follows)
    # The operator must be found *outside* the literal: `"... %s"` on its own is a
    # DB-API bind placeholder whose value never touches the statement text, and
    # substituting a marker into it would manufacture an injection that does not
    # exist. Stripping literal contents leaves only real operators behind.
    if re.search(r"[\"']\s*%\s*[\(\w]", _strip_literals(e)) and "%s" in e:
        body = _string_body(e) or e
        return body.replace("%s", marker).replace("%d", marker), "percent-format"

    # Format functions:  fmt.Sprintf("... %s ...", v)  /  String.format(...)
    # Unlike a DB-API bind, these interpolate into the statement text *before* the
    # driver is called, so the verbs are interpolation slots and not placeholders.
    # Matched against the whole expression: _first_argument unwraps the nested
    # format call and would otherwise hand us a bare literal with the context lost.
    if re.search(r"\b(Sprintf|Fprintf|Sprint|String\.format|format!)\s*\(", expr):
        body = _string_body(e) or e
        return (re.sub(r"%[-+ #0-9.']*[svdqxXfFtTbcepgG]", marker, body),
                "format-function")

    # .format(...)
    if ".format(" in e:
        body = _string_body(e) or e
        return re.sub(r"\{[^{}]{0,40}\}", marker, body), "format-call"

    # Concatenation:  "SELECT ..." + var + "..."
    if "+" in e or "&&" in e or re.search(r"['\"]\s*\.\s*\$", e):
        parts = _split_concat(e)
        if len(parts) > 1:
            art = ""
            for p in parts:
                lit = _string_body(p)
                art += lit if lit is not None else marker
            return art, "concatenation"

    body = _string_body(e)
    if body is not None:
        if _PLACEHOLDER.search(body):
            return body, "placeholder"
        return body, "static"
    return e, "unknown"


def _strip_wrapping_parens(s: str) -> str:
    """`foo((\"a\" + b, C.class))` -> `\"a\" + b, C.class`. Repeats while the outer
    parens are balanced, which is what nested extraction produces in Java/Kotlin."""
    s = s.strip()
    for _ in range(6):
        if not (s.startswith("(") and s.endswith(")")):
            break
        inner = s[1:-1].strip()
        if not _balanced(inner):
            break
        s = inner
    return s


def _balanced(s: str) -> bool:
    depth, q = 0, None
    for ch in s:
        if q:
            if ch == q:
                q = None
            continue
        if ch in "\"'`":
            q = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and q is None


def _split_args(s: str) -> List[str]:
    out, buf, depth, q = [], "", 0, None
    for ch in s:
        if q:
            buf += ch
            if ch == q:
                q = None
            continue
        if ch in "\"'`":
            q = ch; buf += ch; continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(buf.strip()); buf = ""; continue
        buf += ch
    out.append(buf.strip())
    return [a for a in out if a]


_CALL_WRAPPER = re.compile(r"^[\w\.\[\]$@:]+\s*\((.*)\)\s*$", re.S)


def _peel_call(s: str) -> str:
    """`cursor.execute((\"...\" + x))` -> `(\"...\" + x)`. Only peels a genuine
    call wrapper, never a trailing parenthesised subexpression."""
    s = s.strip()
    for _ in range(4):
        m = _CALL_WRAPPER.match(s)
        if not m or not _balanced(m.group(1)):
            break
        s = m.group(1).strip()
    return s


def _first_argument(expr: str) -> str:
    """The artifact handed to the sink is the first argument that contains a string
    literal -- not the whole argument list, and not a trailing type/handle argument."""
    inner = _strip_wrapping_parens(_peel_call(expr))
    args = _split_args(inner)
    if len(args) <= 1:
        return inner

    def score(a: str) -> int:
        """Prefer the argument that carries BOTH a literal and a variable slot.
        `exec.Command("sh", "-c", "ping " + host)` puts the interesting argument
        last; taking the first quoted one silently clears a real injection."""
        has_lit = bool(re.search(r"""["'`]""", a))
        has_slot = bool(re.search(r"""\+|%\s*[\(\w]|\.format\(|\{[^{}]*\}|\$\{""", a))
        return (2 if (has_lit and has_slot) else 0) + (1 if has_lit else 0)

    best = max(args, key=score)
    return best if score(best) else args[0]


def _string_body(s: str) -> Optional[str]:
    s = s.strip()
    m = re.match(r"""^[a-zA-Z]{0,2}(["'`])(.*)\1$""", s, re.S)
    if m:
        return m.group(2)
    parts = re.findall(r"""(["'`])((?:\\.|(?!\1).)*)\1""", s, re.S)
    if not parts:
        return None
    lit = "".join(p[1] for p in parts)
    residue = len(s) - sum(len(p[1]) + 2 for p in parts)
    # Allow a trailing format operator / argument tuple: `"...%s..." % (a, b)`
    if residue < 12 or re.match(r"""^\s*["'`].*["'`]\s*(%|\.format|\+)""", s, re.S):
        return lit
    return None


def _split_concat(s: str) -> List[str]:
    out, buf, depth, q = [], "", 0, None
    for ch in s:
        if q:
            buf += ch
            if ch == q:
                q = None
            continue
        if ch in "\"'`":
            q = ch
            buf += ch
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "+" and depth == 0:
            out.append(buf.strip())
            buf = ""
            continue
        buf += ch
    out.append(buf.strip())
    return [p for p in out if p]


# --------------------------------------------------------------------------- #
# Oracle: SQL
# --------------------------------------------------------------------------- #
def prove_sql(expr: str, dialect: str = "") -> Proof:
    art_a, mode = reconstruct(expr, MARK_A)
    if mode == "placeholder":
        # A bind placeholder is genuine code/data separation -- but only if the
        # statement is not ALSO being concatenated. `"... ?" + userInput` reaches
        # here with mode='placeholder' and used to clear as safe.
        if _has_concatenation(expr):
            return _inconclusive(
                "sql-ast", art_a, "bound-parameter",
                notes="Placeholders present, but the statement is also built by "
                      "concatenation; the bind does not cover the concatenated "
                      "text.", family="sql")
        return _protected("sql-ast", "binding_api", art_a, "bound-parameter",
                          "Only placeholders present; values are bound out-of-band "
                          "and never become statement text.", family="sql")
    if mode == "static":
        return _static_claim("sql-ast", art_a, "sql", expr,
                             "No variable slot in the statement: it is a constant.")
    if not _SQLGLOT:
        return _inconclusive("sql-ast", art_a,
                             notes="sqlglot unavailable: the SQL oracle cannot "
                                   "adjudicate. This is a missing dependency, "
                                   "not a safety property.", family="sql")
    if MARK_A not in art_a:
        return _inconclusive("sql-ast", art_a,
                             notes="no marker slot reconstructed", family="sql")

    # JDBC escape syntax -- `{call proc(?)}` , `{fn ...}` -- is not SQL and no
    # SQL parser accepts it, so every stored-procedure call was inconclusive. A
    # marker in the procedure-name position is procedure-name injection, which
    # is at least as serious as statement injection.
    mcall = re.match(r"^\s*\{\s*(call|fn)\s+(.*)\}\s*$", art_a, re.I | re.S)
    if mcall:
        body = mcall.group(2)
        name = body.split("(")[0].strip()
        if MARK_A in name:
            return _injectable(
                "sql-ast", art_a, "procedure-name", 99,
                "The value forms part of the procedure NAME in a JDBC "
                "`{call ...}` escape, so it selects which procedure runs.",
                family="sql")
        art_a = body            # adjudicate the inner call as an expression

    try:
        tree_a = sqlglot.parse_one(art_a, read=dialect or None)
    except Exception as e:
        return _inconclusive("sql-ast", art_a,
                             notes=f"unparseable: {type(e).__name__}", family="sql")

    position, in_literal = "unknown", False
    for node in tree_a.walk():
        n = node[0] if isinstance(node, tuple) else node
        if not hasattr(n, "args"):
            continue
        txt = str(getattr(n, "this", "")) if not isinstance(getattr(n, "this", None), object) else ""
        try:
            sqltxt = n.sql()
        except Exception as e:
            _D.caught("prove", "sql_node_render_failed", e, impact="facts_partial",
                      remediation="sqlglot could not re-render a node; the marker "
                                  "position for this statement may be wrong.")
            sqltxt = ""
        if MARK_A in sqltxt and n.depth >= 0:
            if isinstance(n, exp.Literal):
                in_literal = True
                position = "literal"
            elif isinstance(n, (exp.Column, exp.Identifier, exp.Table)) and not in_literal:
                position = type(n).__name__.lower()

    art_b, _ = reconstruct(expr, MARK_B)
    delta = 0
    try:
        tree_b = sqlglot.parse_one(art_b, read=dialect or None)
        delta = abs(_count(tree_b) - _count(tree_a))
    except Exception:  # prism: observable-via the verdict itself (delta=99 => structurally_injectable)
        delta = 99          # marker with a separator makes it unparseable => structural

    # A whitespace separator cannot escape a quoted literal, so the generic
    # differential proves nothing about the case that matters most: whether the
    # value can terminate its own quotes. Probe with the delimiters themselves.
    # Any probe that perturbs the parse is a proof of injectability; the probe
    # that did it is the evidence we report.
    escape_delta, escape_probe = 0, ""
    for probe in SQL_ESCAPE_PROBES:
        art_p, _ = reconstruct(expr, probe)
        if probe not in art_p:
            continue
        try:
            tree_p = sqlglot.parse_one(art_p, read=dialect or None)
            d = abs(_count(tree_p) - _count(tree_a))
        except Exception:  # prism: observable-via the verdict itself (d=99 => structurally_injectable)
            d = 99          # value broke the statement: definitive
        if d > escape_delta:
            escape_delta, escape_probe = d, probe
    if escape_delta:
        return _injectable("sql-ast", art_a, position or "literal",
                     escape_delta,
                     f"Value can terminate its own slot: probe {escape_probe!r} "
                     f"changes the parse tree by {escape_delta} nodes. The quotes "
                     f"around the slot are part of the statement text, not a bind.",
                     family="sql")

    if in_literal and delta == 0:
        return _protected(
            "sql-ast", "value_is_literal_leaf", art_a, "literal",
            "Marker stays a single quoted literal under every escape probe "
            "(single quote, double quote, backquote, separator, comment "
            "introducer); it cannot leave its slot.",
            probe_set=SQL_PROBE_SET_ID, family="sql")
    if delta != 0 or position in ("column", "identifier", "table", "unknown"):
        return _injectable("sql-ast", art_a, position, delta,
                     "Marker participates in the statement structure: a separator in the value "
                     f"changes the parse tree by {delta} nodes.", family="sql")
    return _inconclusive("sql-ast", art_a, position, delta, family="sql")


def _count(tree) -> int:
    return sum(1 for _ in tree.walk())


# --------------------------------------------------------------------------- #
# Oracle: HTML / XSS
# --------------------------------------------------------------------------- #
class _Pos(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.where: List[str] = []
        self.tags = 0

    def handle_starttag(self, tag, attrs):
        self.tags += 1
        if MARK_A in tag:
            self.where.append("tag-name")
        for k, v in attrs:
            if MARK_A in (k or ""):
                self.where.append("attribute-name")
            if MARK_A in (v or ""):
                self.where.append("attribute-value")

    def handle_data(self, data):
        if MARK_A in data:
            self.where.append("text")

    def handle_comment(self, data):
        if MARK_A in data:
            self.where.append("comment")


HTML_ENCODER = (r"escape\(|htmlspecialchars|Encode\.forHtml|DOMPurify|sanitize|"
                r"bleach\.clean|HTMLEscape|escapeHtml|h\(")

#: Breakout probes per HTML context. Element creation is not the only way out:
#: an attribute value escapes by closing its quote, and a text node inside a
#: <script> element escapes by closing the element.
HTML_PROBE_SET_ID = "HTML_BREAKOUT_PROBES/v1"
HTML_BREAKOUT_PROBES = [
    ("<b>x</b>", "element creation"),
    ('" onerror=x "', "double-quoted attribute breakout"),
    ("' onerror=x '", "single-quoted attribute breakout"),
    ("</script><b>x</b>", "script element breakout"),
    ("</title><b>x</b>", "rcdata element breakout"),
    ("javascript:x", "url scheme"),
]


def _html_shape(doc: str):
    q = _Pos()
    q.feed(doc)
    return q.tags, tuple(q.where)


def prove_html(expr: str, value_is_tainted: bool = False) -> Proof:
    # An encoder must cover the tainted operand. Matching its NAME anywhere in
    # the expression cleared `render(escape(a) + userInput)` as safe.
    if re.search(HTML_ENCODER, expr):
        if every_operand_matches(expr, HTML_ENCODER):
            return _protected("html-ast", "context_exact_encoding", expr[:120],
                              "escaped",
                              "Every operand flowing into this sink is passed "
                              "through an HTML output encoder.",
                              family="response_body")
        return _inconclusive(
            "html-ast", expr[:120], "escaped", 0,
            "An HTML encoder appears in this expression but does not cover every "
            "operand flowing into the sink; PRISM cannot prove the tainted value "
            "is the encoded one.", family="response_body")
    art_a, mode = reconstruct(expr, MARK_A)
    if mode in ("static", "placeholder"):
        return _static_claim("html-ast", art_a, "response_body", expr,
                             "No variable slot in the rendered markup.")
    if MARK_A not in art_a and value_is_tainted:
        # The whole argument is the attacker's value. Unlike SQL -- where only
        # part of a statement is tainted -- writing a raw tainted value into an
        # HTML response IS the vulnerability, and there is nothing left to
        # interpolate into. `response.getWriter().println(bar)` was answered
        # `inconclusive` for 209 vulnerable XSS cases on the development corpus.
        whole = whole_argument_artifact(expr, MARK_A)
        if whole:
            art_a = whole
    if MARK_A not in art_a:
        return _inconclusive("html-ast", art_a, family="response_body")

    base_tags, base_where = _html_shape(art_a)
    pos = base_where[0] if base_where else "unknown"

    # A <script> or <style> element makes this a JavaScript/CSS question, and the
    # HTML oracle does not understand those grammars. Saying so is `unsupported`;
    # guessing would be an oracle adjudicating a family it does not know.
    if re.search(r"<\s*(script|style)\b", art_a, re.I):
        return Proof("unsupported", "html-ast", art_a, pos, 0,
                     "Interpolation occurs inside a <script>/<style> element: "
                     "this is JavaScript/CSS context, which the HTML oracle does "
                     "not model.", sink_family="response_body")

    hits = []
    for payload, label in HTML_BREAKOUT_PROBES:
        tags, where = _html_shape(art_a.replace(MARK_A, payload))
        if tags > base_tags or where != base_where:
            hits.append((label, tags - base_tags))
    if hits:
        label, d = hits[0]
        return _injectable("html-ast", art_a, pos, max(d, 1),
                           f"Value escapes its {pos} context: probe "
                           f"({label}) changes the parsed document shape. "
                           f"{len(hits)} of {len(HTML_BREAKOUT_PROBES)} breakout "
                           f"probes succeeded.", family="response_body")
    # No probe escaped. That is not proof of encoding -- it is absence of proof.
    return _inconclusive(
        "html-ast", art_a, pos, 0,
        f"No breakout probe in {HTML_PROBE_SET_ID} escaped the {pos} context, "
        "but no output encoder was identified either. Absence of a successful "
        "probe is not evidence of encoding.", family="response_body")


# --------------------------------------------------------------------------- #
# Oracle: shell / argv
# --------------------------------------------------------------------------- #
SHELL_QUOTER = r"shlex\.quote|escapeshellarg|shell_?quote|pipes\.quote|Shellwords\.escape"

#: A shell value escapes by ending its own quoting, not only by adding spaces.
#: The original oracle probed with `a b ; c`, which cannot leave a quoted slot,
#: and then declared every quoted interpolation a single token -- i.e. safe.
SHELL_PROBE_SET_ID = "SHELL_ESCAPE_PROBES/v1"
SHELL_ESCAPE_PROBES = [
    ("a b ; c", "word splitting / command separator"),
    ("a'b", "single-quote termination"),
    ('a"b', "double-quote termination"),
    ("a`b`c", "backquote command substitution"),
    ("a$(b)c", "dollar-paren command substitution"),
    ("a|b", "pipeline"),
    ("a&b", "background / control operator"),
    ("a\nb", "newline command separator"),
]

#: An argv vector separates code from data only if the program being executed is
#: not itself a shell. `["sh", "-c", "ping " + host]` is a vector AND a live
#: command injection; the old oracle cleared it as safe.
#:
#: The test must be positional. Matching a bare `-c` anywhere in the vector
#: misreads `["ping", "-c", "1", host]` as a shell invocation.
_SHELL_NAMES = r"(?:[\w/.]*/)?(?:sh|bash|zsh|ksh|dash|csh|tcsh|fish|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)"
_SHELL_FLAGS = r"(?:-c|/c|-Command|-EncodedCommand)"


def _invokes_a_shell(vector_src: str) -> bool:
    """True when the executed program is a shell (so one element is a command line)."""
    elems = re.findall(r"""['"]([^'"]*)['"]""", vector_src)
    if elems and re.fullmatch(_SHELL_NAMES, elems[0].strip()):
        return True
    # `sh` followed by a shell flag anywhere (covers Command("env","sh","-c",...))
    for a, b in zip(elems, elems[1:]):
        if re.fullmatch(_SHELL_NAMES, a.strip()) and \
                re.fullmatch(_SHELL_FLAGS, b.strip()):
            return True
    return False


def _shell_payload_element(vector_src: str):
    """The element a shell will parse as a command line, if we can locate it."""
    parts = _split_top_level(vector_src.strip().lstrip("[{(").rstrip("]})"), ",")
    parts = [x.strip() for x in parts if x.strip()]
    for i, x in enumerate(parts):
        if re.fullmatch(r"""['"]%s['"]""" % _SHELL_FLAGS, x) and i + 1 < len(parts):
            return parts[i + 1]
    return parts[-1] if parts else None


def _is_pure_literal(src: str) -> bool:
    """True only for a single quoted literal with no interpolation at all."""
    src = src.strip()
    if not re.fullmatch(r"""[fbru]*(['"]).*\1""", src, re.S):
        return False
    return not _has_concatenation(src) and "${" not in src and "{" not in src


def prove_shell(expr: str, value_is_tainted: bool = False) -> Proof:
    inner = _strip_wrapping_parens(_peel_call(expr))
    shell_true = bool(re.search(r"shell\s*=\s*(True|true)", expr))
    vector_form = inner.startswith(("[", "{")) or \
        bool(re.search(r"\bshell\s*=\s*(False|false)", expr))

    if vector_form and not shell_true:
        if _invokes_a_shell(inner):
            # The vector invokes a shell, so the element after the shell flag is
            # a COMMAND LINE, not an argument. A vector gives no code/data
            # separation here regardless of how the element was built: a bare
            # variable passed to `bash -c` is as injectable as a concatenation.
            payload = _shell_payload_element(inner)
            if payload is not None and _is_pure_literal(payload):
                return _protected(
                    "argv-tokens", "value_is_literal_leaf", inner[:160],
                    "shell-command-literal",
                    "The command line handed to the shell is a constant.",
                    probe_set="static/no-interpolation-slot", family="exec")
            return _injectable(
                "argv-tokens", inner[:160], "shell-command-line", 1,
                "The vector invokes a shell (`-c`), so the following element is "
                "parsed as a command line rather than passed as an argument. "
                "Whatever reaches that element is code, not data.", family="exec")
        else:
            return _protected(
                "argv-tokens", "binding_api", inner[:160], "argv-array",
                "Arguments passed as an execve-style vector to a non-shell "
                "program; no shell parses this value.", family="exec")

    art_a, mode = reconstruct(expr, MARK_A)
    if mode == "static":
        return _static_claim("argv-tokens", art_a, "exec", expr,
                             "No variable slot in the command line.")
    if mode == "placeholder":
        return _inconclusive(
            "argv-tokens", art_a, "placeholder", 0,
            "Placeholder syntax has no bind semantics for process execution; "
            "there is no shell equivalent of a prepared statement.", family="exec")
    if MARK_A not in art_a and value_is_tainted:
        whole = whole_argument_artifact(expr, MARK_A)
        if whole:
            art_a = whole
    if MARK_A not in art_a:
        return _inconclusive("argv-tokens", art_a, family="exec")

    if re.search(SHELL_QUOTER, expr):
        if every_operand_matches(expr, SHELL_QUOTER):
            return _protected("argv-tokens", "context_exact_encoding", art_a,
                              "quoted",
                              "Every operand flowing into the command line is "
                              "passed through a shell-quoting function.",
                              family="exec")
        return _inconclusive(
            "argv-tokens", art_a, "quoted", 0,
            "A shell-quoting function appears in this expression but does not "
            "cover every operand; PRISM cannot prove the tainted value is the "
            "quoted one.", family="exec")

    try:
        n_a = len(shlex.split(art_a))
    except ValueError:
        return _injectable("argv-tokens", art_a, "unbalanced", 99,
                           "The reconstructed command line is not lexable.",
                           family="exec")
    hits = []
    for payload, label in SHELL_ESCAPE_PROBES:
        probe_doc = art_a.replace(MARK_A, payload)
        try:
            n_b = len(shlex.split(probe_doc))
        except ValueError:
            hits.append((label, 99))
            continue
        if n_b != n_a:
            hits.append((label, n_b - n_a))
    if hits:
        label, d = hits[0]
        return _injectable("argv-tokens", art_a, "argv", max(abs(d), 1),
                           f"Value is parsed by the shell rather than passed as one "
                           f"argument: probe ({label}) changes the token vector. "
                           f"{len(hits)} of {len(SHELL_ESCAPE_PROBES)} escape probes "
                           f"succeeded.", family="exec")
    # No probe escaped. Not a proof of quoting.
    return _inconclusive(
        "argv-tokens", art_a, "single-token", 0,
        f"No probe in {SHELL_PROBE_SET_ID} split the value out of its argv slot, "
        "but no quoting function was identified either. Absence of a successful "
        "probe is not evidence of quoting.", family="exec")


# --------------------------------------------------------------------------- #
# Oracle: filesystem path containment
# --------------------------------------------------------------------------- #
PATH_CANONICALISER = r"realpath|abspath|normalize|filepath\.Clean|canonical|resolve\(\)"
PATH_CONTAINMENT_CHECK = r"startswith|startsWith|HasPrefix|commonpath|commonprefix"

#: Traversal is not the only escape: an absolute value replaces the root
#: entirely under os.path.join/filepath.Join semantics, and a NUL truncates the
#: path in some runtimes. The original oracle probed only `../../etc/x` and then
#: declared everything else contained -- i.e. safe.
PATH_PROBE_SET_ID = "PATH_ESCAPE_PROBES/v1"
PATH_ESCAPE_PROBES = [
    (os.path.join("..", "..", "etc", "x"), "relative traversal"),
    ("/etc/passwd", "absolute path replaces the root"),
    ("..%2f..%2fetc%2fx", "url-encoded traversal"),
    ("....//....//etc//x", "doubled-dot traversal"),
    ("x\x00.png", "NUL truncation"),
]


def whole_argument_artifact(expr: str, marker: str) -> Optional[str]:
    """Artifact for a sink whose tainted value is a WHOLE argument.

    `new java.io.File(param)` has no interpolation to mark: the entire path is
    the attacker's value, which is more dangerous than a fragment, not less.
    Reconstruction returned no marker slot and the oracle answered
    `inconclusive` for all 194 vulnerable path-traversal cases on the
    development corpus -- an unadjudicated finding can never reach the blocking
    tier, however certain it is.

    Only used where the caller knows the value is tainted, which is the case for
    every finding: a finding exists because a flow reached this sink.
    """
    args = _args_text_of(expr)
    if not args:
        return None
    parts = _split_top_level(args, ",")
    for part in parts:
        p = part.strip()
        if not p or re.match(r"""^[fbru]*["'`]""", p):
            continue        # a literal is not the tainted value
        if re.fullmatch(r"[A-Za-z_$][\w$.]*", p):
            # A bare identifier: the whole value is the attacker's.
            return args.replace(p, marker, 1)
    return None


def _args_text_of(expr: str) -> str:
    """Argument text of the OUTERMOST call in a chain.

    Taking the first `(` returns the arguments of `getWriter()` in
    `response.getWriter().println(bar)` -- an empty list -- so the actual
    argument was never seen. The call whose arguments matter is the last one.
    """
    best = ""
    depth, start = 0, -1
    for i, ch in enumerate(expr):
        if ch == "(":
            if depth == 0:
                start = i + 1
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0 and start >= 0:
                cand = expr[start:i].strip()
                if len(cand) > len(best):
                    best = cand
                start = -1
    while best.startswith("(") and best.endswith(")"):
        inner = best[1:-1].strip()
        if inner.count("(") != inner.count(")"):
            break
        best = inner
    return best


def prove_path(expr: str, root: Optional[str] = None,
               value_is_tainted: bool = False) -> Proof:
    art_a, mode = reconstruct(expr, MARK_A)
    if MARK_A not in art_a and value_is_tainted:
        whole = whole_argument_artifact(expr, MARK_A)
        if whole:
            art_a, mode = whole, "whole-argument"
    if mode == "static":
        return _static_claim("path-containment", art_a, "fs_path", expr,
                             "No variable slot in the path.")
    if MARK_A not in art_a:
        return _inconclusive("path-containment", art_a, family="fs_path")

    # Canonicalise-then-contain is the correct defence, but the previous check
    # matched both names ANYWHERE in the expression. It cleared code that
    # canonicalised a different variable, and code that canonicalised without
    # ever comparing the result. Requiring the canonicaliser to cover the
    # tainted operand makes the claim checkable; the containment comparison
    # itself is a control-flow property this oracle cannot see, so the strongest
    # honest verdict is inconclusive.
    has_canon = bool(re.search(PATH_CANONICALISER, expr))
    has_check = bool(re.search(PATH_CONTAINMENT_CHECK, expr))
    if has_canon and has_check:
        if every_operand_matches(expr, PATH_CANONICALISER):
            return _protected(
                "path-containment", "context_exact_encoding", art_a,
                "canonicalised+contained",
                "Every operand flowing into the path is canonicalised and the "
                "expression performs a containment comparison.", family="fs_path")
        return _inconclusive(
            "path-containment", art_a, "canonicalised+contained", 0,
            "A canonicaliser and a containment check appear in this expression, "
            "but the canonicaliser does not cover every operand reaching the "
            "path; PRISM cannot prove the tainted value is the canonicalised one.",
            family="fs_path")

    root = root or (os.path.dirname(art_a.split(MARK_A)[0]) or "/srv/app/data")
    nroot = os.path.normpath(root)
    hits = []
    for payload, label in PATH_ESCAPE_PROBES:
        probe = art_a.replace(MARK_A, payload)
        if "\x00" in probe:
            hits.append((label, probe.split("\x00")[0]))
            continue
        resolved = os.path.normpath(
            probe if os.path.isabs(probe) else os.path.join(nroot, probe))
        if not resolved.startswith(nroot + os.sep):
            hits.append((label, resolved))
    if hits:
        label, resolved = hits[0]
        return _injectable("path-containment", art_a, "escapes-root", len(hits),
                           f"Value resolves outside the intended root {nroot!r}: "
                           f"probe ({label}) reaches {resolved!r}. {len(hits)} of "
                           f"{len(PATH_ESCAPE_PROBES)} escape probes succeeded.",
                           family="fs_path")
    return _inconclusive(
        "path-containment", art_a, "contained", 0,
        f"No probe in {PATH_PROBE_SET_ID} escaped root {nroot!r}, but no "
        "canonicalisation-and-containment defence was identified either. "
        "Absence of a successful probe is not evidence of containment.",
        family="fs_path")


# --------------------------------------------------------------------------- #
# Oracle: LDAP search filters (RFC 4515)
#
# Previously declared unsupported, which was the right answer while no oracle
# existed -- an oracle must never adjudicate a family it does not understand.
# But `unsupported` means the finding can never be promoted to blocking however
# certain it is, so the category sat at 0% on the gating tier. A filter has a
# small, well-defined grammar; the structural differential that works for SQL
# works here too.
# --------------------------------------------------------------------------- #
LDAP_PROBE_SET_ID = "LDAP_ESCAPE_PROBES/v1"
LDAP_ESCAPE_PROBES = [
    ("ZQXAA1)(uid=*", "close the current component and open another"),
    ("ZQXAA1*", "wildcard match-all"),
    ("ZQXAA1)(|(uid=*", "inject an OR branch"),
    ("ZQXAA1\\", "trailing escape character"),
]

#: RFC 4515 requires these to be escaped inside an assertion value.
_LDAP_META = set("()*\\\x00")


def _ldap_shape(f: str):
    """(balanced, group count, filter-operator count) for a filter string."""
    depth, groups, ops, bad = 0, 0, 0, False
    for ch in f:
        if ch == "(":
            depth += 1
            groups += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                bad = True
        elif ch in "&|!" and depth > 0:
            ops += 1
    return (not bad and depth == 0), groups, ops


def prove_ldap(expr: str, value_is_tainted: bool = False) -> Proof:
    art_a, mode = reconstruct(expr, MARK_A)
    if MARK_A not in art_a and value_is_tainted:
        whole = whole_argument_artifact(expr, MARK_A)
        if whole:
            art_a, mode = whole, "whole-argument"
    if mode == "static":
        return _static_claim("ldap-filter", art_a, "ldap", expr,
                             "No variable slot in the filter.")
    if MARK_A not in art_a:
        return _inconclusive("ldap-filter", art_a, family="ldap")
    if re.search(r"escapeLDAP|encodeForLDAP|escapeDN|ldap_escape|"
                 r"Encode\.forLDAP|filterEncode", expr):
        if every_operand_matches(expr, r"escapeLDAP|encodeForLDAP|escapeDN|"
                                       r"ldap_escape|Encode\.forLDAP|filterEncode"):
            return _protected("ldap-filter", "context_exact_encoding", art_a,
                              "escaped",
                              "Every operand reaching the filter is passed "
                              "through an RFC 4515 escaper.", family="ldap")
        return _inconclusive(
            "ldap-filter", art_a, "escaped", 0,
            "An LDAP escaper appears but does not cover every operand reaching "
            "the filter.", family="ldap")

    base = _ldap_shape(art_a.replace(MARK_A, "x"))
    hits = []
    for payload, label in LDAP_ESCAPE_PROBES:
        if _ldap_shape(art_a.replace(MARK_A, payload)) != base:
            hits.append(label)
    if hits:
        return _injectable(
            "ldap-filter", art_a, "assertion-value", len(hits),
            f"Value can change the filter's structure: probe ({hits[0]}) "
            f"alters the parsed shape. {len(hits)} of "
            f"{len(LDAP_ESCAPE_PROBES)} probes succeeded.", family="ldap")
    return _inconclusive(
        "ldap-filter", art_a, "assertion-value", 0,
        f"No probe in {LDAP_PROBE_SET_ID} changed the filter shape, but no RFC "
        f"4515 escaper was identified either. Absence of a successful probe is "
        f"not evidence of escaping.", family="ldap")


# --------------------------------------------------------------------------- #
# Oracle: XPath expressions
# --------------------------------------------------------------------------- #
XPATH_PROBE_SET_ID = "XPATH_ESCAPE_PROBES/v1"
XPATH_ESCAPE_PROBES = [
    ("ZQXAA1' or '1'='1", "close a single-quoted literal and add a predicate"),
    ('ZQXAA1" or "1"="1', "close a double-quoted literal"),
    ("ZQXAA1']|//*['1'='1", "close the predicate and union another node set"),
    ("ZQXAA1 or true()", "inject a boolean function"),
]


def _xpath_shape(x: str):
    """(single-quote parity, double-quote parity, predicate count, step count)."""
    return (x.count("'") % 2, x.count('"') % 2, x.count("["), x.count("/"))


def prove_xpath(expr: str, value_is_tainted: bool = False) -> Proof:
    art_a, mode = reconstruct(expr, MARK_A)
    if MARK_A not in art_a and value_is_tainted:
        whole = whole_argument_artifact(expr, MARK_A)
        if whole:
            art_a, mode = whole, "whole-argument"
    if mode == "static":
        return _static_claim("xpath-ast", art_a, "xpath", expr,
                             "No variable slot in the expression.")
    if MARK_A not in art_a:
        return _inconclusive("xpath-ast", art_a, family="xpath")
    if re.search(r"encodeForXPath|escapeXPath|XPathVariable|setXPathVariable|"
                 r"XPathVariableResolver", expr):
        return _protected("xpath-ast", "binding_api", art_a, "bound-variable",
                          "The value is bound through the XPath variable API "
                          "rather than concatenated into the expression.",
                          family="xpath")

    base = _xpath_shape(art_a.replace(MARK_A, "x"))
    hits = []
    for payload, label in XPATH_ESCAPE_PROBES:
        if _xpath_shape(art_a.replace(MARK_A, payload)) != base:
            hits.append(label)
    if hits:
        return _injectable(
            "xpath-ast", art_a, "literal", len(hits),
            f"Value can leave its slot: probe ({hits[0]}) changes the "
            f"expression's shape. {len(hits)} of {len(XPATH_ESCAPE_PROBES)} "
            f"probes succeeded.", family="xpath")
    return _inconclusive(
        "xpath-ast", art_a, "literal", 0,
        f"No probe in {XPATH_PROBE_SET_ID} changed the expression shape, and no "
        f"variable binding was identified. Absence of a successful probe is not "
        f"evidence of safety.", family="xpath")


#: Sink family -> oracle. `template` is deliberately ABSENT: template-engine
#: grammars are not HTML grammar, and routing them to the HTML oracle was an
#: oracle adjudicating a family it does not understand.
ORACLES = {
    "sql": prove_sql, "nosql": prove_sql,
    "response_body": prove_html,
    "exec": prove_shell,
    "fs_path": prove_path, "file_write": prove_path,
    "ldap": prove_ldap, "xpath": prove_xpath,
}

#: Vulnerability class -> sink family. Classes absent from this map get an
#: explicit `unsupported` proof, not silence.
#: Vulnerability class -> sink family. A class absent from this map can never be
#: adjudicated and therefore can never reach the blocking tier, however certain
#: the finding is. Four classes were missing, accounting for 1,207 of 3,608
#: taint findings (33.5%) on the development corpus: header injection (770),
#: SSRF (329), log injection (74) and session writes (34).
CLASS_SINK_FAMILY = {
    6: "response_header", 13: "http_out", 36: "log", 28: "session_write",
    1: "sql", 2: "exec", 4: "template", 8: "response_body",
    17: "fs_path", 47: "deserialize", 3: "ldap", 5: "deserialize",
}


#: Response contexts in which the HTML oracle is not asking a meaningful
#: question. Reported as `unsupported` -- a coverage statement -- rather than as
#: protection: the value really does reach the response, it just does not reach
#: an HTML parser.
_NON_HTML_CONTEXTS = {
    "json": "the response body is serialised JSON, not markup. No default "
            "converter writes this object as text/html, and an "
            "`Accept: text/html` request yields 406, so there is no HTML "
            "parser for a value to break out of.",
    "file": "the response body is a byte stream or download, not a document.",
    "header": "the value lands in a header, not a body.",
    "redirect": "the value lands in a redirect target, not a body.",
}


def prove_finding(f: Finding, sink_expr: str, response_context: str = "") -> Proof:
    """Adjudicate one finding. Never returns None.

    Returning None made "no oracle for this class" indistinguishable from "not
    attempted", and both vanished into a `skipped` counter. Every call now
    yields a structured verdict, and an unhandled family yields `unsupported`,
    which is a coverage statement rather than a safety statement.
    """
    family = CLASS_SINK_FAMILY.get(f.class_id)
    if not family:
        return Proof("unsupported", "none", sink_family=f"class:{f.class_id}",
                     notes=f"No sink family is mapped for class {f.class_id}; "
                           f"PRISM will not adjudicate it.")
    fn = ORACLES.get(family)
    if not fn:
        return _unsupported(family)

    # An injection oracle is only meaningful against a context. PRISM ran the
    # HTML breakout oracle against `ResponseEntity.body(result)` on an
    # @RestController and reported "structurally_injectable, 6 of 6 breakout
    # probes succeeded" -- proof of nothing, because nothing parses that body as
    # HTML. On the diagnostic corpus this accounted for 24 of 35 BLOCKING
    # findings once entrypoint resolution improved.
    if family == "response_body":
        why = _NON_HTML_CONTEXTS.get(response_context)
        if why:
            return Proof("unsupported", "html-ast", sink_family="response_body",
                         notes=f"HTML oracle not applicable: {why} The flow is "
                               f"real and remains reportable; it is the "
                               f"vulnerability CLASS that is not established.")
        if response_context in ("", "unknown"):
            return Proof("inconclusive", "html-ast", sink_family="response_body",
                         notes="Response context could not be established, so "
                               "the HTML oracle was not run. Unknown is not "
                               "safe and not HTML: the finding stays "
                               "investigative rather than being promoted or "
                               "dropped.")
    try:
        # A finding exists because a flow reached this sink, so the value IS
        # tainted. Oracles that can use that fact are told.
        import inspect as _inspect
        if "value_is_tainted" in _inspect.signature(fn).parameters:
            return fn(sink_expr, value_is_tainted=True)
        return fn(sink_expr)
    except Exception as e:
        _D.caught("prove", "oracle_raised", e, severity="error",
                  impact="adjudication_unavailable", affects=[family],
                  remediation="An oracle raised on a real expression. This is a "
                              "PRISM bug; the finding stays inconclusive.")
        return _inconclusive(
            "oracle", notes=f"oracle raised {type(e).__name__}: {e}",
            family=family)


#: Classes whose claim is specifically about markup injection. Only these are
#: restated when the response context turns out not to be markup.
_MARKUP_CLASSES = frozenset({8})

#: Where a restated finding goes. Kept out of the frozen HOLDOUT-2 family map on
#: purpose: PRISM is no longer claiming XSS at this location, so an XSS
#: assertion must not score it either way -- neither as a hit nor as a false
#: positive. It is reported and left unscored, which is what "we make no claim
#: of this family here" has to mean if it means anything.
_CONTEXT_CLASS = 86


def _reclassify_to_context(f: Finding, ctx: str) -> None:
    """Restate a markup-injection claim as the claim the context supports."""
    from .taxonomy import BY_ID
    was = f.class_id
    f.class_id = _CONTEXT_CLASS
    f.class_name = BY_ID[_CONTEXT_CLASS].name
    f.owasp = BY_ID[_CONTEXT_CLASS].owasp
    f.severity = "low"
    f.title = (f"Untrusted data reaches a {ctx} response body "
               f"(not markup): {f.title.split('sink ', 1)[-1]}"
               if "sink " in f.title else
               f"Untrusted data reaches a {ctx} response body (not markup)")
    f.detail = (
        (f.detail + "\n\n") if f.detail else "") + (
        f"Reclassified from class {was} (XSS). The response context is "
        f"{ctx!r}, so no HTML parser reads this value and a markup-injection "
        f"claim is not the right one. The FLOW is unchanged and still "
        f"reported: untrusted data does reach the response body.")
    # Recorded in `proof`, not in `detail` or `disposition_reasons`: both of
    # those are regenerated downstream, so a note written here would be silently
    # discarded -- which is exactly the class of silent loss this change exists
    # to stop. `proof` survives to the report and the JSON.
    if isinstance(f.proof, dict):
        f.proof["reclassified_from"] = was
        f.proof["reclassified_to"] = _CONTEXT_CLASS
        f.proof["reclassification_basis"] = (
            f"response context {ctx!r} is not markup, so a markup-injection "
            f"claim is not the claim the evidence supports")
    f.confidence = min(f.confidence, 0.5)


def adjudicate(findings: Sequence[Finding], spg) -> Dict[str, int]:
    """Promote or demote findings using Tier A oracles. Returns a verdict tally."""
    tally = {"structurally_injectable": 0, "structurally_protected": 0,
             "inconclusive": 0, "unsupported": 0, "skipped": 0}
    for f in findings:
        snk_expr = ""
        if f.flow:
            fl = next((x for x in spg.flows if x.id == f.flow), None)
            if fl:
                s = spg.sinks.get(fl.sink_id)
                snk_expr = s.expr if s else ""
        if not snk_expr:
            tally["skipped"] += 1
            continue
        ctx = ""
        if f.flow:
            fl2 = next((x for x in spg.flows if x.id == f.flow), None)
            if fl2:
                s2 = spg.sinks.get(fl2.sink_id)
                ctx = getattr(s2, "response_context", "") if s2 else ""
        p = prove_finding(f, snk_expr, response_context=ctx)
        f.proof = p.dict()
        tally[p.verdict] = tally.get(p.verdict, 0) + 1

        # A vulnerability class is a claim about a consequence, and the
        # consequence follows the CONTEXT the value lands in. When the context
        # establishes that nothing parses this body as markup, "XSS" is the
        # wrong claim -- not merely an unproven one. PRISM was already computing
        # this and then discarding it: 93 of 98 class-8 findings on the
        # diagnostic corpus carried the note "the response body is serialised
        # JSON" while still being titled XSS.
        #
        # The flow is real, so the finding is NOT dropped: demotion never
        # deletes. It is restated as the claim the evidence supports.
        if (p.verdict == "unsupported" and p.sink_family == "response_body"
                and ctx in _NON_HTML_CONTEXTS and f.class_id in _MARKUP_CLASSES):
            _reclassify_to_context(f, ctx)
        if p.verdict == "structurally_injectable":
            f.evidence_tier = "structural-proof"
            f.confidence = min(0.97, f.confidence + 0.3)
        elif p.verdict in V.SUPPRESSING_VERDICTS:
            # Only a protection claim carrying an enumerated strong-evidence
            # basis may retire a finding. Nothing else can reach this branch:
            # Proof.__post_init__ refuses to construct the verdict without one.
            assert p.basis in V.PROTECTION_BASES, p
            f.suppressed = True
            f.suppression_reason = (
                f"Tier A oracle ({p.oracle}), basis={p.basis}: {p.notes}")
            f.confidence = max(0.05, f.confidence - 0.4)
        # inconclusive / unsupported deliberately change nothing: they are not
        # safety statements and must not retire a finding.
    return tally


# --------------------------------------------------------------------------- #
# Tier B: harness emission for the caller's sandbox
# --------------------------------------------------------------------------- #
PY_HARNESS = '''"""PRISM Tier B harness -- generated, runs in an isolated sandbox.

No database, no Redis, no network. The shim below implements only the {n} methods
this codebase actually calls on the dependency, derived from the PRISM IR.

Run:  python {name}
Exit: 0 = not injectable, 1 = injectable, 2 = inconclusive
"""
import sys, importlib

MARK_A = "{mark_a}"
MARK_B = "{mark_b}"
CAPTURED = []


class Recorder:
    """Interface shim. Records the artifact at the boundary instead of dispatching."""
    def __init__(self, name="dep"):
        self._name = name

    def __getattr__(self, item):
        def _call(*args, **kwargs):
            CAPTURED.append({{"method": item, "args": [str(a)[:2000] for a in args],
                             "kwargs": {{k: str(v)[:500] for k, v in kwargs.items()}}}})
            return Recorder(f"{{self._name}}.{{item}}")
        return _call

    def __iter__(self):
        return iter(())

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def install_shims(module_names):
    for m in module_names:
        sys.modules[m] = Recorder(m)


# Modules that must be shimmed whether or not the IR listed them. Without this
# the harness *executes* what it was meant to observe: driving a shell sink with
# a marker really did run a binary on the host during testing. Capturing at the
# boundary is the entire point, so the boundary is closed unconditionally.
# Top-level modules only: inserting a dotted name into sys.modules leaves the
# parent package without the attribute and breaks unrelated imports.
ALWAYS_SHIM = ["subprocess", "smtplib", "ftplib", "telnetlib"]


def install_baseline_shims():
    install_shims(ALWAYS_SHIM)
    try:
        import os as _os
        _os.system = lambda *a, **k: CAPTURED.append(
            {{"method": "os.system", "args": [str(x)[:2000] for x in a], "kwargs": {{}}}}) or 0
        _os.popen = lambda *a, **k: CAPTURED.append(
            {{"method": "os.popen", "args": [str(x)[:2000] for x in a], "kwargs": {{}}}}) or Recorder("popen")
        for _n in ("execv", "execve", "execl", "spawnv", "posix_spawn"):
            if hasattr(_os, _n):
                setattr(_os, _n, (lambda nm: (lambda *a, **k: CAPTURED.append(
                    {{"method": f"os.{{nm}}", "args": [str(x)[:2000] for x in a],
                     "kwargs": {{}}}})))(_n))
    except Exception:
        pass


class _MissingGlobals(dict):
    """Supplies a Recorder for any name the module never defined.

    Handlers routinely reference a connection or client created elsewhere at
    process start. Those names are absent under test, and a NameError would end
    the run before the marker ever reaches the sink.
    """
    def __missing__(self, key):
        if key.startswith("__"):
            raise KeyError(key)
        r = Recorder(key)
        self[key] = r
        return r


# ---- generated: methods observed in the IR for this flow
OBSERVED_METHODS = {methods}
TARGET_MODULE = "{module}"
TARGET_FUNC = "{func}"
SINK_KIND = "{sink_kind}"
SHIM_MODULES = {shims}
# Absolute path of the scanned repository. The harness is written to its own
# output directory, so without this the target package is simply not importable
# and every run degrades to "inconclusive" -- looking like a analysis limitation
# when it is really just a missing path entry.
REPO_ROOT = r"{repo_root}"
PRISM_ROOT = r"{prism_root}"

for _p in (REPO_ROOT, PRISM_ROOT):
    if _p and _p not in sys.path:
        sys.path.insert(0, _p)


class RequestShim:
    """Stands in for a framework request object.

    A web handler usually takes no arguments -- the untrusted value arrives
    through a framework global (`request.args.get(...)`), not a parameter. Driving
    such a handler therefore means controlling that global rather than passing an
    argument, so every accessor here yields the marker whatever key is asked for.
    """
    def __init__(self, marker):
        self._m = marker

    def get(self, *a, **k):
        return self._m

    def __getattr__(self, item):
        if item.startswith("_"):
            raise AttributeError(item)
        return self

    def __getitem__(self, k):
        return self._m

    def __str__(self):
        return self._m

    def __iter__(self):
        return iter(())


def run(marker):
    CAPTURED.clear()
    install_baseline_shims()
    install_shims(SHIM_MODULES)
    mod = importlib.import_module(TARGET_MODULE)
    fn = getattr(mod, TARGET_FUNC)
    shim = RequestShim(marker)
    # Replace any framework request handle the module imported by name.
    for handle in ("request", "req", "ctx", "flask"):
        if hasattr(mod, handle):
            try:
                setattr(mod, handle, shim)
            except Exception:
                pass
    # Backfill globals the module references but never defines under test.
    try:
        g = fn.__globals__
        for _ in range(12):
            try:
                _drive(fn, marker)
                break
            except NameError as e:
                nm = str(e).split("'")[1] if "'" in str(e) else None
                if not nm:
                    raise
                g[nm] = Recorder(nm)
    except NameError:
        pass
    return list(CAPTURED)


def _drive(fn, marker):
    try:
        fn(marker)
    except TypeError:
        try:
            fn(**{{"{param}": marker}})
        except TypeError:
            fn()


if __name__ == "__main__":
    try:
        a, b = run(MARK_A), run(MARK_B)
    except Exception as e:
        print(f"inconclusive: harness could not drive the target ({{type(e).__name__}}: {{e}})")
        sys.exit(2)
    # Tier B adjudication differs from Tier A: we hold the *runtime artifacts*,
    # not the source expression, so the two captures are diffed against each other
    # directly. Passing a fully-built string back through the source-level oracle
    # reports "no variable slot" and yields a false safe -- the marker is already
    # baked in by then.
    def _find(caps, mark):
        for c in caps:
            for arg in c["args"]:
                if mark in arg:
                    return arg
        return None

    art_a = _find(a, MARK_A)
    if art_a is None:
        print("inconclusive: marker never reached the sink boundary")
        sys.exit(2)

    # Only the SQL family can be adjudicated by a SQL parser. Handing a shell
    # command line to sqlglot yields "parses fine, nothing changed" and therefore
    # a false safe -- the one verdict this system must never emit by accident.
    if SINK_KIND not in ("sql", "nosql"):
        print(f"inconclusive: captured the artifact but no Tier B oracle for "
              f"sink kind {{SINK_KIND!r}}; adjudicate with the Tier A "
              f"{{SINK_KIND}} oracle")
        print("artifact:", art_a[:300])
        sys.exit(2)

    try:
        import sqlglot
    except ImportError:
        print("inconclusive: sqlglot unavailable for structural diff")
        sys.exit(2)

    def _nodes(sql):
        try:
            return sum(1 for _ in sqlglot.parse_one(sql).walk())
        except Exception:
            return -1

    base = _nodes(art_a)
    verdict, why = "safe", "marker stays a bound leaf under every escape probe"
    for probe in ("ZQXAA1'ZQXAB2", 'ZQXAA1"ZQXAB2', "ZQXAA1--ZQXAB2"):
        cand = art_a.replace(MARK_A, probe)
        n = _nodes(cand)
        if n != base:
            verdict = "injectable"
            why = (f"probe {{probe!r}} changes the parse of the artifact actually "
                   f"constructed at the sink ({{base}} -> {{n}} nodes)")
            break

    print(verdict, "|", why)
    print("artifact:", art_a[:300])
    sys.exit(1 if verdict == "injectable" else 0)
'''


@dataclass
class HarnessOutcome:
    """Structured harness status. `None` is never a valid answer.

    generated / executed / proven_vulnerable / not_reproduced / inconclusive /
    unsupported / failed. "not_reproduced" and "inconclusive" do NOT mean safe.
    """
    status: str
    path: Optional[str]
    finding_id: str
    reason: str = ""
    language: str = ""

    @property
    def is_safe_claim(self) -> bool:
        return False        # no harness status ever asserts safety

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


def _sink_kind_for(finding: Finding, spg) -> str:
    if finding.flow:
        fl = next((x for x in spg.flows if x.id == finding.flow), None)
        if fl:
            return fl.sink_kind or ""
    return ""


def emit_harness(out_dir: str, finding: Finding, spg, facts,
                 repo_root: str = "") -> Optional[str]:
    """Write a runnable Tier B harness for one finding. The developer can run it;
    that is what turns 'the scanner thinks' into 'run this'."""
    if not finding.trace:
        return HarnessOutcome("unsupported", None, finding.id,
                              reason="no call trace recorded for this finding")
    fact = next((f for f in facts if f.file == finding.loc.file), None)
    if fact is None:
        return HarnessOutcome("unsupported", None, finding.id,
                              reason="no extracted facts for this file")
    if fact.language != "python":
        # Non-Python stacks go through the multi-language generator, which
        # produces a HarnessPackage for the protocol rather than a runnable
        # file: PRISM does not run these, CRUCIBLE does.
        sym0 = next((s for s in fact.symbols if s.qualified == finding.loc.func),
                    None)
        oc = _HG.generate(
            finding.id, fact.language,
            module=os.path.splitext(finding.loc.file)[0].replace(os.sep, "."),
            func=(sym0.name if sym0 else ""),
            target_class=(sym0.qualified.split(":")[-1].rsplit(".", 1)[0]
                          if sym0 and "." in sym0.qualified.split(":")[-1] else ""),
            imports=fact.imports, calls=(sym0.calls if sym0 else []),
            expected_captures=[_sink_kind_for(finding, spg) or "external_call"])
        if oc.package is not None and out_dir:
            base = os.path.join(out_dir, f"harness_{finding.id[:10]}_"
                                         f"{oc.language}")
            for rel, content in list(oc.package.files.items()) + \
                    list(oc.package.build_files.items()):
                dest = os.path.join(base, rel)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "w") as fh:
                    fh.write(content)
            oc.path = base
        return HarnessOutcome(
            oc.status, oc.path, finding.id, reason=oc.reason,
            language=oc.language)
    sym = next((s for s in fact.symbols if s.qualified == finding.loc.func), None)
    if sym is None:
        # Returning None here made "no enclosing symbol" indistinguishable from
        # "nothing to test", and both vanished from the tally.
        return HarnessOutcome("unsupported", None, finding.id,
                              reason="no enclosing symbol recorded for this "
                                     "finding, so there is nothing to drive",
                              language=fact.language)
    module = os.path.splitext(finding.loc.file)[0].replace(os.sep, ".").strip(".")
    shims = sorted({i.split(".")[0] for i in fact.imports
                    if i.split(".")[0] in {"psycopg2", "pymysql", "sqlite3", "redis",
                                           "boto3", "requests", "pymongo", "sqlalchemy",
                                           "kafka", "elasticsearch"}})
    methods = sorted({c.split(".")[-1] for c in sym.calls})[:40]
    os.makedirs(out_dir, exist_ok=True)
    name = f"harness_{finding.id[:10]}.py"
    path = os.path.join(out_dir, name)
    with open(path, "w") as fh:
        fh.write(PY_HARNESS.format(
            n=len(methods), name=name, mark_a=MARK_A, mark_b=MARK_B,
            methods=json.dumps(methods), module=module, func=sym.name,
            shims=json.dumps(shims or ["_none_"]),
            repo_root=os.path.abspath(repo_root or "."),
            sink_kind=_sink_kind_for(finding, spg),
            prism_root=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            param=(sym.params[0].split(":")[0].strip() if sym.params else "value")))
    return HarnessOutcome('generated', path, finding.id,
                          reason='harness written; run it to obtain a verdict',
                          language='python')


# --------------------------------------------------------------------------- #
# SCA with reachability filtering (class 43)
# --------------------------------------------------------------------------- #
SEED_ADVISORIES: List[Dict[str, Any]] = [
    {"eco": "maven", "name": "org.apache.logging.log4j:log4j-core",
     "lt": "2.17.1", "id": "CVE-2021-44228", "sev": "critical",
     "symbol": "org.apache.logging.log4j", "title": "Log4Shell JNDI lookup RCE"},
    {"eco": "maven", "name": "com.fasterxml.jackson.core:jackson-databind",
     "lt": "2.13.4.1", "id": "CVE-2022-42003", "sev": "high",
     "symbol": "ObjectMapper", "title": "Deep wrapper array deserialization DoS"},
    {"eco": "maven", "name": "org.springframework:spring-beans", "lt": "5.3.18",
     "id": "CVE-2022-22965", "sev": "critical", "symbol": "DataBinder",
     "title": "Spring4Shell class-loader data binding RCE"},
    {"eco": "pypi", "name": "pyyaml", "lt": "5.4", "id": "CVE-2020-14343",
     "sev": "critical", "symbol": "yaml.load", "title": "Arbitrary code execution via full_load"},
    {"eco": "pypi", "name": "requests", "lt": "2.31.0", "id": "CVE-2023-32681",
     "sev": "medium", "symbol": "requests", "title": "Proxy-Authorization leak on redirect"},
    {"eco": "pypi", "name": "jinja2", "lt": "3.1.3", "id": "CVE-2024-22195",
     "sev": "medium", "symbol": "jinja2", "title": "xmlattr filter XSS"},
    {"eco": "pypi", "name": "cryptography", "lt": "42.0.4", "id": "CVE-2024-26130",
     "sev": "high", "symbol": "cryptography", "title": "NULL deref in PKCS#12"},
    {"eco": "npm", "name": "lodash", "lt": "4.17.21", "id": "CVE-2021-23337",
     "sev": "high", "symbol": "template", "title": "Command injection via template"},
    {"eco": "npm", "name": "axios", "lt": "1.6.0", "id": "CVE-2023-45857",
     "sev": "medium", "symbol": "axios", "title": "XSRF token leaked to third party"},
    {"eco": "npm", "name": "express", "lt": "4.19.2", "id": "CVE-2024-29041",
     "sev": "medium", "symbol": "res.redirect", "title": "Open redirect via malformed URL"},
    {"eco": "go", "name": "golang.org/x/net", "lt": "0.17.0", "id": "CVE-2023-44487",
     "sev": "high", "symbol": "http2", "title": "HTTP/2 rapid reset DoS"},
]


def _vlt(v: str, bound: str) -> bool:
    def norm(s):
        return [int(x) for x in re.findall(r"\d+", s or "")][:4] or [0]
    a, b = norm(v), norm(bound)
    a += [0] * (len(b) - len(a))
    b += [0] * (len(a) - len(b))
    return a < b


def load_advisories(path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Pluggable advisory source. Point PRISM_ADVISORIES at an offline OSV export
    to run fully air-gapped; the seed set below is only a demo fallback."""
    p = path or os.environ.get("PRISM_ADVISORIES")
    if p and os.path.exists(p):
        try:
            with open(p) as fh:
                data = json.load(fh)
            return data if isinstance(data, list) else data.get("advisories", [])
        except Exception as e:
            # Silently falling back to the demo seed set made an air-gapped
            # deployment look like it had advisory coverage it did not have.
            _D.caught("prove", "advisory_feed_unreadable", e, path=str(p),
                      severity="error", impact="family_unavailable",
                      affects=["known_vulnerable_dependency"],
                      remediation="PRISM_ADVISORIES points at a file it could not "
                                  "read, so the built-in DEMO seed set is in use. "
                                  "Dependency advisory coverage is not real.")
    return SEED_ADVISORIES


def sca_findings(ctx) -> List[Finding]:
    from .queries import mk
    adv = load_advisories()
    out: List[Finding] = []
    imported = set()
    for f in ctx.facts:
        imported |= {i.lower() for i in f.imports}
        for s in f.symbols:
            imported |= {c.lower() for c in s.calls}
    blob = " ".join(imported)

    seen = set()
    for d in ctx.deps:
        for a in adv:
            if a["eco"] != d.ecosystem:
                continue
            if d.name.lower() != a["name"].lower():
                continue
            if d.version and not _vlt(d.version, a["lt"]):
                continue
            key = (d.name, a["id"])
            if key in seen:
                continue
            seen.add(key)
            sym = a.get("symbol", "").lower()
            reachable = bool(sym) and (sym in blob or sym.split(".")[-1] in blob)
            conf = 0.9 if reachable else 0.35
            sev = a.get("sev", "high") if reachable else "low"
            out.append(mk(43, f"{a['id']} in {d.name} {d.version or '?'} — {a['title']}",
                          Loc(d.file, 0), conf=conf, sev=sev,
                          tier="structural-proof" if reachable else "static-inference",
                          detail=("vulnerable symbol is reachable from application code"
                                  if reachable else
                                  "vulnerable symbol NOT referenced anywhere in the call graph — "
                                  "deprioritised, not dropped"),
                          remediation=f"Upgrade {d.name} to >= {a['lt']}."))
    return out
