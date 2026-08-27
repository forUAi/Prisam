"""Call-site identity.

A call site is not a string to be stripped down to a name. It is a program
entity with structure, and PRISM's graph correctness depends on reading that
structure exactly:

    (new AccountDao()).findByUser(id)
      method       findByUser
      receiver     new AccountDao()
      named class  AccountDao          <- the ONLY correct binding target
      kind         constructor

The previous implementation was `raw.split("(")[0].split(".")[-1]`. For any
receiver containing a parenthesis -- a constructor, a cast, a chained call --
the first `(` is at or near position 0, so the method name came back empty. The
consequences compounded rather than stopping there:

  1. an empty name meant `_resolve` returned None, so no edge was built;
  2. an empty name also meant `_is_internal_candidate` said False, so the call
     was booked EXTERNAL;
  3. external calls are excluded from the resolution denominator, so the calls
     PRISM understood least were the ones its quality metric never counted.

Measured before the fix: 8,291 unparsed call sites across five corpora --
7,212 constructor invocations, 1,058 cast/parenthesised receivers -- and
constructor-qualified binding recall of 0/482 on Juliet and 0/10 on WebGoat.

The invariant this module exists to hold: **a parse failure is always visible as
a parse failure.** It never silently becomes "external", and it never silently
becomes "resolved".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple

#: How the receiver of a call was written. This is program identity, not a
#: heuristic label: each kind licenses a different binding rule.
RECEIVER_KINDS = (
    "none",           # unqualified call: `helper(x)`
    "identifier",     # `obj.m()` / `a.b.m()` where a,b are values
    "static_class",   # `Utils.m()` -- receiver names a type
    "constructor",    # `(new Foo()).m()` -- receiver names its own class
    "cast",           # `((Foo) x).m()` -- receiver names its own type
    "chained_call",   # `f().m()` -- receiver is the result of another call
    "index",          # `arr[0].m()`
    "this_super",     # `this.m()` / `super.m()`
    "unknown",
)

#: A constructor invocation is a call. Modelling it as one is what lets a
#: repository-defined constructor appear in the call graph at all.
CTOR_METHOD = "<init>"

_WS = re.compile(r"\s+")
_IDENT = re.compile(r"^[A-Za-z_$][\w$]*$")
_NEW = re.compile(r"^new\s+([A-Za-z_$][\w$.]*)\s*$")
_NEW_PREFIX = re.compile(r"^new\s+([A-Za-z_$][\w$.]*)")
_CAST = re.compile(r"^\(\s*([A-Za-z_$][\w$.]*)\s*\)")


@dataclass
class CalleeRef:
    """The identity of one call site."""
    raw: str
    method: str = ""
    receiver: str = ""
    receiver_kind: str = "unknown"
    named_class: str = ""        # class the call text itself names, if any
    qualifier: str = ""          # dotted package/namespace prefix, if any
    parse_ok: bool = False
    parse_error: str = ""

    @property
    def is_constructor(self) -> bool:
        return self.method == CTOR_METHOD

    def dict(self) -> Dict:
        return asdict(self)


def _strip_generics(s: str) -> str:
    """Remove balanced generic type arguments.

    `new java.util.HashMap<String,Object>` is a constructor invocation; the type
    arguments are not part of the callable's identity, and leaving them in made
    911 constructor calls on the development corpus fail to parse.
    """
    out, depth = [], 0
    for ch in s:
        if ch == "<":
            depth += 1
        elif ch == ">":
            if depth:
                depth -= 1
                continue
        if depth == 0:
            out.append(ch)
    return "".join(out)


def _normalise(raw: str) -> str:
    """Collapse whitespace without destroying keyword boundaries.

    Qualified names are wrapped across lines in real code, so whitespace has to
    go -- but removing it outright turns `new String` into `newString` and the
    constructor stops being a constructor. Runs collapse to one space, and the
    space is dropped only where it is punctuation-adjacent noise.
    """
    s = _WS.sub(" ", raw or "").strip()
    s = re.sub(r"\s*([.,()\[\]<>:])\s*", r"\1", s)
    return _strip_generics(s).strip(".")


def _split_top_level_dot(s: str) -> Optional[int]:
    """Index of the last `.` at nesting depth 0, scanning right to left.

    Scanning from the right is the whole point: the method name is the last
    segment, and everything before it -- however many parentheses it contains --
    is the receiver.
    """
    depth = 0
    quote = ""
    last = None
    for i, ch in enumerate(s):
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        elif ch == "." and depth == 0:
            last = i
    return last


def _classify_receiver(recv: str) -> Tuple[str, str]:
    """(receiver_kind, named_class) for a receiver expression."""
    r = recv.strip()
    if not r:
        return "none", ""
    if r in ("this", "self"):
        return "this_super", ""
    if r == "super":
        return "this_super", ""

    # `(new Foo(...))` or `new Foo(...)`
    inner = r
    while inner.startswith("(") and inner.endswith(")") and _balanced(inner[1:-1]):
        inner = inner[1:-1].strip()
    m = _NEW_PREFIX.match(inner)
    if m:
        return "constructor", m.group(1).split(".")[-1]

    # `((Foo) x)` -- a cast names the static type of the receiver
    m = _CAST.match(inner)
    if m and not _NEW_PREFIX.match(inner):
        cls = m.group(1).split(".")[-1]
        if cls[:1].isupper():
            return "cast", cls

    if inner.endswith("]"):
        return "index", ""
    if inner.endswith(")"):
        return "chained_call", ""

    segs = [s for s in inner.split(".") if s]
    if segs and all(_IDENT.match(s) for s in segs):
        last = segs[-1]
        if last[:1].isupper():
            # `Utils` / `a.b.Utils` -- a type name used statically
            return "static_class", last
        return "identifier", ""
    return "unknown", ""


def _balanced(s: str) -> bool:
    depth = 0
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def parse(raw: str) -> CalleeRef:
    """Parse a callee expression into its program identity.

    `parse_ok` is False only when no method name could be recovered at all. That
    state is reported, never converted into "external".
    """
    ref = CalleeRef(raw=raw or "")
    s = _normalise(raw)
    if not s:
        ref.parse_error = "empty callee text"
        return ref

    # Method references and lambdas name their target after the marker.
    for marker in ("::", "->"):
        if marker in s:
            tail = s.split(marker)[-1]
            if _IDENT.match(tail):
                ref.method = tail
                ref.receiver = s.split(marker)[0]
                ref.receiver_kind, ref.named_class = _classify_receiver(ref.receiver)
                ref.parse_ok = True
                return ref

    # A bare constructor invocation IS a call -- to the constructor.
    m = _NEW.match(s)
    if m:
        full = m.group(1)
        ref.method = CTOR_METHOD
        ref.named_class = full.split(".")[-1]
        ref.qualifier = ".".join(full.split(".")[:-1])
        ref.receiver = s
        ref.receiver_kind = "constructor"
        ref.parse_ok = True
        return ref

    dot = _split_top_level_dot(s)
    if dot is None:
        # Unqualified: `helper(x)` -- but strip a trailing argument list first.
        head = s.split("(")[0]
        if _IDENT.match(head):
            ref.method = head
            ref.receiver_kind = "none"
            ref.parse_ok = True
            return ref
        ref.parse_error = f"no top-level '.' and head {head!r} is not an identifier"
        return ref

    method = s[dot + 1:].split("(")[0].strip()
    receiver = s[:dot].strip()
    if not _IDENT.match(method):
        ref.receiver = receiver
        ref.parse_error = f"method segment {method!r} is not an identifier"
        return ref

    ref.method = method
    ref.receiver = receiver
    ref.receiver_kind, ref.named_class = _classify_receiver(receiver)
    if ref.receiver_kind in ("identifier", "static_class"):
        segs = [x for x in receiver.split(".") if x]
        lower = [x for x in segs[:-1] if x[:1].islower()]
        if len(lower) >= 2:
            ref.qualifier = ".".join(lower)
    ref.parse_ok = True
    return ref


def method_name(raw: str) -> str:
    """Method name only. Empty string means the parse FAILED, not 'no name'."""
    return parse(raw).method


def named_class(raw: str) -> str:
    """The class the call text itself names, if any."""
    return parse(raw).named_class
