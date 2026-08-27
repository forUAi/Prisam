"""A runtime probe built from the finding's OWN code, not from a template.

WHY
---
The canonical probes prove a shape is exploitable in a language. They say
nothing about a particular finding, and recording them as if they did would be
manufacturing proof. To learn whether THIS code is exploitable, THIS code has to
run.

WHAT IT DOES
------------
Lift the sink-bearing function out of the slice, wrap it in a driver that calls
it with a payload, and run it in CRUCIBLE with the network cut. If the marker --
a value only successful exploitation produces -- appears in the output, this
function is exploitable as written.

FINDING THE CALLABLE
--------------------
The first version recognised two spellings: `def f(...)` at column zero and
`function f(...)` at column zero. Measured on HOLDOUT-4: three of six findings
that reached this stage died with "no top-level function in the slice", because
real code writes `const extractTarball = function (...)`, `const f = (...) =>`,
methods inside a class, methods on an object literal, and -- in Go -- `func (s
*Server) Handle(...)`. A regex over two spellings is not a language.

So detection is a tree-sitter walk over the grammar the rest of PRISM already
parses with, and it knows the difference between a function and a callable:

    a callable is a body PLUS whatever it is called ON.

That second half is where the danger is, and it is the reason most of this file
is refusals rather than code generation.

WHAT IT CANNOT DO, AND WHY IT SAYS SO
-------------------------------------
Most functions do not stand alone. They reference imports, framework types,
class fields and helpers the slice does not carry. Those fail to build, and the
outcome is `harness_build_failed`, which is NOT "safe" and NOT "not
reproduced" -- it is PRISM saying it could not construct the experiment.

The distinction matters more once methods are in scope. A method needs a
receiver, and a receiver invented by the harness is not the application's
receiver: `Server().read(payload)` on a class whose `__init__` really takes a
configured root runs a DIFFERENT program than the one the finding is about. It
would raise, the driver would catch it, the probe would exit non-zero, and
CRUCIBLE would report `not_reproduced` -- a sentence about the code, produced by
a harness that never ran the code. That is the silent degradation this whole
subsystem exists to avoid, and it is worse than the build failure it replaces
because it looks like an answer.

Hence the rule applied to every shape below:

    drive it exactly, or refuse. Never approximate the receiver.

A method is driveable only when the slice itself carries everything needed to
stand its receiver up: a constructor that takes no arguments, a base class that
is present rather than imagined, and initialisers for every field the body
reads. Anything else returns `ok=False` with the specific missing thing named.

The honest yield is therefore still low and still concentrated in small,
self-contained code. It is merely no longer restricted to code that happens to
be spelled `def`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:                                    # pragma: no cover - import shape
    from tree_sitter_language_pack import get_parser
    _TS = True
except Exception:  # prism: observable-via the "no parser" refusal below, which is a build failure and never a verdict
    _TS = False

#: Payload/marker pairs per shape. The marker is a value only exploitation
#: produces, never a string the payload itself carries.
SHAPES = {
    "path_traversal": {
        "payload": "../canary/secret.txt",
        "marker": "19821",
        "setup": ("mkdir -p /app/served /app/canary && "
                  "printf '19821' > /app/canary/secret.txt && "
                  "printf 'public' > /app/served/ok.txt"),
        "root": "/app/served",
    },
    "command_injection": {
        "payload": "x; echo $((6607*3))",
        "marker": "19821",
        "setup": "true",
        "root": "",
    },
}

#: Slice language -> (tree-sitter grammar, driver language). TypeScript is
#: parsed as TypeScript and driven as JavaScript, and the generated program is
#: re-parsed as JavaScript before it ships: a slice carrying type annotations
#: produces a driver node cannot parse, and a driver node cannot parse exits
#: non-zero without running anything, which CRUCIBLE would report as
#: `not_reproduced`. Refusing to ship it is the difference between "no
#: experiment" and "a wrong one".
_LANGS = {
    "python":     ("python", "python"),
    "javascript": ("javascript", "javascript"),
    "typescript": ("typescript", "javascript"),
    "go":         ("go", "go"),
    "java":       ("java", "java"),
    "kotlin":     (None, None),     # CRUCIBLE runs it on the JVM; PRISM cannot lift it
}


@dataclass
class BuiltHarness:
    ok: bool
    language: str = ""
    files: Dict[str, str] = None
    marker: str = ""
    entry: str = ""
    reason: str = ""          # why it could not be built
    unresolved: List[str] = None
    #: The callable shape that was lifted, for the certificate: a harness built
    #: from a method is a different claim than one built from a free function.
    shape_kind: str = ""


class _Refuse(Exception):
    """A named reason this callable cannot be driven faithfully."""

    def __init__(self, reason: str, unresolved: Optional[List[str]] = None):
        super().__init__(reason)
        self.reason = reason
        self.unresolved = unresolved


# --------------------------------------------------------------------------- #
# tree-sitter helpers
# --------------------------------------------------------------------------- #
def _txt(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _field(node, name):
    return node.child_by_field_name(name) if node is not None else None


def _named(node, *types):
    """Direct named children of `node` with one of `types` (all, if none given)."""
    if node is None:
        return []
    return [c for c in node.named_children if not types or c.type in types]


def _child(node, *types):
    """The first named child of one of `types`.

    Not everything a grammar exposes is a FIELD. `modifiers` on a Java
    method_declaration is a plain named child, and reading it with
    child_by_field_name returns None -- silently, so `static` was always false
    and every annotation check passed by seeing no annotations. A tree-sitter
    lookup that returns None on a name it does not know is exactly the kind of
    quiet nothing this subsystem is not allowed to build verdicts on.
    """
    return next(iter(_named(node, *types)), None)


def _walk(node, keep=None):
    """Every node in the subtree, parents before children."""
    stack = [node]
    while stack:
        n = stack.pop()
        if keep is None or keep(n):
            yield n
        stack.extend(reversed(n.children))


def _has_error(node) -> bool:
    for n in _walk(node):
        if n.type == "ERROR" or n.is_missing:
            return True
    return False


def _parse(src: str, grammar: str):
    parser = get_parser(grammar)
    return parser.parse(src.encode("utf-8"))


# --------------------------------------------------------------------------- #
# The slice, cleaned up enough to be a program
# --------------------------------------------------------------------------- #
#: Node types that are whole declarations -- the units a driver can be assembled
#: from. Anything else at the top of a slice is a fragment.
_UNIT_KINDS = {
    "python": {"function_definition", "decorated_definition", "class_definition",
               "import_statement", "import_from_statement", "expression_statement",
               "if_statement", "try_statement", "with_statement"},
    "javascript": {"function_declaration", "generator_function_declaration",
                   "class_declaration", "lexical_declaration",
                   "variable_declaration", "expression_statement",
                   "import_statement", "export_statement"},
    "typescript": {"function_declaration", "generator_function_declaration",
                   "class_declaration", "lexical_declaration",
                   "variable_declaration", "expression_statement",
                   "import_statement", "export_statement",
                   "interface_declaration", "type_alias_declaration"},
    "go": {"function_declaration", "method_declaration", "type_declaration",
           "var_declaration", "const_declaration"},
    "java": {"class_declaration", "interface_declaration", "enum_declaration",
             "method_declaration", "field_declaration", "record_declaration"},
}


def _units(root, grammar: str) -> List[Any]:
    """The slice's well-formed declarations, in source order.

    A slice is an excerpt, so it routinely begins in the middle of a signature
    and ends in the middle of a block. Shipping those bytes verbatim produces a
    program that does not parse, and a program that does not parse exits
    non-zero having executed nothing -- which reads downstream as a
    non-reproduction. So the driver is assembled from the declarations that ARE
    whole, and the dependency check below decides whether what was dropped
    mattered. Dropping a fragment removes code that could not have run anyway;
    dropping something the callable NEEDS shows up as an unresolved name and
    refuses.
    """
    kinds = _UNIT_KINDS.get(grammar, set())
    out: List[Any] = []

    def consider(node) -> None:
        if node.type in kinds and not _has_error(node):
            out.append(node)
            return
        # tree-sitter wraps unparseable leading bytes in an ERROR node, and a
        # perfectly good function often sits INSIDE that wrapper -- which is
        # exactly the shape of a class-body excerpt. Recover those.
        if node.type == "ERROR" or _has_error(node):
            for c in node.children:
                consider(c)

    for child in root.children:
        consider(child)
    return out


# --------------------------------------------------------------------------- #
# Callable detection
# --------------------------------------------------------------------------- #
@dataclass
class _Callable:
    name: str
    kind: str                       # the shape, named, for the refusal message
    node: Any                       # the function/method node
    params: List[Tuple[str, str, bool]]   # (name, type, has_default)
    owner_node: Any = None          # class/struct/object that owns it
    owner: str = ""                 # its name
    binding: str = ""               # variable an object literal is bound to
    static: bool = False
    is_async: bool = False
    plain_top_level: bool = False   # the shape the regex builder used to find
    ret: str = ""                   # declared result type (go/java)
    recv_name: str = ""             # go receiver variable
    recv_ptr: bool = False
    decorators: Tuple[str, ...] = ()

    @property
    def entry(self) -> str:
        return f"{self.owner}.{self.name}" if self.owner else self.name


def _py_params(node) -> List[Tuple[str, str, bool]]:
    out = []
    for p in _named(_field(node, "parameters")):
        if p.type in ("identifier",):
            out.append((_txt(p), "", False))
        elif p.type in ("default_parameter", "typed_default_parameter"):
            out.append((_txt(_field(p, "name")), "", True))
        elif p.type == "typed_parameter":
            ident = next((c for c in p.named_children if c.type == "identifier"), None)
            out.append((_txt(ident), _txt(_field(p, "type")), False))
        elif p.type in ("list_splat_pattern", "dictionary_splat_pattern"):
            continue                # *args/**kwargs need nothing supplied
    return out


def _js_params(node) -> List[Tuple[str, str, bool]]:
    fp = _field(node, "parameters")
    if fp is None:
        # `x => ...` has a bare identifier where the parameter list would be.
        ident = next((c for c in node.named_children if c.type == "identifier"), None)
        return [(_txt(ident), "", False)] if ident is not None else []
    out = []
    for p in _named(fp):
        if p.type == "identifier":
            out.append((_txt(p), "", False))
        elif p.type == "assignment_pattern":
            out.append((_txt(_field(p, "left")), "", True))
        elif p.type == "rest_pattern":
            continue
        elif p.type in ("object_pattern", "array_pattern"):
            out.append((_txt(p), "destructured", False))
        elif p.type == "required_parameter":            # typescript
            out.append((_txt(_field(p, "pattern")), _txt(_field(p, "type")), False))
        elif p.type == "optional_parameter":
            out.append((_txt(_field(p, "pattern")), _txt(_field(p, "type")), True))
    return out


def _go_params(node, field_name: str = "parameters") -> List[Tuple[str, str, bool]]:
    out = []
    for pd in _named(_field(node, field_name), "parameter_declaration",
                     "variadic_parameter_declaration"):
        ty = _txt(_field(pd, "type"))
        names = [c for c in pd.named_children if c.type == "identifier"]
        for n in names or [None]:
            out.append((_txt(n) if n is not None else "", ty, False))
    return out


def _java_params(node) -> List[Tuple[str, str, bool]]:
    out = []
    for p in _named(_field(node, "parameters"), "formal_parameter",
                    "spread_parameter"):
        out.append((_txt(_field(p, "name")), _txt(_field(p, "type")), False))
    return out


def _py_decorators(defn) -> Tuple[str, ...]:
    parent = defn.parent
    if parent is None or parent.type != "decorated_definition":
        return ()
    names = []
    for d in _named(parent, "decorator"):
        expr = d.named_children[0] if d.named_children else None
        if expr is None:
            continue
        if expr.type == "call":
            expr = _field(expr, "function")
        names.append(_txt(expr))
    return tuple(names)


def _candidates(root, grammar: str, units: Sequence[Any]) -> List[_Callable]:
    """Every callable the slice defines, in source order."""
    out: List[_Callable] = []
    if grammar == "python":
        for u in units:
            defn = u
            if u.type == "decorated_definition":
                defn = _field(u, "definition")
            if defn is not None and defn.type == "function_definition":
                out.append(_Callable(
                    name=_txt(_field(defn, "name")), kind="module-level function",
                    node=defn, params=_py_params(defn), plain_top_level=True,
                    is_async=any(c.type == "async" for c in defn.children),
                    decorators=_py_decorators(defn)))
            elif u.type == "class_definition":
                cname = _txt(_field(u, "name"))
                for m in _named(_field(u, "body")):
                    mdefn = _field(m, "definition") if m.type == "decorated_definition" else m
                    if mdefn is None or mdefn.type != "function_definition":
                        continue
                    if _txt(_field(mdefn, "name")).startswith("__"):
                        continue      # a constructor is not a sink to drive
                    decs = _py_decorators(mdefn)
                    out.append(_Callable(
                        name=_txt(_field(mdefn, "name")), kind="method on a class",
                        node=mdefn, params=_py_params(mdefn), owner_node=u,
                        owner=cname,
                        static=any(d in ("staticmethod", "classmethod") for d in decs),
                        is_async=any(c.type == "async" for c in mdefn.children),
                        decorators=decs))
    elif grammar in ("javascript", "typescript"):
        def from_value(name: str, value, kind: str, binding: str = ""):
            if value is None:
                return None
            if value.type in ("function_expression", "function", "arrow_function",
                              "generator_function"):
                return _Callable(name=name, kind=kind, node=value,
                                 params=_js_params(value), binding=binding,
                                 is_async=any(c.type == "async" for c in value.children))
            return None

        def scan(u):
            if u.type == "export_statement":
                for c in u.named_children:
                    scan(c)
                return
            if u.type in ("function_declaration", "generator_function_declaration"):
                out.append(_Callable(
                    name=_txt(_field(u, "name")), kind="top-level function",
                    node=u, params=_js_params(u), plain_top_level=True,
                    is_async=any(c.type == "async" for c in u.children)))
            elif u.type in ("lexical_declaration", "variable_declaration"):
                for d in _named(u, "variable_declarator"):
                    nm = _txt(_field(d, "name"))
                    val = _field(d, "value")
                    c = from_value(nm, val, "function expression bound to a name")
                    if c is not None:
                        out.append(c)
                        continue
                    if val is not None and val.type == "object":
                        for prop in _named(val):
                            if prop.type == "method_definition":
                                out.append(_Callable(
                                    name=_txt(_field(prop, "name")),
                                    kind="method on an object literal",
                                    node=prop, params=_js_params(prop),
                                    owner_node=val, binding=nm))
                            elif prop.type == "pair":
                                c2 = from_value(_txt(_field(prop, "key")),
                                                _field(prop, "value"),
                                                "function on an object literal",
                                                binding=nm)
                                if c2 is not None:
                                    c2.owner_node = val
                                    out.append(c2)
            elif u.type == "class_declaration":
                cname = _txt(_field(u, "name"))
                for m in _named(_field(u, "body"), "method_definition"):
                    mname = _txt(_field(m, "name"))
                    if mname == "constructor":
                        continue
                    out.append(_Callable(
                        name=mname, kind="method on a class", node=m,
                        params=_js_params(m), owner_node=u, owner=cname,
                        static=any(c.type == "static" for c in m.children),
                        is_async=any(c.type == "async" for c in m.children)))
        for u in units:
            scan(u)
    elif grammar == "go":
        for u in units:
            if u.type == "function_declaration":
                out.append(_Callable(
                    name=_txt(_field(u, "name")), kind="package-level function",
                    node=u, params=_go_params(u), plain_top_level=True,
                    ret=_txt(_field(u, "result"))))
            elif u.type == "method_declaration":
                recv = _go_params(u, "receiver")
                rname, rtype = (recv[0][0], recv[0][1]) if recv else ("", "")
                out.append(_Callable(
                    name=_txt(_field(u, "name")), kind="method with a receiver",
                    node=u, params=_go_params(u), ret=_txt(_field(u, "result")),
                    owner=rtype.lstrip("*"), recv_name=rname,
                    recv_ptr=rtype.startswith("*")))
    elif grammar == "java":
        def methods_of(cls_node, cname):
            for m in _named(_field(cls_node, "body"), "method_declaration"):
                mods = _child(m, "modifiers")
                out.append(_Callable(
                    name=_txt(_field(m, "name")), kind="method on a class",
                    node=m, params=_java_params(m), owner_node=cls_node,
                    owner=cname, ret=_txt(_field(m, "type")),
                    static=("static" in _txt(mods).split()) if mods is not None else False))
        for u in units:
            if u.type in ("class_declaration", "record_declaration"):
                methods_of(u, _txt(_field(u, "name")))
            elif u.type == "method_declaration":
                # A class-body excerpt with no `class X {` line of its own. The
                # method is whole; only its container is missing, and a
                # container is not behaviour.
                out.append(_Callable(
                    name=_txt(_field(u, "name")), kind="method lifted from a class body",
                    node=u, params=_java_params(u), ret=_txt(_field(u, "type")),
                    owner="", static=True))
    return out


# --------------------------------------------------------------------------- #
# Which callable is the finding about?
# --------------------------------------------------------------------------- #
def _located_name(slice_obj) -> str:
    """The symbol the finding is located in, if the slice says."""
    loc = getattr(slice_obj, "location", None) or {}
    raw = str(loc.get("func") or loc.get("symbol") or "")
    if not raw:
        return ""
    raw = raw.rsplit(":", 1)[-1]            # "path/to/File.java:Cls.method"
    return raw.rsplit(".", 1)[-1].strip()


def _rank(cands: List[_Callable], located: str) -> List[_Callable]:
    """Preference order.

    If the slice names the symbol the finding is in, that symbol is the ONLY
    acceptable entry point: driving a neighbour and filing the result as proof
    about this finding would be the canonical-probe mistake wearing a different
    hat. When nothing is named, fall back to the last whole declaration -- the
    order the regex builder used, so no slice that built before builds
    differently now.
    """
    if located:
        exact = [c for c in cands if c.name == located]
        if exact:
            return list(reversed(exact))
    plain = [c for c in cands if c.plain_top_level]
    rest = [c for c in cands if not c.plain_top_level]
    return list(reversed(plain)) + list(reversed(rest))


# --------------------------------------------------------------------------- #
# Free names: what the slice uses and does not carry
# --------------------------------------------------------------------------- #
_PY_BUILTIN = {"open", "print", "len", "str", "int", "isinstance", "range",
               "list", "dict", "set", "tuple", "bool", "float", "getattr",
               "setattr", "hasattr", "super", "type", "enumerate", "zip",
               "sorted", "min", "max", "sum", "abs", "any", "all", "repr",
               "bytes", "bytearray", "map", "filter", "reversed", "round",
               "chr", "ord", "hex", "format", "iter", "next", "callable",
               "staticmethod", "classmethod", "property", "Exception",
               "ValueError", "TypeError", "KeyError", "OSError", "IOError",
               "RuntimeError", "NotImplementedError", "FileNotFoundError"}
_PY_STDLIB = {"os", "sys", "re", "json", "pathlib", "Path", "subprocess",
              "shutil", "tempfile", "urllib", "io", "base64", "hashlib",
              "functools", "itertools", "collections", "typing", "asyncio",
              "logging", "time", "datetime", "math", "random", "glob"}

#: Present in node without being defined anywhere in the slice.
_JS_GLOBAL = {"require", "console", "process", "Buffer", "JSON", "Math", "Date",
              "String", "Number", "Boolean", "Object", "Array", "Promise",
              "Error", "TypeError", "RangeError", "Symbol", "Map", "Set",
              "RegExp", "parseInt", "parseFloat", "isNaN", "encodeURIComponent",
              "decodeURIComponent", "setTimeout", "setInterval", "clearTimeout",
              "structuredClone", "queueMicrotask", "URL", "TextDecoder",
              "TextEncoder", "globalThis", "module", "exports", "__dirname",
              "__filename", "Function", "BigInt", "Infinity", "NaN", "undefined"}


def _py_defined(nodes) -> set:
    d = set()
    for root in nodes:
        for n in _walk(root):
            t = n.type
            if t in ("function_definition", "class_definition"):
                d.add(_txt(_field(n, "name")))
            elif t == "parameters":
                for p, _ty, _dd in _py_params(n.parent):
                    d.add(p)
            elif t == "assignment":
                left = _field(n, "left")
                if left is not None:
                    for ident in _walk(left, lambda x: x.type == "identifier"):
                        d.add(_txt(ident))
            elif t in ("import_statement", "import_from_statement"):
                for c in _walk(n, lambda x: x.type in ("dotted_name", "aliased_import",
                                                       "identifier")):
                    if c.type == "aliased_import":
                        d.add(_txt(_field(c, "alias")))
                    elif c.type == "dotted_name":
                        d.add(_txt(c).split(".")[0])
            elif t in ("for_statement", "for_in_clause"):
                left = _field(n, "left")
                for ident in _walk(left, lambda x: x.type == "identifier") if left else []:
                    d.add(_txt(ident))
            elif t == "as_pattern":
                tgt = n.named_children[-1] if n.named_children else None
                for ident in _walk(tgt, lambda x: x.type == "identifier") if tgt else []:
                    d.add(_txt(ident))
            elif t == "lambda":
                for p in _named(_field(n, "parameters")):
                    d.add(_txt(p))
    return d


def _bare_calls(nodes, call_kind: str, fn_field: str = "function") -> set:
    """Names invoked directly. `os.path.join(x)` is attribute access on
    something already in scope, not a free name the harness must supply -- the
    first version flagged join, read and startswith and refused everything."""
    used = set()
    for root in nodes:
        for n in _walk(root, lambda x: x.type == call_kind):
            fn = _field(n, fn_field)
            if fn is not None and fn.type == "identifier":
                used.add(_txt(fn))
    return used


def _py_unresolved(units) -> List[str]:
    used = _bare_calls(units, "call")
    used -= {"os", "sys"}               # the driver imports these
    return sorted(used - _py_defined(units) - _PY_BUILTIN - _PY_STDLIB)


def _js_defined(nodes) -> set:
    d = set()
    for root in nodes:
        for n in _walk(root):
            t = n.type
            if t in ("function_declaration", "generator_function_declaration",
                     "class_declaration", "function_expression"):
                d.add(_txt(_field(n, "name")))
            elif t == "variable_declarator":
                nm = _field(n, "name")
                if nm is not None:
                    for ident in _walk(nm, lambda x: x.type in ("identifier",
                                                                "shorthand_property_identifier_pattern")):
                        d.add(_txt(ident))
            elif t in ("formal_parameters", "arrow_function"):
                for p, _ty, _dd in _js_params(n.parent if t == "formal_parameters" else n):
                    d.add(p)
            elif t == "import_statement":
                for c in _walk(n, lambda x: x.type == "identifier"):
                    d.add(_txt(c))
            elif t == "catch_clause":
                param = _field(n, "parameter")
                if param is not None:
                    d.add(_txt(param))
    d.discard("")
    return d


def _js_unresolved(units) -> List[str]:
    """JavaScript had no dependency check at all, and that was a hole.

    A slice calling a helper it does not carry throws ReferenceError, the driver
    catches it, the probe exits 1 and CRUCIBLE reports `not_reproduced` -- a
    negative result about code that never ran. Python already refused these; now
    JavaScript does too. It costs some builds and removes a class of false
    negatives, which is the right side of that trade in a tool whose entire
    claim is that it retracts findings it cannot reproduce.
    """
    used = _bare_calls(units, "call_expression")
    return sorted(used - _js_defined(units) - _JS_GLOBAL)


# --------------------------------------------------------------------------- #
# Receivers: the part that must never be guessed
# --------------------------------------------------------------------------- #
def _py_receiver(c: _Callable, units) -> str:
    """An expression that stands the receiver up, or a refusal."""
    cls = c.owner_node
    bases = _field(cls, "superclasses")
    if bases is not None:
        known = {_txt(_field(u, "name")) for u in units if u.type == "class_definition"}
        for b in _named(bases):
            base = _txt(b).split("[")[0].strip()
            if base and base != "object" and base.split(".")[0] not in known:
                raise _Refuse(f"{c.owner} inherits {base!r}, which the slice does "
                              f"not carry; its receiver cannot be built without "
                              f"inventing the base")
    body = _field(cls, "body")
    init = None
    for m in _named(body):
        d = _field(m, "definition") if m.type == "decorated_definition" else m
        if d is not None and d.type == "function_definition" and \
                _txt(_field(d, "name")) == "__init__":
            init = d
    if init is not None:
        required = [p for p, _t, dflt in _py_params(init)[1:] if not dflt]
        if required:
            raise _Refuse(f"{c.owner}.__init__ requires {required}; a receiver "
                          f"built with invented arguments is not this "
                          f"application's receiver")
    # Every attribute the class reads must be one the class itself sets.
    assigned = {"__class__"}
    for m in _named(body):
        d = _field(m, "definition") if m.type == "decorated_definition" else m
        if d is not None and d.type == "function_definition":
            assigned.add(_txt(_field(d, "name")))
        elif m.type == "expression_statement":
            for a in _walk(m, lambda x: x.type == "assignment"):
                left = _field(a, "left")
                if left is not None and left.type == "identifier":
                    assigned.add(_txt(left))
    for a in _walk(body, lambda x: x.type == "assignment"):
        left = _field(a, "left")
        if left is not None and left.type == "attribute" and \
                _txt(_field(left, "object")) == "self":
            assigned.add(_txt(_field(left, "attribute")))
    read = set()
    for attr in _walk(body, lambda x: x.type == "attribute"):
        if _txt(_field(attr, "object")) == "self":
            read.add(_txt(_field(attr, "attribute")))
    missing = sorted(read - assigned)
    if missing:
        raise _Refuse(f"{c.owner} reads state the slice never sets: {missing[:5]}; "
                      f"a receiver with those fields empty runs a different "
                      f"program", unresolved=missing)
    return f"{c.owner}()"


def _js_receiver(c: _Callable, units) -> str:
    if c.owner_node is not None and c.owner_node.type == "object":
        # An object literal IS its own receiver: the slice carries it whole.
        keys = set()
        for prop in _named(c.owner_node):
            k = _field(prop, "key") or _field(prop, "name")
            if k is not None:
                keys.add(_txt(k).strip("'\""))
        read = {_txt(_field(m, "property"))
                for m in _walk(c.node, lambda x: x.type == "member_expression")
                if _txt(_field(m, "object")) == "this"}
        missing = sorted(read - keys)
        if missing:
            raise _Refuse(f"the object literal does not carry {missing[:5]}, "
                          f"which its method reads", unresolved=missing)
        return c.binding
    cls = c.owner_node
    heritage = next((h for h in _named(cls) if h.type == "class_heritage"), None)
    if heritage is not None:
        known = {_txt(_field(u, "name")) for u in units if u.type == "class_declaration"}
        base = _txt(heritage).replace("extends", "").strip()
        if base.split(".")[0] not in known:
            raise _Refuse(f"{c.owner} extends {base!r}, which the slice does not "
                          f"carry; its receiver cannot be built without "
                          f"inventing the base")
    body = _field(cls, "body")
    ctor = next((m for m in _named(body, "method_definition")
                 if _txt(_field(m, "name")) == "constructor"), None)
    if ctor is not None and _js_params(ctor):
        raise _Refuse(f"{c.owner}'s constructor takes "
                      f"{[p for p, _t, _d in _js_params(ctor)]}; a receiver built "
                      f"with invented arguments is not this application's receiver")
    assigned = {_txt(_field(m, "name")) for m in _named(body, "method_definition")}
    assigned |= {_txt(_field(f, "property"))
                 for f in _named(body, "field_definition")}
    for a in _walk(body, lambda x: x.type == "assignment_expression"):
        left = _field(a, "left")
        if left is not None and left.type == "member_expression" and \
                _txt(_field(left, "object")) == "this":
            assigned.add(_txt(_field(left, "property")))
    read = {_txt(_field(m, "property"))
            for m in _walk(body, lambda x: x.type == "member_expression")
            if _txt(_field(m, "object")) == "this"}
    missing = sorted(read - assigned - {""})
    if missing:
        raise _Refuse(f"{c.owner} reads state the slice never sets: {missing[:5]}; "
                      f"a receiver with those fields empty runs a different "
                      f"program", unresolved=missing)
    return f"new {c.owner}()"


def _go_receiver(c: _Callable, units) -> str:
    if not c.owner:
        raise _Refuse("the receiver's type is not named")
    decl = None
    for u in units:
        if u.type != "type_declaration":
            continue
        for spec in _named(u, "type_spec"):
            if _txt(_field(spec, "name")) == c.owner:
                decl = spec
    if decl is None:
        raise _Refuse(f"the slice does not declare type {c.owner}, so its "
                      f"receiver cannot be constructed")
    read = {_txt(_field(sel, "field"))
            for sel in _walk(c.node, lambda x: x.type == "selector_expression")
            if _txt(_field(sel, "operand")) == c.recv_name}
    if read:
        raise _Refuse(f"{c.name} reads receiver fields {sorted(read)[:5]}; Go's "
                      f"zero value would leave them empty, which runs a "
                      f"different program than the one the finding is about",
                      unresolved=sorted(read))
    return f"&{c.owner}{{}}" if c.recv_ptr else f"{c.owner}{{}}"


def _java_receiver(c: _Callable, units) -> str:
    cls = c.owner_node
    if cls is None:
        return ""                      # wrapped into a generated holder
    if _field(cls, "superclass") is not None or _field(cls, "interfaces") is not None:
        base = _txt(_field(cls, "superclass") or _field(cls, "interfaces"))
        known = {_txt(_field(u, "name")) for u in units
                 if u.type in ("class_declaration", "interface_declaration")}
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", base):
            if tok not in ("extends", "implements") and tok.split(".")[0] not in known:
                raise _Refuse(f"{c.owner} extends/implements {tok!r}, which the "
                              f"slice does not carry; its receiver cannot be "
                              f"built without inventing the base")
    body = _field(cls, "body")
    ctors = _named(body, "constructor_declaration")
    if ctors and not any(not _java_params(k) for k in ctors):
        raise _Refuse(f"{c.owner} has no no-argument constructor; a receiver "
                      f"built with invented arguments is not this "
                      f"application's receiver")
    initialised = set()
    for f in _named(body, "field_declaration"):
        for d in _named(f, "variable_declarator"):
            if _field(d, "value") is not None:
                initialised.add(_txt(_field(d, "name")))
    declared = {_txt(_field(d, "name"))
                for f in _named(body, "field_declaration")
                for d in _named(f, "variable_declarator")}
    for k in ctors:
        if _java_params(k):
            continue
        for a in _walk(k, lambda x: x.type == "assignment_expression"):
            left = _field(a, "left")
            if left is None:
                continue
            initialised.add(_txt(left).replace("this.", "").strip())
    locals_and_params = {p for p, _t, _d in c.params}
    for d in _walk(c.node, lambda x: x.type == "variable_declarator"):
        locals_and_params.add(_txt(_field(d, "name")))
    read = {_txt(i) for i in _walk(_field(c.node, "body") or c.node,
                                  lambda x: x.type == "identifier")}
    used_fields = (read & declared) - locals_and_params
    missing = sorted(used_fields - initialised)
    if missing:
        raise _Refuse(f"{c.owner} reads fields the slice never initialises: "
                      f"{missing[:5]}; a receiver with those null runs a "
                      f"different program", unresolved=missing)
    return f"new {c.owner}()"


# --------------------------------------------------------------------------- #
# Argument lists
# --------------------------------------------------------------------------- #
def _args(c: _Callable, params, payload_expr: str, null: str) -> str:
    """PAYLOAD into the first parameter; defaults left to the code's own values.

    Every OTHER required parameter is filled with the language's null, which is
    a guess -- inherited from the first version of this file and kept because
    narrowing it would drop functions that build today. It cannot manufacture a
    positive (the marker is computed, not copied) but it can manufacture a
    non-reproduction, and that is recorded as a known limit rather than fixed
    here.
    """
    required = [p for p in params if not p[2]]
    if not required:
        raise _Refuse(f"{c.name} takes no argument to drive")
    if required[0][1] == "destructured":
        raise _Refuse(f"{c.name} destructures its first parameter; a payload "
                      f"string is not the object it expects")
    for p, ty, _d in required[1:]:
        if ty == "destructured":
            raise _Refuse(f"{c.name} destructures parameter {p!r}, which cannot "
                          f"be filled without inventing an object")
    return ", ".join([payload_expr] + [null] * (len(required) - 1))


def _single_string_arg(c: _Callable, string_types) -> None:
    """Go and Java are new here, so they get the strict rule.

    Filling a typed parameter with a zero value is a guess with a compiler's
    blessing -- `null` and `0` type-check and mean nothing. Rather than inherit
    the dynamic languages' None-filling into two more languages, a typed
    callable is driveable only when the payload is the whole of its input.
    """
    params = [p for p in c.params if p[0] or p[1]]
    if len(params) != 1:
        raise _Refuse(f"{c.name} takes {len(params)} parameters; only a callable "
                      f"whose single parameter carries the payload is driven "
                      f"without inventing values for the rest")
    if params[0][1].strip() not in string_types:
        raise _Refuse(f"{c.name} takes {params[0][1]!r}, not a string; the "
                      f"payload cannot be delivered without constructing a value "
                      f"the slice does not describe")


# --------------------------------------------------------------------------- #
# Drivers
# --------------------------------------------------------------------------- #
def _q(v: str) -> str:
    """A double-quoted literal valid in Java, Go, JavaScript and Python alike."""
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _dockerfile(base: str, build: str, run: str) -> str:
    lines = [f"FROM {base}", "WORKDIR /app", "COPY . /app"]
    if build:
        lines.append(f"RUN {build}")
    lines.append(f"CMD {run}")
    return "\n".join(lines) + "\n"


def _drive_python(c: _Callable, body: str, units, spec) -> Tuple[Dict[str, str], str]:
    for d in c.decorators:
        root = d.split(".")[0].split("(")[0]
        if d in ("property", "cached_property"):
            raise _Refuse(f"{c.name} is a property, not a callable to drive")
        if root in ("staticmethod", "classmethod", "functools"):
            continue
        if root not in _py_defined(units) and root not in _PY_STDLIB:
            raise _Refuse(f"{c.name} is decorated with @{d}, which the slice does "
                          f"not carry; the decorated callable cannot be built, "
                          f"and stripping the decorator would run different code")
    unresolved = _py_unresolved(units)
    if unresolved:
        raise _Refuse(f"unresolved names: {unresolved[:5]}", unresolved=unresolved)
    params = c.params
    if not c.owner and params and params[0][0] in ("self", "cls"):
        # An indented `def` recovered from a class-body excerpt whose `class`
        # line the slice does not carry. Its first parameter is the receiver,
        # and driving it would put the payload where the object goes.
        raise _Refuse(f"{c.name} is a method whose class the slice does not "
                      f"carry; there is no receiver to call it on")
    if c.owner and not c.static:
        params = params[1:]                 # self
        target = f"{_py_receiver(c, units)}.{c.name}"
    elif c.owner and c.static:
        if "classmethod" in c.decorators:
            params = params[1:]             # cls
        target = f"{c.owner}.{c.name}"
    else:
        target = c.name
    call = f"{target}({_args(c, params, 'PAYLOAD', 'None')})"
    if c.is_async:
        call = f"asyncio.run({call})"
    driver = (f"import asyncio, os, sys\nPAYLOAD = {spec['payload']!r}\n"
              f"os.chdir('/app')\n\n"
              + body + "\n\n"
              "try:\n"
              f"    out = str({call})\n"
              "except Exception as e:\n"
              "    out = 'EXC:' + type(e).__name__\n"
              "sys.stdout.write(out)\n"
              f"sys.exit(0 if {spec['marker']!r} in out else 1)\n")
    return ({"probe.py": driver,
             "Dockerfile": _dockerfile("python:3.12-slim", spec["setup"],
                                       '["python","/app/probe.py"]')}, driver)


def _drive_javascript(c: _Callable, body: str, units, spec) -> Tuple[Dict[str, str], str]:
    unresolved = _js_unresolved(units)
    if unresolved:
        raise _Refuse(f"unresolved names: {unresolved[:5]}", unresolved=unresolved)
    if c.owner_node is not None:
        target = f"{_js_receiver(c, units)}.{c.name}" if not c.static \
            else f"{c.owner}.{c.name}"
    else:
        target = c.name
    call = f"{target}({_args(c, c.params, 'PAYLOAD', 'null')})"
    driver = (f"const PAYLOAD = {_q(spec['payload'])};\n"
              f"process.chdir('/app');\n\n"
              + body + "\n\n"
              "(async () => {\n"
              "let out;\n"
              f"try {{ out = String(await {call}); }}\n"
              "catch (e) { out = 'EXC:' + e.name; }\n"
              "process.stdout.write(out);\n"
              f"process.exit(out.includes({_q(spec['marker'])}) ? 0 : 1);\n"
              "})();\n")
    return ({"probe.js": driver,
             "Dockerfile": _dockerfile("node:20-slim", spec["setup"],
                                       '["node","/app/probe.js"]')}, driver)


#: Go result types whose text form can carry a marker. Anything else is refused
#: rather than printed with %v and hoped over: fmt.Sprint of a []byte prints
#: decimal bytes, in which "19821" would never appear even on a real read.
_GO_OBSERVABLE = {"string": "{v}", "[]byte": "string({v})", "[]uint8": "string({v})",
                  "error": None}


def _drive_go(c: _Callable, body: str, units, spec, imports) -> Tuple[Dict[str, str], str]:
    _single_string_arg(c, {"string"})
    ret = c.ret.strip()
    results = [r.strip() for r in ret.strip("()").split(",")] if ret else []
    results = [r for r in results if r]
    if not results:
        raise _Refuse(f"{c.name} returns nothing to observe")
    if len(results) > 2 or (len(results) == 2 and results[1] != "error"):
        raise _Refuse(f"{c.name} returns {ret!r}; only a value, or a value and "
                      f"an error, can be observed")
    conv = _GO_OBSERVABLE.get(results[0])
    if conv is None:
        raise _Refuse(f"{c.name} returns {results[0]!r}, whose text form cannot "
                      f"carry the marker")
    recv = _go_receiver(c, units) if c.recv_name else ""
    target = f"({recv}).{c.name}" if recv else c.name
    assign = "v, _ :=" if len(results) == 2 else "v :="
    # One import block, deduplicated by PATH. Go rejects a duplicated import as
    # hard as a missing one, and the slice usually already imports os.
    seen = dict(imports)
    for pkg in ("fmt", "os", "strings"):
        seen.setdefault(pkg, "")
    imp = "\n".join(f'\t{alias + " " if alias else ""}"{path}"'
                    for path, alias in sorted(seen.items()))
    program = ("package main\n\n"
               f"import (\n{imp}\n)\n\n"
               + body + "\n\n"
               "func main() {\n"
               f"\tpayload := {_q(spec['payload'])}\n"
               f"\t{assign} {target}(payload)\n"
               f"\tout := {conv.format(v='v')}\n"
               "\tfmt.Print(out)\n"
               f"\tif strings.Contains(out, {_q(spec['marker'])}) {{ os.Exit(0) }}\n"
               "\tos.Exit(1)\n}\n")
    return ({"probe.go": program, "go.mod": "module probe\n\ngo 1.21\n",
             "Dockerfile": _dockerfile(
                 "golang:1.21",
                 spec["setup"] + " && go build -o /app/probe /app/probe.go",
                 '["/app/probe"]')}, program)


_JAVA_OBSERVABLE = {"String": "{v}", "byte[]": "new String({v})",
                    "char[]": "new String({v})", "CharSequence": "{v}.toString()"}

#: Annotations javac resolves with no classpath at all.
_JAVA_LANG_ANNOTATIONS = {"Override", "Deprecated", "SuppressWarnings",
                          "SafeVarargs", "FunctionalInterface"}


def _java_annotations(c: _Callable, units) -> None:
    """Refuse a method whose annotations the sandbox cannot compile.

    Measured: `@GetMapping("/f") public String read(String name)` builds a
    harness and then dies in `javac` with the annotation unresolved, because the
    slice carries the method and not Spring.

    Deleting the annotation would compile. It is also the one edit this file
    must not make. The harness calls the method directly, so no annotation has
    any runtime effect either way -- but `@PreAuthorize`, `@RolesAllowed` and
    `@Transactional` are the SOURCE's own statement of the control it relies on,
    and a `proven_vulnerable` filed against code whose text says "authorized
    callers only", with the annotation quietly removed before the run, is a
    finding PRISM cannot stand behind. Refusing costs a shape. Editing the
    evidence costs the claim.
    """
    declared = set()
    for u in units:
        for n in _walk(u, lambda x: x.type == "annotation_type_declaration"):
            declared.add(_txt(_field(n, "name")))
    nodes = [c.node] + ([c.owner_node] if c.owner_node is not None else [])
    unresolvable = set()
    for host in nodes:
        mods = _child(host, "modifiers")
        for a in _walk(mods, lambda x: x.type in ("annotation", "marker_annotation")) \
                if mods is not None else []:
            nm = _txt(_field(a, "name")).split(".")[-1]
            if nm and nm not in _JAVA_LANG_ANNOTATIONS and nm not in declared:
                unresolvable.add(nm)
    if unresolvable:
        raise _Refuse(
            f"{c.name} is annotated with {sorted(unresolvable)[:5]}, which the "
            f"slice does not carry; the harness cannot compile them and "
            f"stripping them would delete the source's own statement of the "
            f"control it relies on", unresolved=sorted(unresolvable))


def _drive_java(c: _Callable, body: str, units, spec,
                imports) -> Tuple[Dict[str, str], str]:
    _single_string_arg(c, {"String", "CharSequence"})
    _java_annotations(c, units)
    conv = _JAVA_OBSERVABLE.get(c.ret.strip())
    if conv is None:
        raise _Refuse(f"{c.name} returns {c.ret.strip()!r}, whose text form "
                      f"cannot carry the marker")
    files: Dict[str, str] = {}
    imp = "\n".join(imports)
    if c.owner:
        target = (f"{c.owner}.{c.name}" if c.static
                  else f"{_java_receiver(c, units)}.{c.name}")
        files[f"{c.owner}.java"] = (imp + ("\n\n" if imp else "") + body + "\n")
        holder = ""
    else:
        # A method lifted out of a class-body excerpt: it needs a container, and
        # a container is not behaviour. It is generated, the method is not.
        holder = ("class Lifted {\n" + body + "\n}\n")
        files["Lifted.java"] = imp + ("\n\n" if imp else "") + holder
        target = f"new Lifted().{c.name}"
    main = ("public class Probe {\n"
            "  public static void main(String[] a) throws Exception {\n"
            f"    String payload = {_q(spec['payload'])};\n"
            "    String out;\n"
            f"    try {{ out = {conv.format(v=target + '(payload)')}; }}\n"
            "    catch (Throwable e) { out = \"EXC:\" + e.getClass().getSimpleName(); }\n"
            "    System.out.print(out); System.out.flush();\n"
            f"    System.exit(out.contains({_q(spec['marker'])}) ? 0 : 1);\n"
            "  }\n}\n")
    files["Probe.java"] = main
    files["Dockerfile"] = _dockerfile(
        "eclipse-temurin:17-jdk",
        spec["setup"] + " && javac -d /app/classes /app/*.java",
        '["java","-cp","/app/classes","Probe"]')
    return files, (files.get(f"{c.owner}.java", files.get("Lifted.java", "")) + main)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def build(slice_obj, shape: str, language: str) -> BuiltHarness:
    """Wrap the slice's sink-bearing callable so it can be executed."""
    spec = SHAPES.get(shape)
    if spec is None:
        return BuiltHarness(False, reason=f"no payload defined for {shape!r}")
    src = "\n".join(e["text"] for e in slice_obj.source_excerpts)
    if not src.strip():
        return BuiltHarness(False, reason="the slice carries no source")
    if "[corpus label redacted]" in src:
        src = "\n".join(l for l in src.splitlines()
                        if "[corpus label redacted]" not in l)

    lang = (language or "").lower()
    grammar, driver_lang = _LANGS.get(lang, (None, None))
    if grammar is None:
        return BuiltHarness(False, reason=f"no harness builder for {language!r}")
    if not _TS:
        # No fallback to pattern matching. A weaker parser does not find fewer
        # callables, it finds them wrongly, and a wrongly-driven callable
        # reports a non-reproduction about code it never ran.
        return BuiltHarness(False, reason="tree-sitter is unavailable; a harness "
                                          "cannot be lifted without a parser")

    tree = _parse(src, grammar)
    units = _units(tree.root_node, grammar)
    if not units:
        return BuiltHarness(False, reason="the slice carries no whole declaration; "
                                          "every excerpt is a fragment")

    # Go and Java carry their imports with them; the driver re-emits them.
    imports: Any = []
    if grammar == "go":
        imports = {}
        for n in _walk(tree.root_node, lambda x: x.type == "import_spec"):
            path = _field(n, "path")
            if path is None:
                continue
            alias = _field(n, "name")
            imports[_txt(path).strip('"`')] = _txt(alias) if alias is not None else ""
    elif grammar == "java":
        for n in _walk(tree.root_node, lambda x: x.type == "import_declaration"):
            imports.append(_txt(n).strip())

    cands = _candidates(tree.root_node, grammar, units)
    if not cands:
        return BuiltHarness(False, reason="no driveable callable in the slice "
                                          "(no function, method or function "
                                          "expression was found)")
    located = _located_name(slice_obj)
    # The slice names the symbol the finding is in, and that symbol is not among
    # the callables the slice actually carries. `_rank` documents that driving a
    # neighbour instead would be "the canonical-probe mistake wearing a
    # different hat" -- but its guard could only hold when the named symbol was
    # PRESENT, and it silently fell through to the neighbour ranking when it was
    # not. Measured on the 40 exported Java slices before the slicer emitted
    # whole callables: the single slice that built drove `encodeBase64`, a
    # base64 helper that happened to fall inside the line window, and filed the
    # result as evidence about `getVulnerablePayloadLevel2`. It exits non-zero,
    # which downstream is `not_reproduced` -- a false "safe" about a method that
    # never ran. Refusing here is the difference between no experiment and a
    # wrong one.
    if located and not any(c.name == located for c in cands):
        return BuiltHarness(
            False, reason=f"the finding is in {located!r} and the slice does not "
                          f"carry it whole; the callables it does carry "
                          f"({', '.join(sorted({c.name for c in cands})[:5])}) "
                          f"are neighbours, and driving a neighbour would file "
                          f"a result about code this finding is not about")
    ranked = _rank(cands, located)
    body = "\n\n".join(_txt(u) for u in units
                       if u.type not in ("import_declaration", "package_declaration"))

    first: Optional[_Refuse] = None
    for c in ranked:
        try:
            if grammar == "python":
                files, program = _drive_python(c, body, units, spec)
                check_grammar = "python"
            elif grammar in ("javascript", "typescript"):
                files, program = _drive_javascript(c, body, units, spec)
                check_grammar = "javascript"
            elif grammar == "go":
                files, program = _drive_go(c, body, units, spec, imports)
                check_grammar = "go"
            else:
                files, program = _drive_java(c, body, units, spec, imports)
                check_grammar = "java"
        except _Refuse as r:
            first = first or r
            continue
        # A driver that does not parse never runs, and a probe that never runs
        # exits non-zero -- which downstream is `not_reproduced`, a sentence
        # about the application. Refusing here keeps that sentence unsaid.
        if _has_error(_parse(program, check_grammar).root_node):
            first = first or _Refuse(
                f"the generated harness does not parse as {check_grammar}; "
                f"refusing to ship a program whose failure to run would be "
                f"reported as a non-reproduction")
            continue
        return BuiltHarness(True, driver_lang, files, spec["marker"], c.entry,
                            shape_kind=c.kind)

    if first is not None:
        return BuiltHarness(False, reason=first.reason, unresolved=first.unresolved)
    return BuiltHarness(False, reason="no driveable callable in the slice")
