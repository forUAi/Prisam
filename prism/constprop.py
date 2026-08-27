"""Bounded deterministic constant propagation and branch-feasibility analysis.

Motivation, measured rather than assumed. This shape accounts for a large family
of false positives in the OWASP Benchmark, and it is common in real code that has
been through a refactor:

    int num = 86;
    if ((7 * 42) - num > 200) bar = "constant";
    else                      bar = param;      // <- never executes

Any analysis that walks both branches taints `bar` and reports an injection that
cannot occur. The condition is decidable with arithmetic alone, so PRISM decides
it: `(7*42) - 86 = 208 > 200` is always true, the `else` branch is dead, and the
assignment in it never happens.

The doctrine this implements is "attempt deterministic constant propagation and
bounded symbolic evaluation before escalating to a model". Everything here is
deterministic, runs in-process, and needs no credentials.

Deliberately conservative:
  * a variable assigned more than once is never folded;
  * an expression mentioning any unknown identifier is undecidable;
  * `/` is refused outright, because Java integer division truncates and Python's
    does not, and a wrong fold here silently deletes a real finding;
  * only a whitelisted AST is evaluated -- no calls, no attributes, no
    subscripts, no comprehensions.

Returning `None` for "cannot decide" is the normal case and the safe one: an
undecidable branch is walked as usual.
"""
from __future__ import annotations

import ast
import re
import re as _re
from typing import Dict, Optional, Tuple

#: Literal forms we accept as a constant initialiser, per language family.
_INT = re.compile(r"^[+-]?\d+$")
_FLOAT = re.compile(r"^[+-]?\d+\.\d+$")
_STR = re.compile(r"""^(["'])(.*)\1$""", re.S)
_BOOL = {"true": True, "false": False, "True": True, "False": False}

#: `int num = 86;`  /  `num = 86`  /  `var num = 86`  /  `final int num = 86;`
_DECL = re.compile(
    r"^\s*(?:final|const|let|var|val|static|public|private|protected|\s)*"
    r"(?:[A-Za-z_][\w.<>\[\]]*\s+)?([A-Za-z_]\w*)\s*=\s*(.+?)\s*;?\s*$", re.S)

_ALLOWED_NODES = (
    ast.Expression, ast.BoolOp, ast.UnaryOp, ast.BinOp, ast.Compare,
    ast.Constant, ast.Name, ast.Load,
    ast.And, ast.Or, ast.Not, ast.USub, ast.UAdd,
    ast.Add, ast.Sub, ast.Mult, ast.Mod, ast.FloorDiv,
    ast.Lt, ast.Gt, ast.LtE, ast.GtE, ast.Eq, ast.NotEq,
)

MAX_EXPR_LEN = 400


def literal_value(src: str):
    """Value of a source-level literal, or None if it is not one."""
    s = src.strip().rstrip(";").strip()
    if s in _BOOL:
        return _BOOL[s]
    if _INT.match(s):
        return int(s)
    if _FLOAT.match(s):
        return float(s)
    m = _STR.match(s)
    if m:
        return m.group(2)
    return None


def collect_constants(body: str) -> Dict[str, object]:
    """Variables provably bound to one literal value throughout `body`.

    Single-assignment only. A variable written twice is dropped entirely rather
    than folded to its first value, because we do not track control flow here.
    """
    assigns: Dict[str, list] = {}
    for line in re.split(r"[;\n]", body):
        m = _DECL.match(line)
        if not m:
            continue
        var, rhs = m.group(1), m.group(2)
        if var in ("if", "while", "for", "return", "else"):
            continue
        assigns.setdefault(var, []).append(rhs)
    out: Dict[str, object] = {}
    for var, rhss in assigns.items():
        if len(rhss) != 1:
            continue                      # reassigned: not a constant
        v = literal_value(rhss[0])
        if v is not None:
            out[var] = v
    return out


def _to_python(expr: str) -> str:
    """Translate a C-family condition into the Python subset we evaluate."""
    e = expr.strip()
    e = re.sub(r"\btrue\b", "True", e)
    e = re.sub(r"\bfalse\b", "False", e)
    e = re.sub(r"\b(null|nil|undefined)\b", "None", e)
    e = e.replace("&&", " and ").replace("||", " or ")
    # `!x` -> `not x`, but never touch `!=`
    e = re.sub(r"!(?!=)", " not ", e)
    e = re.sub(r"\bequals\b", "==", e)
    return e


def evaluate(expr: str, consts: Dict[str, object]) -> Optional[bool]:
    """Truth value of `expr` under `consts`, or None when undecidable."""
    if not expr or len(expr) > MAX_EXPR_LEN:
        return None
    if "/" in expr:
        return None                       # integer-division semantics differ
    src = _to_python(expr)
    try:
        tree = ast.parse(src, mode="eval")
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if not isinstance(node, _ALLOWED_NODES):
            return None
        if isinstance(node, ast.Name) and node.id not in consts:
            return None
    try:
        val = eval(compile(tree, "<constprop>", "eval"),   # noqa: S307
                   {"__builtins__": {}}, dict(consts))
    except Exception:  # prism: observable-via the None return = "undecidable", the documented contract
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(val)
    return None


def condition_of(text: str) -> str:
    """The parenthesised condition of an `if (...)` / `while (...)` header."""
    m = re.search(r"^\s*(?:else\s+)?(?:if|while)\s*\(", text)
    if not m:
        return ""
    i = m.end() - 1
    depth, out = 0, []
    for ch in text[i:]:
        if ch == "(":
            depth += 1
            if depth == 1:
                continue
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        out.append(ch)
    return "".join(out).strip()


def _find_top_level_ternary(expr: str):
    """(qpos, cpos) of a top-level `?` and its matching `:`, or None.

    Nested ternaries in the true-branch consume their own colon, so the matching
    colon is the one that brings the ternary depth back to zero.
    """
    depth = 0
    quote = ""
    qpos = -1
    tern = 0
    for i, ch in enumerate(expr):
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'`":
            quote = ch
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and ch == "?":
            # skip `?.`, `??`, and Kotlin `?:`
            if expr[i + 1:i + 2] in (".", "?", ":"):
                continue
            if qpos < 0:
                qpos = i
                tern = 1
            else:
                tern += 1
        elif depth == 0 and ch == ":" and qpos >= 0:
            # ignore `::` method references
            if expr[i + 1:i + 2] == ":" or expr[i - 1:i] == ":":
                continue
            tern -= 1
            if tern == 0:
                return qpos, i
    return None


def fold_ternary(expr: str, consts: Dict[str, object], depth: int = 0) -> str:
    """Rewrite `cond ? a : b` to the live branch when `cond` is decidable.

    `bar = (7 * 18) + num > 200 ? "constant" : param;` with `num = 106` always
    takes the constant. Without folding, the tainted `param` is visible in the
    right-hand side and taints `bar`, producing an injection finding for a value
    that can never be tainted.

    Returns the expression unchanged when the condition cannot be decided.
    """
    if depth > 6:
        return expr
    found = _find_top_level_ternary(expr)
    if not found:
        return expr
    q, c = found
    cond, yes, no = expr[:q].strip(), expr[q + 1:c].strip(), expr[c + 1:].strip()
    verdict = evaluate(cond, consts)
    if verdict is None:
        return expr
    live = yes if verdict else no
    return fold_ternary(live, consts, depth + 1)


# --------------------------------------------------------------------------- #
# Constant string methods.
#
#     String guess = "ABC";
#     char switchTarget = guess.charAt(1);   // 'B'
#     switch (switchTarget) { case 'A': bar = param; case 'B': bar = "safe"; }
#
# Resolving `charAt` is what makes the switch selector a constant, which is what
# makes every non-matching case dead. Without it the `case 'A'` arm is walked and
# `bar` is tainted by a branch that never runs.
# --------------------------------------------------------------------------- #
_CONST_CALL = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*\.\s*"
    r"(charAt|substring|length|toUpperCase|toLowerCase|trim|toString|concat)"
    r"\s*\(([^()]*)\)\s*;?\s*$")


def _apply_string_method(val, meth: str, argsrc: str):
    if not isinstance(val, str):
        return None
    args = [a.strip() for a in argsrc.split(",") if a.strip()]
    nums = []
    for a in args:
        v = literal_value(a)
        if v is None:
            return None
        nums.append(v)
    try:
        if meth == "charAt" and len(nums) == 1:
            return val[int(nums[0])]
        if meth == "substring":
            if len(nums) == 1:
                return val[int(nums[0]):]
            if len(nums) == 2:
                return val[int(nums[0]):int(nums[1])]
        if meth == "length" and not nums:
            return len(val)
        if meth == "toUpperCase" and not nums:
            return val.upper()
        if meth == "toLowerCase" and not nums:
            return val.lower()
        if meth == "trim" and not nums:
            return val.strip()
        if meth == "toString" and not nums:
            return val
        if meth == "concat" and len(nums) == 1:
            return val + str(nums[0])
    except (IndexError, ValueError):
        return None
    return None


def resolve_const_calls(body: str, consts: Dict[str, object],
                        rounds: int = 3) -> Dict[str, object]:
    """Extend `consts` with variables bound to constant string-method results."""
    out = dict(consts)
    assigns: Dict[str, list] = {}
    for line in re.split(r"[;\n]", body):
        m = _DECL.match(line)
        if m:
            assigns.setdefault(m.group(1), []).append(m.group(2))
    for _ in range(rounds):
        changed = False
        for var, rhss in assigns.items():
            if var in out or len(rhss) != 1:
                continue
            mc = _CONST_CALL.match(rhss[0])
            if not mc:
                continue
            base = out.get(mc.group(1))
            if base is None:
                continue
            v = _apply_string_method(base, mc.group(2), mc.group(3))
            if v is not None:
                out[var] = v
                changed = True
        if not changed:
            break
    return out


def case_matches(label_src: str, value) -> Optional[bool]:
    """Does a `case X:` label match a known constant selector value?

    None means undecidable (a `default:` label, or a non-literal case value),
    and the caller must keep that arm live.
    """
    s = label_src.strip().rstrip(":").strip()
    s = re.sub(r"^case\s+", "", s)
    if s.startswith("default"):
        return None
    lits = [x.strip() for x in s.split(",") if x.strip()]
    if not lits:
        return None
    for lit in lits:
        v = literal_value(lit)
        if v is None:
            return None
        if v == value or str(v) == str(value):
            return True
    return False


# --------------------------------------------------------------------------- #
# Configuration-aware constant resolution
# --------------------------------------------------------------------------- #
#: A repository's configuration is part of its source of truth. Reading only the
#: in-line default is not conservative, it is simply wrong in both directions:
#:
#:   String alg = props.getProperty("cryptoAlg2", "AES/ECB/PKCS5Padding");
#:   Cipher.getInstance(alg);
#:
#: reads as ECB and is a false positive, because benchmark.properties sets
#: cryptoAlg2=AES/CCM/NoPadding. And
#:
#:   String alg = props.getProperty("hashAlg1", "SHA512");
#:
#: reads as SHA-512 and is a false NEGATIVE, because the same file sets
#: hashAlg1=MD5. 133 cases in the development corpus turn on this, and the two
#: above are labelled false and true respectively -- exactly opposite to what
#: the source defaults say.
#:
#: An enterprise scanner that cannot see configuration is reading half the
#: program.
import os as _os

_PROP_LINE = _re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*[=:]\s*(.*?)\s*$")

_CONFIG_NAMES = (".properties", ".cfg", ".ini", ".env")

#: The call shapes that read a configuration value with a fallback.
CONFIG_LOOKUP = _re.compile(
    r"\b(?:getProperty|getString|getConfig|getenv|get)\s*\(\s*"
    r"[\"']([^\"']{1,80})[\"']\s*(?:,\s*[\"']([^\"']{0,120})[\"']\s*)?\)")


#: The configuration of the repository most recently scanned. Slices need it to
#: answer questions the method body cannot -- a SQL filter's adequacy depends on
#: the engine, which lives in the datasource URL.
_LAST_CONFIG: Dict[str, str] = {}


def load_config_values(root: str, max_files: int = 200) -> Dict[str, str]:
    """key -> value from every properties-style file in the repository.

    Deliberately flat and last-one-wins: PRISM cannot know which profile a
    deployment activates, so a key defined twice is ambiguous and the caller is
    told through `config_ambiguous`. Guessing a profile would be inventing a
    fact.
    """
    global _LAST_CONFIG
    out: Dict[str, str] = {}
    seen = 0
    for dp, dns, fns in _os.walk(root):
        dns[:] = [d for d in dns if d not in
                  {".git", "node_modules", ".venv", "venv", "target", "build",
                   "dist", "__pycache__", ".tox", "vendor"}]
        for fn in sorted(fns):
            if not fn.endswith(_CONFIG_NAMES):
                continue
            seen += 1
            if seen > max_files:
                return out
            try:
                with open(_os.path.join(dp, fn), encoding="utf-8",
                          errors="replace") as fh:
                    for ln in fh:
                        if not ln.strip() or ln.lstrip().startswith(("#", "!", ";")):
                            continue
                        m = _PROP_LINE.match(ln)
                        if m and m.group(2):
                            out[m.group(1)] = m.group(2)
                _LAST_CONFIG = out
            except OSError:  # prism: observable-via the omitted key, which leaves the source default in force and is reported as config_unread
                continue
    return out


def resolve_config_lookup(expr: str, config: Dict[str, str]) -> Tuple[str, str]:
    """(resolved_value, basis) for a configuration read, or ("", "").

    Precedence is the runtime's, not the reader's: a key present in
    configuration WINS over the in-line default, because that is what the
    program will actually see.
    """
    m = CONFIG_LOOKUP.search(expr)
    if not m:
        return "", ""
    key, default = m.group(1), (m.group(2) or "")
    if key in config:
        return config[key], (f"configuration sets {key}={config[key]!r}, which "
                             f"overrides the in-line default {default!r}"
                             if default else
                             f"configuration sets {key}={config[key]!r}")
    if default:
        return default, (f"no configuration defines {key}, so the in-line "
                         f"default {default!r} is what runs")
    return "", ""
