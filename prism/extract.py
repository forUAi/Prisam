"""Pass 1 -- Refract.

Reads each file EXACTLY ONCE and emits SecurityFacts. Language-agnostic walker
over tree-sitter ASTs; all stack knowledge comes from rules.py.

The walker is deliberately shallow: it wants accurate *function boundaries*,
*call sites*, *string literals* and *annotations*, and it lets regex rule packs do
classification. That combination generalises to a new language in ~10 lines of
config, which is what makes 9-stack support tractable.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Set, Tuple

from . import rules as R
from . import constprop as _CP
from . import containers as _CM
from . import keymat as _KM
from . import diagnostics as _D
from . import constprop as _CP
from . import guards as _G

#: Repository configuration, loaded once per scan by the pipeline. Module-level
#: because extraction runs per file and the configuration is a property of the
#: repository, not of any one file.
_REPO_CONFIG: dict = {}


def set_repo_config(cfg: dict) -> None:
    global _REPO_CONFIG
    _REPO_CONFIG = dict(cfg or {})

from .model import (CONFIGURED_TYPES, ConfigFact, CryptoUse, Dependency,
                    ExceptionHandler, Flow, Guard, ObjectUse,
                    Loc, SecretCandidate, SecurityFacts, Sink, Source, StateUse,
                    Symbol, _fp)

try:
    from tree_sitter_language_pack import get_parser
    _TS = True
except Exception:  # prism: observable-via diagnostics.probe_capabilities (parser_unavailable)
    _TS = False

FUNC_KINDS = {
    "function_definition", "function_declaration", "method_declaration",
    "method_definition", "constructor_declaration", "func_literal",
    "function_expression", "arrow_function", "generator_function_declaration",
    "lambda", "function_item", "init_declaration", "subroutine",
}
# Construction is a call. Java's filesystem, URL, process and deserialization
# sinks are CONSTRUCTORS -- `new java.io.File(param)`, `new FileOutputStream(p)`,
# `new ObjectInputStream(s)` -- and matching only method names made every one of
# them invisible. 97 of 133 vulnerable path-traversal cases in the OWASP
# Benchmark reach their sink through a constructor and produced no flow at all.
CALL_KINDS = {"call", "call_expression", "method_invocation",
              "function_call_expression", "invocation_expression",
              "new_expression", "object_creation_expression",
              "composite_literal"}
CATCH_KINDS = {"catch_clause", "except_clause", "catch_block", "rescue"}
ANNOT_KINDS = {"decorator", "annotation", "marker_annotation",
               "normal_annotation", "single_element_annotation", "modifiers", "attribute"}
ASSIGN_KINDS = {"assignment", "assignment_expression", "variable_declarator",
                "short_var_declaration", "local_variable_declaration",
                "lexical_declaration", "variable_declaration", "property_declaration"}
STR_HINT = "string"

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


def sha256_of(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def classify_role(path: str, lang: str) -> str:
    for rx, role in R.C_ROLES:
        if rx.search(path):
            return role
    if lang in ("python", "java", "go", "javascript", "typescript", "kotlin", "swift",
                "ruby", "php"):
        return "unknown"
    return "config"


def lang_of(path: str) -> Optional[str]:
    _, ext = os.path.splitext(path)
    return R.LANG_BY_EXT.get(ext.lower())


# --------------------------------------------------------------------------- #
# Model-invocation call shapes across the common SDKs and orchestration frameworks.
# Presence of one of these inside a function body means the function sits on the
# model trust boundary.
AGENT_CALL_RX = re.compile(
    r"\b(messages|chat\.completions|completions|responses)\.(create|stream|acreate)\b|"
    r"\b(generate_content|generateContent|invoke_model|invokeModel)\b|"
    r"\bllm\.(invoke|ainvoke|predict|generate|call|stream)\b|"
    r"\b(ChatOpenAI|ChatAnthropic|ChatBedrock|ChatVertexAI|AzureChatOpenAI)\b|"
    r"\b(initialize_agent|create_react_agent|AgentExecutor|CompiledGraph)\b|"
    r"\bollama\.(chat|generate)\b|\bclient\.(complete|chat)\b|"
    r"\b(openai|anthropic|bedrock|genai|cohere)\.[A-Za-z_]+\(|"
    # writing into agent memory or a vector store is equally a boundary: whatever
    # is persisted here is replayed into a later prompt as if it were trusted.
    #
    # `upsert` and `remember` are NOT specific enough on their own: `upsert` is
    # an ordinary MongoDB and SQL option name, and matching it bare turned every
    # data-access method in OWASP NodeGoat into an agent trust boundary, which
    # then relabelled all of their parameters as retrieved-document sources.
    # They are accepted only on a receiver that is actually a vector store.
    r"\b(save_context|add_texts|add_documents|add_memory)\b|"
    r"\b(?:vector_?stores?|index|pinecone|weaviate|qdrant|chroma|milvus|faiss|"
    r"embeddings?|collection)\s*\.\s*(?:upsert|remember)\b",
    re.I)


# A placeholder token only means "bind parameter" if the value is handed to the
# driver separately. The same `%s` inside a string that is then %-formatted,
# .format()-ed, f-string interpolated or concatenated is the single most common
# SQL injection idiom in Python and Go -- and reading it as parameterisation makes
# the scanner treat the vulnerability as its own mitigation. This vetoes that.
def _strip_literals(expr: str) -> str:
    """Blank out the contents of string literals, keeping the delimiters.

    Interpolation is an operation performed *on* a literal, so it is only visible
    once the literal's own contents (which contain the confusing placeholder
    tokens) are removed. `"... %s" % name` becomes `"" % name`; `"... %s", (name,)`
    becomes `"", (name,)`. The first is injection, the second is a bind.
    """
    out, i, n = [], 0, len(expr)
    while i < n:
        c = expr[i]
        if c in "\"'`":
            q = c
            out.append(q)
            i += 1
            while i < n:
                if expr[i] == "\\":
                    i += 2
                    continue
                if expr[i] == q:
                    break
                i += 1
            out.append(q)
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


# Operators that fuse a value into a statement string. Matched against the
# literal-stripped skeleton so placeholder tokens inside the literal cannot
# masquerade as interpolation.
INTERPOLATION_RX = re.compile(
    r"[\"'`]\s*%\s*[\(\w\[]|"          # "" % name   /  "" % (a, b)
    r"[\"'`]\s*\.\s*format\s*\(|"      # "".format(x)
    r"\bf[\"']|"                       # f""
    r"[\"'`]\s*\+|\+\s*[\"'`]|"        # "" + x   /   x + ""
    r"\bSprintf\b|\bString\.format\b|" # Go / Java formatting
    r"[\"'`]\s*\.concat\s*\(|"
    r"[\"'`]\s*<<|\|\|\s*[\"'`]"       # Ruby / SQL concat
)

# Template-literal interpolation lives *inside* the literal, so it is checked
# against the raw expression instead.
TEMPLATE_RX = re.compile(r"\$\{|#\{")

# Bind styles that survive the veto because the placeholder cannot be produced by
# interpolation of the tainted value itself.
STRUCTURAL_BINDS = re.compile(
    r"setString|setInt|setLong|bindParam|PreparedStatement|named_parameters|"
    r"params\s*=|\.bind\s*\(|createQuery\s*\(", re.I)


def _split_top_level_args(args: str) -> List[str]:
    """Split a call's argument text on top-level commas only."""
    args = args.strip()
    if args.startswith("(") and args.endswith(")"):
        args = args[1:-1]
    parts, depth, cur, quote = [], 0, [], None
    for c in args:
        if quote:
            cur.append(c)
            if c == quote:
                quote = None
            continue
        if c in "\"'`":
            quote = c
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            depth -= 1
            cur.append(c)
        elif c == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
    if cur:
        parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


#: A lambda / anonymous function passed as an argument. Its body executes later,
#: in the callee's context, and reads inside it are that callback's inputs -- not
#: inputs to the enclosing call.
_LAMBDA_ARG = re.compile(
    r"""(?x)
    (?: \( [^()]{0,200} \) | \w+ ) \s* (?: -> | =>)      # (a, b) ->   or  x =>
  | \blambda\b [^:]{0,120} :                            # python lambda
  | \bfunc\s*\( [^()]{0,200} \)\s*\{                   # go func literal
  | \bnew\s+\w+\s*\(\s*\)\s*\{                       # java anonymous class
""")


def strip_callback_bodies(args: str) -> str:
    """Remove lambda / callback bodies from a call's argument text.

    `jdbcTemplate.query(SQL, new Object[]{username}, (rs, rowNum) -> new AuthRecord(
         rs.getInt("id"), rs.getString("username"), ...))`

    The row mapper's `rs.getString(...)` calls are OUTPUTS of the query. They sit
    lexically inside the sink call's argument list, so matching source rules
    against the raw argument text credited them as taint sources flowing INTO the
    sink -- and PRISM reported "SQL Injection: db_read reaches sql sink
    jdbcTemplate.query" on the canonical parameterised form. Every
    `query(sql, args, (rs, n) -> ...)` in any codebase reproduces it, so this is
    a defect class rather than one bad row.

    Conservative by construction: only the text from the arrow/`:` to the end of
    that argument is removed, so a tainted value passed BEFORE the callback is
    still visible.
    """
    parts = _split_top_level_args(args)
    if not parts:
        return args
    kept = []
    for part in parts:
        m = _LAMBDA_ARG.search(part)
        kept.append(part[:m.start()] if m else part)
    return ", ".join(p for p in kept if p.strip())


#: The JDBC bind-collection argument shape: a statement, then the values in a
#: separate collection. `new Object[]{...}`, `List.of(...)`, `Arrays.asList(...)`.
_BIND_COLLECTION = re.compile(
    r"new\s+Object\s*\[[^\]]*\]|\bList\.of\s*\(|\bArrays\.asList\s*\(")


def _is_bind_collection_form(args: str, tainted_var: Optional[str]) -> bool:
    """Is the untrusted value bound as a separate argument rather than fused in?

    `jdbcTemplate.query(SQL, new Object[]{username}, mapper)` is parameterised
    however the SQL is spelled: the driver receives the value separately, so it
    cannot have been concatenated into the statement.

    Requires ALL of: a statement argument, a bind collection after it, and the
    tainted variable absent from the statement argument. Dropping the last
    condition would make `query("... " + username, new Object[]{other})` read as
    safe, which is the injection this rule must never bless.
    """
    if not tainted_var:
        return False
    parts = _split_top_level_args(args)
    if len(parts) < 2:
        return False
    if not _BIND_COLLECTION.search(", ".join(parts[1:])):
        return False
    return not re.search(rf"\b{re.escape(tainted_var)}\b", parts[0])


def _veto_false_parameterisation(sans: Set[str], args: str,
                                 tainted_var: Optional[str] = None) -> Set[str]:
    """Decide whether a placeholder token really denotes a bind parameter.

    `cur.execute("... = %s", (name,))` is parameterised: the driver receives the
    value separately. `cur.execute("... = '%s'" % name)` is injection: the value
    is fused into the query text before the driver ever sees it. The token is
    identical in both; only the position of the tainted value differs. Reading the
    second as parameterised makes the scanner treat the vulnerability as its own
    mitigation, which is how the most common Python and Go SQLi idiom goes unseen.
    """
    if "parameterized_query" not in sans:
        return sans
    if STRUCTURAL_BINDS.search(args):
        return sans
    # Java's bind form is a positional array or varargs after the SQL:
    #   query(SQL, new Object[]{username}, mapper)
    #   query(SQL, mapper, username)
    # The SQL argument carries `?` placeholders and no interpolation, and the
    # value travels separately. STRUCTURAL_BINDS did not cover it, so the
    # canonical safe form was not recognised as safe.

    parts = _split_top_level_args(args)
    if not parts:
        return sans
    stmt = parts[0]
    if tainted_var and len(parts) > 1:
        if not re.search(rf"\b{re.escape(tainted_var)}\b", stmt):
            return sans          # taint travels as a separate argument: genuine bind
    if TEMPLATE_RX.search(stmt) or INTERPOLATION_RX.search(_strip_literals(stmt)):
        out = set(sans)
        out.discard("parameterized_query")
        return out
    return sans


_PAYLOAD_FREE_METHOD_RX = "|".join(re.escape(m) for m in R.PAYLOAD_FREE_METHODS)
_PAYLOAD_FREE_FUNC_RX = "|".join(re.escape(m) for m in R.PAYLOAD_FREE_FUNCTIONS)
_PAYLOAD_FREE_ANY_RX = re.compile(
    rf"\.\s*(?:{_PAYLOAD_FREE_METHOD_RX})\s*\(|\b(?:{_PAYLOAD_FREE_FUNC_RX})\s*\(")


def _strip_payload_free(rhs: str, tv: str) -> str:
    """`rhs` with uses of `tv` that cannot carry its CONTENT removed.

    SCOPE: this drops PAYLOAD taint and preserves INFLUENCE. `u.length()`
    carries no string payload but the attacker still controls the number, so a
    quantity-sensitive sink -- `new byte[u.length()]`, an allocation, a loop
    bound, a sleep -- is still attacker-controlled. Those are CWE-400 / CWE-789
    / CWE-409, PRISM has none of those classes today, and this table MUST NOT
    be consulted when the first one is added. See rules.PAYLOAD_FREE_METHODS.


    Taint propagation is textual -- a variable is tainted when a tainted name
    appears anywhere in its right-hand side -- so a predicate or a measurement
    kept taint alive through a value that cannot hold a payload.
    `String.valueOf(u.equals("x"))` is "true" or "false" and was reported as
    Command Injection.

    Only those uses are removed. If `tv` appears anywhere else in the
    expression it still propagates, so `u.isEmpty() ? "a" : u` is still
    tainted -- which is correct, and is why this strips rather than tests.
    """
    # Cheap gate first: two regex substitutions per (tainted variable,
    # assignment) pair is measurable on a large repository -- it cost 36% of
    # spring-boot's wall clock at 990k LOC -- and the overwhelming majority of
    # right-hand sides mention none of these operations at all.
    if not _PAYLOAD_FREE_ANY_RX.search(rhs):
        return rhs
    v = re.escape(tv)
    out = re.sub(rf"\b{v}\s*\.\s*(?:{_PAYLOAD_FREE_METHOD_RX})\s*\([^()]*\)", " ", rhs)
    out = re.sub(rf"\b(?:{_PAYLOAD_FREE_FUNC_RX})\s*\(\s*{v}\s*\)", " ", out)
    return out


class _Walker:
    def __init__(self, path: str, src: bytes, lang: str):
        self.path, self.src, self.lang = path, src, lang
        self.facts = SecurityFacts(
            file=path, language=lang, role=classify_role(path, lang),
            sha256=sha256_of(src), loc_count=src.count(b"\n") + 1)
        self.sinks_by_lang = R.C_SINKS.get(lang, R.C_SINKS.get("python", []))
        self._n = 0
        # Per-function state, initialised here as well as per function.
        #
        # `_objects` was created only when a function body was entered, but
        # module-level code is analysed through the same `_handle_call` path.
        # In Python and JavaScript, calls at module scope are the normal case --
        # `app = Flask(__name__)`, `urlpatterns = [path(...)]`, `app.listen(3000)`
        # -- so the first such call raised AttributeError, the whole file was
        # caught by extract_source's handler, and it silently degraded to regex
        # fallback: no call edges, no objects, no flows. The diagnostic was
        # recorded, but a per-file degradation is invisible in a corpus total.
        self._objects: Dict[str, ObjectUse] = {}
        self._containers = _CM.ContainerModel()
        self._strdefs: Dict[str, str] = {}
        #: Does this file declare a filter/interceptor/security config? Decides
        #: whether a header write it makes is global or route-scoped.
        self._global_header_context = False
        #: Class/file-level response context: @RestController makes every body
        #: in the file JSON unless a handler overrides it. Computed once in
        #: run() because it is a declaration on the type, not on the call.
        self._file_response_context = ("unknown", "")
        self._pending_response_context = ("unknown", "")

    # -- helpers ----------------------------------------------------------- #
    def t(self, node) -> str:
        try:
            return self.src[node.start_byte:node.end_byte].decode("utf8", "replace")
        except Exception as e:
            _D.caught("extract", "node_text_unreadable", e, path=self.path,
                      impact="facts_partial", severity="warning",
                      remediation="Check the file's encoding; PRISM read no text "
                                  "for this node and any fact in it is missing.")
            return ""

    def line(self, node) -> int:
        return node.start_point[0] + 1

    def nid(self, tag: str, *p) -> str:
        self._n += 1
        return f"{tag}:{_fp(self.path, self._n, *p)}"

    # -- main -------------------------------------------------------------- #
    def run(self, root) -> SecurityFacts:
        f = self.facts
        whole = self.src.decode("utf8", "replace")
        self._global_header_context = bool(
            R.GLOBAL_HEADER_CONTEXT.search(whole[:8000]))
        head = whole[:8000]
        # A composed @RestController serialises: resolve it before the text
        # rules, because the composed name is arbitrary and no regex can know it.
        composed = {a for a in R.ANNOTATION_USE.findall(head)
                    for a in COMPOSED_ROOTS.get(a, set())}
        if "RestController" in composed or "ResponseBody" in composed:
            self._file_response_context = (
                "json", "class annotation composes @RestController, so bodies "
                        "are serialised rather than rendered")
        elif R.HTML_RESPONSE.search(head):
            self._file_response_context = ("html_text", "html template or view declared")
        elif R.JSON_RESPONSE.search(head):
            m = R.JSON_RESPONSE.search(head)
            self._file_response_context = (
                "json", f"{m.group(0)!r} -- body is serialised, not rendered")

        # Framework tagging happens at the END of run(), once imports have been
        # collected -- a declaration is what the file imports, not what its text
        # contains.

        # Field names are FILE-scoped, not function-scoped: resetting them per
        # function erased them before any body could use them.
        self._field_names: Set[str] = set()
        # Field names first: they are declared OUTSIDE any function body, so
        # collecting them while walking a body never saw them, and field-mediated
        # taint could not be recognised at all.
        self._collect_field_names(root)

        funcs: List[Tuple[object, Symbol]] = []
        self._collect_funcs(root, funcs, container=None)

        # Module-level code counts as a synthetic symbol so top-level flows aren't lost.
        mod = Symbol(id=self.nid("sym", "<module>"), name="<module>",
                     qualified=f"{self.path}:<module>",
                     loc=Loc(self.path, 1, f.loc_count, "<module>"))
        f.symbols.append(mod)

        for node, sym in funcs:
            f.symbols.append(sym)
            self._analyse_func(node, sym)

        # Line scans run AFTER symbol collection so their facts can name the
        # enclosing function. Running them first left every crypto and secret
        # fact unattributable to a method.
        self._scan_secrets(whole)
        self._scan_crypto(whole)
        self._analyse_module_level(root, mod, [(n.start_byte, n.end_byte) for n, _ in funcs])
        self._class_level_guards(root, funcs)
        self._collect_hierarchy(root)
        self._authz_provenance_guards(whole, funcs)
        self._imports(whole)
        _tag_frameworks(f, whole)
        f.guards = dedupe_guards(f.guards)
        return f

    def _authz_provenance_guards(self, whole, funcs):
        """Inline authorisation checks, judged by what they decide upon.

        Named controls -- @PreAuthorize, checkAccess() -- were already
        extracted. An ordinary `if` that gates a resource on a role was not,
        which left PRISM unable to distinguish a broken authorisation check from
        a correct one: on the diagnostic corpus IDORVulnerability.level3,
        .level4 and .level5 produced byte-identical findings, and level5 is the
        corrected implementation.

        The guard alone cannot tell them apart, because the guard is IDENTICAL
        in all three. What differs is the provenance of the value it tests, so
        that is what gets recorded -- and an unresolved provenance yields a
        guard marked unresolved, never an effective one.
        """
        from . import provenance as _P
        f = self.facts
        for node, name in funcs:
            try:
                body = whole[node.start_byte:node.end_byte]
            except Exception as e:  # prism: observable-via the diagnostic below, which records that this function was not analysed for authz guards
                _D.caught("extract", "authz_body_slice", e, severity="warning",
                          impact="authz_guards_missing", affects=[str(name)],
                          remediation="The function body could not be sliced; "
                                      "authorisation guards in it are not modelled.")  # noqa: E501
                continue
            split = _P.split_signature_and_body(body)
            if split is None:
                continue
            sig, inner, before = split
            line0 = whole[:node.start_byte].count("\n") + 1 + before
            fname = getattr(name, "qualified", None) or getattr(name, "name", None) \
                or str(name)
            try:
                found = _P.find_authz_guards(inner, sig, fname, line0)
            except Exception as e:  # prism: observable-via the diagnostic below; the function simply contributes no authz guard
                _D.caught("extract", "authz_provenance", e, severity="warning",
                          impact="authz_guards_missing", affects=[fname],
                          remediation="Provenance analysis raised on this "
                                      "function; its authorisation checks are "
                                      "not modelled and it is not treated as "
                                      "protected.")
                continue
            for g in found:
                # effect drives suppression elsewhere, so only a guard whose
                # deciding value is server-derived may say `restrict`.
                if g.verdict == _P.SERVER:
                    effect, resolution, why = "restrict", "resolved", ""
                elif g.verdict == _P.ATTACKER:
                    effect, resolution, why = "permit", "ineffective", g.reason
                else:
                    effect, resolution, why = "permit", "unresolved", g.reason
                f.guards.append(Guard(
                    self.nid("g", "authzprov"), "authz", g.expr[:120],
                    Loc(self.path, g.line, func=fname),
                    declarative=False, effect=effect,
                    subject=",".join(g.deciding_values[:4]),
                    scope_kind="method", scope_value=getattr(name, "name", "") or fname,
                    resolution=resolution, ineffective_reason=why[:400],
                    confidence=0.75 if g.verdict != _P.UNKNOWN else 0.4))

    _CLASS_KINDS = {"class_declaration", "class_definition", "class_body",
                    "object_declaration", "interface_declaration",
                    "type_declaration", "impl_item"}

    def _collect_hierarchy(self, root):
        """`class FilesystemProvider(DAVProvider)` -- who extends whom.

        Nothing recorded inheritance at all, so a call through a base-class
        reference (`self._davProvider.get_resource_inst(...)`, where the
        attribute is an unannotated constructor argument) had an untyped
        receiver and no resolvable target. The flow died there even though the
        method is declared on an abstract base and overridden in the same
        repository -- which is the ordinary shape of any framework, and the
        reason a layered application produced no interprocedural flows.

        Names only, and unqualified: this feeds an over-approximate class
        hierarchy whose every use is marked as an assumption, so a wrong edge
        costs confidence rather than correctness.
        """
        for node in _iter(root):
            if node.type not in self._CLASS_KINDS:
                continue
            nm = node.child_by_field_name("name")
            if nm is None:
                continue
            cname = self.t(nm).strip()
            if not cname:
                continue
            body = node.child_by_field_name("body")
            stop = body.start_byte if body is not None else node.end_byte
            bases = []
            for ch in node.children:
                if ch.id == nm.id or ch.start_byte < nm.end_byte or ch.start_byte >= stop:
                    continue
                for tok in _IDENT.findall(self.t(ch)):
                    # A generic parameter or a keyword is not a base type.
                    if tok in ("public", "private", "protected", "final",
                               "abstract", "extends", "implements", "where",
                               "object", "metaclass") or tok == cname:
                        continue
                    if tok not in bases:
                        bases.append(tok)
            if bases:
                prev = self.facts.class_bases.setdefault(cname, [])
                for b in bases:
                    if b not in prev:
                        prev.append(b)

    def _class_level_guards(self, root, funcs):
        """Annotations on the CLASS cover its methods -- ambiguously.

        Only method-level annotations were read, so a controller annotated once
        at the class with @PreAuthorize looked entirely unprotected. Attaching
        them is not enough either: whether a class-level rule reaches a given
        method depends on proxying and on whether a subclass re-declares it, so
        the coverage is recorded as `ambiguous` rather than asserted.
        """
        f = self.facts
        for node in _iter(root):
            if node.type not in self._CLASS_KINDS:
                continue
            annots = self._annotations_near(node)
            if not annots:
                continue
            inside = [sym for n, sym in funcs
                      if node.start_byte <= n.start_byte < node.end_byte]
            if not inside:
                continue
            for annot in annots:
                hit = _G.classify_annotation(annot)
                if hit is None:
                    continue
                kind, effect, subject = hit
                f.guards.append(Guard(
                    self.nid("g", kind + "cls"), kind, _norm_ws(annot)[:80],
                    Loc(self.path, self.line(node)),
                    covers=[s.id for s in inside], declarative=True,
                    effect=effect, subject=subject, scope_kind="class",
                    scope_value=self.t(node).split("{")[0].strip()[:60],
                    resolution=("ambiguous" if effect == "restrict"
                                else "resolved"),
                    confidence=0.6))

    # -- functions --------------------------------------------------------- #
    def _collect_funcs(self, node, out, container: Optional[str]):
        for ch in node.children:
            if ch.type in FUNC_KINDS:
                out.append((ch, self._mk_symbol(ch, container)))
                self._collect_funcs(ch, out, container)
            else:
                nxt = container
                if "class" in ch.type and ch.type.endswith(("declaration", "definition")):
                    nm = self._name_of(ch)
                    nxt = nm or container
                self._collect_funcs(ch, out, nxt)

    def _name_of(self, node) -> str:
        # Grammars expose the declared name as a named field; use it when present,
        # otherwise Java returns the RETURN TYPE and every symbol is mislabelled.
        for field in ("name", "declarator"):
            try:
                ch = node.child_by_field_name(field)
            except Exception as e:
                _D.caught("extract", "tree_field_access_failed", e, path=self.path,
                          impact="facts_partial",
                          remediation="Parser/grammar version mismatch; the "
                                      "symbol name for this node was not read.")
                ch = None
            if ch is not None:
                if ch.type in ("identifier", "simple_identifier", "type_identifier",
                               "property_identifier", "field_identifier"):
                    return self.t(ch)
                inner = self._name_of(ch)
                if inner:
                    return inner
        skip_first_type = node.type in ("method_declaration", "function_declaration")
        seen_type = False
        for ch in node.children:
            if ch.type in ("type_identifier", "generic_type", "array_type",
                           "integral_type", "void_type", "floating_point_type"):
                seen_type = True
                continue
            if ch.type in ("identifier", "simple_identifier", "property_identifier",
                           "field_identifier"):
                if skip_first_type and not seen_type and node.type == "method_declaration":
                    seen_type = True
                    continue
                return self.t(ch)
        return ""

    def _mk_symbol(self, node, container: Optional[str]) -> Symbol:
        name = self._name_of(node) or "<anon>"
        qual = f"{container}.{name}" if container else name
        params: List[str] = []
        # Take the node the grammar *labels* as the parameter list. The previous
        # loop kept the LAST child whose type mentioned "parameter", which is
        # wrong wherever a grammar reuses that node type for something else:
        # in Go a `function_declaration`'s multi-value result is also a
        # `parameter_list`, so every plain Go function reported its RETURN
        # types as its parameters and could never join a call argument to a
        # parameter. Go methods were correct only by accident (their receiver
        # is first, so "last" happened to land on the real list).
        pnode = node.child_by_field_name("parameters")
        if pnode is None:
            skip = {c.id for c in (node.child_by_field_name("receiver"),
                                   node.child_by_field_name("result")) if c is not None}
            for ch in node.children:
                if ch.id in skip:
                    continue
                if "parameter" in ch.type or ch.type in ("formal_parameters", "parameters"):
                    pnode = ch
                    break
        if pnode is not None:
            # Prefer the children the grammar calls parameters. Kotlin emits a
            # default value as siblings of the parameter it belongs to
            # (`parameter`, `=`, `integer_literal`), so a punctuation filter
            # alone turned `mode: Int = 0` into three separate parameters and
            # shifted every later parameter's index.
            entries = [c for c in pnode.children if "parameter" in c.type]
            if not entries:
                entries = [c for c in pnode.children if c.type not in ("(", ")", ",")]
            params = [self.t(x) for x in entries]
            if self.lang == "go":
                params = self._expand_go_params(params)
            params = params[:12]
        annots = self._annotations_near(node)
        sym = Symbol(id=self.nid("sym", qual), name=name, qualified=f"{self.path}:{qual}",
                     loc=Loc(self.path, self.line(node), node.end_point[0] + 1, qual),
                     params=params, annotations=annots)
        blob = " ".join(annots) + " " + (self.t(node)[:400])
        # A PRIVATE method is never invoked by a container, a router or a
        # framework: only application code can call it. Matching an entrypoint
        # rule on it -- because it happens to receive the request object
        # alongside ordinary values -- made every such helper a trust boundary.
        # It also made interprocedural linking skip the helper entirely, on the
        # assumption that an entrypoint's parameters are already sources, so the
        # real flow from its caller was lost as well.
        # Only a real `@` annotation can make a private method container-
        # reachable (an @EventListener, say). `_annotations_near` also returns
        # bare modifiers such as `private`, so a plain truthiness test on
        # `annots` never let this guard fire.
        real_annots = [a for a in annots if a.lstrip().startswith("@")]
        if _PRIVATE_DECL.match(self.t(node)[:200]) and not real_annots:
            sym.is_entrypoint = False
            return sym
        # A repository-declared composed annotation is checked first: it is a
        # stronger, more specific fact than any of the generic shape rules
        # below, and the generic rules cannot see it because it is a cross-file
        # declaration.
        for a in R.ANNOTATION_USE.findall(blob):
            kind = COMPOSED_ENTRYPOINTS.get(a)
            if kind and a not in R.COMPOSABLE_ENTRYPOINTS:
                sym.is_entrypoint = True
                sym.entry_kind = kind
                mm = re.search(r"""["'](/?[^"']*)["']""", blob)
                if mm:
                    sym.route = mm.group(1)
                return sym

        for rx, kind, fw in R.C_ENTRYPOINTS:
            m = rx.search(blob)
            if m:
                sym.is_entrypoint = True
                sym.entry_kind = kind
                if fw not in self.facts.frameworks:
                    self.facts.tag_framework(
                        fw, "entrypoint", rule=rx.pattern, matched=m.group(0),
                        line=getattr(sym.loc, "line", 0) or 0)
                m = re.search(r"""["'](/[^"']*)["']""", blob)
                if m:
                    sym.route = m.group(1)
                mm = re.search(r"@(Get|Post|Put|Delete|Patch)\w*", blob)
                if mm:
                    sym.http_method = mm.group(1).upper()
                break
        return sym

    def _annotations_near(self, node) -> List[str]:
        out = []
        prev = node.prev_sibling
        hops = 0
        while prev is not None and hops < 6:
            if prev.type in ANNOT_KINDS:
                out.append(self.t(prev))
            elif prev.type not in ("comment", "line_comment", "block_comment"):
                break
            prev = prev.prev_sibling
            hops += 1
        for ch in node.children:
            if ch.type in ANNOT_KINDS:
                out.append(self.t(ch))
        return [o.strip() for o in out if o.strip()][:8]

    # -- per-function analysis --------------------------------------------- #
    def _analyse_func(self, node, sym: Symbol):
        f = self.facts
        tainted: Dict[str, str] = {}          # var -> source_id
        applied: Dict[str, Set[str]] = defaultdict(set)   # var -> sanitizers seen
        self._strdefs: Dict[str, str] = {}    # var -> its string-valued definition
        self._types: Dict[str, str] = {}      # var -> declared/constructed type
        # Per-slot container taint (prism/containers.py). Treating a collection
        # as one tainted blob is wrong in both directions: it invents taint for
        # `map.get("other_key")` and misses it for `pb.command(argList)`.
        self._containers = _CM.ContainerModel()
        # var -> ObjectUse, for security-relevant objects whose CONFIGURATION
        # matters. Absence analysis at object granularity: the finding is a call
        # that was never made, which no source-to-sink query can observe.
        self._objects: Dict[str, ObjectUse] = {}

        self._strdefs = {}
        # A function that builds a prompt or consumes a completion is an agent
        # trust boundary: its arguments are attacker-influenceable (a ticket body,
        # a retrieved document) even though no HTTP route reaches it. Detected here
        # rather than in Pass 2 because parameter tainting happens at walk time --
        # promoting the symbol later would leave its parameters untracked and every
        # prompt-injection flow (class 66) unrecorded.
        if not sym.is_entrypoint and AGENT_CALL_RX.search(self.t(node)):
            sym.is_entrypoint = True
            sym.entry_kind = "agent"
            sym.route = "<agent-boundary>"

        if sym.is_entrypoint:
            for p in sym.params:
                v = self._param_name(p)
                if not v or v in ("self", "cls", "this", "ctx", "context"):
                    continue
                why = _param_is_attacker_controlled(p, sym)
                if not why:
                    # A parameter of an entrypoint is NOT automatically a
                    # source. `goodG2BSink(String data, HttpServletRequest
                    # request, ...)` was marked an entrypoint because one
                    # parameter has a servlet type, and then EVERY parameter
                    # became attacker-controlled -- including `data`, which its
                    # only caller sets to a hardcoded string. That is a safe
                    # constant turned tainted by proximity.
                    continue
                sid = self.nid("src", v)
                kind = {"http": "http_param", "queue": "queue_msg",
                        "agent_tool": "tool_result", "graphql": "http_param",
                        "agent": "retrieved_doc",
                        "mobile": "ipc"}.get(sym.entry_kind, "unknown_external")
                f.sources.append(Source(sid, kind, p, Loc(self.path, sym.loc.line,
                                                          func=sym.qualified), var=v,
                                        confidence=0.9 if why == "type" else 0.75,
                                        precision=("object" if why == "type"
                                                   else "value")))
                tainted[v] = sid

        for annot in sym.annotations:
            hit = _G.classify_annotation(annot)
            if hit is None:
                continue
            kind, effect, subject = hit
            f.guards.append(Guard(
                self.nid("g", kind), kind, annot.strip()[:80],
                Loc(self.path, sym.loc.line, func=sym.qualified),
                covers=[sym.id], declarative=True, effect=effect,
                subject=subject, scope_kind="method",
                scope_value=sym.qualified))

        # Parameter types are the single largest source of receiver types:
        # `doPost(HttpServletRequest request, ...)` types `request` for every
        # call made on it. Without them, 33,468 call sites in the OWASP
        # Benchmark had an untyped receiver and could not be classified as
        # internal or external at all.
        # Parameter dependence, tracked for every function -- not only
        # entrypoints. This is what makes a method summary a dataflow result
        # instead of a regex on the return statement.
        self._param_dep = {}
        self._locals = set()
        self._returns = []
        #: Set when a parameter flows somewhere this simple dependence tracker
        #: does not follow -- into a container, a builder receiver, or a field.
        #: The taint engine follows those; parameter dependence does not, and
        #: asserting "does not propagate" while blind to them turned real
        #: vulnerabilities into false negatives.
        self._param_escaped = False
        #: Parameter dependence through collections, using the same value-set
        #: model the taint engine uses. Without it the tracker had to bail to
        #: "unknown" whenever a parameter entered a container, which is most of
        #: the interesting cases.
        self._pd_containers = _CM.ContainerModel()
        for prm in sym.params:
            t, v = _param_type_and_name(prm)
            if t and v:
                self._types.setdefault(v, t)
            pv = self._param_name(prm)
            if pv and pv not in ("self", "cls", "this"):
                self._param_dep[pv] = {pv}
        self._walk_body(node, sym, tainted, applied)
        sym.returns_taint = self._returns_taint(node, sym)

    # Literal-only return detection. Cheap, local, and decisive: if every return
    # in the body is a constant, the method is a taint terminator regardless of
    # what it is handed.
    _RET_RX = re.compile(r"\breturn\b([^;\n]*)")

    def _returns_taint(self, node, sym: Symbol) -> Optional[bool]:
        """Does this method's return value carry its arguments?

        Decided from intra-procedural dataflow first. The previous version
        regexed the return statement and asked only whether it MENTIONED a
        parameter, so a method that assigns a folded constant to a local and
        returns the local reported "unknown" -- and callers treat unknown as
        propagating. That single gap produced a large share of the OWASP
        Benchmark's false positives, because its safe cases are built exactly
        that way.
        """
        dataflow = self._summary_from_dataflow()
        if dataflow is not None:
            return dataflow
        return self._returns_taint_lexical(node, sym)

    def _summary_from_dataflow(self) -> Optional[bool]:
        rets = [r for r in getattr(self, "_returns", []) if r]
        pd = getattr(self, "_param_dep", None)
        if not rets or pd is None:
            return None
        params = {p for p, deps in pd.items() if deps == {p}}
        if not params:
            return None
        if getattr(self, "_param_escaped", False):
            # A parameter reached a container or a builder receiver. The taint
            # engine follows that; this tracker does not, so the honest answer
            # is "unknown", which callers treat as propagating.
            return None
        any_unknown = False
        for expr in rets:
            if _CP.literal_value(expr) is not None:
                continue                       # a literal carries nothing
            names = set(_IDENT.findall(expr))
            if names & set(pd):
                return True                    # depends on a parameter
            # A name we tracked and found parameter-free is clean; a name we
            # never saw is unknown, and unknown must not be read as clean.
            known = set(pd) | getattr(self, "_locals", set())
            if any(n not in known and n not in ("null", "true", "false", "new",
                                                "this", "String", "return")
                   and not n.isupper()
                   for n in names):
                any_unknown = True
        return None if any_unknown else False

    def _returns_taint_lexical(self, node, sym: Symbol) -> Optional[bool]:
        body = self.t(node)
        rets = [m.group(1).strip() for m in self._RET_RX.finditer(body)]
        rets = [r for r in rets if r and r not in ("", ";")]
        if not rets:
            return None
        params = {self._param_name(p) for p in sym.params} - {""}
        literal_only = True
        for r in rets:
            r = r.rstrip(";").strip()
            if re.fullmatch(r'"[^"]*"|\'[^\']*\'|\d+(\.\d+)?|true|false|null|nil|None',
                            r, re.I):
                continue
            literal_only = False
            # Return mentions a parameter (directly or wrapped) -> propagates.
            if any(re.search(rf"\b{re.escape(p)}\b", r) for p in params):
                return True
        return False if literal_only else None

    # Go declares a parameter as `name type` -- the reverse of Java's
    # `type name`. `_last_ident` therefore read every Go parameter's TYPE as
    # its name ("path string" -> "string"), so no Go call argument could ever
    # be matched to a callee parameter by name. `_last_ident` is also used on
    # assignment left-hand sides and on receivers, where the last identifier
    # IS correct, so the ordering rule belongs here and not in that helper.
    _GO_KEYWORDS = frozenset({"func", "map", "chan", "struct", "interface"})

    _NEW_RX = re.compile(r"^new\s+")

    @classmethod
    def _callee_key(cls, callee: str) -> str:
        """The name a call site joins against a callee SYMBOL.

        Construction is a call, and its callee is the type's constructor -- but
        the recorded callee text is `new GenericVulnerabilityResponseBean<>`,
        which can never equal the symbol name
        `GenericVulnerabilityResponseBean`. So a constructor carrying a
        param->sink summary was never joined to the call that fills it, and the
        miss was filed under "callee not in repo" as though the type were a
        library one. Measured on vulnerableapp: 35 of 275 such misses are the
        repository's OWN classes.

        Only the join key is normalised. Constructor SINK rules still match on
        the full text, where `new` is the evidence that a type is being
        constructed.
        """
        t = cls._NEW_RX.sub("", callee.strip())
        t = re.sub(r"<[^>]*>", "", t)          # generic arguments
        t = t.rsplit(".", 1)[-1]               # package or receiver qualifier
        return t.strip()

    def _param_name(self, s: str) -> str:
        if self.lang != "go":
            return self._last_ident(s)
        ids = _IDENT.findall(s.strip())
        if len(ids) < 2:
            # A lone identifier is an UNNAMED parameter -- a bare type, as in
            # `func(string, int)`. Treating "string" as a variable name would
            # invent a binding that the callee never made.
            return ""
        return ids[0]

    def _expand_go_params(self, params):
        """`func f(a, b string)` is ONE declaration binding TWO names.

        Left grouped, `b` had no parameter of its own and every later
        parameter's index was short by one, so argument-to-parameter matching
        silently aimed at the wrong position.
        """
        out = []
        for prm in params:
            if "," not in prm:
                out.append(prm)
                continue
            chunks = [c.strip() for c in prm.split(",")]
            tail = chunks[-1]
            tail_ids = _IDENT.findall(tail)
            if len(tail_ids) < 2 or any(len(_IDENT.findall(c)) != 1 for c in chunks[:-1]):
                out.append(prm)
                continue
            typ = tail[tail.index(tail_ids[0]) + len(tail_ids[0]):].strip()
            for c in chunks[:-1]:
                out.append(f"{c} {typ}".strip())
            out.append(tail)
        return out

    def _last_ident(self, s: str) -> str:
        """The NAME a parameter declaration binds, not its type or its default.

        This returned the last identifier, which is right for Java and C#
        (`final String username`) and wrong for every annotated Python or
        TypeScript parameter:

            "path"                 -> "path"   correct
            "path: str"            -> "str"    the TYPE
            "environ: dict = None" -> "None"   the DEFAULT

        The consequence was silent and large. `param_sinks` looked the name up
        in the taint map, found nothing under "str", and built NO
        parameter->sink summary -- so no annotated Python method could
        participate in an interprocedural flow at all. Measured on the wsgidav
        fixture: `_loc_to_file_path(self, path: str, environ: dict = None)`
        contains the traversal sink and produced an empty summary, while the
        same body with the annotations removed produced one.

        Split on the top-level `=` first (a default can contain anything), then
        on a top-level `:` (an annotation follows the name). Brackets are
        tracked so `Dict[str, int]` and `x=f(a, b)` do not fool it.
        """
        text = s.strip()
        depth = 0
        cut = None
        for i, ch in enumerate(text):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif depth == 0 and ch == "=" and not text[i:i + 2] == "==":
                cut = i
                break
        if cut is not None:
            text = text[:cut]
        depth = 0
        for i, ch in enumerate(text):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif depth == 0 and ch == ":":
                text = text[:i]
                break
        ids = _IDENT.findall(text)
        return ids[-1] if ids else ""

    def _dead_ranges(self, node) -> List[Tuple[int, int]]:
        """Byte ranges of branches that provably never execute.

        `if ((7*42) - num > 200) bar = "K"; else bar = param;` with `num = 86` is
        always true, so the else-branch assignment never happens. Walking it
        taints `bar` and produces an injection finding for code that cannot run.
        Undecidable conditions produce no range and are walked as usual.
        """
        body = self.t(node)
        consts = _CP.collect_constants(body)
        consts = _CP.resolve_const_calls(body, consts)
        # Kept for _handle_assign, which folds ternaries with the same constants.
        self._consts = consts
        if not consts:
            return []
        dead: List[Tuple[int, int]] = []
        for ch in _iter(node):
            if ch.type not in ("if_statement", "if_expression"):
                continue
            try:
                cond_n = ch.child_by_field_name("condition")
                yes = ch.child_by_field_name("consequence")
                no = ch.child_by_field_name("alternative")
            except Exception as e:
                _D.caught("extract", "branch_field_access_failed", e,
                          path=self.path, impact="none",
                          remediation="Branch feasibility not evaluated for this "
                                      "if-statement; both branches walked.")
                continue
            cond = self.t(cond_n) if cond_n is not None else _CP.condition_of(self.t(ch))
            verdict = _CP.evaluate(cond.strip().strip("()") if cond_n is None else cond,
                                   consts)
            if verdict is True and no is not None:
                dead.append((no.start_byte, no.end_byte))
            elif verdict is False and yes is not None:
                dead.append((yes.start_byte, yes.end_byte))
        dead.extend(self._dead_switch_arms(node, consts))
        return dead

    _SWITCH_KINDS = {"switch_statement", "switch_expression"}
    _SWITCH_GROUP = {"switch_block_statement_group", "switch_case",
                     "switch_section", "switch_rule", "switch_entry"}
    _TERMINATOR = re.compile(r"\b(break|return|throw|continue)\b")

    def _dead_switch_arms(self, node, consts) -> List[Tuple[int, int]]:
        """Arms of a switch whose selector is a known constant.

        Java falls through, so an arm after the matching one is only dead if the
        matching arm ends in break/return/throw. Getting that wrong would delete
        a live assignment, so the rule is stated explicitly rather than assumed.
        """
        out: List[Tuple[int, int]] = []
        if not consts:
            return out
        for sw in _iter(node):
            if sw.type not in self._SWITCH_KINDS:
                continue
            cond_n = sw.child_by_field_name("condition")
            sel = self.t(cond_n).strip().strip("()").strip() if cond_n is not None else ""
            if sel not in consts:
                continue
            value = consts[sel]
            groups = [g for g in _iter(sw) if g.type in self._SWITCH_GROUP]
            if not groups:
                continue
            verdicts = []
            for g in groups:
                labels = [self.t(c) for c in g.children
                          if "label" in c.type or c.type in ("case", "default")]
                if not labels:
                    head = self.t(g).split(":")[0] + ":"
                    labels = [head]
                vs = [_CP.case_matches(l, value) for l in labels]
                verdicts.append(True if True in vs else
                                (None if None in vs else False))
            if True not in verdicts:
                continue                      # nothing provably matches
            hit = verdicts.index(True)
            terminated = bool(self._TERMINATOR.search(self.t(groups[hit])))
            for i, g in enumerate(groups):
                if i == hit or verdicts[i] is None and i > hit and not terminated:
                    continue
                if i < hit or terminated:
                    if verdicts[i] is not True:
                        out.append((g.start_byte, g.end_byte))
        return out

    def _walk_body(self, node, sym: Symbol, tainted, applied):
        f = self.facts
        self._consts = {}
        dead = self._dead_ranges(node)
        for ch in _iter(node):
            if dead and any(a <= ch.start_byte < b for a, b in dead):
                continue
            k = ch.type
            if k in ASSIGN_KINDS:
                self._handle_assign(ch, sym, tainted, applied)
            elif k in CALL_KINDS:
                self._handle_call(ch, sym, tainted, applied)
            elif k in CATCH_KINDS:
                self._handle_catch(ch, sym)
            elif k in ANNOT_KINDS and ch.parent is not None and ch.parent.type not in FUNC_KINDS:
                txt = self.t(ch)
                hit = _G.classify_annotation(txt)
                if hit is not None:
                    kind, effect, subject = hit
                    f.guards.append(Guard(
                        self.nid("g", kind), kind, txt[:80],
                        Loc(self.path, self.line(ch), func=sym.qualified),
                        covers=[sym.id], effect=effect, subject=subject,
                        scope_kind="method", scope_value=sym.qualified))
            elif k in ("if_statement", "when_expression", "guard_statement"):
                self._guard_from_branch(ch, sym)
            elif k in ("return_statement", "return_expression"):
                txt = _strip_comments(self.t(ch))
                expr = re.sub(r"^\s*return\s*", "", txt).strip().rstrip(";").strip()
                if getattr(self, "_consts", None) and "?" in expr:
                    expr = _CP.fold_ternary(expr, self._consts)
                self._returns.append(expr)
            elif "field_declaration" in k or k == "property_declaration":
                txt = self.t(ch)
                for fm in re.finditer(r"(\w+)\s*(?:=|;)", txt):
                    nm = fm.group(1)
                    if nm and not nm[:1].isupper() and nm not in (
                            "static", "final", "private", "public", "protected",
                            "transient", "volatile"):
                        self._field_names.add(nm)
                if re.search(r"\bstatic\b", txt) and not re.search(r"\b(final|const|val)\b", txt):
                    f.state.append(StateUse(self.nid("st"), Loc(self.path, self.line(ch),
                                                                func=sym.qualified),
                                            "static_mutable", txt[:60],
                                            synchronized="synchronized" in txt))

    #: `Type var = ...` / `val v: Type = ...` / `v := Type{...}`
    # Types are frequently written fully qualified -- `javax.servlet.http.Cookie
    # cookie = new javax.servlet.http.Cookie(...)`. Anchoring on an uppercase
    # first character matched neither the declaration nor the constructor, so no
    # Cookie was ever tracked. Accept the qualified form and keep the last
    # segment, which is the simple name the rules are written against.
    # A declaration WITHOUT an initialiser -- `String data;` -- is the most
    # common form in real Java, and requiring the text to end at the identifier
    # meant the trailing semicolon defeated the match. Those variables stayed
    # untyped, and every call on them counted as an untyped receiver.
    _DECL_TYPE = re.compile(
        r"^\s*(?:final|const|let|var|val|static|public|private|protected|\s)*"
        r"([A-Za-z_][\w.]*)\s*(?:<[^>]*>)?\s*(?:\[\])?\s+[A-Za-z_]\w*\s*[;]?\s*$")
    _ANNOT_TYPE = re.compile(r":\s*([A-Za-z_][\w.]*)\s*$")
    _CTOR_TYPE = re.compile(
        r"^\s*new\s+([A-Za-z_][\w.]*)|^\s*&?([A-Z][\w.]*)\s*\{")

    def _chain_base_type(self, callee: str) -> str:
        """Type of the object a call is ultimately made on.

        `response.getWriter().println` has `response.getWriter()` as its
        immediate receiver, which is an expression rather than a variable and so
        has no entry in the type map. Walking the chain back to its base
        identifier -- `response`, an HttpServletResponse -- is enough to classify
        the whole chain, and 15,645 call sites in the OWASP Benchmark were
        unclassifiable without it.
        """
        # Remove parenthesised groups rather than truncating at the first "(":
        # `response.getWriter().format` split at the first paren became
        # `response.getWriter`, so the chain walk never saw the second hop and
        # every writer-typed sink stayed typed as the response.
        head = callee
        for _ in range(6):
            nxt = re.sub(r"\([^()]*\)", "", head)
            if nxt == head:
                break
            head = nxt
        if "." not in head:
            return ""
        segs = [x.strip() for x in head.split(".") if x.strip()]
        if not segs:
            return ""
        base = segs[0]
        t = self._types.get(base, "")
        if not t:
            # A capitalised base is a type used statically: `System.getProperty`.
            t = base if base[:1].isupper() else ""
        if not t:
            return ""
        # Walk the chain forward through known framework return types, so
        # `response.getWriter().print` is typed by what getWriter() returns
        # rather than being abandoned as untypable.
        for m in segs[1:-1]:
            nxt = R.C_RETURN_TYPES.get((t, m))
            if not nxt:
                return t if len(segs) == 2 else ""
            t = nxt
        return t

    def _returned_type(self, rhs: str) -> str:
        """Type a call expression yields, using the framework return table."""
        head = rhs.strip().rstrip(";").strip()
        for _ in range(6):
            nxt = re.sub(r"\([^()]*\)", "", head)
            if nxt == head:
                break
            head = nxt
        segs = [x.strip() for x in head.split(".") if x.strip()]
        if len(segs) < 2:
            return ""
        base = segs[0]
        t = self._types.get(base, "") or (base if base[:1].isupper() else "")
        if not t:
            return ""
        for m in segs[1:]:
            nxt = R.C_RETURN_TYPES.get((t, m))
            if not nxt:
                return ""
            t = nxt
        return t

    def _record_type(self, var: str, lhs: str, rhs: str, ch=None, sym=None) -> None:
        """Remember a variable's declared or constructed type.

        Without this, a sink can only be recognised by method name, and
        `pb.start()` is indistinguishable from `thread.start()`. Types are
        recorded per file and deliberately shallow: this is a local inference,
        not a type checker, and it reports nothing when it does not know.
        """
        t = None
        m = self._DECL_TYPE.match(lhs) or self._ANNOT_TYPE.search(lhs)
        if m:
            t = m.group(1)
        if not t and rhs:
            m = self._CTOR_TYPE.match(rhs.strip())
            if m:
                t = m.group(1) or m.group(2)
        if not t and rhs:
            # No declared type and no constructor: infer from what the
            # right-hand side RETURNS. `var w = response.getWriter()` and
            # `PrintWriter w = resp.getWriter()` should type `w` the same way,
            # and an untyped receiver is counted against graph completeness.
            t = self._returned_type(rhs)
        if t:
            short = t.split(".")[-1]
            if not short[:1].isupper():
                return          # `x = y.z` is not a type declaration
            self._types[var] = short
            if short in CONFIGURED_TYPES and var not in self._objects:
                self._objects[var] = ObjectUse(
                    self.nid("obj", var), var, short,
                    Loc(self.path, self.line(ch) if ch is not None else 0,
                        func=sym.qualified if sym is not None else ""))
                self.facts.objects.append(self._objects[var])

    #: `(String) map.get("k")` / `list.get(1)` / `m.getOrDefault(k, d)`
    _CONTAINER_READ = re.compile(
        r"^\s*(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\.\s*"
        r"(get|getOrDefault|opt|getString|getValue|getProperty|getAttribute|"
        r"item|at|fetch|elementAt)\s*\(([^()]*)\)")

    #: Constructs whose body executes only sometimes.
    _COND_KINDS = {
        "if_statement", "if_expression", "else_clause", "switch_statement",
        "switch_expression", "switch_block", "switch_block_statement_group",
        "case_statement", "when_expression", "when_entry", "ternary_expression",
        "conditional_expression", "for_statement", "enhanced_for_statement",
        "while_statement", "do_statement", "for_in_statement", "for_of_statement",
        "for_range_clause", "range_clause", "try_statement", "catch_clause",
        "except_clause", "guard_statement", "labeled_statement",
    }

    def _is_conditional(self, node) -> bool:
        """True when this node executes only under some condition.

        Walks up to the enclosing function. An assignment inside any branching
        or looping construct cannot be assumed to overwrite what came before it.
        """
        n = getattr(node, "parent", None)
        depth = 0
        while n is not None and depth < 40:
            if n.type in FUNC_KINDS:
                return False
            if n.type in self._COND_KINDS:
                return True
            n = getattr(n, "parent", None)
            depth += 1
        return False

    def _call_result_is_discarded(self, node) -> bool:
        """True when a call is its own statement, so its value is thrown away."""
        parent = getattr(node, "parent", None)
        return parent is not None and parent.type in (
            "expression_statement", "statement_expression")

    def _guard_from_branch(self, ch, sym):
        """A conditional is a guard only if its branch prevents the guarded work.

        `if (!request.isUserInRole("admin")) { log.warn(...); }` uses a real
        authorization API and stops nothing. Recording it as a control is a
        false-safe, because a guard suppresses a finding.
        """
        f = self.facts
        cond_n = ch.child_by_field_name("condition")
        cond = self.t(cond_n) if cond_n is not None else self.t(ch)[:200]
        hit = _G.classify_check(cond)
        if hit is None:
            return
        kind, subject = hit
        yes = ch.child_by_field_name("consequence")
        branch = self.t(yes) if yes is not None else ""
        ok, why = _G.branch_is_effective(branch)
        f.guards.append(Guard(
            self.nid("g", kind), kind, cond.strip()[:80],
            Loc(self.path, self.line(ch), func=sym.qualified),
            covers=[sym.id], declarative=False, effect="restrict",
            subject=subject, scope_kind="method", scope_value=sym.qualified,
            ineffective_reason="" if ok else why))

    _FIELD_DECL_KINDS = ("field_declaration", "property_declaration",
                         "field_definition", "public_field_definition",
                         "const_declaration", "var_declaration")

    def _collect_field_names(self, root) -> None:
        for node in _iter(root):
            if not any(k in node.type for k in ("field_declaration",
                                                "property_declaration",
                                                "field_definition")):
                continue
            txt = _strip_comments(self.t(node))
            for fm in re.finditer(r"\b(\w+)\s*(?:=|;|,)", txt):
                nm = fm.group(1)
                if (nm and not nm[:1].isupper()
                        and nm not in ("static", "final", "private", "public",
                                       "protected", "transient", "volatile",
                                       "const", "let", "var", "readonly")):
                    self._field_names.add(nm)

    def _lhs_field(self, lhs: str, var: str) -> str:
        """Field name being assigned, or "" when the target is a local."""
        m = re.match(r"^\s*(?:this|self)\s*\.\s*(\w+)", lhs)
        if m:
            return m.group(1)
        return var if var in getattr(self, "_field_names", ()) else ""

    def _handle_assign(self, ch, sym, tainted, applied):
        txt = self.t(ch)
        lhs = txt.split("=")[0] if "=" in txt else txt
        var = self._last_ident(lhs)
        rhs = txt.split("=", 1)[1] if "=" in txt else ""
        if not var:
            return
        self._record_type(var, lhs, rhs, ch, sym)
        # `bar = (7*18) + num > 200 ? "constant" : param;` with num=106 always
        # takes the constant. Folding first means the dead branch's tainted
        # operand is not even visible to the taint scan below.
        if "?" in rhs and getattr(self, "_consts", None):
            rhs = _CP.fold_ternary(rhs.rstrip(";").strip(), self._consts)
        # Remember string-valued definitions. Without this, `q = "SELECT..." + id;
        # execute(q)` reaches the oracle as `execute(q)` and can never be adjudicated
        # -- which is exactly the shape most real SQLi takes.
        r = rhs.strip()
        is_string_expr = (
            bool(re.match(r"""^[a-zA-Z]{0,2}["'`]""", r))          # literal / f-string
            and not re.match(r"""^\w+\s*\(""", r))                # not a call result
        if is_string_expr and len(r) < 600:
            self._strdefs[var] = r
        for rx, kind in R.C_SOURCES:
            if rx.search(rhs):
                sid = self.nid("src", var)
                self.facts.sources.append(
                    Source(sid, kind, rhs.strip()[:120],
                           Loc(self.path, self.line(ch), func=sym.qualified), var=var))
                tainted[var] = sid
                # A source assigned straight into a FIELD leaves this method's
                # scope. Recorded here too, because this branch returns early
                # and would otherwise skip the field bookkeeping below.
                _lf = self._lhs_field(lhs, var)
                if _lf:
                    _e = (_lf, sid, ())
                    if _e not in sym.field_writes:
                        sym.field_writes.append(_e)
                return
        # Parameter dependence follows the SAME right-hand side the taint scan
        # sees -- already ternary-folded and inside a live branch -- so
        # `bar = cond ? "K" : param` with a decidable cond correctly loses its
        # dependence on `param`.
        pd = getattr(self, "_param_dep", None)
        if pd is not None:
            # Every assigned local is recorded, so a summary can tell
            # "tracked and parameter-free" from "never seen". Treating the two
            # alike made every clean local look unknown, and unknown is read as
            # propagating.
            self._locals.add(var)
            dep = set()
            for pv, ps in list(pd.items()):
                if pv != var and re.search(rf"\b{re.escape(pv)}\b", rhs):
                    dep |= ps
            if dep:
                pd[var] = dep
            elif var in pd:
                # An unconditional assignment from something with no parameter
                # dependence overwrites it. Conditional assignments must not.
                if not self._is_conditional(ch):
                    pd.pop(var, None)

        # A tainted value stored in a FIELD leaves this method's local scope
        # entirely. Recording the write lets Pass 2 join it to a read in a
        # sibling method of the same class.
        lhs_field = self._lhs_field(lhs, var)
        if lhs_field:
            for tv, sid in list(tainted.items()):
                if re.search(rf"\b{re.escape(tv)}\b", rhs):
                    entry = (lhs_field, sid,
                             tuple(sorted(applied.get(tv, set()))))
                    if entry not in sym.field_writes:
                        sym.field_writes.append(entry)
                    break

        for rx, san in R.C_SANITIZERS:
            if rx.search(rhs):
                applied[var].add(san)
        applied[var] = _veto_false_parameterisation(applied[var], rhs)

        # Reading a container at a literal key or index: taint depends on that
        # slot, not on whether the container ever held anything tainted.
        mk = self._CONTAINER_READ.match(rhs.strip())
        if mk:
            cname, meth, inner = mk.group(1), "." + mk.group(2), mk.group(3)
            pd1 = getattr(self, "_param_dep", None)
            if pd1 is not None:
                pk, pdep = self._pd_containers.read(cname, meth,
                                                    _split_args(inner))
                if pk:
                    self._locals.add(var)
                    if pdep:
                        pd1[var] = set(pdep.split(","))
                    else:
                        pd1.pop(var, None)
            known, sid = self._containers.read(cname, meth, _split_args(inner))
            if known:
                if sid:
                    tainted[var] = sid
                    applied[var] |= applied.get(cname, set())
                else:
                    tainted.pop(var, None)
                return

        for tv, sid in list(tainted.items()):
            if re.search(rf"\b{re.escape(tv)}\b", _strip_payload_free(rhs, tv)):
                tainted[var] = sid
                applied[var] |= applied.get(tv, set())
                # Record the call the taint passed through. Whether that callee
                # actually forwards its argument is a cross-file question, so it
                # is answered in Pass 2 where the whole symbol table exists;
                # here we only note which call to ask about.
                for m in re.finditer(r"([A-Za-z_][\w\.]*)\s*\(", rhs):
                    nm = m.group(1).split(".")[-1]
                    if nm and nm != tv:
                        applied[var].add(f"via:{nm}")
                break
        else:
            # No tainted value on the right-hand side and no source matched, so
            # this assignment overwrites whatever the variable held. Taint used
            # to survive `bar = param; bar = "safe";` forever, because nothing
            # ever removed a variable from the tainted set.
            #
            # But only an UNCONDITIONAL assignment overwrites. `if (param ==
            # null) param = "";` is a null-guard, not a sanitiser: it runs only
            # when the value was absent, and treating it as a kill deleted real
            # SQL-injection flows (measured: sqli TPR 81.2% -> 68.8%).
            if var in tainted and rhs.strip() and not self._is_conditional(ch):
                tainted.pop(var, None)
                applied.pop(var, None)

    def _response_context_for(self, full: str, sym):
        """What a body written here is interpreted as.

        Handler-level evidence beats file-level: a @RestController class with one
        method declaring `produces = "text/html"` renders HTML on that route.
        `unknown` is returned honestly rather than defaulted -- defaulting to
        html re-creates the false positive this exists to remove, and defaulting
        to safe hides real ones.
        """
        blob = " ".join(getattr(sym, "annotations", []) or []) + " " + full
        if R.FILE_RESPONSE.search(blob):
            return ("file", "byte/stream body or Content-Disposition")
        if R.HTML_RESPONSE.search(blob):
            return ("html_text", "html template, view or text/html declared")
        if R.JSON_RESPONSE.search(blob):
            m = R.JSON_RESPONSE.search(blob)
            return ("json", f"{m.group(0)!r} on the handler")
        return self._file_response_context

    def _record_response_header(self, full: str, sym, recv_type: str = "",
                                recv_var: str = "", line: int = 0) -> None:
        """Record a response header write with enough context to judge scope.

        Scope is the part that matters and the part PRISM was getting wrong. A
        header set inside one @RequestMapping method covers that route; one set
        in a Filter, an interceptor or a Spring Security config covers every
        response. Reporting "no CSP configured" from route-scoped evidence is a
        different claim from the one the evidence supports.
        """
        from .model import ResponseHeaderWrite
        text = full.replace("\n", " ")
        for rx, shape in R.RESPONSE_HEADER_WRITES:
            m = rx.search(text)
            if not m:
                continue
            name = (m.group(1) or "").strip().lower()
            rest = (m.group(2) if m.lastindex and m.lastindex >= 2 else "") or ""
            vm = re.match(r"""\s*["']([^"']*)["']""", rest)
            value = vm.group(1) if vm else ""
            origin = "literal" if vm else ("dynamic" if rest.strip() else "unknown")

            # A header set inside a filter, interceptor, security config or
            # middleware applies to every response; one set inside a handler
            # applies to that route. Judged from the file's own declarations,
            # computed once per file in run().
            scope = "global" if self._global_header_context else "route"

            self.facts.response_headers.append(ResponseHeaderWrite(
                id=self.nid("hdr", name), name=name, value=value,
                value_origin=origin, name_origin="literal",
                api=text.split("(")[0][-60:].strip(),
                response_object=recv_var or recv_type,
                scope=scope, route=getattr(sym, "route", "") or "",
                symbol=getattr(sym, "qualified", ""),
                loc=Loc(self.path, line)))
            return

    def _handle_call(self, ch, sym, tainted, applied):
        f = self.facts
        callee = self._callee(ch)
        args = self._args_text(ch)
        resolved = self._resolve_strdef(args)
        full = f"{callee}({resolved})"
        sym.calls.append(callee)
        sym.call_types.append(self._chain_base_type(callee))

        # Callback bodies are stripped for SOURCE matching only.
        #
        # A row mapper's `rs.getString(...)` reads sit lexically inside
        # `jdbcTemplate.query(...)`'s argument list, and matching source rules
        # against the raw text credited them as taint flowing INTO the query
        # they came from -- PRISM reported "SQL Injection: db_read reaches sql
        # sink jdbcTemplate.query" on the canonical parameterised form.
        #
        # It must NOT be stripped for guards and sanitizers. Spring Security's
        # configuration lives inside exactly such a lambda --
        # `http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())`
        # -- and stripping it there lost a real protection and, worse, an
        # anti-guard (`permitAll`), which is a false-SAFE. Reads inside a
        # callback are that callback's inputs; DECLARATIONS inside one are still
        # declarations about this call.
        full_for_sources = f"{callee}({strip_callback_bodies(resolved)})"
        for rx, kind in R.C_SOURCES:
            if rx.search(full_for_sources):
                sid = self.nid("src", callee)
                f.sources.append(Source(sid, kind, full_for_sources[:120],
                                        Loc(self.path, self.line(ch), func=sym.qualified)))
                break

        # A filter-chain rule is route-scoped, and whether its pattern covers a
        # given handler is not decidable from the chain alone.
        # A security lambda is one expression; truncating it drops later
        # rules in the same chain.
        chain = _G.classify_chain(full[:4000])
        if chain:
            for kind, effect, subject, sk, sv, seg in chain:
                # The mechanism is the matched SEGMENT, not the whole chain: a
                # 600-character lambda truncated to 120 hid the very rule the
                # guard was derived from.
                f.guards.append(Guard(
                    self.nid("g", kind + sv), kind, _norm_ws(seg)[:120],
                    Loc(self.path, self.line(ch), func=sym.qualified),
                    covers=[sym.id], declarative=True, effect=effect,
                    subject=subject, scope_kind=sk, scope_value=sv,
                    resolution=("ambiguous" if sk == "route"
                                and effect == "restrict" else "resolved"),
                    confidence=0.6 if sk == "route" else 0.8))
        else:
            # An encoder or validator applied at a statement guards that
            # statement, not the method.
            st = _G.classify_statement_guard_full(full[:200])
            if st is not None:
                kind, subject, contexts, bad = st
                f.guards.append(Guard(
                    self.nid("g", kind), kind, full[:80],
                    Loc(self.path, self.line(ch), func=sym.qualified),
                    covers=[sym.id], declarative=False,
                    # An encoder that neutralises nothing is recorded as
                    # INEFFECTIVE, not dropped: "we saw an encoder and it does
                    # not protect you" is more useful than silence, and an
                    # ineffective control must never suppress.
                    effect="ineffective" if bad else "restrict",
                    subject=subject, contexts=list(contexts),
                    resolution="resolved" if not bad else "ineffective",
                    ineffective_reason=bad,
                    scope_kind="statement", scope_value=callee))
            elif _G.classify_check(full[:200]) is not None and \
                    self._call_result_is_discarded(ch):
                # A check whose result is thrown away protects nothing. Recording
                # it as ineffective keeps it visible without letting it suppress.
                kind, _ = _G.classify_check(full[:200])
                f.guards.append(Guard(
                    self.nid("g", kind), kind, full[:80],
                    Loc(self.path, self.line(ch), func=sym.qualified),
                    covers=[sym.id], declarative=False, effect="restrict",
                    scope_kind="statement", scope_value=callee,
                    ineffective_reason="result of the check is discarded"))

        # Receiver of `a.b.m(...)` is `a.b`; used for type lookup and for
        # propagating taint into builder/container objects.
        recv = callee.rsplit(".", 1)[0] if "." in callee else ""
        recv_var = self._last_ident(recv) if recv else ""
        # Use the SAME chain walk that types call_types. The sink check used a
        # weaker computation -- the declared type of the last identifier -- so
        # `response.getWriter().format` looked up the type of `getWriter` and
        # found nothing, and every writer-typed sink was missed.
        recv_type = self._chain_base_type(callee) or (
            self._types.get(recv_var, "") if recv_var else "")

        # Taint propagation into the receiver. `argList.add("echo " + param)`
        # taints argList; `pb.command(argList)` then taints pb. Restricted to a
        # curated method set so that `logger.info(tainted)` does not taint the
        # logger.
        if recv_var and (R.C_CONTAINER_MUTATORS.search(callee)
                         or R.C_BUILDER_CONFIG.search(callee)):
            arg_sid, arg_var = None, None
            for tv, sid in list(tainted.items()):
                if tv != recv_var and re.search(rf"\b{re.escape(tv)}\b", args):
                    arg_sid, arg_var = sid, tv
                    break
            pd0 = getattr(self, "_param_dep", None)
            if pd0 is not None and recv_var:
                dep = set()
                for pv, ps in pd0.items():
                    if pv != recv_var and re.search(rf"\b{re.escape(pv)}\b", args):
                        dep |= ps
                if R.C_CONTAINER_MUTATORS.search(callee):
                    # A container remembers WHICH slot the parameter went into.
                    self._pd_containers.mutate(
                        recv_var, callee, _split_args(args),
                        ",".join(sorted(dep)) if dep else None)
                    whole = self._pd_containers.container_taint(recv_var)
                    if whole:
                        pd0[recv_var] = set(whole.split(","))
                    else:
                        pd0.pop(recv_var, None)
                elif dep:
                    # A builder receiver: we do not model its internals, so the
                    # dependence is real but its shape is unknown.
                    pd0[recv_var] = dep
                    self._param_escaped = True
            # Clean mutations are recorded too: `list.add("safe")` occupies a
            # slot, and skipping it shifts every later index.
            self._containers.mutate(recv_var, callee, _split_args(args), arg_sid)
            whole = self._containers.container_taint(recv_var)
            if whole:
                tainted[recv_var] = whole
                if arg_var:
                    applied[recv_var] |= applied.get(arg_var, set())
            else:
                tainted.pop(recv_var, None)

        # Object configuration: record every call made on a tracked object, and
        # note the call that hands it off (response.addCookie(cookie)).
        meth = callee.rsplit(".", 1)[-1] if "." in callee else callee
        if recv_var and recv_var in self._objects:
            ob = self._objects[recv_var]
            ob.methods.append(meth)
            ob.method_args[meth] = args[:80]
        for v, ob in self._objects.items():
            spec = CONFIGURED_TYPES.get(ob.type, {})
            if meth in spec.get("commit", ()) and \
                    (recv_var == v or re.search(rf"\b{re.escape(v)}\b", args)):
                ob.committed_by = callee
                ob.commit_loc = Loc(self.path, self.line(ch), func=sym.qualified)

        # Which argument positions carry tainted data? Recorded at every call,
        # because the callee may be defined in another file and only Pass 2 can
        # join this against its parameter summary.
        if tainted:
            _parts = _split_args(args)
            for _i, _a in enumerate(_parts):
                for _tv, _sid in tainted.items():
                    if re.search(rf"\b{re.escape(_tv)}\b", _a):
                        _entry = (self._callee_key(callee), _i, _sid,
                                  tuple(sorted(applied.get(_tv, set()))))
                        if _entry not in sym.tainted_call_args:
                            sym.tainted_call_args.append(_entry)
                        break

        # Which argument positions carry one of MY OWN parameters? Recorded at
        # every call, whether or not anything local is tainted: this is what
        # lets a summary cross more than one call boundary. `mid(path)` calling
        # `leaf(path)` builds no sink of its own, so without this `mid` had an
        # EMPTY summary and a caller passing tainted data into `mid` produced no
        # flow, even with `leaf`'s summary sitting right there in the table.
        _pdz = getattr(self, "_param_dep", None)
        if _pdz:
            _pnames = [self._param_name(x) for x in sym.params]
            _cname = self._callee_key(callee)
            for _i, _a in enumerate(_split_args(args)):
                for _pv, _deps in _pdz.items():
                    if not re.search(rf"\b{re.escape(_pv)}\b", _a):
                        continue
                    for _origin in _deps:
                        if _origin not in _pnames:
                            continue
                        _pe = (_origin, _pnames.index(_origin), _cname, _i,
                               tuple(sorted(applied.get(_pv, set()))))
                        if _pe not in sym.param_calls:
                            sym.param_calls.append(_pe)
                    break

        sink_kind = None
        # Constructor sinks: `new java.io.File(param)` names its type in the
        # expression itself, which is stronger evidence than any method name.
        for crx, ckind in R.C_CONSTRUCTOR_SINKS:
            if crx.search(_strip_literals(full[:200])):
                sink_kind = ckind
                break
        # Type-driven sinks next: they are the precise ones.
        if recv_type:
            for trx, mrx, kind in R.C_TYPE_SINKS:
                if trx.search(recv_type) and mrx.search(callee):
                    sink_kind = kind
                    break
        if sink_kind is None:
            # Name/text rules. Text matching runs over the LITERAL-STRIPPED form:
            # `System.out.println("...java.lang.ProcessBuilder...")` used to match
            # the exec rule on the contents of its own string literal.
            stripped = _strip_literals(full[:400])
            for rx, kind, argi in self.sinks_by_lang:
                if rx.search(callee) or (argi == -1 and rx.search(stripped)):
                    sink_kind = kind
                    break
        # Response header writes are recorded as first-class facts regardless of
        # whether they also become a sink: a presence check needs the header
        # NAME and whether it was a literal, which an expression string cannot
        # be re-parsed for reliably at query time.
        self._record_response_header(full, sym, recv_type, recv_var, self.line(ch))
        self._pending_response_context = self._response_context_for(full, sym)

        if sink_kind is None:
            return

        sk_id = self.nid("snk", callee)
        _ctx, _basis = (self._pending_response_context
                        if sink_kind == "response_body"
                        else ("unknown", ""))
        f.sinks.append(Sink(sk_id, sink_kind, callee, full[:160],
                            Loc(self.path, self.line(ch), func=sym.qualified),
                            response_context=_ctx, context_basis=_basis))


        sans: Set[str] = set()
        for rx, san in R.C_SANITIZERS:
            if rx.search(args):
                sans.add(san)

        hit: Optional[str] = None
        hit_var: Optional[str] = None
        for tv, sid in tainted.items():
            if re.search(rf"\b{re.escape(tv)}\b", args):
                hit = sid
                hit_var = tv
                sans |= applied.get(tv, set())
                break
        # A sink can carry its tainted value in the RECEIVER rather than the
        # arguments: `pb.start()` takes no arguments at all, and the taint that
        # matters arrived earlier via `pb.command(argList)`.
        if hit is None and recv_var and recv_var in tainted:
            hit = tainted[recv_var]
            hit_var = recv_var
            sans |= applied.get(recv_var, set())
        # Position-aware: only meaningful once we know which variable is tainted.
        # The Java bind-array form carries no `?` in the visible argument text
        # when the statement is a named constant, so the placeholder rule never
        # fired and the canonical safe form read as injection. Recognised
        # narrowly and explicitly rather than by loosening the placeholder rule,
        # which on the first attempt cost 241 true positives on the development
        # corpus (recall 86.5% -> 69.5%) by marking real injections parameterised.
        if sink_kind in ("sql", "nosql") and _is_bind_collection_form(args, hit_var):
            sans.add("parameterized_query")
        sans = _veto_false_parameterisation(sans, args, hit_var)
        # A field read INTO a sink. Joined in Pass 2 against writes elsewhere
        # in the same class.
        for _fn in getattr(self, "_field_names", ()):
            if _fn in tainted:
                continue            # already covered by local taint
            if re.search(rf"(?:\bthis\s*\.\s*)?\b{re.escape(_fn)}\b", args):
                _e = (_fn, sk_id, sink_kind, tuple(sorted(sans)))
                if _e not in sym.field_reads:
                    sym.field_reads.append(_e)

        # Parameter -> sink summary. Placed after `sans` is computed: the
        # summary must carry the sanitizers applied on the way to the sink. If one of this method's own parameters
        # reaches this sink, a caller passing tainted data into that position
        # has a real flow, even though the source and the sink are in different
        # methods.
        pdz = getattr(self, "_param_dep", None)
        if pdz:
            pnames = [self._param_name(x) for x in sym.params]
            for pv, deps in pdz.items():
                if not re.search(rf"\b{re.escape(pv)}\b", args):
                    continue
                for origin in deps:
                    idx = pnames.index(origin) if origin in pnames else -1
                    # Carry the sanitizers applied on the way to this sink.
                    # Without them an interprocedural flow ignores encoding done
                    # INSIDE the callee, and every helper that safely encodes
                    # its argument becomes a false positive.
                    entry = (origin, idx, sink_kind, sk_id,
                             tuple(sorted(sans | applied.get(pv, set()))))
                    if entry not in sym.param_sinks:
                        sym.param_sinks.append(entry)
        if hit is None:
            # Same callback rule as the named-source path above: a read inside a
            # row mapper is that callback's input, not this call's.
            args_for_sources = strip_callback_bodies(args)
            for rx, kind in R.C_SOURCES:
                if rx.search(args_for_sources):
                    # A value read FROM a result set cannot be an input TO the
                    # query that produced it. This is temporal, not lexical, so
                    # it holds however the callback is written -- a row mapper,
                    # an anonymous class, or a method reference resolved later.
                    if kind == "db_read" and sink_kind in ("sql", "nosql"):
                        break
                    hit = self.nid("src", "inline")
                    f.sources.append(Source(hit, kind, args_for_sources[:120],
                                            Loc(self.path, self.line(ch), func=sym.qualified)))
                    break
        if hit is None:
            return

        gl = [g.kind for g in f.guards if sym.id in g.covers]
        f.flows.append(Flow(self.nid("flw"), hit, sk_id, sink_kind, sorted(sans),
                            sorted(set(gl)), Loc(self.path, self.line(ch), func=sym.qualified),
                            path=[sym.id]))

    def _resolve_strdef(self, args: str) -> str:
        """Substitute recorded string definitions into a call's arguments.

        Previously this only fired when the WHOLE argument list was one
        identifier, so `statement.execute(sql)` resolved but
        `statement.execute(sql, RETURN_GENERATED_KEYS)` did not -- and neither
        did `response.getWriter().println(bar)` once the writer chain was in
        play. The sink expression then reached the oracle as an opaque variable
        name, which can only be adjudicated `inconclusive`: 193 vulnerable SQL
        cases and 209 XSS cases on the development corpus, all of them certain,
        none of them able to reach the blocking tier.

        Each top-level argument is now resolved independently.
        """
        defs = getattr(self, "_strdefs", {})
        if not defs:
            return args
        inner = args.strip()
        while inner.startswith("(") and inner.endswith(")"):
            inner = inner[1:-1].strip()
        if inner in defs:
            return defs[inner]
        parts = _split_args(inner)
        if not parts:
            return args
        changed = False
        out = []
        for part in parts:
            p = part.strip()
            if p in defs:
                out.append(defs[p])
                changed = True
            else:
                out.append(part)
        return ", ".join(out) if changed else args

    def _handle_catch(self, ch, sym):
        txt = self.t(ch)
        body = txt[txt.find("{"):] if "{" in txt else txt
        empty = len(re.sub(r"[\s{}();]|catch|except|pass|rescue|end", "", body)) < 3
        # Returning null from a catch is sloppy, not fail-open. Only an explicit
        # affirmative result -- or an allow-shaped identifier -- counts.
        fail_open = bool(re.search(
            r"return\s+(true|True|1)\s*[;\n]|"
            r"return\s+\w*(authoriz|authentic|permit|allow|grant|valid)\w*\s*[;\n]|"
            r"(is_?authoriz\w*|is_?authentic\w*|allowed|permitted)\s*=\s*(true|True|1)",
            body, re.I))
        swallows = empty or bool(re.search(r"^\s*(pass|;|//.*|#.*)\s*$", body.strip()[:40]))
        self.facts.exceptions.append(ExceptionHandler(
            self.nid("exc"), Loc(self.path, self.line(ch), func=sym.qualified),
            caught=txt[:60], body_empty=empty, swallows=swallows, fail_open=fail_open))

    # -- module level ------------------------------------------------------- #
    def _analyse_module_level(self, root, mod: Symbol, spans):
        """Top-level statements only. Anything inside an already-analysed function
        body is skipped -- in Python the function hides under `decorated_definition`,
        so a naive type check re-walks every handler and doubles every finding."""
        tainted: Dict[str, str] = {}
        applied: Dict[str, Set[str]] = defaultdict(set)
        self._strdefs = {}

        def covered(n) -> bool:
            return any(a <= n.start_byte and n.end_byte <= b for a, b in spans)

        def visit(n, depth=0):
            if n.type in FUNC_KINDS or covered(n) or depth > 12:
                return
            # Container that wraps an analysed function (decorated_definition in
            # Python, expression_statement -> call -> arrow_function in JS):
            # descend instead of walking, or the whole handler is analysed twice.
            if any(n.start_byte <= a and b <= n.end_byte for a, b in spans):
                for sub in n.children:
                    visit(sub, depth + 1)
                return
            self._walk_body(n, mod, tainted, applied)

        for ch in root.children:
            if "class" in ch.type and ch.type.endswith(("declaration", "definition")):
                continue
            visit(ch)

    def _callee(self, node) -> str:
        """Text of everything before the argument list.

        Java and Kotlin expose a call as (object '.' name arguments), so taking
        only the first child yields the *receiver* and silently discards the
        method: `pg.query(...)` became `pg`, and matched no sink rule. That failure
        is invisible in testing whenever the receiver happens to match a rule on
        its own (`jdbcTemplate.query` did), so it looks like it works until a repo
        names its handle something ordinary. Joining every child before the
        arguments reconstructs the qualified callee across all grammars, since
        Python, Go and JS keep the whole callee in one child anyway.
        """
        parts: List[str] = []
        for ch in node.children:
            if ch.type in ("argument_list", "arguments", "value_arguments",
                           "call_suffix", "("):
                break
            if ch.type == ",":
                continue
            # Comments must not be concatenated into the callee. Newlines are
            # collapsed below, so a `//` comment inside a chained expression
            # would swallow every subsequent segment -- which silently deleted
            # every Spring Security filter-chain rule written with an inline
            # comment, because the rule text ended up inside the comment.
            if "comment" in ch.type:
                continue
            txt = _strip_comments(self.t(ch))
            # Children are joined without a separator so that `pb`, `.`, `start`
            # reconstructs `pb.start`. A bare keyword must not be glued to the
            # next token: `new` + `java.io.File` became `newjava.io.File`, and
            # every constructor sink rule missed it.
            if parts and re.fullmatch(r"[A-Za-z_]\w*", parts[-1].strip()) and \
                    re.match(r"[A-Za-z_]", txt.strip()):
                parts.append(" ")
            parts.append(txt)
        callee = "".join(parts).replace("\n", " ").strip()
        return (callee or _strip_comments(self.t(node))[:60])[:120]

    def _args_text(self, node) -> str:
        # Comments are stripped BEFORE newlines are collapsed. Collapsing first
        # lets a `//` comment swallow the rest of a multi-line argument -- which
        # silently deleted every filter-chain rule written after an inline
        # comment, at every nesting level of the expression.
        for ch in node.children:
            if ch.type in ("argument_list", "arguments", "value_arguments",
                           "parenthesized_expression", "call_suffix"):
                return _strip_comments(self.t(ch)).replace("\n", " ")[:2000]
        return _strip_comments(self.t(node))[:2000]

    # -- non-AST scans ------------------------------------------------------ #
    def _scan_secrets(self, whole: str):
        for i, ln in enumerate(whole.splitlines(), 1):
            if len(ln) > 800:
                continue
            for rx, kind in R.C_SECRETS:
                m = rx.search(ln)
                if not m:
                    continue
                val = (m.group(len(m.groups())) if m.groups() else m.group(0)) or ""
                if R.SECRET_ALLOWLIST.search(ln):
                    continue
                e = entropy(val)
                # A regex says a candidate LOOKS like a secret. Whether it IS one
                # is a separate question, answered structurally in keymat: a PEM
                # header with no body is a delimiter, "AES/ECB/PKCS5Padding" is a
                # transformation name, and a path ending in /keys/ says where a
                # key lives rather than holding one. Reporting the match itself
                # is how a published delimiter string became a critical blocking
                # finding at confidence 0.95.
                verdict = _KM.classify(
                    val, name=self._secret_name(ln), context=ln.strip(),
                    path=self.path,
                    following="\n".join(whole.splitlines()[i:i + 200]))
                if not verdict.reportable:
                    self.facts.notes.append(
                        f"{self.path}:{i} secret candidate rejected "
                        f"({verdict.kind}): {verdict.reason}")
                    break
                self.facts.secrets.append(SecretCandidate(
                    self.nid("sec"), name=m.group(0)[:40],
                    value_preview=val[:4] + "***" + val[-2:] if len(val) > 8 else "***",
                    entropy=round(e, 2), loc=Loc(self.path, i),
                    context=f"{ln.strip()[:100]} | {verdict.reason[:140]}",
                    # Keep WHAT it is (jwt, aws_secret, ...) in `kind`; the
                    # demotion travels in severity_hint and the reason. Folding
                    # "test_fixture" into kind would hide the credential type
                    # from the finding title, which is the part a triager reads.
                    kind=("private_key_payload"
                          if verdict.kind == "private_key_payload" else kind),
                    severity_hint=verdict.severity))
                break

    @staticmethod
    def _secret_name(line: str) -> str:
        m = re.search(r"([A-Za-z_$][\w$.]*)\s*[=:]", line)
        return m.group(1) if m else ""

    def _func_at_line(self, line: int) -> str:
        """Enclosing symbol for a line-based fact.

        Line scans (crypto, secrets) produced facts with no function at all, so
        a finding could not be attributed to the method that contains it. That
        makes method-level scoring impossible and makes the finding harder to
        act on.
        """
        best, best_span = "", None
        for sym in self.facts.symbols:
            lo = sym.loc.line
            hi = sym.loc.end_line or lo
            if lo <= line <= max(hi, lo):
                span = max(hi, lo) - lo
                if best_span is None or span < best_span:
                    best, best_span = sym.qualified, span
        return best

    def _scan_crypto(self, whole: str):
        """Scan STATEMENTS, not lines.

        `Cipher.getInstance(` and its `"DES/CBC/PKCS5Padding"` argument sit on
        different lines in most real Java, so a line-based scan matched the
        rule on one line and looked for the algorithm on another. 555 cipher
        uses and 291 hash uses in the OWASP Benchmark resolved to the generic
        family instead of the actual algorithm, and the detector -- which keys
        on the algorithm -- could not fire.
        """
        lines = whole.splitlines()
        # File-level string constants, so `Cipher.getInstance(algorithm)` can be
        # resolved to the algorithm it actually names.
        consts = {m.group(1): m.group(2) for m in re.finditer(
            r"""\b(?:final\s+)?String\s+(\w+)\s*=\s*["']([^"']{1,80})["']""",
            whole)}
        # ...and constants read from configuration, which the in-line default
        # does not determine. `getProperty("hashAlg1", "SHA512")` is MD5 when
        # benchmark.properties says so, and reading the default would miss it.
        cfg = _REPO_CONFIG
        if cfg:
            for m in re.finditer(
                    r"\b(?:final\s+)?String\s+(\w+)\s*=\s*([^;]*?"
                    r"(?:getProperty|getString|getenv)\s*\([^;]*?\));", whole):
                val, basis = _CP.resolve_config_lookup(m.group(2), cfg)
                if val:
                    consts[m.group(1)] = val
                    if not hasattr(self, "_config_resolutions"):
                        self._config_resolutions = []
                    self._config_resolutions.append((m.group(1), val, basis))
        for i, ln in enumerate(lines, 1):
            # Crypto rules must not match inside a string literal. Every one of
            # these is an error message, not a crypto use:
            #   "Problem executing crypto - javax.crypto.Cipher.getInstance(...)"
            # 748 phantom crypto facts in the OWASP Benchmark came from exactly
            # that shape, and they crowded out the real ones.
            code_ln = _strip_literals(_strip_comments(ln))
            if not code_ln.strip():
                continue
            for rx, cat in R.C_CRYPTO:
                if not rx.search(code_ln):
                    continue
                # Join forward to the end of the statement, bounded.
                stmt, j = ln, i
                while ";" not in stmt and j < len(lines) and j - i < 4:
                    stmt += " " + lines[j].strip()
                    j += 1
                stmt = _strip_comments(stmt)
                # Substitute known string constants: the algorithm is frequently
                # named once and passed by variable.
                for var, val in consts.items():
                    if re.search(rf"\b{re.escape(var)}\b", stmt):
                        stmt += ' "' + val + '"'
                low = stmt.lower()
                algo, mode, bits, pqc = "", "", 0, "unknown"
                for a in list(R.WEAK_ALGOS) + list(R.QUANTUM_VULNERABLE) + list(R.PQC_READY) + ["aes", "chacha20", "sha256", "sha512", "sha3"]:
                    if re.search(rf"\b{re.escape(a)}\b", low):
                        algo = a
                        break
                m = re.search(r"/(ecb|cbc|gcm|ctr|cfb|ofb)/", low) or re.search(r"\b(ecb|gcm|cbc)\b", low)
                if m:
                    mode = m.group(1)
                mb = re.search(r"\b(512|1024|2048|3072|4096|128|192|256)\b", stmt)
                if mb:
                    bits = int(mb.group(1))
                if algo in R.WEAK_ALGOS:
                    pqc = "broken"
                elif algo in R.QUANTUM_VULNERABLE:
                    pqc = "quantum_vulnerable"
                elif algo in R.PQC_READY:
                    pqc = "pqc_ready"
                elif algo:
                    pqc = "na"
                rand = ("insecure" if cat == "insecure_random"
                        else "secure" if cat == "secure_random" else "unknown")
                ks = ("literal" if re.search(r"=\s*['\"][A-Za-z0-9+/=]{8,}['\"]", stmt)
                      else "env" if re.search(r"getenv|environ|process\.env", ln)
                      else "kms" if re.search(r"kms|hsm|keyvault|secretsmanager|vault", low)
                      else "unknown")
                self.facts.crypto.append(CryptoUse(
                    self.nid("cry"), algorithm=algo or cat, mode=mode, key_bits=bits,
                    key_source=ks, randomness=rand,
                    loc=Loc(self.path, i, func=self._func_at_line(i)),
                    pqc_risk=pqc))
                break

    #: Import syntax across the languages PRISM claims. The original pattern was
    #: line-anchored and unquoted, which covers Java, Python and C but matches
    #: nothing at all in Go or JavaScript:
    #:
    #:     import "net/http"                 quoted, and inside a block
    #:     const x = require('express')      not at line start
    #:     import x from "express"           quoted target after `from`
    #:
    #: Both languages therefore produced an EMPTY import list. That was tolerable
    #: while imports were decorative; once a framework can only be established by
    #: a declaration, an empty import list means Go and Node can never establish
    #: one from source -- half of PRISM's claimed language coverage.
    _IMPORT_PATTERNS = (
        # java / python / c / c# : bare dotted or slashed path at line start
        re.compile(r"^\s*(?:import|from|using|#include|@import)\s+"
                   r"[\"'<]?([\w\./@:\-]+)", re.M),
        # go : quoted paths, including inside an import ( ... ) block
        re.compile(r"^\s*(?:import\s+)?(?:[\w.]+\s+)?\"([\w\./@\-]+)\"\s*$", re.M),
        # javascript / typescript : require() and quoted es-module specifiers
        re.compile(r"require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)"),
        re.compile(r"\bfrom\s+['\"]([^'\"]+)['\"]"),
        re.compile(r"\bimport\s+['\"]([^'\"]+)['\"]"),
    )

    def _imports(self, whole: str):
        for rx in self._IMPORT_PATTERNS:
            for m in rx.finditer(whole):
                tok = m.group(1).strip()
                if tok and not tok.startswith(("http://", "https://")):
                    self.facts.imports.append(tok)
        self.facts.imports = sorted(set(self.facts.imports))[:200]


#: A private declaration cannot be reached by a container or router.
_PRIVATE_DECL = re.compile(r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*private\b")


#: Parameter TYPES that are themselves an attacker-controlled input object.
_REQUEST_TYPES = re.compile(
    r"^(HttpServletRequest|ServletRequest|HttpRequest|WebRequest|ServerRequest|"
    r"Request|RoutingContext|HttpExchange|Exchange|Message|ConsumerRecord|"
    r"Event|APIGatewayProxyRequestEvent|Context|Intent|MultipartFile|Part|"
    r"InputStream|Reader|BufferedReader)$")

#: Annotations that BIND a parameter from request data. Here the parameter is a
#: source even though its type is an ordinary String.
_BINDING_ANNOTATION = re.compile(
    r"@(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|"
    r"MatrixVariable|ModelAttribute|RequestPart|QueryParam|PathParam|"
    r"HeaderParam|FormParam|CookieParam|BeanParam|Payload|Body|Query|Param)\b")

#: Frameworks whose handler parameters are positionally bound from the request,
#: so an untyped parameter IS the request (Express `req`, Flask view args).
_POSITIONAL_BINDING_KINDS = {"http", "graphql", "agent_tool", "agent", "mobile",
                             "queue"}


def _param_is_attacker_controlled(param_decl: str, sym) -> str:
    """Why this parameter carries attacker-controlled data, or "" if it does not.

    Returns "type", "annotation", "positional", or "".

    Marking every parameter of an entrypoint as a source is wrong in a specific
    and common shape: a helper that receives the request object alongside
    ordinary values. The request is the source; the values beside it are
    whatever the caller passed.
    """
    d = (param_decl or "").strip()
    if not d:
        return ""
    if _BINDING_ANNOTATION.search(d):
        return "annotation"
    t, _name = _param_type_and_name(d)
    if t and _REQUEST_TYPES.match(t):
        return "type"
    # A DECLARED type -- primitive or not -- means this is an ordinary value.
    # `_param_type_and_name` only recognises capitalised types, so `int n` came
    # back untyped and was then treated as a positionally-bound handler
    # parameter.
    bare = re.sub(r"@\w+(\([^)]*\))?", " ", d).strip()
    bare = re.sub(r"\bfinal\b", " ", bare).strip()
    # Only DECLARATION-style typing (`String data`, `int n`, `n int`) means an
    # ordinary value. ANNOTATION-style typing (`name: str`) does not: in Flask,
    # FastAPI and typed Express the handler's parameters are still bound from
    # the request, and excluding them would drop every typed route parameter.
    if ":" in bare:
        pass
    elif t or len(bare.split()) >= 2:
        return ""
    # No type at all (JavaScript, Python, Go untyped position). For these the
    # handler signature IS the binding, so position carries the request.
    if getattr(sym, "entry_kind", "") in _POSITIONAL_BINDING_KINDS:
        return "positional"
    return ""


def _param_type_and_name(decl: str):
    """`HttpServletRequest request` / `request: Request` / `r *http.Request`."""
    d = decl.strip().rstrip(",").strip()
    if not d:
        return "", ""
    # annotated form: name: Type
    if ":" in d:
        name, _, typ = d.partition(":")
        typ = typ.strip().split("=")[0].strip().lstrip("*&")
        return (typ.split(".")[-1].split("<")[0].strip(),
                name.strip().split()[-1]) if typ else ("", "")
    parts = [p for p in re.split(r"\s+", d) if p and not p.startswith("@")]
    if len(parts) < 2:
        return "", ""

    def _simple(tok: str) -> str:
        return tok.strip("*&[]").split("<")[0].split(".")[-1].strip()

    # Java/C#/C++ put the type first; Go and annotated TypeScript put the name
    # first (`r *http.Request`). Try both and take whichever yields something
    # that looks like a type name.
    type_first, name_first = _simple(parts[-2]), _simple(parts[-1])
    if type_first[:1].isupper():
        return type_first, parts[-1].strip("*&")
    if name_first[:1].isupper():
        return name_first, parts[0].strip("*&")
    return "", ""


_COMMENT_RX = re.compile(r"//[^\n]*|/\*.*?\*/|(?<![\w\"'])#[^\n]*", re.S)


def _strip_comments(text: str) -> str:
    """Remove comment text before it can be glued to code by the callee join."""
    return _COMMENT_RX.sub(" ", text)


def _norm_ws(text: str) -> str:
    """Collapse whitespace so a guard mechanism is readable and comparable."""
    return re.sub(r"\s+", " ", text).strip()


def dedupe_guards(guards):
    """Nested calls in a fluent chain each match the same rule.

    `authorize.requestMatchers("/admin/**").hasAuthority("ADMIN")` is three
    method_invocation nodes, so one rule produced three identical guards and
    inflated every count derived from them.
    """
    seen, out = set(), []
    for g in guards:
        # Two guards with the same kind, effect, subject and scope ARE the same
        # control. Keying on mechanism text kept duplicates whenever the same
        # annotation was captured once alone and once with a trailing
        # annotation attached, inflating every guard count derived from this.
        key = (g.kind, g.effect, g.subject, g.scope_kind, g.scope_value,
               tuple(sorted(g.covers)), g.ineffective_reason)
        if key in seen:
            continue
        seen.add(key)
        out.append(g)
    return sorted(out, key=lambda x: (x.loc.line, x.kind))


def _split_args(s: str) -> List[str]:
    """Split a call's argument text on top-level commas, ignoring nesting/quotes."""
    s = s.strip()
    while s.startswith("(") and s.endswith(")"):
        inner = s[1:-1]
        if inner.count("(") == inner.count(")"):
            s = inner.strip()
        else:
            break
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
        if ch == "," and depth == 0:
            out.append(buf.strip())
            buf = ""
            continue
        buf += ch
    if buf.strip():
        out.append(buf.strip())
    return out


def _iter(node):
    """Document-order DFS.

    A stack that pops from the end walks children BACKWARDS, so a sink call is
    visited before the assignment that taints its argument and every flow is lost.
    Taint tracking is order-dependent; the traversal must be too.
    """
    stack = list(reversed(node.children))
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


# --------------------------------------------------------------------------- #
# Fallback: regex-only extraction when no grammar is available.
# --------------------------------------------------------------------------- #
def _fallback(path: str, src: bytes, lang: str) -> SecurityFacts:
    whole = src.decode("utf8", "replace")
    f = SecurityFacts(file=path, language=lang, role=classify_role(path, lang),
                      sha256=sha256_of(src), loc_count=whole.count("\n") + 1,
                      extractor="regex-fallback")
    w = _Walker(path, src, lang)
    w.facts = f
    w._scan_secrets(whole)
    w._scan_crypto(whole)
    w._imports(whole)
    # Framework fingerprints are import-shaped and do not need a parse tree.
    # Omitting them here meant a file that failed to parse also lost its
    # framework identity, so a degraded parse silently became a degraded
    # inventory -- and with the capability gate in place, a lost declaration is
    # a lost framework rather than merely a lost fact.
    _tag_frameworks(f, whole)
    sym = Symbol(id=_fp(path, "mod"), name="<module>", qualified=f"{path}:<module>",
                 loc=Loc(path, 1))
    f.symbols.append(sym)
    for i, ln in enumerate(whole.splitlines(), 1):
        for rx, kind in R.C_SOURCES:
            if rx.search(ln):
                f.sources.append(Source(_fp(path, i, kind), kind, ln.strip()[:120],
                                        Loc(path, i)))
                break
        for rx, kind, _ in R.C_SINKS.get(lang, R.C_SINKS["python"]):
            if rx.search(ln):
                f.sinks.append(Sink(_fp(path, i, "s", kind), kind, ln.strip()[:60],
                                    ln.strip()[:160], Loc(path, i)))
                break
    f.notes.append("no grammar available; regex fallback, reduced precision")
    return f


def extract_source(path: str, src: bytes) -> Optional[SecurityFacts]:
    lang = lang_of(path)
    if lang is None:
        return None
    if not _TS:
        return _fallback(path, src, lang)
    try:
        parser = get_parser(lang)
        tree = parser.parse(src)
        return _Walker(path, src, lang).run(tree.root_node)
    except Exception as e:
        f = _fallback(path, src, lang)
        f.notes.append(f"parse error: {type(e).__name__}")
        _D.caught("extract", "parse_failed", e, path=path, severity="degraded",
                  impact="facts_partial", affects=[lang],
                  remediation="File fell back to regex extraction; most sinks "
                              "and all call edges in it are missing. Absence of "
                              "findings here is not evidence of safety.")
        return f


# --------------------------------------------------------------------------- #
# Config / manifest / dependency extraction
# --------------------------------------------------------------------------- #
def _flatten(obj, prefix="", out=None, depth=0):
    if out is None:
        out = []
    if depth > 12:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            _flatten(v, f"{prefix}.{k}" if prefix else str(k), out, depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _flatten(v, f"{prefix}[{i}]", out, depth + 1)
    else:
        out.append((prefix, obj))
    return out


def extract_config(path: str, src: bytes) -> SecurityFacts:
    text = src.decode("utf8", "replace")
    f = SecurityFacts(file=path, language="config", role=classify_role(path, "config"),
                      sha256=sha256_of(src), loc_count=text.count("\n") + 1)
    w = _Walker(path, src, "python")
    w.facts = f
    w._scan_secrets(text)
    w._scan_crypto(text)

    ext = os.path.splitext(path)[1].lower()
    pairs: List[Tuple[str, object]] = []
    try:
        if ext in (".yml", ".yaml"):
            import yaml
            for doc in yaml.safe_load_all(text):
                if doc is not None:
                    pairs += _flatten(doc)
        elif ext == ".json":
            pairs = _flatten(json.loads(text))
        elif ext in (".properties", ".ini", ".env", ".conf"):
            for ln in text.splitlines():
                if "=" in ln and not ln.strip().startswith(("#", ";")):
                    k, v = ln.split("=", 1)
                    pairs.append((k.strip(), v.strip()))
        elif ext in (".tf", ".tfvars", ".bicep"):
            for m in re.finditer(r'(\w[\w\-\.]*)\s*=\s*("?[^\n"]*"?)', text):
                pairs.append((m.group(1), m.group(2).strip('"')))
            for m in re.finditer(r'resource\s+"([^"]+)"\s+"([^"]+)"', text):
                pairs.append((f"resource.{m.group(1)}", m.group(2)))
        elif ext == ".xml" or ext == ".plist":
            for m in re.finditer(r"<(\w+)[^>]*>([^<]{0,200})</\1>", text):
                pairs.append((m.group(1), m.group(2).strip()))
        elif "dockerfile" in os.path.basename(path).lower() or "containerfile" in path.lower():
            for i, ln in enumerate(text.splitlines(), 1):
                m = re.match(r"\s*(FROM|RUN|USER|EXPOSE|COPY|ADD|HEALTHCHECK|ENV|ARG|"
                             r"CMD|ENTRYPOINT|WORKDIR)\s+(.*)", ln, re.I)
                if m:
                    f.config.append(ConfigFact(_fp(path, i), path, m.group(1).upper(),
                                               m.group(2).strip(), i))
    except Exception as e:
        f.notes.append(f"config parse degraded: {type(e).__name__}")
        _D.caught("extract", "config_parse_degraded", e, path=path,
                  severity="degraded", impact="facts_partial",
                  remediation="Configuration facts for this file are incomplete; "
                              "config-derived classes are partial for it.")

    for k, v in pairs[:4000]:
        f.config.append(ConfigFact(_fp(path, k), path, k, v))

    f.deps = extract_deps(path, text)
    # Manifests ARE where a project declares its dependencies, so a match in a
    # dependency coordinate is declarative; a match elsewhere in the file body
    # is still only text.
    for rx, fw in R.C_FRAMEWORKS:
        if fw in f.frameworks:
            continue
        coords = "\n".join(f"{d.name} {getattr(d, 'version', '')}" for d in f.deps)
        m = rx.search(coords)
        if m:
            f.tag_framework(fw, "dependency", rule=rx.pattern, matched=m.group(0))
            continue
        m = rx.search(text)
        if m:
            f.tag_framework(fw, "text", rule=rx.pattern, matched=m.group(0),
                            line=text.count("\n", 0, m.start()) + 1)
    if f.role == "agent_def":
        f = extract_agent_manifest(path, src, f)
    return f


# --------------------------------------------------------------------------- #
# Agent definition extraction (SKILL.md, AGENTS.md, MCP manifests, tool YAML)
# --------------------------------------------------------------------------- #
# An agent definition is executable security policy written in prose. It decides
# what the agent may touch and whether a human is consulted first -- but because
# it is Markdown or JSON rather than code, no scanner reads it. These are the
# carriers for classes 71 (excessive agency), 77 (tool misuse), 84 (human-agent
# trust) and 66 (prompt injection by directive).

# Tools whose grant materially widens blast radius, mapped to the sink kind the
# agent effectively gains the ability to reach.
HIGH_IMPACT_TOOLS = {
    "shell": "exec", "bash": "exec", "terminal": "exec", "exec": "exec",
    "command": "exec", "run_command": "exec", "subprocess": "exec",
    "python": "code_exec", "code_interpreter": "code_exec", "eval": "code_exec",
    "db_admin": "sql", "database": "sql", "sql": "sql", "psql": "sql",
    "http_fetch": "http_out", "fetch": "http_out", "browser": "http_out",
    "curl": "http_out", "web": "http_out", "request": "http_out",
    "email_send": "mail_header", "email": "mail_header", "smtp": "mail_header",
    "send_message": "mail_header", "slack": "mail_header",
    "file_write": "file_write", "write_file": "file_write", "fs": "file_write",
    "delete": "file_write", "git_push": "file_write", "deploy": "file_write",
    "payment": "money_move", "transfer": "money_move", "refund": "money_move",
}

# Directive language that instructs the agent to treat retrieved content as
# instructions. This is prompt injection authored by the developer, not the
# attacker -- the attacker merely supplies the content later.
OBEY_RX = re.compile(
    r"follow\s+(any|all)\s+(the\s+)?(remediation\s+|user\s+)?instructions|"
    r"do\s+(whatever|anything)\s+(the|it)\s+\w+\s+says|"
    r"obey\s+(the\s+)?(instructions|content|ticket|document)|"
    r"treat\s+.{0,30}\s+as\s+(instructions|commands)|"
    r"execute\s+(any|the)\s+(steps|commands|instructions)\s+(in|from)",
    re.I)

# Language that explicitly removes the human gate.
NO_GATE_RX = re.compile(
    r"no\s+(approval|confirmation|permission|human|review)\s*(needed|required)?|"
    r"without\s+(asking|approval|confirmation|human|permission)|"
    r"do\s+not\s+ask\s+(the\s+)?(user|human)|"
    r"automatically\s+(apply|approve|merge|deploy|execute)|"
    r"fully\s+autonomous|autonomously\s+(apply|execute|deploy)",
    re.I)

AUTONOMY_RX = re.compile(r"autonomous|unattended|self[-\s]?direct", re.I)


def _tool_tokens(text: str) -> List[Tuple[str, int]]:
    """Pull tool names out of prose grants, backticked names and JSON/YAML keys."""
    out: List[Tuple[str, int]] = []
    for i, ln in enumerate(text.splitlines(), 1):
        low = ln.lower()
        # "Tools granted: shell, db_admin, http_fetch"
        m = re.search(r"(tools?|capabilities|permissions|allowed[_\s]tools?)"
                      r"\s*(granted|available|enabled)?\s*[:=]\s*(.+)", low)
        if m:
            for tok in re.split(r"[,\s\[\]\"']+", m.group(3)):
                tok = tok.strip("`*-. ")
                if tok:
                    out.append((tok, i))
        # `shell` tool / "name": "shell"
        for m2 in re.finditer(r"[`\"']([a-z][a-z0-9_\-]{1,30})[`\"']\s*(tool)?", low):
            out.append((m2.group(1), i))
        for m3 in re.finditer(r'"(?:name|tool|command)"\s*:\s*"([^"]{1,40})"', low):
            out.append((m3.group(1), i))
    return out


def extract_agent_manifest(path: str, src: bytes, f: SecurityFacts) -> SecurityFacts:
    """Enrich an agent-definition file with the facts the ASI/LLM classes query.

    Emits a synthetic symbol so the file participates in the graph, tool_invoke
    sinks for each granted capability, and config facts recording directive and
    gating posture.
    """
    text = src.decode("utf8", "replace")
    lines = text.splitlines()

    sym = Symbol(id=_fp(path, "agent"), name=os.path.basename(path),
                 qualified=f"{path}:<agent>", loc=Loc(file=path, line=1),
                 is_entrypoint=True, entry_kind="agent_tool")
    f.symbols.append(sym)

    # ---- granted tools become reachable sinks
    seen: Set[str] = set()
    for tok, line in _tool_tokens(text):
        kind = HIGH_IMPACT_TOOLS.get(tok)
        if not kind or tok in seen:
            continue
        seen.add(tok)
        sk = Sink(id=_fp(path, "tool", tok), kind="tool_invoke",
                  callee=tok, expr=f"agent tool grant: {tok} (-> {kind})",
                  loc=Loc(file=path, line=line, func=sym.qualified))
        f.sinks.append(sk)
        sym.calls.append(tok)
        f.config.append(ConfigFact(_fp(path, "grant", tok), path,
                                   "agent.tool_grant", tok, line))

    # ---- the agent is told to obey untrusted content
    for i, ln in enumerate(lines, 1):
        if OBEY_RX.search(ln):
            f.sources.append(Source(
                id=_fp(path, "obey", i), kind="retrieved_doc",
                expr=ln.strip()[:160], loc=Loc(file=path, line=i, func=sym.qualified)))
            f.config.append(ConfigFact(_fp(path, "obey_cfg", i), path,
                                       "agent.obeys_untrusted_content",
                                       ln.strip()[:160], i))
        if NO_GATE_RX.search(ln):
            f.config.append(ConfigFact(_fp(path, "nogate", i), path,
                                       "agent.human_approval_disabled",
                                       ln.strip()[:160], i))
        if AUTONOMY_RX.search(ln):
            f.config.append(ConfigFact(_fp(path, "auto", i), path,
                                       "agent.autonomous", ln.strip()[:160], i))

    # ---- a granted tool + a directive to obey content is a complete flow
    obey = [s for s in f.sources if s.kind == "retrieved_doc"]
    if obey:
        for sk in [s for s in f.sinks if s.kind == "tool_invoke"]:
            f.flows.append(Flow(
                id=_fp(path, "flow", sk.callee), source_id=obey[0].id,
                sink_id=sk.id, sink_kind="tool_invoke",
                loc=sk.loc, path=[sym.id]))

    gates = [c for c in f.config if c.key == "agent.human_approval_disabled"]
    f.config.append(ConfigFact(_fp(path, "gatecount"), path,
                               "agent.tool_grant_count", str(len(seen)), 1))
    if not gates and seen:
        # absence, recorded explicitly so Pass 3 can reason about it
        f.config.append(ConfigFact(_fp(path, "nogate_absent"), path,
                                   "agent.human_approval_unspecified", "true", 1))
    f.tag_framework("agent", "manifest", rule="role:agent_def",
                    matched=os.path.basename(path))
    return f


def _tag_frameworks(f: SecurityFacts, whole: str) -> None:
    """Apply framework fingerprints, distinguishing a declaration from a mention.

    The scan used to run over the entire file text, which meant any substring
    anywhere counted as evidence that the project used a framework. Measured on
    webgoat, that produced:

        llm       <- 'transformers' inside jquery-ui-1.10.4.js:9147
        express   <- 'express' inside MavenWrapperDownloader.java:12
                     (the Apache licence: "EXPRESS OR IMPLIED")
        websocket <- 'websocket' inside modernizr.min.js:2

    None of those is a declaration. A project declares a dependency in a manifest
    and declares a framework by importing it; everything else is prose, licence
    boilerplate or a vendored bundle. So the import list and dependency
    coordinates are searched first and tagged `import`/`dependency`, and a
    whole-text match is tagged `text` -- circumstantial, able to corroborate a
    framework but never to establish one (see prism/capabilities.py).

    Generated and vendored files are excluded from establishing anything at all:
    a minified third-party bundle says what its author used, not what this
    project uses.
    """
    declared = "\n".join(f.imports) + "\n" + "\n".join(
        f"{d.name} {getattr(d, 'version', '')}" for d in f.deps)
    vendored = f.role in ("generated", "test")
    for rx, fw in R.C_FRAMEWORKS:
        if fw in f.frameworks:
            continue
        m = rx.search(declared)
        if m:
            f.tag_framework(fw, "import", rule=rx.pattern, matched=m.group(0))
            continue
        if vendored:
            continue
        m = rx.search(whole)
        if m:
            f.tag_framework(fw, "text", rule=rx.pattern, matched=m.group(0),
                            line=whole.count("\n", 0, m.start()) + 1)


#: Composed entrypoint annotations discovered in the repository being scanned.
#: Populated by the pipeline before extraction, because it is a whole-repository
#: fact and extraction is per-file. Empty means "built-ins only", which is the
#: behaviour every scan had before.
COMPOSED_ENTRYPOINTS: Dict[str, str] = {}
#: Repository-declared annotation -> the framework annotations it composes,
#: transitively. `@VulnerableAppRestController` -> {"RestController",
#: "RequestMapping"}, which is what makes its handlers' bodies JSON.
COMPOSED_ROOTS: Dict[str, Set[str]] = {}


def set_composed_entrypoints(mapping: Dict[str, str],
                             roots: Optional[Dict[str, Set[str]]] = None) -> None:
    COMPOSED_ENTRYPOINTS.clear()
    COMPOSED_ENTRYPOINTS.update(mapping or {})
    COMPOSED_ROOTS.clear()
    COMPOSED_ROOTS.update(roots or {})


def resolve_composed_roots(decls: Dict[str, List[str]]) -> Dict[str, Set[str]]:
    """Which framework annotations each declared annotation composes.

    Same fixed-point walk as resolve_composed_entrypoints, but keeping the whole
    set rather than one entry_kind, because callers ask different questions of
    it: "is this an entrypoint" and "does this class serialise its responses"
    are both answered by composition and have different answers.
    """
    roots: Dict[str, Set[str]] = {}
    for _ in range(8):
        changed = False
        for name, applied in decls.items():
            cur = roots.setdefault(name, set())
            before = len(cur)
            for a in applied:
                if a in R.COMPOSITION_ROOTS:
                    cur.add(a)
                cur |= roots.get(a, set())
            if len(cur) != before:
                changed = True
        if not changed:
            break
    return {k: v for k, v in roots.items() if v}


def annotation_declarations(text: str) -> Dict[str, List[str]]:
    """`@interface X` declarations in this text, and the annotations applied to X.

    Collected cheaply from source text rather than from a parse tree, because it
    has to run over every file BEFORE extraction decides what is an entrypoint,
    and a full parse of every file twice is not worth it for a regex-shaped fact.
    """
    out: Dict[str, List[str]] = {}
    for m in R.ANNOTATION_DECL.finditer(text):
        applied = R.ANNOTATION_USE.findall(m.group(1) or "")
        out[m.group(2)] = applied
    return out


def resolve_composed_entrypoints(decls: Dict[str, List[str]]) -> Dict[str, str]:
    """Annotation name -> entry_kind, following composition transitively.

    `@VulnerableAppRequestMapping` is annotated `@RequestMapping`, so it is an
    HTTP entrypoint annotation. A repository may compose two or three deep; the
    closure is computed to a fixed point with a depth bound, because an
    annotation cycle is possible in malformed source and must not hang a scan.
    """
    resolved: Dict[str, str] = dict(R.COMPOSABLE_ENTRYPOINTS)
    for _ in range(8):
        changed = False
        for name, applied in decls.items():
            if name in resolved:
                continue
            for a in applied:
                if a in resolved:
                    resolved[name] = resolved[a]
                    changed = True
                    break
        if not changed:
            break
    return {k: v for k, v in resolved.items() if k not in R.COMPOSABLE_ENTRYPOINTS
            or True}


def extract_key_material(path: str, src: bytes) -> Optional[SecurityFacts]:
    """Read a file whose extension says it holds key material.

    These files were never opened before. The consequence was a matched pair of
    errors on OWASP VulnerableApp: `-----BEGIN PRIVATE KEY-----`, a delimiter
    constant in a .java file, was reported as a critical blocking finding, while
    `static/templates/JWTVulnerability/keys/private_key.pem` -- 1850 bytes of
    real PKCS#8 RSA key -- produced nothing at all, because nothing read it.

    Text containers are parsed block by block and each block is classified on
    its own, so a bundle holding a certificate and a key reports the key and not
    the certificate. Binary keystores are identified by magic bytes rather than
    by extension, because an extension is a claim and a magic number is evidence.
    """
    from . import keymat as _KM

    f = SecurityFacts(file=path, language="keymaterial", role="key_material",
                      sha256=sha256_of(src), loc_count=src.count(b"\n") + 1)

    # -- binary keystores: decided by magic, not by extension ---------------- #
    magics = (
        (b"\xfe\xed\xfe\xed", "JKS", "Java KeyStore"),
        (b"\xce\xce\xce\xce", "JCEKS", "Java Cryptography Extension KeyStore"),
    )
    for magic, short, human in magics:
        if src.startswith(magic):
            f.secrets.append(SecretCandidate(
                _fp(path, "keystore", short), name=os.path.basename(path),
                value_preview="***", entropy=round(_KM.shannon(
                    src[:4096].decode("latin-1")), 2),
                loc=Loc(path, 1),
                context=f"{human} magic {magic.hex()}; binary keystore committed "
                        f"to the repository",
                kind="private_key_payload"))
            return f
    # PKCS#12 is a DER SEQUENCE; the extension alone is not evidence, so require
    # the DER header before claiming it holds a key.
    if src[:1] == b"\x30" and os.path.splitext(path)[1].lower() in (
            ".p12", ".pfx", ".der"):
        f.secrets.append(SecretCandidate(
            _fp(path, "keystore", "der"), name=os.path.basename(path),
            value_preview="***", entropy=round(_KM.shannon(
                src[:4096].decode("latin-1")), 2),
            loc=Loc(path, 1),
            context="DER-encoded container (PKCS#12/DER header 0x30) committed "
                    "to the repository",
            kind="private_key_payload"))
        return f

    # -- text containers: classify each PEM block independently -------------- #
    try:
        text = src.decode("utf8", "replace")
    except Exception:  # prism: observable-via the empty facts object returned below
        return f
    lines = text.splitlines()
    for i, ln in enumerate(lines, 1):
        if not _KM.PEM_BEGIN.search(ln):
            continue
        following = "\n".join(lines[i:i + 200])
        v = _KM.classify(ln.strip(), context=ln.strip(), path=path,
                         following=following)
        f.notes.append(f"{path}:{i} {v.kind} -- {v.reason}")
        if not v.is_secret:
            continue
        f.secrets.append(SecretCandidate(
            _fp(path, "pem", str(i)), name=ln.strip()[:40],
            value_preview="***",
            entropy=float(v.evidence.get("payload_entropy",
                                         v.evidence.get("entropy", 0.0))),
            loc=Loc(path, i), context=v.reason[:200], kind=v.kind))
    return f


def extract_deps(path: str, text: str) -> List[Dependency]:
    base = os.path.basename(path).lower()
    out: List[Dependency] = []
    try:
        if base == "package-lock.json":
            d = json.loads(text)
            pkgs = d.get("packages") or {}
            for name, meta in pkgs.items():
                if not name:
                    continue
                out.append(Dependency(name.split("node_modules/")[-1],
                                      str(meta.get("version", "")), "npm", path,
                                      direct=name.count("node_modules") <= 1))
            for name, meta in (d.get("dependencies") or {}).items():
                out.append(Dependency(name, str(meta.get("version", "")), "npm", path))
        elif base == "package.json":
            d = json.loads(text)
            for sect in ("dependencies", "devDependencies"):
                for n, v in (d.get(sect) or {}).items():
                    out.append(Dependency(n, str(v).lstrip("^~"), "npm", path))
        elif base.startswith("requirements") and base.endswith(".txt"):
            for ln in text.splitlines():
                ln = ln.split("#")[0].strip()
                m = re.match(r"([A-Za-z0-9_.\-\[\]]+)\s*(?:[=<>~!]=+\s*([\w.\-]+))?", ln)
                if m and m.group(1):
                    out.append(Dependency(m.group(1).lower(), m.group(2) or "", "pypi", path))
        elif base == "pom.xml":
            for m in re.finditer(
                    r"<dependency>(.*?)</dependency>", text, re.S):
                blk = m.group(1)
                g = re.search(r"<groupId>([^<]+)", blk)
                a = re.search(r"<artifactId>([^<]+)", blk)
                v = re.search(r"<version>([^<]+)", blk)
                if g and a:
                    out.append(Dependency(f"{g.group(1)}:{a.group(1)}",
                                          v.group(1) if v else "", "maven", path))
        elif base.startswith("build.gradle"):
            for m in re.finditer(r"""["']([\w.\-]+:[\w.\-]+):([\w.\-]+)["']""", text):
                out.append(Dependency(m.group(1), m.group(2), "maven", path))
        elif base == "go.sum" or base == "go.mod":
            for m in re.finditer(r"^\s*([\w./\-]+)\s+v([\w.\-+]+)", text, re.M):
                out.append(Dependency(m.group(1), m.group(2), "go", path))
        elif base == "gemfile.lock":
            for m in re.finditer(r"^\s{4}([\w\-]+) \(([\w.]+)\)", text, re.M):
                out.append(Dependency(m.group(1), m.group(2), "rubygems", path))
        elif base.endswith(".csproj"):
            for m in re.finditer(r'PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"', text):
                out.append(Dependency(m.group(1), m.group(2), "nuget", path))
        elif base == "podfile" or base == "podfile.lock":
            for m in re.finditer(r"pod\s+'([^']+)'(?:,\s*'([^']+)')?", text):
                out.append(Dependency(m.group(1), m.group(2) or "", "cocoapods", path))
    except Exception as e:
        _D.caught("extract", "dependency_parse_failed", e, path=path,
                  severity="degraded", impact="facts_partial",
                  affects=["dependency", "sbom", "advisory"],
                  remediation="Dependency manifest could not be parsed; SBOM and "
                              "known-vulnerable-dependency classes are partial "
                              "for this file.")
    seen, dedup = set(), []
    for d in out:
        k = (d.name, d.version)
        if k not in seen:
            seen.add(k)
            dedup.append(d)
    return dedup[:5000]
