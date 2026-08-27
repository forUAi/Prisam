"""PRISM Security Semantic IR.

This module defines the *only* contract between the front-end (Pass 1, which reads
source exactly once) and every downstream pass. If a fact is not in this schema,
no detector can ever recover it -- so extraction recall against this schema is the
metric that gates the whole system.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Set, Tuple

# --------------------------------------------------------------------------- #
# Vocabularies. Kept small on purpose: a wide ontology makes extraction noisy.
# --------------------------------------------------------------------------- #

SOURCE_KINDS = {
    "http_param", "http_body", "http_header", "http_cookie", "http_path",
    "cli_arg", "env", "file_read", "db_read", "queue_msg", "rpc_arg",
    "llm_output", "tool_result", "retrieved_doc", "agent_memory",
    "intent_extra", "deeplink", "ipc", "websocket_msg", "unknown_external",
}

SINK_KINDS = {
    "sql", "nosql", "exec", "fs_path", "http_out", "template", "deserialize",
    "log", "response_body", "response_header", "redirect", "eval",
    "ldap", "xpath", "xml_parse", "mail_header", "prompt", "tool_invoke",
    "code_exec", "crypto_op", "session_write", "memory_write", "file_write",
}

GUARD_KINDS = {
    "authn", "authz", "ownership", "csrf", "rate_limit", "input_validation",
    "output_encoding", "allowlist", "tenant_scope", "human_approval",
    "size_limit", "content_type_check", "origin_check", "idempotency",
}

# Sanitizer classes, keyed by the sink family they actually neutralise.
SANITIZER_FOR: Dict[str, Set[str]] = {
    # Not a sanitiser in the usual sense: the value never reaches the sink at all,
    # because the callee it passed through returns a constant. Neutralises every
    # sink kind because the taint simply does not arrive.
    "taint_terminator": {"sql", "nosql", "exec", "eval", "code_exec", "template",
                         "response_body", "response_header", "fs_path", "file_write",
                         "http_out", "redirect", "ldap", "xpath", "deserialize",
                         "log", "mail_header", "prompt", "memory_write",
                         "tool_invoke", "cookie", "session_write"},
    "parameterized_query": {"sql", "nosql"},
    "html_escape": {"template", "response_body"},
    "js_escape": {"template", "response_body"},
    "url_encode": {"http_out", "redirect", "response_header"},
    "shell_quote": {"exec"},
    "path_canonicalize": {"fs_path", "file_write"},
    "allowlist_check": {"http_out", "redirect", "fs_path", "exec", "tool_invoke"},
    "integer_cast": {"sql", "nosql", "fs_path", "exec", "template"},
    "ldap_escape": {"ldap"},
    "crlf_strip": {"response_header", "mail_header", "log"},
    "schema_validate": {"deserialize", "prompt", "memory_write", "tool_invoke"},
}

DATA_LABELS = {"PAN", "PII", "PHI", "SECRET", "TOKEN", "CREDENTIAL", "FINANCIAL"}

# File roles drive both carrier detection (Pass 0) and peer-set clustering (Pass 3).
FILE_ROLES = {
    "controller", "service", "repository", "model", "config", "template",
    "test", "generated", "migration", "iac", "container", "ci", "manifest",
    "agent_def", "prompt", "mobile_manifest", "build", "unknown",
}


def _fp(*parts: Any) -> str:
    h = hashlib.sha256("\x1f".join(str(p) for p in parts).encode()).hexdigest()
    return h[:16]


@dataclass
class Loc:
    file: str
    line: int = 0
    end_line: int = 0
    func: str = ""

    def __str__(self) -> str:  # pragma: no cover - display only
        return f"{self.file}:{self.line}"


@dataclass
class Source:
    id: str
    kind: str
    expr: str
    loc: Loc
    var: str = ""
    confidence: float = 0.9
    #: "value"  -- a concrete attacker-controlled value (request.getParameter()).
    #: "object" -- the boundary OBJECT itself (the `request` parameter).
    #:
    #: Flows from an object are coarse REACHABILITY evidence: they find real
    #: defects, but no value-level oracle can adjudicate an object, so they are
    #: capped at investigative by construction rather than counted as
    #: adjudication failures. On the development corpus `request` alone sources
    #: 6,043 of ~7,600 flows; scoring those as failed adjudications made the
    #: oracle layer look broken when it was being asked the wrong question.
    precision: str = "value"


#: How a response body is interpreted by whatever receives it. An injection
#: oracle is only meaningful against a context: the HTML oracle asks "can this
#: value escape its text node", which is not a question about a JSON document.
RESPONSE_CONTEXTS = ("json", "html_text", "html_attribute", "javascript", "url",
                     "header", "redirect", "file", "unknown")


@dataclass
class Sink:
    id: str
    kind: str
    callee: str
    expr: str
    loc: Loc
    arg_index: int = 0
    confidence: float = 0.9
    #: For response_body sinks: the context the value lands in. PRISM ran an
    #: HTML breakout oracle against `ResponseEntity.body(result)` on an
    #: @RestController -- Jackson serialises that to application/json, no
    #: default converter can write the object as text/html, and an
    #: `Accept: text/html` request yields 406 -- and reported
    #: "structurally_injectable, 6 of 6 breakout probes succeeded". The
    #: rendering context was assumed, and the `structural-proof` tier made the
    #: assumption look verified.
    #:
    #: `unknown` is a real value and must stay investigative: defaulting it to
    #: html re-creates the false positive, and defaulting it to safe hides real
    #: ones.
    response_context: str = "unknown"
    #: What established the context, for the finding to cite.
    context_basis: str = ""


@dataclass
class Flow:
    """An intra-procedural source -> sink observation with what was applied on the way."""
    id: str
    source_id: str
    sink_id: str
    sink_kind: str
    sanitizers: List[str] = field(default_factory=list)
    guards: List[str] = field(default_factory=list)
    loc: Optional[Loc] = None
    interprocedural: bool = False
    #: True when taint was assumed to pass through a callee PRISM could not
    #: resolve. The flow is kept -- assuming propagation is the conservative
    #: direction for detection -- but the blocking tier must not rest on an
    #: assumption, so this demotes to investigative.
    assumed_propagation: bool = False
    path: List[str] = field(default_factory=list)   # symbol ids traversed

    def neutralised(self) -> bool:
        for s in self.sanitizers:
            if self.sink_kind in SANITIZER_FOR.get(s, set()):
                return True
        return False


@dataclass
class Guard:
    id: str
    kind: str
    mechanism: str            # e.g. "@PreAuthorize", "requireAuth()", "ctx.user.id ==""
    loc: Loc
    covers: List[str] = field(default_factory=list)  # symbol ids it protects
    declarative: bool = True
    #: Does this construct deny, grant, or REMOVE protection? Modelling a guard
    #: as a presence flag made `@PreAuthorize("permitAll()")` and
    #: `csrf().disable()` indistinguishable from real controls -- both were
    #: counted as protection, and a guard suppresses a finding.
    effect: str = "restrict"          # restrict | permit | disable
    #: What the control constrains: a role, authority, owner field, host list.
    subject: str = ""
    #: What it covers. A guard somewhere in a file does not protect every method.
    scope_kind: str = "method"        # method | class | route | statement | global
    scope_value: str = ""
    #: Sink families this control actually neutralises. An encoder protects only
    #: the context it encodes FOR: Base64 neutralises nothing, and an HTML
    #: escaper does not make a value safe for LDAP. Empty means "not
    #: context-specific" (an authorization control gates the operation itself).
    contexts: List[str] = field(default_factory=list)
    #: Whether that coverage is decidable here.
    resolution: str = "resolved"      # resolved | ambiguous | unresolved
    #: Non-empty when the construct is a real check that protects nothing.
    ineffective_reason: str = ""
    confidence: float = 0.8

    @property
    def protects(self) -> bool:
        """Only a resolved, effective, restricting control may reduce risk."""
        return (self.effect == "restrict" and not self.ineffective_reason
                and self.resolution == "resolved")


@dataclass
class CryptoUse:
    id: str
    algorithm: str
    mode: str = ""
    key_bits: int = 0
    key_source: str = ""       # literal | env | kms | derived | unknown
    randomness: str = ""       # secure | insecure | unknown
    loc: Optional[Loc] = None
    pqc_risk: str = "unknown"  # broken | quantum_vulnerable | pqc_ready | na


@dataclass
class SecretCandidate:
    id: str
    name: str
    value_preview: str
    entropy: float
    loc: Loc
    context: str = ""
    kind: str = "generic"      # aws | jwt | private_key | conn_string | bearer | generic
    #: Severity the key-material classifier assigned. A credential in a test
    #: path is demoted rather than dropped, and the detector needs to know.
    severity_hint: str = ""


@dataclass
class ExceptionHandler:
    id: str
    loc: Loc
    caught: str = ""
    body_empty: bool = False
    swallows: bool = False
    returns_on_error: str = ""     # "true"/"authorized"/"" -> fail-open detection
    fail_open: bool = False


@dataclass
class StateUse:
    id: str
    loc: Loc
    kind: str              # static_mutable | shared_singleton | txn_boundary | idempotency_key
    name: str = ""
    synchronized: bool = False


@dataclass
class Symbol:
    """A function / method / handler. The vertex type of the call graph."""
    id: str
    name: str
    qualified: str
    loc: Loc
    params: List[str] = field(default_factory=list)
    calls: List[str] = field(default_factory=list)
    #: Parameters of this symbol that reach a sink inside it, as
    #: (param_name, param_index, sink_kind). This is the other half of a method
    #: summary: `returns_taint` says what comes BACK, this says what a caller's
    #: argument reaches if it goes IN. Without it every flow died at the first
    #: call boundary, because taint tracking is intra-procedural.
    param_sinks: List[tuple] = field(default_factory=list)
    #: Call sites in this symbol that passed TAINTED data, as
    #: (callee_name, arg_index, source_id, sanitizers). Joined against the
    #: callee's param_sinks in Pass 2, where the whole symbol table exists.
    tainted_call_args: List[tuple] = field(default_factory=list)
    #: Call sites in this symbol that passed one of THIS symbol's own
    #: parameters, as (param_name, param_index, callee_name, arg_index,
    #: sanitizers). The mirror of `tainted_call_args`: that one says "argument
    #: N of my call is tainted", this one says "argument N of my call is my
    #: parameter P". Without it a method summary could only ever be one hop
    #: deep -- a parameter reached a sink in its OWN body or not at all -- so
    #: no flow could span a handler -> service -> helper chain, which is the
    #: normal shape of real code and the reason synthetic corpora (source and
    #: sink zero or one hop apart) scored far higher than real repositories.
    param_calls: List[tuple] = field(default_factory=list)
    #: Instance/static fields this symbol writes tainted data into, as
    #: (field, source_id, sanitizers). State is a taint channel: a service
    #: that stores request data on `this` and reads it in another method
    #: had no flow at all, because taint lived only in local variables.
    field_writes: List[tuple] = field(default_factory=list)
    #: Fields this symbol reads INTO a sink, as
    #: (field, sink_id, sink_kind, sanitizers).
    field_reads: List[tuple] = field(default_factory=list)
    #: Receiver type per entry in `calls`, index-aligned, "" when unknown.
    #: Name-only resolution cannot separate `scr.getTheValue()` from any other
    #: `getTheValue` in the repository; the receiver's type can.
    call_types: List[str] = field(default_factory=list)       # resolved symbol ids
    unresolved_calls: List[str] = field(default_factory=list)
    annotations: List[str] = field(default_factory=list)
    is_entrypoint: bool = False
    entry_kind: str = ""      # http | graphql | queue | cron | cli | agent_tool | mobile
    route: str = ""
    http_method: str = ""
    exported: bool = False
    # None = unknown (callers must assume propagation); True = the return value is
    # derived from the parameters; False = every return is a literal or constant,
    # so the call cannot carry taint forward.
    returns_taint: Optional[bool] = None


@dataclass
class ConfigFact:
    id: str
    file: str
    key: str
    value: Any
    line: int = 0


@dataclass
class Dependency:
    name: str
    version: str
    ecosystem: str
    file: str
    direct: bool = True
    licence: str = ""


#: Security-relevant object types whose CONFIGURATION matters as much as their
#: data flow. A cookie that is added to a response without Secure/HttpOnly is a
#: finding about a call that is ABSENT, which no source-to-sink query can see.
CONFIGURED_TYPES = {
    "Cookie": {
        "commit": ("addCookie", "setCookie", "add"),
        "required": {
            "setSecure": ("true", "True"),
            "setHttpOnly": ("true", "True"),
        },
    },
    "HttpCookie": {
        "commit": ("addCookie", "setCookie", "add"),
        "required": {"setSecure": ("true", "True"),
                     "setHttpOnly": ("true", "True")},
    },
    "DocumentBuilderFactory": {
        "commit": ("newDocumentBuilder",),
        "required": {"setFeature": ("disallow-doctype-decl",),
                     "setExpandEntityReferences": ("false", "False")},
    },
    "SAXParserFactory": {
        "commit": ("newSAXParser",),
        "required": {"setFeature": ("disallow-doctype-decl",)},
    },
    "XMLInputFactory": {
        "commit": ("createXMLStreamReader", "createXMLEventReader"),
        "required": {"setProperty": ("supportDTD", "IS_SUPPORTING_EXTERNAL_ENTITIES")},
    },
}


@dataclass
class ObjectUse:
    """A constructed object, the configuration applied to it, and where it went.

    This is the carrier for absence analysis at object granularity: the question
    is not "what flowed here" but "what was never called".
    """
    id: str
    var: str
    type: str
    loc: Loc
    methods: List[str] = field(default_factory=list)
    method_args: Dict[str, str] = field(default_factory=dict)
    committed_by: str = ""
    commit_loc: Optional[Loc] = None

    def missing(self, required: Dict[str, Tuple[str, ...]]) -> List[str]:
        """Required configuration calls that were never made with an accepted value."""
        out = []
        for meth, accepted in required.items():
            if meth not in self.methods:
                out.append(meth)
                continue
            arg = (self.method_args.get(meth) or "").lower()
            if accepted and not any(a.lower() in arg for a in accepted):
                out.append(f"{meth}(<expected {'|'.join(accepted)}>)")
        return out


@dataclass
class ResponseHeaderWrite:
    """A response header the application sets, with everything needed to judge it.

    PRISM reported "No X-Frame-Options / frame-ancestors directive found" and
    "No Content-Security-Policy configured" on a repository whose
    ClickjackingVulnerability.java sets X-Frame-Options four times and
    Content-Security-Policy once. Extracting that file produced 17 response_body
    sinks and ZERO response_header sinks: the type-sink rule covered only
    `HttpServletResponse.(addCookie|sendRedirect|setHeader|addHeader)`, and
    Spring's idiom is `new HttpHeaders().add(name, value)`. Every
    Spring-idiomatic response header in the repository was invisible.

    A `response_header` sink alone would not have been enough either. The
    detectors need to answer "is this control present, and WHERE" -- so the
    header name, its value, whether the value is a literal, and whether the write
    is global (a filter or security config) or scoped to one route are recorded
    as facts rather than re-derived from an expression string.
    """
    id: str
    name: str                       # header name, lowercased; "" if dynamic
    value: str = ""                 # literal value, "" if dynamic
    value_origin: str = "literal"   # literal | dynamic | unknown
    name_origin: str = "literal"    # literal | dynamic | unknown
    api: str = ""                   # the call that wrote it
    response_object: str = ""       # receiver variable/type
    scope: str = "route"            # route | global | unknown
    route: str = ""                 # route pattern when known
    symbol: str = ""                # enclosing method
    loc: Optional[Loc] = None

    @property
    def decidable(self) -> bool:
        """Can a presence check rely on this? Only when both halves are literal."""
        return self.name_origin == "literal" and bool(self.name)


@dataclass
class FrameworkEvidence:
    """WHY a framework tag was applied, recorded at the moment it is applied.

    A framework tag is not a cosmetic label: `fw:agent` alone gates four ASI
    detector families, and a framework's entry in the stack-baseline table
    decides which absent controls get reported. A bare `Set[str]` of names
    cannot answer "which fact established this?", so a wrong tag was
    indistinguishable from a right one and the expectations it introduced could
    not be attributed. It also cannot answer "which framework introduced this
    expectation?" deterministically, which is how identical scans came to emit
    different finding text.
    """
    framework: str
    file: str
    #: import | entrypoint | manifest | dependency
    mechanism: str
    #: The rule that fired, as its pattern text, so the finding can name it.
    rule: str = ""
    #: The exact text that matched, truncated. Evidence, not paraphrase.
    matched: str = ""
    line: int = 0

    def describe(self) -> str:
        where = f"{self.file}:{self.line}" if self.line else self.file
        m = f" ({self.matched!r})" if self.matched else ""
        return f"{self.framework} via {self.mechanism} at {where}{m}"


@dataclass
class SecurityFacts:
    """Everything Pass 1 extracts from ONE file. Cached by content hash."""
    file: str
    language: str
    role: str
    sha256: str
    loc_count: int = 0
    symbols: List[Symbol] = field(default_factory=list)
    sources: List[Source] = field(default_factory=list)
    sinks: List[Sink] = field(default_factory=list)
    flows: List[Flow] = field(default_factory=list)
    guards: List[Guard] = field(default_factory=list)
    crypto: List[CryptoUse] = field(default_factory=list)
    secrets: List[SecretCandidate] = field(default_factory=list)
    exceptions: List[ExceptionHandler] = field(default_factory=list)
    state: List[StateUse] = field(default_factory=list)
    data_labels: List[str] = field(default_factory=list)
    config: List[ConfigFact] = field(default_factory=list)
    deps: List[Dependency] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    #: One entry per framework tag applied to this file, in application order.
    framework_evidence: List[FrameworkEvidence] = field(default_factory=list)
    #: Response headers this file writes. See ResponseHeaderWrite.
    response_headers: List[ResponseHeaderWrite] = field(default_factory=list)
    unresolved: List[str] = field(default_factory=list)
    extractor: str = "deterministic"   # deterministic | llm | hybrid
    notes: List[str] = field(default_factory=list)
    objects: List[ObjectUse] = field(default_factory=list)
    #: {class_name: [base_name, ...]} declared in THIS file, unqualified.
    #: Feeds an over-approximate class hierarchy used to resolve calls
    #: through an untyped receiver; every use is marked as an assumption.
    class_bases: Dict[str, List[str]] = field(default_factory=dict)

    def tag_framework(self, fw: str, mechanism: str, rule: str = "",
                      matched: str = "", line: int = 0) -> None:
        """Apply a framework tag and record the fact that established it.

        Every site that appends to `frameworks` must go through here, so there
        is no such thing as a framework tag without provenance.
        """
        if fw not in self.frameworks:
            self.frameworks.append(fw)
        self.framework_evidence.append(FrameworkEvidence(
            framework=fw, file=self.file, mechanism=mechanism, rule=rule,
            matched=(matched or "")[:120], line=line))

    def to_json(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    id: str
    class_id: int
    class_name: str
    owasp: str
    title: str
    loc: Loc
    severity: str = "medium"
    confidence: float = 0.5
    evidence_tier: str = "static-inference"
    #: blocking | investigative | coverage_gap. See prism/tiers.py.
    #: Gating a build needs precision; finding vulnerabilities needs
    #: recall. One number cannot serve both, so the disposition
    #: separates them and each is measured on its own.
    disposition: str = "investigative"
    disposition_reasons: List[str] = field(default_factory=list)
    #: What this conclusion actually rests on, and how well each part is known.
    #: A local finding depends on one observed construct; a taint finding
    #: depends on boundary, source, transfers, bindings, sanitizers, guards,
    #: sink and adjudication. Penalising the first for path concepts it never
    #: used is as wrong as promoting the second without verifying its boundary.
    evidence_scope: Optional[dict] = None
    # structural-proof | shimmed-execution | static-inference | convention-anomaly
    # | baseline-expectation | runtime-required
    detail: str = ""
    flow: Optional[str] = None
    trace: List[str] = field(default_factory=list)
    remediation: str = ""
    proof: Optional[Dict[str, Any]] = None
    suppressed: bool = False
    suppression_reason: str = ""
    impact_score: float = 0.0
    priority: float = 0.0
    fingerprint: str = ""
    #: The sink this finding is about, when it has one. Part of its identity.
    sink_id: str = ""

    #: Flows that reach the same defect by a different path. A user sees one
    #: finding; the alternates are evidence, not extra findings.
    alternate_paths: int = 0

    def compute_fingerprint(self) -> str:
        """Identity of the DEFECT, not of the path that found it.

        The flow id used to be part of this, so five interprocedural paths into
        one sink produced five findings with five different fingerprints and no
        way to collapse them. A user reading the report saw the same XSS at the
        same line five times. Identity is now class + location + sink; the
        alternate paths are counted on the surviving finding.
        """
        self.fingerprint = _fp(self.class_id, self.loc.file, self.loc.func,
                               self.title[:60], self.sink_id or "")
        return self.fingerprint


@dataclass
class ClassCoverage:
    class_id: int
    name: str
    owasp: str
    status: str          # analysed | not-applicable | partial | runtime-required
    reason: str = ""
    carriers_found: int = 0
    findings: int = 0
    evidence: List[str] = field(default_factory=list)
    #: Everything that widens the uncertainty of this class's verdict: graph
    #: holes, unparseable languages, unavailable adjudication, missing executor.
    #: A class may be `analysed` and still carry uncertainty; a reader who sees
    #: an empty findings list must be able to see what was not looked at.
    uncertainty: List[str] = field(default_factory=list)
    #: Which evidence tiers actually contributed. Empty means nothing did.
    evidence_tiers: List[str] = field(default_factory=list)


@dataclass
class ScanResult:
    repo: str
    facts: List[SecurityFacts] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    coverage: List[ClassCoverage] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    frameworks: List[str] = field(default_factory=list)

    def json(self) -> str:
        return json.dumps({
            "repo": self.repo,
            "frameworks": self.frameworks,
            "stats": self.stats,
            "findings": [asdict(f) for f in self.findings],
            "coverage": [asdict(c) for c in self.coverage],
        }, indent=2, default=str)


def sid(*parts: Any) -> str:
    """Stable short id for an IR element."""
    return _fp(*parts)[:16]
