"""Detectors for all 86 classes, expressed as *queries over the IR*.

Nothing here reads source. Every detector consumes the property graph built in
Pass 2, which is why adding a class costs ~10 lines and zero tokens, and why each
detector is unit-testable in a way a prompt never is.
"""
from __future__ import annotations

import os
import re
from collections import defaultdict
from typing import Callable, Dict, List, Optional, Set

from . import diagnostics as _D
from .model import CONFIGURED_TYPES  # noqa: F401
from .model import Finding, Loc, SecurityFacts, _fp
from .taxonomy import BY_ID

REGISTRY: Dict[str, Callable] = {}


def detector(name: str):
    def deco(fn):
        REGISTRY[name] = fn
        return fn
    return deco


class Ctx:
    def __init__(self, spg, inventory, facts):
        self.spg = spg
        self.inv = inventory
        self.facts: List[SecurityFacts] = list(facts)
        self.cfg = [c for f in facts for c in f.config]
        self.deps = [d for f in facts for d in f.deps]
        self.objects = [o for f in facts for o in f.objects]
        self.response_headers = [h for f in facts for h in f.response_headers]
        self.all_text_cache: Dict[str, str] = {}

    def cfg_find(self, pattern: str):
        rx = re.compile(pattern, re.I)
        return [c for c in self.cfg if rx.search(str(c.key)) or rx.search(str(c.value))]

    def has_fw(self, *fw) -> bool:
        return any(x in self.inv.frameworks for x in fw)


def mk(class_id: int, title: str, loc: Loc, *, detail: str = "", conf: float = 0.6,
       tier: str = "static-inference", trace: Optional[List[str]] = None,
       remediation: str = "", flow: str = "", sev: str = "",
       sink_id: str = "") -> Finding:
    c = BY_ID[class_id]
    f = Finding(id="", class_id=class_id, class_name=c.name, owasp=c.owasp,
                title=title, loc=loc, severity=sev or c.severity, confidence=conf,
                evidence_tier=tier, detail=detail, trace=trace or [],
                remediation=remediation, flow=flow or None)
    f.sink_id = sink_id
    f.compute_fingerprint()
    f.id = f.fingerprint
    return f


# =========================================================================== #
# Taint families -- one factory serves classes 1-8, 13, 15, 17, 36, 47, 70, 79
# =========================================================================== #
def _protecting_guards(ctx, fl, sym, fallback) -> set:
    """Guard kinds that protect THIS flow's sink context."""
    out = set()
    want = getattr(fl, "sink_kind", "")
    covering = [g for g in ctx.spg.guards
                if sym is None or sym.id in (g.covers or [])]
    if not covering:
        return set()
    for g in covering:
        # Effectiveness is already a property of the guard fact; re-deriving it
        # here would let the two definitions drift apart.
        if not g.protects:
            continue
        contexts = list(getattr(g, "contexts", None) or [])
        if contexts and want and want not in contexts:
            continue
        out.add(g.kind)
    return out


def _taint_family(class_id: int, sink_kinds: Set[str], needed_guard: Set[str],
                  remediation: str, external_only: bool = True,
                  source_kinds: Optional[Set[str]] = None):
    """source_kinds constrains WHICH untrusted origin qualifies. Without it, class 70
    (LLM output handling) fires on every SQL sink in the repo and the report becomes
    noise -- the same failure mode that makes per-class agent swarms unusable."""
    def run(ctx: Ctx) -> List[Finding]:
        out = []
        for fl, sym, path, guards in ctx.spg.exposed_flows():
            if fl.sink_kind not in sink_kinds:
                continue
            if fl.neutralised():
                continue
            if source_kinds is not None:
                src0 = ctx.spg.sources.get(fl.source_id)
                if not src0 or src0.kind not in source_kinds:
                    continue
            # A guard SUPPRESSES a finding, so suppression has to be
            # auditable. `continue` deleted the finding outright: it appeared in
            # no report, no certificate and no counter, which is exactly the
            # shape of an invisible false negative.
            # A guard suppresses ONLY where it actually protects. An HTML
            # encoder does not make a value safe for LDAP, and a control
            # recorded as ineffective protects nothing anywhere. `guards` was a
            # bare set of kinds, so any output_encoding fact on the path cleared
            # any encoding-sensitive finding -- including 575 Base64 encoders
            # and 43 encoders applied to a literal, on the development corpus.
            matched_guard = needed_guard & _protecting_guards(ctx, fl, sym, guards)
            src = ctx.spg.sources.get(fl.source_id)
            snk = ctx.spg.sinks.get(fl.sink_id)
            if not snk:
                continue
            reachable = len(path) > 0 and (sym.is_entrypoint or len(path) > 1)
            if external_only and not reachable and not sym.is_entrypoint:
                conf = 0.35
            else:
                conf = 0.55 + (0.2 if sym.is_entrypoint else 0.1)
            if src and src.kind in ("env", "cli_arg"):
                conf -= 0.2
            weak = ctx.spg.weak_guards_on_path(path)
            fnd = mk(class_id,
                          f"{BY_ID[class_id].name}: {src.kind if src else 'untrusted'} "
                          f"reaches {snk.kind} sink `{snk.callee[:48]}`",
                          fl.loc or snk.loc, conf=max(0.15, min(conf, 0.9)),
                          detail=f"source={src.expr[:90] if src else '?'} | "
                                 f"sink={snk.expr[:90]} | sanitizers={fl.sanitizers or 'none'} | "
                                 f"guards_on_path={sorted(guards) or 'none'}",
                          trace=[ctx.spg.symbols[p].qualified for p in path
                                 if p in ctx.spg.symbols],
                          remediation=remediation, flow=fl.id,
                          sink_id=fl.sink_id)
            if matched_guard:
                fnd.suppressed = True
                fnd.suppression_reason = (
                    f"A protecting control of kind {sorted(matched_guard)} covers "
                    f"this path. Recorded rather than dropped so the suppression "
                    f"can be reviewed.")
                fnd.confidence = max(0.05, fnd.confidence - 0.4)
            elif weak:
                kinds = sorted({w[0] for w in weak})
                why = sorted({(w[3] or f"{w[1]}/{w[2]}") for w in weak})
                fnd.detail += (
                    f" | controls present but NOT protecting: {kinds} ({why}) "
                    f"-- the finding stands")
            out.append(fnd)
        return out
    return run


REGISTRY["q_taint_sql"] = _taint_family(1, {"sql", "nosql"}, set(),
    "Bind every user value as a query parameter; never concatenate into SQL text.")
REGISTRY["q_taint_exec"] = _taint_family(2, {"exec"}, {"allowlist"},
    "Pass an argv array to a non-shell exec API and allow-list the executable.")
REGISTRY["q_taint_ldap"] = _taint_family(3, {"ldap", "xpath"}, set(),
    "Escape LDAP/XPath metacharacters with the framework encoder before filter assembly.")
REGISTRY["q_taint_ssti"] = _taint_family(4, {"template"}, set(),
    "Render a fixed template with a data context; never build the template from input.")
REGISTRY["q_taint_header"] = _taint_family(6, {"response_header"}, set(),
    "Strip CR/LF from any value placed in a response header.")
REGISTRY["q_taint_mail"] = _taint_family(7, {"mail_header"}, set(),
    "Strip CR/LF and use the mail library's address/header API rather than string joins.")
REGISTRY["q_taint_xss"] = _taint_family(8, {"response_body"}, {"output_encoding"},
    "Apply context-correct output encoding (HTML/attribute/JS/URL) at the sink.")
REGISTRY["q_ssrf"] = _taint_family(13, {"http_out"}, {"allowlist"},
    "Resolve and allow-list the destination host; block link-local and metadata ranges.")
REGISTRY["q_open_redirect"] = _taint_family(15, {"redirect"}, {"allowlist"},
    "Allow-list redirect targets, or use an indirection map of opaque keys.")
REGISTRY["q_path_traversal"] = _taint_family(17, {"fs_path", "file_write"}, {"allowlist"},
    "Canonicalise the resolved path and assert containment under the intended root.")
REGISTRY["q_log_injection"] = _taint_family(36, {"log"}, set(),
    "Strip newlines/control characters, or emit structured logs instead of interpolation.")
REGISTRY["q_deserialization"] = _taint_family(47, {"deserialize"}, {"schema_validate"},
    "Use a data-only format with a schema; never deserialise untrusted bytes to objects.")
MODEL_DERIVED = {"llm_output", "tool_result", "retrieved_doc", "agent_memory"}
REGISTRY["q_llm_output_handling"] = _taint_family(70,
    {"exec", "sql", "eval", "code_exec", "response_body", "file_write"}, set(),
    "Treat model output as untrusted input: validate against a schema before any sink.",
    source_kinds=MODEL_DERIVED)
REGISTRY["q_asi_code_exec"] = _taint_family(79, {"eval", "code_exec"}, {"human_approval"},
    "Do not execute model-generated code; if unavoidable, sandbox with no network or FS.",
    source_kinds=MODEL_DERIVED)
REGISTRY["q_asi_memory"] = _taint_family(82, {"memory_write"}, {"schema_validate"},
    "Validate and provenance-tag anything written to agent memory or a vector store.")
REGISTRY["q_llm_prompt_injection"] = _taint_family(66, {"prompt"}, {"schema_validate"},
    "Isolate untrusted content in a delimited data channel; never concatenate into instructions.")

#: Trust-boundary violation: attacker-controlled data crossing into server-side
#: session//state storage. There was no taint family for `session_write` at all,
#: so this category could only ever be reported from configuration files at a
#: synthetic location -- which is why it measured 0%.
_Q_TRUST_BOUNDARY = _taint_family(28, {"session_write"}, {"input_validation"},
    "Do not place attacker-controlled values into server-side session state; "
    "validate against an allow-list, or key the session entry by a server-chosen "
    "identifier instead.")


# =========================================================================== #
# A01 access control
# =========================================================================== #
@detector("q_idor")
def q_idor(ctx: Ctx) -> List[Finding]:
    out = []
    er = ctx.spg.entry_reachability()
    for f in ctx.facts:
        for sym in f.symbols:
            if not sym.is_entrypoint:
                continue
            takes_id = any(re.search(r"\b(id|uuid|_id|Id|pk|key|accountNumber|"
                                     r"customerId|orderId)\b", p) for p in sym.params) \
                       or bool(re.search(r"\{[\w]*[iI]d\}|:[\w]*[iI]d", sym.route or ""))
            if not takes_id:
                continue
            path = [sym.id] + [s for s in ctx.spg.callees.get(sym.id, ())]
            guards = ctx.spg.guards_on_path(path)
            if {"ownership", "tenant_scope"} & guards:
                continue

            # An inline authorisation check counts only if the value it decides
            # on is server-derived. PRISM used to see no inline checks at all,
            # so level3 (role from a client cookie), level4 (the same cookie,
            # base64-decoded) and level5 (role read from the database by the
            # verified token's user id) produced byte-identical findings --
            # and level5 is the corrected implementation.
            verdict, why = ctx.spg.authz_verdict_for(sym.name)
            if verdict == "protected":
                continue                       # a real control; not a finding
            extra = ""
            if verdict == "defeated":
                extra = f" | authorisation present but defeated: {why}"
            elif verdict == "unresolved":
                # Unproven is not protected. The finding stays, and says why.
                extra = f" | authorisation present but unproven: {why}"
            reads = [fl for fl in ctx.spg.flows
                     if fl.path and fl.path[0] in set(path) and fl.sink_kind in ("sql", "nosql")]
            conf = 0.7 if reads else 0.45
            if verdict == "defeated":
                conf = min(0.9, conf + 0.2)    # a broken control is evidence FOR
            elif verdict == "unresolved":
                conf -= 0.1
            out.append(mk(11, f"Resource addressed by client-supplied id without ownership check: "
                              f"{sym.name}{'(' + sym.route + ')' if sym.route else ''}",
                          sym.loc, conf=conf,
                          detail=f"params={sym.params[:4]} "
                                 f"guards={sorted(guards) or 'none'}{extra}",
                          remediation="Filter the query by the authenticated principal "
                                      "(owner_id/tenant_id), not only by the client id."))
    return out


@detector("q_privesc")
def q_privesc(ctx: Ctx) -> List[Finding]:
    out = []
    rx = re.compile(r"\b(role|roles|is_admin|isAdmin|authorities|permissions|scope|"
                    r"privilege|admin)\b", re.I)
    for fl, sym, path, guards in ctx.spg.exposed_flows():
        src = ctx.spg.sources.get(fl.source_id)
        snk = ctx.spg.sinks.get(fl.sink_id)
        if not src or not snk:
            continue
        if src.kind.startswith("http") and rx.search(src.expr + " " + snk.expr):
            if "input_validation" in guards and "authz" in guards:
                continue
            out.append(mk(12, f"Role/permission value derived from client input in {sym.name}",
                          fl.loc or sym.loc, conf=0.6,
                          detail=f"{src.expr[:80]} -> {snk.expr[:80]}",
                          remediation="Derive authority server-side from the session principal; "
                                      "never bind role fields from the request."))
    return out


@detector("q_biz_authz")
def q_biz_authz(ctx: Ctx) -> List[Finding]:
    """Logic pass candidate: a check exists but ignores ownership/state/limit."""
    out = []
    for f in ctx.facts:
        for sym in f.symbols:
            if not sym.is_entrypoint:
                continue
            g = ctx.spg.guards_by_symbol.get(sym.id, set())
            if "authz" in g and not ({"ownership", "tenant_scope"} & g):
                out.append(mk(14, f"Coarse authorization only (role checked, resource not) in {sym.name}",
                              sym.loc, conf=0.4, tier="static-inference",
                              detail=f"guards={sorted(g)}; candidate for Pass 6 logic review",
                              remediation="Add a resource-scoped predicate to the authorization "
                                          "decision, not just a role assertion."))
    return out


@detector("q_mass_assignment")
def q_mass_assignment(ctx: Ctx) -> List[Finding]:
    out = []
    rx = re.compile(r"@ModelAttribute|BeanUtils\.copyProperties|Object\.assign\(|"
                    r"\*\*request|\.update\(\*\*|setattr\(|from_dict|"
                    r"ObjectMapper\(\)\.readValue|json\.Unmarshal|c\.ShouldBind|"
                    r"\.\.\.req\.body|Object\.entries\(req")
    for f in ctx.facts:
        for s in f.sinks + []:
            pass
        for sym in f.symbols:
            blob = " ".join(sym.annotations) + " " + " ".join(sym.calls)
            if rx.search(blob):
                g = ctx.spg.guards_by_symbol.get(sym.id, set())
                if "input_validation" in g:
                    continue
                out.append(mk(16, f"Bind-all of request payload into a domain object in {sym.name}",
                              sym.loc, conf=0.55,
                              remediation="Bind to an explicit DTO with an allow-list of fields."))
    return out


@detector("q_csrf")
def q_csrf(ctx: Ctx) -> List[Finding]:
    out = []
    # `any(g.kind == "csrf")` counted a DISABLED csrf control as protection --
    # csrf().disable() is extracted with effect="disable" precisely so it can be
    # told apart from the real thing, and this detector was throwing that away.
    from .guards import discharges_expectation
    global_csrf = bool(ctx.cfg_find(r"csrf|SameSite")) or any(
        g.kind == "csrf" and discharges_expectation(g) for g in ctx.spg.guards)
    if global_csrf:
        return out
    mutating = [s for s in ctx.spg.symbols.values()
                if s.is_entrypoint and s.entry_kind == "http"
                and (s.http_method in ("POST", "PUT", "DELETE", "PATCH")
                     or re.search(r"@(Post|Put|Delete|Patch)", " ".join(s.annotations)))]
    if not mutating:
        return out
    stateless = ctx.has_fw("jwt")
    out.append(mk(18, f"No anti-CSRF mechanism found for {len(mutating)} state-changing routes",
                  mutating[0].loc, conf=0.4 if stateless else 0.65,
                  tier="baseline-expectation",
                  detail=("token-authenticated API detected (JWT) -- CSRF risk reduced but "
                          "cookie fallback should be confirmed" if stateless else
                          "no CSRF token, SameSite attribute, or framework protection found"),
                  remediation="Enable framework CSRF protection or set SameSite=Lax/Strict "
                              "on session cookies."))
    return out


@detector("q_graphql")
def q_graphql(ctx: Ctx) -> List[Finding]:
    out = []
    if not (ctx.has_fw("graphql") or any(f.file.endswith(".graphql") for f in ctx.facts)):
        return out
    txt = " ".join(str(c.key) + str(c.value) for c in ctx.cfg)
    if not re.search(r"depth|complexity|maxDepth|costAnalysis", txt, re.I):
        out.append(mk(19, "GraphQL schema without query depth/complexity limits",
                      Loc("(graphql)", 0), conf=0.6, tier="baseline-expectation",
                      remediation="Add depth and cost limits; disable introspection in production."))
    if re.search(r"introspection\s*[:=]\s*(true|True)", txt):
        out.append(mk(19, "GraphQL introspection appears enabled", Loc("(graphql)", 0),
                      conf=0.7, remediation="Disable introspection outside non-production."))
    return out


@detector("q_hpp")
def q_hpp(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for s in f.sources:
            if s.kind == "http_param" and re.search(r"getParameterValues|\[\]|getlist|"
                                                    r"URL\.Query\(\)\[", s.expr):
                out.append(mk(9, "Multi-valued parameter handling may differ across parsers",
                              s.loc, conf=0.3,
                              remediation="Normalise duplicate parameters explicitly at the edge."))
    return out


#: Values that make a framing control present but useless.
_XFO_INEFFECTIVE = {"allowall", "allow-from", ""}


def _header_writes(ctx: Ctx, *names: str):
    return [h for h in ctx.response_headers if h.name in names and h.decidable]


def _serves_responses(ctx: Ctx) -> bool:
    """Does this repository return HTTP responses at all?

    Was `any(f.role in ("controller", "template"))`, and `role` is derived from
    the file PATH. A class annotated @RestController but not living under a
    controllers/ directory came out `unknown` or `service`, so the header
    detectors skipped it entirely -- the gate depended on a naming convention
    rather than on an annotation the code actually carries. An HTTP entrypoint is
    direct evidence and is available in the graph.
    """
    if any(f.role in ("controller", "template") for f in ctx.facts):
        return True
    return any(s.is_entrypoint and s.entry_kind in ("http", "graphql")
               for s in ctx.spg.symbols.values())


def _absence_scope(ctx: Ctx) -> str:
    """Say what "not found" actually covers.

    "Not found" is not one claim. It can mean no global default, none on this
    route, none in the files analysed, or that the analysis did not complete.
    Reporting the weakest of these as the strongest is how a repository that
    sets X-Frame-Options five times was told it sets none.
    """
    degraded = sum(1 for f in ctx.facts if f.extractor != "deterministic")
    if degraded:
        return (f"not found in the files analysed; {degraded} file(s) fell back "
                f"to regex extraction, so this is incomplete rather than absent")
    return "not found in the files analysed"


@detector("q_clickjacking")
def q_clickjacking(ctx: Ctx) -> List[Finding]:
    if not _serves_responses(ctx):
        return []

    xfo = _header_writes(ctx, "x-frame-options")
    csp = [h for h in _header_writes(ctx, "content-security-policy")
           if "frame-ancestors" in (h.value or "").lower()]
    writes = xfo + csp
    global_writes = [h for h in writes if h.scope == "global"]

    # Present and effective, everywhere: nothing to report.
    effective = [h for h in global_writes
                 if h.name != "x-frame-options"
                 or (h.value or "").strip().lower() not in _XFO_INEFFECTIVE]
    if effective:
        return []

    # Present but useless is a DIFFERENT finding from absent, and a more useful
    # one: "X-Frame-Options: ALLOWALL" is a control someone believes they have.
    out: List[Finding] = []
    for h in writes:
        if h.name == "x-frame-options" and \
                (h.value or "").strip().lower() in _XFO_INEFFECTIVE:
            out.append(mk(20, f"X-Frame-Options set to {h.value!r}, which permits "
                              f"framing from any origin",
                          h.loc or Loc(h.symbol or "(security config)", 0),
                          conf=0.85, tier="structural-proof",
                          detail=f"written by {h.api} at {h.scope} scope"
                                 f"{' on route ' + h.route if h.route else ''}",
                          remediation="Use DENY or SAMEORIGIN, or CSP "
                                      "frame-ancestors 'none'."))
    if out:
        return out

    if writes:
        # Route-scoped only. The honest claim is about the default, not about
        # the repository.
        routes = sorted({h.route or h.symbol for h in writes})
        return [mk(20, f"No default framing protection; X-Frame-Options or "
                       f"frame-ancestors is set on {len(writes)} response(s) only",
                   Loc("(security config)", 0), conf=0.6,
                   tier="baseline-expectation",
                   detail=f"Set at route scope by: {', '.join(r[:60] for r in routes[:4])}"
                          f"{' ...' if len(routes) > 4 else ''}. No filter, "
                          f"interceptor or security configuration sets it for "
                          f"every response.",
                   remediation="Set frame-ancestors 'none' in a global CSP, or "
                               "X-Frame-Options: DENY in a filter.")]

    return [mk(20, "No X-Frame-Options / frame-ancestors directive found",
               Loc("(security config)", 0), conf=0.6, tier="baseline-expectation",
               detail=f"Scope of this claim: {_absence_scope(ctx)}. Decided from "
                      f"extracted response-header writes, not from file text -- "
                      f"documentation, comments and translation bundles that "
                      f"mention the header do not count as a control.",
               remediation="Set frame-ancestors 'none' in CSP, or X-Frame-Options: DENY.")]


# =========================================================================== #
# A04 crypto
# =========================================================================== #
@detector("q_weak_crypto")
def q_weak_crypto(ctx: Ctx) -> List[Finding]:
    from .rules import INSECURE_MODES, WEAK_ALGOS
    out = []
    for f in ctx.facts:
        for c in f.crypto:
            reasons = []
            if c.algorithm in WEAK_ALGOS:
                reasons.append(f"broken algorithm {c.algorithm}")
            if c.mode in INSECURE_MODES:
                reasons.append(f"insecure mode {c.mode.upper()}")
            if c.algorithm == "rsa" and 0 < c.key_bits < 2048:
                reasons.append(f"RSA key size {c.key_bits}")
            if c.randomness == "insecure":
                reasons.append("non-cryptographic RNG")
            if not reasons:
                continue
            sev = "critical" if c.randomness == "insecure" or c.algorithm in ("md5", "sha1") else "high"
            out.append(mk(21, "Cryptographic weakness: " + "; ".join(reasons), c.loc or Loc(f.file),
                          conf=0.8, tier="structural-proof", sev=sev,
                          remediation="Use AES-GCM (or ChaCha20-Poly1305), SHA-256+, RSA>=3072 "
                                      "or ECDSA P-256, and a CSPRNG."))
    return out


@detector("q_secrets")
def q_secrets(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for s in f.secrets:
            conf = {"private_key": 0.95, "private_key_payload": 0.95,
                    "aws_access_key": 0.95, "aws_secret": 0.9,
                    "github_token": 0.9, "slack_token": 0.9, "llm_api_key": 0.9,
                    "jwt": 0.7, "conn_string": 0.85, "bearer": 0.7,
                    "test_fixture": 0.4}.get(s.kind, 0.55)
            if f.role in ("test", "generated"):
                conf -= 0.25
            # A credential in a test path is DEMOTED, not deleted. Severity and
            # confidence drop and the reason travels with the finding, so the
            # information survives triage instead of disappearing into a filter.
            sev = s.severity_hint or ""
            if s.kind == "test_fixture":
                conf = min(conf, 0.4)
            out.append(mk(22, f"Hardcoded {s.kind.replace('_', ' ')} in {os.path.basename(f.file)}",
                          s.loc, conf=max(0.2, conf), tier="structural-proof",
                          sev=sev,
                          detail=f"entropy={s.entropy} context={s.context[:70]}",
                          remediation="Move to a secret manager and rotate the exposed value."))
    return out


@detector("q_git_secrets")
def q_git_secrets(ctx: Ctx) -> List[Finding]:
    return []   # requires git history; Pass 0 marks N/A when .git is absent


@detector("q_cbom")
def q_cbom(ctx: Ctx) -> List[Finding]:
    """Class 25 is an inventory, not a vulnerability -- emitted as info findings so
    the CBOM and PQC exposure ride the same report."""
    agg: Dict[str, int] = defaultdict(int)
    for f in ctx.facts:
        for c in f.crypto:
            agg[f"{c.algorithm}|{c.mode}|{c.key_bits}|{c.pqc_risk}"] += 1
    out = []
    for k, n in sorted(agg.items(), key=lambda x: -x[1])[:60]:
        algo, mode, bits, pqc = k.split("|")
        if pqc in ("quantum_vulnerable", "broken"):
            out.append(mk(25, f"CBOM: {algo}{'/' + mode if mode else ''}"
                              f"{' ' + bits if bits != '0' else ''} -- {pqc} ({n} uses)",
                          Loc("(cbom)", 0), conf=0.9, tier="structural-proof", sev="info",
                          remediation="Track under the PQC migration plan; prioritise long-lived "
                                      "confidentiality and signing keys."))
    return out


@detector("q_key_handling")
def q_key_handling(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for c in f.crypto:
            if c.key_source == "literal":
                out.append(mk(26, "Key material handled in application memory from a literal",
                              c.loc or Loc(f.file), conf=0.7,
                              remediation="Delegate key operations to an HSM/KMS; never embed keys."))
    return out


@detector("q_file_upload")
def q_file_upload(ctx: Ctx) -> List[Finding]:
    out = []
    rx = re.compile(r"MultipartFile|FileUpload|req\.files|request\.files|multer|"
                    r"FormFile|\.upload\(|UploadedFile")
    for f in ctx.facts:
        for sym in f.symbols:
            if not rx.search(" ".join(sym.calls) + " ".join(sym.params) + " ".join(sym.annotations)):
                continue
            g = ctx.spg.guards_by_symbol.get(sym.id, set())
            missing = [n for n, k in (("content-type validation", "content_type_check"),
                                      ("size limit", "size_limit"),
                                      ("extension allow-list", "allowlist")) if k not in g]
            if missing:
                out.append(mk(23, f"File upload without {', '.join(missing)} in {sym.name}",
                              sym.loc, conf=0.6,
                              remediation="Validate magic bytes and declared type, cap size, and "
                                          "store outside the web root with a generated name."))
    return out


# =========================================================================== #
# A07 authn
# =========================================================================== #
@detector("q_authn_bypass")
def q_authn_bypass(ctx: Ctx) -> List[Finding]:
    out = []
    for c in ctx.cfg:
        v = str(c.value)
        if re.search(r"permitAll|anonymous|\*\*|/\*\*|antMatchers.*\*\*", v) and \
           re.search(r"security|auth|filter|matcher", str(c.key), re.I):
            out.append(mk(27, f"Wildcard authentication exclusion: {c.key}={v[:60]}",
                          Loc(c.file, c.line), conf=0.7,
                          remediation="Replace wildcard exclusions with an explicit route list."))
    auth_shaped = re.compile(r"auth|login|token|session|permission|role|verify|validate|"
                             r"credential|principal|access|guard|secur", re.I)
    for f in ctx.facts:
        for e in f.exceptions:
            if not e.fail_open:
                continue
            # Class 27 is about auth DECISIONS. A fail-open catch elsewhere is class 57.
            if not (auth_shaped.search(e.loc.func or "") or auth_shaped.search(f.file)):
                continue
            out.append(mk(27, "Authentication/authorization path returns success on exception",
                          e.loc, conf=0.75, tier="structural-proof",
                          detail=f"{e.loc.func.split(':')[-1]}: {e.caught[:70]}",
                          remediation="Fail closed: deny on any error in an auth decision."))
    return out


@detector("q_session")
def q_session(ctx: Ctx) -> List[Finding]:
    # Object-level cookie configuration first. The config-file scan below can
    # only see deployment descriptors; a cookie constructed in code is invisible
    # to it, which is why this category measured 0%.
    out = q_object_config(ctx, types={"Cookie", "HttpCookie"})
    # Trust-boundary violations: untrusted data reaching session state.
    out += _Q_TRUST_BOUNDARY(ctx)
    txt = " ".join(f"{c.key}={c.value}" for c in ctx.cfg)
    if re.search(r"session|cookie", txt, re.I) or any(
            s.kind == "session_write" for s in ctx.spg.sinks.values()):
        for attr, rx, rem in (
                ("HttpOnly", r"http[-_]?only\s*[=:]\s*(true|True|1)",
                 "Set HttpOnly on session cookies."),
                ("Secure", r"\bsecure\s*[=:]\s*(true|True|1)",
                 "Set Secure on session cookies."),
                ("SameSite", r"same[-_]?site", "Set SameSite=Lax or Strict.")):
            if not re.search(rx, txt, re.I):
                out.append(mk(28, f"Session cookie attribute not set: {attr}",
                              Loc("(session config)", 0), conf=0.5,
                              tier="baseline-expectation", remediation=rem))
    if re.search(r"session[_.]?fixation\s*[=:]\s*(none|false)|changeSessionId\s*\(\s*false",
                 txt, re.I):
        out.append(mk(28, "Session id not rotated on authentication", Loc("(session config)", 0),
                      conf=0.7, remediation="Rotate the session identifier on privilege change."))
    return out


@detector("q_object_config")
def q_object_config(ctx: Ctx,
                    types: Optional[Set[str]] = None) -> List[Finding]:
    """Absence analysis at object granularity.

    A cookie added to a response without Secure/HttpOnly is a finding about a
    call that was never made. No source-to-sink query can see it: there is no
    flow, and the sink is not tainted. The previous detector looked only at
    configuration FILES, so a cookie constructed in code was invisible and the
    whole category scored 0%.

    Only objects that are actually handed off are reported: an object that is
    constructed and never committed cannot expose anything.
    """
    out: List[Finding] = []
    for ob in ctx.objects:
        if types is not None and ob.type not in types:
            continue
        spec = CONFIGURED_TYPES.get(ob.type)
        if not spec or not ob.committed_by:
            continue
        missing = ob.missing(spec["required"])
        if not missing:
            continue
        loc = ob.commit_loc or ob.loc
        # Configuration absence belongs to the object being configured.  XML
        # factories were historically routed to class 13 (SSRF) merely because
        # it was the fallback branch here; that corrupted both taxonomies.
        # CONFIGURED_TYPES currently has exactly these two security families.
        cls = 28 if ob.type in ("Cookie", "HttpCookie") else 5
        # An object-configuration absence is not an inference: PRISM observed
        # the construction, every configuration call made on it, and the call
        # that hands it off. Nothing is being guessed, and there is no flow for
        # an oracle to adjudicate -- the evidence is the ABSENCE of a call on a
        # fully-observed object lifecycle. That is proof-grade, and it is why
        # this category could never reach the blocking tier before.
        out.append(mk(
            cls,
            f"{ob.type} `{ob.var}` reaches {ob.committed_by} without "
            f"{', '.join(missing)}",
            loc, conf=0.9, tier="structural-proof",
            detail=(f"Constructed at line {ob.loc.line}; configuration applied: "
                    f"{', '.join(ob.methods) or 'none'}. Required but absent: "
                    f"{', '.join(missing)}."),
            remediation=(f"Call {', '.join(m.split('(')[0] for m in missing)} on "
                         f"`{ob.var}` before {ob.committed_by}.")))
    return out


@detector("q_jwt")
def q_jwt(ctx: Ctx) -> List[Finding]:
    out = []
    if not ctx.has_fw("jwt"):
        return out
    for f in ctx.facts:
        # Sinks, guards and imports only. `setAlgorithm("none")` is none of
        # those, so the most direct evidence of alg=none acceptance was
        # invisible to this detector. Call expressions carry it, and they are
        # already extracted per symbol.
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(
            g.mechanism for g in f.guards) + "\n".join(f.imports) + "\n".join(
            c for sym in f.symbols for c in sym.calls)
        hits = []
        # `['"]none['"]` was an alternative here -- the bare string 'none' in a
        # blob that includes sink expressions and guard mechanisms. Once
        # response-header values became facts, the CSP directive
        # `frame-ancestors 'none'` matched it and produced "JWT: alg=none
        # accepted" against a clickjacking controller with no JWT in it. The
        # string 'none' occurs in CSS, CSP, and configuration constantly; only
        # forms that name the ALGORITHM are evidence.
        if re.search(r"alg\s*[:=]\s*['\"]?none\b|['\"]alg['\"]\s*:\s*['\"]none['\"]|"
                     r"\bNONE_ALGORITHM\b|setAlgorithm\s*\(\s*['\"]none['\"]|"
                     r"algorithms\s*=\s*\[\s*\]", blob, re.I):
            hits.append(("alg=none accepted", 0.85))
        if re.search(r"decode\([^)]*verify\s*=\s*False|verify_signature\s*[:=]\s*False|"
                     r"decode\([^,)]+\)\s*$|jwt\.decode\([^)]*options\s*=\s*\{[^}]*verify", blob):
            hits.append(("signature verification disabled or omitted", 0.8))
        if re.search(r"parseClaimsJws|jwt\.verify|decode\(", blob) and not re.search(
                r"exp|expiresIn|expiration|maxAge", blob):
            hits.append(("no expiry validation", 0.5))
        if re.search(r"jwt\.verify|decode\(", blob) and not re.search(
                r"audience|aud\b|issuer|iss\b", blob):
            hits.append(("audience/issuer not validated", 0.45))
        for msg, conf in hits:
            out.append(mk(29, f"JWT: {msg}", Loc(f.file, 0), conf=conf,
                          remediation="Pin the algorithm, verify signature, and assert exp/aud/iss."))
    return out


@detector("q_oauth")
def q_oauth(ctx: Ctx) -> List[Finding]:
    out = []
    if not ctx.has_fw("oauth"):
        return out
    blob = " ".join(f"{c.key}={c.value}" for c in ctx.cfg) + " ".join(
        s.expr for s in ctx.spg.sinks.values())
    if not re.search(r"\bstate\b", blob, re.I):
        out.append(mk(30, "OAuth flow without a state parameter", Loc("(oauth config)", 0),
                      conf=0.6, remediation="Include and verify an unguessable state value."))
    if not re.search(r"pkce|code_challenge", blob, re.I):
        out.append(mk(30, "OAuth authorization-code flow without PKCE", Loc("(oauth config)", 0),
                      conf=0.55, remediation="Enable PKCE (S256) for all authorization-code flows."))
    if re.search(r"response_type\s*[=:]\s*['\"]?token", blob, re.I):
        out.append(mk(30, "Implicit flow in use (response_type=token)", Loc("(oauth config)", 0),
                      conf=0.8, remediation="Migrate to authorization code with PKCE."))
    if re.search(r"redirect_uri\s*[=:]\s*['\"]?\*|redirect.*\*", blob, re.I):
        out.append(mk(30, "Wildcard redirect_uri registration", Loc("(oauth config)", 0),
                      conf=0.75, remediation="Register exact redirect URIs."))
    return out


@detector("q_smuggling")
def q_smuggling(ctx: Ctx) -> List[Finding]:
    out = []
    for c in ctx.cfg:
        if re.search(r"proxy_(pass|http_version)|Transfer-Encoding|Content-Length", str(c.key) + str(c.value), re.I):
            if re.search(r"http_version\s+1\.0", str(c.value)):
                out.append(mk(31, "Proxy downgrades to HTTP/1.0 — CL/TE handling divergence risk",
                              Loc(c.file, c.line), conf=0.5,
                              remediation="Use HTTP/1.1+ to the upstream and reject ambiguous "
                                          "Content-Length/Transfer-Encoding combinations."))
    return out


@detector("q_websocket")
def q_websocket(ctx: Ctx) -> List[Finding]:
    if not ctx.has_fw("websocket"):
        return []
    out = []
    for f in ctx.facts:
        if "websocket" not in " ".join(f.imports).lower() and "websocket" not in f.file.lower():
            continue
        g = {gg.kind for gg in f.guards}
        if not ({"origin_check", "authn"} & g):
            out.append(mk(32, "WebSocket upgrade without origin check or authentication",
                          Loc(f.file, 0), conf=0.6, tier="baseline-expectation",
                          remediation="Validate the Origin header and authenticate before upgrade."))
    return out


# =========================================================================== #
# A09 logging & privacy
# =========================================================================== #
SENSITIVE_RX = re.compile(
    r"\b(pan|card_?number|cardnumber|cvv|cvc|ssn|social_?security|tax_?id|"
    r"password|passwd|secret|token|api_?key|auth|dob|date_?of_?birth|"
    r"account_?number|routing|iban|mrn|diagnosis|patient|salary|"
    r"first_?name|last_?name|email|phone|address)\b", re.I)


@detector("q_sensitive_logs")
def q_sensitive_logs(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for s in f.sinks:
            if s.kind != "log":
                continue
            m = SENSITIVE_RX.search(s.expr)
            if not m:
                continue
            hi = bool(re.search(r"pan|card|cvv|ssn|password|secret|token|api_?key",
                                m.group(0), re.I))
            out.append(mk(34, f"Sensitive field `{m.group(0)}` written to logs",
                          s.loc, conf=0.7 if hi else 0.45,
                          sev="high" if hi else "medium",
                          detail=s.expr[:100],
                          remediation="Mask or omit the field; log an opaque reference instead."))
    return out


@detector("q_sensitive_exposure")
def q_sensitive_exposure(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for s in f.sinks:
            if s.kind != "response_body":
                continue
            m = re.search(r"\b(pan|card_?number|cvv|ssn|password|secret|private_?key|"
                          r"api_?key|token|salary|diagnosis|mrn)\b", s.expr, re.I)
            if m:
                out.append(mk(33, f"Sensitive field `{m.group(0)}` in response body", s.loc,
                              conf=0.65, detail=s.expr[:100],
                              remediation="Project responses through an explicit DTO; never "
                                          "serialise entities wholesale."))
    return out


@detector("q_insufficient_logging")
def q_insufficient_logging(ctx: Ctx) -> List[Finding]:
    out = []
    for sid, sym in ctx.spg.symbols.items():
        if not sym.is_entrypoint:
            continue
        g = ctx.spg.guards_by_symbol.get(sid, set())
        if not ({"authn", "authz"} & g):
            continue
        reach = ctx.spg.reachable_from(sid, 3)
        logs = any(fl.sink_kind == "log" for fl in ctx.spg.flows
                   if fl.path and fl.path[0] in reach)
        has_log_sink = any(s.kind == "log" and s.loc.func == sym.qualified
                           for s in ctx.spg.sinks.values())
        if not logs and not has_log_sink:
            out.append(mk(35, f"Security-relevant endpoint emits no log event: {sym.name}",
                          sym.loc, conf=0.4, tier="convention-anomaly",
                          remediation="Emit an authenticated, attributable audit event for "
                                      "authorization decisions and state changes."))
    return out


@detector("q_privacy")
def q_privacy(ctx: Ctx) -> List[Finding]:
    out = []
    pii_files = [f for f in ctx.facts
                 if sum(1 for s in f.sinks if SENSITIVE_RX.search(s.expr)) >= 3]
    if not pii_files:
        return out
    txt = " ".join(f"{c.key}" for c in ctx.cfg)
    if not re.search(r"retention|consent|gdpr|ccpa|delete_user|erasure|anonymi", txt, re.I):
        out.append(mk(37, f"Personal data handled in {len(pii_files)} files with no retention, "
                          f"consent, or erasure mechanism found",
                      Loc(pii_files[0].file, 0), conf=0.4, tier="baseline-expectation",
                      remediation="Document lawful basis and implement deletion/export paths."))
    return out


# =========================================================================== #
# A02 misconfiguration
# =========================================================================== #
MISCONFIG_RULES = [
    (r"debug", r"^(true|True|1|on)$", "Debug mode enabled", 0.8, "high"),
    (r"(show|display)_?error|whitelabel|stacktrace|include-stacktrace", r"^(true|always|on|1)$",
     "Verbose errors / stack traces exposed", 0.75, "medium"),
    (r"ssl.*verify|verify.?ssl|InsecureSkipVerify|reject_?unauthorized|checkServerIdentity",
     r"^(false|False|0|off)$", "TLS certificate verification disabled", 0.9, "critical"),
    (r"hostname.?verif", r"^(false|none|ALLOW_ALL)$", "TLS hostname verification disabled", 0.9, "critical"),
    (r"autoindex|directory.?listing|list_?dir", r"^(true|on|1)$", "Directory listing enabled", 0.7, "medium"),
    (r"(user(name)?|login)$", r"^(admin|root|sa|guest|test)$", "Default credential value", 0.6, "high"),
    (r"password", r"^(admin|password|changeme|root|123456|secret|test)$",
     "Default/weak credential value", 0.85, "critical"),
    (r"allow_?origin|cors.*origin", r"^\*$", "Wildcard CORS origin", 0.8, "high"),
    (r"privileged", r"^(true|True)$", "Privileged container", 0.9, "critical"),
    (r"hostNetwork|hostPID|hostIPC", r"^(true|True)$", "Host namespace shared with container", 0.85, "high"),
    (r"runAsNonRoot", r"^(false|False)$", "Container permitted to run as root", 0.8, "high"),
    (r"allowPrivilegeEscalation", r"^(true|True)$", "Privilege escalation allowed in container", 0.85, "high"),
    (r"readOnlyRootFilesystem", r"^(false|False)$", "Writable container root filesystem", 0.5, "medium"),
]


@detector("q_misconfig")
def q_misconfig(ctx: Ctx) -> List[Finding]:
    out = []
    for c in ctx.cfg:
        k, v = str(c.key), str(c.value).strip().strip('"\'')
        for krx, vrx, msg, conf, sev in MISCONFIG_RULES:
            if re.search(krx, k, re.I) and re.match(vrx, v, re.I):
                out.append(mk(38, f"{msg}: {k}={v[:40]}", Loc(c.file, c.line),
                              conf=conf, sev=sev, tier="structural-proof",
                              remediation="Correct the setting for production profiles and "
                                          "assert it in a configuration test."))
                break
    for f in ctx.facts:
        for cu in f.crypto:
            if cu.algorithm == "tls" or "tls" in cu.algorithm:
                pass
    for f in ctx.facts:
        blob = " ".join(s.expr for s in f.sinks)
        if re.search(r"trustAllCerts|TrustManager\[\]|InsecureSkipVerify\s*:\s*true|"
                     r"verify\s*=\s*False|rejectUnauthorized:\s*false|"
                     r"NODE_TLS_REJECT_UNAUTHORIZED", blob):
            out.append(mk(38, "Certificate validation disabled in code", Loc(f.file, 0),
                          conf=0.9, sev="critical", tier="structural-proof",
                          remediation="Never disable certificate or hostname validation."))
    return out


@detector("q_cors")
def q_cors(ctx: Ctx) -> List[Finding]:
    out = []
    blob_items = [(f"{c.key}={c.value}", Loc(c.file, c.line)) for c in ctx.cfg]
    for f in ctx.facts:
        for s in f.sinks:
            if s.kind == "response_header" and re.search(r"Access-Control", s.expr, re.I):
                blob_items.append((s.expr, s.loc))
    for txt, loc in blob_items:
        wild = re.search(r"Allow-?Origin[\"'\s:=]*\*|allowedOrigins?[\s:=\[\"']*\*|"
                         r"origin\s*[:=]\s*['\"]?\*", txt, re.I)
        refl = re.search(r"Allow-?Origin.*(request|req)\.(headers?|get)|origin\s*=\s*request", txt, re.I)
        creds = re.search(r"Allow-?Credentials[\"'\s:=]*true|credentials\s*[:=]\s*true", txt, re.I)
        nullorigin = re.search(r"origin.*['\"]null['\"]", txt, re.I)
        if (wild or refl or nullorigin) and creds:
            out.append(mk(39, "CORS allows credentials with a wildcard/reflected/null origin",
                          loc, conf=0.85, sev="critical", tier="structural-proof",
                          detail=txt[:100],
                          remediation="Echo only allow-listed origins when credentials are enabled."))
        elif wild:
            out.append(mk(39, "Wildcard CORS origin", loc, conf=0.6, detail=txt[:100],
                          remediation="Restrict Access-Control-Allow-Origin to known origins."))
        elif refl:
            out.append(mk(39, "CORS origin reflected from the request", loc, conf=0.7,
                          detail=txt[:100],
                          remediation="Validate the Origin against an allow-list before echoing."))
    return out


@detector("q_csp")
def q_csp(ctx: Ctx) -> List[Finding]:
    if not _serves_responses(ctx):
        return []

    csp = _header_writes(ctx, "content-security-policy",
                         "content-security-policy-report-only")
    # A helmet()/middleware call is a global CSP even without a literal value.
    helmet = any(re.search(r"helmet\s*\(|contentSecurityPolicy", s.expr or "", re.I)
                 for s in ctx.spg.sinks.values())

    weak = [h for h in csp if re.search(r"unsafe-inline|unsafe-eval|default-src\s+\*",
                                        h.value or "", re.I)]
    if weak:
        h = weak[0]
        return [mk(40, "Weak CSP directives (unsafe-inline/unsafe-eval/wildcard)",
                   h.loc or Loc("(security config)", 0), conf=0.75,
                   detail=f"{h.name}: {h.value!r} at {h.scope} scope",
                   remediation="Remove unsafe-* and use nonces or hashes.")]

    if any(h.scope == "global" for h in csp) or helmet:
        return []

    if csp:
        return [mk(40, f"No default Content-Security-Policy; CSP is set on "
                       f"{len(csp)} response(s) only",
                   Loc("(security config)", 0), conf=0.6,
                   tier="baseline-expectation",
                   detail="Set at route scope by "
                          + ", ".join(sorted({h.symbol[:60] for h in csp})[:3])
                          + ". No filter, interceptor or security configuration "
                            "sets a CSP for every response.",
                   remediation="Add a global CSP with default-src 'self'.")]

    return [mk(40, "No Content-Security-Policy configured", Loc("(security config)", 0),
               conf=0.6, tier="baseline-expectation",
               detail=f"Scope of this claim: {_absence_scope(ctx)}. Decided from "
                      f"extracted response-header writes, not from file text.",
               remediation="Add a CSP with default-src 'self' and no unsafe-inline.")]


@detector("q_cache_poisoning")
def q_cache_poisoning(ctx: Ctx) -> List[Finding]:
    out = []
    for c in ctx.cfg:
        blob = f"{c.key}={c.value}"
        if re.search(r"cache", str(c.key), re.I) and re.search(
                r"X-Forwarded|X-Original|X-Host|ignore.?header", blob, re.I):
            out.append(mk(41, f"Cache key may exclude a request-controlled header: {c.key}",
                          Loc(c.file, c.line), conf=0.5,
                          remediation="Include every request-influencing header in the cache key, "
                                      "or strip it at the edge."))
    return out


@detector("q_subdomain")
def q_subdomain(ctx: Ctx) -> List[Finding]:
    out = []
    for c in ctx.cfg:
        v = str(c.value)
        if re.search(r"CNAME|alias", str(c.key), re.I) and re.search(
                r"\.(s3|cloudfront|azurewebsites|herokuapp|github\.io|netlify|"
                r"elasticbeanstalk|trafficmanager)\.", v, re.I):
            out.append(mk(42, f"DNS alias to a cloud resource that may be deprovisioned: {v[:60]}",
                          Loc(c.file, c.line), conf=0.4, tier="runtime-required",
                          remediation="Verify the target still exists and is owned; remove "
                                      "dangling records."))
    return out


# =========================================================================== #
# A03 supply chain
# =========================================================================== #
@detector("q_sca")
def q_sca(ctx: Ctx) -> List[Finding]:
    from .prove import sca_findings
    return sca_findings(ctx)


@detector("q_cicd")
def q_cicd(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        if f.role != "ci":
            continue
        for c in f.config:
            v = str(c.value)
            if re.search(r"\$\{\{\s*github\.event\.(issue|pull_request|comment|"
                         r"head_ref|head_commit)", v):
                out.append(mk(44, "Untrusted event data interpolated into a pipeline step",
                              Loc(f.file, c.line), conf=0.85, sev="critical",
                              tier="structural-proof", detail=v[:100],
                              remediation="Pass event data through an env var and quote it; never "
                                          "interpolate directly into run:."))
            if re.search(r"uses\s*:", str(c.key)) or "uses" in str(c.key):
                if re.search(r"@(main|master|v\d+)$", v) and not re.search(r"@[0-9a-f]{40}", v):
                    out.append(mk(44, f"Third-party action not pinned to a commit SHA: {v[:60]}",
                                  Loc(f.file, c.line), conf=0.6,
                                  remediation="Pin actions to a full commit SHA."))
            if re.search(r"pull_request_target", v + str(c.key)):
                out.append(mk(44, "pull_request_target grants secrets to fork-controlled code",
                              Loc(f.file, c.line), conf=0.8, sev="high",
                              remediation="Use pull_request, or split into a privileged job that "
                                          "never checks out fork code."))
    return out


LICENCE_RISK = {"gpl-3.0": "copyleft", "gpl-2.0": "copyleft", "agpl-3.0": "strong-copyleft",
                "agpl": "strong-copyleft", "lgpl": "weak-copyleft", "sspl": "forbidden",
                "bsl": "forbidden", "cc-by-nc": "non-commercial"}


@detector("q_licence")
def q_licence(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for c in f.config:
            v = str(c.value).lower()
            if "licen" not in str(c.key).lower():
                continue
            for lic, risk in LICENCE_RISK.items():
                if lic in v:
                    out.append(mk(45, f"{risk} licence in dependency tree: {v[:40]}",
                                  Loc(f.file, c.line), conf=0.7,
                                  remediation="Review against the organisation's licence policy."))
                    break
    return out


@detector("q_deadcode")
def q_deadcode(ctx: Ctx) -> List[Finding]:
    out = []
    er = ctx.spg.entry_reachability()
    unreachable = [s for sid, s in ctx.spg.symbols.items()
                   if sid not in er and not s.is_entrypoint and s.name != "<module>"]
    total = max(1, len(ctx.spg.symbols))
    if ctx.spg.entrypoints and len(unreachable) / total > 0.35:
        # ANALYSIS COVERAGE, not an application defect. The `incomplete` tier
        # routes this to coverage_gap, which PRISM defines as "what was NOT
        # analysed... never a safe conclusion". Same visibility, no effect on
        # any vulnerability count, and the title now says whose limitation it is.
        out.append(mk(46, f"Analysis coverage: {len(unreachable)} of {total} symbols were "
                          f"not reached from any entrypoint PRISM resolved",
                      Loc("(call graph)", 0), conf=0.4, sev="info",
                      tier="incomplete",
                      detail="A statement about PRISM's call graph, not about the "
                             "application. Framework-invoked code -- Spring "
                             "dispatch, JPA repository proxies, Jackson "
                             "accessors, DI-constructed beans -- is reachable at "
                             "runtime and not reachable here, so a high figure "
                             "measures the entrypoint model. The count also "
                             "moves with scan scope. Edge resolution rate: "
                             f"{ctx.spg.stats()['edge_resolution_rate']}",
                      remediation="Treat as a review queue for PRISM's coverage, "
                                  "not as dead code. Confirm with runtime "
                                  "coverage before removing anything."))
    imported: Set[str] = set()
    for f in ctx.facts:
        imported |= {i.split(".")[0].split("/")[-1].lower() for i in f.imports}
    unused = [d for d in ctx.deps if d.direct and d.name and
              d.name.split(":")[-1].split("/")[-1].lower().replace("-", "_") not in
              {i.replace("-", "_") for i in imported}]
    if unused and len(unused) < len(ctx.deps):
        out.append(mk(46, f"{len(unused)} declared dependencies never imported",
                      Loc(unused[0].file, 0), conf=0.45, sev="info",
                      detail=", ".join(d.name for d in unused[:12]),
                      remediation="Remove to shrink the attack surface and CVE exposure."))
    return out


# =========================================================================== #
# A06/A08/A10 logic & correctness
# =========================================================================== #
@detector("q_rate_limit")
def q_rate_limit(ctx: Ctx) -> List[Finding]:
    out = []
    any_rl = any(g.kind == "rate_limit" for g in ctx.spg.guards) or bool(
        ctx.cfg_find(r"rate.?limit|throttl|burst"))
    sensitive = [s for s in ctx.spg.symbols.values() if s.is_entrypoint and re.search(
        r"login|signin|auth|token|register|signup|reset|forgot|otp|verify|search|export|"
        r"report|bulk|upload", (s.name or "") + (s.route or ""), re.I)]
    for s in sensitive:
        if "rate_limit" in ctx.spg.guards_by_symbol.get(s.id, set()):
            continue
        out.append(mk(48, f"No rate limit on sensitive endpoint: {s.name}"
                          f"{'(' + s.route + ')' if s.route else ''}",
                      s.loc, conf=0.6 if not any_rl else 0.35,
                      tier="baseline-expectation" if not any_rl else "convention-anomaly",
                      remediation="Throttle per principal and per IP; add exponential backoff "
                                  "on repeated failure."))
    return out


MONEY_RX = re.compile(r"\b(amount|balance|price|total|qty|quantity|limit|credit|debit|"
                      r"discount|fee|rate|units|shares)\b", re.I)


@detector("q_field_validation")
def q_field_validation(ctx: Ctx) -> List[Finding]:
    out = []
    for fl, sym, path, guards in ctx.spg.exposed_flows():
        src = ctx.spg.sources.get(fl.source_id)
        if not src or not src.kind.startswith("http"):
            continue
        if not MONEY_RX.search(src.expr):
            continue
        if "input_validation" in guards:
            continue
        out.append(mk(49, f"Business-critical field taken from client without server-side "
                          f"validation in {sym.name}", fl.loc or sym.loc, conf=0.55,
                      detail=src.expr[:100],
                      remediation="Re-derive or bound the value server-side; never trust a "
                                  "client-supplied amount or limit."))
    return out


@detector("q_race")
def q_race(ctx: Ctx) -> List[Finding]:
    out = []
    for sid, sym in ctx.spg.symbols.items():
        if not sym.is_entrypoint:
            continue
        reach = set(ctx.spg.reachable_from(sid, 4))
        writes = [fl for fl in ctx.spg.flows
                  if fl.path and fl.path[0] in reach and fl.sink_kind in ("sql", "nosql", "file_write")]
        if len(writes) < 2:
            continue
        g = ctx.spg.guards_on_path(list(reach))
        if "idempotency" in g:
            continue
        blob = " ".join(s.expr for s in ctx.spg.sinks.values()
                        if s.loc.func == sym.qualified)
        txn = re.search(r"@Transactional|begin\(\)|BEGIN|with transaction|db\.transaction|"
                        r"SELECT .* FOR UPDATE|SERIALIZABLE|tx\.", blob, re.I)
        money = MONEY_RX.search(blob) or MONEY_RX.search(sym.name)
        conf = 0.6 if money and not txn else (0.45 if not txn else 0.3)
        out.append(mk(50, f"Multi-write endpoint without idempotency key"
                          f"{' or transaction boundary' if not txn else ''}: {sym.name}",
                      sym.loc, conf=conf, tier="static-inference",
                      detail=f"{len(writes)} write sinks; transaction={'yes' if txn else 'no'}; "
                             f"candidate for Pass 5 deterministic-scheduler probe",
                      remediation="Accept an idempotency key, and make the state transition "
                                  "atomic with a conditional update or SELECT ... FOR UPDATE."))
    return out


@detector("q_concurrency")
def q_concurrency(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for st in f.state:
            if st.kind == "static_mutable" and not st.synchronized:
                risky = re.search(r"SimpleDateFormat|Calendar|HashMap|ArrayList|StringBuilder|"
                                  r"Matcher|DocumentBuilder", st.name)
                out.append(mk(51, f"Unsynchronised shared mutable state: {st.name[:50]}",
                              st.loc, conf=0.7 if risky else 0.4,
                              sev="high" if risky else "medium",
                              remediation="Make it immutable, thread-local, or guard every access."))
    return out


@detector("q_correctness")
def q_correctness(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for g in f.guards:
            if re.search(r"==\s*['\"]|['\"]\s*==", g.mechanism) and re.search(
                    r"token|secret|password|hash|signature|hmac|key", g.mechanism, re.I):
                out.append(mk(52, "Secret compared with == (timing-unsafe and reference-unsafe)",
                              g.loc, conf=0.75, tier="structural-proof",
                              detail=g.mechanism[:80],
                              remediation="Use a constant-time comparison (MessageDigest.isEqual, "
                                          "hmac.compare_digest, crypto.timingSafeEqual)."))
        for s in f.sinks:
            if re.search(r"\.get\(\)", s.expr) and "Optional" in s.expr:
                out.append(mk(52, "Optional.get() without a presence check", s.loc, conf=0.5,
                              remediation="Use orElseThrow/ifPresent."))
    return out


@detector("q_redos")
def q_redos(ctx: Ctx) -> List[Finding]:
    out = []
    nested = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*]|\(\?:[^)]*[+*][^)]*\)[+*]|"
                        r"\([^|)]*\|[^)]*\)\+")
    for f in ctx.facts:
        for s in f.sinks + []:
            pass
        for sym in f.symbols:
            for c in sym.calls:
                if re.search(r"re\.(compile|match|search|findall)|Pattern\.compile|"
                             r"\.matches\(|new RegExp|regexp\.MustCompile", c):
                    pass
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(
            g.mechanism for g in f.guards)
        for m in re.finditer(r"""["'`]([^"'`\n]{6,200})["'`]""", blob):
            pat = m.group(1)
            if nested.search(pat) and any(ch in pat for ch in "+*"):
                out.append(mk(53, f"Regex with nested quantifiers (catastrophic backtracking): "
                                  f"{pat[:48]}", Loc(f.file, 0), conf=0.5,
                              remediation="Rewrite without nested quantifiers, or use a "
                                          "linear-time engine (RE2) with a timeout."))
                break
    return out


@detector("q_proto_pollution")
def q_proto_pollution(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        if f.language not in ("javascript", "typescript"):
            continue
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(f.imports)
        if re.search(r"__proto__|constructor\s*\[\s*['\"]prototype|prototype\s*\[", blob):
            out.append(mk(54, "Direct prototype manipulation from data", Loc(f.file, 0),
                          conf=0.7, remediation="Use Object.create(null) maps and reject "
                                                "__proto__/constructor keys."))
        if re.search(r"(_\.merge|_\.defaultsDeep|deepmerge|extend\(true|Object\.assign\("
                     r"\s*\{\}\s*,\s*(req|request)\.)", blob):
            g = {gg.kind for gg in f.guards}
            if "schema_validate" not in g and "input_validation" not in g:
                out.append(mk(54, "Deep merge of request data into an object",
                              Loc(f.file, 0), conf=0.65,
                              remediation="Validate against a schema before merging, and use a "
                                          "merge implementation that blocks __proto__."))
    return out


@detector("q_audit_integrity")
def q_audit_integrity(ctx: Ctx) -> List[Finding]:
    out = []
    audit_rx = re.compile(r"audit|journal|ledger|event_log|history|trail", re.I)
    for sid, sym in ctx.spg.symbols.items():
        if not sym.is_entrypoint:
            continue
        reach = set(ctx.spg.reachable_from(sid, 4))
        writes = [fl for fl in ctx.spg.flows if fl.path and fl.path[0] in reach
                  and fl.sink_kind in ("sql", "nosql")]
        if not writes:
            continue
        blob = " ".join(s.expr for s in ctx.spg.sinks.values() if s.loc.func in
                        {ctx.spg.symbols[r].qualified for r in reach if r in ctx.spg.symbols})
        financial = MONEY_RX.search(blob) or MONEY_RX.search(sym.name + (sym.route or ""))
        audited = audit_rx.search(blob)
        if financial and not audited:
            out.append(mk(55, f"Financial state change with no audit record: {sym.name}",
                          sym.loc, conf=0.55, tier="static-inference",
                          remediation="Write an append-only, signed audit record in the same "
                                      "transaction as the state change."))
        if audited and re.search(r"UPDATE\s+\w*audit|DELETE\s+FROM\s+\w*audit", blob, re.I):
            out.append(mk(55, "Audit records are mutable (UPDATE/DELETE on an audit table)",
                          sym.loc, conf=0.8, sev="critical", tier="structural-proof",
                          remediation="Make audit storage append-only and integrity-protected."))
    return out


@detector("q_data_consistency")
def q_data_consistency(ctx: Ctx) -> List[Finding]:
    """Graph property, not a runtime property: does every path that emits a debit
    also emit a credit inside the same transaction boundary?"""
    out = []
    debit = re.compile(r"\bdebit|withdraw|deduct|charge|decrement|subtract\b", re.I)
    credit = re.compile(r"\bcredit|deposit|refund|increment|add_funds\b", re.I)
    for sid, sym in ctx.spg.symbols.items():
        if not sym.is_entrypoint:
            continue
        reach = set(ctx.spg.reachable_from(sid, 4))
        names = " ".join(ctx.spg.symbols[r].name for r in reach if r in ctx.spg.symbols)
        blob = names + " " + " ".join(s.expr for s in ctx.spg.sinks.values()
                                      if s.loc.func == sym.qualified)
        d, c = bool(debit.search(blob)), bool(credit.search(blob))
        if d != c and (d or c):
            txn = re.search(r"@Transactional|transaction|BEGIN|tx\.|atomic", blob, re.I)
            out.append(mk(56, f"Half of a value transfer on one path ({'debit' if d else 'credit'} "
                              f"only) in {sym.name}", sym.loc, conf=0.45 if txn else 0.6,
                          detail=f"transaction boundary: {'present' if txn else 'absent'}",
                          remediation="Emit both legs inside one atomic boundary, or compensate "
                                      "explicitly with a saga."))
        writes = [fl for fl in ctx.spg.flows if fl.path and fl.path[0] in reach
                  and fl.sink_kind in ("sql", "nosql")]
        if len(writes) >= 2 and not re.search(r"@Transactional|transaction|atomic|BEGIN|tx\.",
                                              blob, re.I):
            out.append(mk(56, f"{len(writes)} writes with no transaction boundary in {sym.name}",
                          sym.loc, conf=0.5,
                          remediation="Wrap multi-table writes in a single transaction."))
    return out


@detector("q_exceptions")
def q_exceptions(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for e in f.exceptions:
            if e.fail_open:
                out.append(mk(57, "Fail-open on exception (returns success/true from a catch)",
                              e.loc, conf=0.8, sev="critical", tier="structural-proof",
                              detail=e.caught[:80],
                              remediation="Fail closed and propagate; never return an allow "
                                          "decision from an error path."))
            elif e.body_empty:
                out.append(mk(57, "Empty catch block swallows the error", e.loc, conf=0.7,
                              sev="medium", tier="structural-proof",
                              remediation="Log with context and rethrow or handle explicitly."))
    return out


@detector("q_chains")
def q_chains(ctx: Ctx) -> List[Finding]:
    out = []
    for a, b, sym in ctx.spg.chains():
        sa, sb = ctx.spg.sinks.get(a.sink_id), ctx.spg.sinks.get(b.sink_id)
        if not sa or not sb:
            continue
        out.append(mk(58, f"Chain: {sa.kind} output feeds {sb.kind} sink in {sym.name}",
                      b.loc or sym.loc, conf=0.6, sev="critical",
                      detail=f"stage 1: {sa.expr[:70]} -> stage 2: {sb.expr[:70]}",
                      remediation="Break the chain: treat the first stage's output as untrusted "
                                  "and validate before the second sink."))
    return out


# =========================================================================== #
# Platform: container / IaC / cloud
# =========================================================================== #
DOCKER_CHECKS = [
    (r"^FROM\b", r":latest|^\s*\S+\s*$", "Base image not pinned to a digest/tag", 0.6, "medium"),
    (r"^USER\b", r"^root$|^0$", "Container runs as root", 0.85, "high"),
    (r"^RUN\b", r"curl[^|]*\|\s*(ba)?sh|wget[^|]*\|\s*(ba)?sh", "Remote script piped to shell", 0.9, "critical"),
    (r"^RUN\b", r"(apt-get|apk|yum).*(--allow-unauthenticated|--no-check|--nogpgcheck)",
     "Package signature verification disabled", 0.85, "high"),
    (r"^ADD\b", r"^https?://", "ADD from a remote URL (no integrity check)", 0.7, "medium"),
    (r"^ENV\b", r"(?i)(password|secret|token|key)\s*=", "Secret in an image layer", 0.85, "critical"),
    (r"^EXPOSE\b", r"\b22\b", "SSH port exposed from container", 0.6, "medium"),
]


@detector("q_container")
def q_container(ctx: Ctx) -> List[Finding]:
    out = []
    dockerfiles = [f for f in ctx.facts if re.search(r"dockerfile|containerfile",
                                                     os.path.basename(f.file), re.I)]
    for f in dockerfiles:
        keys = {c.key for c in f.config}
        for c in f.config:
            for krx, vrx, msg, conf, sev in DOCKER_CHECKS:
                if re.match(krx, c.key) and re.search(vrx, str(c.value)):
                    out.append(mk(59, f"{msg}: {c.key} {str(c.value)[:50]}",
                                  Loc(f.file, c.line), conf=conf, sev=sev,
                                  tier="structural-proof",
                                  remediation="Harden the image per the container baseline."))
                    break
        if "USER" not in keys:
            out.append(mk(59, "Dockerfile never drops privileges (no USER directive)",
                          Loc(f.file, 0), conf=0.8, sev="high", tier="baseline-expectation",
                          remediation="Add a non-root USER and a matching filesystem ownership."))
        if "HEALTHCHECK" not in keys:
            out.append(mk(59, "No HEALTHCHECK defined", Loc(f.file, 0), conf=0.5, sev="low",
                          tier="baseline-expectation",
                          remediation="Add a HEALTHCHECK so orchestration can detect a wedged process."))
    # kubernetes workloads
    for f in ctx.facts:
        if f.role != "container" or not f.file.endswith((".yml", ".yaml")):
            continue
        keys = {str(c.key) for c in f.config}
        kinds = [str(c.value) for c in f.config if str(c.key).endswith("kind")]
        if not any(k in ("Deployment", "Pod", "StatefulSet", "DaemonSet", "Job", "CronJob")
                   for k in kinds):
            continue
        for want, msg, sev in (
                ("securityContext", "Workload has no securityContext", "high"),
                ("resources", "No CPU/memory limits (DoS and noisy-neighbour risk)", "medium"),
                ("readOnlyRootFilesystem", "Root filesystem is not read-only", "medium"),
                ("runAsNonRoot", "runAsNonRoot not asserted", "high")):
            if not any(want in k for k in keys):
                out.append(mk(59, f"{msg}: {os.path.basename(f.file)}", Loc(f.file, 0),
                              conf=0.6, sev=sev, tier="baseline-expectation",
                              remediation="Apply the pod hardening baseline (restricted PSS)."))
    return out


@detector("q_iac")
def q_iac(ctx: Ctx) -> List[Finding]:
    out = []
    rules = [
        (r"cidr_blocks|source_ranges|sourceAddressPrefix", r"0\.0\.0\.0/0|::/0|\*",
         "Ingress open to the internet", 0.85, "critical"),
        (r"acl|public_access|publicAccess|public_?read", r"public-read|public-read-write|true",
         "Publicly readable storage", 0.9, "critical"),
        (r"encrypt|encryption|sse|kms", r"^(false|False|0|none|None)$",
         "Encryption disabled", 0.85, "high"),
        (r"(policy|action|Action)", r'"?\*"?', "Wildcard IAM action", 0.7, "high"),
        (r"logging|log_?config|audit", r"^(false|False|0|disabled)$",
         "Logging disabled", 0.7, "medium"),
        (r"versioning", r"^(false|False|Suspended)$", "Object versioning disabled", 0.5, "medium"),
        (r"skip_final_snapshot|deletion_protection", r"^(true|false)$", "", 0.0, "low"),
    ]
    for f in ctx.facts:
        if f.role != "iac":
            continue
        for c in f.config:
            k, v = str(c.key), str(c.value).strip().strip('"')
            for krx, vrx, msg, conf, sev in rules:
                if not msg:
                    continue
                if re.search(krx, k, re.I) and re.search(vrx, v, re.I):
                    out.append(mk(60, f"{msg}: {k}={v[:40]}", Loc(f.file, c.line),
                                  conf=conf, sev=sev, tier="structural-proof",
                                  remediation="Correct in IaC so the drift cannot recur."))
                    break
    return out


@detector("q_cloud_config")
def q_cloud_config(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        if f.role not in ("iac", "config", "container"):
            continue
        for c in f.config:
            k, v = str(c.key), str(c.value)
            if re.search(r"env|environment", k, re.I) and re.search(
                    r"(?i)(password|secret|token|api_?key)\s*[:=]", v):
                out.append(mk(61, f"Plaintext credential in environment configuration: {k}",
                              Loc(f.file, c.line), conf=0.8, sev="high",
                              tier="structural-proof",
                              remediation="Inject from a secret manager at runtime."))
    return out


@detector("q_cspm")
def q_cspm(ctx: Ctx) -> List[Finding]:
    out = []
    has_k8s = any(f.role == "container" and f.file.endswith((".yml", ".yaml"))
                  for f in ctx.facts)
    if has_k8s:
        kinds = {str(c.value) for f in ctx.facts for c in f.config
                 if str(c.key).endswith("kind")}
        if "NetworkPolicy" not in kinds:
            out.append(mk(62, "No NetworkPolicy defined — pod-to-pod traffic is unrestricted",
                          Loc("(k8s manifests)", 0), conf=0.7, sev="high",
                          tier="baseline-expectation",
                          remediation="Apply a default-deny NetworkPolicy per namespace."))
        for f in ctx.facts:
            for c in f.config:
                if re.search(r"rules\[\d+\]\.(verbs|resources|apiGroups)", str(c.key)) and \
                        str(c.value).strip() == "*":
                    out.append(mk(62, f"Wildcard RBAC grant: {c.key}", Loc(f.file, c.line),
                                  conf=0.85, sev="critical", tier="structural-proof",
                                  remediation="Enumerate the exact verbs and resources required."))
    return out


@detector("q_hydra")
def q_hydra(ctx: Ctx) -> List[Finding]:
    """Org-specific buildpack carrier. Ships as a stub that fires on carriers (h)(i)
    so the class reports 'analysed' rather than silently passing."""
    out = []
    for f in ctx.facts:
        if not re.search(r"hydra", f.file, re.I):
            continue
        keys = {str(c.key).lower() for c in f.config}
        for want, msg in (("baseimage", "no pinned base image"),
                          ("user", "no non-root user"),
                          ("sbom", "no SBOM generation"),
                          ("sign", "no image signing")):
            if not any(want in k for k in keys):
                out.append(mk(63, f"Hydra buildpack config: {msg} ({os.path.basename(f.file)})",
                              Loc(f.file, 0), conf=0.5, tier="baseline-expectation",
                              remediation="Align with the platform buildpack hardening baseline."))
    return out


# =========================================================================== #
# Mobile (OWASP MASVS / Mobile Top 10)
# =========================================================================== #
@detector("q_mobile")
def q_mobile(ctx: Ctx) -> List[Finding]:
    out = []
    man = [f for f in ctx.facts if f.file.endswith("AndroidManifest.xml")]
    plists = [f for f in ctx.facts if f.file.endswith(".plist")]
    src = [f for f in ctx.facts if f.language in ("kotlin", "swift")]
    if not (man or plists or src):
        return out

    for f in man:
        blob = " ".join(f"{c.key}={c.value}" for c in f.config)
        if re.search(r"android:debuggable=?\"?true", blob, re.I):
            out.append(mk(64, "M8: Android app is debuggable", Loc(f.file, 0), conf=0.9,
                          sev="high", tier="structural-proof",
                          remediation="Set android:debuggable=false for release builds."))
        if re.search(r"android:allowBackup=?\"?true", blob, re.I):
            out.append(mk(64, "M9: allowBackup enabled — app data extractable via adb",
                          Loc(f.file, 0), conf=0.8, sev="medium",
                          remediation="Set allowBackup=false or define a strict backup rule set."))
        if re.search(r"usesCleartextTraffic=?\"?true", blob, re.I):
            out.append(mk(64, "M5: Cleartext traffic permitted", Loc(f.file, 0), conf=0.9,
                          sev="high", tier="structural-proof",
                          remediation="Disable cleartext and pin a network security config."))
        if re.search(r"exported=?\"?true", blob, re.I) and not re.search(r"permission", blob, re.I):
            out.append(mk(64, "M1: Exported component without a permission guard",
                          Loc(f.file, 0), conf=0.7, sev="high",
                          remediation="Set exported=false or require a signature-level permission."))
    for f in plists:
        blob = " ".join(f"{c.key}={c.value}" for c in f.config)
        if re.search(r"NSAllowsArbitraryLoads", blob):
            out.append(mk(64, "M5: ATS disabled (NSAllowsArbitraryLoads)", Loc(f.file, 0),
                          conf=0.85, sev="high", tier="structural-proof",
                          remediation="Re-enable App Transport Security; scope exceptions by domain."))
    for f in src:
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(g.mechanism for g in f.guards)
        if re.search(r"addJavascriptInterface|setJavaScriptEnabled\(true\)", blob):
            out.append(mk(64, "M4/M7: WebView JavaScript bridge exposed", Loc(f.file, 0),
                          conf=0.75, sev="high",
                          remediation="Remove the bridge or restrict it to vetted, non-sensitive APIs."))
        if re.search(r"getSharedPreferences|UserDefaults|NSUserDefaults", blob) and \
                re.search(r"(?i)token|password|secret|key|pan|card", blob):
            out.append(mk(64, "M9: Sensitive data in insecure local storage", Loc(f.file, 0),
                          conf=0.7, sev="high",
                          remediation="Use Keystore/Keychain with hardware backing."))
        if re.search(r"MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE", blob):
            out.append(mk(64, "M9: World-accessible file mode", Loc(f.file, 0), conf=0.9,
                          sev="critical", tier="structural-proof",
                          remediation="Use MODE_PRIVATE."))
        if not re.search(r"CertificatePinner|pinning|publicKeyHash|NSPinned", blob) and \
                any("http_out" == s.kind for s in f.sinks):
            out.append(mk(64, "M5: No certificate pinning on outbound TLS", Loc(f.file, 0),
                          conf=0.4, tier="baseline-expectation", sev="medium",
                          remediation="Pin the leaf or intermediate for high-value endpoints."))
    return out


@detector("q_mobile_binary")
def q_mobile_binary(ctx: Ctx) -> List[Finding]:
    return []   # Pass 0 emits N/A when no APK/IPA is in scope


# =========================================================================== #
# LLM top 10
# =========================================================================== #
@detector("q_llm_sensitive")
def q_llm_sensitive(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        for s in f.sinks:
            if s.kind != "prompt":
                continue
            m = SENSITIVE_RX.search(s.expr)
            if m and not re.search(r"redact|mask|scrub|anonymi|tokeni", s.expr, re.I):
                out.append(mk(67, f"Sensitive field `{m.group(0)}` placed in a model prompt",
                              s.loc, conf=0.65,
                              remediation="Redact or tokenise PII/PAN before it reaches the model, "
                                          "and confirm the provider's retention terms."))
    return out


@detector("q_llm_supply_chain")
def q_llm_supply_chain(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(f.imports) + \
               "\n".join(f"{c.key}={c.value}" for c in f.config)
        for m in re.finditer(r"""(?:model|model_id|model_name)\s*[=:]\s*["']([^"']+)["']""", blob):
            name = m.group(1)
            if not re.search(r"[-@:]\d{8}|[-@:]v?\d+\.\d+|sha256:", name):
                out.append(mk(68, f"Model reference not pinned to a version: {name[:50]}",
                              Loc(f.file, 0), conf=0.55,
                              remediation="Pin the model id/snapshot so behaviour cannot change "
                                          "underneath the safety evaluation."))
        if re.search(r"from_pretrained\(|hf_hub_download|AutoModel", blob) and not re.search(
                r"revision\s*=", blob):
            out.append(mk(68, "Hub model loaded without a pinned revision", Loc(f.file, 0),
                          conf=0.7, remediation="Pass revision=<commit sha> to from_pretrained."))
        if re.search(r"trust_remote_code\s*=\s*True", blob):
            out.append(mk(68, "trust_remote_code=True executes code from the model repo",
                          Loc(f.file, 0), conf=0.9, sev="critical", tier="structural-proof",
                          remediation="Set trust_remote_code=False, or vendor and review the code."))
    return out


@detector("q_llm_poisoning")
def q_llm_poisoning(ctx: Ctx) -> List[Finding]:
    out = []
    for fl, sym, path, guards in ctx.spg.exposed_flows():
        if fl.sink_kind != "memory_write":
            continue
        src = ctx.spg.sources.get(fl.source_id)
        if src and src.kind in ("http_body", "http_param", "file_read", "retrieved_doc"):
            if "schema_validate" in guards or fl.neutralised():
                continue
            out.append(mk(69, f"Untrusted content ingested into a training/RAG store in {sym.name}",
                          fl.loc or sym.loc, conf=0.6,
                          remediation="Validate, provenance-tag, and quarantine ingested content "
                                      "before it becomes retrievable."))
    return out


@detector("q_llm_excessive_agency")
def q_llm_excessive_agency(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        if f.role != "agent_def" and not any(s.is_entrypoint and s.entry_kind == "agent_tool"
                                             for s in f.symbols):
            continue
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(
            " ".join(s.annotations) for s in f.symbols) + "\n".join(
            f"{c.key}={c.value}" for c in f.config)
        dangerous = re.findall(r"(shell|bash|exec|delete|drop|write_file|send_email|"
                               r"transfer|payment|deploy|terraform|kubectl|sudo)", blob, re.I)
        if dangerous:
            g = {gg.kind for gg in f.guards}
            if "human_approval" not in g:
                out.append(mk(71, f"Agent exposes high-impact tools without an approval gate: "
                                  f"{', '.join(sorted(set(d.lower() for d in dangerous))[:6])}",
                              Loc(f.file, 0), conf=0.7, sev="high",
                              remediation="Scope tool permissions per action and require explicit "
                                          "human approval for irreversible operations."))
        if re.search(r"allow_all|\*\s*:\s*\*|permissions?\s*[:=]\s*['\"]?\*", blob):
            out.append(mk(71, "Wildcard tool permission grant", Loc(f.file, 0), conf=0.8,
                          sev="high", tier="structural-proof",
                          remediation="Enumerate permitted tools explicitly."))
    return out


@detector("q_llm_prompt_leak")
def q_llm_prompt_leak(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        if f.role not in ("prompt", "agent_def") and not any(
                s.kind == "prompt" for s in f.sinks):
            continue
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(
            c.context for c in f.secrets)
        if f.secrets:
            out.append(mk(72, "Secret material present in prompt/agent instruction file",
                          Loc(f.file, 0), conf=0.8, sev="high", tier="structural-proof",
                          remediation="Never place credentials or authorization rules in a prompt; "
                                      "enforce them in code."))
        if re.search(r"(?i)(if the user is (an )?admin|only allow|do not reveal|"
                     r"you are authorized|role\s*[:=]\s*admin)", blob):
            out.append(mk(72, "Authorization logic expressed in the system prompt",
                          Loc(f.file, 0), conf=0.65,
                          remediation="Enforce authorization in code; a prompt is not a control."))
    return out


@detector("q_llm_vector")
def q_llm_vector(ctx: Ctx) -> List[Finding]:
    out = []
    if not ctx.has_fw("vectordb"):
        return out
    for f in ctx.facts:
        blob = "\n".join(s.expr for s in f.sinks)
        if not re.search(r"similarity_search|\.query\(|retriev|search\(", blob):
            continue
        if not re.search(r"(?i)(filter|namespace|tenant|metadata\s*=|where\s*=|"
                         r"partition|collection\s*=)", blob):
            out.append(mk(73, "Vector retrieval without a tenant/ACL filter", Loc(f.file, 0),
                          conf=0.7, sev="high",
                          remediation="Filter retrieval by tenant and document ACL at query time, "
                                      "not after ranking."))
    return out


@detector("q_llm_unbounded")
def q_llm_unbounded(ctx: Ctx) -> List[Finding]:
    out = []
    # A model-invocation finding asserts the repository calls a model. Requiring
    # a declared LLM or agent capability makes that assertion rest on something
    # the project said about itself rather than on a method name. Without this,
    # a `prompt` sink inferred from any single call shape was enough.
    if not ctx.has_fw("llm", "agent", "mcp"):
        return out
    for f in ctx.facts:
        prompts = [s for s in f.sinks if s.kind == "prompt"]
        if not prompts:
            continue
        blob = "\n".join(s.expr for s in prompts)
        missing = []
        if not re.search(r"max_tokens|maxTokens|max_output|max_new_tokens", blob):
            missing.append("token cap")
        if not re.search(r"timeout|deadline|Deadline|abort", blob):
            missing.append("timeout")
        if "rate_limit" not in {g.kind for g in f.guards}:
            missing.append("rate limit")
        if missing:
            out.append(mk(75, f"Model invocation without {', '.join(missing)}",
                          prompts[0].loc, conf=0.55,
                          remediation="Bound tokens, wall-clock time, cost per principal, and "
                                      "recursion depth for agent loops."))
    return out


# =========================================================================== #
# Agentic top 10
# =========================================================================== #
@detector("q_asi_goal_hijack")
def q_asi_goal_hijack(ctx: Ctx) -> List[Finding]:
    out = []
    for fl, sym, path, guards in ctx.spg.exposed_flows():
        src = ctx.spg.sources.get(fl.source_id)
        if not src or fl.sink_kind != "prompt":
            continue
        if src.kind not in ("retrieved_doc", "tool_result", "agent_memory", "llm_output",
                            "file_read"):
            continue
        if "schema_validate" in guards:
            continue
        out.append(mk(76, f"Agent plan/goal built from {src.kind} without isolation in {sym.name}",
                      fl.loc or sym.loc, conf=0.65, sev="high",
                      detail=src.expr[:90],
                      remediation="Keep retrieved/tool content in a data channel the planner "
                                  "cannot take instructions from; strip imperative content."))
    return out


@detector("q_asi_tool_misuse")
def q_asi_tool_misuse(ctx: Ctx) -> List[Finding]:
    out = []
    for fl, sym, path, guards in ctx.spg.exposed_flows():
        if fl.sink_kind != "tool_invoke":
            continue
        if {"allowlist", "schema_validate"} & guards:
            continue
        src = ctx.spg.sources.get(fl.source_id)
        out.append(mk(77, f"Tool invoked with attacker-influenceable arguments in {sym.name}",
                      fl.loc or sym.loc, conf=0.65,
                      detail=f"argument source: {src.kind if src else 'unknown'}",
                      remediation="Allow-list callable tools per context and validate every "
                                  "argument against the tool's declared schema."))
    return out


@detector("q_asi_identity")
def q_asi_identity(ctx: Ctx) -> List[Finding]:
    out = []
    if not ctx.has_fw("agent"):
        return out
    for f in ctx.facts:
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(
            f"{c.key}={c.value}" for c in f.config)
        if re.search(r"(?i)(service_?account|api_?key|credential|token)", blob) and \
                not re.search(r"(?i)(assume_?role|sts|on_?behalf_?of|delegat|impersonat|"
                              r"per_?user|scoped_?token|obo)", blob):
            out.append(mk(78, "Agent operates with a single static credential (no per-action "
                              "or per-principal scoping)", Loc(f.file, 0), conf=0.55,
                          remediation="Issue short-lived, per-action credentials bound to the "
                                      "requesting principal."))
            break
    return out


@detector("q_asi_a2a")
def q_asi_a2a(ctx: Ctx) -> List[Finding]:
    out = []
    if not (ctx.has_fw("agent") or ctx.has_fw("mcp")):
        return out
    for f in ctx.facts:
        blob = "\n".join(s.expr for s in f.sinks) + "\n".join(f.imports)
        if not re.search(r"(?i)(agent|mcp|a2a).*(send|publish|dispatch|forward|handoff)", blob):
            continue
        if not re.search(r"(?i)(sign|hmac|mtls|jwt|verify|nonce|attest)", blob):
            out.append(mk(80, "Inter-agent message passing without authentication or integrity",
                          Loc(f.file, 0), conf=0.55,
                          remediation="Sign inter-agent messages and verify sender identity; "
                                      "use mTLS between agent processes."))
    return out


@detector("q_asi_supply_chain")
def q_asi_supply_chain(ctx: Ctx) -> List[Finding]:
    out = []
    for f in ctx.facts:
        blob = "\n".join(f"{c.key}={c.value}" for c in f.config) + "\n".join(
            s.expr for s in f.sinks)
        for m in re.finditer(r"""["'](https?://[^"']+)["']""", blob):
            url = m.group(1)
            if re.search(r"mcp|tool|plugin|agent|registry", url, re.I):
                out.append(mk(81, f"External MCP/tool endpoint loaded without verification: "
                                  f"{url[:60]}", Loc(f.file, 0), conf=0.6, sev="high",
                              remediation="Pin and verify third-party MCP servers; require "
                                          "signed manifests and review tool schemas on change."))
        if re.search(r"(?i)(npx|uvx|pip install|npm i)\s+[^\s]+", blob) and f.role == "agent_def":
            out.append(mk(81, "Agent config installs packages at runtime", Loc(f.file, 0),
                          conf=0.7, sev="high",
                          remediation="Vendor and pin agent dependencies at build time."))
    return out


@detector("q_asi_human_gate")
def q_asi_human_gate(ctx: Ctx) -> List[Finding]:
    out = []
    if not (ctx.has_fw("agent") or any(f.role == "agent_def" for f in ctx.facts)):
        return out
    approvals = sum(1 for g in ctx.spg.guards if g.kind == "human_approval")
    high_impact = [s for s in ctx.spg.sinks.values()
                   if s.kind in ("tool_invoke", "exec", "code_exec", "file_write", "sql")]
    if high_impact and approvals == 0:
        out.append(mk(84, f"No human-in-the-loop gate anywhere, with {len(high_impact)} "
                          f"high-impact agent actions", Loc("(agent config)", 0),
                      conf=0.6, sev="high", tier="baseline-expectation",
                      remediation="Require explicit approval for irreversible or externally "
                                  "visible actions; auto-approve only idempotent reads."))
    for f in ctx.facts:
        blob = "\n".join(f"{c.key}={c.value}" for c in f.config)
        if re.search(r"(?i)(auto_?approve|skip_?confirm|yes_?to_?all|--force|"
                     r"dangerously|bypassPermissions|non_?interactive)\s*[:=]\s*(true|True|1)", blob):
            out.append(mk(84, "Auto-approval of sensitive agent operations is enabled",
                          Loc(f.file, 0), conf=0.85, sev="critical", tier="structural-proof",
                          remediation="Remove blanket auto-approval; scope it to read-only tools."))
    return out


@detector("q_xxe")
def q_xxe(ctx: Ctx) -> List[Finding]:
    out = q_object_config(ctx, types={
        "DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory"})
    for f in ctx.facts:
        for s in f.sinks:
            if s.kind != "xml_parse":
                continue
            blob = s.expr
            hardened = re.search(
                r"(?i)(disallow-doctype-decl|FEATURE_SECURE_PROCESSING|"
                r"setExpandEntityReferences\(false\)|external-general-entities[^,]*false|"
                r"resolve_entities\s*=\s*False|XMLConstants|defusedxml|"
                r"IS_SUPPORTING_EXTERNAL_ENTITIES.*false)", blob)
            if hardened:
                continue
            out.append(mk(5, f"XML parser constructed without DTD/external-entity hardening: "
                             f"{s.callee[:40]}", s.loc, conf=0.65,
                          remediation="Disable DOCTYPE declarations and external entity resolution, "
                                      "or use a hardened parser (defusedxml)."))
    return out


def run_all(ctx: Ctx, only: Optional[Set[int]] = None) -> List[Finding]:
    from .taxonomy import TAXONOMY
    out: List[Finding] = []
    for vc in TAXONOMY:
        if only and vc.id not in only:
            continue
        if not vc.detector:
            continue
        fn = REGISTRY.get(vc.detector)
        if not fn:
            continue
        try:
            out.extend(fn(ctx) or [])
        except Exception as e:
            _D.caught("queries", "detector_raised", e, severity="error",
                      impact="family_unavailable", affects=[f"class:{vc.id}"],
                      remediation=f"Detector for class {vc.id} raised; that class "
                                  f"must be reported partial, not analysed.")
            out.append(mk(vc.id, f"[detector error] {type(e).__name__}: {e}",
                          Loc("(detector)", 0), conf=0.0, sev="info",
                          detail="Detector raised; class marked partial in the certificate."))
    return out
