"""Security controls as scoped, typed, effect-bearing facts.

Measured on reviewed ground truth, the previous design scored **30.4% precision
/ 63.6% recall**, recognised **0 of 5** anti-guards, and reported **0 of 2**
ambiguous cases. Examples of what it called a protection:

    multipartFile.getOriginalFilename()      -> origin_check   ("Origin" substring)
    userSessionData.getValue("csrf-get-...") -> csrf           (a string literal)
    @PreAuthorize("permitAll()")             -> authz          (grants everyone)
    csrf(csrf -> csrf.disable())             -> csrf           (REMOVES protection)

Precision is the number that matters here, because a guard **suppresses** a
finding: an invented guard is a false negative in the vulnerability report, and
false negatives are invisible. The last two lines above are worse than noise --
they are constructs that remove protection being counted as protection.

The architectural assumption that allowed this: a guard was a regex hit on a line
of text, modelled as a presence flag. There was no representation of

  * **effect**  — does the construct restrict, permit, or disable?
  * **scope**   — what program points does it cover? A guard somewhere in a file
                  does not protect every method in it.
  * **efficacy**— does the check actually prevent execution, or is its result
                  discarded, its branch empty, or its branch only logging?
  * **resolution** — is coverage decidable at all?

Each is now explicit, and each is measured.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

#: A control either denies, grants, or removes. Only `restrict` may reduce risk.
EFFECTS = ("restrict", "permit", "disable")

#: Whether the guard's coverage of a given program point can be decided.
RESOLUTIONS = ("resolved", "ambiguous", "unresolved")

SCOPE_KINDS = ("method", "class", "route", "statement", "global", "unknown")


@dataclass
class GuardScope:
    kind: str = "unknown"
    value: str = ""

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class GuardFact:
    id: str
    kind: str
    effect: str = "restrict"
    mechanism: str = ""
    subject: str = ""
    scope: GuardScope = field(default_factory=GuardScope)
    resolution: str = "resolved"
    confidence: float = 0.8
    ineffective_reason: str = ""

    @property
    def protects(self) -> bool:
        """Only a resolved, effective, restricting control reduces risk."""
        return (self.effect == "restrict" and not self.ineffective_reason
                and self.resolution == "resolved")

    def dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["scope"] = self.scope.dict()
        d["protects"] = self.protects
        return d


# --------------------------------------------------------------------------- #
# Lexical hygiene: match code, not prose and not string contents.
# --------------------------------------------------------------------------- #
_LINE_COMMENT = re.compile(r"//[^\n]*|#[^\n]*$", re.M)
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"' + r"|'(?:[^'\\]|\\.)*'")


def strip_comments(src: str) -> str:
    return _LINE_COMMENT.sub(" ", _BLOCK_COMMENT.sub(" ", src))


def blank_strings(src: str) -> str:
    """Replace string contents with spaces, preserving offsets and delimiters."""
    return _STRING.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2)
                       + m.group(0)[-1], src)


def code_only(src: str) -> str:
    """Code with comments removed and string CONTENTS blanked.

    `userSessionData.getValue("csrf-get-success")` must not match a csrf rule:
    the only occurrence of the keyword is inside a literal. Annotation arguments
    are handled separately, because there the literal IS the subject.
    """
    return blank_strings(strip_comments(src))


# --------------------------------------------------------------------------- #
# Anti-guards: constructs that grant or remove access. Checked FIRST, because
# `@PreAuthorize("permitAll()")` matches an authorization rule and protects
# nothing.
# --------------------------------------------------------------------------- #
PERMIT_MARKERS = re.compile(
    r"\bpermitAll\s*\(\s*\)|\bpermitAll\b|@PermitAll\b|\banonymous\s*\(\s*\)"
    r"|\bIS_AUTHENTICATED_ANONYMOUSLY\b|\bAnonymousAuthenticationFilter\b"
    r"|@PreAuthorize\s*\(\s*[\"']\s*true\s*[\"']\s*\)")

DISABLE_MARKERS = re.compile(
    r"\.disable\s*\(\s*\)|\bdisable\s*\(\s*\)"
    r"|\bcsrf\s*\(\s*\)\s*\.\s*disable|\.ignoringRequestMatchers\b"
    r"|\bsetAllowedOrigins\s*\(\s*[^)]*\*\s*[^)]*\)"
    r"|@CrossOrigin\s*\(\s*origins\s*=\s*[\"']\*[\"']")

#: The control family an anti-guard removes, so the report can say what was lost.
_ANTI_FAMILY = [
    (re.compile(r"\bcsrf\b", re.I), "csrf"),
    (re.compile(r"\bcors\b|CrossOrigin|AllowedOrigins", re.I), "origin_check"),
    (re.compile(r"permitAll|@PermitAll|anonymous", re.I), "authz"),
    (re.compile(r"\bheaders\b|frameOptions|contentSecurityPolicy", re.I), "clickjacking"),
]


def anti_guard_family(text: str) -> str:
    for rx, fam in _ANTI_FAMILY:
        if rx.search(text):
            return fam
    return "authz"


# --------------------------------------------------------------------------- #
# Declarative guards: annotations. The literal argument IS the subject, so these
# are matched against the raw text rather than the string-blanked form.
# --------------------------------------------------------------------------- #
ANNOTATION_GUARDS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"@PreAuthorize\b|@PostAuthorize\b|@Secured\b|@RolesAllowed\b"
                r"|@DenyAll\b|@PreFilter\b|@PostFilter\b"), "authz"),
    (re.compile(r"@Authorize\b|\[Authorize\]|@permission_required\b"
                r"|@requires_auth\b|@HasPermission\b"), "authz"),
    (re.compile(r"@login_required\b|@Authenticated\b|@RequiresAuthentication\b"),
     "authn"),
    (re.compile(r"@Valid\b|@Validated\b"), "input_validation"),
    (re.compile(r"@RateLimiter\b|@RateLimit\b|@Throttle\b|@Bucket4j\b"), "rate_limit"),
    (re.compile(r"@CrossOrigin\b"), "origin_check"),
    (re.compile(r"@Idempotent\b|@IdempotencyKey\b"), "idempotency"),
]

_SUBJECT = re.compile(
    r"""hasRole\s*\(+\s*['"]([^'"]+)|hasAuthority\s*\(+\s*['"]([^'"]+)"""
    r"""|hasPermission\s*\([^)]*?['"]([^'"]+)|@RolesAllowed\s*\(\s*[{\s]*['"]([^'"]+)"""
    r"""|@Secured\s*\(\s*[{\s]*['"]([^'"]+)|hasAnyRole\s*\(\s*['"]([^'"]+)""")


def annotation_subject(text: str) -> str:
    m = _SUBJECT.search(text)
    if not m:
        return ""
    return next((g for g in m.groups() if g), "")


# --------------------------------------------------------------------------- #
# Filter-chain DSL (Spring Security). Route-scoped, and whether a pattern covers
# a particular handler is not decidable from the chain alone.
# --------------------------------------------------------------------------- #
_CHAIN_MATCHER = re.compile(
    r"""(requestMatchers|pathMatchers|antMatchers|mvcMatchers|securityMatcher)\s*\("""
    r"""(?:[^)]*?['"]([^'"]+)['"])?""")
_CHAIN_ANY = re.compile(r"\banyRequest\s*\(\s*\)")
_CHAIN_RESTRICT = re.compile(
    r"\.(hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|access|authenticated"
    r"|fullyAuthenticated|denyAll|rememberMe)\s*\(")
_CHAIN_SUBJECT = re.compile(
    r"""\.(?:hasRole|hasAnyRole|hasAuthority|hasAnyAuthority)\s*\(+\s*['"]([^'"]+)""")


# --------------------------------------------------------------------------- #
# Imperative checks. A call is only a guard if its result actually gates
# execution, so these are recognised together with their control-flow context.
# --------------------------------------------------------------------------- #
CHECK_APIS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\bisUserInRole\s*\(|\bhasRole\s*\(|\bhasAuthority\s*\("
                r"|\bhasPermission\s*\(|\bcheckPermission\s*\(|\bisAuthorized\s*\("
                r"|\bcheckAccess\s*\(|\bensurePermission\s*\("), "authz"),
    (re.compile(r"\bisAuthenticated\s*\(|\bgetUserPrincipal\s*\(\s*\)"
                r"|\brequireAuth\s*\(|\bensureAuth\s*\(|\bauthenticate\s*\("), "authn"),
    (re.compile(r"\bgetOwnerId\s*\(|\bassertOwner\s*\(|\bcheckOwnership\s*\("
                r"|\bisOwner\s*\(|\bbelongsTo\s*\("), "ownership"),
    (re.compile(r"\bgetTenantId\s*\(|\bassertTenant\s*\(|\bcheckTenant\s*\("),
     "tenant_scope"),
    (re.compile(r"\bALLOWED_\w*\s*\.\s*contains\s*\(|\ballowlist\b|\bwhitelist\b"
                r"|\bisAllowed\s*\(|\bALLOWED\w*\.contains\b"), "allowlist"),
    (re.compile(r"\bverifyCsrf\s*\(|\bcsrfToken\b|\bCsrfToken\b"
                r"|\bvalidateCsrf\s*\("), "csrf"),
    (re.compile(r"\bcheckOrigin\s*\(|\bisAllowedOrigin\s*\(|\bvalidateOrigin\s*\("),
     "origin_check"),
    (re.compile(r"\bidempotencyKey\b|\bIdempotencyKey\b|\bdedupeKey\b"),
     "idempotency"),
]

#: Encoders/validators applied at a statement rather than gating a branch.
#:
#: An encoder protects ONLY the sink context it encodes for. Matching
#: `ESAPI.encoder()` as a whole made every method on that object a protection,
#: including `encodeForBase64` -- a transport encoding that neutralises nothing
#: -- and a guard suppresses a finding. Measured on the development corpus: 575
#: of 2,575 guard facts were Base64, clearing XSS findings they could not
#: protect.
#:
#: (pattern, kind, contexts) where `contexts` are the sink families the encoder
#: actually neutralises. Empty means "all contexts of this kind".
STATEMENT_GUARDS: List[Tuple[re.Pattern, str, Tuple[str, ...]]] = [
    # HTML/attribute/JS body context
    (re.compile(r"\bEncode\.for(Html|HtmlAttribute|HtmlContent|JavaScript)\b"
                r"|\bESAPI\.encoder\(\)\.encodeFor(HTML|HTMLAttribute|JavaScript|CSS)\b"
                r"|\bStringEscapeUtils\.escape(Html4|Html3|Xml11|EcmaScript)\b"
                r"|\bHtmlUtils\.htmlEscape\b|\bhtmlspecialchars\b|\bbleach\.clean\b"
                r"|\bDOMPurify\.sanitize\b"),
     "output_encoding", ("response_body", "template")),
    # URL/percent encoding. Its primary context is a URL, but percent-encoding
    # also removes `<`, `>` and `"` from the byte stream, so a value encoded
    # this way cannot introduce markup when placed in HTML TEXT either. It is
    # not sufficient inside a script block or an unquoted attribute, and those
    # are reported `unsupported` by the HTML oracle rather than cleared here.
    (re.compile(r"\bEncode\.for(Uri|UriComponent|Url)\b"
                r"|\bESAPI\.encoder\(\)\.encodeForURL\b"
                r"|\bURLEncoder\.encode\b"),
     "output_encoding",
     ("redirect", "http_out", "response_header", "response_body", "template")),
    # LDAP / XPath / OS contexts are distinct protections, not HTML ones
    (re.compile(r"\bEncode\.forLdap\b|\bESAPI\.encoder\(\)\.encodeForLDAP\b"),
     "output_encoding", ("ldap",)),
    (re.compile(r"\bEncode\.forXPath\b|\bESAPI\.encoder\(\)\.encodeForXPath\b"),
     "output_encoding", ("xpath",)),
    (re.compile(r"\bvalidator\.validate\s*\(|\bBindingResult\b"),
     "input_validation", ()),
]

#: Encoders that are NOT security protections in any sink context. Named
#: explicitly so they are recorded as ineffective rather than simply unmatched --
#: "we saw an encoder and it does not protect you" is more useful than silence.
NON_PROTECTIVE_ENCODERS = re.compile(
    r"\bencodeForBase64\b|\bBase64\.(encode|getEncoder)\b"
    r"|\bencodeForDN\b|\bURLEncoder\.encode\b(?=.*\bexec\b)")

#: An encoder whose only argument is a literal protects nothing: the tainted
#: value never passed through it.
_LITERAL_ONLY_ENCODER = re.compile(
    r"(?:encodeFor\w+|htmlEscape|escape\w*|sanitize)\s*\(\s*"
    r"(?:\"[^\"]*\"|'[^']*'|)\s*[,)]")

#: A branch is a guard only if it prevents the protected work from running.
CONTROL_TRANSFER = re.compile(
    r"\bthrow\b|\breturn\b|\bsendError\s*\(|\bsendRedirect\s*\(|\bhalt\s*\("
    r"|\babort\s*\(|\bSystem\.exit\s*\(|\bdeny\s*\(|\bforward\s*\(")

#: Statements that log but do not stop execution. A branch containing only these
#: is not a control.
LOG_ONLY = re.compile(
    r"^\s*(?:log|logger|LOG|LOGGER|System\.out|System\.err)\s*\.\s*\w+\s*\([^;]*\);?\s*$")


def branch_is_effective(branch_src: str) -> Tuple[bool, str]:
    """Does this branch actually prevent the guarded work from happening?"""
    body = strip_comments(branch_src).strip().strip("{}").strip()
    if not body:
        return False, "the branch body is empty; nothing is prevented"
    if CONTROL_TRANSFER.search(body):
        return True, ""
    lines = [l for l in (x.strip() for x in body.splitlines()) if l]
    if lines and all(LOG_ONLY.match(l) for l in lines):
        return False, "the branch only logs; execution continues"
    return False, ("the branch does not transfer control, so the guarded work "
                   "still runs")


# --------------------------------------------------------------------------- #
# Classification entry point
# --------------------------------------------------------------------------- #
def classify_annotation(raw: str) -> Optional[Tuple[str, str, str]]:
    """(kind, effect, subject) for an annotation, or None if it is not a control."""
    text = strip_comments(raw)
    hit = next((k for rx, k in ANNOTATION_GUARDS if rx.search(text)), None)
    if hit is None:
        if PERMIT_MARKERS.search(text):
            return anti_guard_family(text), "permit", ""
        return None
    if PERMIT_MARKERS.search(text):
        # @PreAuthorize("permitAll()") is an authorization annotation that
        # authorises everyone. Counting it as protection is a false-safe.
        return hit, "permit", ""
    if DISABLE_MARKERS.search(text):
        return hit, "disable", ""
    return hit, "restrict", annotation_subject(text)


def _chain_segments(text: str):
    """Split a fluent security chain into (matcher, pattern, tail) segments.

    A whole Spring Security lambda arrives as one expression, so matching the
    first `requestMatchers(...)` and the first terminal rule masked every other
    rule in the chain: `.requestMatchers("/admin/**").hasAuthority("ADMIN")
    .anyRequest().authenticated()` produced one authz guard and lost the
    authn one entirely.
    """
    anchors = []
    for m in _CHAIN_MATCHER.finditer(text):
        anchors.append((m.start(), m.group(2) or "/**"))
    for m in _CHAIN_ANY.finditer(text):
        anchors.append((m.start(), "/**"))
    anchors.sort()
    out = []
    for i, (pos, pattern) in enumerate(anchors):
        end = anchors[i + 1][0] if i + 1 < len(anchors) else len(text)
        out.append((pattern, text[pos:end]))
    return out


def classify_chain(raw: str):
    """All security rules in a filter chain: [(kind, effect, subject, scope_kind,
    scope_value)]."""
    text = strip_comments(raw)
    segments = _chain_segments(text)
    if not segments:
        if DISABLE_MARKERS.search(text) and re.search(r"csrf|cors|headers",
                                                      text, re.I):
            return [(anti_guard_family(text), "disable", "", "global", "", text)]
        return []
    out = []
    for pattern, seg in segments:
        if PERMIT_MARKERS.search(seg):
            out.append(("authz", "permit", "", "route", pattern, seg))
            continue
        if not _CHAIN_RESTRICT.search(seg):
            continue
        sub = _CHAIN_SUBJECT.search(seg)
        kind = ("authn"
                if re.search(r"\.(authenticated|fullyAuthenticated)\s*\(", seg)
                else "authz")
        subject = sub.group(1) if sub else (
            "authenticated" if kind == "authn" else "")
        out.append((kind, "restrict", subject, "route", pattern, seg))
    if not out and DISABLE_MARKERS.search(text) and \
            re.search(r"csrf|cors|headers", text, re.I):
        out.append((anti_guard_family(text), "disable", "", "global", "", text))
    return out


def classify_chain_line(raw: str):
    """Backwards-compatible single-result form; prefer `classify_chain`."""
    all_ = classify_chain(raw)
    return all_[0][:5] if all_ else None


def classify_check(call_text: str) -> Optional[Tuple[str, str]]:
    """(kind, subject) for an imperative check API, matched against CODE only."""
    text = code_only(call_text)
    for rx, kind in CHECK_APIS:
        if rx.search(text):
            return kind, ""
    return None


def classify_statement_guard(stmt_text: str) -> Optional[Tuple[str, str]]:
    """(kind, subject) for an encoder/validator applied at a statement.

    Kept for callers that only need the kind. `classify_statement_guard_full`
    carries the sink contexts the encoder actually protects and whether it is
    effective at all.
    """
    r = classify_statement_guard_full(stmt_text)
    return (r[0], r[1]) if r else None


def classify_statement_guard_full(stmt_text: str):
    """(kind, subject, contexts, ineffective_reason) or None.

    Two things a name match cannot tell you, both of which produce a protection
    that protects nothing:

      * the encoder is for the wrong context -- Base64 neutralises no sink;
      * the encoder was applied to a literal, so the tainted value never passed
        through it.
    """
    text = code_only(stmt_text)
    if NON_PROTECTIVE_ENCODERS.search(text):
        return ("output_encoding", "", (),
                "encoding is a transport/representation encoding and "
                "neutralises no sink context")
    for rx, kind, contexts in STATEMENT_GUARDS:
        if rx.search(text):
            if kind == "output_encoding" and _LITERAL_ONLY_ENCODER.search(text):
                return (kind, "", (),
                        "encoder applied to a literal; the tainted value did "
                        "not pass through it")
            return (kind, "", contexts, "")
    return None


# --------------------------------------------------------------------------- #
# Does a guard actually discharge an expectation?
# --------------------------------------------------------------------------- #
#: Controls whose presence is a property of a SURFACE, not of a repository. One
#: authorisation check in one handler does not mean the application has
#: authorization; VulnerableApp has exactly one effective check among 196
#: entrypoints. A global middleware legitimately covers everything, and
#: `scope_kind` distinguishes the two.
PER_ROUTE_CONTROLS = frozenset({
    "authz", "authn", "csrf", "output_encoding", "rate_limit",
})


def discharges_expectation(guard) -> bool:
    """Is this guard evidence that the control EXISTS and WORKS?

    Written once and shared, because it was got wrong independently in three
    places. `baseline_findings` counted every guard of the right kind;
    `q_missing_authz` tested `{"authz","authn"} & kinds`; `q_csrf` tested
    `any(g.kind == "csrf")`. All three inferred presence from the kind alone,
    so a control that PERMITS, a control explicitly DISABLED, and a control the
    provenance analysis proved an attacker can decide, each read as the control
    being in place.

    A defeated control is not a control:

      effect     restrict discharges; permit and disable are the OPPOSITE of the
                 control and `csrf().disable()` must never suppress a CSRF
                 finding
      resolution ineffective means an attacker chooses the answer; unresolved
                 means nobody knows, and an unproven control cannot discharge an
                 expectation. Neither counts.
    """
    return (getattr(guard, "effect", "restrict") == "restrict"
            and getattr(guard, "resolution", "resolved")
            not in ("ineffective", "unresolved"))


def effective_kinds(guards) -> set:
    """The kinds actually in force among `guards`."""
    return {g.kind for g in guards if discharges_expectation(g)}
