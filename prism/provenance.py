"""Where did the value the guard decides on actually come from?

THE OBSERVATION THIS EXISTS FOR
-------------------------------
On the diagnostic corpus, `IDORVulnerability.level3`, `.level4` and `.level5`
produce byte-identical findings. level5 is the CORRECTED implementation. PRISM
extracted zero guards in that file, so it had nothing with which to tell them
apart, and reported all three the same way.

The three methods contain the *same* authorization expression:

    if (ROLE_ADMIN.equalsIgnoreCase(role) || tokenUserId == id)

Everything about the guard is identical. The only thing that differs is where
`role` came from:

    level3   role = cookieRole != null ? cookieRole : decodedUser.getRole()
             ...where cookieRole is a @CookieValue parameter          ATTACKER
    level4   role = decodeBase64(cookieRole)                          ATTACKER
    level5   role = roles.get(0), from SELECT role WHERE id = ?
             bound to the user id inside a verified token             SERVER

So the rule this module implements is not about guards at all:

    A GUARD IS ONLY AS TRUSTWORTHY AS THE PROVENANCE OF THE VALUE IT DECIDES ON.

A check on an attacker-supplied value is not a weak control. It is not a control.
The attacker chooses the answer. And no amount of guard *detection* finds this,
because the guard is present, well-formed and looks exactly like the correct one.

WHY NOT JUST TAINT
------------------
Ordinary taint asks "does untrusted data reach a dangerous sink". This asks
something different: "does untrusted data reach the DECISION about whether to
proceed". The sink is the branch, not the query. A value can be perfectly safe
to concatenate into HTML and still be catastrophic to authorise on.

UNRESOLVED IS NOT SAFE
----------------------
When provenance cannot be established the verdict is `unknown`, and an unknown
provenance never produces an effective guard. It produces a guard PRISM says it
cannot vouch for. Treating "I could not trace this" as "this is fine" is the
single failure mode that would make the whole mechanism worse than nothing.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

#: Provenance verdicts. Deliberately three-valued.
ATTACKER = "attacker_controlled"
SERVER = "server_derived"
UNKNOWN = "unknown"

#: Framework annotations that bind a parameter directly to request data. These
#: are the ground truth of "attacker controlled" for a Spring handler: whatever
#: the client sent, verbatim, before anything has looked at it.
_SPRING_UNTRUSTED_PARAM = re.compile(
    r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody"
    r"|RequestPart|MatrixVariable|ModelAttribute)\b")

#: Servlet-side equivalents, and the Node/Python shapes of the same idea.
_UNTRUSTED_READ = re.compile(
    r"\b(?:request|req)\s*\.\s*(?:getParameter|getHeader|getCookies|getQueryString"
    r"|getInputStream|getReader|getPathInfo|getParameterValues)\s*\("
    r"|\breq\s*\.\s*(?:query|params|body|headers|cookies)\b"
    r"|\brequest\s*\.\s*(?:GET|POST|COOKIES|headers|args|form|json)\b")

#: Reading a value back out of a client-held container is still reading client
#: input, however it is spelled.
_CLIENT_CONTAINER = re.compile(
    r"\bgetCookies\s*\(|\bcookies?\s*\.\s*get\b|\bgetHeader\s*\(")

#: Calls whose result is derived from server state rather than from the request.
#: A database read is server-derived EVEN WHEN its parameters are attacker
#: supplied -- the attacker chooses which row, not what the row says. That
#: distinction is the whole of the level4/level5 difference.
_SERVER_ORIGIN = re.compile(
    r"\b(?:jdbcTemplate|entityManager|em|session|repository|repo|dao)\s*\.\s*"
    r"(?:query|queryFor\w+|find\w*|get\w*|select\w*|load\w*|createQuery)\s*\("
    r"|\bfindBy\w+\s*\(|\bgetOne\s*\(|\bfindById\s*\(")

#: Verification turns an untrusted blob into a server-vouched claim. The output
#: of a signature check is not the input to it. If PRISM cannot see that, every
#: token-based design looks attacker-controlled and the mechanism is useless.
_VERIFIER = re.compile(
    r"\b(?:decodeToken|verifyToken|parseAndVerify|validateToken|verify|"
    r"parseClaimsJws|requireAuth|getAuthentication|getPrincipal|"
    r"currentUser|getUserPrincipal)\s*\(")

#: Transforms that carry provenance through unchanged. Decoding attacker bytes
#: yields attacker bytes; this is exactly the level4 trap, where base64 decoding
#: looks like processing but launders nothing.
_TRANSPARENT = re.compile(
    r"\b(?:decodeBase64|getDecoder|decode|toLowerCase|toUpperCase|trim|"
    r"valueOf|parseInt|parseLong|toString|strip|substring|replace|split|get)\s*\(")

_IDENT = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")

#: Names that indicate a value is being used to decide authorisation. Used only
#: to RANK which comparison in a method is the authorisation one; never to
#: decide provenance, which is always computed.
_AUTHZ_HINT = re.compile(
    r"role|authority|permission|privilege|scope|admin|owner|principal|"
    r"user_?id|userid|account|tenant|is_?admin|can_?", re.I)


@dataclass
class ValueOrigin:
    """Where one local variable's value came from, and how we know."""
    name: str
    verdict: str                       # ATTACKER | SERVER | UNKNOWN
    basis: str                         # the exact evidence, quotable
    line: int = 0
    via: List[str] = field(default_factory=list)   # the assignment chain

    def dict(self) -> Dict:
        return {"name": self.name, "verdict": self.verdict, "basis": self.basis,
                "line": self.line, "via": list(self.via)}


@dataclass
class AuthzGuard:
    """An authorisation decision, and whether its input can be trusted."""
    expr: str
    line: int
    deciding_values: List[str]
    verdict: str                       # ATTACKER | SERVER | UNKNOWN
    origins: List[ValueOrigin] = field(default_factory=list)
    method: str = ""

    @property
    def effective(self) -> bool:
        """Only a guard deciding on server-derived values restricts anything."""
        return self.verdict == SERVER

    @property
    def reason(self) -> str:
        if self.verdict == ATTACKER:
            bad = [o for o in self.origins if o.verdict == ATTACKER]
            names = ", ".join(sorted({o.name for o in bad})) or "the deciding value"
            why = bad[0].basis if bad else ""
            return (f"the check decides on {names}, which is attacker-controlled"
                    f"{' (' + why + ')' if why else ''}. An attacker chooses the "
                    f"answer, so this is not a control")
        if self.verdict == UNKNOWN:
            unk = [o for o in self.origins if o.verdict == UNKNOWN]
            names = ", ".join(sorted({o.name for o in unk})) or "the deciding value"
            return (f"provenance of {names} could not be established, so PRISM "
                    f"cannot say whether this check can be influenced. Unknown "
                    f"is not safe")
        return "the check decides on server-derived values"

    def dict(self) -> Dict:
        return {"expr": self.expr, "line": self.line, "method": self.method,
                "deciding_values": list(self.deciding_values),
                "verdict": self.verdict, "effective": self.effective,
                "reason": self.reason,
                "origins": [o.dict() for o in self.origins]}


def _strip_strings(s: str) -> str:
    """Blank out string literals so their contents cannot look like code."""
    return re.sub(r'"(?:[^"\\]|\\.)*"', '""', s)


def untrusted_params(signature: str) -> Dict[str, str]:
    """Parameters bound directly to request data, name -> the annotation."""
    out: Dict[str, str] = {}
    for m in re.finditer(
            r"@(\w+)\s*(?:\([^)]*\))?\s+(?:final\s+)?[\w.<>\[\],\s]+?"
            r"\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:,|\)|$)", signature):
        ann, name = m.group(1), m.group(2)
        if _SPRING_UNTRUSTED_PARAM.match("@" + ann):
            out[name] = "@" + ann
    return out


def trace_locals(body: str, seeded: Dict[str, str],
                 start_line: int = 1) -> Dict[str, ValueOrigin]:
    """Provenance for every local assigned in a method body.

    Field-sensitive on the source side in the one way that matters here: an
    assignment records WHICH expression produced the value, so `decodedUser` and
    `cookieRole` do not merge merely because both are locals in the same method
    or fields of related objects. Nothing is unioned; each name carries its own
    origin and its own evidence.

    Precedence, most specific first:
      1. a verifier -- signature check, principal lookup    -> SERVER
      2. a server-state read -- database, session, repo     -> SERVER
      3. a direct request read, or a seeded untrusted param -> ATTACKER
      4. a transparent transform of a known value           -> inherit
      5. anything else                                      -> UNKNOWN
    """
    origins: Dict[str, ValueOrigin] = {
        n: ValueOrigin(n, ATTACKER, f"bound to request data by {ann}", start_line)
        for n, ann in seeded.items()}

    assign = re.compile(
        r"^\s*(?:final\s+)?(?:[A-Za-z_$][\w.<>\[\],\s]*\s+)?"
        r"([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;]+);", re.M)

    for _ in range(4):                       # settle chained assignments
        changed = False
        for m in assign.finditer(body):
            name, rhs_raw = m.group(1), m.group(2)
            rhs = _strip_strings(rhs_raw)
            line = start_line + body[:m.start()].count("\n")
            prev = origins.get(name)

            if _VERIFIER.search(rhs):
                v, basis = SERVER, "derived from a verified/authenticated value"
            elif _SERVER_ORIGIN.search(rhs):
                v, basis = SERVER, "read from server-side state (database/session)"
            elif _UNTRUSTED_READ.search(rhs) or _CLIENT_CONTAINER.search(rhs):
                v, basis = ATTACKER, "read directly from the request"
            else:
                # Inherit from whatever named values feed it. A conditional that
                # can yield an attacker value on ANY branch is attacker
                # controlled: `cookieRole != null ? cookieRole : trusted` is the
                # level3 defect exactly, and taking the safe branch as the
                # answer would miss it.
                refs = [t for t in _IDENT.findall(rhs) if t in origins and t != name]
                vs = {origins[t].verdict for t in refs}
                if ATTACKER in vs:
                    src = next(t for t in refs if origins[t].verdict == ATTACKER)
                    v = ATTACKER
                    basis = (f"derived from {src}"
                             + (" through a decode/transform, which changes the "
                                "encoding and not the provenance"
                                if _TRANSPARENT.search(rhs) else ""))
                elif vs == {SERVER}:
                    v, basis = SERVER, f"derived from {', '.join(sorted(refs))}"
                elif refs:
                    v, basis = UNKNOWN, f"derived from {', '.join(sorted(refs))}"
                else:
                    v, basis = UNKNOWN, "no traceable origin in this method"

            if prev is None or prev.verdict != v:
                origins[name] = ValueOrigin(
                    name, v, basis, line,
                    via=(prev.via + [rhs_raw.strip()[:70]]) if prev else [rhs_raw.strip()[:70]])
                changed = True
        if not changed:
            break
    return origins


def find_authz_guards(body: str, signature: str, method: str = "",
                      start_line: int = 1) -> List[AuthzGuard]:
    """Conditions that gate access, with a verdict on what they decide upon.

    Only conditions naming an authorisation-shaped value are considered. That
    keyword test decides which condition to LOOK at; it never decides the
    verdict, which is always computed from provenance. A null check is not an
    authorisation decision and must not be scored as one.
    """
    seeded = untrusted_params(signature)
    origins = trace_locals(body, seeded, start_line)
    out: List[AuthzGuard] = []

    for m in re.finditer(r"\bif\s*\(", body):
        depth, i = 0, m.end() - 1
        while i < len(body):
            if body[i] == "(":
                depth += 1
            elif body[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        cond_raw = body[m.end():i]
        cond = _strip_strings(cond_raw)
        if not _AUTHZ_HINT.search(cond):
            continue
        if not re.search(r"==|!=|\.equals|equalsIgnoreCase|contains|hasRole|"
                         r"hasAuthority|>=|<=|>|<", cond):
            continue

        names = [t for t in _IDENT.findall(cond) if t in origins]
        if not names:
            continue
        deciding = [n for n in dict.fromkeys(names) if _AUTHZ_HINT.search(n)] or \
                   list(dict.fromkeys(names))
        oo = [origins[n] for n in deciding]
        vs = {o.verdict for o in oo}
        # An OR of one trusted and one attacker-controlled test is decided by
        # the attacker: they simply satisfy their own side.
        verdict = ATTACKER if ATTACKER in vs else (
            SERVER if vs == {SERVER} else UNKNOWN)
        out.append(AuthzGuard(
            expr=" ".join(cond_raw.split())[:160],
            line=start_line + body[:m.start()].count("\n"),
            deciding_values=deciding, verdict=verdict, origins=oo, method=method))
    return out


def split_signature_and_body(decl: str) -> Optional[Tuple[str, str, int]]:
    """(signature, body, lines_before_body) for a method declaration.

    `decl.find("{")` is wrong and quietly so: a Java annotation can contain a
    brace -- `@ChallengeCard(hints = { ... })` -- so the naive split truncated
    the signature before the parameter list and started the "body" inside the
    annotation. The provenance seed was then empty, every value looked
    server-derived, and all three IDOR levels came back with an EFFECTIVE guard,
    which is the exact opposite of the finding this module exists to make. A
    wrong answer that looks confident is worse than no answer.

    The body brace is the first `{` that follows the parameter list's closing
    paren at depth zero, skipping any `throws` clause.
    """
    depth = 0
    close = -1
    seen_open = False
    for i, ch in enumerate(decl):
        if ch == "(":
            depth += 1
            seen_open = True
        elif ch == ")":
            depth -= 1
            if seen_open and depth == 0:
                close = i
        elif ch == "{" and seen_open and depth == 0 and close >= 0:
            return decl[:i], decl[i:], decl[:i].count("\n")
    return None
