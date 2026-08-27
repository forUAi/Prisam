"""Region verdict -> vulnerability family, without a detector in the middle.

The scorer matches on FAMILY and PLACE. A region verdict says "there is a
vulnerability here" and names the reason; that reason has to become a family the
scorer recognises, or a correct finding scores as a miss because nobody could
line it up with the assertion.

Derived from the graph facts the region already carries -- the dangerous
operations present -- not from a keyword read of the model's prose. If several
sinks are present the verdict covers all of them, because the region-level claim
is about the region, and narrowing it to one would be inventing precision the
evidence does not have.
"""
from __future__ import annotations

from typing import Dict, List, Sequence

#: sink kind -> the scorer's family name.
#:
#: The names are the SCORER's vocabulary, not a fresh one. An invented family --
#: "ssti", "open_redirect", "cache_poisoning" -- is unmatchable however correct
#: the judgement behind it, and unmatchable is indistinguishable from wrong in
#: every metric. Where PRISM can name something the scorer cannot score, the
#: nearest scoreable family is used and the gap is reported by run_loop.
SINK_FAMILY = {
    "sql": "sqli",
    "nosql": "sqli",
    "command": "cmdi",
    "fs_path": "pathtraver",
    "http_out": "ssrf",
    "ldap": "ldapi",
    "xpath": "xpathi",
    "deserialization": "deserialization",
    "template": "xss",
    "eval": "cmdi",
    "xml": "deserialization",
    "redirect": "trustbound",
    "response_body": "xss",
    "response_header": "header_injection",
}

#: Route/method vocabulary -> family, used ONLY when no sink resolved. Framework
#: route names are code, not prose, and a handler that declares itself an auth
#: endpoint is telling you what family it belongs to.
ROUTE_FAMILY = (
    ("sql", "sqli"), ("sqli", "sqli"), ("injection", "sqli"),
    ("ldap", "ldapi"), ("xpath", "xpathi"), ("xxe", "deserialization"),
    ("traversal", "pathtraver"), ("path_travers", "pathtraver"),
    ("ssrf", "ssrf"), ("rfi", "ssrf"),
    ("xss", "xss"), ("clickjack", "clickjacking"),
    ("upload", "upload"),
    ("idor", "authz"), ("authoriz", "authz"), ("rbac", "authz"),
    ("auth", "authn"), ("login", "authn"), ("session", "securecookie"),
    ("jwt", "authn"), ("password_reset", "authn"),
    ("crypto", "crypto"), ("hash", "crypto"),
    ("deserial", "deserialization"), ("cache", "trustbound"),
    ("csrf", "csrf"), ("cors", "cors"),
)


def families_for(region) -> List[str]:
    """Every family this region could be reporting, most specific first."""
    out: List[str] = []
    for sk in getattr(region, "sinks", ()) or ():
        f = SINK_FAMILY.get(sk)
        if f and f not in out:
            out.append(f)
    hay = f"{getattr(region, 'route', '')} {getattr(region, 'symbol', '')} " \
          f"{getattr(region, 'file', '')}".lower()
    for token, fam in ROUTE_FAMILY:
        if token in hay and fam not in out:
            out.append(fam)
    return out or ["unknown"]
