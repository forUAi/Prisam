"""Pass 3 -- Negative space.

You cannot grep for a control that isn't there. Twelve classes in the taxonomy are
tagged [absence]. Two mechanisms cover them, both for essentially zero tokens:

(a) Convention mining -- cluster peers, measure conformity, flag deviations.
    Self-calibrating per repo, and the finding explains itself: "97% of sibling
    handlers guard this, this one does not."

(b) Stack baseline -- when no in-repo norm exists, compare against the expected
    control set for the detected stack and emit ONE repo-level finding instead of
    four hundred file-level ones. This is the difference between a report people
    act on and a report people mute.
"""
from __future__ import annotations

import os
import re
from collections import defaultdict
from typing import Dict, List, Set, Tuple

from .model import Finding, Loc
from .queries import Ctx, detector, mk

# Minimum peers before a "norm" is statistically meaningful.
MIN_PEERS = 4
# Conformity above this makes a deviation a high-confidence finding.
STRONG_NORM = 0.75

# --------------------------------------------------------------------------- #
# (b) Stack baseline expectation table
# --------------------------------------------------------------------------- #
# framework -> {control kind: (human name, remediation)}
STACK_BASELINE: Dict[str, Dict[str, Tuple[str, str]]] = {
    "spring": {
        "authz": ("method-level authorization", "Enable @EnableMethodSecurity and annotate handlers."),
        "csrf": ("CSRF protection", "Leave Spring Security CSRF enabled for cookie sessions."),
        "rate_limit": ("request throttling", "Add Bucket4j or a gateway rate limit."),
    },
    "vertx": {
        "authn": ("authentication handler", "Mount an AuthenticationHandler on protected routes."),
        "csrf": ("CSRFHandler", "Mount CSRFHandler for cookie-authenticated state changes."),
        "size_limit": ("body size limit", "Set BodyHandler#setBodyLimit."),
    },
    "flask": {"csrf": ("CSRF protection", "Add Flask-WTF CSRFProtect."),
              "authn": ("authentication decorator", "Apply @login_required consistently.")},
    "fastapi": {"authn": ("dependency-injected auth", "Use Security()/Depends() on protected routes."),
                "rate_limit": ("throttling", "Add slowapi or gateway-level limits.")},
    "django": {"csrf": ("CSRF middleware", "Keep CsrfViewMiddleware enabled.")},
    "express": {"csrf": ("CSRF middleware", "Add csurf or SameSite cookies."),
                "output_encoding": ("template auto-escaping", "Use an auto-escaping view engine."),
                "rate_limit": ("throttling", "Add express-rate-limit.")},
    "nest": {"authz": ("guards", "Apply @UseGuards on controllers.")},
    "go_http": {"authn": ("auth middleware", "Wrap protected mux routes with an auth middleware."),
                "size_limit": ("MaxBytesReader", "Bound request bodies with http.MaxBytesReader.")},
    "android": {"authn": ("component permission", "Guard exported components with permissions.")},
    "agent": {"human_approval": ("human-in-the-loop gate",
                                 "Require approval for irreversible tool calls.")},
}

# Controls expected of any HTTP-serving repo regardless of framework.
UNIVERSAL_HTTP_BASELINE = {
    "rate_limit": ("request throttling", "Throttle authentication and expensive endpoints."),
}

# --------------------------------------------------------------------------- #
# Deterministic ownership of a baseline expectation
# --------------------------------------------------------------------------- #
# Two detected frameworks can declare the same control kind -- `spring` and
# `django` both declare `csrf`. The old merge was
#
#     for fw in ctx.inv.frameworks:            # a set
#         expected.update(STACK_BASELINE[fw])  # last writer wins
#
# so which framework's wording survived depended on set iteration order, i.e. on
# PYTHONHASHSEED. Measured on a pinned corpus with identical flags, the class-18
# finding alternated between "CSRF protection" (spring) and "CSRF middleware"
# (django) across seeds 0-7. Sorting the display would not have fixed it: the
# nondeterminism was in which SEMANTIC entry won, not in how it was printed.
#
# Ownership is now decided by evidence strength, which is a fact about the
# repository rather than about the process:
#
#   1. how the framework was established -- a declared dependency outranks an
#      import fingerprint, which outranks a code-shape entrypoint heuristic;
#   2. then declaration order in STACK_BASELINE, an explicit editorial choice;
#   3. then the framework name, so the result is total.
#
# In the case above `spring` is established by `org.springframework` (import)
# and `django` by a bare `path(` match (entrypoint), so spring owns `csrf` on
# every run and every machine -- and, being the correct framework, owns it for
# the right reason.
MECHANISM_RANK = {"dependency": 0, "manifest": 1, "import": 2, "entrypoint": 3}
_DECLARATION_ORDER = {fw: i for i, fw in enumerate(STACK_BASELINE)}
#: Owner shown when an expectation comes from UNIVERSAL_HTTP_BASELINE rather
#: than from any framework. Naming a framework there would be a false claim.
UNIVERSAL_OWNER = "any HTTP-serving repository"


def expectation_owners(inv) -> Dict[str, Tuple[str, str, str]]:
    """control kind -> (owner, human name, remediation), decided deterministically.

    `owner` is the framework that introduced the expectation, so a finding can
    say which one it came from instead of guessing from an alphabetical slice of
    the whole detected set.
    """
    def rank(fw: str):
        ev = getattr(inv, "framework_provenance", {}).get(fw)
        mech = getattr(ev, "mechanism", "") if ev is not None else ""
        return (MECHANISM_RANK.get(mech, len(MECHANISM_RANK)),
                _DECLARATION_ORDER.get(fw, len(_DECLARATION_ORDER)), fw)

    ordered = sorted((fw for fw in getattr(inv, "frameworks_ordered", sorted(inv.frameworks))
                      if fw in STACK_BASELINE), key=rank)
    owners: Dict[str, Tuple[str, str, str]] = {}
    for fw in ordered:
        for kind, (human, rem) in STACK_BASELINE[fw].items():
            owners.setdefault(kind, (fw, human, rem))
    return owners


def _effective_authz(spg, sym) -> bool:
    """Does this symbol carry an authorization control that actually restricts?

    `guards_by_symbol` holds KINDS, which cannot answer the question -- an
    ineffective guard has the same kind as a working one. The guard objects
    carry the verdict, so they are what gets consulted.
    """
    from .guards import discharges_expectation
    name = sym.name
    for g in spg.guards:
        if g.kind not in ("authz", "authn"):
            continue
        scope = (g.scope_value or "").split(".")[-1]
        covers = (g.scope_kind == "class"
                  or scope == name
                  or (g.loc.func or "").endswith(name))
        if covers and discharges_expectation(g):
            return True
    return False


@detector("q_missing_authz")
def q_missing_authz(ctx: Ctx) -> List[Finding]:
    """Class 10. Convention mining first, baseline only as fallback."""
    out: List[Finding] = []
    spg = ctx.spg

    covered_by_norm: Set[str] = set()
    for key, peers in spg.peer_sets("controller").items():
        handlers = [s for s in peers if s.is_entrypoint]
        if len(handlers) < MIN_PEERS:
            continue
        with_guard = [s for s in handlers if _effective_authz(spg, s)]
        rate = len(with_guard) / len(handlers)
        if rate < 0.5:
            continue                       # no norm here; baseline path handles it
        covered_by_norm |= {s.id for s in handlers}
        for s in handlers:
            if _effective_authz(spg, s):
                continue
            conf = 0.5 + 0.4 * rate
            out.append(mk(10,
                          f"Handler without an authorization guard where {rate:.0%} of "
                          f"{len(handlers)} siblings have one: {s.name}",
                          s.loc, conf=min(0.93, conf), tier="convention-anomaly",
                          sev="critical" if rate >= STRONG_NORM else "high",
                          detail=f"peer set: {os.path.dirname(key.split('|')[0]) or '.'} "
                                 f"({len(with_guard)}/{len(handlers)} guarded)",
                          remediation="Apply the same authorization annotation/middleware the "
                                      "sibling handlers use, or document the exemption."))

    # Baseline fallback: entire repo has no authorization construct at all.
    all_handlers = [s for s in spg.symbols.values()
                    if s.is_entrypoint and s.entry_kind in ("http", "graphql")]
    guarded_any = sum(1 for s in all_handlers if _effective_authz(spg, s))
    if all_handlers and guarded_any == 0:
        out.append(mk(10, f"No authorization construct found anywhere across "
                          f"{len(all_handlers)} HTTP entrypoints",
                      all_handlers[0].loc, conf=0.7, tier="baseline-expectation",
                      sev="critical",
                      detail="No annotation, decorator, middleware, or guard of any kind was "
                             "observed. Either authorization is enforced outside this repo "
                             "(gateway/mesh) or it is absent.",
                      remediation="Confirm where authorization is enforced; if it is upstream, "
                                  "record that boundary so this class can be marked N/A "
                                  "with evidence rather than assumed."))
    return out


def baseline_findings(ctx: Ctx) -> List[Finding]:
    """Repo-level absence findings from the stack baseline table.

    Deliberately emits ONE finding per missing control, not one per file.
    """
    out: List[Finding] = []
    # A DEFEATED control is not a control.
    #
    # This was `{g.kind for g in ctx.spg.guards}` -- any guard of the kind,
    # anywhere in the repository, counted as the control being present. Once
    # inline authorisation checks were extracted with a provenance verdict, a
    # repository holding two BROKEN authorisation checks and one working one
    # read as "method-level authorization: present", and the repo-level finding
    # vanished. That is how c10 regressed out: not a lost detector, a control
    # inferred from evidence that says the control fails.
    #
    # Presence now requires a guard that actually restricts. `permit` and
    # `disable` are the opposite of the control; `ineffective` means the
    # provenance analysis showed an attacker chooses its answer; `unresolved`
    # means nobody knows, and an unproven control cannot discharge an
    # expectation.
    from .guards import discharges_expectation as _counts_as_present

    #: Controls that must cover a SURFACE, not merely exist somewhere. One
    #: working authorisation check in one handler does not mean the application
    #: has method-level authorization -- VulnerableApp has exactly one, in
    #: IDORVulnerability.level5, among ~150 route levels, and that single guard
    #: was discharging the whole repo-wide expectation.
    #:
    #: The codebase already had the right idiom for this: the CSP finding says
    #: "CSP is set on 1 response(s) only" rather than claiming presence. These
    #: kinds get the same treatment.
    from .guards import PER_ROUTE_CONTROLS as PER_ROUTE

    entrypoints = [s_ for s_ in ctx.spg.symbols.values() if s_.is_entrypoint]
    covered: Dict[str, int] = {}
    for g in ctx.spg.guards:
        if not _counts_as_present(g):
            continue
        scope = (g.scope_value or "").split(".")[-1]
        if g.scope_kind == "class" or not scope:
            covered[g.kind] = covered.get(g.kind, 0) + len(entrypoints)
            continue
        covered[g.kind] = covered.get(g.kind, 0) + sum(
            1 for s_ in entrypoints if s_.name == scope)

    present: Set[str] = set()
    partial: Dict[str, tuple] = {}
    for g in ctx.spg.guards:
        if not _counts_as_present(g):
            continue
        if g.kind not in PER_ROUTE or not entrypoints:
            present.add(g.kind)
            continue
        n = min(covered.get(g.kind, 0), len(entrypoints))
        if n >= len(entrypoints):
            present.add(g.kind)
        else:
            partial[g.kind] = (n, len(entrypoints))
    #: kind -> how many guards of that kind were seen but did NOT count, so the
    #: finding can say so rather than implying nothing was found at all.
    discounted: Dict[str, int] = {}
    for g in ctx.spg.guards:
        if g.kind not in present and not _counts_as_present(g):
            discounted[g.kind] = discounted.get(g.kind, 0) + 1
    for c in ctx.cfg:
        blob = f"{c.key}={c.value}".lower()
        for k in ("csrf", "rate_limit", "authn", "authz", "size_limit", "output_encoding"):
            if k.replace("_", "") in blob.replace("_", "").replace("-", ""):
                present.add(k)

    expected = expectation_owners(ctx.inv)
    if any(s.entry_kind in ("http", "graphql") for s in ctx.spg.symbols.values()
           if s.is_entrypoint):
        for kind, (human, rem) in UNIVERSAL_HTTP_BASELINE.items():
            # Only fills gaps. A framework that declares the control keeps it,
            # so the finding never attributes a framework expectation to
            # "any HTTP repository" or the reverse.
            expected.setdefault(kind, (UNIVERSAL_OWNER, human, rem))

    class_for = {"csrf": 18, "authz": 10, "authn": 27, "rate_limit": 48,
                 "output_encoding": 8, "size_limit": 48, "human_approval": 84}
    for kind in sorted(expected):
        owner, human, rem = expected[kind]
        if kind in present:
            continue
        cid = class_for.get(kind)
        if cid is None:
            continue
        why = (f"Expected because {ctx.inv.framework_reason(owner)}."
               if owner != UNIVERSAL_OWNER else
               "Expected of any repository serving HTTP entrypoints.")
        title = (f"Stack baseline: {human} expected for {owner} but not found"
                 if kind not in partial else
                 f"Stack baseline: {human} covers only "
                 f"{partial[kind][0]} of {partial[kind][1]} entrypoints")
        out.append(mk(cid, title,
                      Loc("(stack baseline)", 0), conf=0.5,
                      tier="baseline-expectation",
                      detail=f"{why} No in-repo convention existed to calibrate "
                             f"against. "
                             + (f"Scope of the absence: no guard of kind "
                                f"{kind!r} was extracted from the files "
                                f"analysed -- which is weaker than 'the control "
                                f"does not exist'."
                                if kind not in partial else
                                f"Scope of the absence: the control EXISTS but "
                                f"does not cover the surface.")
                             + (f" It covers {partial[kind][0]} of "
                                f"{partial[kind][1]} entrypoints; the remaining "
                                f"{partial[kind][1] - partial[kind][0]} have no "
                                f"effective guard of this kind."
                                if kind in partial else "")
                             + (f" {discounted[kind]} guard(s) of this kind WERE "
                                f"found and did not count: they permit, disable, "
                                f"or were shown to decide on attacker-controlled "
                                f"data. A defeated control is not a control."
                                if discounted.get(kind) else ""),
                      remediation=rem))
    return out


def conformity_report(ctx: Ctx) -> Dict[str, object]:
    """Diagnostic output: what norms the repo actually has. Useful on its own --
    it tells a platform team which controls are consistently applied."""
    rep: Dict[str, object] = {}
    for role in ("controller", "service", "repository"):
        for key, peers in ctx.spg.peer_sets(role).items():
            handlers = [s for s in peers if s.is_entrypoint] or peers
            if len(handlers) < MIN_PEERS:
                continue
            counts: Dict[str, int] = defaultdict(int)
            for s in handlers:
                for g in ctx.spg.guards_by_symbol.get(s.id, set()):
                    counts[g] += 1
            rep[f"{role}:{key.split('|')[0] or '.'}"] = {
                "peers": len(handlers),
                "conformity": {k: round(v / len(handlers), 2)
                               for k, v in sorted(counts.items(), key=lambda x: -x[1])},
            }
    return rep
