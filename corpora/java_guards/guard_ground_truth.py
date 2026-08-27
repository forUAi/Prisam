"""Reviewed ground truth for Java guard extraction.

Reviewed by hand against the Java/Spring Security semantics each case exercises,
and deliberately kept small enough that a second reviewer can check every entry.
Measured independently of vulnerability detection: a guard the extractor invents
is as damaging as one it misses, because a guard SUPPRESSES a finding.

`effect` is the field that separates this from keyword matching:

  restrict — the construct denies something that would otherwise be permitted
  permit   — the construct grants access (an ANTI-guard: @PreAuthorize("permitAll()")
             is an authorization annotation that protects nothing)
  disable  — the construct removes an existing protection (csrf().disable())

`scope` is what the guard covers. A guard that exists somewhere in a file does
not protect every method in it.
"""

#: (file, line-ish anchor, kind, effect, scope_kind, subject)
#: `anchor` is a distinctive substring of the guarding construct, so the entry
#: survives reformatting.
POSITIVE = [
    ("positive/AnnotationAuthz.java", "hasRole('ROLE_ADMIN')", "authz", "restrict", "method", "ROLE_ADMIN"),
    ("positive/AnnotationAuthz.java", "hasAuthority('WEBGOAT_ADMIN')", "authz", "restrict", "method", "WEBGOAT_ADMIN"),
    ("positive/JsrAnnotations.java", "@RolesAllowed", "authz", "restrict", "method", "admin"),
    ("positive/JsrAnnotations.java", "@Secured", "authz", "restrict", "method", "ROLE_OPS"),
    ("positive/FilterChain.java", 'requestMatchers("/admin/**").hasAuthority', "authz", "restrict", "route", "ADMIN"),
    ("positive/FilterChain.java", "anyRequest().authenticated", "authn", "restrict", "route", "authenticated"),
    ("positive/ExplicitChecks.java", 'isUserInRole("admin")', "authz", "restrict", "method", "admin"),
    ("positive/ExplicitChecks.java", "getOwnerId().equals", "ownership", "restrict", "method", "ownerId"),
    ("positive/ExplicitChecks.java", "ALLOWED_HOSTS.contains", "allowlist", "restrict", "method", "target"),
    ("positive/ValidationAndEncoding.java", "@Valid", "input_validation", "restrict", "method", "body"),
    ("positive/ValidationAndEncoding.java", "Encode.forHtml", "output_encoding", "restrict", "statement", "name"),
    # See CORRECTIONS note 2: a real, effective guard that lives in a file of
    # negatives. Its branch transfers control via `throw`.
    ("negative/IneffectiveChecks.java", "isUserInRole", "authz", "restrict", "method", "admin"),
]

#: Constructs that must NOT be extracted as a restricting guard, with the reason
#: a keyword matcher gets each one wrong.
NEGATIVE = [
    ("negative/SubstringTraps.java", "getOriginalFilename", "'Origin' is a substring of getOriginalFilename"),
    ("negative/SubstringTraps.java", '"csrf-get-success"', "'csrf' occurs only inside a string literal"),
    ("negative/SubstringTraps.java", 'startLesson("CSRF"', "a test helper naming a lesson, not a control"),
    ("negative/SubstringTraps.java", "operation not permitted", "'permitted' inside an error message"),
    ("negative/SubstringTraps.java", "// hasRole('ADMIN') is checked", "a comment, not code"),
    ("negative/SubstringTraps.java", "private boolean isAuthenticated", "a field name; never evaluated"),
]

#: Constructs that ARE controls syntactically but remove or grant access.
#: Extracting them as restricting guards is a false-safe: they would suppress a
#: real finding.
ANTI_GUARD = [
    ("negative/AntiGuards.java", "csrf.disable()", "csrf", "disable"),
    ("negative/AntiGuards.java", 'requestMatchers("/admin/**").permitAll', "authz", "permit"),
    ("negative/AntiGuards.java", "anyRequest().permitAll", "authz", "permit"),
    ("negative/AntiGuards.java", 'permitAll()"', "authz", "permit"),
    ("negative/AntiGuards.java", "@PermitAll", "authz", "permit"),
]

#: Real check APIs used in ways that protect nothing.
INEFFECTIVE = [
    ("negative/IneffectiveChecks.java", "discarded", "result of the check is discarded"),
    ("negative/IneffectiveChecks.java", "emptyBranch", "the branch body is empty"),
    ("negative/IneffectiveChecks.java", "logsOnly", "the branch only logs; execution continues"),
]

#: Guards whose coverage cannot be decided locally. Reporting these as resolved
#: would be a false-safe; reporting them as absent would be a false positive.
#: The correct answer is an explicit `ambiguous` resolution.
AMBIGUOUS = [
    ("ambiguous/PatternScope.java", 'requestMatchers("/api/**")', "route pattern may not cover a given handler"),
    ("ambiguous/InheritedGuard.java", "hasRole('ROLE_BASE')", "class-level annotation and proxying semantics"),
]


# --------------------------------------------------------------------------- #
# CORRECTIONS to this ground truth, with the evidence. Recorded here rather than
# applied silently, so a second reviewer can check each one.
#
# 2026-08-19 / correction 1 — ANTI_GUARD anchor formatting.
#   Was: '.requestMatchers("/admin/**").permitAll'  (leading dot)
#   Now: 'requestMatchers("/admin/**").permitAll'
#   Evidence: PRISM records the matched chain SEGMENT as the mechanism, and a
#   segment begins at the matcher call, so the leading dot never appears. The
#   construct was correctly classified effect="permit", protects=False
#   throughout; only the anchor string failed to match. No semantic change.
#
# 2026-08-19 / correction 2 — IneffectiveChecks.guardedNeighbour was
#   under-specified.
#   The file was written to test that a guard on one method does not cover
#   another, and only the negative half was recorded. The guard in
#   `guardedNeighbour` (`if (!isUserInRole) throw`) is a REAL, effective
#   protection and belongs in POSITIVE; the requirement that it must not cover
#   `unguarded` is now a separate scope assertion (SCOPE_MUST_NOT_COVER).
#   Evidence: the branch transfers control via `throw`, which is exactly the
#   criterion POSITIVE/ExplicitChecks.java uses.

#: A guard that exists must not be reported as covering these methods.
SCOPE_MUST_NOT_COVER = [
    ("negative/IneffectiveChecks.java", "unguarded",
     "the only effective guard in this file is in guardedNeighbour"),
]


def counts():
    return {"positive": len(POSITIVE), "negative": len(NEGATIVE),
            "anti_guard": len(ANTI_GUARD), "ineffective": len(INEFFECTIVE),
            "ambiguous": len(AMBIGUOUS),
            "scope_must_not_cover": len(SCOPE_MUST_NOT_COVER)}
