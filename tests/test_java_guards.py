"""Java guard extraction: does PRISM understand protections, or match keywords?

Measured independently of vulnerability detection, because a guard SUPPRESSES a
finding. An invented guard becomes an invisible false negative, so precision
matters at least as much as recall.

Baseline before this model existed, on the same reviewed corpus:
    precision 30.4%  recall 63.6%  anti-guards 0/5  ambiguity 0/2
It called `multipartFile.getOriginalFilename()` an origin check, the string
literal "csrf-get-success" a CSRF control, and `csrf().disable()` -- which
REMOVES protection -- a protection.
"""
import io
import os
import subprocess
import sys

import pytest

from prism import guards as G
from prism.extract import extract_source

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(REPO, "corpora", "java_guards")
sys.path.insert(0, CORPUS)
import guard_ground_truth as GT                                    # noqa: E402


def guards(rel):
    p = os.path.join(CORPUS, rel)
    f = extract_source(p, io.open(p, "rb").read())
    return list(f.guards) if f else []


# --------------------------------------------------------------------------- #
# Effect: restrict / permit / disable
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text,effect", [
    ("@PreAuthorize(\"hasRole('ROLE_ADMIN')\")", "restrict"),
    ("@Secured(\"ROLE_OPS\")", "restrict"),
    ("@RolesAllowed(\"admin\")", "restrict"),
    ("@PreAuthorize(\"permitAll()\")", "permit"),
    ("@PermitAll", "permit"),
])
def test_annotation_effect(text, effect):
    hit = G.classify_annotation(text)
    assert hit is not None, text
    assert hit[1] == effect, f"{text} -> {hit}"


def test_permit_annotation_is_not_a_protection():
    """@PreAuthorize("permitAll()") is an authorization annotation that
    authorises everyone. Counting it as protection is a false-safe."""
    kind, effect, _ = G.classify_annotation('@PreAuthorize("permitAll()")')
    assert kind == "authz" and effect == "permit"


@pytest.mark.parametrize("line,effect", [
    ('.requestMatchers("/admin/**").hasAuthority("ADMIN")', "restrict"),
    ('.anyRequest().authenticated()', "restrict"),
    ('.requestMatchers("/admin/**").permitAll()', "permit"),
    ('.csrf(csrf -> csrf.disable())', "disable"),
])
def test_filter_chain_effect(line, effect):
    hits = G.classify_chain(line)
    assert hits, line
    assert hits[0][1] == effect, hits


def test_chain_rules_are_not_masked_by_an_earlier_matcher():
    """A whole security lambda arrives as one expression; matching only the
    first rule lost every later one."""
    hits = G.classify_chain(
        'authorize.requestMatchers("/admin/**").hasAuthority("ADMIN")'
        '.anyRequest().authenticated()')
    kinds = [(k, e) for k, e, *_ in hits]
    assert ("authz", "restrict") in kinds
    assert ("authn", "restrict") in kinds


# --------------------------------------------------------------------------- #
# Lexical hygiene: code, not prose and not string contents
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("text", [
    "multipartFile.getOriginalFilename()",
    'userSessionData.getValue("csrf-get-success")',
    'startLesson("CSRF", false)',
    'throw new IllegalStateException("operation not permitted")',
])
def test_keyword_lookalikes_are_not_guards(text):
    assert G.classify_check(text) is None, text


def test_string_contents_are_blanked_but_delimiters_kept():
    out = G.code_only('x = "csrf-get-success";')
    assert "csrf" not in out
    assert out.count('"') == 2


def test_comments_are_not_code():
    out = G.strip_comments("// hasRole('ADMIN') is checked upstream\ndoWork();")
    assert "hasRole" not in out
    assert "doWork" in out


# --------------------------------------------------------------------------- #
# Efficacy: does the branch actually stop anything?
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("branch,effective", [
    ("{ throw new SecurityException(\"no\"); }", True),
    ("{ return; }", True),
    ("{ response.sendError(403); }", True),
    ("{ }", False),
    ("{ log.warn(\"unauthorized attempt\"); }", False),
    ("{ counter++; }", False),
])
def test_branch_efficacy(branch, effective):
    ok, why = G.branch_is_effective(branch)
    assert ok is effective, (branch, why)
    if not ok:
        assert why, "an ineffective branch must say why"


def test_discarded_check_result_does_not_protect():
    gs = [g for g in guards("negative/IneffectiveChecks.java")
          if "isUserInRole" in g.mechanism and g.scope_kind == "statement"]
    assert gs, "the discarded check was not recorded at all"
    assert all(not g.protects for g in gs)
    assert all(g.ineffective_reason for g in gs)


# --------------------------------------------------------------------------- #
# Scope and resolution
# --------------------------------------------------------------------------- #
def test_route_scoped_guards_are_ambiguous_not_asserted():
    """Whether a route pattern covers a given handler is not decidable here."""
    gs = [g for g in guards("ambiguous/PatternScope.java") if g.kind == "authz"]
    assert gs
    assert all(g.resolution == "ambiguous" for g in gs)
    assert all(not g.protects for g in gs)


def test_class_level_annotation_covers_methods_ambiguously():
    gs = guards("ambiguous/InheritedGuard.java")
    assert gs, "class-level annotations were not read at all"
    assert any(g.scope_kind == "class" and g.resolution == "ambiguous"
               for g in gs), [(g.scope_kind, g.resolution) for g in gs]


def test_a_guard_does_not_cover_a_neighbouring_method():
    for rel, method, _ in GT.SCOPE_MUST_NOT_COVER:
        for g in guards(rel):
            if g.protects:
                assert not g.scope_value.endswith("." + method), (
                    f"{g.kind} reported as covering {method}")


# --------------------------------------------------------------------------- #
# Only a protecting control may suppress
# --------------------------------------------------------------------------- #
def test_only_resolved_effective_restricting_controls_protect():
    from prism.model import Guard, Loc
    base = dict(id="1", kind="authz", mechanism="m", loc=Loc("a.java", 1))
    assert Guard(**base).protects
    assert not Guard(**base, effect="permit").protects
    assert not Guard(**base, effect="disable").protects
    assert not Guard(**base, resolution="ambiguous").protects
    assert not Guard(**base, ineffective_reason="only logs").protects


def test_guard_suppression_is_recorded_not_silently_dropped():
    """`continue` deleted the finding from every report and counter."""
    import inspect
    from prism import queries
    src = inspect.getsource(queries._taint_family)
    # Behaviour, not a literal line: the finding must be RECORDED as suppressed,
    # never deleted by `continue`.
    assert "matched_guard" in src
    assert "suppression_reason" in src
    assert "if needed_guard & guards:\n                continue" not in src


def test_guard_suppression_is_context_scoped():
    """An HTML encoder does not make a value safe for LDAP."""
    import inspect
    from prism import queries
    src = inspect.getsource(queries._protecting_guards)
    assert "contexts" in src and "g.protects" in src


def test_anti_guards_cannot_enter_the_suppressing_set():
    import inspect
    from prism import graph
    src = inspect.getsource(graph.SPG._build)
    assert "if g.protects:" in src, (
        "guards_by_symbol must admit only protecting controls")


# --------------------------------------------------------------------------- #
# End-to-end against the reviewed ground truth
# --------------------------------------------------------------------------- #
def test_reviewed_ground_truth_scores_are_maintained():
    r = subprocess.run([sys.executable, os.path.join(REPO, "tools", "eval_guards.py")],
                       capture_output=True, text=True, cwd=REPO, timeout=300)
    assert r.returncode == 0, r.stderr[-800:]
    out = r.stdout
    assert "recall     12/12  = 100.0%" in out, out
    assert "precision = 100.0%" in out, out
    assert "anti-guards  recognised   5/ 5" in out, out
    assert "ambiguous    reported     2/ 2" in out, out
    assert "INVENTED" not in out, out


def test_real_corpora_no_longer_produce_keyword_guards():
    """The csrf/origin_check noise that would have suppressed real XSS."""
    import glob
    C = os.environ.get(
        "PRISM_WEBGOAT_CORPUS",
        os.path.expanduser("~/prism-corpora/webgoat"))
    if not os.path.isdir(C):
        pytest.skip("webgoat corpus not present")
    bad = []
    for p in glob.glob(f"{C}/**/*.java", recursive=True):
        if "/test/" in p:
            continue
        f = extract_source(p, io.open(p, "rb").read())
        if not f:
            continue
        for g in f.guards:
            if g.protects and "getOriginalFilename" in g.mechanism:
                bad.append((p, g.mechanism[:60]))
    assert not bad, bad[:5]
