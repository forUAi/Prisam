"""Security headers: decided from what the code sets, not from what it mentions.

PRISM reported both

    No X-Frame-Options / frame-ancestors directive found
    No Content-Security-Policy configured

on a repository whose ClickjackingVulnerability.java sets X-Frame-Options at
lines 92, 122, 138 and 212 and Content-Security-Policy at line 154. Extracting
that file produced 17 response_body sinks and ZERO response_header sinks: the
type-sink rule covered only HttpServletResponse.(addCookie|sendRedirect|
setHeader|addHeader), and Spring's idiom is `new HttpHeaders().add(name, value)`.

The same detector was wrong in the other direction too. Adding only
src/main/resources/i18n/** -- translated help text and MDN links containing the
literal strings -- silenced both findings. Presence and absence were both being
decided by prose.

Measured falsifier, before and after:

    scope                          before            after
    src/main/java/**               FIRES / FIRES     same verdict
    + src/main/resources/i18n/**   silent / silent   same verdict
    src/**                         silent / silent   same verdict
"""
from __future__ import annotations

import os
import tempfile
import textwrap

import pytest

from prism import extract
from prism.pipeline import scan


CLICKJACK = """
package demo;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
public class Clickjack {
    @GetMapping("/lvl1")
    public ResponseEntity<String> none() {
        return ResponseEntity.ok().body("no header here");
    }
    @GetMapping("/lvl2")
    public ResponseEntity<String> allowAll() {
        HttpHeaders headers = new HttpHeaders();
        headers.add("X-Frame-Options", "ALLOWALL");
        return ResponseEntity.ok().headers(headers).body("x");
    }
    @GetMapping("/lvl5")
    public ResponseEntity<String> csp() {
        HttpHeaders headers = new HttpHeaders();
        headers.add("Content-Security-Policy", "frame-ancestors 'none'");
        return ResponseEntity.ok().headers(headers).body("x");
    }
}
"""

GLOBAL_FILTER = """
package demo;
import javax.servlet.*;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

public class SecurityHeadersFilter extends OncePerRequestFilter {
    protected void doFilterInternal(ServletRequest req, HttpServletResponse res,
                                    FilterChain chain) throws Exception {
        res.setHeader("X-Frame-Options", "DENY");
        res.setHeader("Content-Security-Policy", "default-src 'self'");
        chain.doFilter(req, res);
    }
}
"""

PROSE = """
CLICKJACKING_HINT=This page sets no X-Frame-Options or Content-Security-Policy header.
MDN_LINK=https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options
"""


def _write(d, name, body):
    path = os.path.join(d, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(textwrap.dedent(body))


# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #
def test_spring_httpheaders_add_is_extracted():
    """The fact that did not exist. Not "present but unused" -- absent."""
    f = extract.extract_source("C.java", textwrap.dedent(CLICKJACK).encode())
    names = {h.name for h in f.response_headers}
    assert "x-frame-options" in names
    assert "content-security-policy" in names
    assert all(h.value_origin == "literal" for h in f.response_headers)
    assert all(h.decidable for h in f.response_headers)


def test_header_writes_record_name_value_and_scope():
    f = extract.extract_source("C.java", textwrap.dedent(CLICKJACK).encode())
    xfo = next(h for h in f.response_headers if h.name == "x-frame-options")
    assert xfo.value == "ALLOWALL"
    assert xfo.scope == "route"
    assert xfo.loc.line > 0
    assert xfo.api


def test_a_filter_write_is_global_scope():
    """The distinction the absence findings depend on.

    Route scope supports "no default"; global scope supports "present". Reporting
    the first as the second is how the original defect read.
    """
    f = extract.extract_source("F.java", textwrap.dedent(GLOBAL_FILTER).encode())
    assert f.response_headers
    assert all(h.scope == "global" for h in f.response_headers), \
        [(h.name, h.scope) for h in f.response_headers]


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #
def test_a_global_header_silences_the_absence_finding():
    with tempfile.TemporaryDirectory() as d:
        _write(d, "Clickjack.java", CLICKJACK)
        _write(d, "SecurityHeadersFilter.java", GLOBAL_FILTER)
        res = scan(d, prove_findings=False)
        absent = [f for f in res.findings if f.class_id in (20, 40)
                  and not f.suppressed and "No " in f.title]
        assert not absent, [f.title for f in absent]


def test_an_ineffective_value_is_reported_as_such_not_as_absence():
    """`X-Frame-Options: ALLOWALL` is a control someone believes they have.

    Saying "not found" about it is doubly wrong: the header IS found, and the
    real problem -- that its value permits framing from anywhere -- goes
    unreported. This is a true positive PRISM previously missed while making a
    false claim at the same class.
    """
    with tempfile.TemporaryDirectory() as d:
        _write(d, "Clickjack.java", CLICKJACK)
        res = scan(d, prove_findings=False)
        c20 = [f for f in res.findings if f.class_id == 20 and not f.suppressed]
        assert c20, "the ALLOWALL header must produce a finding"
        assert "ALLOWALL" in c20[0].title
        assert c20[0].evidence_tier == "structural-proof"


def test_route_scoped_csp_reports_no_default_rather_than_no_csp():
    with tempfile.TemporaryDirectory() as d:
        _write(d, "Clickjack.java", CLICKJACK)
        res = scan(d, prove_findings=False)
        c40 = [f for f in res.findings if f.class_id == 40 and not f.suppressed]
        assert c40
        assert "No default Content-Security-Policy" in c40[0].title
        assert "response(s) only" in c40[0].title


def test_prose_cannot_satisfy_a_control_presence_check():
    """The falsifier, run as a test.

    Adding a translation bundle that mentions both header names must not change
    any verdict. Before the fix, adding exactly this silenced both findings.
    """
    with tempfile.TemporaryDirectory() as d:
        _write(d, "Clickjack.java", CLICKJACK)
        before = scan(d, prove_findings=False)
        _write(d, "i18n/messages.properties", PROSE)
        after = scan(d, prove_findings=False)

        def hdr(res):
            return sorted(f.title for f in res.findings
                          if f.class_id in (20, 40) and not f.suppressed)
        assert hdr(before) == hdr(after), (hdr(before), hdr(after))
        assert hdr(before), "fixture must produce header findings or this is vacuous"


def test_absence_findings_state_their_scope():
    """"Not found" is not one claim. It must say which one it is."""
    with tempfile.TemporaryDirectory() as d:
        _write(d, "Plain.java", """
            package demo;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class Plain {
                @GetMapping("/x") public String x() { return "hi"; }
            }
        """)
        res = scan(d, prove_findings=False)
        absent = [f for f in res.findings if f.class_id in (20, 40)
                  and not f.suppressed]
        assert absent
        for f in absent:
            assert "Scope of this claim" in (f.detail or ""), f.detail
            assert "files analysed" in (f.detail or "")


def test_a_weak_csp_value_is_reported_from_the_extracted_value():
    with tempfile.TemporaryDirectory() as d:
        _write(d, "Weak.java", """
            package demo;
            import org.springframework.http.HttpHeaders;
            import org.springframework.web.filter.OncePerRequestFilter;
            import org.springframework.web.bind.annotation.*;
            @RestController
            public class Weak extends OncePerRequestFilter {
                @GetMapping("/x") public String x() {
                    HttpHeaders h = new HttpHeaders();
                    h.add("Content-Security-Policy", "default-src * 'unsafe-inline'");
                    return "x";
                }
            }
        """)
        res = scan(d, prove_findings=False)
        c40 = [f for f in res.findings if f.class_id == 40 and not f.suppressed]
        assert c40 and "Weak CSP" in c40[0].title, [f.title for f in c40]


def test_a_csp_none_directive_is_not_a_jwt_alg_none_finding():
    """A regression this change introduced, caught by measurement.

    Making response-header values into facts put `frame-ancestors 'none'` into
    the blob the JWT detector reads, whose `alg=none` rule had a bare
    `['"]none['"]` alternative. The result was "JWT: alg=none accepted" reported
    against a clickjacking controller containing no JWT at all -- a new false
    positive produced by a fix, which the corpus count surfaced as an
    unexplained +1.

    The string 'none' occurs constantly in CSS, CSP and configuration. Only
    forms that name the algorithm are evidence.
    """
    with tempfile.TemporaryDirectory() as d:
        _write(d, "Clickjack.java", CLICKJACK)
        res = scan(d, prove_findings=False)
        jwt = [f for f in res.findings if f.class_id == 29 and not f.suppressed]
        assert not jwt, [f.title for f in jwt]


def test_a_real_alg_none_acceptance_is_still_reported():
    """Matched control for the narrowing above."""
    with tempfile.TemporaryDirectory() as d:
        _write(d, "Validator.java", """
            package demo;
            import io.jsonwebtoken.Jwts;
            public class Validator {
                public boolean check(String token, String alg) {
                    if ("none".equalsIgnoreCase(alg)) { return true; }
                    return Jwts.parser().setAlgorithm("none").parse(token) != null;
                }
            }
        """)
        res = scan(d, prove_findings=False)
        jwt = [f for f in res.findings if f.class_id == 29 and not f.suppressed]
        assert any("alg=none" in f.title for f in jwt), [f.title for f in jwt]
