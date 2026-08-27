"""Argument roles, callback bodies, and the context a response lands in.

Three defects, one theme: PRISM was reading a call's TEXT rather than its
structure, so values that merely appear inside a call were treated as inputs to
it, and an oracle was applied to a body nothing parses that way.

  E5 row 11   jdbcTemplate.query(SQL, new Object[]{username}, (rs,n) -> ...)
              reported as "SQL Injection: db_read reaches sql sink". The row
              mapper's rs.getString() reads are OUTPUTS of the query; they sit
              lexically inside the sink call's argument list.

  E5 row 1    ResponseEntity.body(result) on an @RestController, adjudicated by
              the HTML oracle as "structurally_injectable, 6 of 6 breakout
              probes succeeded". Jackson serialises that body as JSON.

  entrypoints @VulnerableAppRequestMapping is a Spring composed annotation --
              declared with @RequestMapping on it -- and missed the literal
              match by eighteen characters. Every method it annotates was
              invisible, which on the diagnostic corpus is the whole annotated
              vulnerability surface.
"""
from __future__ import annotations

import os
import tempfile
import textwrap

import pytest

from prism import extract
from prism.extract import strip_callback_bodies
from prism.pipeline import scan


PARAMETERIZED = """
package demo;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class Safe {
    private static final String SQL = "SELECT id, name FROM users WHERE username=?";
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/u")
    public List<String> find(@RequestParam String username) {
        return jdbcTemplate.query(SQL, new Object[] {username},
                (rs, rowNum) -> rs.getString("name") + rs.getString("username"));
    }
}
"""

CONCATENATED = """
package demo;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class Vuln {
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/u")
    public Object find(@RequestParam String id) {
        return jdbcTemplate.query("select * from cars where id=" + id,
                (rs) -> rs.getString(1));
    }
}
"""


def _scan(body, name="X.java", extra=None):
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, name), "w") as fh:
            fh.write(textwrap.dedent(body))
        for n, b in (extra or {}).items():
            p = os.path.join(d, n)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as fh:
                fh.write(textwrap.dedent(b))
        return scan(d, prove_findings=True)


# --------------------------------------------------------------------------- #
def test_callback_bodies_are_stripped_from_argument_text():
    out = strip_callback_bodies(
        'SQL, new Object[] {username}, (rs, rowNum) -> new A(rs.getInt("id"))')
    assert "rs.getInt" not in out
    assert "new Object[] {username}" in out, out


def test_a_value_passed_before_the_callback_is_still_visible():
    """Conservative by construction: only the callback body goes."""
    out = strip_callback_bodies('taintedSql, x -> x.get()')
    assert "taintedSql" in out


def test_the_parameterised_form_produces_no_sql_injection():
    """E5 row 11, as a fixture."""
    res = _scan(PARAMETERIZED, "Safe.java")
    sqli = [f for f in res.findings if f.class_id == 1 and not f.suppressed]
    assert not sqli, [f"{f.title} :: {f.detail}" for f in sqli]


def test_the_concatenated_form_is_still_reported():
    """The matched control. Removing row 11 must not remove real injections --
    on the diagnostic corpus, four genuine SQL injections were being found only
    because a row mapper's reads were miscredited as the source, and a naive fix
    took all four with it."""
    res = _scan(CONCATENATED, "Vuln.java")
    sqli = [f for f in res.findings if f.class_id == 1 and not f.suppressed]
    assert sqli, "a concatenated query must still be reported"
    assert any("id" in (f.detail or "") for f in sqli), [f.detail for f in sqli]


def test_a_result_set_read_cannot_flow_into_its_own_query():
    """Temporal, not lexical: rows come OUT of a query.

    Stated as a rule rather than as text handling, so it holds however the
    callback is written -- row mapper, anonymous class, or method reference.
    """
    res = _scan(PARAMETERIZED, "Safe.java")
    for f in res.findings:
        if f.class_id == 1:
            assert "db_read" not in (f.detail or ""), f.detail


# --------------------------------------------------------------------------- #
def test_a_json_body_is_not_adjudicated_by_the_html_oracle():
    """E5 row 1. `unsupported`, not `protected`: the reflection is real, the
    CLASS is what is unestablished."""
    res = _scan("""
        package demo;
        import org.springframework.http.ResponseEntity;
        import org.springframework.web.bind.annotation.*;
        @RestController
        public class Api {
            @PostMapping("/b")
            public ResponseEntity<?> b(@RequestBody String in) {
                return ResponseEntity.ok(in);
            }
        }
    """, "Api.java")
    xss = [f for f in res.findings if f.class_id == 8 and not f.suppressed]
    for f in xss:
        assert f.disposition != "blocking", f"{f.title} reached blocking"
        proof = f.proof or {}
        assert proof.get("verdict") != "structurally_injectable", proof


def test_an_unknown_response_context_stays_investigative():
    """Unknown is neither html nor safe. Defaulting to html re-creates the false
    positive; defaulting to safe hides real ones."""
    res = _scan("""
        package demo;
        public class Plain {
            public void write(java.io.PrintWriter w, String q) { w.println(q); }
        }
    """, "Plain.java")
    for f in res.findings:
        if f.class_id == 8 and not f.suppressed:
            assert f.disposition in ("investigative", "coverage_gap")


# --------------------------------------------------------------------------- #
def test_a_composed_spring_annotation_is_an_entrypoint():
    """@GetMapping is itself composed from @RequestMapping; applications compose
    their own constantly. Matching only the literal names made every such method
    invisible."""
    res = _scan("""
        package demo;
        import demo.ann.MyMapping;
        public class Svc {
            @MyMapping("/x")
            public String handle(@org.springframework.web.bind.annotation.RequestParam String q) {
                return q;
            }
        }
    """, "Svc.java", extra={"ann/MyMapping.java": """
        package demo.ann;
        import java.lang.annotation.*;
        import org.springframework.web.bind.annotation.RequestMapping;
        @Retention(RetentionPolicy.RUNTIME)
        @Target(ElementType.METHOD)
        @RequestMapping
        public @interface MyMapping { String value(); }
    """})
    eps = [s for s in res.stats.get("graph", {}).items()]
    assert res.stats["graph"]["entrypoints"] >= 1, res.stats["graph"]


def test_an_ordinary_annotation_does_not_become_an_entrypoint():
    """Matched control: composition, not any custom annotation."""
    res = _scan("""
        package demo;
        import demo.ann.Audited;
        public class Svc {
            @Audited
            public String handle(String q) { return q; }
        }
    """, "Svc.java", extra={"ann/Audited.java": """
        package demo.ann;
        import java.lang.annotation.*;
        @Retention(RetentionPolicy.RUNTIME)
        @Target(ElementType.METHOD)
        public @interface Audited { }
    """})
    assert res.stats["graph"]["entrypoints"] == 0, res.stats["graph"]
