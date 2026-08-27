"""Regression corpus for parameterisation vs interpolation.

Guards the highest-cost failure mode found in this scanner: reading `%s` as a
bind placeholder when it is really a format verb, which made the most common
Python and Go SQL injection idiom look like its own mitigation.

Each case is a (file, line) -> verdict pair over the fixtures in tests/corpus.
"""
import os
import pytest

from prism.pipeline import pass0_map, pass1_refract, IRCache
from prism.graph import SPG

CORPUS = os.path.join(os.path.dirname(__file__), "corpus")

EXPECTED = {
    # Python DB-API: %s and :name are real binds when values travel separately
    ("s.py", 6): "SAFE",    ("s.py", 10): "VULN",
    ("s.py", 14): "VULN",   ("s.py", 18): "VULN",
    ("s.py", 22): "SAFE",
    # Java: PreparedStatement / varargs bind vs concat / String.format
    ("S.java", 6): "SAFE",  ("S.java", 10): "VULN",
    ("S.java", 14): "SAFE", ("S.java", 18): "VULN",
    # Go: $1 placeholder vs fmt.Sprintf
    ("g.go", 5): "SAFE",    ("g.go", 9): "VULN",
    # Node: ? + array vs template literal vs concat
    ("n.js", 4): "SAFE",    ("n.js", 7): "VULN", ("n.js", 10): "VULN",
}


@pytest.fixture(scope="module")
def verdicts():
    inv = pass0_map(CORPUS, None)
    facts = pass1_refract(CORPUS, inv, IRCache(None))
    spg = SPG(facts)
    out = {}
    for fl, _sym, _path, _guards in spg.exposed_flows():
        if fl.sink_kind in ("sql", "nosql"):
            out[(fl.loc.file, fl.loc.line)] = (
                "VULN" if not fl.neutralised() else "SAFE")
    return out


@pytest.mark.parametrize("key,want", sorted(EXPECTED.items()))
def test_parameterisation_verdict(verdicts, key, want):
    got = verdicts.get(key, "SAFE")   # no flow recorded == not flagged
    assert got == want, f"{key[0]}:{key[1]} expected {want}, got {got}"


def test_no_silent_regression_in_count(verdicts):
    """A drop in recorded SQL flows means extraction quietly stopped seeing sinks."""
    assert len(verdicts) >= len(EXPECTED) - 1


# --------------------------------------------------------------------------- #
# Taint propagation is TEXTUAL: a variable is tainted when a tainted name
# appears anywhere in its right-hand side. That is the right default -- unknown
# should propagate -- but it kept taint alive through values that cannot carry
# a payload. Measured before this: 7 of 8 probes produced a false positive,
# including `String.valueOf(u.equals("x"))`, which is "true" or "false".
# --------------------------------------------------------------------------- #
import os
import tempfile


def _cmd_injection_reported(stmt: str) -> bool:
    from prism import scan
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "C.java"), "w") as fh:
        fh.write(
            'import javax.servlet.http.*;\nimport java.io.*;\n'
            'class C extends HttpServlet {\n'
            '  public void doGet(HttpServletRequest req, HttpServletResponse res)'
            ' throws Exception {\n'
            '    String u = req.getParameter("u");\n'
            '    ' + stmt + '\n'
            '    Runtime.getRuntime().exec(v);\n  }\n}\n')
    r = scan(d, cache_path=None)
    return any("Command" in (getattr(f, "title", "") or "") for f in r.findings)


def test_a_predicate_result_cannot_carry_a_payload():
    """A boolean is "true" or "false" whatever the attacker sent."""
    for stmt in ('String v = String.valueOf(u.equals("x"));',
                 'String v = String.valueOf(u.isEmpty());',
                 'String v = String.valueOf(u.contains("a"));',
                 'String v = String.valueOf(u.startsWith("a"));'):
        assert not _cmd_injection_reported(stmt), stmt


def test_a_measurement_result_cannot_carry_a_payload():
    """A length, a position and a hash are numbers."""
    for stmt in ('String v = String.valueOf(u.length());',
                 'String v = String.valueOf(u.hashCode());',
                 'String v = String.valueOf(u.indexOf("a"));',
                 'String v = String.valueOf(u.compareTo("a"));'):
        assert not _cmd_injection_reported(stmt), stmt


def test_content_bearing_operations_still_propagate():
    """The conservative half. Dropping real taint is a missed vulnerability.

    Anything whose result could carry content stays tainted, even where it is
    arguably safe -- substring, trim, replace, format, decode.
    """
    for stmt in ('String v = u;',
                 'String v = u.substring(1);',
                 'String v = u.trim();',
                 'String v = u.replace("a","b");',
                 'String v = String.format("%s", u);',
                 'String v = java.net.URLDecoder.decode(u, "UTF-8");',
                 'String v = new String(u.getBytes());'):
        assert _cmd_injection_reported(stmt), stmt


def test_a_destroying_use_does_not_excuse_a_carrying_one():
    """It STRIPS the safe uses rather than testing for them.

    `u.isEmpty() ? "a" : u` mentions u twice; one use cannot carry a payload
    and the other plainly can.
    """
    assert _cmd_injection_reported('String v = u.isEmpty() ? "a" : u;')
    assert _cmd_injection_reported(
        'String v = u.substring(0) + String.valueOf(u.length());')
