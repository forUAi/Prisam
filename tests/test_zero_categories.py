"""Regression pins for the three categories that measured 0% at baseline.

Each was zero for a structural reason, not a missing rule, and each fix is a
reusable layer. These tests pin the layer, and each carries a matched negative
control so a fix that simply flags everything fails here.
"""
import io
import os
from types import SimpleNamespace

import pytest

from prism.extract import extract_source
from prism.model import CONFIGURED_TYPES
from prism import queries

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zero_fixtures")


def _facts(name: str, src: str):
    os.makedirs(FIX, exist_ok=True)
    p = os.path.join(FIX, name)
    io.open(p, "w").write(src)
    return extract_source(p, io.open(p, "rb").read())


# --------------------------------------------------------------------------- #
# Command injection -- receiver taint through a container into ProcessBuilder
# --------------------------------------------------------------------------- #
CMDI_VULN = """
public class V {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String param = request.getHeader("h");
    java.util.List<String> argList = new java.util.ArrayList<String>();
    argList.add("sh");
    argList.add("-c");
    argList.add("echo " + param);
    ProcessBuilder pb = new ProcessBuilder();
    pb.command(argList);
    Process p = pb.start();
  }
}
"""

CMDI_SAFE = """
public class S {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String param = request.getHeader("h");
    java.util.List<String> argList = new java.util.ArrayList<String>();
    argList.add("sh");
    argList.add("-c");
    argList.add("echo constant");
    ProcessBuilder pb = new ProcessBuilder();
    pb.command(argList);
    Process p = pb.start();
  }
}
"""


def test_cmdi_receiver_taint_reaches_processbuilder():
    f = _facts("CmdiVuln.java", CMDI_VULN)
    assert any(s.kind == "exec" for s in f.sinks), [s.kind for s in f.sinks]
    assert any(fl.sink_kind == "exec" for fl in f.flows), "no exec flow"


def test_cmdi_matched_safe_control_produces_no_flow():
    f = _facts("CmdiSafe.java", CMDI_SAFE)
    assert not [fl for fl in f.flows if fl.sink_kind == "exec"]


def test_string_literal_contents_do_not_create_sinks():
    """println("...java.lang.ProcessBuilder...") was extracted as an exec sink."""
    f = _facts("Lit.java", """
public class L {
  void f() { System.out.println("Problem executing java.lang.ProcessBuilder here"); }
}
""")
    execs = [s for s in f.sinks if s.kind == "exec"]
    assert not execs, f"literal text created an exec sink: {[s.expr for s in execs]}"


# --------------------------------------------------------------------------- #
# Secure cookie -- object configuration absence
# --------------------------------------------------------------------------- #
COOKIE_VULN = """
public class CV {
  void f(HttpServletResponse response) {
    javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("c", "v");
    cookie.setSecure(false);
    cookie.setHttpOnly(true);
    response.addCookie(cookie);
  }
}
"""

COOKIE_SAFE = """
public class CS {
  void f(HttpServletResponse response) {
    javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("c", "v");
    cookie.setSecure(true);
    cookie.setHttpOnly(true);
    response.addCookie(cookie);
  }
}
"""


def test_cookie_missing_secure_is_detected():
    f = _facts("CookieVuln.java", COOKIE_VULN)
    obs = [o for o in f.objects if o.type == "Cookie" and o.committed_by]
    assert obs, "no committed Cookie object tracked"
    missing = obs[0].missing(CONFIGURED_TYPES["Cookie"]["required"])
    assert any("setSecure" in m for m in missing), missing


def test_cookie_with_secure_true_is_not_flagged():
    f = _facts("CookieSafe.java", COOKIE_SAFE)
    obs = [o for o in f.objects if o.type == "Cookie" and o.committed_by]
    assert obs
    assert obs[0].missing(CONFIGURED_TYPES["Cookie"]["required"]) == []


def test_uncommitted_object_is_not_reported():
    """An object that never reaches a sink cannot expose anything."""
    f = _facts("CookieUncommitted.java", """
public class CU { void f() {
  javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("c", "v");
} }
""")
    obs = [o for o in f.objects if o.type == "Cookie"]
    assert obs and not obs[0].committed_by


def test_xml_object_configuration_is_xxe_not_ssrf():
    f = _facts("XmlFactory.java", """
import javax.xml.parsers.DocumentBuilderFactory;
public class XmlFactory {
  void parse() throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.newDocumentBuilder();
  }
}
""")
    ctx = queries.Ctx(None, SimpleNamespace(frameworks=set()), [f])
    findings = queries.q_object_config(ctx)
    assert findings, "committed XML factory without hardening was not tracked"
    assert {finding.class_id for finding in findings} == {5}


# --------------------------------------------------------------------------- #
# Trust boundary -- untrusted value into server-side session state
# --------------------------------------------------------------------------- #
def test_session_write_of_untrusted_value_creates_a_flow():
    f = _facts("TrustVuln.java", """
public class TV {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String param = request.getParameter("p");
    request.getSession().setAttribute(param, "10340");
  }
}
""")
    assert any(fl.sink_kind == "session_write" for fl in f.flows), \
        [fl.sink_kind for fl in f.flows]


def test_session_write_of_constant_is_not_a_flow():
    f = _facts("TrustSafe.java", """
public class TS {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    request.getSession().setAttribute("fixedKey", "10340");
  }
}
""")
    assert not [fl for fl in f.flows if fl.sink_kind == "session_write"]


def test_cookie_attribute_write_is_not_a_session_write():
    """Classing cookie.setPath as session_write put every secure cookie case in
    the trust-boundary family (measured: securecookie FPR 0% -> 100%)."""
    f = _facts("CookiePath.java", """
public class CP {
  void f(HttpServletRequest request, HttpServletResponse response) {
    javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("c", "v");
    cookie.setPath(request.getRequestURI());
    response.addCookie(cookie);
  }
}
""")
    assert not [fl for fl in f.flows if fl.sink_kind == "session_write"], \
        "cookie attribute write was classed as a session write"


# --------------------------------------------------------------------------- #
# Constant propagation / dead branches
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("body,expect_flow", [
    # always-true condition: the tainted else-branch never runs
    ('int num = 86; String bar; if ((7*42) - num > 200) bar = "K"; else bar = param;', False),
    # ternary, same shape
    ('int num = 106; String bar = (7*18) + num > 200 ? "K" : param;', False),
    # undecidable condition: must stay live
    ('String bar; if (request.getParameter("x") != null) bar = "K"; else bar = param;', True),
])
def test_branch_feasibility(body, expect_flow):
    f = _facts("Branch.java", """
public class B {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String param = request.getParameter("p");
    %s
    Runtime.getRuntime().exec("echo " + bar);
  }
}
""" % body)
    has = bool([fl for fl in f.flows if fl.sink_kind == "exec"])
    assert has == expect_flow, f"flows={[fl.sink_kind for fl in f.flows]}"


def test_null_guard_is_not_a_sanitizer():
    """`if (param == null) param = "";` is conditional and must not kill taint."""
    f = _facts("NullGuard.java", """
public class NG {
  public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String param = request.getParameter("p");
    if (param == null) param = "";
    Runtime.getRuntime().exec("echo " + param);
  }
}
""")
    assert [fl for fl in f.flows if fl.sink_kind == "exec"], "null-guard killed real taint"
