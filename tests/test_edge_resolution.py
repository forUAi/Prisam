"""Call-edge resolution and the graph-hole taxonomy.

The headline "78.5% edge resolution" was measured over a denominator that
excluded the hardest call sites, and a naive fix pushed it to a meaningless
100%. These tests pin the honest shape: every call site lands in exactly one
declared state, and the strict rate is measured over everything that could
plausibly be internal -- including what we failed to type.
"""
import io
import os

import pytest

from prism import scan
from prism.extract import extract_source, _param_type_and_name
from prism.graph import SPG, _class_in_call, _owning_class, _package_in_call

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "edge_fixtures")


def _facts(name, src):
    os.makedirs(FIX, exist_ok=True)
    p = os.path.join(FIX, name)
    io.open(p, "w").write(src)
    return extract_source(p, io.open(p, "rb").read())


@pytest.mark.parametrize("decl,expected", [
    ("HttpServletRequest request", ("HttpServletRequest", "request")),
    ("final String s", ("String", "s")),
    ("r *http.Request", ("Request", "r")),
    ("w http.ResponseWriter", ("ResponseWriter", "w")),
    ("request: Request", ("Request", "request")),
    ("self", ("", "")),
    ("int n", ("", "")),
])
def test_parameter_types_are_read_in_both_declaration_orders(decl, expected):
    """Java puts the type first, Go puts the name first."""
    assert _param_type_and_name(decl) == expected


def test_qualified_call_text_names_its_class():
    assert _class_in_call("org.owasp.helpers.Utils.getOSCommandString(x)") == "Utils"
    assert _class_in_call("scr.getTheValue(x)") == ""
    assert _package_in_call("org.owasp.helpers.Utils.f()") == "org.owasp.helpers"
    assert _owning_class("/a/B.java:B.method") == "B"


def test_receiver_type_disambiguates_same_named_methods():
    """Two classes define get(); the receiver's type decides which is called."""
    a = _facts("A.java", """
public class A { public String get() { return "a"; } }
""")
    b = _facts("B.java", """
public class B { public String get() { return "b"; } }
""")
    c = _facts("C.java", """
public class C {
  void f() {
    A a = new A();
    String v = a.get();
  }
}
""")
    g = SPG([a, b, c])
    caller = next(s for s in c.symbols if s.name == "f")
    targets = g.callees.get(caller.id, set())
    assert targets, "call to a.get() did not resolve at all"
    owners = {_owning_class(g.symbols[t].qualified) for t in targets}
    assert owners == {"A"}, f"resolved to {owners}, expected A"


def test_library_call_is_not_counted_as_an_internal_candidate():
    """cookie.getName() is a servlet API call, even if the repo defines getName."""
    lib = _facts("Uses.java", """
public class Uses {
  void f(javax.servlet.http.Cookie cookie) { String n = cookie.getName(); }
}
""")
    own = _facts("Mine.java", """
public class Mine { public String getName() { return "x"; } }
""")
    g = SPG([lib, own])
    assert g.edge_states.get("external", 0) >= 1
    assert g.edge_states.get("unresolved", 0) == 0, dict(g.edge_states)


def test_every_call_site_lands_in_exactly_one_declared_state():
    r = scan("fixtures/polyrepo", cache_path=None)
    g = r.stats["graph"]
    states = g["edge_states"]
    assert set(states) <= set(SPG.EDGE_STATES), set(states) - set(SPG.EDGE_STATES)
    assert sum(states.values()) == g["call_edges"], (
        f"{sum(states.values())} classified vs {g['call_edges']} call edges")


def test_strict_rate_counts_untyped_receivers_against_us():
    """A rate that reaches 100% by reclassifying hard call sites is worthless."""
    r = scan("fixtures/polyrepo", cache_path=None)
    g = r.stats["graph"]
    assert "edge_resolution_rate_strict" in g
    assert "untyped_receiver_edges" in g
    if g["untyped_receiver_edges"]:
        assert g["edge_resolution_rate_strict"] < 1.0, (
            "untyped receivers must reduce the strict rate")


def test_reflection_and_dynamic_dispatch_are_named_holes():
    f = _facts("Refl.java", """
public class R {
  void f() throws Exception {
    Class.forName("x").getMethod("y").invoke(null);
  }
}
""")
    g = SPG([f])
    assert g.edge_states.get("reflection", 0) >= 1, dict(g.edge_states)
