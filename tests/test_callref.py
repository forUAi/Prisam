"""Call-site identity.

The old implementation was `raw.split("(")[0].split(".")[-1]`, which returned an
empty method name for any receiver containing a parenthesis. That silently
removed 8,291 call sites across five corpora from the graph AND from the
denominator of the metric that was supposed to detect the problem.

The invariant these tests hold: a parse failure is visible as a parse failure.
It never becomes "external" and never becomes "resolved".
"""
import pytest

from prism import callref as C


@pytest.mark.parametrize("raw,method,kind,cls", [
    # the regression that started this
    ("(new AccountDao()).findByUser", "findByUser", "constructor", "AccountDao"),
    ("new CWE90_LDAP__51b().badSink", "badSink", "constructor", "CWE90_LDAP__51b"),
    # a constructor invocation IS a call, to the constructor
    ("new String", C.CTOR_METHOD, "constructor", "String"),
    ("new java.io.File", C.CTOR_METHOD, "constructor", "File"),
    ("new ProcessBuilder", C.CTOR_METHOD, "constructor", "ProcessBuilder"),
    # cast receivers name the static type
    ("((String) inputParam).getBytes", "getBytes", "cast", "String"),
    ("((HttpServletRequest) req).getParameter", "getParameter", "cast",
     "HttpServletRequest"),
    # ordinary shapes must not regress
    ("foo.bar", "bar", "identifier", ""),
    ("helper", "helper", "none", ""),
    ("this.render", "render", "this_super", ""),
    ("a.b.Utils.helper", "helper", "static_class", "Utils"),
    ("svc.get().name", "name", "chained_call", ""),
    ("arr[0].m", "m", "index", ""),
    ("obj::method", "method", "identifier", ""),
])
def test_call_identity(raw, method, kind, cls):
    r = C.parse(raw)
    assert r.parse_ok, r.parse_error
    assert r.method == method
    assert r.receiver_kind == kind
    assert r.named_class == cls


def test_qualified_names_wrapped_across_lines():
    """Real code wraps long qualified names; whitespace must not break parsing."""
    r = C.parse("org.owasp\n    .esapi\n    .encoder")
    assert r.parse_ok and r.method == "encoder"


def test_whitespace_collapse_preserves_keyword_boundaries():
    """Removing whitespace outright turns `new String` into `newString`."""
    assert C.parse("new  String").method == C.CTOR_METHOD
    assert C.parse("new\n  Foo().bar").method == "bar"


def test_parse_failure_is_reported_not_silently_empty():
    r = C.parse("")
    assert not r.parse_ok
    assert r.parse_error
    r2 = C.parse("...")
    assert not r2.parse_ok
    assert r2.parse_error


def test_no_shape_in_the_corpora_yields_an_empty_method_silently():
    """Every shape either parses or explains itself."""
    for raw in ["(new Foo()).bar", "new Foo", "((Cast) x).y", "a.b.c",
                "f().g", "x[0].y", "a::b", "plain"]:
        r = C.parse(raw)
        assert r.parse_ok or r.parse_error, raw


def test_constructor_is_distinguishable():
    assert C.parse("new Foo").is_constructor
    assert not C.parse("foo.bar").is_constructor


def test_method_name_helper_matches_parse():
    for raw in ["(new Foo()).bar", "new Foo", "a.b.c", "plain"]:
        assert C.method_name(raw) == C.parse(raw).method
        assert C.named_class(raw) == C.parse(raw).named_class


# --------------------------------------------------------------------------- #
# Adversarial: nesting, quotes, generics
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("raw,method", [
    ("map.get(\"a.b\").trim", "trim"),          # dot inside a string literal
    ("f(g(h())).tail", "tail"),                  # deep nesting
    ("List<Map<String,String>>.of", "of"),       # generics
    ("(a ? b : c).m", "m"),                      # ternary receiver
])
def test_dots_inside_nesting_are_not_split_points(raw, method):
    r = C.parse(raw)
    assert r.parse_ok, r.parse_error
    assert r.method == method
