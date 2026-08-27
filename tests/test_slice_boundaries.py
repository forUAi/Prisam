"""A slice ends where the CALLABLE ends, or it says it does not.

WHY THIS FILE EXISTS
--------------------
The slicer used to cut a fixed line window around an anchor, and the anchor was
deliberately placed PAST the signature -- the first statement of the enclosing
method -- so that a Java annotation block would not eat the budget. Measured on
the 40 exported Java slices in evidence/slices/slices.json:

    40 of 40 began mid-callable, on average 21.7 lines into their own
    declaration and up to 49; 25 of them opened on a `@RequestParam ...) {`
    parameter-list continuation line.
    15 of 40 were ALSO cut before their closing brace.
    the harness builder found the finding's own callable in 1 of 40.

No callable detector can recover a function from bytes that begin in the middle
of its parameter list, so the constraint was never the callable grammar. It was
the window.

Three properties are asserted here, and the third matters most:

  1. when the sink is inside a callable the slice carries that callable WHOLE --
     first byte of its declaration through its closing brace;
  2. it does so from the grammar, not from Java -- the same assertions run for
     Python, JavaScript, Go and Java, and for a nested function, a decorated
     function and a method;
  3. when there is no callable, or when the callable does not fit the budget,
     the slice SAYS SO. A boundary that quietly becomes something else is worse
     than no boundary, because a reader cannot tell it happened.
"""
from __future__ import annotations

import os
import sys
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from prism import evidence_slice as ES      # noqa: E402
from prism import slice_harness as SH       # noqa: E402


def _write(tmp_path, name, src):
    p = tmp_path / name
    p.write_text(textwrap.dedent(src).lstrip("\n"))
    return str(p)


# --------------------------------------------------------------------------- #
# 1. A sink inside a method: the whole method, signature through close
# --------------------------------------------------------------------------- #
#: (filename, source, line of the sink, expected callable name, the exact first
#: and last line the slice must carry). Four grammars, because a boundary rule
#: that only holds for Java is the fixture talking, not the rule.
_METHOD_CASES = [
    ("Handler.java", """
        package app;
        import java.sql.*;

        public class Handler {
            private final Conn conn = new Conn();

            @RequestMapping("/cars")
            public String getCar(
                    @RequestParam final String id) {
                return conn.query("select * from cars where id=" + id);
            }

            String other() { return "x"; }
        }
        """, 10, "getCar", '    @RequestMapping("/cars")', "    }"),

    ("h.py", """
        import os

        class Handler:
            @route("/x")
            def get_car(self, ident):
                return os.system("look " + ident)
        """, 6, "get_car", '    @route("/x")', '        return os.system("look " + ident)'),

    ("h.js", """
        const cp = require("child_process");

        class Handler {
          getCar(id) {
            return cp.execSync("look " + id);
          }
        }
        """, 5, "getCar", "  getCar(id) {", "  }"),

    ("h.go", """
        package main

        import "os/exec"

        type Server struct{ root string }

        func (s *Server) GetCar(id string) []byte {
            out, _ := exec.Command("sh", "-c", id).Output()
            return out
        }
        """, 8, "GetCar", "func (s *Server) GetCar(id string) []byte {", "}"),
]


@pytest.mark.parametrize("name,src,line,want,first,last", _METHOD_CASES,
                         ids=[c[0] for c in _METHOD_CASES])
def test_sink_inside_a_method_carries_the_whole_method(
        tmp_path, name, src, line, want, first, last):
    path = _write(tmp_path, name, src)
    e = ES.callable_excerpt(path, line, why="the reported location")

    assert e["boundary"] == "complete-callable"
    assert e["complete_callable"] is True
    assert e["callable"] == want
    lines = e["text"].splitlines()
    # The defect, stated as an assertion: the slice must not begin partway
    # through a signature, and must not stop before the callable closes.
    assert lines[0] == first, f"slice begins mid-declaration: {lines[0]!r}"
    assert lines[-1] == last, f"slice stops before the close: {lines[-1]!r}"


def _candidates_in(excerpt_text, lang):
    grammar, _ = SH._LANGS[lang]
    text = "\n".join(l for l in excerpt_text.splitlines()
                     if "[corpus label redacted]" not in l)
    tree = SH._parse(text, grammar)
    return {c.name for c in SH._candidates(tree.root_node, grammar,
                                           SH._units(tree.root_node, grammar))}


_LANG_OF_EXT = {"java": "java", "py": "python", "js": "javascript", "go": "go"}


@pytest.mark.parametrize("name,src,line,want,first,last",
                         [c for c in _METHOD_CASES if not c[0].endswith(".js")],
                         ids=[c[0] for c in _METHOD_CASES
                              if not c[0].endswith(".js")])
def test_the_named_callable_is_recoverable_from_the_slice_alone(
        tmp_path, name, src, line, want, first, last):
    """The whole point: the harness builder can find the finding's own callable.

    Before, on the 40 real slices, it could do this for 1. This asserts the
    property that made that 1 -- not the buildability, which depends on the
    callable's parameter types and is a different subsystem's constraint.

    JavaScript is excluded and asserted separately below, because the gap there
    is real and is not this file's to close.
    """
    path = _write(tmp_path, name, src)
    e = ES.callable_excerpt(path, line, why="w")
    got = _candidates_in(e["text"], _LANG_OF_EXT[name.rsplit(".", 1)[1]])
    assert want in got, f"{want} not among {sorted(got)}"


def test_KNOWN_GAP_a_bare_js_class_method_is_not_recoverable(tmp_path):
    """A whole JS method whose `class X {` line the slice does not carry.

    The slicer now emits the method complete -- signature through closing brace
    -- and the harness builder still finds nothing, because `_UNIT_KINDS` has no
    `method_definition` for JavaScript and `_candidates` only reaches methods
    through a `class_declaration`. Java has the equivalent shape ("method lifted
    from a class body"); JavaScript, TypeScript and Python's class methods do
    not, and adding one means deciding how to stand up a receiver the slice does
    not carry -- which is the harness builder's rule to make, not the slicer's.

    Recorded as an assertion rather than a comment so it fails the day someone
    closes it, instead of quietly staying true forever.
    """
    name, src, line, want = [c for c in _METHOD_CASES if c[0].endswith(".js")][0][:4]
    path = _write(tmp_path, name, src)
    e = ES.callable_excerpt(path, line, why="w")
    # The slicer's half of the contract still holds.
    assert e["boundary"] == "complete-callable" and e["callable"] == want
    # The harness builder's half does not.
    assert _candidates_in(e["text"], "javascript") == set(), \
        "the JS bare-method gap is closed -- update this test and the report"


# --------------------------------------------------------------------------- #
# 2. A sink inside a nested function
# --------------------------------------------------------------------------- #
_NESTED_PY = """
import os

def outer(request):
    prefix = request["p"]

    def inner(name):
        return os.system(prefix + name)

    return inner(request["n"])
"""


def test_sink_in_a_nested_function_takes_the_nested_function(tmp_path):
    path = _write(tmp_path, "n.py", _NESTED_PY)
    e = ES.callable_excerpt(path, 7, why="w")
    assert e["callable"] == "inner"
    assert e["boundary"] == "complete-callable"
    assert e["text"].splitlines()[0] == "    def inner(name):"
    assert e["text"].splitlines()[-1] == "        return os.system(prefix + name)"


def test_sink_in_the_outer_function_takes_the_outer_function(tmp_path):
    """The INNERMOST callable containing the line, not the first one found."""
    path = _write(tmp_path, "n.py", _NESTED_PY)
    e = ES.callable_excerpt(path, 9, why="w")
    assert e["callable"] == "outer"
    assert e["text"].splitlines()[0] == "def outer(request):"


def test_nested_javascript_callback_is_not_reported_as_a_bare_lambda(tmp_path):
    """An inline arrow with nothing named around it is widened to its statement.

    Emitting `x => exec(x)` on its own is technically a whole callable and
    practically a fragment: there is no name to call and no call site to read.
    """
    path = _write(tmp_path, "cb.js", """
        const cp = require("child_process");
        items.map(x => cp.execSync("look " + x));
        """)
    e = ES.callable_excerpt(path, 2, why="w")
    assert e["boundary"] == "complete-callable"
    assert e["text"].strip() == 'items.map(x => cp.execSync("look " + x));'


def test_a_named_function_expression_carries_its_binding(tmp_path):
    """`const f = function (...)` is not anonymous, and the name is one level up."""
    path = _write(tmp_path, "fe.js", """
        const cp = require("child_process");
        const extractTarball = function (name) {
          return cp.execSync("tar xf " + name);
        };
        """)
    e = ES.callable_excerpt(path, 3, why="w")
    assert e["callable"] == "extractTarball"
    assert e["text"].splitlines()[0].startswith("const extractTarball =")
    assert e["text"].splitlines()[-1] == "};"


# --------------------------------------------------------------------------- #
# 3. A sink at module scope: explicit, never invented
# --------------------------------------------------------------------------- #
_MODULE_SCOPE = [
    ("m.py", 'import os\nCONFIG = os.popen("cat /etc/app").read()\n', 2),
    ("m.js", 'const cp = require("child_process");\n'
             'const CONF = cp.execSync("cat /etc/app");\n', 2),
    ("m.go", 'package main\n\nimport "os/exec"\n\n'
             'var boot = exec.Command("sh", "-c", "init")\n', 5),
]


@pytest.mark.parametrize("name,src,line", _MODULE_SCOPE,
                         ids=[c[0] for c in _MODULE_SCOPE])
def test_module_scope_says_so_and_does_not_invent_a_callable(
        tmp_path, name, src, line):
    path = _write(tmp_path, name, src)

    assert ES.callable_span(path, line) is None, \
        "a module-scope line must not be attributed to a callable"

    e = ES.callable_excerpt(path, line, why="the reported location")
    assert e["boundary"] == "module-scope-window"
    assert e["complete_callable"] is False
    assert e["callable"] == ""
    # It has to be legible to a reader who only sees the prose, because that is
    # what reaches the model.
    assert "NO CALLABLE ENCLOSES THIS LINE" in e["why"]
    assert "module scope" in e["why"]


def test_module_scope_is_not_silently_dressed_up_as_a_complete_callable(tmp_path):
    """The failure mode this project cares most about, asserted directly.

    A window is allowed. A window that presents itself as a callable is not.
    """
    path = _write(tmp_path, "m.py",
                  'import os\nCONFIG = os.popen("cat /etc/app").read()\n')
    e = ES.callable_excerpt(path, 2, why="w")
    assert "complete callable" not in e["why"]
    assert e["boundary"] != "complete-callable"


class _Finding:
    """A finding, carrying only the fields the slice builder reads."""

    class _Loc:
        def __init__(self, file, line):
            self.file, self.line, self.func = file, line, ""

    def __init__(self, file, line, func=""):
        self.id, self.class_id, self.suppressed = "c1", 3, False
        self.class_name = "Command Injection"
        self.title = "Command Injection: env reaches exec sink"
        self.disposition, self.evidence_tier = "investigative", "static-inference"
        self.evidence_scope, self.proof = {}, {}
        self.loc = self._Loc(file, line)
        self.loc.func = func


def _scan(tmp_path, name, src):
    from prism import pipeline as P
    d = tmp_path / "repo"
    d.mkdir(exist_ok=True)
    (d / name).write_text(textwrap.dedent(src).lstrip("\n"))
    return P.scan(str(d), cache_path=None), str(d)


def test_build_states_module_scope_as_a_fact(tmp_path):
    """Through the real slice builder, on real scan facts.

    The finding is constructed rather than queried for because PRISM's current
    query set reports nothing at module scope -- which is exactly why the case
    has to be pinned here: the day a query does fire there, the slice must not
    quietly hand back a window dressed as a function.
    """
    res, root = _scan(tmp_path, "conf.py", """
        import os
        import subprocess

        def handler(req):
            return subprocess.check_output(req["c"], shell=True)

        CONFIG = subprocess.check_output(os.environ["F"], shell=True)
        """)
    s = ES.build(_Finding("conf.py", 7), res, root)

    vals = [f.value for f in s.facts if f.kind == "enclosing_callable"]
    assert vals, "the slice must state what encloses the sink, even when nothing does"
    assert "module scope" in str(vals[0])
    assert all(e["boundary"] != "complete-callable" for e in s.source_excerpts)
    assert "NO CALLABLE ENCLOSES THIS LINE" in s.source_excerpts[0]["why"]
    # And it must reach the reader, not just the JSON.
    assert "module scope" in s.prompt()


def test_a_parse_failure_is_never_reported_as_module_scope(tmp_path, monkeypatch):
    """Two different sentences, and PRISM must not swap one for the other.

    "no callable encloses this line" is a fact about the user's code. "PRISM
    could not look" is a fact about PRISM. A slicer that prints the second as
    the first has invented an answer -- the failure this whole module is built
    around -- so the parser failure is labelled differently, says so in prose,
    and raises a diagnostic.
    """
    from prism import diagnostics as D

    def _boom(_lang):
        raise RuntimeError("grammar unavailable")

    path = _write(tmp_path, "p.py", "import os\n\ndef f(x):\n    return os.system(x)\n")
    D.reset()
    monkeypatch.setattr(ES, "_get_parser", _boom)
    e = ES.callable_excerpt(path, 4, why="the reported location")

    assert e["boundary"] != "module-scope-window"
    assert e["boundary"].startswith("line-window")
    assert "parse-failed" in e["boundary"]
    assert "NOT a statement that the line sits outside a function" in e["why"]
    kinds = [d.kind for d in D.SINK.all()]
    assert "callable_boundary_parse_failed" in kinds, \
        f"the degradation must be diagnosable, got {kinds}"
    D.reset()


def test_an_unparseable_boundary_is_recorded_as_not_trustworthy(tmp_path, monkeypatch):
    """And it reaches the slice, not just the excerpt dict."""
    from prism import diagnostics as D
    res, root = _scan(tmp_path, "conf.py", """
        import os
        import subprocess

        def handler(req):
            return subprocess.check_output(req["c"], shell=True)
        """)

    def _boom(_lang):
        raise RuntimeError("grammar unavailable")

    monkeypatch.setattr(ES, "_get_parser", _boom)
    s = ES.build(_Finding("conf.py", 5), res, root)
    D.reset()
    assert any(u["fact"] == "enclosing_callable" for u in s.unresolved)
    assert not any(f.kind == "enclosing_callable" for f in s.facts), \
        "PRISM must not assert a callable it could not parse"


def test_build_names_the_enclosing_callable_when_there_is_one(tmp_path):
    """The matched positive: same file, a line inside the function."""
    res, root = _scan(tmp_path, "conf.py", """
        import os
        import subprocess

        def handler(req):
            return subprocess.check_output(req["c"], shell=True)

        CONFIG = subprocess.check_output(os.environ["F"], shell=True)
        """)
    s = ES.build(_Finding("conf.py", 5), res, root)

    vals = [f.value for f in s.facts if f.kind == "enclosing_callable"]
    assert vals and "handler" in str(vals[0]) and "complete" in str(vals[0])
    e = s.source_excerpts[0]
    assert e["boundary"] == "complete-callable"
    assert e["text"].splitlines()[0] == "def handler(req):"


# --------------------------------------------------------------------------- #
# 4. A callable that does not fit the budget
# --------------------------------------------------------------------------- #
def _big_java(n_body_lines):
    body = "\n".join(f'        int v{i} = {i};' for i in range(n_body_lines))
    return ("package app;\n\npublic class Big {\n"
            "    public String handle(String id) {\n"
            f"{body}\n"
            '        int guard = id.length();\n'
            '        return run("look " + id);\n'
            "    }\n"
            "}\n")


def test_an_oversized_callable_is_elided_and_announces_it(tmp_path, monkeypatch):
    monkeypatch.setattr(ES, "MAX_CALLABLE_LINES", 40)
    path = _write(tmp_path, "Big.java", _big_java(200))
    sink = 200 + 5                      # the `return run(...)` line

    span = ES.callable_span(path, sink)
    assert span.lines > 40, "fixture is not actually over the cap"

    e = ES.callable_excerpt(path, sink, why="the reported location")
    assert e["boundary"] == "callable-elided"
    assert e["complete_callable"] is False
    assert e["callable"] == "handle"
    assert e["callable_lines"] == span.lines

    text = e["text"]
    # Announced IN THE BYTES, because the bytes are what the reader reads.
    assert "elided" in text
    assert "NOT the whole callable" in text
    # And the three things that must survive: the signature, the sink, the close.
    assert "public String handle(String id) {" in text
    assert 'return run("look " + id);' in text
    assert text.splitlines()[-1].strip() == "}"
    # Smaller than the callable it stands for -- an elision that elides nothing
    # is a cap that does not cap.
    assert len(text.splitlines()) < span.lines


def test_an_oversized_callable_is_recorded_as_not_trustworthy(tmp_path, monkeypatch):
    """`unresolved` is what stops a reader treating a partial body as a whole one."""
    monkeypatch.setattr(ES, "MAX_CALLABLE_LINES", 40)
    from prism import pipeline as P
    d = tmp_path / "repo"
    d.mkdir()
    body = "\n".join(f'    v{i} = {i}' for i in range(200))
    (d / "big.py").write_text(
        "import os\nimport flask\n\n"
        "app = flask.Flask(__name__)\n\n"
        '@app.route("/x")\n'
        "def handle():\n"
        '    ident = flask.request.args.get("id")\n'
        f"{body}\n"
        '    return os.system("look " + ident)\n')
    res = P.scan(str(d), cache_path=None)
    hits = [f for f in res.findings if f.loc.file.endswith("big.py")]
    if not hits:
        pytest.skip("no finding produced for this fixture")
    s = ES.build(hits[0], res, str(d))
    ex = s.source_excerpts[0]
    if ex["boundary"] != "callable-elided":
        pytest.skip(f"fixture did not exceed the cap: {ex['boundary']}")
    assert any(u["fact"] == "enclosing_callable" for u in s.unresolved), \
        "an elided callable must be recorded as present-but-not-whole"
    assert not s.sufficient, \
        "a slice missing part of its own callable cannot be sufficient"


def test_the_cap_does_not_fire_on_an_ordinary_callable(tmp_path):
    """A cap that fires routinely is a window with extra steps."""
    path = _write(tmp_path, "Small.java", _big_java(20))
    e = ES.callable_excerpt(path, 25, why="w")
    assert e["boundary"] == "complete-callable"
    assert "elided" not in e["text"]


def test_the_cap_is_configurable_and_defaults_generously():
    """The trade is the operator's to make, and the default is not a guess."""
    assert ES.MAX_CALLABLE_LINES >= 100
    assert ES.MAX_CALLABLE_CHARS >= 4000


# --------------------------------------------------------------------------- #
# 5. The neighbour a fragment used to expose
# --------------------------------------------------------------------------- #
def test_the_harness_refuses_to_drive_a_neighbouring_callable():
    """Measured on the real corpus, and the reason the old 1/40 was not a 1.

    The single slice that built before this change carried a fragment of
    `getVulnerablePayloadLevel2` and a whole `encodeBase64` helper that happened
    to fall inside the window. The builder drove the helper and filed the result
    as evidence about the finding. `_rank` documents that as the mistake it
    exists to prevent, but its guard only held when the named callable was
    present -- a fragment slice made it fall through.
    """
    s = ES.Slice(claim_id="c", claim="?", class_id=17, class_name="",
                 language="java",
                 location={"file": "A.java", "line": 1,
                           "func": "A.java:Cls.getVulnerablePayloadLevel2"})
    s.source_excerpts = [{
        "file": "A.java", "start_line": 1,
        "text": ('        String x = helper(id);\n'
                 '    }\n'
                 '    public static String encodeBase64(String rawText) {\n'
                 '        return java.util.Base64.getEncoder()'
                 '.encodeToString(rawText.getBytes());\n'
                 '    }\n'),
        "why": "fragment", "label_lines_redacted": 0}]
    b = SH.build(s, "command_injection", "java")
    assert not b.ok
    assert "getVulnerablePayloadLevel2" in b.reason
    assert "neighbour" in b.reason


def test_a_whole_callable_slice_still_reaches_the_driver():
    """The guard must not refuse the case it was written to allow."""
    s = ES.Slice(claim_id="c", claim="?", class_id=17, class_name="",
                 language="python", location={"file": "a.py", "line": 1,
                                              "func": "a.py:read_file"})
    s.source_excerpts = [{
        "file": "a.py", "start_line": 1,
        "text": ('import os\n'
                 'def read_file(name):\n'
                 '    return open(os.path.join("/app/served", name)).read()\n'),
        "why": "whole", "label_lines_redacted": 0}]
    b = SH.build(s, "path_traversal", "python")
    assert b.ok, b.reason
    assert b.entry == "read_file"
