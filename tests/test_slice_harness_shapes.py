"""Every callable shape the harness builder claims to drive, and every one it
refuses.

WHY THIS FILE EXISTS
--------------------
HOLDOUT-4: six findings reached CRUCIBLE, three died with "no top-level function
in the slice". The builder recognised `def f(...)` and `function f(...)` at
column zero and nothing else, so a finding in `const extractTarball = function
(...)`, in a method, or in `func (s *Server) Handle(...)` could not be proved
even when it was real.

Two things have to be true of the fix, and only one of them is coverage:

  1. every shape it now claims must actually DIFFERENTIATE -- the vulnerable
     function reproduces, its fixed sibling does not. A harness that builds and
     then reports the same answer for both proves nothing and hides that it
     proves nothing.
  2. every shape it cannot drive faithfully must still REFUSE. `harness_build_
     failed` is PRISM failing to construct an experiment; the one outcome that
     must never appear is a clean bill of health for code that was mis-driven.

The pairs below are matched: vulnerable and fixed differ only in the containment
check, so a probe that cannot tell them apart is telling you about itself.
"""
import os

import pytest

from prism import crucible_transport as CT
from prism import evidence_slice as ES
from prism import slice_harness as SH

if os.environ.get("PRISM_CRUCIBLE_SRC"):
    os.environ.setdefault(
        "PRISM_HARNESS_STAGE",
        os.path.join(os.environ["PRISM_CRUCIBLE_SRC"], ".harness-stage"))


def _slice(src, language, func=""):
    s = ES.Slice(claim_id="c", claim="?", class_id=17, class_name="",
                 language=language,
                 location={"file": "a", "line": 1, "func": func})
    s.source_excerpts = [{"file": "a", "start_line": 1, "text": src,
                          "why": "region", "label_lines_redacted": 0}]
    return s


# --------------------------------------------------------------------------- #
# Matched pairs, one per callable shape. Same payload, same marker, same
# harness; the ONLY difference is whether the path is contained.
# --------------------------------------------------------------------------- #
_PY_SAFE_TAIL = ('    full = os.path.realpath(os.path.join({root}, name))\n'
                 '    if not full.startswith(os.path.realpath({root}) + os.sep):\n'
                 '        return "denied"\n'
                 '    return open(full).read()\n')

CASES = [
    # ------------------------------------------------------------ python
    ("python-module-level-def", "python", "read_file", "read_file",
     'def read_file(name):\n'
     '    return open(os.path.join("served", name)).read()\n',
     'def read_file(name):\n' + _PY_SAFE_TAIL.format(root='"served"')),

    ("python-method-on-a-class", "python", "read", "Store.read",
     'class Store:\n'
     '    def __init__(self):\n'
     '        self.root = "served"\n'
     '    def read(self, name):\n'
     '        return open(os.path.join(self.root, name)).read()\n',
     'class Store:\n'
     '    def __init__(self):\n'
     '        self.root = "served"\n'
     '    def read(self, name):\n'
     '        full = os.path.realpath(os.path.join(self.root, name))\n'
     '        if not full.startswith(os.path.realpath(self.root) + os.sep):\n'
     '            return "denied"\n'
     '        return open(full).read()\n'),

    ("python-staticmethod", "python", "fetch", "Store.fetch",
     'class Store:\n'
     '    @staticmethod\n'
     '    def fetch(name):\n'
     '        return open(os.path.join("served", name)).read()\n',
     'class Store:\n'
     '    @staticmethod\n'
     '    def fetch(name):\n'
     '        full = os.path.realpath(os.path.join("served", name))\n'
     '        if not full.startswith(os.path.realpath("served") + os.sep):\n'
     '            return "denied"\n'
     '        return open(full).read()\n'),

    ("python-decorated", "python", "read_file", "read_file",
     'def trace(fn):\n'
     '    def inner(*a, **k):\n'
     '        return fn(*a, **k)\n'
     '    return inner\n'
     '@trace\n'
     'def read_file(name):\n'
     '    return open(os.path.join("served", name)).read()\n',
     'def trace(fn):\n'
     '    def inner(*a, **k):\n'
     '        return fn(*a, **k)\n'
     '    return inner\n'
     '@trace\n'
     'def read_file(name):\n' + _PY_SAFE_TAIL.format(root='"served"')),

    ("python-async-def", "python", "read_file", "read_file",
     'async def read_file(name):\n'
     '    return open(os.path.join("served", name)).read()\n',
     'async def read_file(name):\n' + _PY_SAFE_TAIL.format(root='"served"')),

    # -------------------------------------------------------- javascript
    ("javascript-function-declaration", "javascript", "readFile", "readFile",
     "const fs=require('fs'), path=require('path');\n"
     "function readFile(name){ return fs.readFileSync(path.join('served', name),'utf8'); }\n",
     "const fs=require('fs'), path=require('path');\n"
     "function readFile(name){ const f=path.resolve('served', name);\n"
     "  if(!f.startsWith(fs.realpathSync('served')+path.sep)) return 'denied';\n"
     "  return fs.readFileSync(f,'utf8'); }\n"),

    # The shape HOLDOUT-4 actually died on.
    ("javascript-function-expression", "javascript", "extractTarball",
     "extractTarball",
     "const fs=require('fs'), path=require('path');\n"
     "const extractTarball = function (name) {\n"
     "  return fs.readFileSync(path.join('served', name),'utf8'); };\n",
     "const fs=require('fs'), path=require('path');\n"
     "const extractTarball = function (name) {\n"
     "  const f=path.resolve('served', name);\n"
     "  if(!f.startsWith(fs.realpathSync('served')+path.sep)) return 'denied';\n"
     "  return fs.readFileSync(f,'utf8'); };\n"),

    ("javascript-arrow-function", "javascript", "readFile", "readFile",
     "const fs=require('fs'), path=require('path');\n"
     "const readFile = (name) => fs.readFileSync(path.join('served', name),'utf8');\n",
     "const fs=require('fs'), path=require('path');\n"
     "const readFile = (name) => { const f=path.resolve('served', name);\n"
     "  if(!f.startsWith(fs.realpathSync('served')+path.sep)) return 'denied';\n"
     "  return fs.readFileSync(f,'utf8'); };\n"),

    ("javascript-class-method", "javascript", "read", "Store.read",
     "const fs=require('fs'), path=require('path');\n"
     "class Store { constructor(){ this.root='served'; }\n"
     "  read(name){ return fs.readFileSync(path.join(this.root, name),'utf8'); } }\n",
     "const fs=require('fs'), path=require('path');\n"
     "class Store { constructor(){ this.root='served'; }\n"
     "  read(name){ const f=path.resolve(this.root, name);\n"
     "    if(!f.startsWith(fs.realpathSync(this.root)+path.sep)) return 'denied';\n"
     "    return fs.readFileSync(f,'utf8'); } }\n"),

    ("javascript-object-literal-method", "javascript", "read", "read",
     "const fs=require('fs'), path=require('path');\n"
     "const store = { root: 'served',\n"
     "  read(name){ return fs.readFileSync(path.join(this.root, name),'utf8'); } };\n",
     "const fs=require('fs'), path=require('path');\n"
     "const store = { root: 'served',\n"
     "  read(name){ const f=path.resolve(this.root, name);\n"
     "    if(!f.startsWith(fs.realpathSync(this.root)+path.sep)) return 'denied';\n"
     "    return fs.readFileSync(f,'utf8'); } };\n"),

    ("javascript-async-arrow", "javascript", "readFile", "readFile",
     "const fs=require('fs'), path=require('path');\n"
     "const readFile = async (name) => fs.readFileSync(path.join('served', name),'utf8');\n",
     "const fs=require('fs'), path=require('path');\n"
     "const readFile = async (name) => { const f=path.resolve('served', name);\n"
     "  if(!f.startsWith(fs.realpathSync('served')+path.sep)) return 'denied';\n"
     "  return fs.readFileSync(f,'utf8'); };\n"),

    # ---------------------------------------------------------------- go
    ("go-package-level-func", "go", "Read", "Read",
     'package srv\n\nimport (\n\t"os"\n\t"path/filepath"\n)\n\n'
     'func Read(name string) ([]byte, error) {\n'
     '\treturn os.ReadFile(filepath.Join("served", name))\n}\n',
     'package srv\n\nimport (\n\t"os"\n\t"path/filepath"\n\t"strings"\n)\n\n'
     'func Read(name string) ([]byte, error) {\n'
     '\tf, err := filepath.EvalSymlinks(filepath.Join("served", name))\n'
     '\tif err != nil { return []byte("denied"), nil }\n'
     '\trr, _ := filepath.EvalSymlinks("served")\n'
     '\tif !strings.HasPrefix(f, rr+string(os.PathSeparator)) '
     '{ return []byte("denied"), nil }\n'
     '\treturn os.ReadFile(f)\n}\n'),

    ("go-method-with-a-receiver", "go", "Handle", "Server.Handle",
     'package srv\n\nimport (\n\t"os"\n\t"path/filepath"\n)\n\n'
     'type Server struct{}\n\n'
     'func (s *Server) Handle(name string) ([]byte, error) {\n'
     '\treturn os.ReadFile(filepath.Join("served", name))\n}\n',
     'package srv\n\nimport (\n\t"os"\n\t"path/filepath"\n\t"strings"\n)\n\n'
     'type Server struct{}\n\n'
     'func (s *Server) Handle(name string) ([]byte, error) {\n'
     '\tf, err := filepath.EvalSymlinks(filepath.Join("served", name))\n'
     '\tif err != nil { return []byte("denied"), nil }\n'
     '\trr, _ := filepath.EvalSymlinks("served")\n'
     '\tif !strings.HasPrefix(f, rr+string(os.PathSeparator)) '
     '{ return []byte("denied"), nil }\n'
     '\treturn os.ReadFile(f)\n}\n'),

    # -------------------------------------------------------------- java
    ("java-instance-method-with-a-field", "java", "read", "Store.read",
     'import java.nio.file.*;\n\n'
     'public class Store {\n'
     '  private String root = "served";\n'
         '  public String read(String name) throws Exception {\n'
     '    return new String(Files.readAllBytes(Paths.get(root, name)));\n'
     '  }\n}\n',
     'import java.nio.file.*;\n\n'
     'public class Store {\n'
     '  private String root = "served";\n'
         '  public String read(String name) throws Exception {\n'
     '    Path r = Paths.get(root).toRealPath();\n'
     '    Path f = r.resolve(name).normalize();\n'
     '    if (!f.startsWith(r)) return "denied";\n'
     '    return new String(Files.readAllBytes(f));\n'
     '  }\n}\n'),

    ("java-static-method", "java", "read", "Store.read",
     'import java.nio.file.*;\n\n'
     'public class Store {\n'
     '  public static String read(String name) throws Exception {\n'
     '    return new String(Files.readAllBytes(Paths.get("served", name)));\n'
     '  }\n}\n',
     'import java.nio.file.*;\n\n'
     'public class Store {\n'
     '  public static String read(String name) throws Exception {\n'
     '    Path r = Paths.get("served").toRealPath();\n'
     '    Path f = r.resolve(name).normalize();\n'
     '    if (!f.startsWith(r)) return "denied";\n'
     '    return new String(Files.readAllBytes(f));\n'
     '  }\n}\n'),

    # A slice that begins inside a class body -- no `class X {` line at all.
    ("java-method-from-a-class-body-excerpt", "java", "read", "read",
     '  public String read(String name) throws Exception {\n'
     '    return new String(java.nio.file.Files.readAllBytes('
     'java.nio.file.Paths.get("served", name)));\n'
     '  }\n',
     '  public String read(String name) throws Exception {\n'
     '    java.nio.file.Path r = java.nio.file.Paths.get("served").toRealPath();\n'
     '    java.nio.file.Path f = r.resolve(name).normalize();\n'
     '    if (!f.startsWith(r)) return "denied";\n'
     '    return new String(java.nio.file.Files.readAllBytes(f));\n'
     '  }\n'),
]

IDS = [c[0] for c in CASES]


# --------------------------------------------------------------------------- #
# Build: the shape is recognised, and the entry point is the finding's own
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_every_supported_shape_builds_a_harness(case):
    name, lang, func, entry, vuln, fixed = case
    hv = SH.build(_slice(vuln, lang, func), "path_traversal", lang)
    hs = SH.build(_slice(fixed, lang, func), "path_traversal", lang)
    assert hv.ok, f"{name} (vulnerable) did not build: {hv.reason}"
    assert hs.ok, f"{name} (fixed) did not build: {hs.reason}"
    assert hv.entry == entry, (name, hv.entry)
    assert hv.marker and hv.files and hv.shape_kind


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_a_negative_control_exists_for_every_shape(case):
    """A shape PRISM can drive but whose fix it cannot is worse than useless.

    The retraction is the product. If the vulnerable side builds and the fixed
    side does not, there is no matched control, and the positive would stand
    unchallenged.
    """
    name, lang, func, _entry, vuln, fixed = case
    assert SH.build(_slice(vuln, lang, func), "path_traversal", lang).ok
    assert SH.build(_slice(fixed, lang, func), "path_traversal", lang).ok, name


def test_the_harness_drives_the_symbol_the_finding_is_located_in():
    """Not a neighbour that happens to be easier to call.

    The builder used to take the LAST bare `def` in the slice regardless of
    where the sink was. Driving the wrong function and filing the result under
    this finding is the canonical-probe error with extra steps.
    """
    src = ('def helper(name):\n'
           '    return "nothing here"\n'
           'class Store:\n'
           '    def read(self, name):\n'
           '        return open(os.path.join("served", name)).read()\n')
    h = SH.build(_slice(src, "python", "read"), "path_traversal", "python")
    assert h.ok, h.reason
    assert h.entry == "Store.read"


def test_a_located_symbol_that_cannot_be_driven_does_not_fall_back_to_a_neighbour():
    src = ('def helper(name):\n'
           '    return open(os.path.join("served", name)).read()\n'
           'class Store:\n'
           '    def __init__(self, root):\n'
           '        self.root = root\n'
           '    def read(self, name):\n'
           '        return open(os.path.join(self.root, name)).read()\n')
    h = SH.build(_slice(src, "python", "read"), "path_traversal", "python")
    assert h.ok is False
    assert "__init__ requires" in h.reason


# --------------------------------------------------------------------------- #
# Refusal: undriveable is "cannot build", never "safe"
# --------------------------------------------------------------------------- #
UNDRIVEABLE = [
    ("a framework helper the slice does not carry", "python", "handler",
     'def handler(req):\n'
     '    return render_template(sanitise(req.path))\n',
     "unresolved names"),
    ("a receiver that needs configuration", "python", "read",
     'class Store:\n'
     '    def __init__(self, root):\n'
     '        self.root = root\n'
     '    def read(self, name):\n'
     '        return open(os.path.join(self.root, name)).read()\n',
     "invented arguments"),
    ("receiver state the slice never sets", "python", "read",
     'class Store:\n'
     '    def read(self, name):\n'
     '        return open(os.path.join(self.root, name)).read()\n',
     "never sets"),
    ("a base class the slice does not carry", "python", "read",
     'class Store(BaseHandler):\n'
     '    def read(self, name):\n'
     '        return open(os.path.join("served", name)).read()\n',
     "inventing the base"),
    ("a decorator the slice does not carry", "python", "read_file",
     '@app.route("/f")\n'
     'def read_file(name):\n'
     '    return open(os.path.join("served", name)).read()\n',
     "would run different code"),
    ("a method whose class is not in the slice", "python", "read",
     '    def read(self, name):\n'
     '        return open(os.path.join("served", name)).read()\n',
     "no receiver"),
    ("a javascript helper the slice does not carry", "javascript", "readFile",
     "function readFile(name){ return render(sanitise(name)); }\n",
     "unresolved names"),
    ("a javascript constructor that needs arguments", "javascript", "read",
     "const fs=require('fs');\n"
     "class Store { constructor(root){ this.root=root; }\n"
     "  read(name){ return fs.readFileSync(this.root + name,'utf8'); } }\n",
     "invented arguments"),
    ("a go receiver field the zero value would empty", "go", "Handle",
     'package srv\n\nimport (\n\t"os"\n\t"path/filepath"\n)\n\n'
     'type Server struct{ root string }\n\n'
     'func (s *Server) Handle(name string) ([]byte, error) {\n'
     '\treturn os.ReadFile(filepath.Join(s.root, name))\n}\n',
     "zero value"),
    ("a go function needing values PRISM would invent", "go", "Read",
     'package srv\n\nimport ("os")\n\n'
     'func Read(name string, mode int) ([]byte, error) '
     '{ return os.ReadFile(name) }\n',
     "inventing values"),
    ("a java field nothing initialises", "java", "read",
     'public class Store {\n'
     '  private String root;\n'
     '  public String read(String name) throws Exception {\n'
     '    return new String(java.nio.file.Files.readAllBytes('
     'java.nio.file.Paths.get(root, name)));\n'
     '  }\n}\n',
     "never initialises"),
    ("a java constructor that needs arguments", "java", "read",
     'public class Store {\n'
     '  private String root;\n'
     '  public Store(String r) { this.root = r; }\n'
     '  public String read(String name) throws Exception {\n'
     '    return new String(java.nio.file.Files.readAllBytes('
     'java.nio.file.Paths.get(root, name)));\n'
     '  }\n}\n',
     "no-argument constructor"),
    ("a javascript base class the slice does not carry", "javascript", "read",
     "const fs=require('fs');\n"
     "class Store extends BaseHandler {\n"
     "  read(name){ return fs.readFileSync('served/' + name,'utf8'); } }\n",
     "inventing the base"),
    ("a java annotation the sandbox cannot compile", "java", "read",
     'import java.nio.file.*;\n\n'
     'public class Store {\n'
     '  private String root = "served";\n'
     '  @GetMapping("/f")\n'
     '  public String read(String name) throws Exception {\n'
     '    return new String(Files.readAllBytes(Paths.get(root, name)));\n'
     '  }\n}\n',
     "stripping them would delete"),
    ("typescript annotations node cannot parse", "typescript", "readFile",
     "const readFile = (name: string): string => require('fs')"
     ".readFileSync('served/' + name, 'utf8');\n",
     "does not parse"),
    ("an excerpt that is only a fragment", "python", "",
     '        return open(os.path.join("served", name)).read()\n',
     "fragment"),
    ("a language PRISM cannot lift", "ruby", "read",
     'def read(name)\n  File.read("served/" + name)\nend\n',
     "no harness builder"),
]


@pytest.mark.parametrize(
    "case", UNDRIVEABLE, ids=[c[0].replace(" ", "-") for c in UNDRIVEABLE])
def test_an_undriveable_slice_cannot_build_and_never_reports_safe(case):
    """The most dangerous failure this tool can have is a clean verdict.

    Every one of these could be made to "work" by inventing a receiver, a
    constructor argument or a missing helper. Each would then run a program the
    application does not contain, exit non-zero, and be recorded as
    `not_reproduced` -- a sentence about the code, produced by a harness that
    never ran the code.
    """
    name, lang, func, src, expect = case
    h = SH.build(_slice(src, lang, func), "path_traversal", lang)
    assert h.ok is False, f"{name} built a harness it cannot drive faithfully"
    assert expect in h.reason, (name, h.reason)
    # A build failure is about the harness. It carries no verdict at all.
    assert "safe" not in h.reason.lower()
    assert h.files is None and h.marker == ""


def test_the_builder_has_no_vocabulary_for_safety():
    h = SH.build(_slice("", "python"), "path_traversal", "python")
    assert h.ok is False
    for attr in ("reason", "entry", "language"):
        assert "safe" not in str(getattr(h, attr)).lower()


def test_java_static_and_instance_methods_are_told_apart():
    """`modifiers` is a plain child of a Java method_declaration, not a field.

    Read with child_by_field_name it comes back None, `static` is silently
    false, and every annotation check passes by seeing no annotations. The
    detection was wrong in a direction that produced no error message.
    """
    src = ('public class Store {\n'
           '  public static String read(String name) { return name; }\n}\n')
    h = SH.build(_slice(src, "java", "read"), "path_traversal", "java")
    assert h.ok, h.reason
    assert "Store.read(payload)" in h.files["Probe.java"], h.files["Probe.java"]
    assert "new Store()" not in h.files["Probe.java"]


# --------------------------------------------------------------------------- #
# A matched pair must not be able to share a cached build
# --------------------------------------------------------------------------- #
def test_two_harnesses_that_differ_cannot_share_a_manifest_identity(tmp_path):
    """Measured while testing the shapes above, and the worst kind of wrong.

    CRUCIBLE caches build snapshots keyed on the dependency manifest, so the
    transport gives each experiment a distinct module/artifact name. That tag
    used to be the last 12 alphanumerics of the experiment id -- and
    `...-v-go-package-level-func` and `...-s-go-package-level-func` agree in
    their last 12 alphanumerics. The SAFE Go and Java harnesses replayed the
    VULNERABLE one's cached build and were scored `proven_vulnerable` while
    their own source prints "denied": a false positive manufactured by a cache
    key, in a subsystem whose entire product is the retraction.
    """
    vuln = {"go.mod": "module probe\n\ngo 1.21\n",
            "probe.go": "package main\nfunc main() { println(\"vulnerable\") }\n"}
    safe = {"go.mod": "module probe\n\ngo 1.21\n",
            "probe.go": "package main\nfunc main() { println(\"denied\") }\n"}
    a, b = tmp_path / "a", tmp_path / "b"
    CT._write_harness(str(a), "go", vuln, "collide-v-gopackagelevelf")
    CT._write_harness(str(b), "go", safe, "collide-s-gopackagelevelf")
    ma = (a / "go.mod").read_text()
    mb = (b / "go.mod").read_text()
    assert ma != mb, ("two harnesses with different programs declared the same "
                      "module, so the second replays the first's build")

    # And a retry of the SAME experiment must still hit its own cache.
    c = tmp_path / "c"
    CT._write_harness(str(c), "go", vuln, "collide-v-gopackagelevelf")
    assert (c / "go.mod").read_text() == ma


def test_an_unknown_shape_refuses_before_looking_at_the_code():
    src = 'def read_file(name):\n    return open(name).read()\n'
    h = SH.build(_slice(src, "python", "read_file"), "xss", "python")
    assert h.ok is False
    assert "no payload defined" in h.reason


# --------------------------------------------------------------------------- #
# Execution: the shape actually differentiates, in the real sandbox
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="session")
def crucible():
    ok, why = CT.vm_available()
    if not ok:
        pytest.skip(f"CRUCIBLE VM not available: {why}")
    return True


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_each_shape_separates_a_vulnerable_function_from_its_fix(case, crucible):
    """The pair differs only in the containment check.

    `proven_vulnerable` on the left and `not_reproduced` on the right is the
    whole claim: this finding's own code was executed and the marker -- a value
    only a successful traversal produces -- appeared for the vulnerable
    revision and not for the fixed one.
    """
    name, lang, func, _entry, vuln, fixed = case
    hv = SH.build(_slice(vuln, lang, func), "path_traversal", lang)
    hs = SH.build(_slice(fixed, lang, func), "path_traversal", lang)
    assert hv.ok and hs.ok, (hv.reason, hs.reason)

    rv = CT.execute(hv.language, hv.files, hv.marker,
                    experiment_id=f"shape-{name}-vulnerable",
                    timeout_sec=300, budget=1)
    rs = CT.execute(hs.language, hs.files, hs.marker,
                    experiment_id=f"shape-{name}-safecontrol",
                    timeout_sec=300, budget=1)
    assert rv["outcome"] == "proven_vulnerable", (name, rv)
    assert rv["marker_observed"] is True, (name, rv)
    assert rs["outcome"] == "not_reproduced", (name, rs)
    assert rs["marker_observed"] is False, (name, rs)
