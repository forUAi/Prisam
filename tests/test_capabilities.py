"""A framework tag is a claim about the project, and needs a project's word for it.

Three findings on OWASP VulnerableApp -- a Java Spring application containing no
AI code and not one occurrence of the string "django" -- read:

    No human-in-the-loop gate anywhere, with 33 high-impact agent actions
    Agent exposes high-impact tools without an approval gate: delete
    Agent operates with a single static credential

and three more were justified as "expected for agent/django/jwt". The recorded
provenance says why:

    agent   <- 'Tool('  matching `public String getTool()`
    django  <- 'path('  matching `ResponseCookie.from(...).path(COOKIE_PATH)`

`rules.ENTRYPOINTS` is `(pattern, entry_kind, framework)` and the third element
went straight into the inventory, so a rule answering "is this a request
handler?" also answered "what framework is this built on?". Narrowing the two
regexes would have left that mechanism intact.

These tests are organised around the mechanism: declarations establish, code
shapes corroborate, a missing language refuses outright, and rejections are
recorded. Each language gets a matched pair -- a real project and an impostor.
"""
from __future__ import annotations

import os
import tempfile
import textwrap

import pytest

from prism.capabilities import (CapabilityVerdict, adjudicate, gate,
                                is_agent_tool_declaration)
from prism.model import FrameworkEvidence
from prism.pipeline import scan


def ev(fw, mechanism, matched="m", file="a.java"):
    return FrameworkEvidence(framework=fw, file=file, mechanism=mechanism,
                             rule="r", matched=matched, line=1)


# --------------------------------------------------------------------------- #
# The mechanism
# --------------------------------------------------------------------------- #
def test_a_declaration_establishes_a_framework():
    v = adjudicate("spring", [ev("spring", "import", "org.springframework")], ["java"])
    assert v.accepted and v.mechanism == "import"


def test_a_code_shape_alone_does_not():
    """The whole defect in one assertion."""
    v = adjudicate("django", [ev("django", "entrypoint", "path(")], ["python"])
    assert not v.accepted
    assert "code shape" in v.reason


def test_a_code_shape_is_accepted_once_a_declaration_corroborates_it():
    v = adjudicate("django", [ev("django", "entrypoint", "path(")], ["python"],
                   corroborating_text="from django.urls import path")
    assert v.accepted and v.mechanism == "corroborated"


def test_a_missing_language_is_a_contradiction_not_a_weak_signal():
    """django in a tree with no Python cannot be a matter of degree."""
    v = adjudicate("django", [ev("django", "entrypoint", "path(")], ["java"])
    assert not v.accepted
    assert "contradiction" in v.reason
    # Even a "declaration" cannot rescue it: the language gate runs first.
    v2 = adjudicate("django", [ev("django", "import", "django")], ["java"])
    assert not v2.accepted


def test_high_stakes_capabilities_require_a_declaration_and_nothing_less():
    """agent/llm/mcp detectors assert the repository contains an agent.

    Being wrong there produces findings that read as nonsense to a user, so a
    corroborating shape is not enough -- only a declaration.
    """
    for fw in ("agent", "llm", "mcp"):
        v = adjudicate(fw, [ev(fw, "entrypoint", "Tool(")], ["java"])
        assert not v.accepted, fw
        assert "SDK, manifest or import" in v.reason


def test_high_stakes_capability_is_accepted_when_genuinely_declared():
    """Matched control: the gate must not be a blanket refusal."""
    v = adjudicate("agent", [ev("agent", "import", "crewai", "agent.py")],
                   ["python"])
    assert v.accepted


def test_rejections_are_reported_not_silently_dropped():
    accepted, verdicts = gate({"django": [ev("django", "entrypoint", "path(")],
                               "spring": [ev("spring", "import", "org.springframework")]},
                              ["java"])
    assert accepted == {"spring"}
    rejected = [v for v in verdicts if not v.accepted]
    assert [v.framework for v in rejected] == ["django"]
    assert rejected[0].reason


def test_an_uncharacterised_framework_needs_a_declaration_too():
    assert not adjudicate("madeupfw", [ev("madeupfw", "entrypoint")], ["java"]).accepted
    assert adjudicate("madeupfw", [ev("madeupfw", "import")], ["java"]).accepted


# --------------------------------------------------------------------------- #
# Agent tool declarations
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("blob", [
    "public String getTool() {", "if (input.getTool() == null)",
    "sanitizeToolName(result.getTool())", "void setTool(String t)",
    "private ToolBox newToolBox()",
])
def test_java_accessors_are_not_agent_tool_declarations(blob):
    assert not is_agent_tool_declaration(blob), blob


@pytest.mark.parametrize("blob", [
    "@tool\ndef search(q): ...", "@mcp.tool()", "StructuredTool.from_function(f)",
    "register_tool(my_tool)", "tools.add_tool(x)", "class X(BaseTool):",
    "tool_schema = {...}",
])
def test_real_tool_declarations_are_recognised(blob):
    assert is_agent_tool_declaration(blob), blob


# --------------------------------------------------------------------------- #
# End to end, one matched pair per language
# --------------------------------------------------------------------------- #
FIXTURES = {
    "java_impostor": ("Bench.java", """
        package demo;
        import org.springframework.web.bind.annotation.*;
        import org.springframework.http.ResponseCookie;

        @RestController
        public class Bench {
            private String tool;
            public String getTool() { return tool; }
            public void setTool(String t) { this.tool = t; }
            @PostMapping("/b")
            public String b(@RequestParam String q) {
                ResponseCookie.from("sid", q).path("/").build();
                return sanitizeToolName(getTool());
            }
            static String sanitizeToolName(String s) { return s; }
        }
    """, {"spring"}, {"agent", "django", "llm"}),

    "python_django": ("urls.py", """
        from django.urls import path, re_path
        from . import views

        urlpatterns = [
            path('admin/', views.admin),
            re_path(r'^x/$', views.x),
        ]
    """, {"django"}, {"agent"}),

    "python_agent": ("agent.py", """
        from langchain.agents import initialize_agent
        from langchain_core.tools import tool

        @tool
        def search(q: str) -> str:
            '''search the web'''
            return q
    """, {"agent"}, {"django"}),

    "node_express": ("server.js", """
        const express = require('express');
        const app = express();
        app.get('/x', (req, res) => res.send(req.query.q));
    """, {"express"}, {"agent", "django"}),

    "go_http": ("main.go", """
        package main
        import "net/http"
        func main() {
            http.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
                w.Write([]byte(r.URL.Query().Get("q")))
            })
        }
    """, {"go_http"}, {"agent", "django"}),
}


@pytest.mark.parametrize("case", sorted(FIXTURES))
def test_framework_detection_per_language(case):
    """Positive and negative in the same assertion, for each language.

    `java_impostor` is the regression: a Spring controller with getTool(),
    setTool(), sanitizeToolName() and a .path(...) builder call -- everything
    that used to produce `agent` and `django` -- and neither may appear.
    """
    name, body, expected, forbidden = FIXTURES[case]
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, name), "w") as fh:
            fh.write(textwrap.dedent(body))
        res = scan(d, prove_findings=False)
        got = set(res.frameworks)
        assert expected <= got, f"{case}: expected {expected}, got {sorted(got)}"
        leaked = forbidden & got
        assert not leaked, f"{case}: falsely detected {sorted(leaked)}"


def test_agent_detectors_are_silent_on_a_java_application():
    """The three frozen E5 rows, as a fixture.

    Classes 71, 78 and 84 are the ASI families. On a Java Spring application
    with no AI code they must produce nothing, whatever its method names are.
    """
    name, body, _, _ = FIXTURES["java_impostor"]
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, name), "w") as fh:
            fh.write(textwrap.dedent(body))
        with open(os.path.join(d, "Writer.java"), "w") as fh:
            fh.write(textwrap.dedent("""
                package demo;
                import java.nio.file.*;
                public class Writer {
                    void w(Path p) throws Exception {
                        Files.deleteIfExists(p);
                        Files.createDirectories(p);
                    }
                }
            """))
        res = scan(d, prove_findings=False)
        asi = [f for f in res.findings
               if f.class_id in (71, 75, 76, 77, 78, 81, 84) and not f.suppressed]
        assert not asi, [f"{f.class_id}: {f.title}" for f in asi]


# --------------------------------------------------------------------------- #
# A mention is not a declaration
# --------------------------------------------------------------------------- #
def test_a_word_in_a_licence_header_does_not_establish_a_framework():
    """Measured on webgoat before the fix:

        llm       <- 'transformers' inside jquery-ui-1.10.4.js:9147
        express   <- 'express'      inside an Apache licence: "EXPRESS OR IMPLIED"
        websocket <- 'websocket'    inside modernizr.min.js:2

    The framework scan ran over whole file text, so any substring anywhere
    counted. Declarations now come from the import list and dependency
    coordinates; a body match is `text`, which can only corroborate.
    """
    v = adjudicate("express", [ev("express", "text", "EXPRESS")],
                   ["java"], corroborating_text="org.springframework.boot")
    assert not v.accepted, v.reason


def test_a_real_import_of_the_same_word_does_establish_it():
    """Matched control."""
    v = adjudicate("express", [ev("express", "text", "express", "server.js")],
                   ["javascript"], corroborating_text="express\nhelmet")
    assert v.accepted


def test_vendored_and_test_files_do_not_establish_frameworks():
    """A minified third-party bundle says what its author used."""
    from prism import extract
    js = b"/* jQuery UI */ var transformers = {};\n"
    f = extract.extract_source("static/js/libs/jquery-ui.min.js", js)
    f.role = "generated"
    f.frameworks.clear(); f.framework_evidence.clear()
    extract._tag_frameworks(f, js.decode())
    assert "llm" not in f.frameworks


@pytest.mark.parametrize("name,body,expected", [
    ("main.go", 'package main\nimport (\n\t"net/http"\n)\n', "net/http"),
    ("server.js", "const express = require('express');\n", "express"),
    ("app.ts", 'import { C } from "@nestjs/common";\n', "@nestjs/common"),
    ("A.java", "package a;\nimport org.springframework.web.X;\n",
     "org.springframework.web.X"),
    ("m.py", "from django.urls import path\n", "django.urls"),
])
def test_imports_are_extracted_for_every_claimed_language(name, body, expected):
    """Go and JavaScript produced an EMPTY import list.

    The pattern was line-anchored and unquoted, which covers Java and Python and
    matches nothing in `import "net/http"` or `require('express')`. Harmless
    while imports were decorative; fatal once a framework can only be
    established by a declaration, because it made Go and Node incapable of
    declaring one from source at all.
    """
    from prism import extract
    f = extract.extract_source(name, body.encode())
    assert expected in f.imports, f"{name}: got {f.imports}"


def test_module_level_calls_do_not_crash_the_walker():
    """`_objects` was created per function, but module-level code goes through
    the same call handler. In Python and JavaScript, calls at module scope are
    the normal case -- `app = Flask(__name__)`, `urlpatterns = [path(...)]` --
    so the first one raised AttributeError and the ENTIRE file silently degraded
    to regex fallback: no call edges, no objects, no flows.
    """
    from prism import extract
    f = extract.extract_source(
        "urls.py",
        b"from django.urls import path\nurlpatterns = [path('a/', 1)]\n")
    assert f.extractor == "deterministic", f.notes
    assert "django" in f.frameworks


# --------------------------------------------------------------------------- #
# Model invocation needs a model
# --------------------------------------------------------------------------- #
def test_a_random_string_generator_is_not_a_model_invocation():
    """E5 row 19, as a fixture.

    `randomStringGenerator.generate(length)` -- Apache Commons Text
    RandomStringGenerator, imported and constructed three lines above -- was
    reported as "Model invocation without token cap, timeout, rate limit",
    because `\\.generate\\(` was an alternative in the prompt-sink rule. It is one
    of the most common method names in any language, and PRISM computes receiver
    types elsewhere for exactly this reason.
    """
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "Seeder.java"), "w") as fh:
            fh.write(textwrap.dedent("""
                package demo;
                import org.apache.commons.text.RandomStringGenerator;
                import java.security.SecureRandom;

                public class Seeder {
                    SecureRandom secureRandom = new SecureRandom();
                    RandomStringGenerator gen = new RandomStringGenerator.Builder()
                            .usingRandom(secureRandom::nextInt).withinRange(33, 126).build();

                    private String genPassword(int length) {
                        return gen.generate(length);
                    }
                    private Object create(Object o) { return o; }
                    private Object invoke(Object o) { return o; }
                }
            """))
        res = scan(d, prove_findings=False)
        llm = [f for f in res.findings
               if f.class_id in (66, 69, 71, 75, 77) and not f.suppressed]
        assert not llm, [f"{f.class_id}: {f.title}" for f in llm]


def test_a_genuine_model_invocation_is_still_reported():
    """Matched control: the gate must not have simply switched the family off."""
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "chat.py"), "w") as fh:
            fh.write(textwrap.dedent("""
                import openai

                def ask(prompt):
                    return openai.ChatCompletion.create(
                        model="gpt-4", messages=[{"role": "user", "content": prompt}])
            """))
        res = scan(d, prove_findings=False)
        assert "llm" in set(res.frameworks), sorted(res.frameworks)
        llm = [f for f in res.findings if f.class_id == 75 and not f.suppressed]
        assert llm, "a real model invocation with no token cap must still report"


def test_java_path_construction_is_still_a_filesystem_sink():
    """Matched control for the `open` anchoring.

    Anchoring `open` to remove the `openai.` shadowing initially used `\\bPath\\(`,
    which loses `destinationDir.toPath().resolve(...)` because `\\b` fails between
    `o` and `P`. That silently dropped a genuine path traversal in webgoat's
    path-traversal lesson. Java's path constructors are named explicitly now.
    """
    from prism import extract
    src = b'''
package demo;
import java.io.*;
import java.nio.file.*;
import org.springframework.web.multipart.MultipartFile;

public class Up {
    void save(File dir, MultipartFile mf) throws Exception {
        try (InputStream is = mf.getInputStream()) {
            Path dest = dir.toPath().resolve(mf.getOriginalFilename());
            Files.copy(is, dest);
        }
    }
}
'''
    f = extract.extract_source("Up.java", src)
    kinds = {s.kind for s in f.sinks}
    assert "fs_path" in kinds, sorted(kinds)


def test_a_string_containing_open_is_not_a_filesystem_sink():
    """The false positive the anchoring removes: `feedback("openredirect...")`."""
    from prism import extract
    src = b'''
package demo;
public class R {
    void check(String url) {
        failed(this).feedback("openredirect.failure").build();
    }
    Object failed(Object o) { return o; }
}
'''
    f = extract.extract_source("R.java", src)
    assert not [s for s in f.sinks if s.kind == "fs_path"], \
        [s.expr for s in f.sinks if s.kind == "fs_path"]
