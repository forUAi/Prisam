"""Harness generation for every supported stack.

Nothing here executes a repository. The only code executed is PRISM's OWN
generated harness against a PRISM-OWNED fixture, and only to prove the generated
recorders actually record. Syntax and compile checks run against generated
fixtures too -- never against a repository's build.

Status discipline: a harness is `generated` here and `contract_tested` once it
round-trips through the protocol against the fake executor. It is never
`integration-tested`, because CRUCIBLE has not run it.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

from prism import harness as H
from prism.executor import ExecutorClient
from prism.fake_crucible import FakeCrucible
from prism.protocol import ExecutionRequest, HarnessPackage

CASES = {
    "python": dict(module="target_mod", func="handler",
                   imports=["psycopg2", "requests"]),
    "javascript": dict(module="./target", func="handler",
                       imports=["pg", "axios", "child_process"]),
    "java": dict(target_class="com.acme.Ctl", func="doPost",
                 imports=["java.sql"], classpath=["servlet-api.jar"]),
    "go": dict(module="handlers", func="Handle",
               imports=["database/sql", "os/exec"]),
}


def _gen(lang):
    return H.generate("f1", lang, expected_captures=["sql_statement"],
                      **CASES[lang])


# --------------------------------------------------------------------------- #
# Never None; always structured
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("lang", sorted(CASES))
def test_generator_returns_a_package(lang):
    o = _gen(lang)
    assert o is not None
    assert o.status == "generated", o.reason
    assert o.package is not None and o.package.files
    assert o.package.digest()


@pytest.mark.parametrize("lang", ["ruby", "php", "cobol", ""])
def test_unsupported_language_is_explicit_never_none(lang):
    o = H.generate("f1", lang, func="x")
    assert o is not None
    assert o.status == "unsupported"
    assert "not evidence of safety" in o.reason
    assert o.is_safe_claim is False


def test_missing_target_symbol_is_unsupported_not_none():
    o = H.generate("f1", "python")
    assert o is not None and o.status == "unsupported"


def test_generator_failure_is_reported_not_raised(monkeypatch):
    monkeypatch.setattr(H, "_python_package",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    o = _gen("python")
    assert o.status == "failed" and "RuntimeError" in o.reason


def test_no_harness_status_asserts_safety():
    for lang in list(CASES) + ["ruby"]:
        assert H.generate("f1", lang, **CASES.get(lang, {"func": "x"})).is_safe_claim is False


# --------------------------------------------------------------------------- #
# Recorders come from the IR, not from a fixed list
# --------------------------------------------------------------------------- #
def test_recorders_are_derived_from_observed_calls():
    assert H.recorders_for("python", ["psycopg2"], []) == ["db"]
    assert "process" in H.recorders_for("python", ["subprocess"], [])
    assert H.recorders_for("python", ["textwrap"], []) == []
    assert "http" in H.recorders_for("javascript", ["axios"], [])
    assert "identity" in H.recorders_for("java", ["SecurityContextHolder"], [])


def test_every_declared_recorder_family_is_reachable():
    for family, per_lang in H.RECORDER_FAMILIES.items():
        hit = False
        for lang, needles in per_lang.items():
            l = {"node": "javascript"}.get(lang, lang)
            if needles and family in H.recorders_for(l, [needles[0]], []):
                hit = True
                break
        assert hit, f"recorder family {family} is unreachable from any import"


# --------------------------------------------------------------------------- #
# Syntax / compile checks -- generated fixtures only
# --------------------------------------------------------------------------- #
def test_generated_python_harness_compiles():
    o = _gen("python")
    for name, src in o.package.files.items():
        compile(src, name, "exec")          # SyntaxError fails the test


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_generated_node_harness_passes_node_check():
    o = _gen("javascript")
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "harness.js")
        open(p, "w").write(o.package.files["harness.js"])
        r = subprocess.run(["node", "--check", p], capture_output=True, text=True,
                           timeout=60)
        assert r.returncode == 0, r.stderr


@pytest.mark.skipif(not shutil.which("javac"), reason="javac not installed")
def test_generated_java_harness_compiles():
    """Compiles PRISM's OWN generated sources -- never a repository build."""
    o = _gen("java")
    with tempfile.TemporaryDirectory() as d:
        srcs = []
        for name, src in o.package.files.items():
            if not name.endswith(".java"):
                continue
            p = os.path.join(d, os.path.basename(name))
            open(p, "w").write(src)
            srcs.append(p)
        r = subprocess.run(["javac", "-d", os.path.join(d, "out")] + srcs,
                           capture_output=True, text=True, timeout=180)
        assert r.returncode == 0, r.stderr[:2000]


def test_go_plan_declares_instrumentation_not_monkey_patching():
    o = _gen("go")
    plan = json.loads(o.package.build_files["prism-harness-plan.json"])
    assert plan["kind"] == "go-instrumentation-plan"
    assert plan["build_tag"] == "prism_harness"
    assert "package_substitutions" in plan
    assert "no runtime monkey-patching" in plan["note"]
    assert "//go:build prism_harness" in o.package.files["prismharness/recorder.go"]


def test_java_plan_is_a_plan_not_a_build():
    o = _gen("java")
    plan = json.loads(o.package.build_files["prism-harness-plan.json"])
    assert plan["kind"] == "classpath-plan"
    assert "PRISM never invokes the repository build" in plan["note"]
    assert "src/META-INF/services/java.sql.Driver" in o.package.files, \
        "JDBC recorder must be registered through the SPI"


# --------------------------------------------------------------------------- #
# The generated Python recorder actually records (PRISM-owned fixture only)
# --------------------------------------------------------------------------- #
def test_python_recorder_captures_the_boundary():
    o = _gen("python")
    with tempfile.TemporaryDirectory() as d:
        for name, src in o.package.files.items():
            open(os.path.join(d, name), "w").write(src)
        # A PRISM-owned target, written here, not taken from any repository.
        open(os.path.join(d, "target_mod.py"), "w").write(
            "import psycopg2\n"
            "def handler(v):\n"
            "    conn = psycopg2.connect('dsn')\n"
            "    conn.cursor().execute(\"SELECT * FROM t WHERE n='\" + v + \"'\")\n")
        r = subprocess.run([sys.executable, "harness.py"], cwd=d,
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr[:1500]
        out = json.loads(r.stdout.strip().splitlines()[-1])
        blob = json.dumps(out)
        assert H.MARK_A in blob, "the marker never reached a recorded boundary"
        assert any("execute" in c["boundary"] for c in out["captured"]), out


# --------------------------------------------------------------------------- #
# Contract: the package round-trips through the protocol
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("lang", sorted(CASES))
def test_package_satisfies_the_executor_contract(lang):
    o = _gen(lang)
    req = ExecutionRequest(
        experiment_id=f"exp-{lang}", finding_id="f1", class_id=1,
        repo_digest="rd", workspace_digest="wd", language=o.package.language,
        harness=o.package, expected_captures=["sql_statement"], timeout_sec=5)
    req.validate()
    resp = ExecutorClient(transport=FakeCrucible("proven_vulnerable").transport).run(req)
    assert resp.outcome == "proven_vulnerable"
    assert resp.evidence_hashes


def test_contract_tested_is_the_ceiling_without_crucible():
    """A harness is never `integration-tested` while CRUCIBLE is unwired."""
    o = _gen("python")
    assert o.status == "generated"
    assert "never `integration-tested`" in o.reason
    assert "CRUCIBLE" in o.reason
