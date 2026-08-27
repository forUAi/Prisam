"""No failure in the scanning path may be invisible.

Enforced structurally by walking the AST rather than by review, because the
failure this prevents was measured: three `except Exception:` handlers around
optional imports took fixture recall from 100% to 40.5% while the scan still
exited 0. Nothing in the output said anything was wrong.

The rule: a handler in the scanning path must do something observable --
re-raise, return a structured verdict, or emit a Diagnostic. `pass` is not an
option, and neither is swallowing into a default.
"""
import ast
import io
import os

import pytest

from prism import diagnostics as D

PRISM_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "prism")

#: sandbox.py is the frozen, non-production developer utility (INCIDENT-0001).
#: It is excluded because it is not in the scanning path; the freeze tests
#: assert separately that nothing calls it.
EXCLUDED = {"sandbox.py"}


def _modules():
    for fn in sorted(os.listdir(PRISM_DIR)):
        if fn.endswith(".py") and fn not in EXCLUDED:
            yield fn, io.open(os.path.join(PRISM_DIR, fn), encoding="utf-8").read()


def _handlers():
    for fn, src in _modules():
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.ExceptHandler):
                yield fn, node


def test_no_except_pass_in_the_scanning_path():
    silent = [f"{fn}:{h.lineno}" for fn, h in _handlers()
              if len(h.body) == 1 and isinstance(h.body[0], ast.Pass)]
    assert not silent, (
        "`except: pass` swallows a failure with no diagnostic. Emit a "
        f"prism.diagnostics.Diagnostic instead. Sites: {silent}")


#: A handler may opt out only with an explicit, greppable justification:
#:     except Exception:  # prism: observable-via <where the failure shows up>
#: Requiring the reason in the source keeps the exemption auditable instead of
#: hiding it in a test allowlist.
OBSERVABLE_MARKER = "# prism: observable-via "


def _marked_observable(src_lines, h: ast.ExceptHandler) -> bool:
    line = src_lines[h.lineno - 1]
    return OBSERVABLE_MARKER in line and line.split(OBSERVABLE_MARKER)[1].strip()


def _is_observable(h: ast.ExceptHandler) -> bool:
    """Does this handler make the failure visible to someone?"""
    for n in ast.walk(h):
        if isinstance(n, ast.Raise):
            return True
        if isinstance(n, ast.Call):
            f = n.func
            name = getattr(f, "attr", None) or getattr(f, "id", None)
            if name in ("caught", "emit", "Diagnostic", "warn", "error",
                        "print", "append"):
                return True
            # a structured verdict is observable: it reaches the report
            if name in ("_inconclusive", "_unsupported", "Proof", "_refuse",
                        "mk", "_injectable"):
                return True
        if isinstance(n, ast.Return) and n.value is not None:
            # returning a structured object (not None/{}/"" ) is observable
            v = n.value
            if isinstance(v, ast.Call):
                return True
    return False


def test_every_broad_handler_is_observable():
    """A broad handler may exist, but its failure must reach a human."""
    blind = []
    for fn, src in _modules():
        lines = src.splitlines()
        for h in (n for n in ast.walk(ast.parse(src))
                  if isinstance(n, ast.ExceptHandler)):
            typ = ast.unparse(h.type) if h.type else "BARE"
            if typ not in ("Exception", "BaseException", "BARE"):
                continue
            if _is_observable(h) or _marked_observable(lines, h):
                continue
            blind.append(f"{fn}:{h.lineno} (except {typ})")
    assert not blind, (
        "broad handlers that swallow silently -- each must emit a Diagnostic, "
        f"re-raise, or return a structured verdict: {blind}")


# --------------------------------------------------------------------------- #
# The sink itself
# --------------------------------------------------------------------------- #
def test_sink_deduplicates_into_a_count():
    s = D.DiagnosticSink()
    for _ in range(5):
        s.caught("extract", "parse_failed", ValueError("x"), path="a.java")
    assert len(s.all()) == 1
    assert s.all()[0].count == 5


def test_sink_rejects_unknown_severity_and_impact():
    s = D.DiagnosticSink()
    with pytest.raises(ValueError):
        s.emit(D.Diagnostic("extract", "k", "m", severity="catastrophic"))
    with pytest.raises(ValueError):
        s.emit(D.Diagnostic("extract", "k", "m", impact="everything"))


def test_capability_loss_is_reported_from_the_real_flags(monkeypatch):
    """Re-importing would consult sys.modules and report a false capability."""
    import prism.extract as ex
    import prism.prove as pv
    monkeypatch.setattr(ex, "_TS", False)
    monkeypatch.setattr(pv, "_SQLGLOT", False)
    sink = D.DiagnosticSink()
    kinds = {d.kind for d in D.probe_capabilities(sink)}
    assert "parser_unavailable" in kinds
    assert "sql_oracle_unavailable" in kinds
    assert sink.degrades_coverage()
    assert "java" in sink.lost_capabilities()


def test_missing_dependency_is_an_error_not_a_warning(monkeypatch):
    """It halved recall; it must not be reported at warning level."""
    import prism.extract as ex
    monkeypatch.setattr(ex, "_TS", False)
    sink = D.DiagnosticSink()
    ds = [d for d in D.probe_capabilities(sink) if d.kind == "parser_unavailable"]
    assert ds and ds[0].severity == "error"
    assert ds[0].impact == "language_unavailable"
    assert ds[0].remediation


def test_scan_publishes_diagnostics(tmp_path):
    from prism import scan
    (tmp_path / "a.py").write_text("import os\nos.system('ls ' + x)\n")
    r = scan(str(tmp_path), cache_path=None)
    assert "diagnostics" in r.stats
    assert "analysis_degraded" in r.stats
    assert "lost_capabilities" in r.stats
    assert isinstance(r.stats["diagnostics"], list)


def test_advisory_feed_failure_is_not_silent(tmp_path, monkeypatch):
    """Falling back to the DEMO seed set used to look like real coverage."""
    bad = tmp_path / "advisories.json"
    bad.write_text("{ this is not json")
    monkeypatch.setenv("PRISM_ADVISORIES", str(bad))
    from prism import prove as pv
    D.reset()
    pv.load_advisories() if hasattr(pv, "load_advisories") else None
    # locate whichever loader reads the env var
    for name in dir(pv):
        fn = getattr(pv, name)
        if callable(fn) and name.startswith(("_advisor", "advisor", "load_advis")):
            try:
                fn()
            except TypeError:
                pass
    kinds = {d.kind for d in D.SINK.all()}
    assert "advisory_feed_unreadable" in kinds, (
        f"advisory feed failure was silent; got {kinds}")


def test_every_observable_marker_states_a_reason():
    """The exemption must say WHERE the failure becomes visible."""
    bad = []
    for fn, src in _modules():
        for i, line in enumerate(src.splitlines(), 1):
            if OBSERVABLE_MARKER in line:
                reason = line.split(OBSERVABLE_MARKER)[1].strip()
                if len(reason) < 12:
                    bad.append(f"{fn}:{i} -- reason too vague: {reason!r}")
    assert not bad, bad


# --------------------------------------------------------------------------- #
# Capability loss must widen the coverage certificate, not vanish from it.
# --------------------------------------------------------------------------- #
def test_missing_parser_now_refuses_to_scan_at_all(monkeypatch, tmp_path):
    """Stronger than the old behaviour: this is a REQUIRED capability.

    Previously the scan proceeded and downgraded some classes. That still
    produced a report indistinguishable from a complete one, so the refusal is
    the correct outcome and the downgrade is only reachable under an explicit
    override.
    """
    import prism.extract as ex
    from prism import scan
    from prism.preflight import InitializationError
    (tmp_path / "A.java").write_text(
        "class A { void f(String s){ stmt.execute(\"SELECT \" + s); } }\n")
    monkeypatch.setattr(ex, "_TS", False)
    monkeypatch.delenv("PRISM_ALLOW_DEGRADED", raising=False)
    with pytest.raises(InitializationError) as ei:
        scan(str(tmp_path), cache_path=None)
    assert "tree_sitter" in str(ei.value)


def test_override_produces_an_explicitly_incomplete_certificate(
        monkeypatch, tmp_path):
    """The override must not make the result look complete."""
    import prism.extract as ex
    from prism import scan
    (tmp_path / "A.java").write_text(
        "class A { void f(String s){ stmt.execute(\"SELECT \" + s); } }\n")
    monkeypatch.setattr(ex, "_TS", False)
    monkeypatch.setenv("PRISM_ALLOW_DEGRADED", "1")
    r = scan(str(tmp_path), cache_path=None)
    assert r.stats["initialization_incomplete"] is True
    assert r.stats["analysis_degraded"]
    assert all(c.status == "incomplete" for c in r.coverage), (
        "a class claimed a completed state after initialisation failed")


def test_graph_holes_widen_uncertainty():
    """78.5% edge resolution must not certify as fully analysed."""
    from prism.pipeline import EDGE_RESOLUTION_TARGET, INTERPROCEDURAL_CLASSES
    assert EDGE_RESOLUTION_TARGET == 0.95
    assert 1 in INTERPROCEDURAL_CLASSES and 2 in INTERPROCEDURAL_CLASSES


def test_runtime_classes_say_executor_unavailable():
    from prism import scan
    r = scan("fixtures/polyrepo", cache_path=None)
    rt = [c for c in r.coverage if c.status == "runtime-required"]
    assert rt
    for c in rt:
        assert any("executor_unavailable" in u for u in c.uncertainty), c
        assert "not a safety verdict" in c.reason


def test_certificate_carries_diagnostics():
    from prism import report, scan
    r = scan("fixtures/polyrepo", cache_path=None)
    cert = report.certificate(r)
    assert "diagnostics" in cert
    assert "analysis_degraded" in cert
    assert "lost_capabilities" in cert
