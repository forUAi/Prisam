"""PRISM test suite.

Every test below except the taxonomy invariants exists because the behaviour it
pins broke at least once during the build. Detectors are code, so they get
regression tests -- which is the argument for this architecture over a prompt
fleet, where none of this is testable.

    python -m pytest tests/ -q          (or: python tests/test_prism.py)
"""
from __future__ import annotations

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prism import extract, negative, prove, queries          # noqa: E402
from prism.graph import SPG                                   # noqa: E402
from prism.pipeline import IRCache, pass0_map, pass1_refract, scan  # noqa: E402
from prism.taxonomy import BY_ID, TAXONOMY                    # noqa: E402

DEMO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "demo_repo")


def _facts(name: str, code: str):
    return extract.extract_source(name, code.encode())


# --------------------------------------------------------------------------- #
# Taxonomy invariants
# --------------------------------------------------------------------------- #
def test_taxonomy_complete():
    assert len(TAXONOMY) == 86
    assert sorted(c.id for c in TAXONOMY) == list(range(1, 87))


def test_every_detector_is_registered():
    missing = [c.id for c in TAXONOMY if c.detector and c.detector not in queries.REGISTRY]
    assert not missing, f"classes reference unregistered detectors: {missing}"


def test_runtime_classes_have_no_detector():
    for c in TAXONOMY:
        if c.runtime:
            assert c.detector is None, f"class {c.id} is runtime-only but binds a detector"


# --------------------------------------------------------------------------- #
# Extraction across every supported stack
# --------------------------------------------------------------------------- #
def test_python_flask_extraction():
    f = _facts("app/api.py", '''
from flask import Flask, request
app = Flask(__name__)

@app.route("/u/<uid>")
def get_user(uid):
    q = "SELECT * FROM u WHERE id = " + uid
    return cursor.execute(q)
''')
    assert f.language == "python"
    assert any(s.is_entrypoint and s.entry_kind == "http" for s in f.symbols)
    assert any(s.kind == "sql" for s in f.sinks)
    assert f.flows, "expected a source->sink flow"


def test_java_symbol_name_is_method_not_return_type():
    """Java grammars put the return type before the name; a naive first-identifier
    scan labels every method after its return type and breaks every trace."""
    f = _facts("Ctrl.java", '''
@RestController
public class Ctrl {
    @GetMapping("/o/{id}")
    public Order getOrder(@PathVariable String id) {
        return jdbc.queryForObject("SELECT * FROM o WHERE id = " + id, Order.class);
    }
}''')
    names = {s.name for s in f.symbols}
    assert "getOrder" in names, names
    assert "Order" not in names


def test_vertx_lambda_handler_is_an_entrypoint():
    f = _facts("V.java", '''
public class V extends AbstractVerticle {
  public void start() {
    Router router = Router.router(vertx);
    router.post("/pay").handler(ctx -> {
      String amt = ctx.request().getParam("amount");
      pg.query("UPDATE b SET a = a - " + amt);
    });
  }
}''')
    assert "vertx" in f.frameworks
    assert any(s.kind == "sql" for s in f.sinks)


def test_go_handler_and_exec():
    f = _facts("h.go", '''
package main
func ping(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	out, _ := exec.Command("sh", "-c", "ping -c 1 "+host).Output()
	w.Write(out)
}''')
    assert any(s.kind == "exec" for s in f.sinks)
    assert any(s.kind == "http_param" for s in f.sources)


def test_kotlin_and_swift():
    k = _facts("A.kt", '''
class LoginActivity : Activity() {
    fun onCreate() {
        val prefs = getSharedPreferences("auth", MODE_WORLD_READABLE)
        val deep = getIntent().getStringExtra("target")
        wv.loadUrl(deep)
    }
}''')
    assert k.language == "kotlin"
    assert any(s.kind == "intent_extra" for s in k.sources)
    s = _facts("S.swift", '''
import Foundation
class Session {
    func save(token: String) { UserDefaults.standard.set(token, forKey: "t") }
}''')
    assert s.language == "swift"
    assert any(x.kind == "file_write" for x in s.sinks)


def test_javascript_express():
    f = _facts("a.js", '''
app.get('/p', (req, res) => {
  const name = req.query.name;
  res.send('<div>' + name + '</div>');
});''')
    assert any(s.kind == "response_body" for s in f.sinks)
    assert f.flows


def test_llm_api_key_pattern_classifies_the_whole_match():
    """An optional regex group must not replace an ``sk-*`` key with ``None``."""
    f = _facts("PaymentService.java", '''
class PaymentService {
    private static final String API_KEY = "sk-live-9f83bc21ad77e410bb92dd4471aa0e35";
}''')
    assert len(f.secrets) == 1
    secret = f.secrets[0]
    assert secret.kind == "llm_api_key"
    assert secret.loc.line == 3


# --------------------------------------------------------------------------- #
# Regression: traversal order and duplicate walks
# --------------------------------------------------------------------------- #
def test_traversal_is_document_order():
    """A stack popping from the end walks children backwards, so the sink is seen
    before the assignment that taints it and every flow vanishes."""
    f = _facts("t.py", '''
@app.route("/r")
def r():
    name = request.args.get("name")
    return subprocess.check_output("report --for " + name, shell=True)
''')
    assert f.flows, "assignment-then-use flow was lost -- traversal order regression"


def test_no_duplicate_sinks_from_module_level_pass():
    f = _facts("d.py", '''
@app.route("/x")
def x():
    return pickle.loads(request.data)
''')
    keys = [(s.kind, s.loc.line) for s in f.sinks]
    assert len(keys) == len(set(keys)), f"duplicate sinks: {keys}"


def test_string_definition_substitution_is_not_over_eager():
    """`row = cursor.execute("...")` must NOT be inlined into later uses of `row`;
    only genuine string-valued definitions may be substituted."""
    f = _facts("s.py", '''
@app.route("/a")
def a():
    row = cursor.execute("SELECT 1", ())
    return jsonify(row)
''')
    assert not any("cursor.execute" in s.expr and s.kind == "response_body"
                   for s in f.sinks)


# --------------------------------------------------------------------------- #
# Tier A oracles -- the core claim: no DB, no Redis, no network, no app running
# --------------------------------------------------------------------------- #
INJECTABLE = [
    ("java-concat", prove.prove_sql, 'jdbc(("SELECT * FROM o WHERE id = " + id, O.class))'),
    ("go-concat", prove.prove_sql, 'db.Query(("SELECT * FROM u WHERE id = " + id))'),
    ("py-percent", prove.prove_sql, 'cursor.execute(("UPDATE a SET b = %s" % (amt,)))'),
    ("py-fstring", prove.prove_sql, 'cursor.execute((f"SELECT * FROM t WHERE n = {name}"))'),
    ("node-concat", prove.prove_sql, 'db.query(("UPDATE s SET d = \'" + x + "\' WHERE u = " + y))'),
    ("xss", prove.prove_html, "res.send(('<div>Welcome ' + name + '</div>'))"),
    ("ssti", prove.prove_html, 'render_template_string(("<h1>" + name + "</h1>"))'),
    ("shell-trailing-arg", prove.prove_shell, 'exec.Command(("sh", "-c", "ping "+host))'),
    ("shell-python", prove.prove_shell, 'check_output(("report --for " + name, shell=True))'),
    ("path", prove.prove_path, 'open(("/srv/app/data/" + fn))'),
]
SAFE = [
    ("jdbc-placeholder", prove.prove_sql, 'jdbc.query(("SELECT * FROM i WHERE o = ?", id))'),
    ("pg-numbered", prove.prove_sql, 'db.Query(("SELECT * FROM u WHERE id = $1", id))'),
    ("py-qmark", prove.prove_sql, 'cursor.execute(("SELECT * FROM a WHERE id = ?", (i,)))'),
    ("named-param", prove.prove_sql, 'cursor.execute(("SELECT * FROM t WHERE n = :name", d))'),
    ("html-escaped", prove.prove_html, "res.send((escape(name)))"),
    ("argv-array", prove.prove_shell, 'subprocess.run((["report", "--for", name]))'),
]


def test_oracle_flags_injectable():
    bad = [n for n, fn, e in INJECTABLE if fn(e).verdict != "structurally_injectable"]
    assert not bad, f"oracle failed to prove injectable: {bad}"


def test_oracle_clears_safe():
    bad = [n for n, fn, e in SAFE if fn(e).verdict != "structurally_protected"]
    assert not bad, f"oracle failed to clear safe construct: {bad}"


def test_oracle_needs_no_third_party_services():
    """The whole Tier A design premise. If this ever needs a socket, it is broken."""
    import socket
    orig = socket.socket

    def deny(*a, **k):
        raise AssertionError("Tier A oracle attempted a network connection")

    socket.socket = deny
    try:
        for _, fn, e in INJECTABLE + SAFE:
            fn(e)
    finally:
        socket.socket = orig


def test_proof_carries_its_artifact():
    p = prove.prove_sql('db.Query(("SELECT * FROM u WHERE id = " + id))')
    assert prove.MARK_A in p.reconstructed
    assert p.oracle == "sql-ast"
    assert p.notes


# --------------------------------------------------------------------------- #
# Graph
# --------------------------------------------------------------------------- #
def test_edge_resolution_excludes_library_calls():
    """Counting calls into libraries as 'unresolved' makes every healthy repo look
    broken and hides the failure that matters: unbound INTERNAL dispatch."""
    inv = pass0_map(DEMO)
    facts = pass1_refract(DEMO, inv, IRCache(None))
    spg = SPG(facts)
    st = spg.stats()
    assert st["external_call_edges"] > 0
    assert st["edge_resolution_rate"] >= 0.9, st


def test_entrypoints_detected_across_stacks():
    inv = pass0_map(DEMO)
    facts = pass1_refract(DEMO, inv, IRCache(None))
    spg = SPG(facts)
    kinds = {s.entry_kind for s in spg.symbols.values() if s.is_entrypoint}
    assert "http" in kinds
    assert len(spg.entrypoints) >= 8


# --------------------------------------------------------------------------- #
# Pass 0 carrier logic -- N/A must come with evidence, never silence
# --------------------------------------------------------------------------- #
def test_carrier_absence_yields_evidence():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "only.py"), "w") as fh:
            fh.write("x = 1\n")
        res = scan(d, cache_path=None)
        na = [c for c in res.coverage if c.status == "not-applicable"]
        assert len(na) > 30, "an empty repo should mark most classes N/A"
        assert all(c.evidence for c in na), "every N/A must carry carrier evidence"


def test_always_classes_are_never_marked_na():
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "a.py"), "w") as fh:
            fh.write("x = 1\n")
        res = scan(d, cache_path=None)
        for c in res.coverage:
            if BY_ID[c.class_id].always:
                assert c.status != "not-applicable", f"class {c.class_id} is [always]"


# --------------------------------------------------------------------------- #
# Pass 3 negative space
# --------------------------------------------------------------------------- #
def test_convention_mining_finds_the_odd_one_out():
    res = scan(DEMO, cache_path=None)
    anomalies = [f for f in res.findings
                 if f.evidence_tier == "convention-anomaly" and not f.suppressed]
    assert anomalies, "peer-set deviation was not detected"
    assert any("invoice" in f.title for f in anomalies), [f.title for f in anomalies]
    assert any("%" in f.title for f in anomalies), "finding must state the conformity rate"


# --------------------------------------------------------------------------- #
# End-to-end
# --------------------------------------------------------------------------- #
def test_end_to_end_multi_stack():
    res = scan(DEMO, cache_path=None)
    hit = {f.class_id for f in res.findings if not f.suppressed}
    for cid in (1, 2, 4, 8, 10, 22, 38, 43, 59, 60, 64):
        assert cid in hit, f"expected a finding for class {cid} ({BY_ID[cid].name})"
    assert len(res.coverage) == 86
    assert res.stats["graph"]["entrypoints"] > 0


def test_findings_are_deduplicated_and_fingerprinted():
    res = scan(DEMO, cache_path=None)
    fps = [f.fingerprint for f in res.findings]
    assert len(fps) == len(set(fps)), "duplicate fingerprints leaked into the report"
    assert all(f.fingerprint for f in res.findings)


def test_fingerprint_is_stable_across_line_shifts():
    a = _facts("x.py", '\n@app.route("/a")\ndef a(uid):\n    cursor.execute("S " + uid)\n')
    b = _facts("x.py", '\n\n\n# padding\n@app.route("/a")\ndef a(uid):\n    cursor.execute("S " + uid)\n')
    ga, gb = SPG([a]), SPG([b])
    fa = queries.run_all(queries.Ctx(ga, pass0_map(DEMO), [a]), only={1})
    fb = queries.run_all(queries.Ctx(gb, pass0_map(DEMO), [b]), only={1})
    if fa and fb:
        assert fa[0].fingerprint == fb[0].fingerprint, "fingerprint moved with line numbers"


def test_cache_makes_rescan_free():
    with tempfile.TemporaryDirectory() as d:
        cp = os.path.join(d, "c.json")
        scan(DEMO, cache_path=cp)
        r2 = scan(DEMO, cache_path=cp)
        assert r2.stats["cache_hits"] > 0
        assert r2.stats["cache_misses"] == 0, "content-hash cache did not hold"


def test_demoted_findings_are_retained_with_a_reason():
    """Low priority DEMOTES; it no longer suppresses.

    This test used to require that some findings were suppressed by the
    priority threshold. That behaviour was the problem: deleting a finding for
    being uncertain is how a scanner quietly stops finding things. Uncertain
    findings now live in the investigative tier, which is the whole point of
    having tiers, so the invariant worth testing is that nothing disappears
    without a recorded reason.
    """
    res = scan(DEMO, cache_path=None)
    demoted = [f for f in res.findings
               if f.disposition == "investigative" and f.disposition_reasons]
    assert demoted, "expected some findings demoted with a reason"
    for f in demoted:
        assert all(r for r in f.disposition_reasons)
    sup = [f for f in res.findings if f.suppressed]
    assert all(f.suppression_reason for f in sup), "suppression must always be explained"


def test_reports_render():
    from prism import report
    res = scan(DEMO, cache_path=None)
    md = report.markdown(res)
    assert "Coverage certificate" in md and "Economics" in md
    sarif = report.to_sarif(res)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    cert = report.certificate(res)
    assert len(cert["classes"]) == 86 and cert["digest"]
    assert report.cbom(res)["bomFormat"] == "CycloneDX"


if __name__ == "__main__":
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    passed, failed = 0, []
    for n, f in fns:
        try:
            f()
            passed += 1
            print(f"  PASS  {n}")
        except Exception as e:
            failed.append((n, e))
            print(f"  FAIL  {n}: {type(e).__name__}: {e}")
    print(f"\n{passed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
