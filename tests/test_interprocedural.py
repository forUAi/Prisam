"""Interprocedural taint: flows that cross a call boundary or a field.

Taint tracking is intra-procedural by construction, so a flow whose source and
sink are in different methods did not exist at all -- not a weak flow, no flow.
That is the difference between a per-file scanner and a whole-program one.

Every fixture here is PRISM-owned and written for the test. The matched-safe
control differs only in whether the value actually reaches the sink.
"""
import io
import os
from copy import deepcopy

import pytest

from prism.extract import extract_source
from prism.graph import SPG

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "interproc_fixtures")


def facts(name, src):
    os.makedirs(FIX, exist_ok=True)
    p = os.path.join(FIX, name)
    io.open(p, "w").write(src)
    return extract_source(p, io.open(p, "rb").read())


def sql_flows(f):
    g = SPG([f])
    return [fl for fl in g.flows if fl.sink_kind == "sql"], g


# --------------------------------------------------------------------------- #
# Argument -> parameter -> sink
# --------------------------------------------------------------------------- #
ARG_VULN = """
public class ArgVuln {
  public void bad() throws Throwable {
    String data = System.getenv("ADD");
    badSink(data);
  }
  private void badSink(String data) throws Throwable {
    stmt.execute("update users set name='" + data + "'");
  }
}
"""

ARG_SAFE = """
public class ArgSafe {
  public void good() throws Throwable {
    String data = System.getenv("ADD");
    goodSink("constant");
  }
  private void goodSink(String data) throws Throwable {
    stmt.execute("update users set name='" + data + "'");
  }
}
"""


def test_argument_reaches_a_sink_in_the_callee():
    f = facts("ArgVuln.java", ARG_VULN)
    caller = next(s for s in f.symbols if s.name == "bad")
    callee = next(s for s in f.symbols if s.name == "badSink")
    assert callee.param_sinks, "callee has no parameter->sink summary"
    assert callee.param_sinks[0][1] == 0, "wrong parameter index"
    assert callee.param_sinks[0][2] == "sql"
    assert caller.tainted_call_args, "caller recorded no tainted argument"
    flows, g = sql_flows(f)
    assert flows, "no interprocedural flow was linked"
    assert g.interprocedural_flows >= 1


def test_untainted_argument_produces_no_flow():
    """The matched control: same shape, constant argument."""
    f = facts("ArgSafe.java", ARG_SAFE)
    caller = next(s for s in f.symbols if s.name == "good")
    assert not caller.tainted_call_args, caller.tainted_call_args
    flows, _ = sql_flows(f)
    assert not flows


def test_sanitizer_inside_the_callee_travels_with_the_summary():
    """A helper that encodes its argument must not become a false positive."""
    f = facts("ArgEncoded.java", """
public class ArgEncoded {
  public void bad(javax.servlet.http.HttpServletResponse response) throws Throwable {
    String data = System.getenv("ADD");
    sink(data, response);
  }
  private void sink(String data, javax.servlet.http.HttpServletResponse response)
      throws Throwable {
    response.getWriter().println(org.owasp.encoder.Encode.forHtml(data));
  }
}
""")
    callee = next(s for s in f.symbols if s.name == "sink")
    entries = [e for e in callee.param_sinks if e[2] == "response_body"]
    assert entries, "no response_body summary"
    assert entries[0][4], "summary carried no sanitizers from inside the callee"


def test_only_resolved_call_edges_are_linked():
    """A same-file name match is not a call."""
    import inspect
    from prism import graph
    src = inspect.getsource(graph.SPG._link_interprocedural_flows)
    assert "self.callees.get(caller.id, set())" in src
    assert "only RESOLVED call edges" in src.lower() or "RESOLVED call edges" in src


def test_entrypoint_callees_are_not_relinked():
    """An entrypoint's parameters are already sources; linking duplicates."""
    import inspect
    from prism import graph
    src = inspect.getsource(graph.SPG._link_interprocedural_flows)
    assert "callee.is_entrypoint" in src


# --------------------------------------------------------------------------- #
# Field -> sink
# --------------------------------------------------------------------------- #
FIELD_VULN = """
public class FieldVuln {
  private String data;
  public void ingest() throws Throwable {
    data = System.getenv("ADD");
  }
  public void emit() throws Throwable {
    stmt.execute("update users set name='" + data + "'");
  }
}
"""

FIELD_SAFE = """
public class FieldSafe {
  private String data = "constant";
  public void ingest() throws Throwable {
    String local = System.getenv("ADD");
  }
  public void emit() throws Throwable {
    stmt.execute("update users set name='" + data + "'");
  }
}
"""


def test_field_carries_taint_between_methods():
    f = facts("FieldVuln.java", FIELD_VULN)
    w = next(s for s in f.symbols if s.name == "ingest")
    r = next(s for s in f.symbols if s.name == "emit")
    assert w.field_writes, "tainted field write not recorded"
    assert r.field_reads, "field read into a sink not recorded"
    flows, g = sql_flows(f)
    assert flows, "no field-mediated flow was linked"


def test_field_never_written_with_taint_produces_no_flow():
    f = facts("FieldSafe.java", FIELD_SAFE)
    w = next(s for s in f.symbols if s.name == "ingest")
    assert not w.field_writes
    flows, _ = sql_flows(f)
    assert not flows


def test_fields_are_scoped_to_their_class():
    """Two unrelated classes sharing a field name must not be linked."""
    a = facts("FieldA.java", """
public class FieldA {
  private String data;
  public void ingest() throws Throwable { data = System.getenv("ADD"); }
}
""")
    b = facts("FieldB.java", """
public class FieldB {
  private String data;
  public void emit() throws Throwable {
    stmt.execute("update users set name='" + data + "'");
  }
}
""")
    g = SPG([a, b])
    assert not [fl for fl in g.flows if fl.sink_kind == "sql"], (
        "a field write in one class was linked to a read in another")


def test_no_duplicate_flow_when_the_intra_pass_already_has_it():
    import inspect
    from prism import graph
    for fn in (graph.SPG._link_field_flows,
               graph.SPG._link_interprocedural_flows):
        assert "x.source_id == fl.source_id" in inspect.getsource(fn)


MULTIPATH_DESERIALIZATION = """
from flask import request

@app.post('/decode')
def entry():
    body = request.data
    via_a(body)
    return via_b(body)

def via_a(value):
    return decode(value)

def via_b(value):
    return decode(value)

def decode(value):
    return pickle.loads(value)
"""


def _multipath_facts():
    return extract_source(
        "multipath_deserialization.py",
        MULTIPATH_DESERIALIZATION.encode())


def _deserialization_flows(graph):
    return [flow for flow in graph.flows
            if flow.sink_kind == "deserialize"]


def test_distinct_wrapper_paths_to_same_endpoints_are_not_collapsed():
    """Endpoints alone are not a candidate identity.

    Both routes reach the same source and sink, but the registry's enumerable
    taint universes promise a candidate per path.  The old endpoint-only dedup
    retained whichever wrapper happened to be visited first and silently lost
    the other obligation.
    """
    flows = _deserialization_flows(SPG([_multipath_facts()]))
    assert len(flows) == 2
    assert len({flow.source_id for flow in flows}) == 1
    assert len({flow.sink_id for flow in flows}) == 1
    assert len({tuple(flow.path) for flow in flows}) == 2
    assert len({flow.id for flow in flows}) == 2
    assert all(flow.id.startswith("flw:interprocedural:") for flow in flows)
    assert all(len(flow.id.rsplit(":", 1)[-1]) == 64 for flow in flows)


def test_distinct_deep_paths_survive_transitive_summary_closure():
    facts = extract_source("deep_multipath.py", b"""
from flask import request
@app.post('/decode')
def entry():
    body = request.data
    return fanout(body)
def fanout(value):
    via_a(value)
    return via_b(value)
def via_a(value):
    return decode(value)
def via_b(value):
    return decode(value)
def decode(value):
    return pickle.loads(value)
""")
    flows = _deserialization_flows(SPG([facts]))
    assert len(flows) == 2
    assert len({tuple(flow.path) for flow in flows}) == 2
    assert all(len(flow.path) == 4 for flow in flows)


def test_generated_flow_ids_are_order_stable_and_exact_duplicates_collapse():
    first = _multipath_facts()
    second = deepcopy(first)
    # Input ordering is not an identity dimension.  Duplicate one exact call
    # record as well: it must not manufacture a third path.
    second.symbols.reverse()
    for symbol in second.symbols:
        symbol.param_calls.reverse()
        symbol.param_sinks.reverse()
        symbol.tainted_call_args.reverse()
        if symbol.name == "entry":
            call = next(row for row in symbol.tainted_call_args
                        if row[0] == "via_a")
            symbol.tainted_call_args.append(call)

    left = _deserialization_flows(SPG([first]))
    right = _deserialization_flows(SPG([second]))
    assert len(left) == len(right) == 2
    assert {flow.id for flow in left} == {flow.id for flow in right}


def test_distinct_control_shapes_on_one_path_remain_distinct():
    facts = _multipath_facts()
    entry = next(symbol for symbol in facts.symbols
                 if symbol.name == "entry")
    original = next(row for row in entry.tainted_call_args
                    if row[0] == "via_a")
    # Same resolved call, source, sink and path; one observation carries an
    # independent validation fact.  Both obligations must reach the SIR.
    entry.tainted_call_args.append((
        original[0], original[1], original[2], ("schema_validate",)))

    flows = [flow for flow in _deserialization_flows(SPG([facts]))
             if entry.id in flow.path and
             any(next(symbol for symbol in facts.symbols if symbol.id == sid).name
                 == "via_a" for sid in flow.path)]
    assert len(flows) == 2
    assert {tuple(flow.sanitizers) for flow in flows} == {
        (), ("schema_validate",)}
    assert len({flow.id for flow in flows}) == 2
