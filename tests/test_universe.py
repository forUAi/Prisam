from copy import deepcopy

import pytest

from prism.identity import digest_value
from prism.extract import extract_source
from prism.graph import SPG
from prism.model import (
    ConfigFact,
    CryptoUse,
    Dependency,
    ExceptionHandler,
    Flow,
    Loc,
    ObjectUse,
    ResponseHeaderWrite,
    SecretCandidate,
    SecurityFacts,
    Sink,
    Source,
    StateUse,
    Symbol,
)
from prism.registry import CLASS_SPECS, CompletenessKind
from prism.universe import (
    CLASS_UNIVERSE_PLANS,
    DuplicateSIRIdentity,
    MemberResolution,
    PrimitiveFamily,
    UnsupportedClassUniverse,
    UniverseEnumerationError,
    enumerate_all_class_universes,
    enumerate_class_universe,
    enumerate_primitive_families,
)


def _facts():
    app = SecurityFacts(
        file="src/app.py", language="python", role="controller", sha256="a" * 64,
        symbols=[
            Symbol("ep-http", "handle", "src/app.py:handle", Loc(
                "src/app.py", 10), is_entrypoint=True, entry_kind="http",
                route="/items", http_method="POST"),
        ],
        sources=[
            Source("src-user", "http_param", "request.args['q']",
                   Loc("src/app.py", 11)),
            Source("src-model", "llm_output", "reply.text", Loc("src/app.py", 12)),
        ],
        sinks=[
            Sink("sink-sql", "sql", "execute", "execute(q)", Loc("src/app.py", 20)),
            Sink("sink-html-unknown", "response_body", "send", "send(value)",
                 Loc("src/app.py", 21), response_context="unknown"),
            Sink("sink-json", "response_body", "jsonify", "jsonify(value)",
                 Loc("src/app.py", 22), response_context="json",
                 context_basis="framework serializer"),
            Sink("sink-xml", "xml_parse", "parse", "parse(body)",
                 Loc("src/app.py", 23)),
            Sink("sink-code", "code_exec", "eval", "eval(reply)",
                 Loc("src/app.py", 24)),
        ],
        flows=[
            Flow("flow-sql", "src-user", "sink-sql", "sql",
                 loc=Loc("src/app.py", 20), path=["ep-http"]),
            Flow("flow-unknown-html", "src-user", "sink-html-unknown",
                 "response_body", loc=Loc("src/app.py", 21), path=["ep-http"]),
            Flow("flow-json", "src-user", "sink-json", "response_body",
                 loc=Loc("src/app.py", 22), path=["ep-http"]),
            Flow("flow-model-code", "src-model", "sink-code", "code_exec",
                 loc=Loc("src/app.py", 24), path=["ep-http"]),
            Flow("flow-missing-source", "source-not-in-sir", "sink-sql", "sql",
                 loc=Loc("src/app.py", 25), path=["ep-http"]),
        ],
        objects=[
            ObjectUse("xml-factory", "factory", "DocumentBuilderFactory",
                      Loc("src/app.py", 30), committed_by="newDocumentBuilder",
                      commit_loc=Loc("src/app.py", 33)),
            ObjectUse("cookie", "cookie", "Cookie", Loc("src/app.py", 35),
                      committed_by="addCookie", commit_loc=Loc("src/app.py", 36)),
        ],
        unresolved=["call target for helper()", "response media negotiation"],
    )
    config = SecurityFacts(
        file="config/security.yml", language="yaml", role="config", sha256="b" * 64,
        symbols=[
            Symbol("ep-dynamic", "job", "config/security.yml:job",
                   Loc("config/security.yml", 1), is_entrypoint=True),
        ],
        crypto=[
            CryptoUse("crypto-aes", "aes", mode="gcm", key_bits=256,
                      key_source="kms", randomness="secure",
                      pqc_risk="quantum_vulnerable", loc=Loc("src/app.py", 40)),
            CryptoUse("crypto-dynamic", "", key_source="unknown",
                      randomness="unknown", pqc_risk="unknown",
                      loc=Loc("src/app.py", 41)),
        ],
        deps=[
            Dependency("flask", "3.0.0", "pypi", "requirements.txt"),
            Dependency("internal-sdk", "", "pypi", "requirements.txt"),
        ],
        config=[
            ConfigFact("cfg-one", "config/security.yml", "cors.enabled", True, 4),
            ConfigFact("cfg-dynamic", "config/security.yml", "api.token",
                       "${API_TOKEN}", 5),
        ],
        exceptions=[
            ExceptionHandler("exc-open", Loc("src/app.py", 50), caught="Exception",
                             returns_on_error="true", fail_open=True),
            ExceptionHandler("exc-dynamic", Loc("src/app.py", 51), body_empty=True),
        ],
        state=[
            StateUse("state-one", Loc("src/app.py", 60), "static_mutable",
                     name="cache", synchronized=False),
        ],
        response_headers=[
            ResponseHeaderWrite("header-csp", "content-security-policy",
                                "default-src 'self'", api="setHeader",
                                loc=Loc("src/app.py", 70)),
            ResponseHeaderWrite("header-dynamic", "", value_origin="dynamic",
                                name_origin="dynamic", api="setHeader",
                                loc=Loc("src/app.py", 71)),
        ],
        secrets=[
            SecretCandidate("secret-one", "API_KEY", "sk-...", 4.7,
                            Loc("config/security.yml", 5), kind="llm_api_key"),
        ],
    )
    return [app, config]


def test_primitive_index_has_exact_counts_and_no_duplicate_keys():
    index = enumerate_primitive_families(_facts())
    assert {family: len(index.members(family)) for family in PrimitiveFamily} == {
        PrimitiveFamily.TAINT_PATH: 5,
        PrimitiveFamily.TAINT_SINK: 5,
        PrimitiveFamily.ENTRYPOINT: 2,
        PrimitiveFamily.OBJECT_LIFECYCLE: 2,
        PrimitiveFamily.CRYPTO_USE: 2,
        PrimitiveFamily.DEPENDENCY: 2,
        PrimitiveFamily.CONFIG: 2,
        PrimitiveFamily.EXCEPTION_STATE: 3,
        PrimitiveFamily.RESPONSE_HEADER: 2,
        PrimitiveFamily.SECRET: 1,
        PrimitiveFamily.UNRESOLVED: 2,
    }
    keys = [member.member_key for rows in index.families.values() for member in rows]
    assert index.member_count == 28
    assert len(keys) == len(set(keys))
    assert all(tuple(sorted(rows, key=lambda member: member.member_key)) == rows
               for rows in index.families.values())


def test_member_keys_evidence_and_sir_digest_are_order_independent():
    original = _facts()
    reordered = deepcopy(original)
    reordered.reverse()
    for fact in reordered:
        fact.symbols.reverse()
        fact.sources.reverse()
        fact.sinks.reverse()
        fact.flows.reverse()
        fact.crypto.reverse()
        fact.deps.reverse()
        fact.config.reverse()
        fact.exceptions.reverse()
        fact.state.reverse()
        fact.response_headers.reverse()
        fact.secrets.reverse()
        fact.objects.reverse()
        fact.unresolved.reverse()

    first = enumerate_primitive_families(original)
    second = enumerate_primitive_families(reordered)
    assert first.sir_digest == second.sir_digest
    for family in PrimitiveFamily:
        assert [member.member_key for member in first.members(family)] == [
            member.member_key for member in second.members(family)]
    for rows in first.families.values():
        for member in rows:
            assert member.evidence_digest == digest_value(member.evidence)
            assert member.member_key.startswith(member.family.value + ":")


def test_member_payload_refuses_post_enumeration_evidence_mutation():
    member = enumerate_primitive_families(_facts()).members(
        PrimitiveFamily.TAINT_PATH)[0]
    member.evidence["owner_file"] = "tampered.py"
    with pytest.raises(UniverseEnumerationError, match="evidence mutated"):
        member.ledger_payload()


def test_reused_primitive_index_refuses_member_removal_after_enumeration():
    facts = _facts()
    index = enumerate_primitive_families(facts)
    index.families[PrimitiveFamily.TAINT_PATH] = ()
    with pytest.raises(UniverseEnumerationError, match="contents mutated"):
        enumerate_class_universe(1, facts, index=index)


def test_dynamic_and_unresolved_facts_remain_explicit_members():
    index = enumerate_primitive_families(_facts())
    paths = {member.identity["flow_id"]: member
             for member in index.members(PrimitiveFamily.TAINT_PATH)}
    assert paths["flow-unknown-html"].resolution == MemberResolution.DYNAMIC
    assert "context is unknown" in paths["flow-unknown-html"].unresolved_reason
    assert paths["flow-missing-source"].resolution == MemberResolution.UNRESOLVED
    assert "source id is absent" in paths["flow-missing-source"].unresolved_reason

    dynamic_headers = [member for member in index.members(
        PrimitiveFamily.RESPONSE_HEADER)
        if member.resolution == MemberResolution.DYNAMIC]
    assert len(dynamic_headers) == 1
    assert dynamic_headers[0].unresolved_reason
    assert all(member.resolution == MemberResolution.UNRESOLVED
               for member in index.members(PrimitiveFamily.UNRESOLVED))


def test_class_plan_table_exactly_tracks_enumerable_registry_rows():
    expected = {class_id for class_id, spec in CLASS_SPECS.items()
                if spec.completeness_kind == CompletenessKind.ENUMERABLE}
    assert set(CLASS_UNIVERSE_PLANS) == expected
    assert expected == {1, 2, 3, 4, 5, 6, 7, 8, 13, 15, 17, 22, 36, 47,
                        57, 70, 79, 86}


def test_class_projections_have_exact_members_for_specialized_universes():
    facts = _facts()
    universes = enumerate_all_class_universes(facts)
    assert len(universes[1].members) == 2
    assert len(universes[5].members) == 2  # XML factory + standalone parse sink
    assert len(universes[8].members) == 1  # unknown context stays an XSS obligation
    assert len(universes[86].members) == 1  # established JSON path is reclassified
    assert len(universes[22].members) == 1
    assert len(universes[57].members) == 2  # StateUse is not an exception member
    assert len(universes[70].members) == 2  # model-derived path + unresolved source
    assert sum(member.resolution == MemberResolution.UNRESOLVED
               for member in universes[70].members) == 1
    assert len(universes[79].members) == 1
    assert not ({m.member_key for m in universes[8].members} &
                {m.member_key for m in universes[86].members})
    for universe in universes.values():
        assert len(universe.members) == len({m.member_key for m in universe.members})


def test_exhaustion_witness_is_finite_sir_only_and_keeps_uncertainty_visible():
    universe = enumerate_class_universe(8, _facts())
    definition = universe.definition_payload()
    assert universe.sir_exhausted is True
    assert universe.repository_completeness_claimed is False
    assert definition["claim_scope"] == "finite-supplied-security-ir"
    assert definition["repository_completeness_claimed"] is False
    assert definition["dynamic_member_count"] == 1
    assert definition["unresolved_member_count"] == 0
    assert definition["non_resolved_member_count"] == 1
    assert definition["unattributed_ir_uncertainty_count"] == 2
    assert len(universe.unresolved_ir) == 2
    assert len(universe.exhaustion_witness) == 64


def test_duplicate_sir_identity_fails_instead_of_silently_deduplicating():
    facts = _facts()
    duplicate = deepcopy(facts[0].sources[0])
    facts[1].sources.append(duplicate)
    with pytest.raises(DuplicateSIRIdentity, match="duplicate source id"):
        enumerate_primitive_families(facts)


def test_repeated_structured_config_keys_with_distinct_values_are_all_preserved():
    facts = _facts()
    facts[1].config.extend([
        ConfigFact("xml-id-collision", "pom.xml", "artifactId", "one", 0),
        ConfigFact("xml-id-collision", "pom.xml", "artifactId", "two", 0),
        ConfigFact("xml-id-collision", "pom.xml", "artifactId", "two", 0),
    ])
    members = enumerate_primitive_families(facts).members(PrimitiveFamily.CONFIG)
    matching = [member for member in members
                if member.identity["config_id"] == "xml-id-collision"]
    assert len(matching) == 3
    assert len({member.member_key for member in matching}) == 3
    assert sorted(member.identity["occurrence"] for member in matching
                  if member.identity["value_digest"] == digest_value("two")) == [0, 1]


def test_non_enumerable_or_unknown_class_has_no_guessed_fallback():
    with pytest.raises(UnsupportedClassUniverse, match="bounded"):
        enumerate_class_universe(21, _facts())
    with pytest.raises(UnsupportedClassUniverse, match="unknown"):
        enumerate_class_universe(999, _facts())


XSS_KNOWN_UNIVERSE = {
    "direct.js": """
app.get('/direct', (req, res) => {
  const value = req.query.value;
  res.send('<b>' + value + '</b>');
});
""",
    "alias.js": """
app.get('/alias', (req, res) => {
  const value = req.query.value;
  const alias = value;
  res.send('<b>' + alias + '</b>');
});
""",
    "wrapper.js": """
function emit(res, value) { res.send('<b>' + value + '</b>'); }
app.get('/wrapper', (req, res) => {
  const value = req.query.value;
  emit(res, value);
});
""",
}


DESERIALIZATION_KNOWN_UNIVERSE = {
    "direct.py": """
from flask import request
@app.post('/direct')
def direct():
    return pickle.loads(request.data)
""",
    "alias.py": """
from flask import request
@app.post('/alias')
def alias():
    body = request.data
    copied = body
    return pickle.loads(copied)
""",
    "wrapper.py": """
from flask import request
def decode(value):
    return pickle.loads(value)
@app.post('/wrapper')
def wrapper():
    body = request.data
    return decode(body)
""",
}


def _post_graph_fact(path, source):
    fact = extract_source(path, source.encode())
    graph = SPG([fact])
    # Mirror the production post-graph SIR boundary without importing the
    # compiler: defended universes enumerate SPG-derived wrapper flows, not the
    # extraction cache's intraprocedural-only list.
    fact.flows = list(graph.flows)
    return fact


def test_class_8_known_universe_preserves_direct_alias_and_wrapper_paths():
    facts = [_post_graph_fact(path, source)
             for path, source in XSS_KNOWN_UNIVERSE.items()]
    universe = enumerate_class_universe(8, facts)

    assert len(universe.members) == 3
    assert len({member.identity["flow_id"] for member in universe.members}) == 3
    assert {member.trait("response_context")
            for member in universe.members} == {"html_text"}
    assert all(member.trait("response_context_basis")
               for member in universe.members)
    assert {member.resolution for member in universe.members} == {
        MemberResolution.RESOLVED}
    assert any(len(member.identity["path"]) > 1
               for member in universe.members), "wrapper path disappeared"


def test_class_8_unknown_or_unproven_context_stays_dynamic():
    facts = SecurityFacts(
        file="unknown.java", language="java", role="controller",
        sha256="c" * 64,
        sources=[Source("source", "http_param", "q", Loc("unknown.java", 2))],
        sinks=[
            Sink("unknown-context", "response_body", "writer.print", "print(q)",
                 Loc("unknown.java", 3), response_context="unknown"),
            Sink("basis-missing", "response_body", "writer.print", "print(q)",
                 Loc("unknown.java", 4), response_context="html_text"),
        ],
        flows=[
            Flow("unknown-flow", "source", "unknown-context", "response_body",
                 loc=Loc("unknown.java", 3)),
            Flow("basis-flow", "source", "basis-missing", "response_body",
                 loc=Loc("unknown.java", 4)),
        ])
    universe = enumerate_class_universe(8, [facts])

    assert len(universe.members) == 2
    by_flow = {member.identity["flow_id"]: member
               for member in universe.members}
    assert by_flow["unknown-flow"].resolution == MemberResolution.DYNAMIC
    assert "context is unknown" in by_flow["unknown-flow"].unresolved_reason
    assert by_flow["basis-flow"].resolution == MemberResolution.DYNAMIC
    assert "no supporting basis" in by_flow["basis-flow"].unresolved_reason


def test_class_47_known_universe_preserves_paths_and_names_lexical_serializer():
    facts = [_post_graph_fact(path, source)
             for path, source in DESERIALIZATION_KNOWN_UNIVERSE.items()]
    universe = enumerate_class_universe(47, facts)

    assert len(universe.members) == 3
    assert len({member.identity["flow_id"] for member in universe.members}) == 3
    assert {member.trait("serializer_family")
            for member in universe.members} == {"python-pickle"}
    assert {member.trait("type_constraint")
            for member in universe.members} == {"none-in-call-api"}
    assert {member.trait("gadget_space")
            for member in universe.members} == {"outside-finite-sir"}
    assert {member.resolution for member in universe.members} == {
        MemberResolution.DYNAMIC}
    assert all("runtime deserialization gadget space" in member.unresolved_reason
               for member in universe.members)
    assert any(len(member.identity["path"]) > 1
               for member in universe.members), "wrapper path disappeared"


def test_class_47_unknown_serializer_and_broken_reference_remain_obligations():
    facts = SecurityFacts(
        file="dynamic.py", language="python", role="controller",
        sha256="d" * 64,
        sources=[Source("source", "http_body", "body", Loc("dynamic.py", 2))],
        sinks=[Sink("dynamic-decoder", "deserialize", "decoder.invoke",
                    "decoder.invoke(body)", Loc("dynamic.py", 3))],
        flows=[
            Flow("dynamic-flow", "source", "dynamic-decoder", "deserialize",
                 loc=Loc("dynamic.py", 3)),
            Flow("missing-source-flow", "absent", "dynamic-decoder", "deserialize",
                 loc=Loc("dynamic.py", 4)),
        ])
    universe = enumerate_class_universe(47, [facts])

    assert len(universe.members) == 2
    by_flow = {member.identity["flow_id"]: member
               for member in universe.members}
    assert by_flow["dynamic-flow"].resolution == MemberResolution.DYNAMIC
    assert by_flow["dynamic-flow"].trait("serializer_family") == "unknown"
    assert "serializer family is not statically normalized" in \
        by_flow["dynamic-flow"].unresolved_reason
    assert by_flow["missing-source-flow"].resolution == MemberResolution.UNRESOLVED
    assert "source id is absent" in \
        by_flow["missing-source-flow"].unresolved_reason


def test_class_47_declared_java_target_is_preserved_without_claiming_gadgets():
    fact = _post_graph_fact("Typed.java", """
class Typed {
  Object decode(javax.servlet.http.HttpServletRequest request) throws Exception {
    String body = request.getParameter("body");
    return mapper.readValue(body, UserRecord.class);
  }
}
""")
    universe = enumerate_class_universe(47, [fact])
    assert len(universe.members) == 1
    member = universe.members[0]
    assert member.trait("serializer_family") == "jackson-databind"
    assert member.trait("type_constraint") == "UserRecord.class"
    assert member.resolution == MemberResolution.DYNAMIC
    assert "runtime deserialization gadget space" in member.unresolved_reason
