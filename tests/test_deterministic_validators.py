"""Production deterministic-first resolution over real finite-SIR evidence."""
from __future__ import annotations

import json

import pytest

from prism import cli
from prism.adjudication import ADJUDICATION_SCHEMA, AdjudicationError
from prism.all86_evaluation import run_all86_evaluation
from prism.compiler import compile_repository
from prism.deterministic_validators import (
    NeutralizedTaintFlowValidator,
    production_deterministic_adjudicator,
)
from prism.evidence import (
    CandidateEvidence,
    EvidenceArchive,
    EvidenceFact,
    EvidencePacketBuilder,
    SourceSpan,
)
from prism.identity import digest_value, identify_analysis, identify_artifact
from prism.ledger import CandidateState, Ledger
from prism.registry import CLASS_SPECS, registry_payload
from prism.universe import MEMBER_SCHEMA, PrimitiveFamily
from prism.workers import ModelWorker


PARAMETERIZED_SQL = """
package demo;
import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

@RestController
public class Safe {
    private static final String SQL = "SELECT id, name FROM users WHERE username=?";
    private JdbcTemplate jdbcTemplate;

    @GetMapping("/u")
    public List<String> find(@RequestParam String username) {
        return jdbcTemplate.query(SQL, new Object[] {username},
                (rs, rowNum) -> rs.getString("name"));
    }
}
"""


class ProviderMustNotRun:
    name = "must-not-run"
    model = "must-not-run"
    model_version = "test"

    def __init__(self):
        self.calls = 0

    def complete(self, _system, _user, max_tokens=0):
        self.calls += 1
        raise AssertionError("deterministic terminal proof must preempt provider")


def _safe_repository(tmp_path):
    repository = tmp_path / "subject"
    repository.mkdir()
    (repository / "Safe.java").write_text(PARAMETERIZED_SQL, encoding="utf-8")
    return repository


def _production_events(ledger, analysis_id):
    return ledger._db.execute(
        "SELECT * FROM events WHERE analysis_id=? AND event_type='transition' "
        "AND actor_kind='deterministic' AND actor_id=? ORDER BY event_id",
        (analysis_id, NeutralizedTaintFlowValidator.validator_id)).fetchall()


def _synthetic_packet_world(tmp_path, mode):
    repository = tmp_path / ("invalid-" + mode)
    repository.mkdir()
    (repository / "app.py").write_text(
        "result = db.execute(query, value)\n", encoding="utf-8")
    artifact = identify_artifact(
        str(repository), ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]}, configuration={},
        analyzer={"version": "production-validator-negative-test"},
        registry=registry_payload(), model_policy={"routes": []},
        executor_policy={"name": "none"})
    ledger = Ledger(str(tmp_path / ("invalid-" + mode + ".sqlite")))
    ledger.create_analysis(analysis, artifact)
    universe_id = ledger.declare_universe(
        analysis.analysis_id, 1, 0, {"primitive": "taint-path"},
        applicable=True, applicability_evidence="test flow")

    sanitizer = ("unknown_sanitizer" if mode == "unknown-sanitizer"
                 else "parameterized_query")
    assumed = mode == "assumed-propagation"
    loc = {"file": "app.py", "line": 1, "end_line": 1, "func": "query"}
    flow = {
        "id": "flow-1", "source_id": "source-1", "sink_id": "sink-1",
        "sink_kind": "sql", "sanitizers": [sanitizer], "guards": [],
        "loc": loc, "interprocedural": False,
        "assumed_propagation": assumed, "path": ["symbol-1"],
    }
    payload = {
        "owner_file": "app.py", "flow": flow,
        "source": {
            "id": "source-1", "kind": "http_param", "expr": "request.id",
            "loc": loc, "var": "value", "confidence": 1.0,
            "precision": "value",
        },
        "source_file": "app.py",
        "sink": {
            "id": "sink-1", "kind": "sql", "callee": "db.execute",
            "expr": "db.execute(query, value)", "loc": loc,
            "arg_index": 1, "confidence": 1.0,
            "response_context": "unknown", "context_basis": "",
        },
        "sink_file": "app.py", "missing_path_symbols": [],
    }
    evidence_digest = digest_value(payload)
    identity = {
        "owner_file": "app.py", "flow_id": "flow-1",
        "source_id": "source-1", "sink_id": "sink-1",
        "sink_kind": "sql", "path": ["symbol-1"], "location": loc,
    }
    member_key = "%s:%s" % (
        PrimitiveFamily.TAINT_PATH.value,
        digest_value({
            "schema": MEMBER_SCHEMA,
            "family": PrimitiveFamily.TAINT_PATH.value,
            "identity": identity,
        }))
    member = {
        "schema": ("invalid-member-schema" if mode == "malformed-member"
                   else MEMBER_SCHEMA),
        "family": PrimitiveFamily.TAINT_PATH.value,
        "identity": identity, "evidence": payload,
        "evidence_digest": evidence_digest,
        "traits": {"sink_kind": "sql", "source_kind": "http_param",
                   "response_context": "", "record_kind": "flow"},
        "resolution": ("dynamic" if mode == "dynamic-member" else "resolved"),
        "unresolved_reason": (
            "dynamic evidence" if mode == "dynamic-member" else ""),
    }
    member_id = ledger.add_universe_member(
        universe_id, member_key, member, evidence_digest=evidence_digest,
        expected_candidates=1)
    candidate_id = ledger.declare_candidate(
        analysis.analysis_id, universe_id, member_id, 1,
        generator="finite-sir-enumerator", generator_version="test",
        candidate_key=member_key, evidence_digest=evidence_digest)
    span = SourceSpan("app.py", 1, 1, "candidate evidence", "query")
    evidence = CandidateEvidence(
        analysis_id=analysis.analysis_id, artifact_id=artifact.artifact_id,
        candidate_id=candidate_id, class_id=1,
        primitives=tuple(CLASS_SPECS[1].primitives), universe_id=universe_id,
        universe_generation=0, member_id=member_id, candidate_key=member_key,
        candidate_evidence_digest=evidence_digest,
        candidate_payload=payload, initial_spans=(span,),
        facts=(EvidenceFact(
            evidence_id="sir:" + evidence_digest,
            kind="candidate-universe-member", value=member,
            producer="finite-sir-enumerator", source_digest=evidence_digest,
            locations=(span,)),),
    )
    return (
        ledger, analysis.analysis_id,
        EvidencePacketBuilder(artifact, analysis.analysis_id),
        EvidenceArchive(str(tmp_path / ("invalid-" + mode + "-evidence"))),
        evidence,
    )


def test_production_factory_resolves_real_neutralized_flow_without_model_cost(
        tmp_path):
    repository = _safe_repository(tmp_path)
    ledger_path = tmp_path / "coverage.sqlite"
    provider = ProviderMustNotRun()
    result = compile_repository(
        str(repository), ledger_path=str(ledger_path), llm=provider,
        adjudicator=production_deterministic_adjudicator(),
        only_classes={1}, prove_findings=False)
    analysis_id = result.stats["analysis_id"]

    with Ledger(str(ledger_path)) as ledger:
        events = _production_events(ledger, analysis_id)
        assert events, "the parameterized SQL flow must have a finite candidate"
        assert provider.calls == 0
        assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0
        assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] > 0
        for event in events:
            candidate = ledger.candidate(event["entity_id"])
            context = ledger.candidate_context(event["entity_id"])
            payload = json.loads(event["payload_json"])
            proof = payload["adjudication_proof"]
            citation = "candidate:" + context["evidence_digest"]

            assert candidate["state"] == CandidateState.RESOLVED_DEFENDED.value
            assert candidate["resolution_basis"] == "deterministic"
            assert proof["schema"] == ADJUDICATION_SCHEMA
            assert proof["adjudication_input"] == "packet-only"
            assert proof["model_result_digest"] == ""
            assert citation in proof["evidence_citations"]
            assert proof["evidence_commitments"][citation][
                "candidate_evidence_digest"] == context["evidence_digest"]
            assert digest_value(proof) == event["proof_digest"] == \
                candidate["proof_digest"]
            assert payload["model_result_digest"] == ""
            assert "model_call_id" not in payload

        metrics = ledger.metrics(analysis_id)
        class_one = metrics["candidate_resolution_by_class"]["1"]
        assert class_one["deterministically_resolved"] >= 1
        assert class_one["deterministic_resolution_rate"] > 0
        assert metrics["tokens_in"] == metrics["tokens_out"] == 0
        assert metrics["model_cost_usd"] == 0


def test_normal_scan_cli_enables_production_deterministic_factory(
        tmp_path, capsys):
    repository = _safe_repository(tmp_path)
    ledger_path = tmp_path / "cli-coverage.sqlite"
    rc = cli.main([
        "scan", str(repository), "--ledger", str(ledger_path),
        "--cache", str(tmp_path / "cache.json"), "--classes", "1",
        "--llm", "null", "--no-prove", "--top", "1",
    ])

    assert rc == 0, capsys.readouterr().err
    with Ledger(str(ledger_path)) as ledger:
        analysis_id = ledger._one(
            "SELECT analysis_id FROM analyses ORDER BY created_at DESC")[
                "analysis_id"]
        assert _production_events(ledger, analysis_id)
        assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0


def test_all86_persists_deterministic_resolution_and_zero_usage_projection(
        tmp_path):
    repository = _safe_repository(tmp_path)
    output = tmp_path / "all86"
    run = run_all86_evaluation(
        str(repository), str(output), model_routes=(), prove_findings=False)
    summary = run.summary

    assert summary["candidate_totals"]["deterministically_resolved"] >= 1
    assert summary["usage_and_resolution_metrics"]["tokens_in"] == 0
    assert summary["usage_and_resolution_metrics"]["tokens_out"] == 0
    assert summary["usage_and_resolution_metrics"]["model_cost_usd"] == 0
    class_one = next(
        row for row in summary["classes"] if row["class_id"] == 1)
    assert class_one["candidate_accounting"]["deterministically_resolved"] >= 1
    assert class_one["model_usage"]["calls"] == 0
    with Ledger(run.ledger_path) as ledger:
        assert _production_events(ledger, summary["analysis_id"])
        assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0


def test_production_factory_identity_is_stable_and_attributable():
    first = production_deterministic_adjudicator().identity
    second = production_deterministic_adjudicator().identity

    assert first == second
    assert first["validators"][0]["validator_id"] == \
        NeutralizedTaintFlowValidator.validator_id
    assert first["validators"][0]["implementation"].endswith(
        ".NeutralizedTaintFlowValidator")
    assert len(first["validators"][0]["module_sha256"]) == 64


def test_production_sanitizer_semantics_are_provenance_fenced():
    authority = production_deterministic_adjudicator()
    validator = authority.validators[0]
    validator.sanitizer_semantics = ()

    with pytest.raises(AdjudicationError, match="configuration changed"):
        authority.assert_identity()


@pytest.mark.parametrize("mode", [
    "unknown-sanitizer",
    "assumed-propagation",
    "dynamic-member",
    "malformed-member",
])
def test_invalid_or_ambiguous_sir_abstains_and_remains_unresolved(
        tmp_path, mode):
    ledger, analysis_id, builder, archive, evidence = \
        _synthetic_packet_world(tmp_path, mode)
    outcome = ModelWorker(
        ledger, builder, archive, [], owner="negative-production-validator",
        adjudicator=production_deterministic_adjudicator()).process(evidence)

    assert outcome.candidate_state == CandidateState.NEEDS_ESCALATION.value
    assert "abstained" in outcome.reason
    assert ledger.candidate(evidence.candidate_id)["proof_digest"] == ""
    assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0
    assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] == 1
    assert [row["candidate_id"] for row in
            ledger.unresolved_obligations(analysis_id)] == [
                evidence.candidate_id]
    ledger.close()
