import hashlib
import json
import os
import re

import pytest

from prism import certificate, pipeline, report
from prism.adjudication import (
    DeterministicAdjudicator,
    DeterministicFact,
    ValidatorReport,
)
from prism.compiler import (ArtifactChangedDuringAnalysis,
                            CALLABLE_SINK_ALIAS_PROPOSAL_SCHEMA,
                            RepositoryDiscoveryFailed,
                            SECURITY_MEMORY_REVIEW_SCHEMA,
                            _default_model_route, _model_policy,
                            compile_repository)
from prism.identity import canonical_json, digest_value, identify_artifact
from prism.ledger import CandidateState, Ledger
from prism.llm import NullLLM
from prism.fixedpoint import GENERATION_DEFINITION_SCHEMA
from prism.executor import ExecutorClient, RetryPolicy
from prism.crucible_transport import protocol_transport
from prism.workers import MODEL_RESULT_SCHEMA_ID


CORPUS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")
POLYREPO = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "fixtures", "polyrepo")


class CandidateModel:
    name = "candidate-test"
    model = "candidate-test-small"
    model_version = "2026-08-27"

    def __init__(self):
        self.calls = 0

    def complete(self, _system, user, max_tokens=0):
        self.calls += 1
        match = re.search(r'"candidate_id":"([0-9a-f]{64})"', user)
        assert match, "bounded packet did not identify its candidate"
        return json.dumps({
            "schema": MODEL_RESULT_SCHEMA_ID,
            "candidate_id": match.group(1),
            "verdict": "uncertain",
            "supporting_evidence": [],
            "counter_evidence": [],
            "exploit_preconditions": [],
            "mitigations": [],
            "missing_evidence": [],
            "runtime_needed": False,
            "confidence": 0.5,
            "confidence_semantics": "model_estimate_not_proof",
            "new_security_facts": [],
            "candidate_expansion_hints": [],
        })


class LearningCandidateModel(CandidateModel):
    """Emit one bounded proposal, then behave like a replacement worker."""

    def __init__(self):
        super().__init__()
        self.learned = False

    def complete(self, _system, user, max_tokens=0):
        self.calls += 1
        candidate = re.search(r'"candidate_id":"([0-9a-f]{64})"', user)
        evidence = re.search(r'"(candidate:[0-9a-f]{64})"', user)
        assert candidate and evidence
        facts = []
        if not self.learned:
            self.learned = True
            facts = [{
                "kind": "custom_sql_wrapper",
                "value": "custom_query delegates to the SQL execution primitive",
                "supporting_evidence": [evidence.group(1)],
            }]
        return json.dumps({
            "schema": MODEL_RESULT_SCHEMA_ID,
            "candidate_id": candidate.group(1),
            "verdict": "uncertain",
            "supporting_evidence": [],
            "counter_evidence": [],
            "exploit_preconditions": [],
            "mitigations": [],
            "missing_evidence": [],
            "runtime_needed": False,
            "confidence": 0.5,
            "confidence_semantics": "model_estimate_not_proof",
            "new_security_facts": facts,
            "candidate_expansion_hints": [],
        })


class FixedPointAliasModel(CandidateModel):
    """Name one real and one forged alias; repository proof decides impact."""

    def __init__(self):
        super().__init__()
        self.learned = False

    @staticmethod
    def _proposal(callable_name):
        return canonical_json({
            "schema": CALLABLE_SINK_ALIAS_PROPOSAL_SCHEMA,
            "file": "app.py",
            "callable": callable_name,
            "definition_line": 3,
            "parameter_index": 0,
            "known_sink_callee": "lxml.etree.fromstring",
            "known_sink_line": 4,
            "sink_kind": "xml_parse",
        })

    def complete(self, _system, user, max_tokens=0):
        self.calls += 1
        candidate = re.search(r'"candidate_id":"([0-9a-f]{64})"', user)
        evidence = re.search(r'"(candidate:[0-9a-f]{64})"', user)
        assert candidate and evidence
        facts = []
        if not self.learned:
            self.learned = True
            facts = [{
                "kind": "callable_sink_alias",
                "value": self._proposal("parse_payload"),
                "supporting_evidence": [evidence.group(1)],
            }, {
                "kind": "callable_sink_alias",
                "value": self._proposal("forged_parse"),
                "supporting_evidence": [evidence.group(1)],
            }]
        return json.dumps({
            "schema": MODEL_RESULT_SCHEMA_ID,
            "candidate_id": candidate.group(1),
            "verdict": "uncertain",
            "supporting_evidence": [],
            "counter_evidence": [],
            "exploit_preconditions": [],
            "mitigations": [],
            "missing_evidence": [],
            "runtime_needed": False,
            "confidence": 0.5,
            "confidence_semantics": "model_estimate_not_proof",
            "new_security_facts": facts,
            "candidate_expansion_hints": [],
        })


class RuntimeCandidateModel(CandidateModel):
    def complete(self, system, user, max_tokens=0):
        payload = json.loads(super().complete(system, user, max_tokens))
        payload["verdict"] = "needs_runtime"
        payload["runtime_needed"] = True
        return json.dumps(payload)


class CompilerPacketValidator:
    """Test-only deterministic rule proving the compiler threads the seam."""

    validator_id = "tests.compiler-packet-validator"
    validator_version = "1"

    def validate(self, packet):
        citation = "candidate:" + packet.candidate_evidence_digest
        return ValidatorReport(
            validator_id=self.validator_id,
            validator_version=self.validator_version,
            candidate_id=packet.candidate_id,
            packet_id=packet.packet_id,
            state=CandidateState.RESOLVED_VULNERABLE,
            resolution_basis="deterministic",
            facts=(DeterministicFact(
                predicate="test.compiler_packet_bound",
                value={"candidate_id": packet.candidate_id},
                evidence_citations=(citation,)),),
            proof={"rule": "test-only packet identity rule"})


class CompilerAbstainingValidator:
    validator_id = "tests.compiler-abstaining-validator"
    validator_version = "1"

    def validate(self, _packet):
        return None


def _counts(ledger, analysis_id):
    return {
        "universes": ledger._one(
            "SELECT COUNT(*) AS n FROM universes WHERE analysis_id=?",
            (analysis_id,))["n"],
        "current_universes": ledger._one(
            "SELECT COUNT(*) AS n FROM universes WHERE analysis_id=? "
            "AND state<>'SUPERSEDED'", (analysis_id,))["n"],
        "members": ledger._one(
            "SELECT COUNT(*) AS n FROM universe_members m JOIN universes u "
            "ON u.universe_id=m.universe_id WHERE u.analysis_id=?",
            (analysis_id,))["n"],
        "candidates": ledger._one(
            "SELECT COUNT(*) AS n FROM candidates WHERE analysis_id=?",
            (analysis_id,))["n"],
    }


def test_compiler_persists_all_class_universes_and_raw_candidates(tmp_path):
    db = tmp_path / "coverage.sqlite"
    result = compile_repository(
        CORPUS, ledger_path=str(db), only_classes={1}, prove_findings=False)
    ledger_stats = result.stats["coverage_ledger"]
    assert result.stats["analysis_id"]
    assert result.stats["artifact_id"]
    assert set(ledger_stats["dimensions"]) == {
        "repository", "universe", "candidate", "resolution", "runtime",
        "fixed_point"}
    # The adapter is deliberately honest: legacy detectors do not expose all
    # defended universe members or a convergence frontier, so it cannot claim
    # all-class universe/fixed-point completeness.
    assert ledger_stats["dimensions"]["repository"]["complete"] is True
    assert ledger_stats["dimensions"]["universe"]["complete"] is False
    assert ledger_stats["dimensions"]["fixed_point"]["complete"] is False

    cert = certificate.finalise(report.certificate(result), result)
    assert cert["analysis_id"] == result.stats["analysis_id"]
    assert cert["artifact_id"] == result.stats["artifact_id"]
    assert cert["completeness"]["complete_analysis"] is False
    assert any(
        "coverage ledger universe completeness is false" in reason
        for reason in cert["completeness"]["reasons_incomplete"])
    assert certificate.verify(cert) == []

    tampered = json.loads(json.dumps(cert))
    tampered["coverage_ledger"] = {}
    tampered["completeness"] = certificate.completeness(tampered)
    tampered["digest"] = certificate.digest({
        key: value for key, value in tampered.items()
        if key not in ("digest", "signature")})
    assert any("no coverage ledger snapshot" in problem
               for problem in certificate.verify(tampered))

    with Ledger(str(db)) as ledger:
        counts = _counts(ledger, result.stats["analysis_id"])
        assert counts["current_universes"] == 86
        # Carrier/detector contradictions create a new generation and preserve
        # the superseded one; historical universes are never deleted.
        assert counts["universes"] >= 86
        assert counts["candidates"] >= len(result.findings)
        assert len(ledger.unresolved_obligations(result.stats["analysis_id"])) > 0


def test_runtime_dependent_universes_close_the_declared_bound_not_fail(
        tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "agent.py").write_text(
        "from langchain.agents import initialize_agent\n")
    db = tmp_path / "coverage.sqlite"

    result = compile_repository(
        str(repo), ledger_path=str(db), only_classes={74, 83, 85},
        prove_findings=False)

    with Ledger(str(db)) as ledger:
        outstanding = ledger.unresolved_obligations(
            result.stats["analysis_id"])
        target_outstanding = [
            row for row in outstanding if row["class_id"] in {74, 83, 85}]
        assert {row["class_id"] for row in target_outstanding} == {74, 83, 85}
        for class_id in (74, 83, 85):
            universe = ledger.current_universe(
                result.stats["analysis_id"], class_id)
            assert universe["applicable"] == 1
            assert universe["state"] == "BOUNDED_EXHAUSTED"
            assert universe["candidate_generation_state"] == \
                "BOUNDED_EXHAUSTED"

            completeness = ledger.class_completeness(
                result.stats["analysis_id"], class_id)
            assert completeness["universe"] == {
                "status": "runtime-dependent",
                "complete": True,
                "exhaustive": False,
                "reasons": [],
            }
            # Closing the declared source-side bound does not erase the missing
            # runtime suite or manufacture runtime/resolution completeness.
            assert completeness["candidate"]["status"] == "unsupported"
            assert completeness["candidate"]["complete"] is False
            assert completeness["resolution"]["complete"] is False
            assert completeness["runtime"]["complete"] is False


def test_compiler_resume_is_identity_stable_and_idempotent(tmp_path):
    db = tmp_path / "coverage.sqlite"
    first = compile_repository(
        CORPUS, ledger_path=str(db), only_classes={1}, prove_findings=False)
    with Ledger(str(db)) as ledger:
        before = _counts(ledger, first.stats["analysis_id"])
    second = compile_repository(
        CORPUS, ledger_path=str(db), only_classes={1}, prove_findings=False)
    assert second.stats["analysis_id"] == first.stats["analysis_id"]
    assert second.stats["artifact_id"] == first.stats["artifact_id"]
    with Ledger(str(db)) as ledger:
        assert _counts(ledger, second.stats["analysis_id"]) == before


def test_invalidated_finite_universe_supersedes_and_resumes_without_loss(
        tmp_path):
    db = tmp_path / "coverage.sqlite"
    first = compile_repository(
        CORPUS, ledger_path=str(db), only_classes={1}, prove_findings=False)
    analysis_id = first.stats["analysis_id"]
    with Ledger(str(db)) as ledger:
        old = ledger.current_universe(analysis_id, 1)
        candidates_before = {
            row["candidate_id"] for row in ledger._db.execute(
                "SELECT candidate_id FROM candidates WHERE analysis_id=? "
                "AND class_id=1", (analysis_id,))}
        ledger.add_memory_fact(
            analysis_id, scope_key="function:custom_query",
            predicate="wraps_sink", value={"primitive": "sql-execution"},
            evidence_digest=digest_value("deterministic wrapper evidence"),
            producer="test-semantic-learner", invalidates_universes=True)
        assert ledger.current_universe(
            analysis_id, 1)["fixed_point_state"] == "INVALIDATED"

    resumed = compile_repository(
        CORPUS, ledger_path=str(db), only_classes={1}, prove_findings=False)
    assert resumed.stats["analysis_id"] == analysis_id
    with Ledger(str(db)) as ledger:
        current = ledger.current_universe(analysis_id, 1)
        assert current["generation"] == old["generation"] + 1
        assert current["universe_id"] != old["universe_id"]
        assert current["fixed_point_state"] != "INVALIDATED"
        old_row = ledger._one(
            "SELECT * FROM universes WHERE universe_id=?",
            (old["universe_id"],))
        assert old_row["state"] == "SUPERSEDED"
        assert old_row["fixed_point_state"] == "INVALIDATED"
        candidates_after = {
            row["candidate_id"] for row in ledger._db.execute(
                "SELECT candidate_id FROM candidates WHERE analysis_id=? "
                "AND class_id=1", (analysis_id,))}
        assert candidates_before <= candidates_after
        assert json.loads(current["definition_json"])["schema"] == \
            GENERATION_DEFINITION_SCHEMA
        stable = _counts(ledger, analysis_id)

    # The engine-owned definition is recognized on replay and an unchanged
    # bounded frontier does not generate another universe.
    compile_repository(
        CORPUS, ledger_path=str(db), only_classes={1}, prove_findings=False)
    with Ledger(str(db)) as ledger:
        assert _counts(ledger, analysis_id) == stable


def test_model_fact_is_reconciled_and_global_invalidation_stays_visible(tmp_path):
    db = tmp_path / "coverage.sqlite"
    model = LearningCandidateModel()
    first = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(tmp_path / "evidence"),
        only_classes={1}, prove_findings=False, llm=model)
    analysis_id = first.stats["analysis_id"]
    assert model.learned
    with Ledger(str(db)) as ledger:
        class_one = ledger.current_universe(analysis_id, 1)
        assert class_one["generation"] >= 2
        assert class_one["fixed_point_state"] != "INVALIDATED"
        reviews = ledger._db.execute(
            "SELECT c.state,m.payload_json FROM candidates c JOIN "
            "universe_members m ON m.member_id=c.member_id WHERE "
            "c.analysis_id=? AND c.class_id=1 AND "
            "c.generator='security-memory-review'", (analysis_id,)).fetchall()
        assert len(reviews) == 1
        review = json.loads(reviews[0]["payload_json"])
        assert review["schema"] == SECURITY_MEMORY_REVIEW_SCHEMA
        assert review["evidence"]["predicate"] == \
            "model_proposal.custom_sql_wrapper"
        assert review["evidence"]["projection"]["status"] == "review-only"
        assert reviews[0]["state"] == "NEEDS_ESCALATION"
        # v3 has no class-impact relation: the conservative fact invalidates
        # every unselected current universe, and none may remain converged.
        others = ledger._db.execute(
            "SELECT class_id,fixed_point_state FROM universes WHERE "
            "analysis_id=? AND class_id<>1 AND state<>'SUPERSEDED'",
            (analysis_id,)).fetchall()
        assert len(others) == 85
        assert {row["fixed_point_state"] for row in others} == {"INVALIDATED"}
        generation = class_one["generation"]
        counts = _counts(ledger, analysis_id)

    second = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(tmp_path / "evidence"),
        only_classes={1}, prove_findings=False, llm=model)
    assert second.stats["analysis_id"] == analysis_id
    with Ledger(str(db)) as ledger:
        assert ledger.current_universe(
            analysis_id, 1)["generation"] == generation
        assert _counts(ledger, analysis_id) == counts


def test_live_fixed_point_projects_only_byte_verified_alias_and_bounds_frontier(
        tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import lxml.etree\n\n"
        "def parse_payload(payload):\n"
        "    return lxml.etree.fromstring(payload)\n")
    db = tmp_path / "coverage.sqlite"
    evidence_dir = tmp_path / "evidence"
    model = FixedPointAliasModel()

    result = compile_repository(
        str(repo), ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={5}, prove_findings=False, llm=model)
    analysis_id = result.stats["analysis_id"]
    assert model.learned is True

    with Ledger(str(db)) as ledger:
        lineage = ledger._db.execute(
            "SELECT * FROM universes WHERE analysis_id=? AND class_id=5 "
            "ORDER BY generation", (analysis_id,)).fetchall()
        current = ledger.current_universe(analysis_id, 5)
        assert current["generation"] == lineage[-2]["generation"] + 1
        assert lineage[-2]["state"] == "SUPERSEDED"
        assert lineage[-2]["fixed_point_state"] == "INVALIDATED"
        # Deterministic/model work changed candidates but could not establish a
        # security verdict.  The exact outstanding frontier is durably bounded;
        # no model completion phrase can turn it into convergence.
        assert current["fixed_point_state"] == "BOUND_EXHAUSTED"
        fixed = [row for row in result.stats["fixed_point_outcomes"]
                 if row["class_id"] == 5]
        assert len(fixed) == 1
        assert fixed[0]["disposition"] == "BOUND_EXHAUSTED"
        assert fixed[0]["unresolved_candidate_ids"]

        definition = json.loads(current["definition_json"])
        assert definition["schema"] == GENERATION_DEFINITION_SCHEMA
        finite = definition["class_definition"]["finite_sir"]
        # Generation N contained only the extracted XML call.  N+1 also
        # contains the content-bound callable summary produced from the exact
        # AST wrapper and canonical SIR cross-check.
        assert finite["member_count"] == 2
        selected_keys = {row["member_key"] for row in finite["selected_members"]}
        members = ledger._db.execute(
            "SELECT m.* FROM universe_members m JOIN universes u ON "
            "u.universe_id=m.universe_id WHERE u.analysis_id=? AND "
            "u.class_id=5 ORDER BY u.generation,m.member_id",
            (analysis_id,)).fetchall()
        member_payloads = [json.loads(row["payload_json"]) for row in members]
        learned = [payload for payload in member_payloads
                   if payload.get("schema") == "prism-finite-sir-member/1" and
                   str(payload.get("evidence", {}).get("sink", {}).get("id", ""))
                   .startswith("learned-sink:")]
        assert len(learned) == 1
        learned_key = next(
            row["member_key"] for row in members
            if json.loads(row["payload_json"]) == learned[0])
        assert learned_key in selected_keys

        reviews = [payload for payload in member_payloads
                   if payload.get("schema") == SECURITY_MEMORY_REVIEW_SCHEMA]
        assert len(reviews) == 2
        statuses = sorted(
            payload["evidence"]["projection"]["status"] for payload in reviews)
        assert statuses == ["applied", "rejected"]
        rejected = next(payload for payload in reviews
                        if payload["evidence"]["projection"]["status"] == "rejected")
        assert "does not name one top-level function" in \
            rejected["evidence"]["projection"]["reason"]
        assert rejected["evidence"]["impact_basis"] == \
            "conservative-global-review-no-ledger-impact-relation"

        review_candidates = ledger._db.execute(
            "SELECT candidate_id,state FROM candidates WHERE analysis_id=? "
            "AND class_id=5 AND generator='security-memory-review'",
            (analysis_id,)).fetchall()
        assert len(review_candidates) == 2
        assert {row["state"] for row in review_candidates} == {"NEEDS_ESCALATION"}
        calls = ledger._db.execute(
            "SELECT candidate_id,class_id FROM model_calls WHERE analysis_id=?",
            (analysis_id,)).fetchall()
        assert calls
        assert {row["class_id"] for row in calls} == {5}
        # The initial call learned the two proposals. Fixed-point advance then
        # sent only newly PLANNED members from the declared frontier.
        assert model.calls == len(calls) == 4
        stable = _counts(ledger, analysis_id)

    # Replaying an unchanged bounded frontier is identity-stable and does not
    # spend another provider call or manufacture another generation.
    compile_repository(
        str(repo), ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={5}, prove_findings=False, llm=model)
    with Ledger(str(db)) as ledger:
        assert _counts(ledger, analysis_id) == stable
        assert ledger.current_universe(analysis_id, 5)["universe_id"] == \
            current["universe_id"]
    assert model.calls == 4


@pytest.mark.parametrize(("function_source", "reason_fragment"), (
    (
        "def parse_payload(lxml):\n"
        "    return lxml.etree.fromstring(lxml)\n",
        "shadows the trusted module",
    ),
    (
        "def parse_payload(payload: mutate()) -> mutate():\n"
        "    return lxml.etree.fromstring(payload)\n",
        "annotation/type-comment surface",
    ),
    (
        "def parse_payload(payload):  # type: (bytes) -> object\n"
        "    return lxml.etree.fromstring(payload)\n",
        "annotation/type-comment surface",
    ),
))
def test_callable_alias_projection_rejects_shadow_and_annotation_execution(
        tmp_path, function_source, reason_fragment):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import lxml.etree\n\n" + function_source)
    db = tmp_path / "coverage.sqlite"
    model = FixedPointAliasModel()

    result = compile_repository(
        str(repo), ledger_path=str(db),
        evidence_dir=str(tmp_path / "evidence"), only_classes={5},
        prove_findings=False, llm=model)

    with Ledger(str(db)) as ledger:
        rows = ledger._db.execute(
            "SELECT m.payload_json FROM universe_members m JOIN universes u "
            "ON u.universe_id=m.universe_id WHERE u.analysis_id=? AND "
            "u.class_id=5", (result.stats["analysis_id"],)).fetchall()
        payloads = [json.loads(row["payload_json"]) for row in rows]
        assert not [payload for payload in payloads
                    if str(payload.get("evidence", {}).get("sink", {}).get(
                        "id", "")).startswith("learned-sink:")]
        reviews = [payload for payload in payloads
                   if payload.get("schema") == SECURITY_MEMORY_REVIEW_SCHEMA]
        named = next(
            payload for payload in reviews
            if json.loads(payload["evidence"]["value"]["proposal"])["callable"] ==
            "parse_payload")
        assert named["evidence"]["projection"]["status"] == "rejected"
        assert reason_fragment in named["evidence"]["projection"]["reason"]
        assert ledger.current_universe(
            result.stats["analysis_id"], 5)["fixed_point_state"] == \
            "BOUND_EXHAUSTED"


def test_fixed_point_replay_repairs_member_candidate_crash_without_losing_review(
        tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import lxml.etree\n\n"
        "def parse_payload(payload):\n"
        "    return lxml.etree.fromstring(payload)\n")
    db = tmp_path / "coverage.sqlite"
    evidence_dir = tmp_path / "evidence"
    model = FixedPointAliasModel()
    original = Ledger.declare_candidate
    crashed = False

    def interrupt_after_learned_member(
            ledger, analysis_id, universe_id, member_id, class_id, **kwargs):
        nonlocal crashed
        row = ledger._one(
            "SELECT payload_json FROM universe_members WHERE member_id=?",
            (member_id,))
        payload = json.loads(row["payload_json"])
        sink_id = str(payload.get("evidence", {}).get("sink", {}).get("id", ""))
        if not crashed and sink_id.startswith("learned-sink:"):
            crashed = True
            # BaseException deliberately simulates process death rather than an
            # ordinary callback failure the engine can journal and bound.
            raise KeyboardInterrupt("simulated process loss after member commit")
        return original(
            ledger, analysis_id, universe_id, member_id, class_id, **kwargs)

    monkeypatch.setattr(Ledger, "declare_candidate",
                        interrupt_after_learned_member)
    with pytest.raises(KeyboardInterrupt):
        compile_repository(
            str(repo), ledger_path=str(db), evidence_dir=str(evidence_dir),
            only_classes={5}, prove_findings=False, llm=model)
    assert crashed and model.learned
    with Ledger(str(db)) as ledger:
        analysis_id = ledger._one(
            "SELECT analysis_id FROM analyses")["analysis_id"]
        orphan = ledger._one(
            "SELECT m.member_id FROM universe_members m LEFT JOIN candidates c "
            "ON c.member_id=m.member_id JOIN universes u ON "
            "u.universe_id=m.universe_id WHERE u.analysis_id=? AND "
            "u.class_id=5 AND c.candidate_id IS NULL AND "
            "m.payload_json LIKE '%learned-sink:%'", (analysis_id,))
        assert orphan is not None
        assert ledger._one(
            "SELECT COUNT(*) AS n FROM candidates WHERE analysis_id=? AND "
            "generator='security-memory-review'", (analysis_id,))["n"] == 0

    monkeypatch.setattr(Ledger, "declare_candidate", original)
    resumed = compile_repository(
        str(repo), ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={5}, prove_findings=False, llm=model)
    assert resumed.stats["analysis_id"] == analysis_id
    with Ledger(str(db)) as ledger:
        repaired = ledger._one(
            "SELECT c.candidate_id FROM candidates c WHERE c.member_id=?",
            (orphan["member_id"],))
        assert repaired is not None
        assert ledger._one(
            "SELECT COUNT(*) AS n FROM candidates WHERE analysis_id=? AND "
            "generator='security-memory-review'", (analysis_id,))["n"] == 2
        current = ledger.current_universe(analysis_id, 5)
        assert current["candidate_generation_state"] == "EXHAUSTED"
        assert current["fixed_point_state"] == "BOUND_EXHAUSTED"
        completeness = ledger.class_completeness(analysis_id, 5)
        assert completeness["candidate"]["complete"] is True
        assert completeness["resolution"]["complete"] is False


def test_compiler_routes_model_calls_through_candidate_ledger(tmp_path):
    db = tmp_path / "coverage.sqlite"
    evidence_dir = tmp_path / "evidence"
    model = CandidateModel()
    result = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={1}, prove_findings=False, llm=model)

    assert model.calls > 0
    assert len(result.stats["model_worker_outcomes"]) == model.calls
    with Ledger(str(db)) as ledger:
        calls = ledger._db.execute(
            "SELECT * FROM model_calls ORDER BY attempt_number").fetchall()
        packets = ledger._db.execute(
            "SELECT * FROM evidence_packets ORDER BY candidate_id").fetchall()
        assert len(calls) == len(packets) == model.calls
        assert all(row["candidate_id"] for row in calls)
        assert all(row["evidence_packet_id"] for row in calls)
        assert {row["status"] for row in calls} == {"accepted"}
        # A valid model proposal is still not independent terminal proof.
        model_candidates = {
            row["candidate_id"] for row in calls}
        states = {
            row["candidate_id"]: row["state"]
            for row in ledger._db.execute(
                "SELECT candidate_id,state FROM candidates")}
        assert {states[candidate] for candidate in model_candidates} == {
            "NEEDS_ESCALATION"}
        assert all((evidence_dir / "packets").iterdir())


def test_compiler_runs_bound_deterministic_adjudicator_before_provider(
        tmp_path):
    db = tmp_path / "coverage.sqlite"
    evidence_dir = tmp_path / "evidence"
    model = CandidateModel()
    adjudicator = DeterministicAdjudicator([CompilerPacketValidator()])

    result = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={1}, prove_findings=False, llm=model,
        adjudicator=adjudicator)

    assert model.calls == 0
    assert {row["candidate_state"] for row in
            result.stats["model_worker_outcomes"]} == {
                CandidateState.RESOLVED_VULNERABLE.value}
    with Ledger(str(db)) as ledger:
        analysis = ledger._one(
            "SELECT identity_json FROM analyses WHERE analysis_id=?",
            (result.stats["analysis_id"],))
        identity = json.loads(analysis["identity_json"])
        route = _default_model_route(model)
        assert route is not None
        expected_policy = {
            "dispatch": "ledger-v3-deterministic-first-candidate-workers",
            "legacy_adapter": _model_policy(model),
            "routes": [route.identity()],
            "adjudication": dict(adjudicator.identity),
        }
        assert identity["model_policy_digest"] == digest_value(expected_policy)
        calls = ledger._db.execute(
            "SELECT * FROM model_calls WHERE analysis_id=?",
            (result.stats["analysis_id"],)).fetchall()
        assert calls == []
        packets = ledger._db.execute(
            "SELECT * FROM evidence_packets WHERE analysis_id=?",
            (result.stats["analysis_id"],)).fetchall()
        assert len(packets) == len(result.stats["model_worker_outcomes"])
        transitions = ledger._db.execute(
            "SELECT payload_json FROM events WHERE analysis_id=? AND "
            "event_type='transition' AND actor_kind='deterministic' AND "
            "actor_id=?",
            (result.stats["analysis_id"],
             "tests.compiler-packet-validator")).fetchall()
        assert len(transitions) == len(packets)
        for transition in transitions:
            payload = json.loads(transition["payload_json"])
            assert "model_call_id" not in payload
            assert payload["model_result_digest"] == ""
            assert payload["adjudication_proof"]["adjudication_input"] == \
                "packet-only"


def test_compiler_rechecks_analysis_bound_model_policy_before_dispatch(
        tmp_path, monkeypatch):
    model = CandidateModel()
    route = _default_model_route(model)
    assert route is not None
    stable_identity = route.identity
    calls = 0

    def drifting_identity():
        nonlocal calls
        calls += 1
        value = stable_identity()
        if calls > 1:
            value["model_version"] = "mutated-after-analysis-identity"
        return value

    monkeypatch.setattr(route, "identity", drifting_identity)
    with pytest.raises(
            RuntimeError,
            match="model policy changed after analysis identity"):
        compile_repository(
            CORPUS, ledger_path=str(tmp_path / "coverage.sqlite"),
            evidence_dir=str(tmp_path / "evidence"),
            only_classes={1}, prove_findings=False, llm=model,
            model_routes=(route,))

    assert calls >= 2
    assert model.calls == 0


def test_compiler_accepts_deterministic_adjudicator_without_model_route(
        tmp_path):
    db = tmp_path / "coverage.sqlite"
    result = compile_repository(
        CORPUS, ledger_path=str(db), model_routes=(), only_classes={1},
        prove_findings=False,
        adjudicator=DeterministicAdjudicator([
            CompilerPacketValidator()]))

    assert result.stats["model_worker_outcomes"]
    assert {item["candidate_state"] for item in
            result.stats["model_worker_outcomes"]} == {
                CandidateState.RESOLVED_VULNERABLE.value}
    with Ledger(str(db)) as ledger:
        assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0
        assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] > 0


def test_compiler_deterministic_abstention_falls_through_to_model_route(
        tmp_path):
    db = tmp_path / "coverage.sqlite"
    model = CandidateModel()
    result = compile_repository(
        CORPUS, ledger_path=str(db), only_classes={1},
        prove_findings=False, llm=model,
        adjudicator=DeterministicAdjudicator([
            CompilerAbstainingValidator()]))

    assert model.calls > 0
    assert {item["candidate_state"] for item in
            result.stats["model_worker_outcomes"]} == {
                CandidateState.NEEDS_ESCALATION.value}
    with Ledger(str(db)) as ledger:
        totals = ledger._one(
            "SELECT COUNT(*) AS calls,COALESCE(SUM(tokens_in),0) AS input,"
            "COALESCE(SUM(tokens_out),0) AS output,"
            "COALESCE(SUM(cost_usd),0) AS cost FROM model_calls")
        assert totals["calls"] == model.calls
        assert totals["input"] > 0
        assert totals["output"] > 0
        assert totals["cost"] > 0


def test_compiler_runtime_orchestration_preserves_missing_plan_without_io(
        tmp_path):
    executor = ExecutorClient(
        transport=protocol_transport,
        retry=RetryPolicy(attempts=1, base_delay_sec=0))
    model = RuntimeCandidateModel()
    result = compile_repository(
        CORPUS, ledger_path=str(tmp_path / "coverage.sqlite"),
        evidence_dir=str(tmp_path / "evidence"),
        only_classes={1}, prove_findings=False, llm=model,
        executor=executor, run_runtime_work=True)

    batch = result.stats["runtime_orchestration"]
    assert batch["enabled"] is True
    assert batch["eligible_total"] == model.calls > 0
    assert batch["unprocessed_candidate_ids"] == ()
    assert {item["status"] for item in batch["outcomes"]} == {"unsupported"}
    assert {item["candidate_state"] for item in batch["outcomes"]} == {
        CandidateState.UNSUPPORTED.value}
    assert executor.stats.sent == 0
    # The rejection is not a runtime completion claim: the earlier model
    # escalation remains monotonic in candidate event history.
    class_one = next(
        item for item in result.stats["coverage_ledger"]["classes"]
        if item["class_id"] == 1)
    assert class_one["runtime"]["complete"] is False
    assert class_one["runtime"]["status"] == "incomplete"


def test_compiler_runtime_requires_explicit_single_attempt_delivery(tmp_path):
    with pytest.raises(ValueError, match="exactly one transport attempt"):
        compile_repository(
            CORPUS, ledger_path=str(tmp_path / "coverage.sqlite"),
            executor=ExecutorClient(retry=RetryPolicy(attempts=2)),
            run_runtime_work=True)
    with pytest.raises(TypeError, match="canonical CRUCIBLE protocol transport"):
        compile_repository(
            CORPUS, ledger_path=str(tmp_path / "custom.sqlite"),
            executor=ExecutorClient(
                transport=lambda payload, timeout: "{}",
                retry=RetryPolicy(attempts=1)),
            run_runtime_work=True)
    with pytest.raises(
            ValueError, match="resume_runtime_work requires run_runtime_work"):
        compile_repository(
            CORPUS, ledger_path=str(tmp_path / "resume.sqlite"),
            resume_runtime_work=True)


def test_compiler_reclaims_expired_model_lease_without_losing_candidate(
        tmp_path):
    db = tmp_path / "coverage.sqlite"
    evidence_dir = tmp_path / "evidence"
    model = CandidateModel()
    first = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={1}, prove_findings=False, llm=model)
    analysis_id = first.stats["analysis_id"]
    with Ledger(str(db)) as ledger:
        candidate = ledger._one(
            "SELECT * FROM candidates WHERE analysis_id=? "
            "AND state='NEEDS_ESCALATION' ORDER BY candidate_id LIMIT 1",
            (analysis_id,))
        assert candidate is not None
        candidate_id = candidate["candidate_id"]
        ledger.requeue(
            candidate_id, reason="inject abandoned lease",
            idempotency_key="test-expired-requeue")
        ledger.lease_candidate(
            candidate_id,
            "compiler-model-worker:" + analysis_id[:16],
            lease_seconds=60,
            idempotency_key="test-expired-lease")
        ledger._db.execute(
            "UPDATE candidates SET lease_expires_at="
            "'2000-01-01T00:00:00+00:00' WHERE candidate_id=?",
            (candidate_id,))

    resumed = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={1}, prove_findings=False, llm=model)
    assert resumed.stats["analysis_id"] == analysis_id
    assert resumed.stats["model_recovery"] == {
        "expired_leases_reclaimed": 1,
        "resumable_candidates_attempted": 0,
    }
    with Ledger(str(db)) as ledger:
        row = ledger.candidate(candidate_id)
        assert row["state"] == CandidateState.NEEDS_ESCALATION.value
        assert row["lease_owner"] == ""
        assert [event["event_type"] for event in ledger.event_history(
            candidate_id)].count("lease_expired") == 1


def test_compiler_retries_only_explicit_transient_model_states(tmp_path):
    db = tmp_path / "coverage.sqlite"
    evidence_dir = tmp_path / "evidence"
    model = CandidateModel()
    first = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={1}, prove_findings=False, llm=model)
    analysis_id = first.stats["analysis_id"]
    with Ledger(str(db)) as ledger:
        candidates = ledger._db.execute(
            "SELECT * FROM candidates WHERE analysis_id=? "
            "AND state='NEEDS_ESCALATION' ORDER BY candidate_id LIMIT 2",
            (analysis_id,)).fetchall()
        assert len(candidates) == 2
        retry_id, escalation_id = [row["candidate_id"] for row in candidates]
        ledger.requeue(
            retry_id, reason="inject transient provider failure",
            idempotency_key="test-error-requeue")
        leased = ledger.lease_candidate(
            retry_id, "failed-worker", idempotency_key="test-error-lease")
        ledger.transition_candidate(
            retry_id, CandidateState.ERROR, actor_kind="system",
            payload={"reason": "provider unavailable"},
            expected_lease_owner=leased["lease_owner"],
            expected_attempt_count=int(leased["attempt_count"]),
            idempotency_key="test-error-result")

    unchanged = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={1}, prove_findings=False, llm=model)
    assert unchanged.stats["model_recovery"][
        "resumable_candidates_attempted"] == 0
    with Ledger(str(db)) as ledger:
        assert ledger.candidate(retry_id)["state"] == CandidateState.ERROR.value

    retried = compile_repository(
        CORPUS, ledger_path=str(db), evidence_dir=str(evidence_dir),
        only_classes={1}, prove_findings=False, llm=model,
        resume_model_work=True)
    assert retried.stats["analysis_id"] == analysis_id
    assert retried.stats["model_recovery"][
        "resumable_candidates_attempted"] == 1
    with Ledger(str(db)) as ledger:
        assert ledger.candidate(retry_id)["state"] == \
            CandidateState.NEEDS_ESCALATION.value
        # NEEDS_ESCALATION is owned by routing/escalation policy and is never
        # blindly replayed by the transient retry switch.
        assert ledger.candidate(escalation_id)["state"] == \
            CandidateState.NEEDS_ESCALATION.value


def test_crash_after_candidate_observation_leaves_resumable_work(
        tmp_path, monkeypatch):
    db = tmp_path / "coverage.sqlite"
    original = pipeline.merge_duplicate_findings

    def crash_after_observer(_findings):
        raise RuntimeError("simulated process crash after raw candidates persisted")

    monkeypatch.setattr(pipeline, "merge_duplicate_findings", crash_after_observer)
    with pytest.raises(RuntimeError, match="simulated process crash"):
        compile_repository(
            CORPUS, ledger_path=str(db), only_classes={1}, prove_findings=False)

    with Ledger(str(db)) as ledger:
        analysis = ledger._one("SELECT analysis_id FROM analyses")
        assert analysis is not None
        analysis_id = analysis["analysis_id"]
        assert _counts(ledger, analysis_id)["candidates"] > 0
        # Completion was never committed; universes stay outstanding.
        assert ledger._one(
            "SELECT COUNT(*) AS n FROM universes WHERE analysis_id=? "
            "AND state='PLANNED'", (analysis_id,))["n"] > 0

    monkeypatch.setattr(pipeline, "merge_duplicate_findings", original)
    resumed = compile_repository(
        CORPUS, ledger_path=str(db), only_classes={1}, prove_findings=False)
    assert resumed.stats["analysis_id"] == analysis_id


def test_polyrepo_requirements_is_extracted_and_bound_to_artifact(tmp_path):
    requirements_path = os.path.join(POLYREPO, "requirements.txt")
    with open(requirements_path, "rb") as stream:
        requirements_body = stream.read()
    requirements_sha = hashlib.sha256(requirements_body).hexdigest()

    inventory = pipeline.pass0_map(POLYREPO)
    assert "requirements.txt" in inventory.scope_files
    assert "requirements.txt" in inventory.files
    assert inventory.has_dep_manifest is True
    facts = pipeline.pass1_refract(
        POLYREPO, inventory, pipeline.IRCache(None))
    requirements_facts = next(
        fact for fact in facts if fact.file == "requirements.txt")
    assert requirements_facts.sha256 == requirements_sha
    assert {dependency.name for dependency in requirements_facts.deps} >= {
        "flask", "requests", "pyyaml", "langchain", "cryptography"}

    expected_artifact = identify_artifact(POLYREPO, inventory.scope_files)
    without_requirements = identify_artifact(
        POLYREPO,
        [path for path in inventory.scope_files if path != "requirements.txt"])
    assert expected_artifact.artifact_id != without_requirements.artifact_id

    ledger_path = tmp_path / "coverage.sqlite"
    result = compile_repository(
        POLYREPO, ledger_path=str(ledger_path), llm=NullLLM(),
        model_routes=(), only_classes={38}, prove_findings=False)
    assert result.stats["artifact_id"] == expected_artifact.artifact_id

    with Ledger(str(ledger_path)) as ledger:
        analysis = ledger._one(
            "SELECT * FROM analyses WHERE analysis_id=?",
            (result.stats["analysis_id"],))
        artifact = json.loads(analysis["artifact_json"])
        manifest_row = next(
            row for row in artifact["files"]
            if row["path"] == "requirements.txt")
        assert manifest_row["sha256"] == requirements_sha
        assert manifest_row["size"] == len(requirements_body)
        assert analysis["discovery_state"] == "DISCOVERED"
        assert analysis["discovery_witness"] == artifact["manifest_digest"]
        repository_row = ledger._one(
            "SELECT * FROM repository_files WHERE analysis_id=? AND "
            "path='requirements.txt'", (result.stats["analysis_id"],))
        assert repository_row["file_sha256"] == requirements_sha
        assert repository_row["state"] == "EXTRACTED"
        assert repository_row["facts_digest"]


def test_artifact_change_between_identity_and_extraction_fails_closed(
        tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    source = repo / "app.py"
    source.write_text("print('identified')\n")
    db = tmp_path / "coverage.sqlite"
    original = pipeline.scan

    def mutate_then_scan(*args, **kwargs):
        source.write_text("print('different bytes were scanned')\n")
        return original(*args, **kwargs)

    monkeypatch.setattr(pipeline, "scan", mutate_then_scan)
    with pytest.raises(ArtifactChangedDuringAnalysis, match="refusing to bind"):
        compile_repository(
            str(repo), ledger_path=str(db), prove_findings=False)

    with Ledger(str(db)) as ledger:
        analysis = ledger._one("SELECT * FROM analyses")
        assert analysis["discovery_state"] == "FAILED"
        row = ledger._one(
            "SELECT * FROM repository_files WHERE analysis_id=? AND path='app.py'",
            (analysis["analysis_id"],))
        assert row["state"] == "ERROR"
        assert "content changed" in row["reason"]


def test_tool_owned_cache_and_ledger_do_not_change_subject_identity(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('subject')\n")
    cache = repo / ".prism-cache.json"
    cache.write_text('{"version":"old","entries":{}}')
    ledger_path = repo / ".prism" / "coverage.sqlite"

    first = compile_repository(
        str(repo), ledger_path=str(ledger_path), cache_path=str(cache),
        only_classes={1}, prove_findings=False)
    second = compile_repository(
        str(repo), ledger_path=str(ledger_path), cache_path=str(cache),
        only_classes={1}, prove_findings=False)

    assert second.stats["artifact_id"] == first.stats["artifact_id"]
    assert second.stats["analysis_id"] == first.stats["analysis_id"]
    with Ledger(str(ledger_path)) as ledger:
        paths = {row["path"] for row in ledger._db.execute(
            "SELECT path FROM repository_files WHERE analysis_id=?",
            (first.stats["analysis_id"],))}
    assert ".prism-cache.json" not in paths


def test_directory_walk_error_is_a_durable_discovery_failure(
        tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    db = tmp_path / "coverage.sqlite"

    def failed_walk(root, onerror=None):
        if onerror:
            onerror(PermissionError(13, "permission denied", str(repo / "hidden")))
        return iter(())

    monkeypatch.setattr(pipeline.os, "walk", failed_walk)
    with pytest.raises(RepositoryDiscoveryFailed, match="traversal failed"):
        compile_repository(str(repo), ledger_path=str(db), prove_findings=False)
    with Ledger(str(db)) as ledger:
        analysis = ledger._one("SELECT * FROM analyses")
        assert analysis["discovery_state"] == "FAILED"
        assert "permission denied" in analysis["discovery_witness"]


def test_distinct_generated_paths_materialize_without_candidate_id_collision(
        tmp_path):
    """Two paths sharing endpoints must produce two durable obligations."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "routes.py").write_text("""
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
""")
    db = tmp_path / "coverage.sqlite"
    result = compile_repository(
        str(repo), ledger_path=str(db), cache_path=str(tmp_path / "cache.json"),
        only_classes={47}, prove_findings=False)

    with Ledger(str(db)) as ledger:
        rows = ledger._db.execute(
            "SELECT m.member_key,m.payload_json,c.candidate_id "
            "FROM universes u JOIN universe_members m "
            "ON m.universe_id=u.universe_id JOIN candidates c "
            "ON c.member_id=m.member_id WHERE u.analysis_id=? "
            "AND u.class_id=47 AND u.state<>'SUPERSEDED' "
            "ORDER BY m.member_key",
            (result.stats["analysis_id"],)).fetchall()
        current = ledger.current_universe(result.stats["analysis_id"], 47)
        completeness = ledger.class_completeness(
            result.stats["analysis_id"], 47)

    assert len(rows) == 2
    assert len({row["member_key"] for row in rows}) == 2
    assert len({row["candidate_id"] for row in rows}) == 2
    payloads = [json.loads(row["payload_json"]) for row in rows]
    assert len({payload["identity"]["flow_id"] for payload in payloads}) == 2
    assert len({tuple(payload["identity"]["path"])
                for payload in payloads}) == 2
    finite = json.loads(current["definition_json"])["finite_sir"]
    assert finite["member_count"] == finite["dynamic_member_count"] == 2
    # The canonical finite-SIR materializer has accounted for every selected
    # member.  The registry limitation remains a universe/resolution caveat;
    # it must not be conflated with candidate-generation completeness.
    assert completeness["candidate"]["status"] == "complete"
    assert completeness["candidate"]["complete"] is True
    assert completeness["candidate"]["exhaustive"] is True
    assert completeness["resolution"]["complete"] is False
