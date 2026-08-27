import json

import pytest

from prism.fixedpoint import (
    FIXED_POINT_WITNESS_SCHEMA,
    FixedPointEngine,
    FixedPointPolicy,
    GenerationPlan,
    RunDisposition,
)
from prism.identity import identify_analysis, identify_artifact
from prism.ledger import (
    CandidateGenerationState,
    CandidateState,
    FixedPointState,
    InvalidTransition,
    Ledger,
    UniverseState,
)
from prism.registry import CLASS_SPECS, registry_payload
from prism.universe import enumerate_class_universe


_EMPTY_FINITE = enumerate_class_universe(1, [])


def _finite_definition(**extra):
    return {"finite_sir": _EMPTY_FINITE.definition_payload(), **extra}


def _finite_plan(context):
    return GenerationPlan(
        definition=_finite_definition(generation=context.generation),
        applicable=True, applicability_evidence="finite-SIR test plan")


def _analysis(tmp_path, ledger_path=":memory:"):
    root = tmp_path / "repository"
    root.mkdir(exist_ok=True)
    source = root / "app.py"
    source.write_text("query(user_input)\n")
    artifact = identify_artifact(
        str(root), ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]}, configuration={},
        analyzer={"version": "fixed-point-test"}, registry=registry_payload(),
        model_policy={"tier": "none"},
        executor_policy={"name": "none"})
    ledger = Ledger(str(ledger_path))
    ledger.create_analysis(analysis, artifact)
    ledger.declare_repository_file(
        analysis.analysis_id, "app.py", artifact.files[0].sha256)
    ledger.set_repository_file_state(
        analysis.analysis_id, "app.py", "EXTRACTED", facts_digest="sir-root")
    ledger.finish_repository_discovery(
        analysis.analysis_id, witness=artifact.manifest_digest)
    return ledger, analysis


def _finish_empty(ledger, context):
    ledger.finish_universe(
        context.universe_id, UniverseState.EXHAUSTED,
        witness=_EMPTY_FINITE.exhaustion_witness)
    ledger.finish_candidate_generation(
        context.universe_id, CandidateGenerationState.EXHAUSTED,
        witness="materialized generation %d" % context.generation)


def _declare_candidate(ledger, analysis_id, universe_id, key):
    member = ledger.add_universe_member(
        universe_id, "member:" + key, {"key": key},
        evidence_digest="member-evidence:" + key)
    return ledger.declare_candidate(
        analysis_id, universe_id, member, 1,
        generator=CLASS_SPECS[1].detector,
        generator_version="fixed-point-test", candidate_key=key,
        evidence_digest="candidate-evidence:" + key)


def _finish_with_candidate(ledger, universe_id, candidate_key="initial"):
    candidate = _declare_candidate(
        ledger,
        ledger._one(
            "SELECT analysis_id FROM universes WHERE universe_id=?",
            (universe_id,))["analysis_id"],
        universe_id, candidate_key)
    ledger.finish_universe(
        universe_id, UniverseState.EXHAUSTED,
        witness=_EMPTY_FINITE.exhaustion_witness)
    ledger.finish_candidate_generation(
        universe_id, CandidateGenerationState.EXHAUSTED,
        witness="all members materialized")
    return candidate


def _resolve_defended(ledger, candidate_id, worker="resolver"):
    row = ledger.candidate(candidate_id)
    if row["state"] != CandidateState.PLANNED.value:
        ledger.requeue(
            candidate_id, reason="resume deterministic resolution",
            idempotency_key="requeue:" + candidate_id)
    leased = ledger.lease_candidate(
        candidate_id, worker,
        idempotency_key="lease:%s:%s" % (worker, candidate_id))
    ledger.transition_candidate(
        candidate_id, CandidateState.RESOLVED_DEFENDED,
        actor_kind="deterministic", actor_id=worker,
        proof={"control": "parameterized query", "candidate": candidate_id},
        resolution_basis="deterministic",
        expected_lease_owner=worker,
        expected_attempt_count=int(leased["attempt_count"]),
        idempotency_key="resolve:" + candidate_id)


def test_empty_frontier_converges_with_ledger_derived_witness(tmp_path):
    ledger, analysis = _analysis(tmp_path)
    callback_returns_are_not_completion = []

    def frontier(_ledger, context):
        callback_returns_are_not_completion.append(context.round_number)
        return {"model_says": "finished"}

    result = FixedPointEngine(
        ledger, analysis.analysis_id, 1,
        prepare_generation=_finish_empty,
        advance_frontier=frontier, plan_generation=_finite_plan).run()

    assert result.disposition == RunDisposition.CONVERGED
    assert result.rounds == 1
    assert result.unresolved_candidate_ids == ()
    assert callback_returns_are_not_completion == [1]
    universe = ledger.current_universe(analysis.analysis_id, 1)
    assert universe["fixed_point_state"] == FixedPointState.CONVERGED.value
    witness = json.loads(universe["fixed_point_witness"])
    assert witness["schema"] == FIXED_POINT_WITNESS_SCHEMA
    assert witness["evidence_kind"] == "deterministic-ledger-frontier-empty"
    assert witness["after"]["unresolved_count"] == 0
    assert witness["no_new_security_facts"]
    assert witness["no_new_universe_members"]
    assert witness["no_new_candidates"]
    durable_round = ledger._one(
        "SELECT * FROM fixed_point_rounds WHERE round_id=?",
        (witness["round_id"],))
    assert durable_round["state"] == "COMMITTED"
    assert durable_round["outcome"] == FixedPointState.CONVERGED.value
    assert durable_round["witness_json"] == universe["fixed_point_witness"]


def test_legacy_fixed_point_claim_without_durable_round_fails_closed(tmp_path):
    ledger, analysis = _analysis(tmp_path)
    universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0, _finite_definition(), applicable=False,
        applicability_evidence="empty supplied SIR")
    ledger.finish_universe(
        universe, UniverseState.EXHAUSTED,
        witness=_EMPTY_FINITE.exhaustion_witness)
    ledger.finish_candidate_generation(
        universe, CandidateGenerationState.EXHAUSTED,
        witness="empty selected universe")
    legacy = canonical_json_for_test({
        "schema": "prism-fixed-point-witness/1",
        "model_says": "finished",
    })
    ledger._db.execute(
        "UPDATE universes SET fixed_point_state=?,fixed_point_witness=? "
        "WHERE universe_id=?",
        (FixedPointState.CONVERGED.value, legacy, universe))

    fixed_point = ledger.class_completeness(
        analysis.analysis_id, 1)["fixed_point"]
    assert fixed_point["complete"] is False
    assert any("witness" in reason for reason in fixed_point["reasons"])


def test_security_fact_arriving_during_round_invalidates_durable_attempt(
        tmp_path):
    ledger, analysis = _analysis(tmp_path)
    universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0, _finite_definition(), applicable=False,
        applicability_evidence="empty supplied SIR")
    ledger.finish_universe(
        universe, UniverseState.EXHAUSTED,
        witness=_EMPTY_FINITE.exhaustion_witness)
    ledger.finish_candidate_generation(
        universe, CandidateGenerationState.EXHAUSTED,
        witness="empty selected universe")
    begun = ledger.begin_fixed_point_round(
        universe, round_number=1, actor_id="race-test")

    ledger.add_memory_fact(
        analysis.analysis_id, scope_key="function:new_wrapper",
        predicate="wraps_sink", value={"sink_kind": "sql"},
        evidence_digest="new-security-fact", producer="deterministic",
        invalidates_universes=True)
    with pytest.raises(InvalidTransition, match="terminal state INVALIDATED"):
        ledger.mark_fixed_point(
            universe, FixedPointState.CONVERGED,
            round_id=begun["round_id"], actor_id="race-test")
    round_row = ledger._one(
        "SELECT * FROM fixed_point_rounds WHERE round_id=?",
        (begun["round_id"],))
    assert round_row["state"] == "INVALIDATED"
    assert round_row["outcome"] == FixedPointState.INVALIDATED.value


def test_learned_wrapper_supersedes_and_new_generation_reaches_fixed_point(tmp_path):
    ledger, analysis = _analysis(tmp_path)
    old_universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0, _finite_definition(generation=0), applicable=True,
        applicability_evidence="SQL sink present")
    old_candidate = _finish_with_candidate(ledger, old_universe, "raw-sink")
    _resolve_defended(ledger, old_candidate, "initial-resolver")
    begun = ledger.begin_fixed_point_round(
        old_universe, round_number=1, actor_id="fixed-point-test")
    ledger.mark_fixed_point(
        old_universe, FixedPointState.CONVERGED,
        round_id=begun["round_id"], actor_id="fixed-point-test")
    assert ledger.class_completeness(
        analysis.analysis_id, 1)["fixed_point"]["complete"]
    learned = [ledger.add_memory_fact(
        analysis.analysis_id, scope_key="function:custom_query",
        predicate="wraps_sink", value={"sink_kind": "sql"},
        evidence_digest="wrapper-proof", producer="semantic-resolver",
        invalidates_universes=True)]
    new_candidates = []

    def plan(context):
        return GenerationPlan(
            definition=_finite_definition(
                known_wrappers=list(context.security_memory.fact_ids)),
            applicable=True, applicability_evidence="SQL sink and wrapper facts")

    def prepare(ledger, context):
        assert context.generation == 1
        candidate = _declare_candidate(
            ledger, context.analysis_id, context.universe_id, "custom-wrapper")
        new_candidates.append(candidate)
        ledger.finish_universe(
            context.universe_id, UniverseState.EXHAUSTED,
            witness=_EMPTY_FINITE.exhaustion_witness)
        ledger.finish_candidate_generation(
            context.universe_id, CandidateGenerationState.EXHAUSTED,
            witness="wrapper candidate materialized")

    def advance(ledger, context):
        assert context.generation == 1
        for candidate_id in context.unresolved_candidate_ids:
            _resolve_defended(ledger, candidate_id, "wrapper-resolver")

    result = FixedPointEngine(
        ledger, analysis.analysis_id, 1,
        prepare_generation=prepare, advance_frontier=advance,
        plan_generation=plan).run()

    assert result.converged
    assert result.generation == 1
    assert learned and new_candidates
    old = ledger._one(
        "SELECT * FROM universes WHERE universe_id=?", (old_universe,))
    assert old["state"] == UniverseState.SUPERSEDED.value
    assert old["fixed_point_state"] == FixedPointState.INVALIDATED.value
    assert old["superseded_by"] == result.universe_id
    assert ledger._one(
        "SELECT COUNT(*) AS n FROM candidates WHERE analysis_id=? AND class_id=1",
        (analysis.analysis_id,))["n"] == 2
    assert ledger.unresolved_obligations(analysis.analysis_id) == []
    supersession = [event for event in ledger.event_history(old_universe)
                    if event["event_type"] == "universe_superseded"]
    assert len(supersession) == 1
    assert '"carried_candidates":1' in supersession[0]["payload_json"]


def test_model_completion_claim_cannot_hide_candidate_and_bound_is_resumable(tmp_path):
    ledger, analysis = _analysis(tmp_path)
    old_universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0, _finite_definition(generation=0), applicable=True,
        applicability_evidence="SQL sink present")
    candidate = _finish_with_candidate(ledger, old_universe)

    first = FixedPointEngine(
        ledger, analysis.analysis_id, 1,
        prepare_generation=_finish_empty,
        advance_frontier=lambda _ledger, _context: "LLM: all done",
        plan_generation=_finite_plan,
        policy=FixedPointPolicy(max_rounds=4, stop_on_stall=True)).run()

    assert first.disposition == RunDisposition.BOUND_EXHAUSTED
    assert first.reason == "frontier_stalled"
    assert first.resumable
    assert first.unresolved_candidate_ids == (candidate,)
    assert ledger.candidate(candidate)["state"] == CandidateState.PLANNED.value
    assert ledger.current_universe(
        analysis.analysis_id, 1)["fixed_point_state"] == \
        FixedPointState.BOUND_EXHAUSTED.value

    def resolve_historical(ledger, context):
        assert context.generation == 1
        assert context.unresolved_candidate_ids == (candidate,)
        _resolve_defended(ledger, candidate, "resumed-resolver")

    second = FixedPointEngine(
        ledger, analysis.analysis_id, 1,
        prepare_generation=_finish_empty,
        advance_frontier=resolve_historical,
        plan_generation=_finite_plan).run()

    assert second.converged
    assert second.generation == 1
    assert second.unresolved_candidate_ids == ()
    old = ledger._one(
        "SELECT * FROM universes WHERE universe_id=?", (old_universe,))
    assert old["state"] == UniverseState.SUPERSEDED.value
    assert ledger._one(
        "SELECT COUNT(*) AS n FROM candidates WHERE candidate_id=?",
        (candidate,))["n"] == 1


def test_frontier_crash_is_durable_and_resumes_after_reopen(tmp_path):
    path = tmp_path / "coverage.sqlite"
    ledger, analysis = _analysis(tmp_path, path)
    old_universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0, _finite_definition(generation=0), applicable=True,
        applicability_evidence="SQL sink present")
    candidate = _finish_with_candidate(ledger, old_universe)

    def crash_after_recording_failure(ledger, _context):
        leased = ledger.lease_candidate(
            candidate, "crashing-worker", lease_seconds=30)
        ledger.transition_candidate(
            candidate, CandidateState.ERROR, actor_kind="system",
            payload={"phase": "reasoning"},
            expected_lease_owner="crashing-worker",
            expected_attempt_count=int(leased["attempt_count"]),
            idempotency_key="worker-error:" + candidate)
        raise RuntimeError("simulated worker crash with private detail")

    first = FixedPointEngine(
        ledger, analysis.analysis_id, 1,
        prepare_generation=_finish_empty,
        advance_frontier=crash_after_recording_failure,
        plan_generation=_finite_plan).run()
    assert first.disposition == RunDisposition.BOUND_EXHAUSTED
    assert first.reason == "frontier_execution_error"
    assert ledger.candidate(candidate)["state"] == CandidateState.ERROR.value
    persisted = json.loads(ledger.current_universe(
        analysis.analysis_id, 1)["fixed_point_witness"])
    assert persisted["reason"] == "frontier_execution_error"
    assert persisted["detail"]["error_type"] == "RuntimeError"
    assert "private detail" not in canonical_json_for_test(persisted)
    ledger.close()

    resumed_ledger = Ledger(str(path))

    def resume(ledger, context):
        assert candidate in context.unresolved_candidate_ids
        _resolve_defended(ledger, candidate, "replacement-worker")

    second = FixedPointEngine(
        resumed_ledger, analysis.analysis_id, 1,
        prepare_generation=_finish_empty,
        advance_frontier=resume, plan_generation=_finite_plan).run()
    assert second.converged
    assert second.generation == 1
    assert resumed_ledger.candidate(
        candidate)["state"] == CandidateState.RESOLVED_DEFENDED.value
    history = resumed_ledger.event_history(candidate)
    assert [event["event_type"] for event in history] == [
        "lease", "transition", "transition", "lease", "transition"]
    resumed_ledger.close()


def canonical_json_for_test(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))
