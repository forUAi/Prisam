import json
import os
import sqlite3
from dataclasses import replace

import pytest

from prism.identity import digest_value, identify_analysis, identify_artifact
from prism.ledger import (
    CandidateGenerationState,
    CandidateState,
    FixedPointState,
    InvalidTransition,
    Ledger,
    LedgerError,
    UniverseState,
)
from prism.registry import (
    CLASS_SPECS,
    ClassRole,
    CompletenessKind,
    GeneratorStatus,
    all_specs,
    registry_payload,
)
from prism.taxonomy import TAXONOMY
from prism.universe import MemberResolution, enumerate_class_universe
from prism.model import Flow, Loc, SecurityFacts, Sink


def _finite_class_universe(class_id):
    return enumerate_class_universe(class_id, [])


def _definition(class_id, **extra):
    if CLASS_SPECS[class_id].completeness_kind == CompletenessKind.ENUMERABLE:
        return {"finite_sir": _finite_class_universe(
            class_id).definition_payload(), **extra}
    return {"universe": CLASS_SPECS[class_id].analysis_universe, **extra}


def _universe_witness(class_id):
    if CLASS_SPECS[class_id].completeness_kind == CompletenessKind.ENUMERABLE:
        return _finite_class_universe(class_id).exhaustion_witness
    return "enumerator exhausted"


def _identities(tmp_path, body="print('one')\n", config=None):
    root = tmp_path / ("repo-" + str(len(list(tmp_path.iterdir()))))
    root.mkdir()
    source = root / "app.py"
    source.write_text(body)
    artifact = identify_artifact(str(root), ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]}, configuration=config or {},
        analyzer={"version": "test"}, registry=registry_payload(),
        model_policy={"tier": "none"}, executor_policy={"name": "none"})
    return root, artifact, analysis


def _ledger_with_repository(tmp_path, *, config=None):
    _root, artifact, analysis = _identities(tmp_path, config=config)
    ledger = Ledger(":memory:")
    ledger.create_analysis(analysis, artifact)
    for item in artifact.files:
        ledger.declare_repository_file(
            analysis.analysis_id, item.path, item.sha256)
        ledger.set_repository_file_state(
            analysis.analysis_id, item.path, "EXTRACTED",
            facts_digest="facts:" + item.path)
    ledger.finish_repository_discovery(
        analysis.analysis_id, witness=artifact.manifest_digest)
    return ledger, artifact, analysis


def _analysis(tmp_path, class_id=1, *, applicable=True,
              kind_state=None, generator_state=None, fixed=False,
              expected_candidates=1):
    root, artifact, analysis = _identities(tmp_path)
    ledger = Ledger(":memory:")
    ledger.create_analysis(analysis, artifact)
    ledger.declare_repository_file(analysis.analysis_id, "app.py",
                                   artifact.files[0].sha256)
    ledger.set_repository_file_state(analysis.analysis_id, "app.py", "EXTRACTED",
                                     facts_digest="facts")
    ledger.finish_repository_discovery(
        analysis.analysis_id, witness=artifact.manifest_digest)
    universe = ledger.declare_universe(
        analysis.analysis_id, class_id, 0,
        _definition(class_id),
        applicable=applicable, applicability_evidence="carrier-evidence")
    spec = CLASS_SPECS[class_id]
    if kind_state is None:
        kind_state = {
            CompletenessKind.ENUMERABLE: UniverseState.EXHAUSTED,
            CompletenessKind.BOUNDED: UniverseState.BOUNDED_EXHAUSTED,
            CompletenessKind.HEURISTIC: UniverseState.HEURISTIC_STOPPED,
            CompletenessKind.RUNTIME_DEPENDENT: UniverseState.BOUNDED_EXHAUSTED,
            CompletenessKind.ENVIRONMENT_DEPENDENT: UniverseState.BOUNDED_EXHAUSTED,
        }[spec.completeness_kind]
    member = None
    if expected_candidates is not None:
        member = ledger.add_universe_member(
            universe, "member:1", {"sir": "x"}, evidence_digest="evidence",
            expected_candidates=expected_candidates)
    ledger.finish_universe(
        universe, kind_state, witness=_universe_witness(class_id))
    if generator_state is None:
        generator_state = {
            CompletenessKind.ENUMERABLE: CandidateGenerationState.EXHAUSTED,
            CompletenessKind.BOUNDED: CandidateGenerationState.BOUNDED_EXHAUSTED,
            CompletenessKind.HEURISTIC: CandidateGenerationState.HEURISTIC_STOPPED,
            CompletenessKind.RUNTIME_DEPENDENT: CandidateGenerationState.BOUNDED_EXHAUSTED,
            CompletenessKind.ENVIRONMENT_DEPENDENT: CandidateGenerationState.BOUNDED_EXHAUSTED,
        }[spec.completeness_kind]
    if fixed:
        begun = ledger.begin_fixed_point_round(
            universe, round_number=1, actor_id="ledger-test")
        ledger.mark_fixed_point(universe, FixedPointState.CONVERGED,
                                round_id=begun["round_id"],
                                actor_id="ledger-test")
    return ledger, artifact, analysis, universe, member, generator_state


def _candidate(ledger, analysis, universe, member, class_id=1, key="candidate:1"):
    return ledger.declare_candidate(
        analysis.analysis_id, universe, member, class_id,
        generator=CLASS_SPECS[class_id].detector or "runtime-suite",
        generator_version="test", candidate_key=key,
        evidence_digest="candidate-evidence")


def _transition_candidate(ledger, candidate_id, to_state, **kwargs):
    """Exercise a transition with the lease token held by this test worker."""
    row = ledger.candidate(candidate_id)
    if row["state"] == CandidateState.LEASED.value:
        kwargs.setdefault("expected_lease_owner", row["lease_owner"])
        kwargs.setdefault("expected_attempt_count", int(row["attempt_count"]))
    return ledger.transition_candidate(candidate_id, to_state, **kwargs)


def _mark_fixed(ledger, universe, state, *, actor_id="ledger-test",
                reason="test"):
    row = ledger._one(
        "SELECT COALESCE(MAX(round_number),0) AS n FROM fixed_point_rounds "
        "WHERE universe_id=?", (universe,))
    begun = ledger.begin_fixed_point_round(
        universe, round_number=int(row["n"]) + 1, actor_id=actor_id)
    return ledger.mark_fixed_point(
        universe, state, round_id=begun["round_id"], actor_id=actor_id,
        reason=reason)


def _inject_legacy_duplicate(ledger, candidate_id, canonical_id):
    row = ledger.candidate(candidate_id)
    with ledger._tx():
        event_id = ledger._event(
            analysis_id=row["analysis_id"], entity_type="candidate",
            entity_id=candidate_id, event_type="legacy_duplicate_fixture",
            actor_kind="system", from_state=row["state"],
            to_state=CandidateState.RESOLVED_DUPLICATE.value,
            proof_digest="legacy", payload={"merged_into": canonical_id},
            idempotency_key="legacy-duplicate:" + candidate_id)
        ledger._db.execute(
            "UPDATE candidates SET state=?,merged_into=?,lease_owner='',"
            "lease_expires_at='' WHERE candidate_id=?",
            (CandidateState.RESOLVED_DUPLICATE.value, canonical_id, candidate_id))
        ledger._db.execute(
            "UPDATE events SET applied=1 WHERE event_id=?", (event_id,))


def test_registry_enriches_exact_working_taxonomy_and_marks_non_vulnerability_roles():
    assert [s.class_id for s in all_specs()] == [c.id for c in TAXONOMY]
    assert len(CLASS_SPECS) == 86
    assert CLASS_SPECS[24].generator_status == GeneratorStatus.STUB
    assert CLASS_SPECS[65].generator_status == GeneratorStatus.STUB
    assert {CLASS_SPECS[i].generator_status for i in (74, 83, 85)} == {
        GeneratorStatus.RUNTIME_ONLY}
    assert CLASS_SPECS[25].class_role == ClassRole.INVENTORY
    assert CLASS_SPECS[45].class_role == ClassRole.COMPLIANCE
    assert CLASS_SPECS[46].class_role == ClassRole.DIAGNOSTIC
    assert CLASS_SPECS[52].class_role == ClassRole.CORRECTNESS
    assert CLASS_SPECS[86].class_role == ClassRole.FLOW_OBSERVATION
    assert CLASS_SPECS[3].applicability == "sink:ldap OR sink:xpath"


def test_registry_matrix_is_generated_without_drift():
    from tools.render_registry import render
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "VULNERABILITY-CLASS-MATRIX.md")) as fh:
        assert fh.read() == render()


def test_artifact_identity_is_path_independent_and_content_sensitive(tmp_path):
    root1, artifact1, analysis1 = _identities(tmp_path, "same\n")
    root2, artifact2, analysis2 = _identities(tmp_path, "same\n")
    assert root1 != root2
    assert artifact1.artifact_id == artifact2.artifact_id
    assert analysis1.analysis_id == analysis2.analysis_id

    (root2 / "app.py").write_text("changed\n")
    changed = identify_artifact(str(root2), ["app.py"], include_vcs_provenance=False)
    assert changed.artifact_id != artifact1.artifact_id


def test_analysis_identity_changes_with_configuration(tmp_path):
    _root, artifact, one = _identities(tmp_path, config={"classes": [1]})
    two = identify_analysis(
        artifact, scope={"paths": ["app.py"]},
        configuration={"classes": [2]}, analyzer={"version": "test"},
        registry=registry_payload(), model_policy={"tier": "none"},
        executor_policy={"name": "none"})
    assert one.analysis_id != two.analysis_id


def test_repository_completion_requires_exact_manifest_and_freezes_terminal_scope(
        tmp_path):
    root = tmp_path / "manifest-repository"
    root.mkdir()
    (root / "a.py").write_text("a\n")
    (root / "b.py").write_text("b\n")
    artifact = identify_artifact(
        str(root), ["a.py", "b.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["a.py", "b.py"]}, configuration={},
        analyzer={"version": "test"}, registry=registry_payload(),
        model_policy={}, executor_policy={})
    ledger = Ledger(":memory:")
    ledger.create_analysis(analysis, artifact)
    ledger.declare_repository_file(
        analysis.analysis_id, "a.py", artifact.files[0].sha256)
    with pytest.raises(LedgerError, match="not declared"):
        ledger.finish_repository_discovery(
            analysis.analysis_id, witness=artifact.manifest_digest)
    for item in artifact.files:
        ledger.declare_repository_file(
            analysis.analysis_id, item.path, item.sha256)
        ledger.set_repository_file_state(
            analysis.analysis_id, item.path, "EXTRACTED",
            facts_digest="facts:" + item.path)
    ledger.finish_repository_discovery(
        analysis.analysis_id, witness=artifact.manifest_digest)

    # Exact replay is safe; new or changed rows require a new analysis identity.
    ledger.declare_repository_file(
        analysis.analysis_id, "a.py", artifact.files[0].sha256)
    ledger.set_repository_file_state(
        analysis.analysis_id, "a.py", "EXTRACTED", facts_digest="facts:a.py")
    with pytest.raises(InvalidTransition, match="terminal"):
        ledger.declare_repository_file(
            analysis.analysis_id, "extra.py", "0" * 64)
    with pytest.raises(InvalidTransition, match="cannot be rewritten"):
        ledger.set_repository_file_state(
            analysis.analysis_id, "a.py", "ERROR", reason="late mutation")
    assert ledger.class_completeness(
        analysis.analysis_id, 1)["repository"]["complete"]

    stored_artifact = json.loads(ledger._one(
        "SELECT artifact_json FROM analyses WHERE analysis_id=?",
        (analysis.analysis_id,))["artifact_json"])
    stored_artifact["files"][0]["unbound_metadata"] = "forged"
    ledger._db.execute(
        "UPDATE analyses SET artifact_json=? WHERE analysis_id=?",
        (json.dumps(stored_artifact, sort_keys=True, separators=(",", ":")),
         analysis.analysis_id))
    forged_repository = ledger.class_completeness(
        analysis.analysis_id, 1)["repository"]
    assert forged_repository["complete"] is False
    assert any("fields are incomplete or unknown" in reason
               for reason in forged_repository["reasons"])

    _legacy_root, legacy_artifact, legacy = _identities(
        tmp_path, config={"legacy-forgery": True})
    ledger.create_analysis(legacy, legacy_artifact)
    ledger._db.execute(
        "UPDATE analyses SET discovery_state='DISCOVERED',"
        "discovery_witness='LLM says complete' WHERE analysis_id=?",
        (legacy.analysis_id,))
    repository = ledger.class_completeness(
        legacy.analysis_id, 1)["repository"]
    assert repository["complete"] is False
    assert any("not declared" in reason or "not the artifact manifest" in reason
               for reason in repository["reasons"])


def test_enumerable_universe_rejects_rehashed_noncanonical_plan_identity(
        tmp_path):
    ledger, _artifact, analysis = _ledger_with_repository(
        tmp_path, config={"finite-plan-tamper": True})
    finite = _finite_class_universe(1).definition_payload()
    finite["plan_digest"] = "0" * 64
    finite["exhaustion_witness"] = digest_value({
        key: value for key, value in finite.items()
        if key != "exhaustion_witness"
    })
    universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0, {"finite_sir": finite},
        applicable=False, applicability_evidence="empty supplied SIR")

    with pytest.raises(LedgerError, match="plan digest is not canonical"):
        ledger.finish_universe(
            universe, UniverseState.EXHAUSTED,
            witness=finite["exhaustion_witness"])


def test_terminal_universe_definition_cannot_drift_from_its_identity(tmp_path):
    ledger, _artifact, analysis, universe, _member, _generator_state = _analysis(
        tmp_path, expected_candidates=0)
    definition = json.loads(ledger._one(
        "SELECT definition_json FROM universes WHERE universe_id=?",
        (universe,))["definition_json"])
    definition["post_terminal_mutation"] = True
    ledger._db.execute(
        "UPDATE universes SET definition_json=? WHERE universe_id=?",
        (json.dumps(definition, sort_keys=True, separators=(",", ":")),
         universe))

    universe_dimension = ledger.class_completeness(
        analysis.analysis_id, 1)["universe"]
    assert universe_dimension["complete"] is False
    assert any("definition digest is stale" in reason
               for reason in universe_dimension["reasons"])


def test_unattributed_ir_uncertainty_bounds_discovery_not_known_candidate_set(
        tmp_path):
    ledger, artifact, analysis = _ledger_with_repository(
        tmp_path, config={"unattributed-ir": True})
    facts = [SecurityFacts(
        file="app.py", language="python", role="controller",
        sha256=artifact.files[0].sha256,
        unresolved=["dynamic call target could introduce a flow"])]
    finite = enumerate_class_universe(1, facts)
    assert finite.members == ()
    assert len(finite.unresolved_ir) == 1
    universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0,
        {"finite_sir": finite.definition_payload()}, applicable=False,
        applicability_evidence="no selected SQL path in supplied SIR")

    with pytest.raises(InvalidTransition, match="requires BOUNDED_EXHAUSTED"):
        ledger.finish_universe(
            universe, UniverseState.EXHAUSTED,
            witness=finite.exhaustion_witness)
    ledger.finish_universe(
        universe, UniverseState.BOUNDED_EXHAUSTED,
        witness=finite.exhaustion_witness)
    ledger.finish_candidate_generation(
        universe, CandidateGenerationState.BOUNDED_EXHAUSTED,
        witness="all selected finite-SIR members accounted")

    completeness = ledger.class_completeness(analysis.analysis_id, 1)
    assert completeness["universe"]["status"] == "bounded"
    assert completeness["universe"]["complete"] is False
    assert completeness["universe"]["exhaustive"] is False
    assert completeness["candidate"]["status"] == "bounded"
    assert completeness["candidate"]["complete"] is True
    assert completeness["candidate"]["exhaustive"] is False
    assert completeness["resolution"]["complete"] is True
    assert completeness["resolution"]["exhaustive"] is False


def test_selected_unresolved_sir_member_stays_a_candidate_resolution_obligation(
        tmp_path):
    ledger, artifact, analysis = _ledger_with_repository(
        tmp_path, config={"selected-unresolved": True})
    facts = [SecurityFacts(
        file="app.py", language="python", role="controller",
        sha256=artifact.files[0].sha256,
        sinks=[Sink(
            "sink-sql", "sql", "execute", "execute(value)",
            Loc("app.py", 8))],
        flows=[Flow(
            "flow-missing-source", "source-not-in-sir", "sink-sql", "sql",
            loc=Loc("app.py", 8))])]
    finite = enumerate_class_universe(1, facts)
    assert len(finite.members) == 1
    assert finite.members[0].resolution == MemberResolution.UNRESOLVED
    assert finite.unresolved_ir == ()
    universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0,
        {"finite_sir": finite.definition_payload()}, applicable=True,
        applicability_evidence="selected unresolved SQL path")
    member = finite.members[0]
    member_id = ledger.add_universe_member(
        universe, member.member_key, member.ledger_payload(),
        evidence_digest=member.evidence_digest,
        expected_candidates=member.expected_candidates)
    ledger.finish_universe(
        universe, UniverseState.EXHAUSTED,
        witness=finite.exhaustion_witness)
    ledger.declare_candidate(
        analysis.analysis_id, universe, member_id, 1,
        generator="finite-sir-enumerator", generator_version="test-v2",
        candidate_key=member.member_key,
        evidence_digest=member.evidence_digest)
    ledger.finish_candidate_generation(
        universe, CandidateGenerationState.EXHAUSTED,
        witness="selected unresolved member materialized")

    completeness = ledger.class_completeness(analysis.analysis_id, 1)
    assert completeness["universe"]["complete"] is True
    assert completeness["universe"]["exhaustive"] is True
    assert completeness["candidate"]["complete"] is True
    assert completeness["candidate"]["exhaustive"] is True
    assert completeness["resolution"]["complete"] is False


def test_candidate_must_be_planned_before_lease_and_crash_is_resumable(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(tmp_path)
    candidate = _candidate(ledger, analysis, universe, member)
    ledger.finish_candidate_generation(universe, generator_state,
                                       witness="all members materialized")
    leased = ledger.lease_next(analysis.analysis_id, "worker-1", lease_seconds=1)
    assert leased["candidate_id"] == candidate
    assert leased["state"] == CandidateState.LEASED.value

    # Simulate expiry without sleeping. State mutation still requires an event,
    # so only the lease timestamp is changed directly.
    ledger._db.execute(
        "UPDATE candidates SET lease_expires_at='2000-01-01T00:00:00+00:00' "
        "WHERE candidate_id=?", (candidate,))
    assert ledger.reclaim_expired_leases(analysis.analysis_id) == 1
    assert ledger.candidate(candidate)["state"] == CandidateState.PLANNED.value
    assert [e["event_type"] for e in ledger.event_history(candidate)] == [
        "lease", "lease_expired"]


def test_expired_lease_recovery_can_be_scoped_to_worker_owner(tmp_path):
    ledger, _artifact, analysis, universe, member, _generator_state = _analysis(
        tmp_path, expected_candidates=2)
    first = _candidate(
        ledger, analysis, universe, member, key="candidate:first")
    second = _candidate(
        ledger, analysis, universe, member, key="candidate:second")
    ledger.lease_candidate(first, "model-owner")
    ledger.lease_candidate(second, "runtime-owner")
    ledger._db.execute(
        "UPDATE candidates SET lease_expires_at='2000-01-01T00:00:00+00:00' "
        "WHERE candidate_id IN (?,?)", (first, second))

    assert ledger.reclaim_expired_lease_ids(
        analysis.analysis_id, owner="runtime-owner") == (second,)
    assert ledger.candidate(second)["state"] == CandidateState.PLANNED.value
    assert ledger.candidate(first)["state"] == CandidateState.LEASED.value
    assert ledger.reclaim_expired_leases(analysis.analysis_id) == 1
    assert ledger.candidate(first)["state"] == CandidateState.PLANNED.value


def test_expired_and_replaced_lease_tokens_cannot_commit_late_results(tmp_path):
    ledger, _artifact, analysis, universe, member, _generator_state = _analysis(
        tmp_path)
    candidate = _candidate(ledger, analysis, universe, member)
    first = ledger.lease_candidate(candidate, "model-family:first")
    ledger._db.execute(
        "UPDATE candidates SET lease_expires_at='2000-01-01T00:00:00+00:00' "
        "WHERE candidate_id=?", (candidate,))

    with pytest.raises(InvalidTransition, match="expired"):
        ledger.transition_candidate(
            candidate, CandidateState.ERROR, actor_kind="system",
            expected_lease_owner=first["lease_owner"],
            expected_attempt_count=int(first["attempt_count"]),
            idempotency_key="late-before-reclaim")

    assert ledger.reclaim_expired_lease_ids(
        analysis.analysis_id, owner="model-family:first") == (candidate,)
    second = ledger.lease_candidate(candidate, "model-family:second")
    assert int(second["attempt_count"]) == int(first["attempt_count"]) + 1

    with pytest.raises(InvalidTransition, match="fencing token"):
        ledger.transition_candidate(
            candidate, CandidateState.ERROR, actor_kind="system",
            expected_lease_owner=first["lease_owner"],
            expected_attempt_count=int(first["attempt_count"]),
            idempotency_key="stale-after-replacement")

    updated = ledger.transition_candidate(
        candidate, CandidateState.ERROR, actor_kind="system",
        expected_lease_owner=second["lease_owner"],
        expected_attempt_count=int(second["attempt_count"]),
        idempotency_key="current-fenced-result")
    assert updated["state"] == CandidateState.ERROR.value


def test_model_cannot_resolve_and_failure_stays_outstanding(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(tmp_path)
    candidate = _candidate(ledger, analysis, universe, member)
    ledger.finish_candidate_generation(universe, generator_state, witness="done")
    ledger.lease_next(analysis.analysis_id, "worker")
    with pytest.raises(InvalidTransition, match="model"):
        _transition_candidate(ledger,
            candidate, CandidateState.RESOLVED_DEFENDED,
            actor_kind="model", proof={"answer": "finished"},
            resolution_basis="model", idempotency_key="model-finish")
    _transition_candidate(ledger,
        candidate, CandidateState.MALFORMED_RESPONSE,
        actor_kind="system", payload={"error": "not JSON"},
        idempotency_key="malformed")
    assert [x["candidate_id"] for x in
            ledger.unresolved_obligations(analysis.analysis_id)] == [candidate]
    assert ledger.class_completeness(analysis.analysis_id, 1)["resolution"]["complete"] is False


@pytest.mark.parametrize("alias", ["llm", "MODEL", "agent", "unknown"])
def test_actor_aliases_cannot_claim_completion_or_resolution(tmp_path, alias):
    ledger, _artifact, analysis, universe, member, _generator_state = _analysis(
        tmp_path)
    candidate = _candidate(ledger, analysis, universe, member)
    ledger.lease_candidate(candidate, "worker")
    with pytest.raises(LedgerError, match="actor kind"):
        _transition_candidate(ledger,
            candidate, CandidateState.RESOLVED_DEFENDED,
            actor_kind=alias, proof={"claim": "finished"},
            resolution_basis="deterministic",
            idempotency_key="alias-resolution:" + alias)
    with pytest.raises(LedgerError, match="actor kind"):
        ledger.finish_universe(
            universe, UniverseState.EXHAUSTED, witness="claimed", actor_kind=alias)
    with pytest.raises(LedgerError, match="actor kind"):
        begun = ledger.begin_fixed_point_round(
            universe, round_number=1, actor_id="ledger-test")
        ledger.mark_fixed_point(
            universe, FixedPointState.CONVERGED,
            round_id=begun["round_id"], actor_kind=alias,
            actor_id="ledger-test")


def test_resolution_requires_proof_and_presentation_dedup_cannot_resolve(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, expected_candidates=2)
    canonical = _candidate(ledger, analysis, universe, member, key="canonical")
    duplicate = _candidate(ledger, analysis, universe, member, key="alternate-path")
    ledger.finish_candidate_generation(universe, generator_state, witness="two paths")
    ledger.lease_next(analysis.analysis_id, "one")
    with pytest.raises(InvalidTransition, match="proof"):
        _transition_candidate(ledger,
            canonical, CandidateState.RESOLVED_VULNERABLE,
            actor_kind="deterministic", resolution_basis="deterministic",
            idempotency_key="no-proof")
    _transition_candidate(ledger,
        canonical, CandidateState.RESOLVED_VULNERABLE,
        actor_kind="deterministic", proof={"flow": "verified"},
        resolution_basis="deterministic", idempotency_key="canonical-result")
    ledger.lease_next(analysis.analysis_id, "two")
    with pytest.raises(InvalidTransition, match="presentation-only"):
        _transition_candidate(ledger,
            duplicate, CandidateState.RESOLVED_DUPLICATE,
            actor_kind="system", proof={"same-defect": canonical},
            resolution_basis="deterministic", merged_into=canonical,
            idempotency_key="duplicate-result")
    assert ledger.candidate(duplicate)["merged_into"] == ""
    assert ledger._one("SELECT COUNT(*) AS n FROM candidates")["n"] == 2
    assert not ledger.class_completeness(
        analysis.analysis_id, 1)["resolution"]["complete"]
    _transition_candidate(
        ledger, duplicate, CandidateState.RESOLVED_DEFENDED,
        actor_kind="deterministic", proof={"flow": "independently defended"},
        resolution_basis="deterministic", idempotency_key="alternate-result")
    assert ledger.class_completeness(
        analysis.analysis_id, 1)["resolution"]["complete"]


def test_legacy_duplicate_state_remains_an_unresolved_obligation(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, expected_candidates=2)
    canonical = _candidate(ledger, analysis, universe, member, key="canonical")
    duplicate = _candidate(ledger, analysis, universe, member, key="alternate")
    ledger.finish_candidate_generation(universe, generator_state, witness="two paths")
    ledger.lease_candidate(duplicate, "dedup")
    _inject_legacy_duplicate(ledger, duplicate, canonical)

    assert not ledger.class_completeness(
        analysis.analysis_id, 1)["resolution"]["complete"]
    assert {row["candidate_id"] for row in ledger.unresolved_obligations(
        analysis.analysis_id)} == {canonical, duplicate}

    ledger.lease_candidate(canonical, "dedup")
    _transition_candidate(ledger,
        canonical, CandidateState.RESOLVED_VULNERABLE,
        actor_kind="deterministic", proof={"flow": "verified"},
        resolution_basis="deterministic", idempotency_key="root-result")
    assert not ledger.class_completeness(
        analysis.analysis_id, 1)["resolution"]["complete"]
    assert ledger.metrics(analysis.analysis_id)["unresolved_obligations"] == 1
    ledger.requeue(
        duplicate, reason="legacy presentation alias requires independent review",
        idempotency_key="requeue-legacy-duplicate")
    leased = ledger.lease_candidate(duplicate, "legacy-reviewer")
    ledger.transition_candidate(
        duplicate, CandidateState.RESOLVED_DEFENDED,
        actor_kind="deterministic", proof={"independent": True},
        resolution_basis="deterministic",
        expected_lease_owner=leased["lease_owner"],
        expected_attempt_count=int(leased["attempt_count"]),
        idempotency_key="resolve-legacy-duplicate")
    assert ledger.class_completeness(
        analysis.analysis_id, 1)["resolution"]["complete"]


def test_candidate_generation_cannot_finish_with_missing_member(tmp_path):
    ledger, _artifact, _analysis_id, universe, _member, generator_state = _analysis(tmp_path)
    with pytest.raises(LedgerError, match="remain"):
        ledger.finish_candidate_generation(universe, generator_state, witness="claimed done")


def test_terminal_generation_freezes_new_work_but_allows_exact_replay(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path)
    candidate = _candidate(ledger, analysis, universe, member)
    ledger.finish_candidate_generation(
        universe, generator_state, witness="canonical materialization")

    assert ledger.add_universe_member(
        universe, "member:1", {"sir": "x"}, evidence_digest="evidence",
        expected_candidates=1) == member
    assert _candidate(ledger, analysis, universe, member) == candidate
    with pytest.raises(InvalidTransition, match="terminal"):
        ledger.add_universe_member(
            universe, "member:late", {"sir": "late"},
            evidence_digest="late", expected_candidates=1)
    with pytest.raises(InvalidTransition, match="terminal"):
        _candidate(
            ledger, analysis, universe, member, key="candidate:late")

    stored = ledger.current_universe(analysis.analysis_id, 1)
    assert stored["candidate_generation_witness"].startswith(
        '{"analysis_id":')
    ledger._db.execute(
        "UPDATE universes SET candidate_generation_witness=? WHERE universe_id=?",
        ("LLM says every candidate exists", universe))
    candidate_dimension = ledger.class_completeness(
        analysis.analysis_id, 1)["candidate"]
    assert candidate_dimension["complete"] is False
    assert any("certificate" in reason for reason in candidate_dimension["reasons"])


def test_terminal_no_candidate_disposition_replays_exactly_only(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, expected_candidates=0)
    ledger.mark_member_no_candidate(
        member, reason="canonical enumerator proved no candidate",
        proof_digest="no-candidate-proof")
    ledger.finish_candidate_generation(
        universe, generator_state, witness="all members dispositioned")
    ledger.mark_member_no_candidate(
        member, reason="canonical enumerator proved no candidate",
        proof_digest="no-candidate-proof")
    with pytest.raises(InvalidTransition, match="cannot be rewritten"):
        ledger.mark_member_no_candidate(
            member, reason="different explanation",
            proof_digest="no-candidate-proof")


def test_completion_calls_reject_unknown_ids_and_terminal_rewrites(tmp_path):
    ledger, _artifact, _analysis_id, universe, member, generator_state = _analysis(
        tmp_path, fixed=False)
    with pytest.raises(LedgerError, match="unknown analysis"):
        ledger.finish_repository_discovery("missing", witness="none")
    with pytest.raises(LedgerError, match="unknown universe"):
        ledger.finish_universe("missing", UniverseState.EXHAUSTED, witness="none")
    with pytest.raises(LedgerError, match="unknown universe"):
        ledger.finish_candidate_generation(
            "missing", CandidateGenerationState.EXHAUSTED, witness="none")
    with pytest.raises(LedgerError, match="unknown universe"):
        ledger.mark_fixed_point(
            "missing", FixedPointState.CONVERGED, round_id="none",
            actor_id="ledger-test")
    with pytest.raises(LedgerError, match="unknown universe member"):
        ledger.mark_member_no_candidate(
            "missing", reason="none", proof_digest="proof")

    with pytest.raises(InvalidTransition, match="terminal state"):
        ledger.finish_universe(
            universe, UniverseState.FAILED, witness="rewrite")
    ledger.mark_member_no_candidate(
        member, reason="deterministic absence", proof_digest="absence-proof")
    ledger.finish_candidate_generation(
        universe, generator_state, witness="all members dispositioned")
    with pytest.raises(InvalidTransition, match="terminal certificate"):
        ledger.finish_candidate_generation(
            universe, generator_state, witness="different witness")
    begun = ledger.begin_fixed_point_round(
        universe, round_number=1, actor_id="ledger-test")
    ledger.mark_fixed_point(
        universe, FixedPointState.BOUND_EXHAUSTED,
        round_id=begun["round_id"], actor_id="ledger-test", reason="bounded")
    with pytest.raises(InvalidTransition, match="terminal state"):
        ledger.mark_fixed_point(
            universe, FixedPointState.CONVERGED,
            round_id=begun["round_id"], actor_id="ledger-test")


def test_fixed_point_requires_materialization_resolution_and_no_later_fact(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path)
    with pytest.raises(InvalidTransition, match="incomplete prerequisite"):
        _mark_fixed(ledger, universe, FixedPointState.CONVERGED)
    candidate = _candidate(ledger, analysis, universe, member)
    ledger.finish_candidate_generation(universe, generator_state, witness="done")
    with pytest.raises(InvalidTransition, match="incomplete prerequisite"):
        _mark_fixed(ledger, universe, FixedPointState.CONVERGED)
    ledger.lease_candidate(candidate, "deterministic-resolver")
    _transition_candidate(ledger,
        candidate, CandidateState.RESOLVED_DEFENDED,
        actor_kind="deterministic", proof={"sanitizer": "parameterized_query"},
        resolution_basis="deterministic", idempotency_key="resolved-before-fp")
    ledger.add_memory_fact(
        analysis.analysis_id, scope_key="wrapper:query", predicate="wraps_sink",
        value={"sink_kind": "sql"}, evidence_digest="new-wrapper-proof",
        producer="deterministic", invalidates_universes=True)
    with pytest.raises(InvalidTransition, match="OPEN"):
        _mark_fixed(ledger, universe, FixedPointState.CONVERGED)
    replacement = ledger.declare_universe(
        analysis.analysis_id, 1, 1, _definition(1, learned="wrapper"),
        applicable=False,
        supersedes=universe, supersession_reason="wrapper fact invalidated generation 0")
    ledger.finish_universe(
        replacement, UniverseState.EXHAUSTED, witness=_universe_witness(1))
    ledger.finish_candidate_generation(
        replacement, CandidateGenerationState.EXHAUSTED,
        witness="no new members")
    _mark_fixed(
        ledger, replacement, FixedPointState.CONVERGED,
        reason="frontier empty and historical obligation resolved")
    assert ledger.class_completeness(
        analysis.analysis_id, 1)["fixed_point"]["complete"] is True


def test_universe_replacement_preserves_materialized_obligations(tmp_path):
    ledger, _artifact, analysis, universe, member, _generator_state = _analysis(
        tmp_path)
    candidate = _candidate(ledger, analysis, universe, member)
    with pytest.raises(InvalidTransition, match="only one current"):
        ledger.declare_universe(
            analysis.analysis_id, 1, 1, {"new": "universe"}, applicable=True)
    replacement = ledger.declare_universe(
        analysis.analysis_id, 1, 1, {"new": "universe"}, applicable=True,
        supersedes=universe, supersession_reason="new wrapper evidence")
    old = ledger._one("SELECT * FROM universes WHERE universe_id=?", (universe,))
    assert old["state"] == UniverseState.SUPERSEDED.value
    assert old["fixed_point_state"] == FixedPointState.INVALIDATED.value
    assert old["superseded_by"] == replacement
    assert candidate in {r["candidate_id"] for r in
                         ledger.unresolved_obligations(analysis.analysis_id)}
    row = ledger.class_completeness(analysis.analysis_id, 1)
    assert row["generation"] == 1
    assert row["resolution"]["complete"] is False
    events = ledger.event_history(universe)
    superseded = [e for e in events if e["event_type"] == "universe_superseded"]
    assert len(superseded) == 1
    assert '"carried_candidates":1' in superseded[0]["payload_json"]


def test_supersession_cannot_hide_unmaterialized_historical_members(tmp_path):
    ledger, _artifact, analysis, universe, _member, _generator_state = _analysis(
        tmp_path)
    ledger.declare_universe(
        analysis.analysis_id, 1, 1, {"new": "universe"}, applicable=True,
        supersedes=universe, supersession_reason="learned sink wrapper")
    row = ledger.class_completeness(analysis.analysis_id, 1)
    assert row["candidate"]["complete"] is False
    assert any("superseded-universe member" in reason
               for reason in row["candidate"]["reasons"])


def test_ledger_schema_mismatch_fails_closed(tmp_path):
    path = tmp_path / "old.sqlite"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    db.execute("INSERT INTO metadata VALUES('schema','prism-coverage-ledger/0')")
    db.commit()
    db.close()
    with pytest.raises(LedgerError, match="explicit migration"):
        Ledger(str(path))


def test_rows_are_append_only(tmp_path):
    ledger, _artifact, analysis, universe, member, _state = _analysis(tmp_path)
    candidate = _candidate(ledger, analysis, universe, member)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        ledger._db.execute("DELETE FROM candidates WHERE candidate_id=?", (candidate,))
    assert ledger.candidate(candidate)


def test_bounded_class_can_finish_work_but_never_claim_exhaustive(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, class_id=38)
    candidate = _candidate(ledger, analysis, universe, member, class_id=38)
    ledger.finish_candidate_generation(universe, generator_state, witness="bound exhausted")
    ledger.lease_next(analysis.analysis_id, "worker", class_ids=[38])
    _transition_candidate(ledger,
        candidate, CandidateState.RESOLVED_DEFENDED,
        actor_kind="deterministic", proof={"bound": "request API"},
        resolution_basis="deterministic", idempotency_key="bounded-result")
    row = ledger.class_completeness(analysis.analysis_id, 38)
    assert row["universe"]["status"] == "bounded"
    assert row["resolution"]["complete"] is True
    assert row["resolution"]["exhaustive"] is False


def test_stub_class_remains_unsupported_when_applicable_but_not_when_na(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, class_id=24, expected_candidates=0)
    ledger.mark_member_no_candidate(member, reason="stub has no history traversal",
                                    proof_digest="stub-proof")
    ledger.finish_candidate_generation(universe, generator_state, witness="stub returned")
    assert ledger.class_completeness(analysis.analysis_id, 24)["candidate"]["status"] == "unsupported"

    ledger2, _artifact2, analysis2, universe2, member2, generator_state2 = _analysis(
        tmp_path, class_id=24, applicable=False, expected_candidates=0)
    ledger2.mark_member_no_candidate(member2, reason="no git carrier",
                                     proof_digest="carrier-proof")
    ledger2.finish_candidate_generation(universe2, generator_state2,
                                        witness="carrier expression false")
    assert ledger2.class_completeness(analysis2.analysis_id, 24)["candidate"]["complete"]


def test_runtime_admissibility_requires_identity_captures_and_matched_controls(tmp_path):
    ledger, artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, class_id=50)
    candidate = _candidate(ledger, analysis, universe, member, class_id=50)
    ledger.finish_candidate_generation(universe, generator_state, witness="schedule bound")
    ledger.lease_candidate(candidate, "runtime-worker")
    _transition_candidate(ledger,
        candidate, CandidateState.RUNTIME_PENDING,
        actor_kind="system", payload={"runtime": "scheduled"},
        idempotency_key="runtime-pending")
    with pytest.raises(LedgerError, match="not admissible"):
        ledger.record_runtime_experiment(
            experiment_id="bad", analysis_id=analysis.analysis_id,
            candidate_id=candidate, attempt_id="a1", request_digest="request",
            artifact_id=artifact.artifact_id, harness_digest="harness",
            execution_digest="execution", state="completed",
            outcome="not_reproduced", response_digest="response",
            admissible=True)
    # Even a self-consistent projection is not evidence. Admission requires
    # the exact canonical request/response proof revalidated by the ledger.
    with pytest.raises(LedgerError, match="requires"):
        ledger.record_runtime_experiment(
            experiment_id="projection-only", analysis_id=analysis.analysis_id,
            candidate_id=candidate, attempt_id="a2", request_digest="request",
            artifact_id=artifact.artifact_id, harness_digest="harness",
            execution_digest="execution", response_digest="response",
            state="completed", outcome="not_reproduced",
            baseline_status="passed", probe_status="considered-negative",
            control_status="passed", identity_verified=True,
            captures_verified=True, admissible=True)
    assert not ledger.class_completeness(
        analysis.analysis_id, 50)["runtime"]["complete"]
    assert ledger.candidate(candidate)["state"] == CandidateState.RUNTIME_PENDING.value
    # A completed but inadmissible result is measured as inconclusive even if
    # the raw executor outcome looked positive.
    ledger.record_runtime_experiment(
        experiment_id="identity-gap", analysis_id=analysis.analysis_id,
        candidate_id=candidate, attempt_id="a3", request_digest="request-3",
        artifact_id=artifact.artifact_id, harness_digest="harness-3",
        execution_digest="execution-3", response_digest="response-3",
        state="completed", outcome="proven_vulnerable",
        baseline_status="passed", probe_status="hazard-observed",
        control_status="passed", identity_verified=False,
        captures_verified=True, admissible=False)
    runtime_metrics = ledger.metrics(analysis.analysis_id)
    assert runtime_metrics["runtime_escalation_rate"] == 1.0
    assert runtime_metrics["runtime_admissible_rate"] == 0.0
    assert runtime_metrics["runtime_inconclusive_rate"] == 1.0
    assert runtime_metrics["runtime_confirmation_rate"] is None
    assert runtime_metrics["runtime_refutation_rate"] is None


def test_supersession_cannot_hide_historical_runtime_obligations(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, class_id=14)
    candidate = _candidate(
        ledger, analysis, universe, member, class_id=14)
    ledger.finish_candidate_generation(
        universe, generator_state, witness="heuristic source bound")
    ledger.lease_candidate(candidate, "deterministic-resolver")
    _transition_candidate(ledger,
        candidate, CandidateState.RESOLVED_VULNERABLE,
        actor_kind="deterministic", proof={"business_effect": "verified"},
        resolution_basis="deterministic",
        idempotency_key="historical-runtime-resolution")

    replacement = ledger.declare_universe(
        analysis.analysis_id, 14, 1, {"new": "empty universe"},
        applicable=False, supersedes=universe,
        supersession_reason="new evidence removed current source members")
    ledger.finish_universe(
        replacement, UniverseState.HEURISTIC_STOPPED,
        witness="empty current source-side bound")
    ledger.finish_candidate_generation(
        replacement, CandidateGenerationState.HEURISTIC_STOPPED,
        witness="no current candidates")

    completeness = ledger.class_completeness(analysis.analysis_id, 14)
    assert completeness["resolution"]["complete"] is True
    assert completeness["runtime"]["complete"] is False
    assert completeness["runtime"]["reasons"] == [
        "1 runtime obligation(s) lack admissible matched evidence"]


def test_optional_class_runtime_escalation_is_monotonic_in_event_history(
        tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, class_id=2)
    candidate = _candidate(
        ledger, analysis, universe, member, class_id=2)
    ledger.finish_candidate_generation(
        universe, generator_state, witness="finite paths materialized")

    before = ledger.class_completeness(analysis.analysis_id, 2)
    assert before["runtime"]["status"] == "not-required"
    assert before["runtime"]["complete"] is True

    ledger.lease_candidate(candidate, "model-worker")
    _transition_candidate(ledger,
        candidate, CandidateState.NEEDS_RUNTIME,
        actor_kind="system", payload={"model_call_id": "call-1"},
        idempotency_key="optional-runtime-escalation")
    escalated = ledger.class_completeness(analysis.analysis_id, 2)
    assert escalated["runtime"]["status"] == "incomplete"
    assert escalated["runtime"]["complete"] is False
    assert escalated["runtime"]["reasons"] == [
        "1 runtime obligation(s) lack admissible matched evidence",
        "candidate-level runtime obligations: %s" % candidate,
    ]

    # Requeueing and even a later static resolution cannot erase the separate
    # runtime-completeness obligation that was durably declared.
    ledger.requeue(
        candidate, reason="independent deterministic resolver available",
        idempotency_key="optional-runtime-requeue")
    ledger.lease_candidate(candidate, "deterministic-resolver")
    _transition_candidate(ledger,
        candidate, CandidateState.RESOLVED_VULNERABLE,
        actor_kind="deterministic", proof={"rule": "independent proof"},
        resolution_basis="deterministic",
        idempotency_key="optional-runtime-static-resolution")
    resolved = ledger.class_completeness(analysis.analysis_id, 2)
    assert resolved["resolution"]["complete"] is True
    assert resolved["runtime"]["complete"] is False


def test_projection_only_considered_negative_completes_neither_dimension(
        tmp_path):
    ledger, artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, class_id=2)
    candidate = _candidate(
        ledger, analysis, universe, member, class_id=2)
    ledger.finish_candidate_generation(
        universe, generator_state, witness="finite paths materialized")
    ledger.lease_candidate(candidate, "model-worker")
    _transition_candidate(ledger,
        candidate, CandidateState.NEEDS_RUNTIME,
        actor_kind="system", idempotency_key="negative-needs-runtime")
    ledger.requeue(
        candidate, reason="runtime worker acquired obligation",
        idempotency_key="negative-runtime-requeue")
    ledger.lease_candidate(candidate, "runtime-worker")
    _transition_candidate(ledger,
        candidate, CandidateState.RUNTIME_PENDING,
        actor_kind="system", idempotency_key="negative-runtime-pending")
    ledger.plan_runtime_experiment(
        experiment_id="negative-runtime", analysis_id=analysis.analysis_id,
        candidate_id=candidate, attempt_id="attempt-negative",
        request_digest="request-negative", artifact_id=artifact.artifact_id,
        harness_digest="harness-negative",
        execution_digest="execution-negative")
    with pytest.raises(LedgerError, match="requires"):
        ledger.complete_runtime_experiment(
            "negative-runtime", state="completed", outcome="not_reproduced",
            response_digest="response-negative", baseline_status="passed",
            probe_status="considered-negative", control_status="passed",
            identity_verified=True, captures_verified=True, admissible=True)
    _transition_candidate(ledger,
        candidate, CandidateState.RUNTIME_INCONCLUSIVE,
        actor_kind="system", idempotency_key="negative-stays-open")

    completeness = ledger.class_completeness(analysis.analysis_id, 2)
    assert completeness["runtime"]["complete"] is False
    assert completeness["runtime"]["status"] == "incomplete"
    assert completeness["resolution"]["complete"] is False


def test_provider_attempts_are_planned_before_dispatch_and_attribution_is_checked(
        tmp_path):
    ledger, artifact, analysis, universe, member, _generator_state = _analysis(
        tmp_path, class_id=50)
    candidate = _candidate(ledger, analysis, universe, member, class_id=50)
    ledger.lease_candidate(candidate, "runtime-worker")
    _transition_candidate(ledger,
        candidate, CandidateState.RUNTIME_PENDING,
        actor_kind="system", payload={"runtime": "scheduled"},
        idempotency_key="runtime-pending-attempt")

    ledger.plan_runtime_experiment(
        experiment_id="planned-runtime", analysis_id=analysis.analysis_id,
        candidate_id=candidate, attempt_id="attempt-1",
        request_digest="request", artifact_id=artifact.artifact_id,
        harness_digest="harness", execution_digest="execution")
    runtime = ledger._one(
        "SELECT * FROM runtime_experiments WHERE experiment_id='planned-runtime'")
    assert runtime["state"] == "planned"
    assert runtime["admissible"] == 0

    ledger.plan_model_call(
        call_id="planned-model", analysis_id=analysis.analysis_id,
        candidate_id=candidate, class_id=50, model_tier="frontier",
        provider="test", model="m", model_version="1",
        prompt_digest="prompt", escalated=True)
    model_attempt = ledger._one(
        "SELECT * FROM model_calls WHERE call_id='planned-model'")
    assert model_attempt["status"] == "planned"
    with pytest.raises(LedgerError, match="analysis and class"):
        ledger.plan_model_call(
            call_id="wrong-class", analysis_id=analysis.analysis_id,
            candidate_id=candidate, class_id=1, model_tier="frontier",
            provider="test", model="m", model_version="1",
            prompt_digest="prompt")


def test_metrics_keep_recall_stages_precision_cost_and_escalation_separate(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(tmp_path)
    candidate = _candidate(ledger, analysis, universe, member)
    ledger.finish_candidate_generation(universe, generator_state, witness="done")
    ledger.lease_next(analysis.analysis_id, "worker")
    _transition_candidate(ledger,
        candidate, CandidateState.RESOLVED_VULNERABLE,
        actor_kind="deterministic", proof={"flow": "verified"},
        resolution_basis="deterministic", idempotency_key="finding")
    ledger.record_evaluation_observation(
        analysis.analysis_id, truth_key="v1", class_id=1,
        is_vulnerable=True, discovered=True, candidate_generated=True,
        reasoned_vulnerable=True, reported_vulnerable=True)
    ledger.record_evaluation_observation(
        analysis.analysis_id, truth_key="v2", class_id=1,
        is_vulnerable=True, discovered=False, candidate_generated=False,
        reasoned_vulnerable=False, reported_vulnerable=False)
    ledger.record_evaluation_observation(
        analysis.analysis_id, truth_key="clean", class_id=1,
        is_vulnerable=False, discovered=True, candidate_generated=True,
        reasoned_vulnerable=True, reported_vulnerable=True)
    ledger.record_model_call(
        call_id="call", analysis_id=analysis.analysis_id, candidate_id=candidate,
        class_id=1, model_tier="frontier", provider="test", model="m",
        model_version="1", prompt_digest="p", response_digest="r",
        status="accepted", tokens_in=100, tokens_out=25, cost_usd=0.5,
        escalated=True, deterministic_validation="citations verified")
    ledger.record_model_call(
        call_id="cheap-call", analysis_id=analysis.analysis_id,
        candidate_id=candidate, class_id=1, model_tier="efficient",
        provider="test", model="small", model_version="1",
        prompt_digest="p2", response_digest="r2", status="accepted",
        deterministic_validation="citations verified", escalated=False)
    metrics = ledger.metrics(analysis.analysis_id)
    assert metrics["discovery_recall"] == 0.5
    assert metrics["candidate_generation_recall"] == 1.0
    assert metrics["reasoning_recall"] == 1.0
    assert metrics["end_to_end_recall"] == 0.5
    assert metrics["precision"] == 0.5
    assert metrics["false_positives"] == 1
    assert metrics["dollar_cost_per_validated_finding"] == 0.5
    assert metrics["deterministic_resolution_rate"] == 1.0
    assert metrics["deterministic_share_of_resolutions"] == 1.0
    assert metrics["frontier_model_escalation_rate"] == 1.0
    assert metrics["frontier_model_call_share"] == 0.5
    assert metrics["cheap_model_resolution_rate"] == 1.0
    assert metrics["model_usage_by_class"]["1"]["calls"] == 2
    assert metrics["runtime_escalation_rate"] == 0.0
    assert metrics["runtime_inconclusive_rate"] is None


def test_deterministic_rate_uses_all_candidate_obligations(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, expected_candidates=2)
    resolved = _candidate(
        ledger, analysis, universe, member, key="deterministic")
    _candidate(ledger, analysis, universe, member, key="still-planned")
    ledger.finish_candidate_generation(
        universe, generator_state, witness="two obligations materialized")
    ledger.lease_candidate(resolved, "resolver")
    _transition_candidate(ledger,
        resolved, CandidateState.RESOLVED_VULNERABLE,
        actor_kind="deterministic", proof={"flow": "verified"},
        resolution_basis="deterministic", idempotency_key="deterministic-result")

    metrics = ledger.metrics(analysis.analysis_id)
    assert metrics["deterministic_resolution_rate"] == 0.5
    assert metrics["deterministic_share_of_resolutions"] == 1.0
    class_metrics = metrics["candidate_resolution_by_class"]["1"]
    assert class_metrics == {
        "class_id": 1,
        "candidate_obligations": 2,
        "substantively_resolved": 1,
        "deterministically_resolved": 1,
        "substantive_resolution_rate": 0.5,
        "deterministic_resolution_rate": 0.5,
    }
    assert len(metrics["candidate_resolution_by_class"]) == 86


def test_legacy_duplicate_counts_in_model_resolution_denominator(tmp_path):
    ledger, _artifact, analysis, universe, member, generator_state = _analysis(
        tmp_path, expected_candidates=2)
    canonical = _candidate(
        ledger, analysis, universe, member, key="canonical-cheap")
    duplicate = _candidate(
        ledger, analysis, universe, member, key="duplicate-cheap")
    ledger.finish_candidate_generation(
        universe, generator_state, witness="two cheap-model paths")

    for call_id, candidate_id in (("cheap-root", canonical),
                                  ("cheap-alias", duplicate)):
        ledger.record_model_call(
            call_id=call_id, analysis_id=analysis.analysis_id,
            candidate_id=candidate_id, class_id=1,
            model_tier="efficient", provider="test", model="small",
            model_version="1", prompt_digest="prompt-" + call_id,
            response_digest="response-" + call_id, status="accepted",
            escalated=False)

    ledger.lease_candidate(canonical, "resolver")
    _transition_candidate(ledger,
        canonical, CandidateState.RESOLVED_VULNERABLE,
        actor_kind="deterministic", proof={"flow": "verified"},
        resolution_basis="deterministic", idempotency_key="cheap-root-result")
    ledger.lease_candidate(duplicate, "dedup")
    _inject_legacy_duplicate(ledger, duplicate, canonical)

    metrics = ledger.metrics(analysis.analysis_id)
    assert metrics["cheap_model_resolution_rate"] == 0.5
    assert metrics["deterministic_resolution_rate"] == 0.5
    assert metrics["unresolved_obligations"] == 1
