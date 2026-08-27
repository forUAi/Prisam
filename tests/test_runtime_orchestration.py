"""Conservative candidate-derived planning around the durable runtime worker."""
import hashlib
import json
from dataclasses import replace

import pytest

from prism.executor import ExecutorClient, RetryPolicy
from prism.fake_crucible import FakeCrucible
from prism.identity import digest_value, identify_analysis, identify_artifact
from prism.ledger import CandidateState, Ledger
from prism.registry import CLASS_SPECS, registry_payload
from prism.runtime_orchestration import (
    RUNTIME_PLAN_BINDING_SCHEMA,
    RUNTIME_PLAN_REJECTION_SCHEMA,
    RUNTIME_PLAN_SCHEMA,
    RuntimeOrchestrator,
    RuntimePlanner,
)
from prism.runtime_worker import RuntimeEvidenceArchive, RuntimeWorker


class OrchestratorCrash(BaseException):
    """Simulate process death instead of an ordinary provider error."""


def _digest(label):
    return digest_value({"runtime-test": label})


def _matched_plan(class_id=2, **changes):
    common = {
        "observable_digest": _digest("observable"),
        "runtime_configuration_digest": _digest("runtime-configuration"),
        "capture_schema_digest": _digest("capture-schema"),
    }
    plan = {
        "schema": RUNTIME_PLAN_SCHEMA,
        "class_id": class_id,
        "runtime_profile": CLASS_SPECS[class_id].runtime_profile,
        "planner": {"id": "test.candidate-plan", "version": "1"},
        "mechanism": "shell-evaluation-of-candidate-input",
        "candidate_evidence_pointers": ["/flow/sink_kind"],
        "matched_invariants": [
            "artifact-identity", "candidate-subject", "runtime-configuration",
            "observable", "capture-schema",
        ],
        "control_difference": "security-mechanism",
        "arms": {
            "baseline": {
                "arm_id": "baseline", "purpose": "instrumentation-baseline",
                "stimulus_digest": _digest("benign-self-test"),
                "mechanism_digest": _digest("instrument-self-test"), **common,
            },
            "probe": {
                "arm_id": "probe", "purpose": "candidate-probe",
                "stimulus_digest": _digest("same-attack-stimulus"),
                "mechanism_digest": _digest("candidate-shell-mechanism"), **common,
            },
            "control": {
                "arm_id": "control", "purpose": "matched-negative-control",
                "stimulus_digest": _digest("same-attack-stimulus"),
                "mechanism_digest": _digest("argv-separated-control"), **common,
            },
        },
        "harness": {
            "language": "python", "entrypoint": "runner.py",
            "files": {
                "runner.py": (
                    "# deterministic candidate-owned three-arm runner\n"
                    "print('baseline/probe/control observations')\n")},
            "build_files": {}, "install": [],
        },
        "expected_captures": [
            "baseline_observation", "probe_observation", "control_observation"],
        "evidence_requirements": ["mechanism-specific-discriminator"],
        "limits": {
            "wall_clock_sec": 5, "cpu_sec": 5, "memory_mb": 128,
            "pids": 16, "disk_mb": 16, "max_output_bytes": 65536,
            "cpu_pct": 100, "build_step_wall_sec": 5,
        },
        "network": {"mode": "none", "allowlist": [], "justification": ""},
        "timeout_sec": 5,
    }
    plan.update(changes)
    return plan


def _world(tmp_path, *, class_id=2, plan=True, suffix="one",
           ledger=None, analysis=None, artifact=None, member_payload=None,
           committed_evidence=None):
    if ledger is None:
        repository = tmp_path / "repo"
        repository.mkdir()
        (repository / "app.py").write_text(
            "import os\ndef handler(value):\n    return os.system('echo ' + value)\n",
            encoding="utf-8")
        artifact = identify_artifact(
            str(repository), ["app.py"], include_vcs_provenance=False)
        analysis = identify_analysis(
            artifact, scope={"paths": ["app.py"]}, configuration={},
            analyzer={"version": "runtime-orchestration-test"},
            registry=registry_payload(), model_policy={"tier": "none"},
            executor_policy={"protocol": "1.1", "executor": "crucible"})
        ledger = Ledger(str(tmp_path / "coverage.sqlite"))
        ledger.create_analysis(analysis, artifact)
    universe = ledger.current_universe(analysis.analysis_id, class_id)
    if universe is None:
        universe_id = ledger.declare_universe(
            analysis.analysis_id, class_id, 0,
            {"primitive": "candidate-runtime-test"}, applicable=True,
            applicability_evidence="candidate runtime hypothesis")
    else:
        universe_id = universe["universe_id"]
    if member_payload is None:
        payload = {
            "flow": {
                "id": "flow-" + suffix, "source_kind": "http_param",
                "sink_kind": "exec", "file": "app.py", "line": 3,
            },
        }
        if plan:
            payload["runtime_plan"] = _matched_plan(class_id)
    else:
        payload = member_payload
    evidence_digest = digest_value(
        payload if committed_evidence is None else committed_evidence)
    member = ledger.add_universe_member(
        universe_id, "runtime-member-" + suffix, payload,
        evidence_digest=evidence_digest, expected_candidates=1)
    candidate = ledger.declare_candidate(
        analysis.analysis_id, universe_id, member, class_id,
        generator=CLASS_SPECS[class_id].detector or "runtime-suite",
        generator_version="runtime-orchestration-test",
        candidate_key="runtime-path-" + suffix,
        evidence_digest=evidence_digest)
    archive = RuntimeEvidenceArchive(str(tmp_path / ("archive-" + suffix)))
    return ledger, analysis, artifact, candidate, archive


def _client(transport):
    return ExecutorClient(
        transport=transport,
        retry=RetryPolicy(attempts=1, base_delay_sec=0))


def _orchestrator(ledger, archive, transport, *, fault_hook=None):
    worker = RuntimeWorker(
        ledger, _client(transport), archive=archive, fault_hook=fault_hook)
    return RuntimeOrchestrator(ledger, worker)


def _runtime_rows(ledger, candidate):
    with ledger._lock:
        return [dict(row) for row in ledger._db.execute(
            "SELECT * FROM runtime_experiments WHERE candidate_id=? "
            "ORDER BY created_at,experiment_id", (candidate,)).fetchall()]


def _inject_legacy_duplicate(ledger, candidate_id):
    row = ledger.candidate(candidate_id)
    with ledger._tx():
        event_id = ledger._event(
            analysis_id=row["analysis_id"], entity_type="candidate",
            entity_id=candidate_id, event_type="legacy_duplicate_fixture",
            actor_kind="system", from_state=row["state"],
            to_state=CandidateState.RESOLVED_DUPLICATE.value,
            proof_digest="legacy", payload={"merged_into": "historical-root"},
            idempotency_key="legacy-duplicate:" + candidate_id)
        ledger._db.execute(
            "UPDATE candidates SET state=?,merged_into=? WHERE candidate_id=?",
            (CandidateState.RESOLVED_DUPLICATE.value, "historical-root",
             candidate_id))
        ledger._db.execute(
            "UPDATE events SET applied=1 WHERE event_id=?", (event_id,))


def _expire_submission_claim(ledger, experiment_id):
    with ledger._tx():
        event = ledger._one(
            "SELECT * FROM events WHERE entity_type='runtime_experiment' "
            "AND entity_id=? AND event_type IN "
            "('runtime_submission_claimed','runtime_submission_reclaimed') "
            "AND applied=1 ORDER BY created_at DESC,event_id DESC LIMIT 1",
            (experiment_id,))
        payload = json.loads(event["payload_json"])
        payload["expires_at"] = "2000-01-01T00:00:00.000000+00:00"
        ledger._db.execute(
            "UPDATE events SET payload_json=? WHERE event_id=?",
            (json.dumps(payload, sort_keys=True, separators=(",", ":")),
             event["event_id"]))


def test_legacy_duplicate_is_not_terminal_to_runtime_orchestration(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    _inject_legacy_duplicate(ledger, candidate)
    fake = FakeCrucible("security_proven_vulnerable")

    outcome = _orchestrator(
        ledger, archive, fake.transport).process_candidate(candidate)

    assert outcome.status == "resolved"
    assert outcome.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert len(fake.received) == 1


def _mark_needs_runtime(ledger, candidate):
    leased = ledger.lease_candidate(
        candidate, "model-worker",
        idempotency_key="model-runtime-lease:" + candidate)
    ledger.transition_candidate(
        candidate, CandidateState.NEEDS_RUNTIME,
        actor_kind="model", actor_id="bounded-model",
        payload={"runtime_needed": True},
        expected_lease_owner="model-worker",
        expected_attempt_count=int(leased["attempt_count"]),
        idempotency_key="model-needs-runtime:" + candidate)


def test_validated_plan_injects_exact_binding_manifest_before_worker(tmp_path):
    ledger, analysis, artifact, candidate, archive = _world(tmp_path)
    first = RuntimePlanner(ledger).plan(candidate)
    second = RuntimePlanner(ledger).plan(candidate)
    assert first.status == "ready"
    assert first.plan is not None
    assert first.plan.plan_digest == second.plan.plan_digest
    assert first.plan.candidate_id == candidate
    assert first.plan.artifact_id == artifact.artifact_id

    request = first.plan.request
    manifest = json.loads(request.harness.files[".prism/runtime-plan.json"])
    assert manifest["schema"] == RUNTIME_PLAN_BINDING_SCHEMA
    assert manifest["analysis_id"] == analysis.analysis_id
    assert manifest["artifact_id"] == artifact.artifact_id
    assert manifest["candidate_id"] == candidate
    assert manifest["candidate_evidence_digest"] == \
        ledger.candidate(candidate)["evidence_digest"]
    binding_digest = manifest.pop("binding_digest")
    assert binding_digest == digest_value(manifest)
    # The worker, not the planner, fills attempt-dependent identity fields.
    assert request.experiment_id == ""
    assert request.attempt_id == ""
    assert request.execution_digest == ""
    assert request.candidate_id == candidate
    assert request.class_id == 2


def test_plan_and_pointers_are_scoped_to_exact_committed_evidence_subtree(
        tmp_path):
    committed = {
        "flow": {
            "id": "nested-flow", "source_kind": "http_param",
            "sink_kind": "exec", "file": "app.py", "line": 3,
        },
        "experiment": {"runtime_plan": _matched_plan()},
    }
    envelope = {
        "schema": "candidate-envelope/1",
        "identity": {"not-evidence": True},
        "evidence": committed,
    }
    ledger, _analysis, _artifact, candidate, _archive = _world(
        tmp_path, member_payload=envelope, committed_evidence=committed)
    decision = RuntimePlanner(ledger).plan(candidate)
    assert decision.status == "ready"
    assert decision.plan is not None
    manifest = json.loads(
        decision.plan.request.harness.files[".prism/runtime-plan.json"])
    assert manifest["runtime_plan_pointer"] == \
        "/evidence/experiment/runtime_plan"
    assert manifest["candidate_evidence_pointers"] == ["/flow/sink_kind"]


def test_plan_outside_exact_committed_evidence_is_absent(tmp_path):
    committed = {
        "flow": {
            "id": "committed-flow", "source_kind": "http_param",
            "sink_kind": "exec", "file": "app.py", "line": 3,
        },
    }
    envelope = {
        "evidence": committed,
        "runtime_plan": _matched_plan(),
    }
    ledger, _analysis, _artifact, candidate, archive = _world(
        tmp_path, member_payload=envelope, committed_evidence=committed)
    calls = []
    result = _orchestrator(
        ledger, archive,
        lambda payload, timeout: calls.append((payload, timeout))
    ).process_candidate(candidate)
    assert result.status == "unsupported"
    assert result.candidate_state == CandidateState.UNSUPPORTED.value
    assert "no exact matched runtime plan" in result.reason
    assert calls == []


@pytest.mark.parametrize("malformed", [None, [], "not-an-object", 7])
def test_non_object_runtime_plan_inside_committed_evidence_is_invalid(
        malformed, tmp_path):
    payload = {
        "flow": {"sink_kind": "exec"},
        "runtime_plan": malformed,
    }
    ledger, _analysis, _artifact, candidate, archive = _world(
        tmp_path, member_payload=payload)
    result = _orchestrator(
        ledger, archive,
        lambda _payload, _timeout: pytest.fail("transport was called")
    ).process_candidate(candidate)
    assert result.status == "invalid"
    assert result.candidate_state == CandidateState.ERROR.value
    assert result.reason == "runtime_plan must be an object"


def test_multiple_runtime_plans_anywhere_in_committed_evidence_are_invalid(
        tmp_path):
    plan = _matched_plan()
    payload = {
        "flow": {"sink_kind": "exec"},
        "runtime_plan": plan,
        "nested": {"runtime_plan": json.loads(json.dumps(plan))},
    }
    ledger, _analysis, _artifact, candidate, archive = _world(
        tmp_path, member_payload=payload)
    result = _orchestrator(
        ledger, archive,
        lambda _payload, _timeout: pytest.fail("transport was called")
    ).process_candidate(candidate)
    assert result.status == "invalid"
    assert result.candidate_state == CandidateState.ERROR.value
    assert result.reason == \
        "candidate evidence contains multiple runtime plans"


def test_evidence_pointer_cannot_name_plan_ancestor(tmp_path):
    plan = _matched_plan(candidate_evidence_pointers=["/bundle"])
    payload = {
        "bundle": {
            "flow": {"sink_kind": "exec"},
            "runtime_plan": plan,
        },
    }
    ledger, _analysis, _artifact, candidate, archive = _world(
        tmp_path, member_payload=payload)
    result = _orchestrator(
        ledger, archive,
        lambda _payload, _timeout: pytest.fail("transport was called")
    ).process_candidate(candidate)
    assert result.status == "invalid"
    assert result.candidate_state == CandidateState.ERROR.value
    assert "cannot cite itself" in result.reason


def test_dispatch_persists_exact_attempt_before_transport(tmp_path):
    ledger, analysis, artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def transport(payload, timeout):
        request = json.loads(payload)
        rows = _runtime_rows(ledger, candidate)
        assert len(rows) == 1
        assert rows[0]["state"] == "submitted"
        assert rows[0]["request_digest"] == hashlib.sha256(json.dumps(
            request, sort_keys=True, default=str).encode()).hexdigest()
        assert ledger.candidate(candidate)["state"] == \
            CandidateState.RUNTIME_PENDING.value
        assert request["analysis_id"] == analysis.analysis_id
        assert request["artifact_id"] == artifact.artifact_id
        assert request["candidate_id"] == candidate
        assert request["subject_digest"] == artifact.manifest_digest
        manifest = json.loads(
            request["harness"]["files"][".prism/runtime-plan.json"])
        assert manifest["candidate_id"] == candidate
        return fake.transport(payload, timeout)

    result = _orchestrator(ledger, archive, transport).process_candidate(candidate)
    assert result.status == "resolved"
    assert result.admissible
    assert result.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert len(fake.received) == 1


def test_absent_plan_is_durable_idempotent_and_never_calls_transport(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(
        tmp_path, plan=False)
    calls = []

    def transport(payload, timeout):
        calls.append((payload, timeout))
        raise AssertionError("unsupported plan reached transport")

    orchestrator = _orchestrator(ledger, archive, transport)
    first = orchestrator.process_candidate(candidate)
    events_after_first = list(ledger.event_history(candidate))
    attempts_after_first = ledger.candidate(candidate)["attempt_count"]
    second = orchestrator.process_candidate(candidate)
    assert first.status == second.status == "unsupported"
    assert first.decision_digest == second.decision_digest
    assert first.candidate_state == second.candidate_state == \
        CandidateState.UNSUPPORTED.value
    assert ledger.event_history(candidate) == events_after_first
    assert ledger.candidate(candidate)["attempt_count"] == attempts_after_first == 1
    assert _runtime_rows(ledger, candidate) == []
    assert calls == []
    payload = json.loads(events_after_first[-1]["payload_json"])
    assert payload["schema"] == RUNTIME_PLAN_REJECTION_SCHEMA
    assert payload["transport_called"] is False
    assert payload["not_a_safety_claim"] is True


def test_same_family_orchestrator_never_adopts_an_active_rejection_lease(
        tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(
        tmp_path, plan=False)
    worker = RuntimeWorker(
        ledger,
        _client(lambda _payload, _timeout: pytest.fail("transport was called")),
        owner="runtime-family", lease_token="worker", archive=archive)
    first = RuntimeOrchestrator(
        ledger, worker, owner="orchestrator-family", lease_token="first")
    replacement = RuntimeOrchestrator(
        ledger, worker, owner="orchestrator-family", lease_token="replacement")
    leased = ledger.lease_candidate(candidate, first.lease_owner)

    busy = replacement.process_candidate(candidate)
    assert busy.status == "busy"
    assert ledger.candidate(candidate)["lease_owner"] == first.lease_owner
    assert ledger.candidate(candidate)["attempt_count"] == leased["attempt_count"]

    completed = first.process_candidate(candidate)
    assert completed.status == "unsupported"
    assert completed.candidate_state == CandidateState.UNSUPPORTED.value


def test_bound_manifest_and_request_are_reverified_before_worker(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    canonical = RuntimePlanner(ledger)

    class TamperingPlanner:
        def plan(self, candidate_id):
            decision = canonical.plan(candidate_id)
            assert decision.plan is not None
            decision.plan.request.harness.files["runner.py"] += \
                "print('changed after planning')\n"
            return decision

    calls = []
    worker = RuntimeWorker(
        ledger,
        _client(lambda payload, timeout: calls.append((payload, timeout))),
        archive=archive)
    result = RuntimeOrchestrator(
        ledger, worker, planner=TamperingPlanner()).process_candidate(candidate)
    assert result.status == "invalid"
    assert result.candidate_state == CandidateState.ERROR.value
    assert "changed after validation" in result.reason
    assert calls == []
    assert _runtime_rows(ledger, candidate) == []


@pytest.mark.parametrize("changed_digest", [
    "decision_digest", "plan_digest", "binding_digest",
])
def test_custom_planner_must_match_fresh_canonical_digests(
        changed_digest, tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    canonical = RuntimePlanner(ledger)

    class DivergentPlanner:
        def plan(self, candidate_id):
            decision = canonical.plan(candidate_id)
            assert decision.plan is not None
            if changed_digest == "decision_digest":
                return replace(
                    decision, decision_digest=_digest("foreign-decision"))
            changed_plan = replace(
                decision.plan,
                **{changed_digest: _digest("foreign-" + changed_digest)})
            return replace(decision, plan=changed_plan)

    calls = []
    worker = RuntimeWorker(
        ledger,
        _client(lambda payload, timeout: calls.append((payload, timeout))),
        archive=archive)
    result = RuntimeOrchestrator(
        ledger, worker, planner=DivergentPlanner()).process_candidate(candidate)
    assert result.status == "invalid"
    assert result.candidate_state == CandidateState.ERROR.value
    assert changed_digest in result.reason
    assert calls == []
    assert _runtime_rows(ledger, candidate) == []


def test_invalid_unmatched_control_is_error_once_without_transport(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    context = ledger.candidate_context(candidate)
    payload = context["member_payload"]
    # Candidate/member bytes are immutable; create a second candidate whose
    # embedded plan changes the payload instead of the security mechanism.
    bad_plan = _matched_plan()
    bad_plan["arms"]["control"]["stimulus_digest"] = _digest("other-payload")
    old_candidate = candidate

    universe = ledger.current_universe(
        context["analysis_id"], context["class_id"])["universe_id"]
    bad_payload = {"flow": dict(payload["flow"]), "runtime_plan": bad_plan}
    bad_payload["flow"]["id"] = "bad-flow"
    bad_digest = digest_value(bad_payload)
    member = ledger.add_universe_member(
        universe, "bad-control-member", bad_payload,
        evidence_digest=bad_digest, expected_candidates=1)
    candidate = ledger.declare_candidate(
        context["analysis_id"], universe, member, 2,
        generator=CLASS_SPECS[2].detector,
        generator_version="runtime-orchestration-test",
        candidate_key="bad-control", evidence_digest=bad_digest)
    calls = []
    orchestrator = _orchestrator(
        ledger, archive,
        lambda payload, timeout: calls.append((payload, timeout)))
    first = orchestrator.process_candidate(candidate)
    event_count = len(ledger.event_history(candidate))
    second = orchestrator.process_candidate(candidate)
    assert first.status == second.status == "invalid"
    assert first.candidate_state == second.candidate_state == \
        CandidateState.ERROR.value
    assert first.decision_digest == second.decision_digest
    assert len(ledger.event_history(candidate)) == event_count
    assert calls == []
    assert _runtime_rows(ledger, candidate) == []
    assert ledger.candidate(old_candidate)["state"] == CandidateState.PLANNED.value


@pytest.mark.parametrize("class_id,code", [
    (1, "registry_runtime_not_implemented"),
    (5, "runtime_strategy_not_crucible"),
    (50, "scheduled_execution_unsupported"),
])
def test_registry_or_protocol_unsupported_class_never_dispatches(
        class_id, code, tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(
        tmp_path, class_id=class_id)
    calls = []
    orchestrator = _orchestrator(
        ledger, archive,
        lambda payload, timeout: calls.append((payload, timeout)))
    decision = RuntimePlanner(ledger).plan(candidate)
    result = orchestrator.process_candidate(candidate)
    assert decision.code == code
    assert result.candidate_state == CandidateState.UNSUPPORTED.value
    assert calls == []
    assert _runtime_rows(ledger, candidate) == []


def test_build_failure_remains_an_unresolved_error(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("failed")
    result = _orchestrator(
        ledger, archive, fake.transport).process_candidate(candidate)
    assert len(fake.received) == 1
    assert result.status == "outstanding"
    assert not result.admissible
    assert result.attempt_state == "failed"
    assert result.candidate_state == CandidateState.ERROR.value
    assert ledger.candidate(candidate)["resolution_basis"] == ""


def test_transport_timeout_remains_resumable_and_non_safe(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)

    def timeout(_payload, _seconds):
        raise TimeoutError("whole job deadline")

    result = _orchestrator(
        ledger, archive, timeout).process_candidate(candidate)
    assert result.status == "outstanding"
    assert not result.admissible
    assert result.attempt_state == "timeout"
    assert result.candidate_state == CandidateState.TIMED_OUT.value
    assert ledger.candidate(candidate)["resolution_basis"] == ""


@pytest.mark.parametrize("mutation", [
    {"control_status": "missing"},
    {"captures_verified": False},
    {"cleanup": "partial", "cleanup_report": {}},
    {"artifact_id": "wrong-artifact"},
])
def test_incomplete_control_capture_cleanup_or_identity_never_resolves(
        mutation, tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def transport(payload, timeout):
        response = json.loads(fake.transport(payload, timeout))
        response.update(mutation)
        return json.dumps(response)

    result = _orchestrator(
        ledger, archive, transport).process_candidate(candidate)
    assert len(fake.received) == 1
    assert result.status == "outstanding"
    assert not result.admissible
    assert result.candidate_state == CandidateState.RUNTIME_INCONCLUSIVE.value
    assert ledger.candidate(candidate)["resolution_basis"] == ""
    assert candidate in {
        row["candidate_id"] for row in
        ledger.unresolved_obligations(ledger.candidate(candidate)["analysis_id"])}


def test_archived_response_recovers_idempotently_without_reexecution(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def crash(point, **_context):
        if point == "after_archive":
            raise OrchestratorCrash("response durable before ledger projection")

    with pytest.raises(OrchestratorCrash):
        _orchestrator(
            ledger, archive, fake.transport,
            fault_hook=crash).process_candidate(candidate)
    assert len(fake.received) == 1
    assert _runtime_rows(ledger, candidate)[0]["state"] == "submitted"

    live_claim = _orchestrator(
        ledger, archive, fake.transport).process_candidate(candidate)
    assert live_claim.status == "busy"
    _expire_submission_claim(
        ledger, _runtime_rows(ledger, candidate)[0]["experiment_id"])
    recovered = _orchestrator(
        ledger, archive, fake.transport).process_candidate(candidate)
    duplicate = _orchestrator(
        ledger, archive, fake.transport).process_candidate(candidate)
    assert recovered.status == "resolved"
    assert recovered.admissible
    assert duplicate.status == "already_terminal"
    assert len(fake.received) == 1
    assert len(_runtime_rows(ledger, candidate)) == 1


def test_batch_limit_reports_every_unprocessed_runtime_obligation(tmp_path):
    ledger, analysis, artifact, first, first_archive = _world(
        tmp_path, suffix="first")
    ledger, _analysis, _artifact, second, _second_archive = _world(
        tmp_path, suffix="second", ledger=ledger, analysis=analysis,
        artifact=artifact)
    for candidate in (first, second):
        leased = ledger.lease_candidate(
            candidate, "model-worker",
            idempotency_key="model-runtime-lease:" + candidate)
        ledger.transition_candidate(
            candidate, CandidateState.NEEDS_RUNTIME,
            actor_kind="model", actor_id="bounded-model",
            payload={"runtime_needed": True},
            expected_lease_owner="model-worker",
            expected_attempt_count=int(leased["attempt_count"]),
            idempotency_key="model-needs-runtime:" + candidate)
    fake = FakeCrucible("security_proven_vulnerable")
    batch = _orchestrator(
        ledger, first_archive, fake.transport).run_pending(
            analysis.analysis_id, limit=1)
    assert batch.eligible_total == 2
    assert len(batch.outcomes) == 1
    assert batch.outcomes[0].status == "resolved"
    assert batch.unprocessed_candidate_ids == (second,)
    assert ledger.candidate(second)["state"] == CandidateState.NEEDS_RUNTIME.value
    assert len(fake.received) == 1


def test_run_pending_recovers_expired_runtime_lease_and_preserves_optional_work(
        tmp_path):
    ledger, analysis, artifact, expired, expired_archive = _world(
        tmp_path, suffix="expired")
    ledger, _analysis, _artifact, future, _future_archive = _world(
        tmp_path, suffix="future", ledger=ledger, analysis=analysis,
        artifact=artifact)
    orchestrator = _orchestrator(
        ledger, expired_archive,
        FakeCrucible("security_proven_vulnerable").transport)

    for candidate in (expired, future):
        _mark_needs_runtime(ledger, candidate)
        ledger.requeue(
            candidate, reason="simulate runtime worker preparation",
            idempotency_key="test-runtime-requeue:" + candidate)
        ledger.lease_candidate(
            candidate, orchestrator.worker.owner,
            idempotency_key="test-runtime-lease:" + candidate)
    with ledger._tx():
        ledger._db.execute(
            "UPDATE candidates SET lease_expires_at=? WHERE candidate_id=?",
            ("2000-01-01T00:00:00.000000+00:00", expired))

    batch = orchestrator.run_pending(analysis.analysis_id)
    assert batch.eligible_total == 1
    assert [item.candidate_id for item in batch.outcomes] == [expired]
    assert batch.outcomes[0].status == "resolved"
    assert ledger.candidate(expired)["state"] == \
        CandidateState.RESOLVED_VULNERABLE.value
    future_row = ledger.candidate(future)
    assert future_row["state"] == CandidateState.LEASED.value
    assert future_row["lease_owner"] == orchestrator.worker.owner


def test_run_pending_retries_runtime_transient_only_on_explicit_resume(tmp_path):
    ledger, analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")
    calls = []

    def timeout_once(payload, timeout):
        calls.append((payload, timeout))
        if len(calls) == 1:
            raise TimeoutError("transient runtime timeout")
        return fake.transport(payload, timeout)

    orchestrator = _orchestrator(ledger, archive, timeout_once)
    first = orchestrator.process_candidate(candidate)
    assert first.candidate_state == CandidateState.TIMED_OUT.value
    default_batch = orchestrator.run_pending(analysis.analysis_id)
    assert default_batch.eligible_total == 0
    assert default_batch.outcomes == ()
    assert len(calls) == 1

    resumed = orchestrator.run_pending(
        analysis.analysis_id, resume_runtime_work=True)
    assert resumed.eligible_total == 1
    assert resumed.outcomes[0].status == "resolved"
    assert len(calls) == 2


def test_run_pending_does_not_retry_unsupported_even_on_resume(tmp_path):
    ledger, analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("unsupported")
    orchestrator = _orchestrator(ledger, archive, fake.transport)
    first = orchestrator.process_candidate(candidate)
    assert first.candidate_state == CandidateState.UNSUPPORTED.value
    assert len(_runtime_rows(ledger, candidate)) == 1

    default_batch = orchestrator.run_pending(analysis.analysis_id)
    resumed_batch = orchestrator.run_pending(
        analysis.analysis_id, resume_runtime_work=True)
    assert default_batch.eligible_total == resumed_batch.eligible_total == 0
    assert default_batch.outcomes == resumed_batch.outcomes == ()
    assert len(fake.received) == 1
