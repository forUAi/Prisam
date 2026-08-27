"""Failure-injection proof for ledger-controlled Crucible validation."""
import json
import os
import subprocess
import sys
import threading

import pytest

from prism.executor import ExecutorClient, RetryPolicy
from prism.fake_crucible import FakeCrucible
from prism.identity import digest_value, identify_analysis, identify_artifact
from prism.ledger import CandidateState, InvalidTransition, Ledger, LedgerError
from prism.protocol import ExecutionRequest, HarnessPackage, ResourceLimits
from prism.registry import CLASS_SPECS, registry_payload
from prism.runtime_worker import (
    RuntimeEvidenceArchive,
    RUNTIME_PROOF_SCHEMA,
    RuntimeWorker,
    RuntimeWorkerError,
)


class WorkerCrash(BaseException):
    """Simulate abrupt process death beyond ordinary exception handling."""


def _world(tmp_path):
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "app.py").write_text(
        "def handler(value):\n    return sink(value)\n", encoding="utf-8")
    artifact = identify_artifact(
        str(repository), ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]}, configuration={},
        analyzer={"version": "runtime-worker-test"},
        registry=registry_payload(), model_policy={"tier": "none"},
        executor_policy={"protocol": "1.1", "executor": "crucible"})
    ledger = Ledger(str(tmp_path / "coverage.sqlite"))
    ledger.create_analysis(analysis, artifact)
    universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0, {"primitive": "taint-flow"},
        applicable=True, applicability_evidence="candidate runtime hypothesis")
    payload = {"file": "app.py", "line": 2, "hypothesis": "hazard observed"}
    evidence_digest = digest_value(payload)
    member = ledger.add_universe_member(
        universe, "runtime-member", payload,
        evidence_digest=evidence_digest, expected_candidates=1)
    candidate = ledger.declare_candidate(
        analysis.analysis_id, universe, member, 1,
        generator=CLASS_SPECS[1].detector,
        generator_version="runtime-worker-test",
        candidate_key="runtime-path", evidence_digest=evidence_digest)
    archive = RuntimeEvidenceArchive(str(tmp_path / "runtime-evidence"))
    return ledger, analysis, artifact, candidate, archive


def _request(candidate, **changes):
    values = {
        "experiment_id": "",
        "finding_id": "",
        "class_id": 1,
        "repo_digest": "",
        "workspace_digest": "",
        "language": "python",
        "harness": HarnessPackage(
            "python", "h.py", {"h.py": "print('candidate probe')\n"}),
        "expected_captures": ["runtime_observation"],
        "required_capabilities": [
            "memory", "pids", "disk", "network-policy"],
        "candidate_id": candidate,
        "timeout_sec": 5,
        "limits": ResourceLimits(build_step_wall_sec=5),
    }
    values.update(changes)
    return ExecutionRequest(**values)


def _client(transport):
    return ExecutorClient(
        transport=transport, retry=RetryPolicy(attempts=1, base_delay_sec=0))


def _rows(ledger, candidate):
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
    """Advance a durable claim deadline without a wall-clock sleep."""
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


def test_crash_after_predispatch_plan_loses_no_candidate_and_resumes(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def crash(point, **_context):
        if point == "after_plan":
            raise WorkerCrash("host interrupted")

    worker = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
        fault_hook=crash)
    with pytest.raises(WorkerCrash):
        worker.process(_request(candidate))

    assert fake.received == []
    assert ledger.candidate(candidate)["state"] == \
        CandidateState.RUNTIME_PENDING.value
    planned = _rows(ledger, candidate)
    assert len(planned) == 1
    assert planned[0]["state"] == "planned"
    assert planned[0]["response_digest"] == ""

    result = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    assert result.status == "resolved"
    assert result.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert len(fake.received) == 1
    completed = _rows(ledger, candidate)[0]
    assert completed["state"] == "completed"
    assert completed["admissible"] == 1
    assert archive.get(result.experiment_id)["response_digest"] == \
        completed["response_digest"]


def test_crash_after_candidate_pending_reuses_first_attempt_identity(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def crash(point, **_context):
        if point == "after_candidate_pending":
            raise WorkerCrash("queue transition committed then process died")

    with pytest.raises(WorkerCrash):
        RuntimeWorker(
            ledger, _client(fake.transport), archive=archive,
            fault_hook=crash).process(_request(candidate))

    pending = ledger.candidate(candidate)
    assert pending["state"] == CandidateState.RUNTIME_PENDING.value
    assert pending["attempt_count"] == 1
    assert _rows(ledger, candidate) == []

    result = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    expected_attempt, expected_experiment = RuntimeWorker._expected_attempt(
        pending, 1)
    assert result.attempt_id == expected_attempt
    assert result.experiment_id == expected_experiment
    assert len(fake.received) == 1


def test_considered_negative_completes_runtime_but_not_resolution(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    result = RuntimeWorker(
        ledger,
        _client(FakeCrucible("security_not_reproduced").transport),
        archive=archive).process(_request(candidate))

    assert result.candidate_state == CandidateState.RUNTIME_INCONCLUSIVE.value
    assert result.status == "outstanding"
    assert result.outcome == "not_reproduced"
    assert result.admissible
    row = ledger.candidate(candidate)
    assert row["resolution_basis"] == ""
    transition = ledger.event_history(candidate)[-1]
    assert transition["actor_kind"] == "executor"
    record = archive.get(result.experiment_id)
    assert record["response"]["outcome"] == "not_reproduced"
    # The protocol never lets a considered negative assert repository safety.
    assert "safe" not in record["response"]


def test_legacy_or_incomplete_positive_stays_runtime_inconclusive(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    result = RuntimeWorker(
        ledger,
        _client(FakeCrucible("proven_vulnerable").transport),
        archive=archive).process(_request(candidate))

    assert result.status == "outstanding"
    assert result.candidate_state == CandidateState.RUNTIME_INCONCLUSIVE.value
    assert not result.admissible
    row = _rows(ledger, candidate)[0]
    assert row["state"] == "completed"
    assert row["admissible"] == 0
    assert candidate in {
        row["candidate_id"]
        for row in ledger.unresolved_obligations(
            ledger.candidate(candidate)["analysis_id"])}


@pytest.mark.parametrize("mutation", [
    {"baseline_status": "failed"},
    {"control_status": "missing"},
    {"captures_verified": False},
    {"cleanup": "partial", "cleanup_report": {}},
    {"artifact_id": "wrong-artifact"},
])
def test_failed_admissibility_arms_never_confirm(mutation, tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def transport(payload, timeout):
        response = json.loads(fake.transport(payload, timeout))
        response.update(mutation)
        return json.dumps(response)

    result = RuntimeWorker(
        ledger, _client(transport), archive=archive,
    ).process(_request(candidate))
    assert not result.admissible
    assert result.candidate_state == CandidateState.RUNTIME_INCONCLUSIVE.value
    assert ledger.candidate(candidate)["state"] not in {
        CandidateState.RESOLVED_VULNERABLE.value,
        CandidateState.RESOLVED_DEFENDED.value,
    }


def test_malformed_executor_response_is_durable_and_resumable(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    client = ExecutorClient(
        transport=lambda _payload, _timeout: "not-json",
        retry=RetryPolicy(attempts=1, base_delay_sec=0))
    result = RuntimeWorker(
        ledger, client, archive=archive).process(_request(candidate))
    assert result.attempt_state == "malformed"
    assert result.candidate_state == CandidateState.MALFORMED_RESPONSE.value
    assert not result.admissible
    assert _rows(ledger, candidate)[0]["response_digest"]


def test_timeout_and_unsupported_are_not_collapsed_into_clean(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)

    def timeout(_payload, _seconds):
        raise TimeoutError("deadline")

    timeout_result = RuntimeWorker(
        ledger,
        ExecutorClient(transport=timeout,
                       retry=RetryPolicy(attempts=1, base_delay_sec=0)),
        archive=archive).process(_request(candidate))
    assert timeout_result.attempt_state == "timeout"
    assert timeout_result.candidate_state == CandidateState.TIMED_OUT.value

    # A retry uses a new durable attempt for the same candidate.
    fake = FakeCrucible("security_proven_vulnerable")

    def unsupported(payload, seconds):
        response = json.loads(fake.transport(payload, seconds))
        response.update({
            "outcome": "unsupported", "build_status": "unsupported",
            "execution_status": "refused", "termination": "not_started",
        })
        return json.dumps(response)

    unsupported_result = RuntimeWorker(
        ledger, _client(unsupported), archive=archive,
    ).process(_request(candidate))
    assert unsupported_result.attempt_state == "unsupported"
    assert unsupported_result.candidate_state == CandidateState.UNSUPPORTED.value
    assert len(_rows(ledger, candidate)) == 2


def test_crash_after_runtime_commit_reconciles_without_reexecution(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def crash(point, **_context):
        if point == "after_runtime_complete":
            raise WorkerCrash("commit acknowledged then process died")

    with pytest.raises(WorkerCrash):
        RuntimeWorker(
            ledger, _client(fake.transport), archive=archive,
            fault_hook=crash).process(_request(candidate))
    assert ledger.candidate(candidate)["state"] == \
        CandidateState.RUNTIME_PENDING.value
    assert _rows(ledger, candidate)[0]["state"] == "completed"
    assert len(fake.received) == 1

    result = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    assert result.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert len(fake.received) == 1

    duplicate = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    assert duplicate.status == "already_terminal"
    assert len(fake.received) == 1


def test_legacy_duplicate_reenters_candidate_bound_runtime_validation(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    _inject_legacy_duplicate(ledger, candidate)
    fake = FakeCrucible("security_proven_vulnerable")

    result = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))

    assert result.status == "resolved"
    assert result.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert len(fake.received) == 1
    history = ledger.event_history(candidate)
    assert any(event["from_state"] == CandidateState.RESOLVED_DUPLICATE.value
               and event["to_state"] == CandidateState.PLANNED.value
               for event in history)


def test_crash_after_archive_commits_same_response_without_reexecution(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def crash(point, **_context):
        if point == "after_archive":
            raise WorkerCrash("response durable but SQLite commit interrupted")

    with pytest.raises(WorkerCrash):
        RuntimeWorker(
            ledger, _client(fake.transport), archive=archive,
            fault_hook=crash).process(_request(candidate))
    submitted = _rows(ledger, candidate)[0]
    assert submitted["state"] == "submitted"
    assert archive.contains(submitted["experiment_id"])
    assert len(fake.received) == 1

    live_claim = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    assert live_claim.status == "busy"
    assert live_claim.candidate_state == CandidateState.RUNTIME_PENDING.value
    assert len(fake.received) == 1

    _expire_submission_claim(ledger, submitted["experiment_id"])
    result = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    assert result.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert result.attempt_state == "completed"
    assert len(fake.received) == 1
    completed = _rows(ledger, candidate)[0]
    assert completed["response_digest"] == \
        archive.get(result.experiment_id)["response_digest"]


def test_submitted_attempt_is_not_blindly_replayed_after_crash(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def crash(point, **_context):
        if point == "after_submit":
            raise WorkerCrash("delivery boundary interrupted")

    with pytest.raises(WorkerCrash):
        RuntimeWorker(
            ledger, _client(fake.transport), archive=archive,
            fault_hook=crash).process(_request(candidate))
    assert _rows(ledger, candidate)[0]["state"] == "submitted"
    assert fake.received == []

    ambiguous = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    assert ambiguous.candidate_state == CandidateState.RUNTIME_PENDING.value
    assert ambiguous.attempt_state == "submitted"
    assert ambiguous.status == "busy"
    assert fake.received == []

    # Repeated recovery cannot infer that the original submitter died rather
    # than remaining live.  It preserves the submitted obligation instead of
    # racing the original execution or inventing a fresh attempt.
    still_ambiguous = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    assert still_ambiguous.candidate_state == CandidateState.RUNTIME_PENDING.value
    assert still_ambiguous.status == "busy"
    assert len(_rows(ledger, candidate)) == 1
    assert fake.received == []

    old_experiment = _rows(ledger, candidate)[0]
    _expire_submission_claim(ledger, old_experiment["experiment_id"])
    retried = RuntimeWorker(
        ledger, _client(fake.transport), archive=archive,
    ).process(_request(candidate))
    assert retried.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert len(_rows(ledger, candidate)) == 2
    assert len(fake.received) == 1


def test_expired_submitter_cannot_complete_after_replacement_retries(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    fake = FakeCrucible("security_proven_vulnerable")

    def crash(point, **_context):
        if point == "after_submit":
            raise WorkerCrash("old submitter disappeared")

    old_worker = RuntimeWorker(
        ledger, _client(fake.transport), owner="runtime-family",
        lease_token="stale", archive=archive, fault_hook=crash)
    with pytest.raises(WorkerCrash):
        old_worker.process(_request(candidate))
    old_experiment = _rows(ledger, candidate)[0]
    _expire_submission_claim(ledger, old_experiment["experiment_id"])

    replacement = RuntimeWorker(
        ledger, _client(fake.transport), owner="runtime-family",
        lease_token="replacement", archive=archive)
    result = replacement.process(_request(candidate))
    assert result.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert _rows(ledger, candidate)[0]["state"] == "failed"
    assert len(_rows(ledger, candidate)) == 2

    with pytest.raises(InvalidTransition, match="expired"):
        ledger.complete_runtime_experiment(
            old_experiment["experiment_id"], state="failed",
            outcome="failed", submission_claim=old_worker.submission_claim)


def test_changed_subject_identity_is_rejected_before_queue_mutation(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    with pytest.raises(RuntimeWorkerError, match="artifact_id"):
        RuntimeWorker(
            ledger,
            _client(FakeCrucible().transport),
            archive=archive).process(
                _request(candidate, artifact_id="another-artifact"))
    assert ledger.candidate(candidate)["state"] == CandidateState.PLANNED.value
    assert _rows(ledger, candidate) == []


def test_default_raw_response_archive_survives_worker_process_exit(tmp_path):
    ledger, _analysis, _artifact, candidate, _unused_archive = _world(tmp_path)
    ledger_path = ledger.path
    ledger.close()
    child = r'''import sys
from prism.executor import ExecutorClient, RetryPolicy
from prism.fake_crucible import FakeCrucible
from prism.ledger import Ledger
from prism.protocol import ExecutionRequest, HarnessPackage, ResourceLimits
from prism.runtime_worker import RuntimeWorker

ledger = Ledger(sys.argv[1])
candidate_id = sys.argv[2]
request = ExecutionRequest(
    experiment_id="", finding_id="", class_id=1,
    repo_digest="", workspace_digest="", language="python",
    harness=HarnessPackage(
        "python", "h.py", {"h.py": "print('candidate probe')\n"}),
    expected_captures=["runtime_observation"],
    required_capabilities=["memory", "pids", "disk", "network-policy"],
    candidate_id=candidate_id, timeout_sec=5,
    limits=ResourceLimits(build_step_wall_sec=5))
client = ExecutorClient(
    transport=FakeCrucible("security_proven_vulnerable").transport,
    retry=RetryPolicy(attempts=1, base_delay_sec=0))
result = RuntimeWorker(ledger, client).process(request)
print(result.experiment_id)
ledger.close()
'''
    completed = subprocess.run(
        [sys.executable, "-c", child, ledger_path, candidate],
        cwd=os.getcwd(), text=True, capture_output=True, check=True)
    experiment_id = completed.stdout.strip().splitlines()[-1]

    reopened = Ledger(ledger_path)
    row = _rows(reopened, candidate)[0]
    detail = json.loads(row["detail"])
    expected_root = os.path.abspath(ledger_path) + ".runtime-evidence"
    assert os.path.dirname(detail["archive_path"]) == expected_root
    record = RuntimeEvidenceArchive(expected_root).get(experiment_id)
    assert record["raw_response"]
    assert json.loads(record["raw_response"])["experiment_id"] == experiment_id
    assert record["response_digest"] == row["response_digest"]
    reopened.close()


def test_admission_is_full_protocol_evidence_and_legacy_boolean_cannot_count(
        tmp_path):
    ledger, analysis, _artifact, candidate, archive = _world(tmp_path)
    result = RuntimeWorker(
        ledger, _client(FakeCrucible("security_proven_vulnerable").transport),
        archive=archive).process(_request(candidate))
    row = _rows(ledger, candidate)[0]
    proof = json.loads(row["detail"])
    assert proof["schema"] == "prism-runtime-admission/1"
    assert proof["request"]["candidate_id"] == candidate
    assert proof["response"]["experiment_id"] == result.experiment_id
    assert ledger.runtime_experiment_admissible(result.experiment_id)
    assert ledger.class_completeness(
        analysis.analysis_id, 1)["runtime"]["complete"]

    # A pre-authority or corrupted row may still contain admissible=1.  Every
    # read path reparses its committed proof, so that historical boolean can no
    # longer complete the runtime dimension or improve the metrics.
    with ledger._tx():
        ledger._db.execute(
            "UPDATE runtime_experiments SET detail='{}' WHERE experiment_id=?",
            (result.experiment_id,))
    assert not ledger.runtime_experiment_admissible(result.experiment_id)
    assert not ledger.class_completeness(
        analysis.analysis_id, 1)["runtime"]["complete"]
    assert ledger.metrics(analysis.analysis_id)["runtime_admissible_rate"] == 0.0


def test_admissible_projection_without_committed_protocol_proof_is_rejected(
        tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)

    def crash(point, **_context):
        if point == "after_plan":
            raise WorkerCrash("leave exact planned attempt")

    with pytest.raises(WorkerCrash):
        RuntimeWorker(
            ledger, _client(FakeCrucible().transport), archive=archive,
            fault_hook=crash).process(_request(candidate))
    experiment = _rows(ledger, candidate)[0]
    assert ledger.submit_runtime_experiment(
        experiment["experiment_id"], claim_token="proof-test-claim",
        claim_seconds=60)
    with pytest.raises(LedgerError, match="admission proof"):
        ledger.complete_runtime_experiment(
            experiment["experiment_id"], state="completed",
            outcome="not_reproduced", response_digest="fabricated-response",
            baseline_status="passed", probe_status="considered-negative",
            control_status="passed", identity_verified=True,
            captures_verified=True, admissible=True,
            submission_claim="proof-test-claim")
    assert not ledger.runtime_experiment_admissible(
        experiment["experiment_id"])


def test_executor_resolution_requires_real_admitted_positive_experiment(tmp_path):
    ledger, _analysis, _artifact, candidate, _archive = _world(tmp_path)
    leased = ledger.lease_candidate(candidate, "fabricating-executor")
    ledger.transition_candidate(
        candidate, CandidateState.RUNTIME_PENDING, actor_kind="system",
        expected_lease_owner="fabricating-executor",
        expected_attempt_count=int(leased["attempt_count"]),
        idempotency_key="fabricated-runtime-pending")
    with pytest.raises(InvalidTransition, match="real admissible"):
        ledger.transition_candidate(
            candidate, CandidateState.RESOLVED_VULNERABLE,
            actor_kind="executor", resolution_basis="runtime",
            proof={
                "schema": RUNTIME_PROOF_SCHEMA,
                "analysis_id": ledger.candidate(candidate)["analysis_id"],
                "candidate_id": candidate,
                "experiment": {"experiment_id": "does-not-exist"},
            }, idempotency_key="fabricated-runtime-resolution")


def test_runtime_worker_never_adopts_active_same_family_lease(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    first = RuntimeWorker(
        ledger, _client(FakeCrucible().transport), owner="runtime-family",
        lease_token="first-instance", archive=archive)
    replacement = RuntimeWorker(
        ledger,
        _client(FakeCrucible("security_proven_vulnerable").transport),
        owner="runtime-family",
        lease_token="replacement-instance", archive=archive)
    ledger.lease_candidate(candidate, first.lease_owner)
    with pytest.raises(InvalidTransition, match="another runtime worker"):
        replacement.process(_request(candidate))
    assert ledger.candidate(candidate)["lease_owner"] == first.lease_owner

    with ledger._tx():
        ledger._db.execute(
            "UPDATE candidates SET lease_expires_at=? WHERE candidate_id=?",
            ("2000-01-01T00:00:00.000000+00:00", candidate))
    with pytest.raises(LedgerError, match="mutually exclusive"):
        ledger.reclaim_expired_lease_ids(
            ledger.candidate(candidate)["analysis_id"],
            owner=first.lease_owner, owner_family="runtime-family")
    assert ledger.reclaim_expired_lease_ids(
        ledger.candidate(candidate)["analysis_id"],
        owner_family="runtime-family") == (candidate,)
    result = replacement.process(_request(candidate))
    assert result.candidate_state == CandidateState.RESOLVED_VULNERABLE.value


def test_atomic_submission_claim_prevents_concurrent_executor_dispatch(tmp_path):
    ledger, _analysis, _artifact, candidate, archive = _world(tmp_path)
    entered = threading.Event()
    release = threading.Event()
    fake = FakeCrucible("security_proven_vulnerable")
    calls = []

    def blocking_transport(payload, timeout):
        calls.append((payload, timeout))
        entered.set()
        assert release.wait(5)
        return fake.transport(payload, timeout)

    first_result = []
    first_error = []

    def first_process():
        try:
            first_result.append(RuntimeWorker(
                ledger, _client(blocking_transport), owner="runtime-family",
                lease_token="first", archive=archive).process(
                    _request(candidate)))
        except BaseException as exc:  # surfaced in the test thread below
            first_error.append(exc)

    thread = threading.Thread(target=first_process)
    thread.start()
    assert entered.wait(5)
    concurrent = RuntimeWorker(
        ledger, _client(blocking_transport), owner="runtime-family",
        lease_token="second", archive=archive).process(_request(candidate))
    assert concurrent.status == "busy"
    assert concurrent.candidate_state == CandidateState.RUNTIME_PENDING.value
    assert len(calls) == 1

    release.set()
    thread.join(5)
    assert not thread.is_alive()
    assert first_error == []
    assert first_result[0].candidate_state == \
        CandidateState.RESOLVED_VULNERABLE.value
    assert len(calls) == 1
