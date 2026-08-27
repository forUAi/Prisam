"""Production derivation for the bounded class-2 runtime vertical."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from prism.compiler import compile_repository
from prism.executor import ExecutorClient, RetryPolicy
from prism.identity import digest_value
from prism.ledger import Ledger
from prism.llm import NullLLM
from prism.protocol import ExecutionResponse
from prism.registry import CLASS_SPECS, RuntimeSupport
from prism.runtime_command import (
    COMMAND_CONFIG_PATH,
    COMMAND_RUNNER_SHA256,
    COMMAND_RUNNER_SOURCE,
)
from prism.runtime_orchestration import RuntimeOrchestrator, RuntimePlanner
from prism.runtime_worker import RuntimeEvidenceArchive, RuntimeWorker


LIMITATION = (
    "admissible runtime proof is implemented only for a self-contained Python "
    "module with exact `import subprocess` plus one one-parameter function "
    "returning `subprocess.run(\"echo \" + parameter, shell=True, "
    "capture_output=True, text=True).stdout`; every other command candidate "
    "retains an explicit absent-plan obligation"
)
CRUCIBLE_PINNED_RUNNER_SHA256 = \
    "7585fdc63ce5218c723c35119daf4b6913bafa9f73cd8b879e2a3a2963232ee1"


def _compile(tmp_path, source):
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "app.py").write_text(source, encoding="utf-8")
    ledger_path = tmp_path / "coverage.sqlite3"
    result = compile_repository(
        str(repository), ledger_path=str(ledger_path), llm=NullLLM(), model_routes=(),
        only_classes={2}, prove_findings=False)
    return repository, ledger_path, result


def _class2_candidate(ledger, analysis_id):
    row = ledger._one(
        "SELECT * FROM candidates WHERE analysis_id=? AND class_id=?",
        (analysis_id, 2))
    assert row is not None
    return dict(row)


def test_registry_and_rendered_matrix_pin_the_bounded_runtime_claim():
    spec = CLASS_SPECS[2]
    assert spec.runtime_support == RuntimeSupport.BOUNDED_IMPLEMENTED
    assert spec.limitation == LIMITATION
    matrix = (Path(__file__).parents[1] /
              "VULNERABILITY-CLASS-MATRIX.md").read_text(encoding="utf-8")
    row = next(line for line in matrix.splitlines()
               if line.startswith("| 2 Command Injection |"))
    assert "bounded-implemented" in row
    assert LIMITATION in row
    # This literal is the independent Crucible-side content pin. A runner edit
    # must update both repositories deliberately; recomputing only PRISM's
    # module constant is not enough to make the contract drift silently.
    assert COMMAND_RUNNER_SHA256 == CRUCIBLE_PINNED_RUNNER_SHA256


def test_compiler_embeds_one_candidate_bound_exact_subject_plan(tmp_path):
    source = (
        "import subprocess\n\n"
        "def handler(value):\n"
        "    return subprocess.run(\"echo \" + value, shell=True, "
        "capture_output=True, text=True).stdout\n"
    )
    repository, ledger_path, result = _compile(tmp_path, source)
    with Ledger(str(ledger_path)) as ledger:
        candidate = _class2_candidate(ledger, result.stats["analysis_id"])
        context = ledger.candidate_context(candidate["candidate_id"])
        evidence = context["member_payload"]["evidence"]
        assert evidence["runtime_plan_derivation"]["status"] == "ready"
        assert evidence["runtime_plan"]["planner"] == {
            "id": "prism.runtime.command-injection", "version": "1"}
        decision = RuntimePlanner(ledger).plan(candidate["candidate_id"])
        assert decision.status == "ready"
        harness = decision.plan.request.harness
        assert harness.entrypoint == "runner.py"
        assert harness.files["runner.py"] == COMMAND_RUNNER_SOURCE
        assert harness.files["subject.py"] == source
        config = json.loads(harness.files[COMMAND_CONFIG_PATH])
        assert config["runner_sha256"] == COMMAND_RUNNER_SHA256
        assert config["artifact"]["artifact_id"] == result.stats["artifact_id"]
        assert config["target"]["repository_path"] == "app.py"
        assert config["target"]["function"] == "handler"
        assert config["stimulus"] == {
            "payload": "$((6607*3))", "expected_marker": "19821"}
    assert (repository / "app.py").read_text(encoding="utf-8") == source


def test_non_exact_or_marker_fabricating_subject_gets_no_runtime_authority(
        tmp_path):
    source = (
        "import subprocess\n\n"
        "def handler(value):\n"
        "    if value:\n"
        "        return \"19821\"\n"
        "    return subprocess.run(\"echo \" + value, shell=True, "
        "capture_output=True, text=True).stdout\n"
    )
    _repository, ledger_path, result = _compile(tmp_path, source)
    with Ledger(str(ledger_path)) as ledger:
        candidate = _class2_candidate(ledger, result.stats["analysis_id"])
        context = ledger.candidate_context(candidate["candidate_id"])
        evidence = context["member_payload"]["evidence"]
        derivation = evidence["runtime_plan_derivation"]
        assert derivation["status"] == "unsupported"
        assert "exactly one return" in derivation["reason"]
        assert "runtime_plan" not in evidence
        decision = RuntimePlanner(ledger).plan(candidate["candidate_id"])
        assert decision.status == "unsupported"
        assert decision.code == "candidate_plan_absent"
        # Absence of an admissible bounded plan does not erase or resolve work.
        assert ledger.candidate(candidate["candidate_id"])["state"] == "PLANNED"


def test_invalidating_memory_replan_preserves_exact_class2_runtime_authority(
        tmp_path):
    source = (
        "import subprocess\n\n"
        "def handler(value):\n"
        "    return subprocess.run(\"echo \" + value, shell=True, "
        "capture_output=True, text=True).stdout\n"
    )
    repository, ledger_path, first = _compile(tmp_path, source)
    analysis_id = first.stats["analysis_id"]
    with Ledger(str(ledger_path)) as ledger:
        old = ledger.current_universe(analysis_id, 2)
        candidate = _class2_candidate(ledger, analysis_id)
        before = ledger.candidate_context(candidate["candidate_id"])
        runtime_plan_evidence_digest = digest_value(
            before["member_payload"]["evidence"]["runtime_plan"])
        before_decision = RuntimePlanner(ledger).plan(candidate["candidate_id"])
        assert before_decision.status == "ready"
        plan_digest = before_decision.plan.plan_digest
        ledger.add_memory_fact(
            analysis_id, scope_key="test:class2-replan",
            predicate="test.invalidating_observation",
            value={"reason": "exercise fixed-point runtime augmentation"},
            evidence_digest=digest_value("class2-replan"),
            producer="tests.runtime-command", invalidates_universes=True)
        assert ledger.current_universe(
            analysis_id, 2)["fixed_point_state"] == "INVALIDATED"

    second = compile_repository(
        str(repository), ledger_path=str(ledger_path), llm=NullLLM(),
        model_routes=(), only_classes={2}, prove_findings=False)
    assert second.stats["analysis_id"] == analysis_id
    with Ledger(str(ledger_path)) as ledger:
        current = ledger.current_universe(analysis_id, 2)
        assert current["generation"] == old["generation"] + 1
        definition = json.loads(current["definition_json"])["class_definition"]
        assert definition["security_memory_review"]["facts"]
        selected = definition["finite_sir"]["selected_members"]
        assert before["member_key"] in {
            row["member_key"] for row in selected}
        after = ledger.candidate_context(candidate["candidate_id"])
        assert digest_value(after["member_payload"]["evidence"][
            "runtime_plan"]) == runtime_plan_evidence_digest
        decision = RuntimePlanner(ledger).plan(candidate["candidate_id"])
        assert decision.status == "ready"
        assert decision.plan.plan_digest == plan_digest
        reviews = ledger._db.execute(
            "SELECT candidate_id FROM candidates WHERE analysis_id=? AND "
            "class_id=2 AND generator='security-memory-review'",
            (analysis_id,)).fetchall()
        assert len(reviews) == 1
        assert current["candidate_generation_state"] == "EXHAUSTED"
        assert current["fixed_point_state"] == "BOUND_EXHAUSTED"


def test_explicit_target_crash_stays_a_resumable_candidate_obligation(tmp_path):
    source = (
        "import subprocess\n\n"
        "def handler(value):\n"
        "    return subprocess.run(\"echo \" + value, shell=True, "
        "capture_output=True, text=True).stdout\n"
    )
    _repository, ledger_path, result = _compile(tmp_path, source)

    def target_crash(payload, _timeout):
        request = json.loads(payload)
        request_digest = hashlib.sha256(json.dumps(
            request, sort_keys=True, default=str).encode()).hexdigest()
        response = ExecutionResponse(
            experiment_id=request["experiment_id"], outcome="failed",
            executor="crucible", executor_version="test-exact-crash",
            build_status="built", execution_status="crashed",
            termination="crashed", cleanup="cleaned",
            analysis_id=request["analysis_id"],
            candidate_id=request["candidate_id"],
            attempt_id=request["attempt_id"],
            request_digest=request_digest,
            artifact_id=request["artifact_id"],
            subject_digest=request["subject_digest"],
            harness_digest=request["harness_digest"],
            execution_digest=request["execution_digest"],
            assertion_protocol=request["assertion_protocol"],
            baseline_status="passed", probe_status="inconclusive",
            control_status="not_attempted", identity_verified=True,
            captures_verified=False,
            applied_capabilities=list(request["required_capabilities"]),
            cleanup_report={
                "schema": "crucible-cleanup-attestation/1",
                "complete": True, "leak_observed": False,
                "adapter_workspace": "removed",
                "engine_cleanup": "attested",
            },
            cache_provenance={
                "policy": request["cache_policy"], "enabled": False},
            notes="probe arm target crashed before control execution")
        return json.dumps(response.dict(), sort_keys=True)

    client = ExecutorClient(
        transport=target_crash,
        retry=RetryPolicy(attempts=1, base_delay_sec=0, max_delay_sec=0))
    with Ledger(str(ledger_path)) as ledger:
        candidate = _class2_candidate(ledger, result.stats["analysis_id"])
        worker = RuntimeWorker(
            ledger, client, owner="class2-crash-test",
            archive=RuntimeEvidenceArchive(str(tmp_path / "runtime-evidence")))
        outcome = RuntimeOrchestrator(
            ledger, worker, owner="class2-crash-test").process_candidate(
                candidate["candidate_id"])
        assert outcome.status == "outstanding"
        assert outcome.admissible is False
        assert outcome.attempt_state == "failed"
        assert outcome.candidate_state == "ERROR"
        assert ledger.candidate(candidate["candidate_id"])["resolution_basis"] == ""
        assert candidate["candidate_id"] in {
            row["candidate_id"] for row in
            ledger.unresolved_obligations(result.stats["analysis_id"])}
