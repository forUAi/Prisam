import hashlib
import json
import os

import pytest

import prism.all86_evaluation as all86_module
from prism.all86_evaluation import (
    ALL86_RUN_SCHEMA,
    All86EvaluationError,
    COVERAGE_SNAPSHOT_FILE,
    EVALUATION_FILE,
    LEDGER_FILE,
    OBSERVATIONS_FILE,
    PRIMITIVE_COVERAGE_FILE,
    RUN_SUMMARY_FILE,
    SCAN_RESULT_FILE,
    TRUTH_MANIFEST_FILE,
    UNRESOLVED_FILE,
    run_all86_evaluation,
)
from prism.cost_comparison import measure_cost_run
from prism.evaluation import verify_evaluation_sidecar
from prism.identity import digest_value
from prism.ledger import Ledger
from prism.registry import CLASS_SPECS
from prism.targeted_evaluation import TargetedAssertion


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLYREPO = os.path.join(ROOT, "fixtures", "polyrepo")


def _read(path):
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def test_all86_run_without_truth_persists_exact_class_and_null_accounting(
        tmp_path):
    repository = tmp_path / "subject"
    repository.mkdir()
    (repository / "app.py").write_text(
        "def health():\n    return {'status': 'ok'}\n", encoding="utf-8")
    # Tool output may live under the subject repository, but must never enter
    # that repository's artifact identity or extraction accounting.
    output = repository / ".prism-evaluation"

    run = run_all86_evaluation(str(repository), str(output))
    summary = _read(run.summary_path)

    assert summary["schema"] == ALL86_RUN_SCHEMA
    assert summary["classes_registered"] == len(CLASS_SPECS) == 86
    assert summary["classes_executed"] == 86
    assert summary["all_registered_classes_executed"] is True
    assert [row["class_id"] for row in summary["classes"]] == list(range(1, 87))
    assert all("unresolved_obligations" in row for row in summary["classes"])
    assert all("candidate_accounting" in row for row in summary["classes"])
    assert all("model_usage" in row for row in summary["classes"])
    assert any(row["candidate_accounting"]["candidate_obligations"] == 0
               for row in summary["classes"])
    assert set(summary["completeness"]) == {
        "repository", "universe", "candidate", "resolution", "runtime",
        "fixed_point",
    }
    assert summary["quality"]["available"] is False
    assert all(value is None
               for value in summary["quality"]["headline"].values())
    assert all(row["recall_lower_bound"] is None
               for row in summary["quality"]["stage_bounds"].values())
    assert summary["summary_digest"] == digest_value({
        key: value for key, value in summary.items()
        if key != "summary_digest"
    })
    usage = summary["usage_and_resolution_metrics"]
    assert usage["tokens_in"] == usage["tokens_out"] == 0
    assert usage["model_cost_usd"] == 0
    assert usage["frontier_model_escalation_rate"] is None
    assert usage["model_usage_by_class"] == {}
    projected_usage = summary["model_usage_projection"]
    assert set(projected_usage["by_class"]) == {
        str(class_id) for class_id in CLASS_SPECS
    }
    assert all(row["calls"] == row["tokens_total"] == 0
               for row in projected_usage["by_class"].values())
    assert all(row["usage_unknown_attempts"] == 0
               for row in projected_usage["by_class"].values())
    assert len(projected_usage["by_candidate"]) == \
        summary["candidate_totals"]["obligations"]
    assert len(projected_usage["by_validated_finding"]) == \
        sum(row["resolution_state"] == "RESOLVED_VULNERABLE"
            for row in projected_usage["by_candidate"])

    expected = {
        LEDGER_FILE, SCAN_RESULT_FILE, COVERAGE_SNAPSHOT_FILE,
        PRIMITIVE_COVERAGE_FILE, UNRESOLVED_FILE, RUN_SUMMARY_FILE,
    }
    assert expected <= {path.name for path in output.iterdir()}
    assert not ({TRUTH_MANIFEST_FILE, OBSERVATIONS_FILE, EVALUATION_FILE} &
                {path.name for path in output.iterdir()})

    artifact_rows = {row["path"]: row for row in summary["artifacts"]["files"]}
    assert set(artifact_rows) == expected - {RUN_SUMMARY_FILE}
    for name, row in artifact_rows.items():
        body = (output / name).read_bytes()
        assert row["bytes"] == len(body)
        assert row["sha256"] == hashlib.sha256(body).hexdigest()

    unresolved = _read(output / UNRESOLVED_FILE)
    assert set(unresolved["counts_by_class"]) == {
        str(class_id) for class_id in CLASS_SPECS
    }
    assert unresolved["count"] == len(unresolved["candidates"])
    assert unresolved["count"] == summary["candidate_totals"]["unresolved"]
    with Ledger(str(output / LEDGER_FILE)) as ledger:
        repository_paths = [row["path"] for row in ledger._db.execute(
            "SELECT path FROM repository_files WHERE analysis_id=? ORDER BY path",
            (summary["analysis_id"],)).fetchall()]
    assert repository_paths == ["app.py"]


def test_all86_run_with_targeted_truth_verifies_sidecar_and_keeps_unknowns(
        tmp_path):
    assertions = (
        TargetedAssertion(
            truth_key="planted-prompt-injection",
            class_id=66,
            is_vulnerable=True,
            locator_kind="source",
            locator_path="pysvc/app/agent.py",
            line=8,
            basis="prompt template follows instructions in untrusted ticket body",
        ),
        TargetedAssertion(
            truth_key="expected-absent-idor",
            class_id=11,
            is_vulnerable=False,
            locator_kind="source",
            locator_path="pysvc/app/routes.py",
            line=22,
            basis="targeted expected-absent control",
        ),
    )
    dataset = {
        "name": "prism-polyrepo-focused",
        "version": "test-v1",
        "provenance": "tests/test_all86_evaluation.py",
        "role": "regression-evaluation",
        "label_scope": "targeted-units",
    }
    output = tmp_path / "evaluation"

    run = run_all86_evaluation(
        POLYREPO, str(output), assertions=assertions, dataset=dataset)
    summary = _read(run.summary_path)
    sidecar = verify_evaluation_sidecar(str(output / EVALUATION_FILE))

    assert summary["quality"]["available"] is True
    assert summary["quality"]["evaluation_id"] == sidecar["evaluation_id"]
    assert summary["quality"]["headline"] == sidecar["headline"]
    assert summary["quality"]["headline"]["candidate_generation_recall"] == 1.0
    assert summary["quality"]["headline"]["end_to_end_recall"] == 1.0
    assert summary["quality"]["headline"]["precision"] == 1.0
    assert summary["quality"]["headline"]["reasoning_recall"] is None
    discovery = summary["quality"]["stage_bounds"]["universe_discovery"]
    assert discovery["recall"] is None
    assert discovery["recall_lower_bound"] == 0.0
    assert discovery["recall_upper_bound"] == 1.0
    assert discovery["unknown_vulnerable"] == 1
    assert sidecar["ledger_projection"]["state"] == "complete"

    # The existing governed cost path consumes these exact two persisted
    # authorities. It will correctly withhold a quality-matched claim while
    # core stage metrics remain unknown.
    with Ledger(str(output / LEDGER_FILE)) as ledger:
        cost_run = measure_cost_run(
            ledger, sidecar, architecture="all86-test",
            wall_time_sec=summary["measurement_scope"]["wall_time_sec"])
    assert cost_run.analysis_id == summary["analysis_id"]
    assert cost_run.evaluation_id == sidecar["evaluation_id"]
    assert cost_run.quality["reasoning_recall"] is None

    persisted = {path.name for path in output.iterdir()}
    assert {TRUTH_MANIFEST_FILE, OBSERVATIONS_FILE, EVALUATION_FILE} <= persisted
    assert len(summary["classes"]) == 86
    assert set(summary["usage_and_resolution_metrics"][
        "candidate_resolution_by_class"]) == {
            str(class_id) for class_id in CLASS_SPECS
        }


def test_export_crash_leaves_ledger_resumable_and_no_commit_marker(
        tmp_path, monkeypatch):
    repository = tmp_path / "subject"
    repository.mkdir()
    (repository / "app.py").write_text(
        "def health():\n    return 'ok'\n", encoding="utf-8")
    output = tmp_path / "evaluation"
    real_write = all86_module._atomic_write_json

    def fail_during_projection(path, value):
        if os.path.basename(path) == COVERAGE_SNAPSHOT_FILE:
            raise OSError("injected projection crash")
        return real_write(path, value)

    with monkeypatch.context() as scoped:
        scoped.setattr(all86_module, "_atomic_write_json", fail_during_projection)
        with pytest.raises(OSError, match="injected projection crash"):
            run_all86_evaluation(str(repository), str(output))

    assert (output / LEDGER_FILE).is_file()
    assert not (output / RUN_SUMMARY_FILE).exists()
    with Ledger(str(output / LEDGER_FILE)) as ledger:
        analysis_id = ledger._one(
            "SELECT analysis_id FROM analyses ORDER BY analysis_id")["analysis_id"]
        assert len(ledger.completeness_snapshot(analysis_id)["classes"]) == 86

    resumed = run_all86_evaluation(str(repository), str(output))
    assert (output / RUN_SUMMARY_FILE).is_file()
    assert resumed.summary["analysis_id"] == analysis_id


def test_unlabeled_run_refuses_stale_truth_artifacts(tmp_path):
    repository = tmp_path / "subject"
    repository.mkdir()
    (repository / "app.py").write_text("x = 1\n", encoding="utf-8")
    output = tmp_path / "evaluation"
    output.mkdir()
    (output / TRUTH_MANIFEST_FILE).write_text("{}\n", encoding="utf-8")

    with pytest.raises(All86EvaluationError, match="supplied no truth"):
        run_all86_evaluation(str(repository), str(output))
    assert not (output / LEDGER_FILE).exists()
