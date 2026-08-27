import pytest

from prism.cost_comparison import (
    COST_RUN_SCHEMA,
    QUALITY_KEYS,
    CostComparisonError,
    CostQualityRun,
    compare_cost_runs,
    measure_cost_run,
)
from prism.evaluation import (
    EVALUATION_SIDECAR_SCHEMA,
    OBSERVATION_SET_SCHEMA,
    STAGES,
    TRUTH_MANIFEST_SCHEMA,
    evaluate,
    ingest_evaluation,
    observation_set_id,
    parse_observation_set,
    parse_truth_manifest,
    truth_manifest_id,
    truth_unit_id,
)
from prism.identity import digest_value, identify_analysis, identify_artifact
from prism.ledger import Ledger
from prism.registry import registry_payload


def _quality(value=1.0, *, runtime=None):
    return {
        key: (runtime if key == "runtime_recall" else value)
        for key in QUALITY_KEYS
    }


def _run(*, architecture="bounded-evidence", artifact="a" * 64,
         truth="t" * 64, cost=5.0, quality=None,
         tokens_in=100, tokens_out=20):
    return CostQualityRun(
        schema=COST_RUN_SCHEMA,
        architecture=architecture,
        analysis_id=("1" if architecture == "bounded-evidence" else "2") * 64,
        artifact_id=artifact,
        truth_manifest_id=truth,
        evaluation_id=("3" if architecture == "bounded-evidence" else "4") * 64,
        wall_time_sec=10.0,
        model_calls=1,
        tokens_in=tokens_in,
        cached_input_tokens=0,
        tokens_out=tokens_out,
        reasoning_tokens=0,
        model_cost_usd=cost,
        runtime_attempts=0,
        validated_findings=1,
        unresolved_obligations=0,
        quality=quality or _quality(),
    )


def _sealed_evaluation(tmp_path, ledger, analysis, artifact):
    unit = {
        "truth_id": "",
        "truth_key": "subject-print",
        "class_id": 1,
        "is_vulnerable": True,
        "locator": {
            "kind": "source", "path": "app.py", "line": 1,
            "symbol": "",
        },
        "runtime_required": False,
        "basis": "synthetic cost-join truth unit",
    }
    unit["truth_id"] = truth_unit_id(artifact.artifact_id, unit)
    raw_manifest = {
        "schema": TRUTH_MANIFEST_SCHEMA,
        "manifest_id": "",
        "artifact": {
            "artifact_id": artifact.artifact_id,
            "manifest_digest": artifact.manifest_digest,
        },
        "dataset": {
            "name": "cost-join-synthetic", "version": "1",
            "provenance": "test-authored synthetic label (unauthenticated)",
            "role": "synthetic", "label_scope": "targeted-units",
        },
        "units": [unit],
    }
    raw_manifest["manifest_id"] = truth_manifest_id(raw_manifest)
    manifest = parse_truth_manifest(raw_manifest)
    stages = {
        stage: {
            "status": "positive", "reason": "",
            "evidence_refs": ["test:%s" % stage],
        }
        for stage in STAGES
    }
    for stage in ("runtime_generation", "runtime_interpretation"):
        stages[stage] = {
            "status": "not_required", "reason": "", "evidence_refs": [],
        }
    raw_observations = {
        "schema": OBSERVATION_SET_SCHEMA,
        "observation_set_id": "",
        "analysis_id": analysis.analysis_id,
        "artifact_id": artifact.artifact_id,
        "truth_manifest_id": manifest.manifest_id,
        "units": [{
            "truth_id": manifest.units[0].truth_id,
            "stages": stages,
            "false_positive_attribution": None,
            "note": "synthetic cost-input fixture",
        }],
    }
    raw_observations["observation_set_id"] = observation_set_id(
        raw_observations)
    observations = parse_observation_set(raw_observations, manifest)
    # Exercise the normal crash-safe sealing/projection path rather than
    # manufacturing a sidecar-shaped mapping in the cost test.
    return ingest_evaluation(
        ledger, analysis.analysis_id, manifest, observations,
        sidecar_path=str(tmp_path / "cost-evaluation.json"))


def test_quality_matched_comparison_can_support_a_cost_reduction_claim():
    bounded = _run(cost=4.0, tokens_in=200, tokens_out=30)
    baseline = _run(
        architecture="whole-repository", cost=10.0,
        tokens_in=1000, tokens_out=80)
    result = compare_cost_runs(bounded, baseline)
    assert result["quality_comparable"] is True
    assert result["quality_matched"] is True
    assert result["cost_reduction_claim_eligible"] is True
    assert result["cost_deltas_bounded_minus_baseline"]["model_cost_ratio"] == 0.4
    assert result["cost_deltas_bounded_minus_baseline"]["total_tokens_delta"] == -850
    assert len(result["comparison_digest"]) == 64


def test_lower_cost_with_lower_recall_is_not_a_cost_reduction_result():
    lower = _quality()
    lower["candidate_generation_recall"] = 0.5
    result = compare_cost_runs(
        _run(cost=1.0, quality=lower),
        _run(architecture="whole-repository", cost=20.0))
    assert result["quality_comparable"] is True
    assert result["quality_matched"] is False
    assert result["cost_reduction_claim_eligible"] is False
    assert "quality vectors differ" in result["interpretation"]


def test_unknown_quality_remains_incomparable_instead_of_becoming_zero():
    unknown = _quality()
    unknown["reasoning_recall"] = None
    result = compare_cost_runs(
        _run(cost=1.0, quality=unknown),
        _run(architecture="whole-repository", cost=20.0))
    assert result["quality_comparable"] is False
    assert result["quality_deltas_bounded_minus_baseline"][
        "reasoning_recall"] is None
    assert result["cost_reduction_claim_eligible"] is False


def test_observed_runtime_recall_must_also_match():
    bounded_quality = _quality(runtime=0.0)
    baseline_quality = _quality(runtime=1.0)
    result = compare_cost_runs(
        _run(cost=1.0, quality=bounded_quality),
        _run(architecture="whole-repository", cost=20.0,
             quality=baseline_quality))
    assert result["quality_comparable"] is True
    assert result["quality_matched"] is False
    assert result["quality_deltas_bounded_minus_baseline"][
        "runtime_recall"] == -1.0
    assert result["cost_reduction_claim_eligible"] is False


def test_one_sided_unknown_runtime_recall_is_incomparable():
    result = compare_cost_runs(
        _run(cost=1.0, quality=_quality(runtime=None)),
        _run(architecture="whole-repository", cost=20.0,
             quality=_quality(runtime=1.0)))
    assert result["quality_comparable"] is False
    assert result["quality_matched"] is False
    assert result["cost_reduction_claim_eligible"] is False


@pytest.mark.parametrize("field", ["artifact", "truth"])
def test_comparison_refuses_different_subject_or_truth(field):
    changes = {field: "z" * 64}
    with pytest.raises(CostComparisonError, match=(
            "artifacts" if field == "artifact" else "truth manifests")):
        compare_cost_runs(
            _run(), _run(architecture="whole-repository", **changes))


def test_measurement_joins_sealed_quality_to_exact_ledger_usage(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('subject')\n")
    artifact = identify_artifact(
        str(repo), ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]},
        configuration={"comparison": "bounded"},
        analyzer={"version": "cost-test"}, registry=registry_payload(),
        model_policy={"tier": "efficient"},
        executor_policy={"name": "none"})
    with Ledger(":memory:") as ledger:
        ledger.create_analysis(analysis, artifact)
        ledger.record_model_call(
            call_id="call-1", analysis_id=analysis.analysis_id, class_id=1,
            primitive="taint-flow", model_tier="efficient",
            provider="test-provider", model="small", model_version="v1",
            prompt_digest="prompt", response_digest="response",
            status="accepted", tokens_in=120, cached_input_tokens=20,
            tokens_out=30, reasoning_tokens=7, cost_usd=0.42,
            latency_sec=1.5)
        evaluation = _sealed_evaluation(
            tmp_path, ledger, analysis, artifact)
        measured = measure_cost_run(
            ledger, evaluation, architecture="bounded-evidence",
            wall_time_sec=2.5)
    assert measured.model_calls == 1
    assert measured.tokens_in == 120
    assert measured.cached_input_tokens == 20
    assert measured.tokens_out == 30
    assert measured.reasoning_tokens == 7
    assert measured.model_cost_usd == 0.42
    assert measured.validated_findings == 0
    assert measured.unresolved_obligations == 0


def test_cost_measurement_rejects_sidecar_shaped_or_incomplete_input(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("print('subject')\n")
    artifact = identify_artifact(
        str(repo), ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]}, configuration={},
        analyzer={"version": "cost-input-test"}, registry=registry_payload(),
        model_policy={}, executor_policy={})
    with Ledger(":memory:") as ledger:
        ledger.create_analysis(analysis, artifact)
        shaped = {
            "schema": EVALUATION_SIDECAR_SCHEMA,
            "analysis_id": analysis.analysis_id,
            "artifact_id": artifact.artifact_id,
            "truth_manifest_id": "truth-1",
            "evaluation_id": "evaluation-1",
            "headline": _quality(),
        }
        with pytest.raises(CostComparisonError, match="semantically verified"):
            measure_cost_run(
                ledger, shaped, architecture="bounded-evidence",
                wall_time_sec=1.0)

        planned = _sealed_evaluation(tmp_path, ledger, analysis, artifact)
        planned["ledger_projection"]["state"] = "planned"
        planned["sidecar_digest"] = digest_value({
            key: value for key, value in planned.items()
            if key != "sidecar_digest"
        })
        with pytest.raises(CostComparisonError, match="completed"):
            measure_cost_run(
                ledger, planned, architecture="bounded-evidence",
                wall_time_sec=1.0)

        complete = _sealed_evaluation(tmp_path, ledger, analysis, artifact)
        truth_id = complete["ledger_projection"]["projected_truth_ids"][0]
        ledger.record_evaluation_observation(
            analysis.analysis_id, truth_key=truth_id, class_id=1,
            is_vulnerable=True, repository_processed=False, discovered=False,
            candidate_generated=False, evidence_retrieved=False,
            reasoned_vulnerable=False, adjudicated_vulnerable=False,
            reported_vulnerable=False)
        with pytest.raises(CostComparisonError, match="truth projection differs"):
            measure_cost_run(
                ledger, complete, architecture="bounded-evidence",
                wall_time_sec=1.0)


def test_cached_input_cannot_exceed_total_input():
    bad = _run()
    bad = CostQualityRun(**{
        **bad.__dict__, "cached_input_tokens": bad.tokens_in + 1})
    with pytest.raises(CostComparisonError, match="cached input"):
        bad.validate()
