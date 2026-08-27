import copy
import json
import os

import pytest

from prism.evaluation import (
    EvaluationError,
    OBSERVATION_SET_SCHEMA,
    SCHEMA_GAPS,
    STAGES,
    StageStatus,
    evaluate,
    ingest_evaluation,
    load_observation_set,
    load_truth_manifest,
    observation_set_id,
    parse_observation_set,
    parse_truth_manifest,
    truth_manifest_id,
    truth_unit_id,
    verify_evaluation_sidecar,
)
from prism.identity import digest_value, identify_analysis, identify_artifact
from prism.ledger import Ledger, LedgerError
from prism.registry import registry_payload


HERE = os.path.dirname(os.path.abspath(__file__))
EVALUATION_FIXTURE = os.path.join(HERE, "fixtures", "evaluation")
TRUTH_PATH = os.path.join(EVALUATION_FIXTURE, "truth-manifest.json")
REPOSITORY = os.path.join(EVALUATION_FIXTURE, "repo")


def _stage(status="positive", reason="", evidence_refs=None):
    return {
        "status": status,
        "reason": reason,
        "evidence_refs": list(evidence_refs or ([status + ":proof"]
                                                 if status == "positive" else [])),
    }


def _positive_stages(runtime_required=False):
    stages = {stage: _stage() for stage in STAGES}
    if not runtime_required:
        stages["runtime_generation"] = _stage("not_required")
        stages["runtime_interpretation"] = _stage("not_required")
    return stages


def _raw_observations(manifest, analysis_id="a" * 64):
    by_key = {unit.truth_key: unit for unit in manifest.units}

    sql = _positive_stages()

    discovery_miss = _positive_stages()
    discovery_miss["universe_discovery"] = _stage(
        "negative", "custom HTTP wrapper was not modeled", ["source:app.py:6"])
    for stage in (
            "candidate_generation", "evidence_retrieval", "reasoning",
            "adjudication", "reporting"):
        discovery_miss[stage] = _stage(
            "blocked", "universe discovery did not emit the wrapper",
            ["universe:ssrf"])

    safe_fp = _positive_stages()

    runtime_miss = _positive_stages(runtime_required=True)
    runtime_miss["runtime_interpretation"] = _stage(
        "negative", "matched runtime controls refuted the static interpretation",
        ["runtime:experiment-1"])
    runtime_miss["reporting"] = _stage(
        "blocked", "runtime interpretation did not preserve the vulnerable verdict",
        ["runtime:experiment-1"])

    units = [
        {
            "truth_id": by_key["sql-vulnerable"].truth_id,
            "stages": sql,
            "false_positive_attribution": None,
            "note": "",
        },
        {
            "truth_id": by_key["ssrf-wrapper-missed"].truth_id,
            "stages": discovery_miss,
            "false_positive_attribution": None,
            "note": "known discovery miss",
        },
        {
            "truth_id": by_key["parameterized-sql-safe"].truth_id,
            "stages": safe_fp,
            "false_positive_attribution": {
                "stage": "reasoning",
                "category": "sanitizer_missed",
                "detail": "parameter binding was not recognized as a SQL defense",
            },
            "note": "",
        },
        {
            "truth_id": by_key["ssrf-runtime-required"].truth_id,
            "stages": runtime_miss,
            "false_positive_attribution": None,
            "note": "",
        },
    ]
    raw = {
        "schema": OBSERVATION_SET_SCHEMA,
        "observation_set_id": "",
        "analysis_id": analysis_id,
        "artifact_id": manifest.artifact_id,
        "truth_manifest_id": manifest.manifest_id,
        "units": units,
    }
    raw["observation_set_id"] = observation_set_id(raw)
    return raw


def _reseal_observations(raw):
    raw["observation_set_id"] = ""
    raw["observation_set_id"] = observation_set_id(raw)
    return raw


def _reseal_manifest(raw):
    artifact_id = raw["artifact"]["artifact_id"]
    for unit in raw["units"]:
        unit["truth_id"] = ""
        unit["truth_id"] = truth_unit_id(artifact_id, unit)
    raw["manifest_id"] = ""
    raw["manifest_id"] = truth_manifest_id(raw)
    return raw


def _analysis():
    artifact = identify_artifact(
        REPOSITORY, ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]},
        configuration={"evaluation": "synthetic"},
        analyzer={"version": "evaluation-test"}, registry=registry_payload(),
        model_policy={"tier": "none"}, executor_policy={"name": "none"})
    ledger = Ledger(":memory:")
    ledger.create_analysis(analysis, artifact)
    return ledger, artifact, analysis


def test_sealed_manifest_binds_actual_artifact_classes_and_truth_units():
    manifest = load_truth_manifest(TRUTH_PATH)
    artifact = identify_artifact(
        REPOSITORY, ["app.py"], include_vcs_provenance=False)
    assert manifest.artifact_id == artifact.artifact_id
    assert manifest.artifact_manifest_digest == artifact.manifest_digest
    assert [unit.class_id for unit in manifest.units] == [1, 13, 1, 13]
    assert len({unit.truth_id for unit in manifest.units}) == 4


def test_manifest_validation_rejects_unknown_keys_bad_classes_and_identity_drift():
    raw = json.load(open(TRUTH_PATH, encoding="utf-8"))
    unknown = copy.deepcopy(raw)
    unknown["unexpected"] = True
    with pytest.raises(EvaluationError, match="unknown"):
        parse_truth_manifest(unknown)

    bad_class = copy.deepcopy(raw)
    bad_class["units"][0]["class_id"] = 999
    _reseal_manifest(bad_class)
    with pytest.raises(EvaluationError, match="registered PRISM class"):
        parse_truth_manifest(bad_class)

    drift = copy.deepcopy(raw)
    drift["units"][0]["basis"] = "rewritten after sealing"
    with pytest.raises(EvaluationError, match="identity mismatch"):
        parse_truth_manifest(drift)


def test_strict_json_rejects_duplicate_keys(tmp_path):
    path = tmp_path / "duplicate.json"
    path.write_text('{"schema":"x","schema":"y"}')
    with pytest.raises(EvaluationError, match="duplicate JSON key"):
        load_truth_manifest(str(path))


def test_observations_cannot_omit_truth_or_break_ledger_monotonicity():
    manifest = load_truth_manifest(TRUTH_PATH)
    missing = _raw_observations(manifest)
    missing["units"].pop()
    _reseal_observations(missing)
    with pytest.raises(EvaluationError, match="omitted 1 truth unit"):
        parse_observation_set(missing, manifest)

    impossible = _raw_observations(manifest)
    impossible["units"][0]["stages"]["reasoning"] = _stage(
        "negative", "model rejected it")
    _reseal_observations(impossible)
    with pytest.raises(EvaluationError, match="positive adjudication cannot follow negative reasoning"):
        parse_observation_set(impossible, manifest)

    runtime_impossible = _raw_observations(manifest)
    runtime_impossible["units"][3]["stages"]["runtime_generation"] = _stage(
        "negative", "experiment was never scheduled")
    runtime_impossible["units"][3]["stages"]["runtime_interpretation"] = _stage()
    _reseal_observations(runtime_impossible)
    with pytest.raises(EvaluationError, match=(
            "positive runtime_interpretation cannot follow negative runtime_generation")):
        parse_observation_set(runtime_impossible, manifest)


def test_false_positive_requires_a_positive_stage_and_attribution():
    manifest = load_truth_manifest(TRUTH_PATH)
    raw = _raw_observations(manifest)
    raw["units"][2]["false_positive_attribution"] = None
    _reseal_observations(raw)
    with pytest.raises(EvaluationError, match="requires stage attribution"):
        parse_observation_set(raw, manifest)

    raw = _raw_observations(manifest)
    raw["units"][2]["false_positive_attribution"]["stage"] = "runtime_generation"
    _reseal_observations(raw)
    with pytest.raises(EvaluationError, match="must carry a positive signal"):
        parse_observation_set(raw, manifest)


def test_synthetic_stage_metrics_and_fn_fp_attribution_are_separate():
    manifest = load_truth_manifest(TRUTH_PATH)
    observations = parse_observation_set(_raw_observations(manifest), manifest)
    report = evaluate(manifest, observations)

    assert report["headline"] == {
        "repository_recall": 1.0,
        "universe_discovery_recall": 2 / 3,
        "candidate_generation_recall": 2 / 3,
        "evidence_retrieval_recall": 2 / 3,
        "reasoning_recall": 2 / 3,
        "adjudication_recall": 2 / 3,
        "runtime_recall": 0.0,
        "end_to_end_recall": 1 / 3,
        "precision": 0.5,
        "false_positives": 1,
    }
    assert report["stages"]["candidate_generation"]["conditional"]["recall"] == 1.0
    assert report["stages"]["reasoning"]["conditional"]["recall"] == 1.0
    failures = {row["truth_key"]: row for row in report["false_negatives"]}
    assert failures["ssrf-wrapper-missed"]["failure_stage"] == "universe_discovery"
    assert failures["ssrf-runtime-required"]["failure_stage"] == \
        "runtime_interpretation"
    assert report["false_positives"] == [{
        "truth_id": next(
            unit.truth_id for unit in manifest.units
            if unit.truth_key == "parameterized-sql-safe"),
        "truth_key": "parameterized-sql-safe",
        "class_id": 1,
        "stage": "reasoning",
        "category": "sanitizer_missed",
        "detail": "parameter binding was not recognized as a SQL defense",
    }]
    assert report["metric_scope"].startswith("labeled targeted units only")
    assert tuple(report["schema_gaps"]) == SCHEMA_GAPS


def test_missing_measurement_is_unknown_not_a_false_negative_or_zero_metric():
    manifest = load_truth_manifest(TRUTH_PATH)
    raw = _raw_observations(manifest)
    # Preserve ledger monotonicity while making an entire truth path unknown.
    target = raw["units"][1]
    for stage in (
            "universe_discovery", "candidate_generation", "evidence_retrieval",
            "reasoning", "adjudication", "reporting"):
        target["stages"][stage] = _stage(
            "not_observed", "worker crashed before this boundary was recorded")
    _reseal_observations(raw)
    observations = parse_observation_set(raw, manifest)
    report = evaluate(manifest, observations)
    discovery = report["stages"]["universe_discovery"]
    assert discovery["recall"] is None
    assert discovery["recall_lower_bound"] == 2 / 3
    assert discovery["recall_upper_bound"] == 1.0
    assert report["headline"]["end_to_end_recall"] is None
    assert "ssrf-wrapper-missed" not in {
        row["truth_key"] for row in report["false_negatives"]}
    assert {row["truth_key"] for row in report["unresolved_truth"]} == {
        "ssrf-wrapper-missed"}


def test_absent_denominators_remain_null():
    manifest = load_truth_manifest(TRUTH_PATH)
    raw_manifest = manifest.dict()
    raw_manifest["units"] = [
        unit for unit in raw_manifest["units"] if not unit["is_vulnerable"]]
    _reseal_manifest(raw_manifest)
    safe_manifest = parse_truth_manifest(raw_manifest)
    raw = _raw_observations(manifest)
    raw["units"] = [raw["units"][2]]
    raw["truth_manifest_id"] = safe_manifest.manifest_id
    _reseal_observations(raw)
    observations = parse_observation_set(raw, safe_manifest)
    report = evaluate(safe_manifest, observations)
    assert report["headline"]["repository_recall"] is None
    assert report["headline"]["end_to_end_recall"] is None
    assert report["headline"]["runtime_recall"] is None
    assert report["headline"]["precision"] == 0.0


def test_ingestion_projects_only_lossless_core_and_commits_full_sidecar(tmp_path):
    manifest = load_truth_manifest(TRUTH_PATH)
    ledger, artifact, analysis = _analysis()
    assert artifact.artifact_id == manifest.artifact_id
    raw = _raw_observations(manifest, analysis.analysis_id)
    observations = parse_observation_set(raw, manifest)
    sidecar = tmp_path / "evaluation.json"

    result = ingest_evaluation(
        ledger, analysis.analysis_id, manifest, observations,
        sidecar_path=str(sidecar))
    assert result["ledger_projection"]["state"] == "complete"
    assert len(result["ledger_projection"]["projected_truth_ids"]) == 4
    assert not result["ledger_projection"]["omitted"]
    assert verify_evaluation_sidecar(str(sidecar)) == result

    rows = ledger._db.execute(
        "SELECT * FROM evaluation_observations WHERE analysis_id=?",
        (analysis.analysis_id,)).fetchall()
    assert len(rows) == 4
    assert {row["truth_key"] for row in rows} == {
        unit.truth_id for unit in manifest.units}
    notes = [json.loads(row["note"]) for row in rows]
    assert all(note["truth_manifest_id"] == manifest.manifest_id for note in notes)
    assert {row["truth_manifest_digest"] for row in rows} == {
        manifest.manifest_id}
    assert {row["truth_payload_digest"] for row in rows} == {
        unit.truth_id for unit in manifest.units}
    assert {row["failure_stage"] for row in rows if row["failure_stage"]} == {
        "UNIVERSE_DISCOVERY", "RUNTIME_INTERPRETATION",
        "FALSE_POSITIVE_SANITIZER",
    }
    metrics = ledger.metrics(analysis.analysis_id)
    assert metrics["repository_processing_recall"] == 1.0
    assert metrics["discovery_recall"] == 2 / 3
    assert metrics["candidate_generation_recall"] == 1.0
    assert metrics["evidence_retrieval_recall"] == 1.0
    assert metrics["reasoning_recall"] == 1.0
    assert metrics["adjudication_recall"] == 1.0
    assert metrics["runtime_generation_recall"] == 1.0
    assert metrics["runtime_interpretation_recall"] == 0.0
    assert metrics["end_to_end_recall"] == 1 / 3
    assert metrics["precision"] == 0.5

    # Exact replay neither duplicates nor rewrites observations.
    replay = ingest_evaluation(
        ledger, analysis.analysis_id, manifest, observations,
        sidecar_path=str(sidecar))
    assert replay == result
    assert ledger._one(
        "SELECT COUNT(*) AS n FROM evaluation_observations")["n"] == 4


def test_unknown_core_stage_is_sidecar_only_and_not_coerced_false(tmp_path):
    manifest = load_truth_manifest(TRUTH_PATH)
    ledger, _artifact, analysis = _analysis()
    raw = _raw_observations(manifest, analysis.analysis_id)
    target = raw["units"][1]
    for stage in (
            "universe_discovery", "candidate_generation", "evidence_retrieval",
            "reasoning", "adjudication", "reporting"):
        target["stages"][stage] = _stage("not_observed", "worker crashed")
    _reseal_observations(raw)
    observations = parse_observation_set(raw, manifest)
    sidecar = tmp_path / "unknown.json"
    result = ingest_evaluation(
        ledger, analysis.analysis_id, manifest, observations,
        sidecar_path=str(sidecar))
    omitted = result["ledger_projection"]["omitted"]
    assert [row["truth_key"] for row in omitted] == ["ssrf-wrapper-missed"]
    assert ledger._one(
        "SELECT COUNT(*) AS n FROM evaluation_observations")["n"] == 3
    assert result["headline"]["end_to_end_recall"] is None


def test_failed_projection_leaves_a_verifiable_planned_sidecar(tmp_path, monkeypatch):
    manifest = load_truth_manifest(TRUTH_PATH)
    ledger, _artifact, analysis = _analysis()
    observations = parse_observation_set(
        _raw_observations(manifest, analysis.analysis_id), manifest)
    sidecar = tmp_path / "planned.json"

    def fail(*_args, **_kwargs):
        raise LedgerError("injected projection failure")

    monkeypatch.setattr(ledger, "record_evaluation_observation", fail)
    with pytest.raises(EvaluationError, match="injected projection failure"):
        ingest_evaluation(
            ledger, analysis.analysis_id, manifest, observations,
            sidecar_path=str(sidecar))
    assert verify_evaluation_sidecar(str(sidecar))["ledger_projection"]["state"] == \
        "planned"


def test_ingestion_rejects_artifact_mismatch_and_missing_source_locator(tmp_path):
    manifest = load_truth_manifest(TRUTH_PATH)
    ledger, _artifact, analysis = _analysis()
    observations = parse_observation_set(
        _raw_observations(manifest, analysis.analysis_id), manifest)

    changed_root = tmp_path / "changed"
    changed_root.mkdir()
    (changed_root / "app.py").write_text("different\n")
    changed_artifact = identify_artifact(
        str(changed_root), ["app.py"], include_vcs_provenance=False)
    changed_analysis = identify_analysis(
        changed_artifact, scope={"paths": ["app.py"]}, configuration={},
        analyzer={"version": "test"}, registry=registry_payload(),
        model_policy={}, executor_policy={})
    changed_ledger = Ledger(":memory:")
    changed_ledger.create_analysis(changed_analysis, changed_artifact)
    changed_observations = parse_observation_set(
        _raw_observations(manifest, changed_analysis.analysis_id), manifest)
    with pytest.raises(EvaluationError, match="artifact does not match"):
        ingest_evaluation(
            changed_ledger, changed_analysis.analysis_id, manifest,
            changed_observations,
            sidecar_path=str(tmp_path / "mismatch.json"))

    raw_manifest = manifest.dict()
    raw_manifest["units"][0]["locator"]["path"] = "missing.py"
    _reseal_manifest(raw_manifest)
    missing_manifest = parse_truth_manifest(raw_manifest)
    missing_observations_raw = _raw_observations(manifest, analysis.analysis_id)
    # Rebind observation identities to the resealed truth units by truth_key.
    old_by_key = {unit.truth_key: unit.truth_id for unit in manifest.units}
    new_by_key = {unit.truth_key: unit.truth_id for unit in missing_manifest.units}
    reverse = {truth_id: key for key, truth_id in old_by_key.items()}
    for unit in missing_observations_raw["units"]:
        unit["truth_id"] = new_by_key[reverse[unit["truth_id"]]]
    missing_observations_raw["truth_manifest_id"] = missing_manifest.manifest_id
    _reseal_observations(missing_observations_raw)
    missing_observations = parse_observation_set(
        missing_observations_raw, missing_manifest)
    with pytest.raises(EvaluationError, match="absent from the bound artifact"):
        ingest_evaluation(
            ledger, analysis.analysis_id, missing_manifest, missing_observations,
            sidecar_path=str(tmp_path / "missing.json"))


def test_sidecar_tampering_and_cross_evaluation_overwrite_are_rejected(tmp_path):
    manifest = load_truth_manifest(TRUTH_PATH)
    ledger, _artifact, analysis = _analysis()
    observations = parse_observation_set(
        _raw_observations(manifest, analysis.analysis_id), manifest)
    sidecar = tmp_path / "evaluation.json"
    original = ingest_evaluation(
        ledger, analysis.analysis_id, manifest, observations,
        sidecar_path=str(sidecar))

    value = json.loads(sidecar.read_text())
    value["headline"]["precision"] = 1.0
    sidecar.write_text(json.dumps(value))
    with pytest.raises(EvaluationError, match="digest mismatch"):
        verify_evaluation_sidecar(str(sidecar))

    # A public content hash is not an authentication secret.  Re-sealing a
    # hand-edited headline must still fail because verification reconstructs
    # the embedded truth/observations and derives the report again.
    resealed = copy.deepcopy(original)
    resealed["headline"]["precision"] = 1.0
    resealed["sidecar_digest"] = digest_value({
        key: value for key, value in resealed.items()
        if key != "sidecar_digest"
    })
    sidecar.write_text(json.dumps(resealed))
    with pytest.raises(EvaluationError, match="canonical derivation"):
        verify_evaluation_sidecar(str(sidecar))

    # Projection membership is derived too; a re-sealed claim that a truth
    # unit was omitted cannot hide a known binary projection.
    resealed = copy.deepcopy(original)
    moved = resealed["ledger_projection"]["projected_truth_ids"].pop()
    resealed["ledger_projection"]["omitted"].append({
        "truth_id": moved, "truth_key": "fabricated",
        "reason": "fabricated omission",
    })
    resealed["sidecar_digest"] = digest_value({
        key: value for key, value in resealed.items()
        if key != "sidecar_digest"
    })
    sidecar.write_text(json.dumps(resealed))
    with pytest.raises(EvaluationError, match="projection differs"):
        verify_evaluation_sidecar(str(sidecar))

    # Restore the exact committed bytes, then prove a different observation set
    # cannot replace it. Ingestion correctly refuses to overwrite the tampered
    # file itself.
    sidecar.write_text(json.dumps(original))
    assert verify_evaluation_sidecar(str(sidecar))["evaluation_id"] == \
        original["evaluation_id"]
    changed = _raw_observations(manifest, analysis.analysis_id)
    changed["units"][0]["note"] = "different observation identity"
    _reseal_observations(changed)
    changed_observations = parse_observation_set(changed, manifest)
    with pytest.raises(EvaluationError, match="different evaluation"):
        ingest_evaluation(
            ledger, analysis.analysis_id, manifest, changed_observations,
            sidecar_path=str(sidecar))


def test_ingestion_cannot_mix_manifest_denominators_or_hide_prior_projection(tmp_path):
    manifest = load_truth_manifest(TRUTH_PATH)
    ledger, _artifact, analysis = _analysis()
    observations = parse_observation_set(
        _raw_observations(manifest, analysis.analysis_id), manifest)
    ingest_evaluation(
        ledger, analysis.analysis_id, manifest, observations,
        sidecar_path=str(tmp_path / "first.json"))

    changed_manifest_raw = manifest.dict()
    changed_manifest_raw["dataset"]["version"] = "2"
    _reseal_manifest(changed_manifest_raw)
    changed_manifest = parse_truth_manifest(changed_manifest_raw)
    changed_raw = _raw_observations(manifest, analysis.analysis_id)
    changed_raw["truth_manifest_id"] = changed_manifest.manifest_id
    _reseal_observations(changed_raw)
    changed_observations = parse_observation_set(changed_raw, changed_manifest)
    with pytest.raises(EvaluationError, match="combining metric denominators"):
        ingest_evaluation(
            ledger, analysis.analysis_id, changed_manifest, changed_observations,
            sidecar_path=str(tmp_path / "second-manifest.json"))

    unknown_raw = _raw_observations(manifest, analysis.analysis_id)
    target = unknown_raw["units"][1]
    for stage in (
            "universe_discovery", "candidate_generation", "evidence_retrieval",
            "reasoning", "adjudication", "reporting"):
        target["stages"][stage] = _stage("not_observed", "worker state lost")
    _reseal_observations(unknown_raw)
    unknown = parse_observation_set(unknown_raw, manifest)
    with pytest.raises(EvaluationError, match="cannot replace"):
        ingest_evaluation(
            ledger, analysis.analysis_id, manifest, unknown,
            sidecar_path=str(tmp_path / "unknown-replacement.json"))


def test_loader_round_trip_accepts_canonical_observation_file(tmp_path):
    manifest = load_truth_manifest(TRUTH_PATH)
    raw = _raw_observations(manifest)
    path = tmp_path / "observations.json"
    path.write_text(json.dumps(raw))
    loaded = load_observation_set(str(path), manifest)
    assert loaded.observation_set_id == raw["observation_set_id"]
    assert loaded.units[0].stages["repository"].status == StageStatus.POSITIVE
