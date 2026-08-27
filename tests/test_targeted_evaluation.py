import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from ground_truth import EXPECTED_ABSENT, PLANTED  # noqa: E402

from prism.compiler import compile_repository  # noqa: E402
from prism.evaluation import ingest_evaluation, verify_evaluation_sidecar  # noqa: E402
from prism.ledger import CandidateState, Ledger  # noqa: E402
from prism.llm import NullLLM  # noqa: E402
from prism.targeted_evaluation import (  # noqa: E402
    ADAPTER_SCHEMA,
    TargetedAssertion,
    build_targeted_manifest,
    measure_targeted_compilation,
    _effective_resolution,
)


REPOSITORY = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "fixtures", "polyrepo")
DATASET = {
    "name": "prism-polyrepo-planted",
    "version": "tests-ground-truth-v1",
    "provenance": "tests/ground_truth.py reviewed planted labels",
    "role": "regression-evaluation",
    "label_scope": "targeted-units",
}


def test_legacy_duplicate_does_not_inherit_targeted_stage_resolution():
    duplicate = {
        "candidate_id": "duplicate", "state":
        CandidateState.RESOLVED_DUPLICATE.value, "merged_into": "canonical"}
    canonical = {
        "candidate_id": "canonical", "state":
        CandidateState.RESOLVED_VULNERABLE.value, "merged_into": ""}
    assert _effective_resolution(
        duplicate, {"duplicate": duplicate, "canonical": canonical}) is duplicate


def _assertions():
    out = []
    for prefix, rows, vulnerable in (
            ("planted", PLANTED, True),
            ("expected-absent", EXPECTED_ABSENT, False)):
        for index, planted in enumerate(rows, 1):
            repository_scoped = planted.file.startswith("(")
            out.append(TargetedAssertion(
                truth_key="%s-%03d" % (prefix, index),
                class_id=planted.class_id,
                is_vulnerable=vulnerable,
                locator_kind=("repository" if repository_scoped else "source"),
                # Class 84 is presented at the logical repository location
                # "(agent config)", but agent/SKILL.md is its source provenance.
                locator_path=("agent/SKILL.md" if repository_scoped
                              else planted.file),
                line=(0 if repository_scoped else planted.line),
                symbol=(planted.file if repository_scoped else ""),
                basis=planted.why,
                runtime_required=False,
            ))
    return tuple(out)


@pytest.fixture(scope="module")
def polyrepo_measurement(tmp_path_factory):
    directory = tmp_path_factory.mktemp("polyrepo-targeted-evaluation")
    ledger_path = str(directory / "coverage.sqlite")
    result = compile_repository(
        REPOSITORY, ledger_path=ledger_path, llm=NullLLM(), model_routes=(),
        cache_path=None, prove_findings=True, executor=None)
    ledger = Ledger(ledger_path)
    measurement = measure_targeted_compilation(
        ledger, result.stats["analysis_id"], _assertions(), result,
        dataset=DATASET)
    try:
        yield ledger, result, measurement, directory
    finally:
        ledger.close()


def test_polyrepo_targeted_metrics_preserve_unknown_stage_boundaries(
        polyrepo_measurement):
    _ledger, _result, measurement, _directory = polyrepo_measurement
    headline = measurement.report["headline"]
    assert headline == {
        "repository_recall": 1.0,
        "universe_discovery_recall": None,
        "candidate_generation_recall": 1.0,
        "evidence_retrieval_recall": None,
        "reasoning_recall": None,
        "adjudication_recall": None,
        "runtime_recall": None,
        "end_to_end_recall": 1.0,
        "precision": 1.0,
        "false_positives": 0,
    }

    discovery = measurement.report["stages"]["universe_discovery"]
    assert discovery["true_positives"] == 19
    assert discovery["unknown_vulnerable"] == 18
    assert discovery["recall_lower_bound"] == 19 / 37
    assert discovery["recall_upper_bound"] == 1.0

    adjudication = measurement.report["stages"]["adjudication"]
    assert adjudication["true_positives"] == 9
    assert adjudication["unknown_vulnerable"] == 28
    assert adjudication["recall_lower_bound"] == 9 / 37
    assert adjudication["recall_upper_bound"] == 1.0

    for stage in ("evidence_retrieval", "reasoning"):
        observed = measurement.report["stages"][stage]
        assert observed["recall"] is None
        assert observed["unknown_vulnerable"] == 37


def test_candidate_and_report_evidence_are_distinct_and_line_is_advisory(
        polyrepo_measurement):
    _ledger, _result, measurement, _directory = polyrepo_measurement
    units = {
        row["truth"]["truth_key"]: row for row in measurement.report["units"]}

    # The planted label is line 8 while extraction attributes the Java string
    # literal to line 7. The fixture's reviewed contract is file/class scoped.
    payment = units["planted-016"]
    assert payment["truth"]["locator"]["line"] == 8
    candidate_refs = payment["observation"]["stages"][
        "candidate_generation"]["evidence_refs"]
    report_refs = payment["observation"]["stages"]["reporting"][
        "evidence_refs"]
    assert candidate_refs and all(
        ref.startswith("ledger:candidate:") for ref in candidate_refs)
    assert report_refs and all(
        ref.startswith("report:finding:") for ref in report_refs)
    assert payment["observation"]["stages"]["reasoning"]["status"] == \
        "not_observed"
    assert ADAPTER_SCHEMA in payment["observation"]["note"]


def test_lossless_sidecar_does_not_coerce_unknowns_into_ledger_booleans(
        polyrepo_measurement):
    ledger, result, measurement, directory = polyrepo_measurement
    sidecar = str(directory / "targeted-evaluation.json")
    ingested = ingest_evaluation(
        ledger, result.stats["analysis_id"], measurement.manifest,
        measurement.observations, sidecar_path=sidecar)
    assert ingested["ledger_projection"]["state"] == "complete"
    assert ingested["ledger_projection"]["projected_truth_ids"] == []
    assert len(ingested["ledger_projection"]["omitted"]) == 38
    assert verify_evaluation_sidecar(sidecar) == ingested

    # The canonical sidecar carries exact measured boundaries. The current
    # boolean ledger projection cannot represent their unknown intermediate
    # stages, so it correctly retains a null denominator instead of lying.
    metrics = ledger.metrics(result.stats["analysis_id"])
    assert metrics["repository_processing_recall"] is None
    assert metrics["candidate_generation_recall"] is None
    assert metrics["end_to_end_recall"] is None
    assert ingested["headline"]["candidate_generation_recall"] == 1.0
    assert ingested["headline"]["end_to_end_recall"] == 1.0


def test_manifest_rejects_a_label_outside_the_bound_artifact(
        polyrepo_measurement):
    ledger, result, _measurement, _directory = polyrepo_measurement
    bad = TargetedAssertion(
        truth_key="outside", class_id=1, is_vulnerable=True,
        locator_kind="source", locator_path="not-in-artifact.py", line=1,
        basis="must not be silently scored against a different subject")
    with pytest.raises(ValueError, match="absent from the analyzed artifact"):
        build_targeted_manifest(
            ledger, result.stats["analysis_id"], (bad,), dataset=DATASET)
