import copy

import pytest

from prism.identity import digest_value
from prism.ledger import COMPLETENESS_DIMENSIONS, LEDGER_SCHEMA
from prism.primitive_coverage import (
    PRIMITIVE_COVERAGE_SCHEMA,
    PrimitiveCoverageError,
    project_primitive_coverage,
)
from prism.registry import CLASS_SPECS, registry_payload


def _snapshot():
    classes = []
    resolution = {}
    for class_id in CLASS_SPECS:
        row = {"class_id": class_id}
        for dimension in COMPLETENESS_DIMENSIONS:
            row[dimension] = {
                "complete": class_id in {1, 8},
                "exhaustive": class_id == 1,
            }
        classes.append(row)
        resolution[str(class_id)] = {
            "class_id": class_id,
            "candidate_obligations": 2 if class_id == 1 else 0,
            "substantively_resolved": 1 if class_id == 1 else 0,
            "deterministically_resolved": 1 if class_id == 1 else 0,
            "substantive_resolution_rate": 0.5 if class_id == 1 else None,
            "deterministic_resolution_rate": 0.5 if class_id == 1 else None,
        }
    return {
        "schema": LEDGER_SCHEMA,
        "analysis_id": "analysis",
        "artifact_id": "artifact",
        "classes": classes,
        "metrics": {"candidate_resolution_by_class": resolution},
    }


def test_projection_covers_the_exact_registry_mapping_without_new_semantics():
    report = project_primitive_coverage(_snapshot())
    expected_primitives = {
        primitive for spec in CLASS_SPECS.values() for primitive in spec.primitives}
    assert report["schema"] == PRIMITIVE_COVERAGE_SCHEMA
    assert report["registry_digest"] == digest_value(registry_payload())
    assert report["totals"] == {
        "classes": 86,
        "primitives": len(expected_primitives),
        "class_primitive_assignments": sum(
            len(spec.primitives) for spec in CLASS_SPECS.values()),
    }
    assert [row["primitive"] for row in report["primitives"]] == \
        sorted(expected_primitives)


def test_class_attribution_is_explicitly_non_additive_across_primitives():
    report = project_primitive_coverage(_snapshot())
    rows = {row["primitive"]: row for row in report["primitives"]}
    # Class 1 depends on both primitives, so both rows expose its same two
    # obligations.  That is leverage attribution, never two global totals.
    for primitive in CLASS_SPECS[1].primitives:
        assert 1 in rows[primitive]["class_ids"]
        assert rows[primitive]["class_attributed_candidate_accounting"][
            "candidate_obligations"] >= 2
    assert "not globally additive" in report["definitions"]["candidate_counting"]


def test_dimension_projection_counts_only_declared_dependent_classes():
    report = project_primitive_coverage(_snapshot())
    row = next(row for row in report["primitives"]
               if row["primitive"] == "response-context")
    dependent = set(row["class_ids"])
    assert 8 in dependent
    assert row["dimensions"]["candidate"]["complete_classes"] == len(
        dependent & {1, 8})
    assert row["dimensions"]["candidate"]["exhaustive_classes"] == len(
        dependent & {1})


@pytest.mark.parametrize("mutation", ["missing-class", "integer-resolution-key"])
def test_projection_rejects_inexact_snapshot_denominators(mutation):
    snapshot = copy.deepcopy(_snapshot())
    if mutation == "missing-class":
        snapshot["classes"].pop()
    else:
        snapshot["metrics"]["candidate_resolution_by_class"][1] = \
            snapshot["metrics"]["candidate_resolution_by_class"].pop("1")
    with pytest.raises(PrimitiveCoverageError):
        project_primitive_coverage(snapshot)
