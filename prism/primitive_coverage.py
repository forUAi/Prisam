"""Registry-grounded coverage projection for shared security primitives.

The canonical unit of work remains a class candidate in the Coverage Ledger.
This module does not create a second ledger or infer primitive-level verdicts.
It projects the existing per-class completeness and candidate accounting onto
the registry's many-to-many class/primitive mapping so engineering work can be
prioritized by shared leverage without hiding any class obligation.
"""
from __future__ import annotations

from typing import Any, Dict, List, Mapping

from .identity import digest_value
from .ledger import COMPLETENESS_DIMENSIONS, LEDGER_SCHEMA
from .registry import CLASS_SPECS, registry_payload


PRIMITIVE_COVERAGE_SCHEMA = "prism-primitive-coverage/1"


class PrimitiveCoverageError(ValueError):
    """The supplied snapshot cannot support an exact primitive projection."""


def _require_bool(value: Any, where: str) -> bool:
    if type(value) is not bool:
        raise PrimitiveCoverageError("%s must be a boolean" % where)
    return value


def project_primitive_coverage(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
    """Project one canonical ledger snapshot onto registry primitives.

    Candidate counts are class-attributed.  A class that depends on multiple
    primitives contributes its class obligations to each dependency row; rows
    therefore expose engineering leverage and must not be summed as a global
    candidate total.  The snapshot's global metrics remain authoritative for
    that total.
    """
    if snapshot.get("schema") != LEDGER_SCHEMA:
        raise PrimitiveCoverageError("coverage snapshot schema is incompatible")
    analysis_id = snapshot.get("analysis_id")
    artifact_id = snapshot.get("artifact_id")
    if not isinstance(analysis_id, str) or not analysis_id:
        raise PrimitiveCoverageError("coverage snapshot has no analysis identity")
    if not isinstance(artifact_id, str) or not artifact_id:
        raise PrimitiveCoverageError("coverage snapshot has no artifact identity")

    raw_classes = snapshot.get("classes")
    if not isinstance(raw_classes, list):
        raise PrimitiveCoverageError("coverage snapshot classes must be a list")
    class_rows: Dict[int, Mapping[str, Any]] = {}
    for row in raw_classes:
        if not isinstance(row, dict) or type(row.get("class_id")) is not int:
            raise PrimitiveCoverageError("coverage snapshot class row is malformed")
        class_id = row["class_id"]
        if class_id in class_rows:
            raise PrimitiveCoverageError("coverage snapshot repeats class %d" % class_id)
        class_rows[class_id] = row
    if set(class_rows) != set(CLASS_SPECS):
        raise PrimitiveCoverageError(
            "coverage snapshot does not cover the canonical registry exactly")

    raw_resolution = (snapshot.get("metrics") or {}).get(
        "candidate_resolution_by_class")
    if not isinstance(raw_resolution, dict) or set(raw_resolution) != {
            str(class_id) for class_id in CLASS_SPECS}:
        raise PrimitiveCoverageError(
            "coverage snapshot lacks exact per-class candidate accounting")

    by_primitive: Dict[str, List[int]] = {}
    assignments = 0
    for class_id, spec in CLASS_SPECS.items():
        if len(spec.primitives) != len(set(spec.primitives)):
            raise PrimitiveCoverageError(
                "registry class %d repeats a primitive dependency" % class_id)
        for primitive in spec.primitives:
            by_primitive.setdefault(primitive, []).append(class_id)
            assignments += 1

    rows: List[Dict[str, Any]] = []
    for primitive, class_ids in sorted(by_primitive.items()):
        dimensions: Dict[str, Dict[str, Any]] = {}
        for dimension in COMPLETENESS_DIMENSIONS:
            complete = 0
            exhaustive = 0
            for class_id in class_ids:
                value = class_rows[class_id].get(dimension)
                if not isinstance(value, dict):
                    raise PrimitiveCoverageError(
                        "class %d lacks %s completeness" % (class_id, dimension))
                complete += _require_bool(
                    value.get("complete"),
                    "class %d %s.complete" % (class_id, dimension))
                exhaustive += _require_bool(
                    value.get("exhaustive"),
                    "class %d %s.exhaustive" % (class_id, dimension))
            dimensions[dimension] = {
                "complete_classes": complete,
                "exhaustive_classes": exhaustive,
                "dependent_classes": len(class_ids),
            }

        candidate = {
            "candidate_obligations": 0,
            "substantively_resolved": 0,
            "deterministically_resolved": 0,
        }
        for class_id in class_ids:
            value = raw_resolution[str(class_id)]
            if not isinstance(value, dict) or value.get("class_id") != class_id:
                raise PrimitiveCoverageError(
                    "candidate accounting identity differs for class %d" % class_id)
            for field in candidate:
                amount = value.get(field)
                if type(amount) is not int or amount < 0:
                    raise PrimitiveCoverageError(
                        "class %d candidate field %s is invalid" %
                        (class_id, field))
                candidate[field] += amount

        rows.append({
            "primitive": primitive,
            "class_ids": class_ids,
            "dependent_classes": len(class_ids),
            "dimensions": dimensions,
            "class_attributed_candidate_accounting": candidate,
        })

    return {
        "schema": PRIMITIVE_COVERAGE_SCHEMA,
        "analysis_id": analysis_id,
        "artifact_id": artifact_id,
        "registry_digest": digest_value(registry_payload()),
        "definitions": {
            "projection": (
                "class completeness and candidate accounting projected onto "
                "the canonical class-to-primitive dependency mapping"),
            "candidate_counting": (
                "class-attributed; a multi-primitive class appears in every "
                "dependency row, so primitive rows are not globally additive"),
        },
        "totals": {
            "classes": len(CLASS_SPECS),
            "primitives": len(rows),
            "class_primitive_assignments": assignments,
        },
        "primitives": rows,
    }


__all__ = [
    "PRIMITIVE_COVERAGE_SCHEMA", "PrimitiveCoverageError",
    "project_primitive_coverage",
]
