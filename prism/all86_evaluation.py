"""Deterministic, artifact-producing evaluation of every registered class.

This module is orchestration, not a second analysis engine.  It runs the
canonical compiler with no class filter, reads the canonical Coverage Ledger,
and persists its existing projections.  When caller-supplied targeted truth is
available it uses :mod:`prism.targeted_evaluation` and
:mod:`prism.evaluation`; an absent or unobserved denominator stays ``None``.

The SQLite ledger is created first and remains the crash-recovery authority.
``run-summary.json`` is written last, after every projection has been generated
and (when present) the lossless evaluation sidecar has been semantically
verified.  A missing summary therefore means the artifact bundle was not
committed, while the ledger still exposes all outstanding obligations.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import math
import os
import tempfile
import time
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from .compiler import compile_repository
from .evaluation import (
    STAGES,
    TruthManifest,
    ingest_evaluation,
    load_observation_set,
    load_truth_manifest,
    validate_evaluation_sidecar,
)
from .identity import digest_value
from .ledger import COMPLETENESS_DIMENSIONS, Ledger
from .llm import NullLLM
from .primitive_coverage import project_primitive_coverage
from .registry import CLASS_SPECS, registry_payload
from .targeted_evaluation import (
    TargetedAssertion,
    measure_targeted_compilation,
)


ALL86_RUN_SCHEMA = "prism-all-classes-evaluation-run/1"
UNRESOLVED_EXPORT_SCHEMA = "prism-unresolved-candidates/1"

LEDGER_FILE = "coverage.sqlite3"
SCAN_RESULT_FILE = "scan-result.json"
TRUTH_MANIFEST_FILE = "truth-manifest.json"
OBSERVATIONS_FILE = "observations.json"
EVALUATION_FILE = "targeted-evaluation.json"
COVERAGE_SNAPSHOT_FILE = "coverage-snapshot.json"
PRIMITIVE_COVERAGE_FILE = "primitive-coverage.json"
UNRESOLVED_FILE = "unresolved-candidates.json"
RUN_SUMMARY_FILE = "run-summary.json"

_TRUTH_FILES = (TRUTH_MANIFEST_FILE, OBSERVATIONS_FILE, EVALUATION_FILE)
_QUALITY_KEYS = (
    "repository_recall",
    "universe_discovery_recall",
    "candidate_generation_recall",
    "evidence_retrieval_recall",
    "reasoning_recall",
    "adjudication_recall",
    "runtime_recall",
    "end_to_end_recall",
    "precision",
)


class All86EvaluationError(ValueError):
    """The run cannot produce one exact, all-class evaluation bundle."""


@dataclass(frozen=True)
class All86EvaluationRun:
    """Paths and committed summary returned by :func:`run_all86_evaluation`."""

    output_dir: str
    ledger_path: str
    summary_path: str
    summary: Mapping[str, Any]


def _atomic_write_json(path: str, value: Any) -> None:
    """Durably replace one JSON projection without exposing partial bytes."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".prism-eval-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, sort_keys=True,
                      ensure_ascii=False, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _file_digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _retire_committed_summary(output_dir: str) -> None:
    """Make an earlier commit marker historical before mutating its ledger.

    A rerun can append lease/events or evaluation rows to the same durable
    ledger.  Leaving the previous ``run-summary.json`` in place while that work
    is in progress would make its now-stale artifact hashes look current after
    a crash.  The content-addressed historical copy is retained; only a newly
    completed run recreates the canonical summary path.
    """
    current = os.path.join(output_dir, RUN_SUMMARY_FILE)
    if not os.path.isfile(current):
        return
    archived = os.path.join(
        output_dir,
        "run-summary.previous.%s.json" % _file_digest(current)[:16])
    os.replace(current, archived)


def _output_exclusions(repository: str, output_dir: str) -> Sequence[str]:
    """Return a repository-relative exclusion only when output is in scope."""
    subject = os.path.realpath(repository)
    output = os.path.realpath(output_dir)
    try:
        inside = os.path.commonpath((subject, output)) == subject
    except ValueError:  # pragma: no cover - different Windows drives
        inside = False
    if not inside:
        return ()
    relative = os.path.relpath(output, subject).replace(os.sep, "/")
    if relative == ".":
        raise All86EvaluationError(
            "evaluation output cannot be the repository root")
    return (relative,)


def _assert_exact_classes(result: Any, snapshot: Mapping[str, Any]) -> None:
    expected = set(CLASS_SPECS)
    result_ids = [row.class_id for row in result.coverage]
    snapshot_ids = [row.get("class_id") for row in snapshot.get("classes", [])
                    if isinstance(row, dict)]
    resolution = (snapshot.get("metrics") or {}).get(
        "candidate_resolution_by_class")
    if (len(result_ids) != len(expected) or set(result_ids) != expected or
            len(snapshot_ids) != len(expected) or
            set(snapshot_ids) != expected or
            not isinstance(resolution, dict) or
            set(resolution) != {str(class_id) for class_id in expected}):
        raise All86EvaluationError(
            "compiler, coverage snapshot, and candidate accounting must each "
            "cover the canonical registry exactly")


def _assertions_from_manifest(
        manifest: TruthManifest) -> Tuple[TargetedAssertion, ...]:
    return tuple(TargetedAssertion(
        truth_key=unit.truth_key,
        class_id=unit.class_id,
        is_vulnerable=unit.is_vulnerable,
        locator_kind=unit.locator.kind,
        locator_path=unit.locator.path,
        line=unit.locator.line,
        symbol=unit.locator.symbol,
        basis=unit.basis,
        runtime_required=unit.runtime_required,
    ) for unit in manifest.units)


def _refuse_stale_truth_projection(
        output_dir: str, manifest: TruthManifest, observations: Any) -> None:
    manifest_path = os.path.join(output_dir, TRUTH_MANIFEST_FILE)
    if (os.path.exists(manifest_path) and
            load_truth_manifest(manifest_path).dict() != manifest.dict()):
        raise All86EvaluationError(
            "existing truth-manifest.json differs from this evaluation")
    observation_path = os.path.join(output_dir, OBSERVATIONS_FILE)
    if (os.path.exists(observation_path) and
            load_observation_set(observation_path).dict() != observations.dict()):
        raise All86EvaluationError(
            "existing observations.json differs from this evaluation")


def _null_quality(reason: str) -> Dict[str, Any]:
    return {
        "available": False,
        "reason": reason,
        "headline": {
            **{key: None for key in _QUALITY_KEYS},
            "false_positives": None,
        },
        "stage_bounds": {
            stage: {
                "recall": None,
                "recall_lower_bound": None,
                "recall_upper_bound": None,
                "reason": reason,
            }
            for stage in STAGES
        },
    }


def _quality(evaluation: Mapping[str, Any]) -> Dict[str, Any]:
    stages = evaluation["stages"]
    return {
        "available": True,
        "semantic_validation": "passed",
        "reason": (
            "targeted caller-supplied labels; content-addressed but not "
            "authenticated or temporally pre-registered"),
        "truth_manifest_id": evaluation["truth_manifest_id"],
        "observation_set_id": evaluation["observation_set_id"],
        "evaluation_id": evaluation["evaluation_id"],
        "headline": dict(evaluation["headline"]),
        "stage_bounds": {
            stage: {
                "recall": stages[stage]["recall"],
                "recall_lower_bound": stages[stage]["recall_lower_bound"],
                "recall_upper_bound": stages[stage]["recall_upper_bound"],
                "measurement_complete": stages[stage]["measurement_complete"],
                "true_positives": stages[stage]["true_positives"],
                "known_false_negatives": stages[stage]["known_false_negatives"],
                "unknown_vulnerable": stages[stage]["unknown_vulnerable"],
            }
            for stage in STAGES
        },
    }


def _class_projection(
        snapshot: Mapping[str, Any], unresolved: Sequence[Mapping[str, Any]]) \
        -> Tuple[Dict[str, Any], ...]:
    completeness = {row["class_id"]: row for row in snapshot["classes"]}
    accounting = snapshot["metrics"]["candidate_resolution_by_class"]
    usage = snapshot["metrics"]["model_usage_by_class"]
    open_counts = Counter(int(row["class_id"]) for row in unresolved)
    rows = []
    for class_id in sorted(CLASS_SPECS):
        spec = CLASS_SPECS[class_id]
        class_complete = completeness[class_id]
        rows.append({
            "class_id": class_id,
            "name": spec.name,
            "class_role": spec.class_role.value,
            "completeness_kind": spec.completeness_kind.value,
            "generator_status": spec.generator_status.value,
            "runtime_strategy": spec.runtime_strategy.value,
            "runtime_support": spec.runtime_support.value,
            "dimensions": {
                dimension: class_complete[dimension]
                for dimension in COMPLETENESS_DIMENSIONS
            },
            "candidate_accounting": accounting[str(class_id)],
            "model_usage": _usage_with_zeros(
                usage.get(str(class_id)), class_id=class_id),
            "unresolved_obligations": open_counts.get(class_id, 0),
        })
    return tuple(rows)


def _usage_with_zeros(value: Optional[Mapping[str, Any]], **identity: Any) \
        -> Dict[str, Any]:
    row = dict(value or {
        **identity,
        "calls": 0,
        "tokens_in": 0,
        "cached_input_tokens": 0,
        "tokens_out": 0,
        "reasoning_tokens": 0,
        "cost_usd": 0.0,
        "escalations": 0,
        "usage_unknown_attempts": 0,
    })
    # This is the exact numerator used by Ledger.tokens_per_validated_finding.
    # Reasoning tokens remain a separate provider-reported field.
    row["tokens_total"] = row["tokens_in"] + row["tokens_out"]
    return row


def _candidate_usage_projection(
        metrics: Mapping[str, Any], candidates: Sequence[Mapping[str, Any]]) \
        -> Tuple[Dict[str, Any], ...]:
    usage = metrics["model_usage_by_candidate"]
    rows = []
    for candidate in candidates:
        candidate_id = candidate["candidate_id"]
        class_id = int(candidate["class_id"])
        row = _usage_with_zeros(
            usage.get(candidate_id),
            candidate_id=candidate_id,
            class_id=class_id,
        )
        row["declared_primitives"] = list(CLASS_SPECS[class_id].primitives)
        row["resolution_state"] = candidate["state"]
        rows.append(row)
    return tuple(rows)


def _artifact_index(output_dir: str, names: Sequence[str]) -> Dict[str, Any]:
    rows = []
    for name in names:
        path = os.path.join(output_dir, name)
        rows.append({
            "path": name,
            "sha256": _file_digest(path),
            "bytes": os.path.getsize(path),
        })
    return {
        "digest_algorithm": "sha256",
        "files": rows,
        "root": digest_value(rows),
    }


def run_all86_evaluation(
        repository: str, output_dir: str, *,
        assertions: Sequence[TargetedAssertion] = (),
        dataset: Optional[Mapping[str, str]] = None,
        truth_manifest: Optional[TruthManifest] = None,
        llm: Any = None,
        model_routes: Optional[Sequence[Any]] = None,
        prove_findings: bool = True,
        executor: Any = None,
        resume_model_work: bool = False,
        run_runtime_work: bool = False,
        resume_runtime_work: bool = False,
        runtime_limit: int = 0) -> All86EvaluationRun:
    """Run every registered class and persist one auditable evaluation bundle.

    Truth is optional because inventing labels is worse than a null metric.
    Callers may pass either existing canonical ``truth_manifest`` or raw
    :class:`TargetedAssertion` values plus the canonical dataset metadata used
    by :func:`prism.targeted_evaluation.build_targeted_manifest`.  They may not
    pass both.  Without truth, the three truth artifacts are intentionally
    absent and the committed summary carries explicit null metrics.
    """
    repository = os.path.abspath(repository)
    output_dir = os.path.abspath(output_dir)
    if not os.path.isdir(repository):
        raise All86EvaluationError("repository is not a directory: %s" % repository)
    if truth_manifest is not None and assertions:
        raise All86EvaluationError(
            "pass either a canonical truth manifest or targeted assertions, not both")
    if truth_manifest is None and assertions and dataset is None:
        raise All86EvaluationError(
            "targeted assertions require canonical dataset metadata")
    if truth_manifest is None and not assertions and dataset is not None:
        raise All86EvaluationError("dataset metadata has no targeted assertions")
    if truth_manifest is None and not assertions:
        stale = [name for name in _TRUTH_FILES
                 if os.path.exists(os.path.join(output_dir, name))]
        if stale:
            raise All86EvaluationError(
                "output contains truth artifacts but this invocation supplied "
                "no truth: %s" % ", ".join(stale))

    exclusions = _output_exclusions(repository, output_dir)
    os.makedirs(output_dir, exist_ok=True)
    _retire_committed_summary(output_dir)
    ledger_path = os.path.join(output_dir, LEDGER_FILE)
    model_evidence_dir = os.path.join(output_dir, "model-evidence")
    runtime_evidence_dir = os.path.join(output_dir, "runtime-evidence")
    started = time.monotonic()
    from .deterministic_validators import production_deterministic_adjudicator
    result = compile_repository(
        repository,
        ledger_path=ledger_path,
        llm=(llm if llm is not None else NullLLM()),
        model_routes=model_routes,
        adjudicator=production_deterministic_adjudicator(),
        cache_path=None,
        evidence_dir=model_evidence_dir,
        only_classes=None,
        include=None,
        prove_findings=prove_findings,
        harness_dir=None,
        executor=executor,
        resume_model_work=resume_model_work,
        run_runtime_work=run_runtime_work,
        resume_runtime_work=resume_runtime_work,
        runtime_limit=runtime_limit,
        runtime_evidence_dir=runtime_evidence_dir,
        exclude_paths=list(exclusions),
    )
    analysis_id = result.stats.get("analysis_id")
    if not isinstance(analysis_id, str) or not analysis_id:
        raise All86EvaluationError("compiler returned no canonical analysis identity")

    evaluation: Optional[Dict[str, Any]] = None
    manifest: Optional[TruthManifest] = None
    observations = None
    with Ledger(ledger_path) as ledger:
        if truth_manifest is not None:
            manifest = truth_manifest
            selected_assertions = _assertions_from_manifest(manifest)
            selected_dataset = manifest.dataset
        else:
            selected_assertions = tuple(assertions)
            selected_dataset = dataset

        if selected_assertions:
            measurement = measure_targeted_compilation(
                ledger, analysis_id, selected_assertions, result,
                dataset=selected_dataset or {})
            manifest = measurement.manifest
            observations = measurement.observations
            if (truth_manifest is not None and
                    manifest.dict() != truth_manifest.dict()):
                raise All86EvaluationError(
                    "supplied truth manifest differs from the canonical "
                    "artifact-bound targeted manifest")
            _refuse_stale_truth_projection(
                output_dir, manifest, observations)
            evaluation = ingest_evaluation(
                ledger, analysis_id, manifest, observations,
                sidecar_path=os.path.join(output_dir, EVALUATION_FILE))
            evaluation = validate_evaluation_sidecar(evaluation)

        snapshot = ledger.completeness_snapshot(analysis_id)
        unresolved = ledger.unresolved_obligations(analysis_id)
        with ledger._lock:
            all_candidates = [dict(row) for row in ledger._db.execute(
                "SELECT candidate_id,class_id,state FROM candidates "
                "WHERE analysis_id=? ORDER BY class_id,candidate_id",
                (analysis_id,)).fetchall()]

    _assert_exact_classes(result, snapshot)
    if snapshot["metrics"]["unresolved_obligations"] != len(unresolved):
        raise All86EvaluationError(
            "unresolved export differs from the canonical ledger metric")
    primitive = project_primitive_coverage(snapshot)
    class_rows = _class_projection(snapshot, unresolved)
    candidate_usage = _candidate_usage_projection(
        snapshot["metrics"], all_candidates)
    if len(candidate_usage) != sum(
            row["candidate_accounting"]["candidate_obligations"]
            for row in class_rows):
        raise All86EvaluationError(
            "candidate usage projection differs from obligation accounting")
    if sum(row["unresolved_obligations"] for row in class_rows) != len(unresolved):
        raise All86EvaluationError("per-class unresolved accounting is not additive")

    # Make the serialized ScanResult refer to the final snapshot, including any
    # lossless evaluation projection committed above.
    result.stats["coverage_ledger"] = snapshot
    scan_result = json.loads(result.json())
    unresolved_export = {
        "schema": UNRESOLVED_EXPORT_SCHEMA,
        "analysis_id": analysis_id,
        "artifact_id": snapshot["artifact_id"],
        "count": len(unresolved),
        "counts_by_class": {
            str(row["class_id"]): row["unresolved_obligations"]
            for row in class_rows
        },
        "candidates": unresolved,
    }

    _atomic_write_json(os.path.join(output_dir, SCAN_RESULT_FILE), scan_result)
    if evaluation is not None and manifest is not None and observations is not None:
        _atomic_write_json(
            os.path.join(output_dir, TRUTH_MANIFEST_FILE), manifest.dict())
        _atomic_write_json(
            os.path.join(output_dir, OBSERVATIONS_FILE), observations.dict())
        # Re-read the on-disk sidecar after all projection work; the persisted
        # bytes, not the in-memory mapping, are the authority included below.
        from .evaluation import verify_evaluation_sidecar
        evaluation = verify_evaluation_sidecar(
            os.path.join(output_dir, EVALUATION_FILE))
    _atomic_write_json(
        os.path.join(output_dir, COVERAGE_SNAPSHOT_FILE), snapshot)
    _atomic_write_json(
        os.path.join(output_dir, PRIMITIVE_COVERAGE_FILE), primitive)
    _atomic_write_json(
        os.path.join(output_dir, UNRESOLVED_FILE), unresolved_export)

    elapsed = time.monotonic() - started
    if not math.isfinite(elapsed) or elapsed < 0:  # pragma: no cover - monotonic
        raise All86EvaluationError("process wall-time observation is invalid")
    artifact_names = [
        LEDGER_FILE,
        SCAN_RESULT_FILE,
        COVERAGE_SNAPSHOT_FILE,
        PRIMITIVE_COVERAGE_FILE,
        UNRESOLVED_FILE,
    ]
    if evaluation is not None:
        artifact_names.extend(_TRUTH_FILES)
    artifact_index = _artifact_index(output_dir, artifact_names)
    metrics = snapshot["metrics"]
    detector_failure_ids = sorted({
        int(affected.split(":", 1)[1])
        for diagnostic in result.stats.get("diagnostics", [])
        if diagnostic.get("kind") == "detector_raised"
        for affected in diagnostic.get("affects", [])
        if isinstance(affected, str) and affected.startswith("class:") and
        affected.split(":", 1)[1].isdigit()
    })
    summary: Dict[str, Any] = {
        "schema": ALL86_RUN_SCHEMA,
        "analysis_id": analysis_id,
        "artifact_id": snapshot["artifact_id"],
        "repository_manifest_digest": snapshot["commitment"][
            "repository_manifest_digest"],
        "registry_digest": digest_value(registry_payload()),
        "classes_registered": len(CLASS_SPECS),
        "classes_executed": len(class_rows),
        "all_registered_classes_executed": len(class_rows) == len(CLASS_SPECS),
        "class_execution_boundary": {
            "definition": (
                "a registry class was invoked and has an exact ledger and "
                "report coverage row; detector failures remain explicit "
                "incomplete rows rather than disappearing"),
            "detector_failure_count": len(detector_failure_ids),
            "detector_failure_class_ids": detector_failure_ids,
        },
        "measurement_scope": {
            "repository": repository,
            "class_filter": None,
            "cache": None,
            "model_adapter": getattr(llm, "name", type(llm).__name__)
                             if llm is not None else "null",
            "model_routes_argument": (
                "compiler-default" if model_routes is None
                else len(model_routes)),
            "model_calls_recorded": sum(
                row["calls"] for row in
                metrics["model_usage_by_class"].values()),
            "runtime_requested": bool(run_runtime_work),
            "wall_time_sec": elapsed,
            "wall_time_provenance": (
                "caller-process monotonic observation; not an immutable ledger "
                "snapshot or external billing receipt"),
        },
        "completeness": snapshot["dimensions"],
        "classes": list(class_rows),
        "candidate_totals": {
            "obligations": sum(
                row["candidate_accounting"]["candidate_obligations"]
                for row in class_rows),
            "substantively_resolved": sum(
                row["candidate_accounting"]["substantively_resolved"]
                for row in class_rows),
            "deterministically_resolved": sum(
                row["candidate_accounting"]["deterministically_resolved"]
                for row in class_rows),
            "unresolved": len(unresolved),
        },
        "findings": {
            "presented": len(result.findings),
            "active": sum(not finding.suppressed for finding in result.findings),
            "suppressed": sum(finding.suppressed for finding in result.findings),
        },
        "quality": (_quality(evaluation) if evaluation is not None else
                    _null_quality(
                        "no caller-supplied labeled truth; recall, precision, "
                        "false positives, and their bounds are unmeasured")),
        "usage_and_resolution_metrics": metrics,
        "model_usage_projection": {
            "definitions": {
                "tokens_total": (
                    "ledger-attributed input plus output tokens; reasoning "
                    "tokens remain separately reported"),
                "zero_rows": (
                    "classes/candidates with no persisted model call are "
                    "retained with zero usage rather than omitted"),
                "validated_finding_attribution": (
                    "candidate obligations in RESOLVED_VULNERABLE; this is "
                    "candidate/finding attribution, not presentation-path "
                    "deduplication"),
            },
            "by_class": {
                str(row["class_id"]): row["model_usage"]
                for row in class_rows
            },
            "by_candidate": list(candidate_usage),
            "by_validated_finding": [
                row for row in candidate_usage
                if row["resolution_state"] == "RESOLVED_VULNERABLE"
            ],
        },
        "artifacts": artifact_index,
    }
    summary["summary_digest"] = digest_value(summary)
    _atomic_write_json(os.path.join(output_dir, RUN_SUMMARY_FILE), summary)
    return All86EvaluationRun(
        output_dir=output_dir,
        ledger_path=ledger_path,
        summary_path=os.path.join(output_dir, RUN_SUMMARY_FILE),
        summary=summary,
    )


__all__ = [
    "ALL86_RUN_SCHEMA", "All86EvaluationError", "All86EvaluationRun",
    "COVERAGE_SNAPSHOT_FILE", "EVALUATION_FILE", "LEDGER_FILE",
    "OBSERVATIONS_FILE", "PRIMITIVE_COVERAGE_FILE", "RUN_SUMMARY_FILE",
    "SCAN_RESULT_FILE", "TRUTH_MANIFEST_FILE", "UNRESOLVED_FILE",
    "UNRESOLVED_EXPORT_SCHEMA", "run_all86_evaluation",
]
