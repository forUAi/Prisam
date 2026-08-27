"""Quality-matched cost comparison for bounded and broad analysis runs.

Cost is meaningful only beside the same sealed truth set and its measured
quality.  This module therefore refuses to compare different artifacts or truth
manifests, carries null quality measurements through unchanged, and emits a
cost-reduction conclusion only when the core recall/precision vector is fully
observed and exactly matched.

The comparison is a projection.  The Coverage Ledger and the semantically
verified evaluation sidecars remain the authorities for recorded attempts,
usage, truth and stage outcomes.  The caller supplies wall time, and schema v1
does not bind an immutable ledger snapshot or billing receipt; governed
experiments must retain those artifacts if they need that stronger claim.
"""
from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

from .evaluation import (
    EVALUATION_SIDECAR_SCHEMA,
    EvaluationError,
    evaluation_projection_rows,
    validate_evaluation_sidecar,
)
from .identity import digest_value
from .ledger import CandidateState, Ledger, LedgerError


COST_RUN_SCHEMA = "prism-cost-quality-run/1"
COST_COMPARISON_SCHEMA = "prism-cost-quality-comparison/1"

QUALITY_KEYS: Tuple[str, ...] = (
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

# These are the minimum measurements needed before a lower-cost architecture
# may be described as quality-matched. Runtime recall is deliberately omitted
# when neither truth set requires runtime; its null denominator remains visible.
QUALITY_MATCH_KEYS: Tuple[str, ...] = (
    "repository_recall",
    "universe_discovery_recall",
    "candidate_generation_recall",
    "evidence_retrieval_recall",
    "reasoning_recall",
    "adjudication_recall",
    "end_to_end_recall",
    "precision",
)


class CostComparisonError(ValueError):
    """Two measurements cannot support a sound cost/quality comparison."""


@dataclass(frozen=True)
class CostQualityRun:
    schema: str
    architecture: str
    analysis_id: str
    artifact_id: str
    truth_manifest_id: str
    evaluation_id: str
    wall_time_sec: float
    model_calls: int
    tokens_in: int
    cached_input_tokens: int
    tokens_out: int
    reasoning_tokens: int
    model_cost_usd: float
    runtime_attempts: int
    validated_findings: int
    unresolved_obligations: int
    quality: Mapping[str, Optional[float]]

    def validate(self) -> None:
        if self.schema != COST_RUN_SCHEMA:
            raise CostComparisonError("unsupported cost-run schema")
        if not all((self.architecture.strip(), self.analysis_id,
                    self.artifact_id, self.truth_manifest_id,
                    self.evaluation_id)):
            raise CostComparisonError("cost run requires exact run and truth identity")
        numeric = {
            "wall_time_sec": self.wall_time_sec,
            "model_cost_usd": self.model_cost_usd,
        }
        for name, value in numeric.items():
            if (isinstance(value, bool) or not isinstance(value, (int, float)) or
                    not math.isfinite(float(value)) or float(value) < 0):
                raise CostComparisonError("%s must be finite and non-negative" % name)
        counters = {
            "model_calls": self.model_calls,
            "tokens_in": self.tokens_in,
            "cached_input_tokens": self.cached_input_tokens,
            "tokens_out": self.tokens_out,
            "reasoning_tokens": self.reasoning_tokens,
            "runtime_attempts": self.runtime_attempts,
            "validated_findings": self.validated_findings,
            "unresolved_obligations": self.unresolved_obligations,
        }
        for name, value in counters.items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise CostComparisonError("%s must be a non-negative integer" % name)
        if self.cached_input_tokens > self.tokens_in:
            raise CostComparisonError("cached input tokens cannot exceed input tokens")
        if set(self.quality) != set(QUALITY_KEYS):
            raise CostComparisonError("cost run has an incomplete quality vector")
        for name, value in self.quality.items():
            if value is None:
                continue
            if (isinstance(value, bool) or not isinstance(value, (int, float)) or
                    not math.isfinite(float(value)) or not 0 <= float(value) <= 1):
                raise CostComparisonError(
                    "quality metric %s must be null or a finite rate" % name)

    def dict(self) -> Dict[str, Any]:
        self.validate()
        value = asdict(self)
        value["quality"] = dict(self.quality)
        return value


def _evaluation_quality(evaluation: Mapping[str, Any]) \
        -> Dict[str, Optional[float]]:
    if evaluation.get("schema") != EVALUATION_SIDECAR_SCHEMA:
        raise CostComparisonError("cost comparison requires a sealed stage evaluation")
    headline = evaluation.get("headline")
    if not isinstance(headline, dict):
        raise CostComparisonError("stage evaluation has no headline metrics")
    missing = sorted(set(QUALITY_KEYS) - set(headline))
    if missing:
        raise CostComparisonError(
            "stage evaluation lacks quality metrics: %s" % missing)
    return {name: headline[name] for name in QUALITY_KEYS}


def measure_cost_run(
        ledger: Ledger, evaluation: Mapping[str, Any], *,
        architecture: str, wall_time_sec: float) -> CostQualityRun:
    """Join one verified evaluation to currently recorded ledger usage."""
    try:
        evaluation = validate_evaluation_sidecar(evaluation)
    except EvaluationError as exc:
        raise CostComparisonError(
            "cost comparison requires a semantically verified stage evaluation: %s" %
            exc) from exc
    if evaluation["ledger_projection"]["state"] != "complete":
        raise CostComparisonError(
            "cost comparison requires a completed ledger projection")
    analysis_id = str(evaluation.get("analysis_id", ""))
    analysis = ledger._one(
        "SELECT artifact_id FROM analyses WHERE analysis_id=?", (analysis_id,))
    if not analysis:
        raise LedgerError("evaluation analysis does not exist in this ledger")
    artifact_id = str(evaluation.get("artifact_id", ""))
    if analysis["artifact_id"] != artifact_id:
        raise CostComparisonError(
            "evaluation artifact differs from its coverage-ledger analysis")
    expected_projection = {
        row["truth_id"]: row for row in evaluation_projection_rows(evaluation)
    }
    actual_projection = {
        row["truth_key"]: row for row in ledger._db.execute(
            "SELECT * FROM evaluation_observations WHERE analysis_id=?",
            (analysis_id,)).fetchall()
    }
    if set(actual_projection) != set(expected_projection):
        raise CostComparisonError(
            "completed evaluation projection differs from its coverage ledger")
    projection_fields = (
        "class_id", "is_vulnerable", "repository_processed", "discovered",
        "candidate_generated", "evidence_retrieved", "reasoned_vulnerable",
        "adjudicated_vulnerable", "runtime_required", "runtime_generated",
        "runtime_correct", "reported_vulnerable", "failure_stage",
        "failure_reason", "truth_manifest_digest", "truth_payload_digest",
    )
    for truth_id, expected in expected_projection.items():
        actual = actual_projection[truth_id]
        expected_values = (
            expected["class_id"], int(expected["is_vulnerable"]),
            int(expected["repository_processed"]), int(expected["discovered"]),
            int(expected["candidate_generated"]),
            int(expected["evidence_retrieved"]),
            int(expected["reasoned_vulnerable"]),
            int(expected["adjudicated_vulnerable"]),
            int(expected["runtime_required"]),
            int(expected["runtime_generated"]),
            int(expected["runtime_correct"]),
            int(expected["reported_vulnerable"]), expected["failure_stage"],
            expected["failure_reason"], expected["truth_manifest_digest"],
            expected["truth_payload_digest"],
        )
        if tuple(actual[field] for field in projection_fields) != expected_values:
            raise CostComparisonError(
                "evaluation truth projection differs from its coverage ledger")
    metrics = ledger.metrics(analysis_id)
    model_calls = ledger._one(
        "SELECT COUNT(*) AS n FROM model_calls WHERE analysis_id=?",
        (analysis_id,))["n"]
    validated = ledger._one(
        "SELECT COUNT(*) AS n FROM candidates WHERE analysis_id=? AND state=?",
        (analysis_id, CandidateState.RESOLVED_VULNERABLE.value))["n"]
    run = CostQualityRun(
        schema=COST_RUN_SCHEMA,
        architecture=architecture,
        analysis_id=analysis_id,
        artifact_id=artifact_id,
        truth_manifest_id=str(evaluation.get("truth_manifest_id", "")),
        evaluation_id=str(evaluation.get("evaluation_id", "")),
        wall_time_sec=float(wall_time_sec),
        model_calls=int(model_calls),
        tokens_in=int(metrics["tokens_in"]),
        cached_input_tokens=int(metrics["cached_input_tokens"]),
        tokens_out=int(metrics["tokens_out"]),
        reasoning_tokens=int(metrics["reasoning_tokens"]),
        model_cost_usd=float(metrics["model_cost_usd"]),
        runtime_attempts=int(metrics["runtime_attempts"]),
        validated_findings=int(validated),
        unresolved_obligations=int(metrics["unresolved_obligations"]),
        quality=_evaluation_quality(evaluation),
    )
    run.validate()
    return run


def _ratio(numerator: float, denominator: float) -> Optional[float]:
    return (numerator / denominator) if denominator else None


def compare_cost_runs(
        bounded: CostQualityRun, baseline: CostQualityRun) -> Dict[str, Any]:
    """Compare two runs without turning a cheaper lower-recall run into a win."""
    bounded.validate()
    baseline.validate()
    if bounded.artifact_id != baseline.artifact_id:
        raise CostComparisonError("cost runs analyze different artifacts")
    if bounded.truth_manifest_id != baseline.truth_manifest_id:
        raise CostComparisonError("cost runs use different truth manifests")

    quality_deltas: Dict[str, Optional[float]] = {}
    for key in QUALITY_KEYS:
        left = bounded.quality[key]
        right = baseline.quality[key]
        quality_deltas[key] = (
            None if left is None or right is None else float(left) - float(right))
    # Runtime recall is conditional: ``None`` on both sides is expected when
    # the sealed truth set contains no runtime-required units.  Once either run
    # has an observed runtime denominator, however, omitting it would allow two
    # measurably different runtime results to be called quality-matched.
    match_keys = QUALITY_MATCH_KEYS
    if (bounded.quality["runtime_recall"] is not None or
            baseline.quality["runtime_recall"] is not None):
        match_keys += ("runtime_recall",)
    comparable = all(
        bounded.quality[key] is not None and baseline.quality[key] is not None
        for key in match_keys)
    matched = comparable and all(
        bounded.quality[key] == baseline.quality[key]
        for key in match_keys)

    cost_lower = bounded.model_cost_usd < baseline.model_cost_usd
    claim_eligible = bool(matched and cost_lower and baseline.model_cost_usd > 0)
    if not comparable:
        reason = "core recall/precision measurements are incomplete"
    elif not matched:
        reason = "quality vectors differ; cost cannot be interpreted independently"
    elif baseline.model_cost_usd == 0:
        reason = "baseline model cost is zero, so no model-cost reduction ratio exists"
    elif not cost_lower:
        reason = "bounded-evidence model cost is not lower"
    else:
        reason = "quality matched and bounded-evidence model cost is lower"

    cost = {
        "model_cost_usd_delta": (
            bounded.model_cost_usd - baseline.model_cost_usd),
        "model_cost_ratio": _ratio(
            bounded.model_cost_usd, baseline.model_cost_usd),
        "wall_time_sec_delta": bounded.wall_time_sec - baseline.wall_time_sec,
        "wall_time_ratio": _ratio(
            bounded.wall_time_sec, baseline.wall_time_sec),
        "tokens_in_delta": bounded.tokens_in - baseline.tokens_in,
        "tokens_out_delta": bounded.tokens_out - baseline.tokens_out,
        "total_tokens_delta": (
            bounded.tokens_in + bounded.tokens_out -
            baseline.tokens_in - baseline.tokens_out),
        "validated_findings_delta": (
            bounded.validated_findings - baseline.validated_findings),
        "unresolved_obligations_delta": (
            bounded.unresolved_obligations - baseline.unresolved_obligations),
    }
    result: Dict[str, Any] = {
        "schema": COST_COMPARISON_SCHEMA,
        "artifact_id": bounded.artifact_id,
        "truth_manifest_id": bounded.truth_manifest_id,
        "bounded": bounded.dict(),
        "baseline": baseline.dict(),
        "quality_deltas_bounded_minus_baseline": quality_deltas,
        "cost_deltas_bounded_minus_baseline": cost,
        "quality_comparable": comparable,
        "quality_matched": matched,
        "cost_reduction_claim_eligible": claim_eligible,
        "interpretation": reason,
    }
    result["comparison_digest"] = digest_value(result)
    return result
