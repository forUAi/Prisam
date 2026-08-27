"""Labeled-truth ingestion and stage-attributed evaluation.

The Coverage Ledger has one row per truth unit and boolean projections for the
repository, universe discovery, candidate generation, evidence retrieval,
reasoning, adjudication, runtime, and final-report boundaries.  It also retains
a failure code and truth digests.  Those fields support exact metrics for fully
observed runs, but booleans cannot represent interrupted/unknown work and one
failure code cannot preserve both a false-positive boundary and its root cause.

This module keeps that ledger contract intact.  It validates content-addressed
truth and observation manifests, writes a lossless sidecar *before* projecting
representable rows into the ledger, and then marks the sidecar complete.  A
crash therefore leaves either no evaluation or a visible ``planned`` projection
that can be replayed idempotently.  Unknown observations are never coerced to
``False`` merely to fit a boolean column.  Content addressing proves which
caller-supplied labels and observations were measured; it is not a signature,
reviewer-independence proof, or temporal pre-registration mechanism.

Stage status means whether PRISM carried the targeted vulnerability hypothesis
through that boundary:

``positive``
    The unit was present/carried at the boundary.
``negative``
    The boundary was observed and the unit was not carried.
``blocked``
    A known upstream failure prevented this boundary from running.
``not_observed``
    Instrumentation is missing or the run was interrupted.  This is unknown,
    not a negative.
``not_required``
    The truth contract does not require this boundary (currently runtime only).

Metrics are exact only when every eligible unit at a boundary is observed.  If
not, the point metric is ``None`` and explicit lower/upper recall bounds remain.
Precision is scoped to the manifest's labeled targeted units; it is never
presented as whole-repository precision.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .identity import canonical_json, digest_value
from .ledger import Ledger, LedgerError
from .registry import CLASS_SPECS


TRUTH_MANIFEST_SCHEMA = "prism-ground-truth-manifest/1"
TRUTH_UNIT_SCHEMA = "prism-ground-truth-unit/1"
OBSERVATION_SET_SCHEMA = "prism-stage-observations/1"
EVALUATION_SIDECAR_SCHEMA = "prism-stage-evaluation/1"
LEDGER_PROJECTION_SCHEMA = "prism-evaluation-projection/1"

STAGES: Tuple[str, ...] = (
    "repository",
    "universe_discovery",
    "candidate_generation",
    "evidence_retrieval",
    "reasoning",
    "adjudication",
    "runtime_generation",
    "runtime_interpretation",
    "reporting",
)
RUNTIME_STAGES = frozenset({"runtime_generation", "runtime_interpretation"})
LEDGER_BOOLEAN_STAGES = (
    "repository", "universe_discovery", "candidate_generation",
    "evidence_retrieval", "reasoning", "adjudication", "reporting",
)

FALSE_POSITIVE_CATEGORIES = frozenset({
    "source_misclassified",
    "sink_misclassified",
    "impossible_flow",
    "unreachable_operation",
    "sanitizer_missed",
    "authorization_guard_missed",
    "environment_assumption",
    "model_reasoning_error",
    "runtime_interpretation_error",
    "duplicate_root_cause",
    "other_reviewed",
    "unattributed",
})

_FALSE_POSITIVE_LEDGER_STAGES = {
    "source_misclassified": "FALSE_POSITIVE_SOURCE",
    "sink_misclassified": "FALSE_POSITIVE_SINK",
    "impossible_flow": "FALSE_POSITIVE_FLOW",
    "unreachable_operation": "FALSE_POSITIVE_REACHABILITY",
    "sanitizer_missed": "FALSE_POSITIVE_SANITIZER",
    "authorization_guard_missed": "FALSE_POSITIVE_AUTHORIZATION",
    "environment_assumption": "FALSE_POSITIVE_ENVIRONMENT",
    "model_reasoning_error": "FALSE_POSITIVE_REASONING",
    "runtime_interpretation_error": "FALSE_POSITIVE_RUNTIME",
    "duplicate_root_cause": "FALSE_POSITIVE_DUPLICATE",
    "other_reviewed": "UNATTRIBUTED_FALSE_POSITIVE",
    "unattributed": "UNATTRIBUTED_FALSE_POSITIVE",
}

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_TRUTH_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,199}$")


class EvaluationError(ValueError):
    """A truth/evaluation artifact is malformed or contradicts its identity."""


class StageStatus(str, Enum):
    POSITIVE = "positive"
    NEGATIVE = "negative"
    BLOCKED = "blocked"
    NOT_OBSERVED = "not_observed"
    NOT_REQUIRED = "not_required"


@dataclass(frozen=True)
class TruthLocator:
    kind: str
    path: str
    line: int
    symbol: str


@dataclass(frozen=True)
class TruthUnit:
    truth_id: str
    truth_key: str
    class_id: int
    is_vulnerable: bool
    locator: TruthLocator
    runtime_required: bool
    basis: str


@dataclass(frozen=True)
class TruthManifest:
    schema: str
    manifest_id: str
    artifact_id: str
    artifact_manifest_digest: str
    dataset: Dict[str, str]
    units: Tuple[TruthUnit, ...]

    def dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "manifest_id": self.manifest_id,
            "artifact": {
                "artifact_id": self.artifact_id,
                "manifest_digest": self.artifact_manifest_digest,
            },
            "dataset": dict(self.dataset),
            "units": [{
                **asdict(unit),
                "locator": asdict(unit.locator),
            } for unit in self.units],
        }


@dataclass(frozen=True)
class StageObservation:
    status: StageStatus
    reason: str
    evidence_refs: Tuple[str, ...]


@dataclass(frozen=True)
class FalsePositiveAttribution:
    stage: str
    category: str
    detail: str


@dataclass(frozen=True)
class UnitObservation:
    truth_id: str
    stages: Dict[str, StageObservation]
    false_positive_attribution: Optional[FalsePositiveAttribution]
    note: str


@dataclass(frozen=True)
class ObservationSet:
    schema: str
    observation_set_id: str
    analysis_id: str
    artifact_id: str
    truth_manifest_id: str
    units: Tuple[UnitObservation, ...]

    def dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "observation_set_id": self.observation_set_id,
            "analysis_id": self.analysis_id,
            "artifact_id": self.artifact_id,
            "truth_manifest_id": self.truth_manifest_id,
            "units": [{
                "truth_id": unit.truth_id,
                "stages": {
                    stage: {
                        "status": observation.status.value,
                        "reason": observation.reason,
                        "evidence_refs": list(observation.evidence_refs),
                    }
                    for stage, observation in unit.stages.items()
                },
                "false_positive_attribution": (
                    asdict(unit.false_positive_attribution)
                    if unit.false_positive_attribution else None),
                "note": unit.note,
            } for unit in self.units],
        }


def _pairs_no_duplicates(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise EvaluationError("duplicate JSON key %r" % key)
        out[key] = value
    return out


def _invalid_json_constant(value: str) -> None:
    raise EvaluationError("non-finite JSON number %r is forbidden" % value)


def _read_json(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8", errors="strict") as stream:
            value = json.load(
                stream, object_pairs_hook=_pairs_no_duplicates,
                parse_constant=_invalid_json_constant)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise EvaluationError("cannot read strict JSON %s: %s" % (path, exc)) from exc
    if not isinstance(value, dict):
        raise EvaluationError("top-level JSON value must be an object")
    return value


def _exact_keys(value: Mapping[str, Any], expected: Iterable[str], where: str) -> None:
    expected_set = set(expected)
    actual = set(value)
    if actual != expected_set:
        missing = sorted(expected_set - actual)
        extra = sorted(actual - expected_set)
        raise EvaluationError(
            "%s keys differ (missing=%s, unknown=%s)" % (where, missing, extra))


def _object(value: Any, where: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise EvaluationError("%s must be an object" % where)
    return value


def _list(value: Any, where: str) -> List[Any]:
    if not isinstance(value, list):
        raise EvaluationError("%s must be an array" % where)
    return value


def _string(value: Any, where: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise EvaluationError("%s must be a%s string" % (
            where, "" if allow_empty else " non-empty"))
    if "\x00" in value:
        raise EvaluationError("%s contains a NUL byte" % where)
    return value


def _boolean(value: Any, where: str) -> bool:
    if type(value) is not bool:
        raise EvaluationError("%s must be a JSON boolean" % where)
    return value


def _sha256(value: Any, where: str) -> str:
    value = _string(value, where)
    if not _SHA256.fullmatch(value):
        raise EvaluationError("%s must be a lowercase SHA-256 digest" % where)
    return value


def _normal_path(value: Any, where: str, *, required: bool) -> str:
    path = _string(value, where, allow_empty=not required)
    if not path:
        return ""
    if "\\" in path or os.path.isabs(path):
        raise EvaluationError("%s must be a normalized POSIX relative path" % where)
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise EvaluationError("%s must not contain empty, dot, or parent segments" % where)
    return path


def _identity_payload(value: Mapping[str, Any], identity_key: str) -> Dict[str, Any]:
    return {key: item for key, item in value.items() if key != identity_key}


def truth_unit_id(artifact_id: str, unit: Mapping[str, Any]) -> str:
    """Return the content identity of one class-specific targeted assertion."""
    payload = _identity_payload(unit, "truth_id")
    return digest_value({
        "schema": TRUTH_UNIT_SCHEMA,
        "artifact_id": artifact_id,
        "unit": payload,
    })


def truth_manifest_id(value: Mapping[str, Any]) -> str:
    """Return the manifest identity, excluding only its self-reference."""
    return digest_value(_identity_payload(value, "manifest_id"))


def observation_set_id(value: Mapping[str, Any]) -> str:
    """Return the observation identity, excluding only its self-reference."""
    return digest_value(_identity_payload(value, "observation_set_id"))


def load_truth_manifest(path: str) -> TruthManifest:
    """Load and validate a sealed, artifact-bound truth manifest."""
    return parse_truth_manifest(_read_json(path))


def parse_truth_manifest(value: Mapping[str, Any]) -> TruthManifest:
    root = _object(value, "truth manifest")
    _exact_keys(root, {"schema", "manifest_id", "artifact", "dataset", "units"},
                "truth manifest")
    if root["schema"] != TRUTH_MANIFEST_SCHEMA:
        raise EvaluationError("unsupported truth manifest schema %r" % root["schema"])
    declared_manifest_id = _sha256(root["manifest_id"], "manifest_id")
    actual_manifest_id = truth_manifest_id(root)
    if declared_manifest_id != actual_manifest_id:
        raise EvaluationError(
            "truth manifest identity mismatch: declared %s, computed %s" %
            (declared_manifest_id, actual_manifest_id))

    artifact = _object(root["artifact"], "artifact")
    _exact_keys(artifact, {"artifact_id", "manifest_digest"}, "artifact")
    artifact_id = _sha256(artifact["artifact_id"], "artifact.artifact_id")
    manifest_digest = _sha256(
        artifact["manifest_digest"], "artifact.manifest_digest")

    dataset = _object(root["dataset"], "dataset")
    _exact_keys(dataset, {"name", "version", "provenance", "role", "label_scope"},
                "dataset")
    parsed_dataset = {
        key: _string(dataset[key], "dataset.%s" % key)
        for key in ("name", "version", "provenance", "role", "label_scope")
    }
    if parsed_dataset["label_scope"] != "targeted-units":
        raise EvaluationError(
            "label_scope must be 'targeted-units'; repository-clean inference is forbidden")

    raw_units = _list(root["units"], "units")
    if not raw_units:
        raise EvaluationError("truth manifest must contain at least one unit")
    units: List[TruthUnit] = []
    truth_ids = set()
    truth_keys = set()
    for index, raw in enumerate(raw_units):
        where = "units[%d]" % index
        unit = _object(raw, where)
        _exact_keys(unit, {
            "truth_id", "truth_key", "class_id", "is_vulnerable",
            "locator", "runtime_required", "basis",
        }, where)
        declared_truth_id = _sha256(unit["truth_id"], where + ".truth_id")
        actual_truth_id = truth_unit_id(artifact_id, unit)
        if declared_truth_id != actual_truth_id:
            raise EvaluationError(
                "%s identity mismatch: declared %s, computed %s" %
                (where, declared_truth_id, actual_truth_id))
        truth_key = _string(unit["truth_key"], where + ".truth_key")
        if not _TRUTH_KEY.fullmatch(truth_key):
            raise EvaluationError("%s.truth_key has unsafe characters" % where)
        class_id = unit["class_id"]
        if type(class_id) is not int or class_id not in CLASS_SPECS:
            raise EvaluationError("%s.class_id is not a registered PRISM class" % where)
        locator = _object(unit["locator"], where + ".locator")
        _exact_keys(locator, {"kind", "path", "line", "symbol"}, where + ".locator")
        kind = _string(locator["kind"], where + ".locator.kind")
        if kind not in {"source", "repository", "configuration", "dependency", "runtime"}:
            raise EvaluationError("%s.locator.kind is unsupported" % where)
        path = _normal_path(
            locator["path"], where + ".locator.path", required=(kind == "source"))
        line = locator["line"]
        if type(line) is not int or line < 0:
            raise EvaluationError("%s.locator.line must be a non-negative integer" % where)
        if kind == "source" and line < 1:
            raise EvaluationError("%s source locator requires a positive line" % where)
        symbol = _string(locator["symbol"], where + ".locator.symbol", allow_empty=True)
        parsed = TruthUnit(
            truth_id=declared_truth_id,
            truth_key=truth_key,
            class_id=class_id,
            is_vulnerable=_boolean(unit["is_vulnerable"], where + ".is_vulnerable"),
            locator=TruthLocator(kind, path, line, symbol),
            runtime_required=_boolean(
                unit["runtime_required"], where + ".runtime_required"),
            basis=_string(unit["basis"], where + ".basis"),
        )
        if parsed.truth_id in truth_ids:
            raise EvaluationError("duplicate truth_id %s" % parsed.truth_id)
        if parsed.truth_key in truth_keys:
            raise EvaluationError("duplicate truth_key %s" % parsed.truth_key)
        truth_ids.add(parsed.truth_id)
        truth_keys.add(parsed.truth_key)
        units.append(parsed)
    return TruthManifest(
        schema=TRUTH_MANIFEST_SCHEMA, manifest_id=declared_manifest_id,
        artifact_id=artifact_id, artifact_manifest_digest=manifest_digest,
        dataset=parsed_dataset, units=tuple(units))


def load_observation_set(path: str, manifest: TruthManifest) -> ObservationSet:
    """Load stage observations and prove that no labeled unit disappeared."""
    return parse_observation_set(_read_json(path), manifest)


def parse_observation_set(
        value: Mapping[str, Any], manifest: TruthManifest) -> ObservationSet:
    root = _object(value, "observation set")
    _exact_keys(root, {
        "schema", "observation_set_id", "analysis_id", "artifact_id",
        "truth_manifest_id", "units",
    }, "observation set")
    if root["schema"] != OBSERVATION_SET_SCHEMA:
        raise EvaluationError("unsupported observation schema %r" % root["schema"])
    declared_id = _sha256(root["observation_set_id"], "observation_set_id")
    actual_id = observation_set_id(root)
    if declared_id != actual_id:
        raise EvaluationError(
            "observation set identity mismatch: declared %s, computed %s" %
            (declared_id, actual_id))
    analysis_id = _sha256(root["analysis_id"], "analysis_id")
    artifact_id = _sha256(root["artifact_id"], "artifact_id")
    if artifact_id != manifest.artifact_id:
        raise EvaluationError("observation artifact does not match truth artifact")
    truth_manifest = _sha256(root["truth_manifest_id"], "truth_manifest_id")
    if truth_manifest != manifest.manifest_id:
        raise EvaluationError("observation set names a different truth manifest")

    truth_by_id = {unit.truth_id: unit for unit in manifest.units}
    raw_units = _list(root["units"], "observation units")
    parsed_units: List[UnitObservation] = []
    seen = set()
    for index, raw in enumerate(raw_units):
        where = "observation units[%d]" % index
        unit = _object(raw, where)
        _exact_keys(unit, {
            "truth_id", "stages", "false_positive_attribution", "note"}, where)
        truth_id = _sha256(unit["truth_id"], where + ".truth_id")
        if truth_id not in truth_by_id:
            raise EvaluationError("%s references an unknown truth unit" % where)
        if truth_id in seen:
            raise EvaluationError("duplicate observation for truth unit %s" % truth_id)
        seen.add(truth_id)
        truth = truth_by_id[truth_id]
        stages = _object(unit["stages"], where + ".stages")
        _exact_keys(stages, STAGES, where + ".stages")
        parsed_stages: Dict[str, StageObservation] = {}
        for stage in STAGES:
            raw_stage = _object(stages[stage], where + ".stages." + stage)
            _exact_keys(raw_stage, {"status", "reason", "evidence_refs"},
                        where + ".stages." + stage)
            try:
                status = StageStatus(raw_stage["status"])
            except (TypeError, ValueError) as exc:
                raise EvaluationError(
                    "%s.stages.%s has unknown status %r" %
                    (where, stage, raw_stage["status"])) from exc
            reason = _string(
                raw_stage["reason"], where + ".stages." + stage + ".reason",
                allow_empty=(status in {StageStatus.POSITIVE,
                                        StageStatus.NOT_REQUIRED}))
            refs = _list(raw_stage["evidence_refs"],
                         where + ".stages." + stage + ".evidence_refs")
            evidence_refs = tuple(
                _string(ref, where + ".stages." + stage + ".evidence_refs")
                for ref in refs)
            if len(evidence_refs) != len(set(evidence_refs)):
                raise EvaluationError(
                    "%s.stages.%s contains duplicate evidence refs" % (where, stage))
            if stage in RUNTIME_STAGES:
                if not truth.runtime_required and status != StageStatus.NOT_REQUIRED:
                    raise EvaluationError(
                        "%s must mark non-required runtime stage %s not_required" %
                        (where, stage))
                if truth.runtime_required and status == StageStatus.NOT_REQUIRED:
                    raise EvaluationError(
                        "%s cannot omit required runtime stage %s" % (where, stage))
            elif status == StageStatus.NOT_REQUIRED:
                raise EvaluationError(
                    "%s cannot mark required stage %s not_required" % (where, stage))
            parsed_stages[stage] = StageObservation(status, reason, evidence_refs)

        # These are the exact monotonicity constraints already enforced by the
        # ledger.  Checking them before any write avoids a partially projected
        # observation set.
        dependencies = [
            ("universe_discovery", "repository"),
            ("candidate_generation", "universe_discovery"),
            ("evidence_retrieval", "candidate_generation"),
            ("reasoning", "evidence_retrieval"),
            ("adjudication", "reasoning"),
        ]
        if truth.runtime_required:
            dependencies.extend([
                ("runtime_generation", "adjudication"),
                ("runtime_interpretation", "runtime_generation"),
                ("reporting", "runtime_interpretation"),
            ])
        else:
            dependencies.append(("reporting", "adjudication"))
        for child, parent in dependencies:
            if (parsed_stages[child].status == StageStatus.POSITIVE and
                    parsed_stages[parent].status in {
                        StageStatus.NEGATIVE, StageStatus.BLOCKED,
                        StageStatus.NOT_REQUIRED}):
                raise EvaluationError(
                    "%s: positive %s cannot follow %s %s" % (
                        where, child, parsed_stages[parent].status.value, parent))

        raw_fp = unit["false_positive_attribution"]
        fp: Optional[FalsePositiveAttribution]
        if raw_fp is None:
            fp = None
        else:
            fp_obj = _object(raw_fp, where + ".false_positive_attribution")
            _exact_keys(fp_obj, {"stage", "category", "detail"},
                        where + ".false_positive_attribution")
            fp_stage = _string(fp_obj["stage"], where + ".false_positive_attribution.stage")
            if fp_stage not in STAGES:
                raise EvaluationError("%s false-positive stage is unknown" % where)
            category = _string(
                fp_obj["category"], where + ".false_positive_attribution.category")
            if category not in FALSE_POSITIVE_CATEGORIES:
                raise EvaluationError("%s false-positive category is unknown" % where)
            fp = FalsePositiveAttribution(
                fp_stage, category,
                _string(fp_obj["detail"],
                        where + ".false_positive_attribution.detail"))
            if parsed_stages[fp_stage].status != StageStatus.POSITIVE:
                raise EvaluationError(
                    "%s: false-positive attribution stage must carry a positive signal" %
                    where)
        is_final_fp = (
            not truth.is_vulnerable and
            parsed_stages["reporting"].status == StageStatus.POSITIVE)
        if is_final_fp and fp is None:
            raise EvaluationError(
                "%s: every reported false positive requires stage attribution" % where)
        if not is_final_fp and fp is not None:
            raise EvaluationError(
                "%s: false-positive attribution is allowed only for a reported safe unit" %
                where)
        parsed_units.append(UnitObservation(
            truth_id=truth_id, stages=parsed_stages,
            false_positive_attribution=fp,
            note=_string(unit["note"], where + ".note", allow_empty=True)))

    missing = sorted(set(truth_by_id) - seen)
    if missing:
        raise EvaluationError(
            "observation set omitted %d truth unit(s): %s" %
            (len(missing), ", ".join(missing)))
    return ObservationSet(
        schema=OBSERVATION_SET_SCHEMA, observation_set_id=declared_id,
        analysis_id=analysis_id, artifact_id=artifact_id,
        truth_manifest_id=truth_manifest, units=tuple(parsed_units))


def _rate(numerator: int, denominator: int) -> Optional[float]:
    return (numerator / denominator) if denominator else None


def _stage_metric(
        stage: str, manifest: TruthManifest,
        observations: Mapping[str, UnitObservation]) -> Dict[str, Any]:
    eligible = [unit for unit in manifest.units
                if unit.runtime_required or stage not in RUNTIME_STAGES]
    vulnerable = [unit for unit in eligible if unit.is_vulnerable]
    safe = [unit for unit in eligible if not unit.is_vulnerable]

    def status(unit: TruthUnit) -> StageStatus:
        return observations[unit.truth_id].stages[stage].status

    true_positive = sum(status(unit) == StageStatus.POSITIVE for unit in vulnerable)
    false_positive = sum(status(unit) == StageStatus.POSITIVE for unit in safe)
    vuln_unknown = sum(status(unit) == StageStatus.NOT_OBSERVED for unit in vulnerable)
    safe_unknown = sum(status(unit) == StageStatus.NOT_OBSERVED for unit in safe)
    known_negative = sum(
        status(unit) in {StageStatus.NEGATIVE, StageStatus.BLOCKED}
        for unit in vulnerable)
    true_negative = sum(
        status(unit) in {StageStatus.NEGATIVE, StageStatus.BLOCKED}
        for unit in safe)

    vuln_denominator = len(vulnerable)
    safe_denominator = len(safe)
    exact = vuln_unknown == 0
    precision_exact = vuln_unknown == 0 and safe_unknown == 0
    positive_denominator = true_positive + false_positive
    return {
        "eligible_truth_units": len(eligible),
        "vulnerable_truth_units": vuln_denominator,
        "safe_truth_units": safe_denominator,
        "true_positives": true_positive,
        "known_false_negatives": known_negative,
        "false_positives": false_positive,
        "true_negatives": true_negative,
        "unknown_vulnerable": vuln_unknown,
        "unknown_safe": safe_unknown,
        "recall": _rate(true_positive, vuln_denominator) if exact else None,
        "recall_lower_bound": _rate(true_positive, vuln_denominator),
        "recall_upper_bound": _rate(
            true_positive + vuln_unknown, vuln_denominator),
        "false_positive_rate": (
            _rate(false_positive, safe_denominator)
            if safe_unknown == 0 else None),
        "precision": (
            _rate(true_positive, positive_denominator)
            if precision_exact else None),
        "measurement_complete": precision_exact,
    }


def _conditional_recall(
        stage: str, manifest: TruthManifest,
        observations: Mapping[str, UnitObservation]) -> Dict[str, Any]:
    stage_index = STAGES.index(stage)
    previous = STAGES[stage_index - 1] if stage_index else None
    entrants: List[TruthUnit] = []
    for unit in manifest.units:
        if not unit.is_vulnerable:
            continue
        if stage in RUNTIME_STAGES and not unit.runtime_required:
            continue
        if previous is None:
            entrants.append(unit)
            continue
        # Reporting follows runtime interpretation for runtime-required truth;
        # otherwise it follows adjudication.  This preserves both branches.
        predecessor = previous
        if stage == "reporting" and not unit.runtime_required:
            predecessor = "adjudication"
        if observations[unit.truth_id].stages[predecessor].status == StageStatus.POSITIVE:
            entrants.append(unit)
    positive = sum(
        observations[unit.truth_id].stages[stage].status == StageStatus.POSITIVE
        for unit in entrants)
    unknown = sum(
        observations[unit.truth_id].stages[stage].status == StageStatus.NOT_OBSERVED
        for unit in entrants)
    denominator = len(entrants)
    return {
        "entered_stage": denominator,
        "positive": positive,
        "unknown": unknown,
        "recall": _rate(positive, denominator) if unknown == 0 else None,
        "recall_lower_bound": _rate(positive, denominator),
        "recall_upper_bound": _rate(positive + unknown, denominator),
    }


def _false_negative(
        truth: TruthUnit, observation: UnitObservation) -> Optional[Dict[str, Any]]:
    reporting = observation.stages["reporting"].status
    if not truth.is_vulnerable or reporting == StageStatus.POSITIVE:
        return None
    if reporting == StageStatus.NOT_OBSERVED:
        return None
    required = [stage for stage in STAGES
                if truth.runtime_required or stage not in RUNTIME_STAGES]
    failure_stage = "reporting"
    failure = observation.stages["reporting"]
    for stage in required:
        current = observation.stages[stage]
        if current.status in {StageStatus.NEGATIVE, StageStatus.BLOCKED}:
            failure_stage = stage
            failure = current
            break
    return {
        "truth_id": truth.truth_id,
        "truth_key": truth.truth_key,
        "class_id": truth.class_id,
        "failure_stage": failure_stage,
        "status": failure.status.value,
        "reason": failure.reason,
        "evidence_refs": list(failure.evidence_refs),
    }


SCHEMA_GAPS = (
    "evaluation booleans cannot distinguish negative, blocked, not_observed, and not_required",
    "one failure_stage field cannot retain both the analysis boundary and the root-cause category of a false positive",
    "truth digests do not retain the manifest's locator, labeling basis, dataset role, or targeted label scope",
    "truth-level runtime booleans do not join a truth unit to its candidate, experiment, matched controls, captures, or admissibility proof",
    "evaluation_observations has no per-stage evidence references or per-stage reasons; it retains only the attributed terminal failure reason",
)


def evaluate(
        manifest: TruthManifest, observation_set: ObservationSet) -> Dict[str, Any]:
    """Build a lossless stage report without mutating a ledger."""
    if observation_set.artifact_id != manifest.artifact_id:
        raise EvaluationError("truth and observation artifact identities differ")
    if observation_set.truth_manifest_id != manifest.manifest_id:
        raise EvaluationError("truth and observation manifest identities differ")
    by_observation = {unit.truth_id: unit for unit in observation_set.units}
    by_truth = {unit.truth_id: unit for unit in manifest.units}
    if set(by_observation) != set(by_truth):
        raise EvaluationError("truth and observation unit sets differ")

    stages: Dict[str, Any] = {}
    for stage in STAGES:
        stages[stage] = _stage_metric(stage, manifest, by_observation)
        stages[stage]["conditional"] = _conditional_recall(
            stage, manifest, by_observation)

    false_negatives = []
    false_positives = []
    unresolved_truth = []
    merged_units = []
    for truth in manifest.units:
        observation = by_observation[truth.truth_id]
        failure = _false_negative(truth, observation)
        if failure:
            false_negatives.append(failure)
        if observation.stages["reporting"].status == StageStatus.NOT_OBSERVED:
            unresolved_truth.append({
                "truth_id": truth.truth_id,
                "truth_key": truth.truth_key,
                "class_id": truth.class_id,
                "reason": observation.stages["reporting"].reason,
            })
        if observation.false_positive_attribution:
            false_positives.append({
                "truth_id": truth.truth_id,
                "truth_key": truth.truth_key,
                "class_id": truth.class_id,
                **asdict(observation.false_positive_attribution),
            })
        merged_units.append({
            "truth": {
                **asdict(truth), "locator": asdict(truth.locator)},
            "observation": {
                "truth_id": observation.truth_id,
                "stages": {
                    stage: {
                        "status": item.status.value,
                        "reason": item.reason,
                        "evidence_refs": list(item.evidence_refs),
                    } for stage, item in observation.stages.items()
                },
                "false_positive_attribution": (
                    asdict(observation.false_positive_attribution)
                    if observation.false_positive_attribution else None),
                "note": observation.note,
            },
        })

    evaluation_id = digest_value({
        "analysis_id": observation_set.analysis_id,
        "artifact_id": manifest.artifact_id,
        "truth_manifest_id": manifest.manifest_id,
        "observation_set_id": observation_set.observation_set_id,
    })
    reporting = stages["reporting"]
    return {
        "schema": EVALUATION_SIDECAR_SCHEMA,
        "evaluation_id": evaluation_id,
        "analysis_id": observation_set.analysis_id,
        "artifact_id": manifest.artifact_id,
        "artifact_manifest_digest": manifest.artifact_manifest_digest,
        "truth_manifest_id": manifest.manifest_id,
        "observation_set_id": observation_set.observation_set_id,
        "dataset": dict(manifest.dataset),
        "metric_scope": (
            "labeled targeted units only; this is not whole-repository precision"),
        "stages": stages,
        "headline": {
            "repository_recall": stages["repository"]["recall"],
            "universe_discovery_recall": stages["universe_discovery"]["recall"],
            "candidate_generation_recall": stages["candidate_generation"]["recall"],
            "evidence_retrieval_recall": stages["evidence_retrieval"]["recall"],
            "reasoning_recall": stages["reasoning"]["recall"],
            "adjudication_recall": stages["adjudication"]["recall"],
            "runtime_recall": stages["runtime_interpretation"]["recall"],
            "end_to_end_recall": reporting["recall"],
            "precision": reporting["precision"],
            "false_positives": reporting["false_positives"],
        },
        "false_negatives": false_negatives,
        "false_positives": false_positives,
        "unresolved_truth": unresolved_truth,
        "schema_gaps": list(SCHEMA_GAPS),
        "units": merged_units,
    }


def _projection_value(observation: StageObservation) -> Optional[bool]:
    if observation.status == StageStatus.POSITIVE:
        return True
    if observation.status in {StageStatus.NEGATIVE, StageStatus.BLOCKED}:
        return False
    return None


def _projection_plan(
        manifest: TruthManifest, observation_set: ObservationSet) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    truth_by_id = {unit.truth_id: unit for unit in manifest.units}
    projected: List[Dict[str, Any]] = []
    omitted: List[Dict[str, Any]] = []
    for observation in observation_set.units:
        truth = truth_by_id[observation.truth_id]
        values = {
            stage: _projection_value(observation.stages[stage])
            for stage in LEDGER_BOOLEAN_STAGES
        }
        if truth.runtime_required:
            values["runtime_generation"] = _projection_value(
                observation.stages["runtime_generation"])
            values["runtime_interpretation"] = _projection_value(
                observation.stages["runtime_interpretation"])
        else:
            # The runtime_required bit makes these two false values lossless:
            # they mean not required, not failed or unobserved.
            values["runtime_generation"] = False
            values["runtime_interpretation"] = False
        unknown = [stage for stage, value in values.items() if value is None]
        if unknown:
            omitted.append({
                "truth_id": truth.truth_id,
                "truth_key": truth.truth_key,
                "reason": "ledger boolean projection would lose status for: %s" %
                          ", ".join(unknown),
            })
            continue
        false_negative = _false_negative(truth, observation)
        false_positive = observation.false_positive_attribution
        if false_negative:
            failure_stage = false_negative["failure_stage"].upper()
            failure_reason = false_negative["reason"]
        elif false_positive:
            failure_stage = _FALSE_POSITIVE_LEDGER_STAGES[false_positive.category]
            failure_reason = false_positive.detail
        else:
            failure_stage = ""
            failure_reason = ""
        projected.append({
            "truth_id": truth.truth_id,
            "truth_key": truth.truth_key,
            "class_id": truth.class_id,
            "is_vulnerable": truth.is_vulnerable,
            "repository_processed": values["repository"],
            "discovered": values["universe_discovery"],
            "candidate_generated": values["candidate_generation"],
            "evidence_retrieved": values["evidence_retrieval"],
            "reasoned_vulnerable": values["reasoning"],
            "adjudicated_vulnerable": values["adjudication"],
            "runtime_required": truth.runtime_required,
            "runtime_generated": values["runtime_generation"],
            "runtime_correct": values["runtime_interpretation"],
            "reported_vulnerable": values["reporting"],
            "failure_stage": failure_stage,
            "failure_reason": failure_reason,
            "truth_manifest_digest": manifest.manifest_id,
            "truth_payload_digest": truth.truth_id,
        })
    return projected, omitted


def _atomic_write_json(path: str, value: Mapping[str, Any]) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".prism-evaluation-", suffix=".tmp",
                                     dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(canonical_json(value))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _sidecar_inputs(value: Mapping[str, Any]) \
        -> Tuple[TruthManifest, ObservationSet]:
    """Reconstruct canonical truth and observations embedded in a sidecar."""
    raw_units = _list(value.get("units"), "evaluation sidecar.units")
    truth_units: List[Dict[str, Any]] = []
    observation_units: List[Dict[str, Any]] = []
    for index, raw in enumerate(raw_units):
        where = "evaluation sidecar.units[%d]" % index
        unit = _object(raw, where)
        _exact_keys(unit, {"truth", "observation"}, where)
        truth_units.append(_object(unit["truth"], where + ".truth"))
        observation_units.append(
            _object(unit["observation"], where + ".observation"))

    manifest = parse_truth_manifest({
        "schema": TRUTH_MANIFEST_SCHEMA,
        "manifest_id": value.get("truth_manifest_id"),
        "artifact": {
            "artifact_id": value.get("artifact_id"),
            "manifest_digest": value.get("artifact_manifest_digest"),
        },
        "dataset": value.get("dataset"),
        "units": truth_units,
    })
    observations = parse_observation_set({
        "schema": OBSERVATION_SET_SCHEMA,
        "observation_set_id": value.get("observation_set_id"),
        "analysis_id": value.get("analysis_id"),
        "artifact_id": value.get("artifact_id"),
        "truth_manifest_id": value.get("truth_manifest_id"),
        "units": observation_units,
    }, manifest)
    return manifest, observations


def validate_evaluation_sidecar(value: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate a sidecar's content commitment and semantic derivation.

    A SHA-256 digest alone detects an un-resealed edit, but any caller can
    compute another digest.  The embedded truth and observation units are
    therefore reconstructed through their canonical parsers, the complete
    stage report is recomputed, and the ledger projection is derived again.
    This proves internal consistency with the canonical evaluation algorithm;
    it deliberately does not claim that the label author is independent or
    authenticated.
    """
    value = _object(value, "evaluation sidecar")
    _exact_keys(value, {
        "schema", "evaluation_id", "analysis_id", "artifact_id",
        "artifact_manifest_digest", "truth_manifest_id", "observation_set_id",
        "dataset", "metric_scope", "stages", "headline", "false_negatives",
        "false_positives", "unresolved_truth", "schema_gaps", "units",
        "ledger_projection", "sidecar_digest",
    }, "evaluation sidecar")
    if value.get("schema") != EVALUATION_SIDECAR_SCHEMA:
        raise EvaluationError("unsupported evaluation sidecar schema")
    declared = _sha256(value.get("sidecar_digest"), "sidecar_digest")
    actual = digest_value(_identity_payload(value, "sidecar_digest"))
    if declared != actual:
        raise EvaluationError("evaluation sidecar digest mismatch")

    manifest, observations = _sidecar_inputs(value)
    expected_report = evaluate(manifest, observations)
    actual_report = {key: value.get(key) for key in expected_report}
    if canonical_json(actual_report) != canonical_json(expected_report):
        differing = sorted(
            key for key in expected_report
            if canonical_json(actual_report.get(key)) !=
            canonical_json(expected_report[key]))
        raise EvaluationError(
            "evaluation sidecar report differs from canonical derivation: %s" %
            ", ".join(differing))

    projection = _object(
        value.get("ledger_projection"), "evaluation sidecar.ledger_projection")
    _exact_keys(projection, {
        "schema", "state", "projected_truth_ids", "omitted",
    }, "evaluation sidecar.ledger_projection")
    if projection.get("schema") != LEDGER_PROJECTION_SCHEMA:
        raise EvaluationError("evaluation sidecar has invalid projection schema")
    if projection.get("state") not in {"planned", "complete"}:
        raise EvaluationError("evaluation sidecar has invalid projection state")
    projected, omitted = _projection_plan(manifest, observations)
    expected_projection = {
        "projected_truth_ids": [row["truth_id"] for row in projected],
        "omitted": omitted,
    }
    actual_projection = {
        "projected_truth_ids": projection.get("projected_truth_ids"),
        "omitted": projection.get("omitted"),
    }
    if canonical_json(actual_projection) != canonical_json(expected_projection):
        raise EvaluationError(
            "evaluation sidecar ledger projection differs from canonical derivation")
    return dict(value)


def evaluation_projection_rows(
        value: Mapping[str, Any]) -> Tuple[Dict[str, Any], ...]:
    """Return the canonical binary ledger rows for a verified sidecar."""
    verified = validate_evaluation_sidecar(value)
    manifest, observations = _sidecar_inputs(verified)
    projected, _omitted = _projection_plan(manifest, observations)
    return tuple(projected)


def verify_evaluation_sidecar(path: str) -> Dict[str, Any]:
    """Read and semantically verify a content-addressed evaluation sidecar."""
    return validate_evaluation_sidecar(_read_json(path))


def _sealed_sidecar(report: Mapping[str, Any], projection: Mapping[str, Any]) -> Dict[str, Any]:
    value = dict(report)
    value["ledger_projection"] = dict(projection)
    value["sidecar_digest"] = digest_value(value)
    return value


def ingest_evaluation(
        ledger: Ledger, analysis_id: str, manifest: TruthManifest,
        observation_set: ObservationSet, *, sidecar_path: str) -> Dict[str, Any]:
    """Persist a lossless evaluation and project its binary-known core.

    The sidecar is mandatory because the existing ledger schema cannot retain
    all stage outcomes.  It is written with ``state=planned`` before ledger
    mutation.  Replaying the exact same evaluation is idempotent; a conflicting
    pre-existing truth row is rejected instead of overwritten.
    """
    if not sidecar_path:
        raise EvaluationError("a durable sidecar_path is required for lossless ingestion")
    if analysis_id != observation_set.analysis_id:
        raise EvaluationError("analysis id does not match observation set")
    snapshot = ledger.completeness_snapshot(analysis_id)
    if snapshot["artifact_id"] != manifest.artifact_id:
        raise EvaluationError("ledger analysis artifact does not match truth manifest")
    ledger_manifest = snapshot["commitment"].get("repository_manifest_digest", "")
    if ledger_manifest != manifest.artifact_manifest_digest:
        raise EvaluationError("ledger repository manifest does not match truth manifest")
    analysis_row = ledger._one(
        "SELECT artifact_json FROM analyses WHERE analysis_id=?", (analysis_id,))
    if not analysis_row:
        raise EvaluationError("unknown ledger analysis %s" % analysis_id)
    artifact_payload = json.loads(analysis_row["artifact_json"])
    artifact_paths = {
        item.get("path") for item in artifact_payload.get("files", [])
        if isinstance(item, dict)
    }
    missing_source_paths = sorted({
        unit.locator.path for unit in manifest.units
        if unit.locator.kind == "source" and unit.locator.path not in artifact_paths
    })
    if missing_source_paths:
        raise EvaluationError(
            "truth source locator(s) are absent from the bound artifact: %s" %
            ", ".join(missing_source_paths))
    prior_manifests = {
        row["truth_manifest_digest"]
        for row in ledger._db.execute(
            "SELECT truth_manifest_digest FROM evaluation_observations "
            "WHERE analysis_id=?", (analysis_id,)).fetchall()
    }
    if prior_manifests and prior_manifests != {manifest.manifest_id}:
        raise EvaluationError(
            "analysis already contains observations from a different or legacy "
            "truth manifest; combining metric denominators is forbidden")

    report = evaluate(manifest, observation_set)
    projected, omitted = _projection_plan(manifest, observation_set)
    projection = {
        "schema": LEDGER_PROJECTION_SCHEMA,
        "state": "planned",
        "projected_truth_ids": [row["truth_id"] for row in projected],
        "omitted": omitted,
    }
    if os.path.exists(sidecar_path):
        existing = verify_evaluation_sidecar(sidecar_path)
        if existing["evaluation_id"] != report["evaluation_id"]:
            raise EvaluationError(
                "refusing to overwrite a sidecar for a different evaluation")
    _atomic_write_json(sidecar_path, _sealed_sidecar(report, projection))

    for row in omitted:
        prior = ledger._one(
            "SELECT 1 FROM evaluation_observations "
            "WHERE analysis_id=? AND truth_key=?",
            (analysis_id, row["truth_id"]))
        if prior:
            raise EvaluationError(
                "unknown stage outcomes cannot replace an existing boolean "
                "projection for truth unit %s" % row["truth_id"])

    for row in projected:
        note = canonical_json({
            "schema": LEDGER_PROJECTION_SCHEMA,
            "truth_key": row["truth_key"],
            "truth_manifest_id": manifest.manifest_id,
            "observation_set_id": observation_set.observation_set_id,
            "evaluation_id": report["evaluation_id"],
            "sidecar_required_for_lossless_stages": True,
        })
        prior = ledger._one(  # Existing ledger has no public observation getter.
            "SELECT * FROM evaluation_observations "
            "WHERE analysis_id=? AND truth_key=?",
            (analysis_id, row["truth_id"]))
        expected = (
            row["class_id"], int(row["is_vulnerable"]),
            int(row["repository_processed"]), int(row["discovered"]),
            int(row["candidate_generated"]), int(row["evidence_retrieved"]),
            int(row["reasoned_vulnerable"]),
            int(row["adjudicated_vulnerable"]), int(row["runtime_required"]),
            int(row["runtime_generated"]), int(row["runtime_correct"]),
            int(row["reported_vulnerable"]), row["failure_stage"],
            row["failure_reason"], row["truth_manifest_digest"],
            row["truth_payload_digest"])
        if prior:
            actual = tuple(prior[key] for key in (
                "class_id", "is_vulnerable", "repository_processed", "discovered",
                "candidate_generated", "evidence_retrieved",
                "reasoned_vulnerable", "adjudicated_vulnerable",
                "runtime_required", "runtime_generated", "runtime_correct",
                "reported_vulnerable", "failure_stage", "failure_reason",
                "truth_manifest_digest", "truth_payload_digest"))
            if actual != expected or prior["note"] != note:
                raise EvaluationError(
                    "conflicting ledger evaluation already exists for truth unit %s" %
                    row["truth_id"])
            continue
        try:
            ledger.record_evaluation_observation(
                analysis_id, truth_key=row["truth_id"],
                class_id=row["class_id"], is_vulnerable=row["is_vulnerable"],
                repository_processed=row["repository_processed"],
                discovered=row["discovered"],
                candidate_generated=row["candidate_generated"],
                evidence_retrieved=row["evidence_retrieved"],
                reasoned_vulnerable=row["reasoned_vulnerable"],
                adjudicated_vulnerable=row["adjudicated_vulnerable"],
                runtime_required=row["runtime_required"],
                runtime_generated=row["runtime_generated"],
                runtime_correct=row["runtime_correct"],
                reported_vulnerable=row["reported_vulnerable"],
                failure_stage=row["failure_stage"],
                failure_reason=row["failure_reason"],
                truth_manifest_digest=row["truth_manifest_digest"],
                truth_payload_digest=row["truth_payload_digest"], note=note)
        except LedgerError as exc:
            raise EvaluationError(
                "ledger rejected truth projection %s: %s" %
                (row["truth_id"], exc)) from exc

    projection["state"] = "complete"
    final = _sealed_sidecar(report, projection)
    _atomic_write_json(sidecar_path, final)
    return final


__all__ = [
    "EVALUATION_SIDECAR_SCHEMA", "EvaluationError",
    "FALSE_POSITIVE_CATEGORIES", "OBSERVATION_SET_SCHEMA", "ObservationSet",
    "SCHEMA_GAPS", "STAGES", "StageObservation", "StageStatus",
    "TRUTH_MANIFEST_SCHEMA", "TruthManifest", "TruthUnit", "evaluate",
    "evaluation_projection_rows",
    "ingest_evaluation", "load_observation_set", "load_truth_manifest",
    "observation_set_id", "parse_observation_set", "parse_truth_manifest",
    "truth_manifest_id", "truth_unit_id", "validate_evaluation_sidecar",
    "verify_evaluation_sidecar",
]
