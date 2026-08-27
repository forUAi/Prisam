"""Sound stage observations for caller-supplied targeted units.

This adapter joins a completed :class:`~prism.model.ScanResult` to its exact
Coverage Ledger analysis.  It deliberately does *not* infer an earlier stage
from a later one.  In particular:

* a reported finding is evidence for reporting, not for reasoning;
* a candidate is evidence for candidate generation, but a detector-created
  member is not independent evidence for universe discovery;
* only pre-detector finite-SIR members evidence universe discovery;
* an evidence packet evidences evidence retrieval;
* a deterministic terminal transition evidences adjudication; and
* missing or inadmissible runtime evidence remains unknown.

The output uses the canonical schemas in :mod:`prism.evaluation`.  Unknown
stages therefore remain ``not_observed`` in the lossless evaluation sidecar
instead of being coerced to false in the Coverage Ledger's boolean projection.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from .evaluation import (
    OBSERVATION_SET_SCHEMA,
    STAGES,
    TRUTH_MANIFEST_SCHEMA,
    EvaluationError,
    ObservationSet,
    StageStatus,
    TruthManifest,
    evaluate,
    observation_set_id,
    parse_observation_set,
    parse_truth_manifest,
    truth_manifest_id,
    truth_unit_id,
)
from .identity import canonical_json, digest_value
from .ledger import CandidateState, Ledger
from .universe import CLASS_UNIVERSE_PLANS, MEMBER_SCHEMA


ADAPTER_SCHEMA = "prism-targeted-compilation-evaluation/1"

_GENERATION_TERMINAL = frozenset({
    "EXHAUSTED", "BOUNDED_EXHAUSTED", "HEURISTIC_STOPPED",
})
_NON_VULNERABLE_RESOLUTIONS = frozenset({
    CandidateState.RESOLVED_DEFENDED.value,
    CandidateState.RESOLVED_NOT_APPLICABLE.value,
    CandidateState.RESOLVED_UNREACHABLE.value,
})


@dataclass(frozen=True)
class TargetedAssertion:
    """One caller-declared assertion and its report matching contract.

    Normal source assertions match a report on ``locator_path`` and
    ``class_id``.  A repository-scoped assertion may use ``symbol`` for a
    logical report location (for example ``"(agent config)"``) while retaining
    an actual provenance path in ``locator_path``.  Line numbers are retained
    as labeling evidence but are intentionally not part of the report match;
    callers must opt into this file/class scope when constructing the labels.
    """

    truth_key: str
    class_id: int
    is_vulnerable: bool
    locator_kind: str
    locator_path: str
    line: int
    basis: str
    symbol: str = ""
    runtime_required: bool = False

    @property
    def report_path(self) -> str:
        if self.locator_kind == "repository" and self.symbol:
            return self.symbol
        return self.locator_path


@dataclass(frozen=True)
class TargetedMeasurement:
    """Canonical truth, observations, and their lossless evaluated report."""

    manifest: TruthManifest
    observations: ObservationSet
    report: Dict[str, Any]


def _analysis_binding(ledger: Ledger, analysis_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    with ledger._lock:
        row = ledger._one(
            "SELECT * FROM analyses WHERE analysis_id=?", (analysis_id,))
    if not row:
        raise EvaluationError("unknown ledger analysis %s" % analysis_id)
    try:
        artifact = json.loads(row["artifact_json"])
    except (TypeError, json.JSONDecodeError) as exc:
        raise EvaluationError("ledger artifact identity is malformed") from exc
    if (not isinstance(artifact, dict) or
            artifact.get("artifact_id") != row["artifact_id"] or
            not artifact.get("manifest_digest")):
        raise EvaluationError("ledger artifact identity is internally inconsistent")
    return dict(row), artifact


def _validate_assertions(assertions: Sequence[TargetedAssertion]) -> None:
    if not assertions:
        raise EvaluationError("targeted evaluation requires at least one assertion")
    keys: Set[str] = set()
    match_units: Set[Tuple[str, int]] = set()
    for item in assertions:
        if item.truth_key in keys:
            raise EvaluationError("duplicate targeted truth key %s" % item.truth_key)
        keys.add(item.truth_key)
        if not item.report_path:
            raise EvaluationError(
                "targeted assertion %s has no report matching path" %
                item.truth_key)
        match = (item.report_path, item.class_id)
        if match in match_units:
            raise EvaluationError(
                "file/class targeted units must be unique: %s class %d" % match)
        match_units.add(match)


def build_targeted_manifest(
        ledger: Ledger, analysis_id: str,
        assertions: Sequence[TargetedAssertion], *,
        dataset: Mapping[str, str]) -> TruthManifest:
    """Content-address targeted labels against the ledger's exact artifact.

    ``dataset`` uses the canonical five fields: ``name``, ``version``,
    ``provenance``, ``role``, and ``label_scope``.  The latter must remain
    ``targeted-units``; this adapter never treats an incompletely labeled
    repository as clean.  The content identity proves which labels were used;
    callers remain responsible for reviewer independence, authentication, and
    pre-registration where their evaluation protocol requires those properties.
    """
    _validate_assertions(assertions)
    _row, artifact = _analysis_binding(ledger, analysis_id)
    artifact_paths = {
        item.get("path") for item in artifact.get("files", [])
        if isinstance(item, dict)
    }
    units: List[Dict[str, Any]] = []
    for item in assertions:
        if item.locator_path and item.locator_path not in artifact_paths:
            raise EvaluationError(
                "targeted locator %s is absent from the analyzed artifact" %
                item.locator_path)
        raw_unit: Dict[str, Any] = {
            "truth_id": "",
            "truth_key": item.truth_key,
            "class_id": item.class_id,
            "is_vulnerable": item.is_vulnerable,
            "locator": {
                "kind": item.locator_kind,
                "path": item.locator_path,
                "line": item.line,
                "symbol": item.symbol,
            },
            "runtime_required": item.runtime_required,
            "basis": item.basis,
        }
        raw_unit["truth_id"] = truth_unit_id(
            artifact["artifact_id"], raw_unit)
        units.append(raw_unit)

    raw_manifest: Dict[str, Any] = {
        "schema": TRUTH_MANIFEST_SCHEMA,
        "manifest_id": "",
        "artifact": {
            "artifact_id": artifact["artifact_id"],
            "manifest_digest": artifact["manifest_digest"],
        },
        "dataset": dict(dataset),
        "units": units,
    }
    raw_manifest["manifest_id"] = truth_manifest_id(raw_manifest)
    return parse_truth_manifest(raw_manifest)


def _payload_paths(value: Any) -> Set[str]:
    paths: Set[str] = set()

    def visit(item: Any) -> None:
        if isinstance(item, dict):
            for key, child in item.items():
                if (key in {"file", "owner_file", "source_file", "sink_file"}
                        and isinstance(child, str) and child):
                    paths.add(child)
                visit(child)
        elif isinstance(item, (list, tuple)):
            for child in item:
                visit(child)

    visit(value)
    return paths


def _stage(status: StageStatus, reason: str = "",
           refs: Iterable[str] = ()) -> Dict[str, Any]:
    return {
        "status": status.value,
        "reason": reason,
        "evidence_refs": sorted(set(refs)),
    }


def _active_findings(result: Any) -> Tuple[List[Any], str]:
    try:
        findings = [item for item in result.findings if not item.suppressed]
    except (AttributeError, TypeError) as exc:
        raise EvaluationError("targeted evaluation requires a ScanResult") from exc
    payload = [asdict(item) for item in sorted(
        findings, key=lambda finding: (
            finding.class_id, finding.loc.file, finding.loc.line, finding.id))]
    return findings, digest_value(payload)


def _current_rows(ledger: Ledger, analysis_id: str) -> Tuple[
        Dict[int, Dict[str, Any]], Dict[int, List[Dict[str, Any]]],
        Dict[int, List[Dict[str, Any]]]]:
    with ledger._lock:
        universes = [dict(row) for row in ledger._db.execute(
            "SELECT * FROM universes WHERE analysis_id=? "
            "AND state<>'SUPERSEDED' ORDER BY class_id,generation",
            (analysis_id,)).fetchall()]
        members = [dict(row) for row in ledger._db.execute(
            "SELECT m.*,u.class_id FROM universe_members m JOIN universes u "
            "ON u.universe_id=m.universe_id WHERE u.analysis_id=? "
            "AND u.state<>'SUPERSEDED' ORDER BY u.class_id,m.member_id",
            (analysis_id,)).fetchall()]
        candidates = [dict(row) for row in ledger._db.execute(
            "SELECT c.* FROM candidates c JOIN universes u "
            "ON u.universe_id=c.universe_id WHERE c.analysis_id=? "
            "AND u.state<>'SUPERSEDED' ORDER BY c.class_id,c.candidate_id",
            (analysis_id,)).fetchall()]
    by_universe = {row["class_id"]: row for row in universes}
    if len(by_universe) != len(universes):
        raise EvaluationError("analysis has multiple current universes for a class")
    members_by_class: Dict[int, List[Dict[str, Any]]] = {}
    for row in members:
        try:
            row["payload"] = json.loads(row["payload_json"])
        except (TypeError, json.JSONDecodeError) as exc:
            raise EvaluationError("universe member payload is malformed") from exc
        members_by_class.setdefault(row["class_id"], []).append(row)
    candidates_by_class: Dict[int, List[Dict[str, Any]]] = {}
    member_by_id = {row["member_id"]: row for row in members}
    for row in candidates:
        member = member_by_id.get(row["member_id"])
        if member is None:
            raise EvaluationError("current candidate has no current universe member")
        row["member_payload"] = member["payload"]
        candidates_by_class.setdefault(row["class_id"], []).append(row)
    return by_universe, members_by_class, candidates_by_class


def _matching_rows(rows: Iterable[Dict[str, Any]], path: str,
                   payload_key: str) -> List[Dict[str, Any]]:
    return [row for row in rows if path in _payload_paths(row[payload_key])]


def _effective_resolution(
        candidate: Dict[str, Any], by_id: Mapping[str, Dict[str, Any]]) \
        -> Dict[str, Any]:
    # Historical RESOLVED_DUPLICATE rows are not verdict-bearing.  Report
    # grouping cannot make a distinct content-addressed candidate inherit a
    # canonical row's reasoning, adjudication, or runtime outcome.
    return candidate


def observe_compilation_stages(
        ledger: Ledger, analysis_id: str, manifest: TruthManifest,
        assertions: Sequence[TargetedAssertion], result: Any) -> ObservationSet:
    """Observe only stages with independent evidence in this compiler run."""
    _validate_assertions(assertions)
    analysis, artifact = _analysis_binding(ledger, analysis_id)
    stats = getattr(result, "stats", {})
    if (stats.get("analysis_id") != analysis_id or
            stats.get("artifact_id") != artifact["artifact_id"] or
            manifest.artifact_id != artifact["artifact_id"]):
        raise EvaluationError(
            "scan result, ledger analysis, and truth manifest are not the same subject")

    truth_by_key = {unit.truth_key: unit for unit in manifest.units}
    if set(truth_by_key) != {item.truth_key for item in assertions}:
        raise EvaluationError("targeted assertions differ from the sealed manifest")
    for item in assertions:
        unit = truth_by_key[item.truth_key]
        if (unit.class_id != item.class_id or
                unit.is_vulnerable != item.is_vulnerable or
                unit.locator.kind != item.locator_kind or
                unit.locator.path != item.locator_path or
                unit.locator.line != item.line or
                unit.locator.symbol != item.symbol or
                unit.runtime_required != item.runtime_required or
                unit.basis != item.basis):
            raise EvaluationError(
                "targeted assertion %s differs from the sealed truth unit" %
                item.truth_key)

    findings, report_digest = _active_findings(result)
    finding_by_match: Dict[Tuple[str, int], List[Any]] = {}
    for finding in findings:
        finding_by_match.setdefault(
            (finding.loc.file, finding.class_id), []).append(finding)

    universes, members_by_class, candidates_by_class = _current_rows(
        ledger, analysis_id)
    candidate_by_id = {
        row["candidate_id"]: row
        for rows in candidates_by_class.values() for row in rows
    }
    with ledger._lock:
        repository_rows = {
            row["path"]: dict(row) for row in ledger._db.execute(
                "SELECT * FROM repository_files WHERE analysis_id=?",
                (analysis_id,)).fetchall()
        }
        packet_rows = [dict(row) for row in ledger._db.execute(
            "SELECT * FROM evidence_packets WHERE analysis_id=?",
            (analysis_id,)).fetchall()]
        event_rows = [dict(row) for row in ledger._db.execute(
            "SELECT * FROM events WHERE analysis_id=? AND entity_type='candidate' "
            "AND event_type='transition' AND applied=1",
            (analysis_id,)).fetchall()]
        runtime_rows = [dict(row) for row in ledger._db.execute(
            "SELECT * FROM runtime_experiments WHERE analysis_id=?",
            (analysis_id,)).fetchall()]
    packets_by_candidate: Dict[str, List[Dict[str, Any]]] = {}
    for row in packet_rows:
        packets_by_candidate.setdefault(row["candidate_id"], []).append(row)
    events_by_candidate: Dict[str, List[Dict[str, Any]]] = {}
    for row in event_rows:
        events_by_candidate.setdefault(row["entity_id"], []).append(row)
    runtime_by_candidate: Dict[str, List[Dict[str, Any]]] = {}
    for row in runtime_rows:
        runtime_by_candidate.setdefault(row["candidate_id"], []).append(row)

    raw_units: List[Dict[str, Any]] = []
    for assertion in assertions:
        truth = truth_by_key[assertion.truth_key]
        report_matches = finding_by_match.get(
            (assertion.report_path, assertion.class_id), [])
        report_ref = "scan-result:%s" % report_digest

        # Repository processing is independently recorded per artifact path.
        if assertion.locator_path:
            repository = repository_rows.get(assertion.locator_path)
            if repository and repository["state"] == "EXTRACTED":
                repository_stage = _stage(
                    StageStatus.POSITIVE,
                    refs=("ledger:repository-file:%s:%s" % (
                        assertion.locator_path,
                        repository["facts_digest"] or repository["file_sha256"]),))
            elif repository and repository["state"] in {
                    "UNSUPPORTED", "OVERSIZED", "ERROR", "SKIPPED"}:
                repository_stage = _stage(
                    StageStatus.NEGATIVE,
                    "repository file ended in %s: %s" % (
                        repository["state"], repository["reason"]),
                    ("ledger:repository-file:%s" % assertion.locator_path,))
            else:
                repository_stage = _stage(
                    StageStatus.NOT_OBSERVED,
                    "no terminal extraction row binds this targeted path")
        elif analysis["discovery_state"] == "DISCOVERED":
            repository_stage = _stage(
                StageStatus.POSITIVE,
                refs=("ledger:repository-discovery:%s" %
                      digest_value(analysis["discovery_witness"]),))
        elif analysis["discovery_state"] == "FAILED":
            repository_stage = _stage(
                StageStatus.NEGATIVE, "repository discovery failed",
                ("ledger:repository-discovery:%s" %
                 digest_value(analysis["discovery_witness"]),))
        else:
            repository_stage = _stage(
                StageStatus.NOT_OBSERVED,
                "repository discovery has no terminal observation")

        stages: Dict[str, Dict[str, Any]] = {"repository": repository_stage}
        universe = universes.get(assertion.class_id)
        class_members = members_by_class.get(assertion.class_id, [])
        finite_members = [
            row for row in class_members
            if isinstance(row["payload"], dict) and
            row["payload"].get("schema") == MEMBER_SCHEMA
        ]
        matching_finite = _matching_rows(
            finite_members, assertion.report_path, "payload")

        if repository_stage["status"] == StageStatus.NEGATIVE.value:
            stages["universe_discovery"] = _stage(
                StageStatus.BLOCKED,
                "repository processing did not carry the targeted unit")
        elif assertion.class_id not in CLASS_UNIVERSE_PLANS:
            stages["universe_discovery"] = _stage(
                StageStatus.NOT_OBSERVED,
                "this class has no pre-detector finite-SIR membership; "
                "detector-created rows would be circular discovery evidence")
        elif matching_finite:
            stages["universe_discovery"] = _stage(
                StageStatus.POSITIVE,
                refs=(
                    "ledger:universe-member:%s:%s" %
                    (row["member_id"], row["evidence_digest"])
                    for row in matching_finite))
        elif universe and universe["state"] == "EXHAUSTED":
            stages["universe_discovery"] = _stage(
                StageStatus.NEGATIVE,
                "the exhaustive finite-SIR universe contains no member for "
                "this targeted file/class unit",
                ("ledger:universe:%s:%s" % (
                    universe["universe_id"], universe["enumeration_witness"]),))
        else:
            stages["universe_discovery"] = _stage(
                StageStatus.NOT_OBSERVED,
                "finite-SIR universe membership did not reach an exhaustive "
                "target-specific observation")

        class_candidates = candidates_by_class.get(assertion.class_id, [])
        matching_candidates = _matching_rows(
            class_candidates, assertion.report_path, "member_payload")
        candidate_ids = {row["candidate_id"] for row in matching_candidates}
        if matching_candidates:
            stages["candidate_generation"] = _stage(
                StageStatus.POSITIVE,
                refs=("ledger:candidate:%s" % row["candidate_id"]
                      for row in matching_candidates))
        elif universe and universe["candidate_generation_state"] in _GENERATION_TERMINAL:
            stages["candidate_generation"] = _stage(
                StageStatus.NEGATIVE,
                "the completed %s candidate generator emitted no candidate "
                "for this targeted file/class unit" %
                universe["completeness_kind"],
                ("ledger:candidate-generation:%s:%s" % (
                    universe["universe_id"],
                    universe["candidate_generation_witness"]),))
        else:
            stages["candidate_generation"] = _stage(
                StageStatus.NOT_OBSERVED,
                "candidate generation has no terminal target-specific observation")

        if report_matches and not matching_candidates:
            raise EvaluationError(
                "active targeted finding %s class %d has no durable current "
                "candidate; stage attribution would lose an obligation" %
                (assertion.report_path, assertion.class_id))

        matching_packets = [
            row for candidate_id in candidate_ids
            for row in packets_by_candidate.get(candidate_id, [])
        ]
        if matching_packets:
            stages["evidence_retrieval"] = _stage(
                StageStatus.POSITIVE,
                refs=("ledger:evidence-packet:%s:%s" %
                      (row["packet_id"], row["packet_digest"])
                      for row in matching_packets))
        elif stages["candidate_generation"]["status"] == StageStatus.NEGATIVE.value:
            stages["evidence_retrieval"] = _stage(
                StageStatus.BLOCKED,
                "candidate generation did not emit the targeted unit")
        else:
            stages["evidence_retrieval"] = _stage(
                StageStatus.NOT_OBSERVED,
                "no persisted evidence packet independently records this boundary; "
                "candidate evidence is not relabeled as retrieval")

        # Model-call acceptance is not a vulnerability verdict, and the current
        # ledger intentionally has no separate deterministic reasoning state.
        if stages["evidence_retrieval"]["status"] == StageStatus.BLOCKED.value:
            stages["reasoning"] = _stage(
                StageStatus.BLOCKED,
                "evidence retrieval was blocked upstream")
        else:
            stages["reasoning"] = _stage(
                StageStatus.NOT_OBSERVED,
                "no independent truth-linked reasoning boundary is persisted; "
                "model acceptance and final findings are not substituted")

        effective = [
            _effective_resolution(row, candidate_by_id)
            for row in matching_candidates
        ]
        vulnerable = [
            row for row in effective
            if row["state"] == CandidateState.RESOLVED_VULNERABLE.value
        ]
        non_vulnerable = [
            row for row in effective if row["state"] in _NON_VULNERABLE_RESOLUTIONS
        ]
        if vulnerable:
            refs: List[str] = []
            for row in vulnerable:
                transitions = [
                    event for event in events_by_candidate.get(
                        row["candidate_id"], [])
                    if event["to_state"] == CandidateState.RESOLVED_VULNERABLE.value
                ]
                refs.extend(
                    "ledger:adjudication:%s:%s" %
                    (event["event_id"], event["proof_digest"])
                    for event in transitions)
            stages["adjudication"] = _stage(
                StageStatus.POSITIVE, refs=refs or (
                    "ledger:candidate-resolution:%s:%s" %
                    (row["candidate_id"], row["proof_digest"])
                    for row in vulnerable))
        elif effective and len(non_vulnerable) == len(effective):
            stages["adjudication"] = _stage(
                StageStatus.NEGATIVE,
                "every target-matching candidate has a terminal non-vulnerable "
                "adjudication",
                ("ledger:candidate-resolution:%s:%s" %
                 (row["candidate_id"], row["proof_digest"])
                 for row in non_vulnerable))
        elif stages["candidate_generation"]["status"] == StageStatus.NEGATIVE.value:
            stages["adjudication"] = _stage(
                StageStatus.BLOCKED,
                "candidate generation did not emit the targeted unit")
        else:
            stages["adjudication"] = _stage(
                StageStatus.NOT_OBSERVED,
                "target-matching candidate adjudication remains outstanding")

        if assertion.runtime_required:
            experiments = [
                row for candidate_id in candidate_ids
                for row in runtime_by_candidate.get(candidate_id, [])
            ]
            if experiments:
                stages["runtime_generation"] = _stage(
                    StageStatus.POSITIVE,
                    refs=("ledger:runtime-experiment:%s:%s" %
                          (row["experiment_id"], row["request_digest"])
                          for row in experiments))
            elif stages["adjudication"]["status"] == StageStatus.NEGATIVE.value:
                stages["runtime_generation"] = _stage(
                    StageStatus.BLOCKED,
                    "adjudication did not preserve a runtime-required hypothesis")
            else:
                stages["runtime_generation"] = _stage(
                    StageStatus.NEGATIVE,
                    "no runtime experiment was generated for this required unit")
            expected_outcome = (
                "proven_vulnerable" if assertion.is_vulnerable
                else "not_reproduced")
            correct = [
                row for row in experiments
                if row["state"] == "completed" and
                ledger.runtime_experiment_admissible(row["experiment_id"]) and
                row["outcome"] == expected_outcome
            ]
            contrary = [
                row for row in experiments
                if row["state"] == "completed" and
                ledger.runtime_experiment_admissible(row["experiment_id"]) and
                row["outcome"] and row["outcome"] != expected_outcome
            ]
            if correct:
                stages["runtime_interpretation"] = _stage(
                    StageStatus.POSITIVE,
                    refs=("ledger:runtime-response:%s:%s" %
                          (row["experiment_id"], row["response_digest"])
                          for row in correct))
            elif contrary:
                stages["runtime_interpretation"] = _stage(
                    StageStatus.NEGATIVE,
                    "admissible runtime evidence contradicts the labeled outcome",
                    ("ledger:runtime-response:%s:%s" %
                     (row["experiment_id"], row["response_digest"])
                     for row in contrary))
            elif stages["runtime_generation"]["status"] == StageStatus.NEGATIVE.value:
                stages["runtime_interpretation"] = _stage(
                    StageStatus.BLOCKED,
                    "runtime generation emitted no experiment")
            else:
                stages["runtime_interpretation"] = _stage(
                    StageStatus.NOT_OBSERVED,
                    "runtime evidence is unfinished or inadmissible; it cannot "
                    "be interpreted as a security result")
        else:
            stages["runtime_generation"] = _stage(StageStatus.NOT_REQUIRED)
            stages["runtime_interpretation"] = _stage(StageStatus.NOT_REQUIRED)

        if report_matches:
            stages["reporting"] = _stage(
                StageStatus.POSITIVE,
                refs=(
                    "report:finding:%s:%s" %
                    (finding.id, digest_value(asdict(finding)))
                    for finding in report_matches))
        else:
            stages["reporting"] = _stage(
                StageStatus.NEGATIVE,
                "the completed active report contains no finding for this "
                "targeted file/class unit", (report_ref,))

        false_positive: Optional[Dict[str, str]] = None
        if not assertion.is_vulnerable and report_matches:
            false_positive = {
                "stage": "reporting",
                "category": "unattributed",
                "detail": (
                    "caller-labeled safe targeted unit was reported; "
                    "root-cause attribution has not been reviewed"),
            }
        raw_units.append({
            "truth_id": truth.truth_id,
            "stages": {stage: stages[stage] for stage in STAGES},
            "false_positive_attribution": false_positive,
            "note": canonical_json({
                "schema": ADAPTER_SCHEMA,
                "match_scope": "active-report-file-and-class",
                "report_path": assertion.report_path,
                "report_digest": report_digest,
                "line_is_advisory": True,
            }),
        })

    raw: Dict[str, Any] = {
        "schema": OBSERVATION_SET_SCHEMA,
        "observation_set_id": "",
        "analysis_id": analysis_id,
        "artifact_id": artifact["artifact_id"],
        "truth_manifest_id": manifest.manifest_id,
        "units": raw_units,
    }
    raw["observation_set_id"] = observation_set_id(raw)
    return parse_observation_set(raw, manifest)


def measure_targeted_compilation(
        ledger: Ledger, analysis_id: str,
        assertions: Sequence[TargetedAssertion], result: Any, *,
        dataset: Mapping[str, str]) -> TargetedMeasurement:
    """Build and evaluate a content-bound targeted measurement in memory."""
    manifest = build_targeted_manifest(
        ledger, analysis_id, assertions, dataset=dataset)
    observations = observe_compilation_stages(
        ledger, analysis_id, manifest, assertions, result)
    return TargetedMeasurement(
        manifest=manifest, observations=observations,
        report=evaluate(manifest, observations))


__all__ = [
    "ADAPTER_SCHEMA", "TargetedAssertion", "TargetedMeasurement",
    "build_targeted_manifest", "measure_targeted_compilation",
    "observe_compilation_stages",
]
