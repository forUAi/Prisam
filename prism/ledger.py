"""Durable Completeness Engine and Coverage Ledger.

The ledger is the authority for whether work exists and whether it is resolved.
It is intentionally independent of the scanner, model provider and executor:
those components append attributable observations; none may declare that its
own queue is complete.

Core invariants:

* planned work is persisted before it is leased;
* candidates and their event history cannot be deleted;
* lease expiry, errors, timeouts, malformed responses and budget exhaustion are
  visible, resumable states;
* a model actor cannot make a security-terminal transition or record universe
  exhaustion/fixed-point convergence;
* deduplication is presentation-only; legacy aliases remain unresolved work;
* repository, universe, candidate, resolution, runtime and fixed-point
  completeness are derived separately.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .identity import (
    ANALYSIS_IDENTITY_SCHEMA,
    IDENTITY_SCHEMA,
    AnalysisIdentity,
    ArtifactIdentity,
    canonical_json,
    digest_value,
)
from .registry import (CLASS_SPECS, CompletenessKind, GeneratorStatus,
                       RuntimeStrategy)


LEDGER_SCHEMA = "prism-coverage-ledger/3"
RUNTIME_ADMISSION_SCHEMA = "prism-runtime-admission/1"
RUNTIME_RESOLUTION_PROOF_SCHEMA = "prism-runtime-resolution-proof/1"
RUNTIME_SUBMISSION_CLAIM_SCHEMA = "prism-runtime-submission-claim/1"
FINITE_SIR_UNIVERSE_SCHEMA = "prism-finite-sir-universe/2"
CANDIDATE_GENERATION_CERTIFICATE_SCHEMA = \
    "prism-candidate-generation-certificate/1"
FIXED_POINT_WITNESS_SCHEMA = "prism-fixed-point-witness/2"
FIXED_POINT_ROUND_SCHEMA = "prism-fixed-point-round/1"
_FINITE_SIR_KEYS = frozenset({
    "schema", "claim_scope", "class_id", "sir_digest", "plan_digest",
    "selected_members", "selected_member_root", "unresolved_ir",
    "unresolved_ir_root", "member_count", "dynamic_member_count",
    "unresolved_member_count", "non_resolved_member_count",
    "unattributed_ir_uncertainty_count", "sir_exhausted",
    "repository_completeness_claimed", "exhaustion_witness",
})
_FINITE_MEMBER_KEYS = frozenset({
    "member_key", "evidence_digest", "resolution", "unresolved_reason",
    "expected_candidates",
})
_FRONTIER_ROOT_KEYS = frozenset({
    "security_memory_root", "member_set_root", "candidate_set_root",
    "unresolved_root",
})
COMPLETENESS_DIMENSIONS = (
    "repository", "universe", "candidate", "resolution", "runtime",
    "fixed_point",
)


def coverage_snapshot_digest(snapshot: Dict[str, Any]) -> str:
    """Digest the portable ledger projection without its self-reference."""
    return digest_value({
        "schema": snapshot.get("schema"),
        "analysis_id": snapshot.get("analysis_id"),
        "artifact_id": snapshot.get("artifact_id"),
        "commitment": snapshot.get("commitment"),
        "dimensions": snapshot.get("dimensions"),
        "classes": snapshot.get("classes"),
        "metrics": snapshot.get("metrics"),
    })


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _enum_value(value: Any) -> str:
    return value.value if isinstance(value, Enum) else str(value)


def _is_sha256(value: Any) -> bool:
    return bool(isinstance(value, str) and len(value) == 64 and
                all(ch in "0123456789abcdef" for ch in value))


_ARTIFACT_IDENTITY_KEYS = frozenset({
    "schema", "artifact_id", "manifest_digest", "file_count", "total_bytes",
    "files", "vcs_revision", "vcs_dirty", "repository_root",
})
_ARTIFACT_FILE_KEYS = frozenset({
    "path", "kind", "sha256", "size", "executable", "symlink_target",
})
_ANALYSIS_IDENTITY_KEYS = frozenset({
    "schema", "analysis_id", "artifact_id", "scope_digest",
    "configuration_digest", "analyzer_digest", "registry_digest",
    "model_policy_digest", "executor_policy_digest",
})


def _artifact_identity_errors(artifact: Any) -> List[str]:
    """Rebuild an exact ArtifactIdentity from its stored public payload."""
    if not isinstance(artifact, Mapping):
        return ["artifact identity payload is not an object"]
    errors: List[str] = []
    if set(artifact) != _ARTIFACT_IDENTITY_KEYS:
        errors.append("artifact identity fields are incomplete or unknown")
    if artifact.get("schema") != IDENTITY_SCHEMA:
        errors.append("artifact identity schema is not canonical")
    if not _is_sha256(artifact.get("artifact_id")):
        errors.append("artifact id is malformed")
    if not _is_sha256(artifact.get("manifest_digest")):
        errors.append("artifact manifest digest is malformed")
    files = artifact.get("files")
    # ``ArtifactIdentity.dict()`` preserves the dataclass tuple in memory;
    # canonical JSON persistence represents the same ordered sequence as a
    # list.  Both have identical identity bytes under ``canonical_json``.
    if not isinstance(files, (list, tuple)):
        return errors + ["artifact identity has no canonical file manifest"]
    paths: List[str] = []
    total_bytes = 0
    for index, item in enumerate(files):
        if not isinstance(item, Mapping):
            errors.append("artifact file %d is malformed" % index)
            continue
        if set(item) != _ARTIFACT_FILE_KEYS:
            errors.append("artifact file %d fields are incomplete or unknown" % index)
        path = item.get("path")
        if (not isinstance(path, str) or not path or path.startswith("/") or
                "\\" in path or any(part in {"", ".", ".."}
                                     for part in path.split("/"))):
            errors.append("artifact file %d has an invalid path" % index)
        else:
            paths.append(path)
        if item.get("kind") not in {"file", "symlink"}:
            errors.append("artifact file %d has an invalid kind" % index)
        if not _is_sha256(item.get("sha256")):
            errors.append("artifact file %d has an invalid content digest" % index)
        size = item.get("size")
        if (not isinstance(size, int) or isinstance(size, bool) or size < 0):
            errors.append("artifact file %d has an invalid size" % index)
        else:
            total_bytes += size
        if not isinstance(item.get("executable"), bool):
            errors.append("artifact file %d has an invalid executable flag" % index)
        target = item.get("symlink_target")
        if not isinstance(target, str):
            errors.append("artifact file %d has an invalid symlink target" % index)
        elif item.get("kind") == "file" and target:
            errors.append("artifact regular file %d has a symlink target" % index)
    if paths != sorted(paths) or len(paths) != len(set(paths)):
        errors.append("artifact manifest paths are not unique/canonical")
    file_count = artifact.get("file_count")
    if (not isinstance(file_count, int) or isinstance(file_count, bool) or
            file_count < 0):
        errors.append("artifact file count is malformed")
    elif file_count != len(files):
        errors.append("artifact file count does not match its manifest")
    declared_bytes = artifact.get("total_bytes")
    if (not isinstance(declared_bytes, int) or
            isinstance(declared_bytes, bool) or declared_bytes < 0):
        errors.append("artifact byte count is malformed")
    elif declared_bytes != total_bytes:
        errors.append("artifact byte count does not match its manifest")
    if artifact.get("manifest_digest") != digest_value(files):
        errors.append("artifact manifest digest does not match its files")
    identity_payload = {
        "schema": artifact.get("schema"),
        "manifest_digest": artifact.get("manifest_digest"),
        "file_count": artifact.get("file_count"),
        "total_bytes": artifact.get("total_bytes"),
    }
    if artifact.get("artifact_id") != digest_value(identity_payload):
        errors.append("artifact id does not match its identity payload")
    if not isinstance(artifact.get("vcs_revision"), str):
        errors.append("artifact VCS revision provenance is malformed")
    if artifact.get("vcs_dirty") is not None and not isinstance(
            artifact.get("vcs_dirty"), bool):
        errors.append("artifact VCS dirty provenance is malformed")
    if not isinstance(artifact.get("repository_root"), str):
        errors.append("artifact repository provenance is malformed")
    return errors


def _analysis_identity_errors(identity: Any, *, artifact_id: str) -> List[str]:
    """Rebuild an exact AnalysisIdentity and its ArtifactIdentity binding."""
    if not isinstance(identity, Mapping):
        return ["analysis identity payload is not an object"]
    errors: List[str] = []
    if set(identity) != _ANALYSIS_IDENTITY_KEYS:
        errors.append("analysis identity fields are incomplete or unknown")
    if identity.get("schema") != ANALYSIS_IDENTITY_SCHEMA:
        errors.append("analysis identity schema is not canonical")
    for key in _ANALYSIS_IDENTITY_KEYS - {"schema"}:
        if not _is_sha256(identity.get(key)):
            errors.append("analysis identity %s is malformed" % key)
    if identity.get("artifact_id") != artifact_id:
        errors.append("analysis identity is bound to another artifact")
    payload = {key: identity.get(key) for key in _ANALYSIS_IDENTITY_KEYS
               if key != "analysis_id"}
    if identity.get("analysis_id") != digest_value(payload):
        errors.append("analysis id does not match its identity payload")
    return errors


class LedgerError(RuntimeError):
    pass


class InvalidTransition(LedgerError):
    pass


class ActorKind(str, Enum):
    """Closed producer vocabulary; spelling cannot grant transition authority."""

    SYSTEM = "system"
    DETERMINISTIC = "deterministic"
    WORKER = "worker"
    EXECUTOR = "executor"
    HUMAN = "human"
    MODEL = "model"


class ResolutionBasis(str, Enum):
    DETERMINISTIC = "deterministic"
    RUNTIME = "runtime"
    HUMAN = "human"
    DUPLICATE = "duplicate"


class UniverseState(str, Enum):
    PLANNED = "PLANNED"
    ENUMERATING = "ENUMERATING"
    EXHAUSTED = "EXHAUSTED"
    BOUNDED_EXHAUSTED = "BOUNDED_EXHAUSTED"
    HEURISTIC_STOPPED = "HEURISTIC_STOPPED"
    FAILED = "FAILED"
    SUPERSEDED = "SUPERSEDED"


class CandidateGenerationState(str, Enum):
    PLANNED = "PLANNED"
    GENERATING = "GENERATING"
    EXHAUSTED = "EXHAUSTED"
    BOUNDED_EXHAUSTED = "BOUNDED_EXHAUSTED"
    HEURISTIC_STOPPED = "HEURISTIC_STOPPED"
    FAILED = "FAILED"


class FixedPointState(str, Enum):
    OPEN = "OPEN"
    CONVERGED = "CONVERGED"
    BOUND_EXHAUSTED = "BOUND_EXHAUSTED"
    INVALIDATED = "INVALIDATED"


class CandidateState(str, Enum):
    PLANNED = "PLANNED"
    LEASED = "LEASED"
    NEEDS_EVIDENCE = "NEEDS_EVIDENCE"
    NEEDS_ESCALATION = "NEEDS_ESCALATION"
    NEEDS_RUNTIME = "NEEDS_RUNTIME"
    RUNTIME_PENDING = "RUNTIME_PENDING"
    RUNTIME_INCONCLUSIVE = "RUNTIME_INCONCLUSIVE"
    ERROR = "ERROR"
    TIMED_OUT = "TIMED_OUT"
    MALFORMED_RESPONSE = "MALFORMED_RESPONSE"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    ENVIRONMENT_REQUIRED = "ENVIRONMENT_REQUIRED"
    UNSUPPORTED = "UNSUPPORTED"
    CANCELLED = "CANCELLED"
    RESOLVED_VULNERABLE = "RESOLVED_VULNERABLE"
    RESOLVED_DEFENDED = "RESOLVED_DEFENDED"
    RESOLVED_NOT_APPLICABLE = "RESOLVED_NOT_APPLICABLE"
    RESOLVED_UNREACHABLE = "RESOLVED_UNREACHABLE"
    RESOLVED_DUPLICATE = "RESOLVED_DUPLICATE"


RESOLUTION_STATES = frozenset({
    CandidateState.RESOLVED_VULNERABLE.value,
    CandidateState.RESOLVED_DEFENDED.value,
    CandidateState.RESOLVED_NOT_APPLICABLE.value,
    CandidateState.RESOLVED_UNREACHABLE.value,
    CandidateState.RESOLVED_DUPLICATE.value,
})

SUBSTANTIVE_RESOLUTION_STATES = RESOLUTION_STATES - {
    CandidateState.RESOLVED_DUPLICATE.value,
}

_COMPLETION_ACTORS = {
    ActorKind.SYSTEM.value,
    ActorKind.DETERMINISTIC.value,
}


def _actor_kind(value: Any) -> str:
    try:
        return ActorKind(_enum_value(value)).value
    except ValueError as exc:
        raise LedgerError("unknown ledger actor kind %r" % value) from exc


def _completion_actor(value: Any) -> str:
    actor = _actor_kind(value)
    if actor not in _COMPLETION_ACTORS:
        raise LedgerError(
            "%s actors cannot declare system-owned completion" % actor)
    return actor


def _resolution_basis(value: Any) -> str:
    try:
        return ResolutionBasis(_enum_value(value)).value
    except ValueError as exc:
        raise InvalidTransition("unknown resolution basis %r" % value) from exc

RESUMABLE_STATES = frozenset({
    CandidateState.NEEDS_EVIDENCE.value,
    CandidateState.NEEDS_ESCALATION.value,
    CandidateState.NEEDS_RUNTIME.value,
    CandidateState.RUNTIME_INCONCLUSIVE.value,
    CandidateState.ERROR.value,
    CandidateState.TIMED_OUT.value,
    CandidateState.MALFORMED_RESPONSE.value,
    CandidateState.BUDGET_EXHAUSTED.value,
    CandidateState.ENVIRONMENT_REQUIRED.value,
    CandidateState.UNSUPPORTED.value,
    CandidateState.CANCELLED.value,
})

_WORK_RESULTS = RESOLUTION_STATES | RESUMABLE_STATES | {
    CandidateState.RUNTIME_PENDING.value,
}

MODEL_ATTEMPT_STATES = frozenset({
    "planned", "submitted", "accepted", "malformed", "timeout", "failed",
    "cancelled", "budget_exhausted", "context_exhausted", "rate_limited",
    "refused",
})
MODEL_TERMINAL_STATES = MODEL_ATTEMPT_STATES - {"planned", "submitted"}
MODEL_USAGE_UNKNOWN = "provider-may-have-consumed-request;usage-unknown"
MODEL_DELIVERY_AMBIGUITY = (
    "delivery-ambiguous:no-durable-receipt;"
    + MODEL_USAGE_UNKNOWN + ";not-replayed")
RUNTIME_ATTEMPT_STATES = frozenset({
    "planned", "submitted", "completed", "timeout", "failed", "malformed",
    "cancelled", "unsupported",
})
RUNTIME_TERMINAL_STATES = RUNTIME_ATTEMPT_STATES - {"planned", "submitted"}

_ALLOWED_TRANSITIONS = {
    CandidateState.PLANNED.value: {CandidateState.LEASED.value},
    CandidateState.LEASED.value: _WORK_RESULTS,
    CandidateState.RUNTIME_PENDING.value: RESOLUTION_STATES | RESUMABLE_STATES,
}
for _state in RESUMABLE_STATES:
    _ALLOWED_TRANSITIONS[_state] = {CandidateState.PLANNED.value}
# Historical ledgers may contain presentation aliases.  They fail open as
# unresolved obligations and can be resumed for independent adjudication.
_ALLOWED_TRANSITIONS[CandidateState.RESOLVED_DUPLICATE.value] = {
    CandidateState.PLANNED.value}


_SCHEMA = r"""
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analyses (
    analysis_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    identity_json TEXT NOT NULL,
    artifact_json TEXT NOT NULL,
    repository_path TEXT NOT NULL,
    discovery_state TEXT NOT NULL DEFAULT 'PLANNED',
    discovery_witness TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS repository_files (
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    path TEXT NOT NULL,
    file_sha256 TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'PLANNED',
    facts_digest TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (analysis_id, path)
);

CREATE TABLE IF NOT EXISTS universes (
    universe_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    class_id INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    definition_digest TEXT NOT NULL,
    definition_json TEXT NOT NULL,
    completeness_kind TEXT NOT NULL,
    applicable INTEGER NOT NULL,
    applicability_evidence TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'PLANNED',
    enumeration_witness TEXT NOT NULL DEFAULT '',
    candidate_generation_state TEXT NOT NULL DEFAULT 'PLANNED',
    candidate_generation_witness TEXT NOT NULL DEFAULT '',
    fixed_point_state TEXT NOT NULL DEFAULT 'OPEN',
    fixed_point_witness TEXT NOT NULL DEFAULT '',
    superseded_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (analysis_id, class_id, generation)
);

CREATE TABLE IF NOT EXISTS universe_members (
    member_id TEXT PRIMARY KEY,
    universe_id TEXT NOT NULL REFERENCES universes(universe_id),
    member_key TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    expected_candidates INTEGER NOT NULL DEFAULT 1,
    materialization_state TEXT NOT NULL DEFAULT 'PLANNED',
    no_candidate_reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (universe_id, member_key)
);

CREATE TABLE IF NOT EXISTS fixed_point_rounds (
    round_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    universe_id TEXT NOT NULL REFERENCES universes(universe_id),
    class_id INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    round_number INTEGER NOT NULL,
    actor_id TEXT NOT NULL,
    before_json TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'OPEN',
    outcome TEXT NOT NULL DEFAULT '',
    witness_json TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (universe_id, round_number, actor_id)
);

CREATE TABLE IF NOT EXISTS candidates (
    candidate_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    universe_id TEXT NOT NULL REFERENCES universes(universe_id),
    member_id TEXT NOT NULL REFERENCES universe_members(member_id),
    class_id INTEGER NOT NULL,
    generator TEXT NOT NULL,
    generator_version TEXT NOT NULL,
    candidate_key TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'PLANNED',
    resolution_basis TEXT NOT NULL DEFAULT '',
    proof_digest TEXT NOT NULL DEFAULT '',
    merged_into TEXT NOT NULL DEFAULT '',
    lease_owner TEXT NOT NULL DEFAULT '',
    lease_expires_at TEXT NOT NULL DEFAULT '',
    attempt_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (analysis_id, universe_id, member_id, generator, candidate_key)
);

CREATE TABLE IF NOT EXISTS evidence_packets (
    packet_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    candidate_id TEXT NOT NULL REFERENCES candidates(candidate_id),
    class_id INTEGER NOT NULL,
    primitive TEXT NOT NULL,
    expansion_index INTEGER NOT NULL,
    parent_packet_id TEXT REFERENCES evidence_packets(packet_id),
    packet_digest TEXT NOT NULL,
    packet_json TEXT NOT NULL,
    source_bytes INTEGER NOT NULL DEFAULT 0,
    estimated_input_tokens INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    UNIQUE (candidate_id, expansion_index)
);

CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    from_state TEXT NOT NULL DEFAULT '',
    to_state TEXT NOT NULL DEFAULT '',
    proof_digest TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    applied INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS model_calls (
    call_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    candidate_id TEXT NOT NULL DEFAULT '',
    class_id INTEGER NOT NULL,
    primitive TEXT NOT NULL,
    attempt_number INTEGER NOT NULL,
    evidence_packet_id TEXT REFERENCES evidence_packets(packet_id),
    model_tier TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    model_version TEXT NOT NULL,
    prompt_digest TEXT NOT NULL,
    response_digest TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    tokens_in INTEGER NOT NULL DEFAULT 0,
    cached_input_tokens INTEGER NOT NULL DEFAULT 0,
    tokens_out INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd REAL NOT NULL DEFAULT 0,
    latency_sec REAL NOT NULL DEFAULT 0,
    escalated INTEGER NOT NULL DEFAULT 0,
    deterministic_validation TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runtime_experiments (
    experiment_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    candidate_id TEXT NOT NULL REFERENCES candidates(candidate_id),
    attempt_id TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    harness_digest TEXT NOT NULL,
    execution_digest TEXT NOT NULL,
    response_digest TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL,
    outcome TEXT NOT NULL DEFAULT '',
    baseline_status TEXT NOT NULL DEFAULT '',
    probe_status TEXT NOT NULL DEFAULT '',
    control_status TEXT NOT NULL DEFAULT '',
    identity_verified INTEGER NOT NULL DEFAULT 0,
    captures_verified INTEGER NOT NULL DEFAULT 0,
    admissible INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_facts (
    fact_id TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    scope_key TEXT NOT NULL,
    predicate TEXT NOT NULL,
    value_json TEXT NOT NULL,
    evidence_digest TEXT NOT NULL,
    producer TEXT NOT NULL,
    invalidates_universes INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evaluation_observations (
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id),
    truth_key TEXT NOT NULL,
    class_id INTEGER NOT NULL,
    is_vulnerable INTEGER NOT NULL,
    repository_processed INTEGER NOT NULL,
    discovered INTEGER NOT NULL,
    candidate_generated INTEGER NOT NULL,
    evidence_retrieved INTEGER NOT NULL,
    reasoned_vulnerable INTEGER NOT NULL,
    adjudicated_vulnerable INTEGER NOT NULL,
    runtime_required INTEGER NOT NULL,
    runtime_generated INTEGER NOT NULL,
    runtime_correct INTEGER NOT NULL,
    reported_vulnerable INTEGER NOT NULL,
    failure_stage TEXT NOT NULL DEFAULT '',
    failure_reason TEXT NOT NULL DEFAULT '',
    truth_manifest_digest TEXT NOT NULL DEFAULT '',
    truth_payload_digest TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (analysis_id, truth_key)
);

CREATE INDEX IF NOT EXISTS candidates_work_queue
    ON candidates(analysis_id, state, class_id, created_at);
CREATE INDEX IF NOT EXISTS events_by_entity
    ON events(entity_type, entity_id, created_at);
CREATE INDEX IF NOT EXISTS runtime_by_candidate
    ON runtime_experiments(candidate_id, created_at);
CREATE INDEX IF NOT EXISTS evidence_by_candidate
    ON evidence_packets(candidate_id, expansion_index);
CREATE UNIQUE INDEX IF NOT EXISTS model_attempt_by_candidate
    ON model_calls(candidate_id, attempt_number) WHERE candidate_id<>'';

CREATE TRIGGER IF NOT EXISTS candidates_state_guard
BEFORE UPDATE OF state ON candidates
WHEN NEW.state <> OLD.state AND NOT EXISTS (
    SELECT 1 FROM events
    WHERE entity_type = 'candidate' AND entity_id = OLD.candidate_id
      AND from_state = OLD.state AND to_state = NEW.state AND applied = 0
)
BEGIN
    SELECT RAISE(ABORT, 'candidate state changes require a pending ledger event');
END;
"""


_APPEND_ONLY_TABLES = (
    "analyses", "repository_files", "universes", "universe_members",
    "fixed_point_rounds", "candidates", "evidence_packets", "events",
    "model_calls", "runtime_experiments",
    "memory_facts", "evaluation_observations",
)


class Ledger:
    def __init__(self, path: str):
        self.path = path
        if path != ":memory:":
            parent = os.path.dirname(os.path.abspath(path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        self._db = sqlite3.connect(path, isolation_level=None,
                                   check_same_thread=False, timeout=30)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA busy_timeout=30000")
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
                self._db.execute("PRAGMA synchronous=FULL")
            has_metadata = self._db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata'"
            ).fetchone()
            if has_metadata:
                stored = self._db.execute(
                    "SELECT value FROM metadata WHERE key='schema'").fetchone()
                if not stored or stored["value"] != LEDGER_SCHEMA:
                    found = stored["value"] if stored else "missing"
                    self._db.close()
                    raise LedgerError(
                        "coverage ledger schema %r is incompatible with %r; "
                        "an explicit migration is required" %
                        (found, LEDGER_SCHEMA))
            self._db.executescript(_SCHEMA)
            self._db.execute(
                "INSERT OR IGNORE INTO metadata(key,value) VALUES('schema',?)",
                (LEDGER_SCHEMA,))
            for table in _APPEND_ONLY_TABLES:
                self._db.execute(
                    "CREATE TRIGGER IF NOT EXISTS no_delete_%s "
                    "BEFORE DELETE ON %s BEGIN SELECT RAISE(ABORT, "
                    "'coverage ledger rows are append-only'); END" %
                    (table, table))

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def __enter__(self) -> "Ledger":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    @contextmanager
    def _tx(self):
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
            except Exception:
                self._db.execute("ROLLBACK")
                raise
            else:
                self._db.execute("COMMIT")

    def _one(self, sql: str, args: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        return self._db.execute(sql, args).fetchone()

    def _event(self, *, analysis_id: str, entity_type: str, entity_id: str,
               event_type: str, actor_kind: str, actor_id: str = "",
               from_state: str = "", to_state: str = "", proof_digest: str = "",
               payload: Any = None, idempotency_key: str) -> str:
        actor_kind = _actor_kind(actor_kind)
        event_id = digest_value({"analysis": analysis_id, "idempotency": idempotency_key})
        self._db.execute(
            "INSERT INTO events(event_id,analysis_id,entity_type,entity_id,"
            "event_type,actor_kind,actor_id,from_state,to_state,proof_digest,"
            "payload_json,idempotency_key,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (event_id, analysis_id, entity_type, entity_id, event_type,
             actor_kind, actor_id, from_state, to_state, proof_digest,
             canonical_json(payload or {}), idempotency_key, _now()))
        return event_id

    # ------------------------------------------------------------------ identity
    def create_analysis(self, identity: AnalysisIdentity,
                        artifact: ArtifactIdentity) -> str:
        if identity.artifact_id != artifact.artifact_id:
            raise LedgerError("analysis and artifact identities do not match")
        artifact_errors = _artifact_identity_errors(artifact.dict())
        identity_errors = _analysis_identity_errors(
            identity.dict(), artifact_id=artifact.artifact_id)
        if artifact_errors or identity_errors:
            raise LedgerError(
                "analysis identity is not canonical: " +
                "; ".join(artifact_errors + identity_errors))
        now = _now()
        with self._tx():
            self._db.execute(
                "INSERT OR IGNORE INTO analyses(analysis_id,artifact_id,identity_json,"
                "artifact_json,repository_path,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                (identity.analysis_id, artifact.artifact_id,
                 canonical_json(identity.dict()), canonical_json(artifact.dict()),
                 artifact.repository_root, now, now))
            row = self._one("SELECT identity_json,artifact_id FROM analyses WHERE analysis_id=?",
                            (identity.analysis_id,))
            if (row["identity_json"] != canonical_json(identity.dict()) or
                    row["artifact_id"] != artifact.artifact_id):
                raise LedgerError("analysis id collision with different identity payload")
        return identity.analysis_id

    # ---------------------------------------------------------- repository scope
    def declare_repository_file(self, analysis_id: str, path: str,
                                file_sha256: str = "") -> None:
        if not path or path.startswith("/") or ".." in path.split("/"):
            raise LedgerError("repository file path must be normalized and relative")
        now = _now()
        with self._tx():
            analysis = self._one(
                "SELECT discovery_state FROM analyses WHERE analysis_id=?",
                (analysis_id,))
            if not analysis:
                raise LedgerError("unknown analysis %s" % analysis_id)
            existing = self._one(
                "SELECT file_sha256 FROM repository_files WHERE analysis_id=? "
                "AND path=?", (analysis_id, path))
            if existing:
                if existing["file_sha256"] != file_sha256:
                    raise LedgerError(
                        "repository file declaration cannot rewrite artifact bytes")
                return
            if analysis["discovery_state"] != "PLANNED":
                raise InvalidTransition(
                    "repository discovery is terminal; a new file requires a "
                    "new analysis identity")
            self._db.execute(
                "INSERT INTO repository_files"
                "(analysis_id,path,file_sha256,updated_at) VALUES(?,?,?,?)",
                (analysis_id, path, file_sha256, now))

    def _repository_manifest_errors(
            self, analysis: sqlite3.Row, *, require_witness: bool) -> List[str]:
        """Validate the artifact identity against the exact declared file set.

        This is intentionally rerun by ``class_completeness``.  A legacy row
        whose discovery state was written with an arbitrary witness therefore
        cannot inherit repository completeness from that state bit.
        """
        errors: List[str] = []
        try:
            artifact = json.loads(analysis["artifact_json"])
        except (TypeError, ValueError):
            return ["artifact identity payload is malformed"]
        errors.extend(_artifact_identity_errors(artifact))
        try:
            identity = json.loads(analysis["identity_json"])
        except (TypeError, ValueError):
            identity = None
            errors.append("analysis identity payload is malformed")
        if identity is not None:
            errors.extend(_analysis_identity_errors(
                identity, artifact_id=str(analysis["artifact_id"])))
            if (isinstance(identity, Mapping) and
                    identity.get("analysis_id") != analysis["analysis_id"]):
                errors.append("analysis row id differs from its identity payload")
        if not isinstance(artifact, Mapping):
            return errors
        if artifact.get("artifact_id") != analysis["artifact_id"]:
            errors.append("artifact row id differs from its identity payload")
        files = artifact.get("files")
        if not isinstance(files, list):
            return errors
        manifest: Dict[str, str] = {}
        for index, item in enumerate(files):
            if not isinstance(item, Mapping):
                continue
            path = item.get("path")
            sha256 = item.get("sha256")
            if (not isinstance(path, str) or not path or path.startswith("/") or
                    ".." in path.split("/")):
                continue
            if path in manifest:
                continue
            if not _is_sha256(sha256):
                continue
            manifest[path] = sha256
        rows = self._db.execute(
            "SELECT path,file_sha256 FROM repository_files WHERE analysis_id=? "
            "ORDER BY path", (analysis["analysis_id"],)).fetchall()
        declared = {str(row["path"]): str(row["file_sha256"]) for row in rows}
        missing = sorted(set(manifest) - set(declared))
        extra = sorted(set(declared) - set(manifest))
        changed = sorted(path for path in set(manifest) & set(declared)
                         if manifest[path] != declared[path])
        if missing:
            errors.append("artifact file(s) were not declared: %s" %
                          ", ".join(missing[:8]))
        if extra:
            errors.append("non-artifact file(s) were declared: %s" %
                          ", ".join(extra[:8]))
        if changed:
            errors.append("declared file digest differs from artifact: %s" %
                          ", ".join(changed[:8]))
        if (require_witness and
                analysis["discovery_witness"] != artifact.get("manifest_digest")):
            errors.append("repository discovery witness is not the artifact manifest")
        return errors

    def set_repository_file_state(self, analysis_id: str, path: str, state: str,
                                  *, facts_digest: str = "", reason: str = "") -> None:
        allowed = {"PLANNED", "EXTRACTED", "UNSUPPORTED", "UNREADABLE",
                   "OVERSIZED", "ERROR", "SKIPPED"}
        if state not in allowed:
            raise LedgerError("unknown repository file state %r" % state)
        with self._tx():
            analysis = self._one(
                "SELECT discovery_state FROM analyses WHERE analysis_id=?",
                (analysis_id,))
            if not analysis:
                raise LedgerError("unknown analysis %s" % analysis_id)
            existing = self._one(
                "SELECT state,facts_digest,reason FROM repository_files WHERE "
                "analysis_id=? AND path=?", (analysis_id, path))
            if not existing:
                raise LedgerError(
                    "repository file was not declared before outcome: %s" % path)
            if analysis["discovery_state"] != "PLANNED":
                if (existing["state"] == state and
                        existing["facts_digest"] == facts_digest and
                        existing["reason"] == reason):
                    return
                raise InvalidTransition(
                    "repository discovery is terminal; file outcomes cannot "
                    "be rewritten")
            cur = self._db.execute(
                "UPDATE repository_files SET state=?,facts_digest=?,reason=?,updated_at=? "
                "WHERE analysis_id=? AND path=?",
                (state, facts_digest, reason, _now(), analysis_id, path))
            if cur.rowcount != 1:
                raise LedgerError("repository file outcome was not applied: %s" % path)

    def finish_repository_discovery(self, analysis_id: str, *, witness: str,
                                    failed: bool = False,
                                    actor_kind: str = "deterministic") -> None:
        actor_kind = _completion_actor(actor_kind)
        if not witness:
            raise LedgerError("repository discovery requires a witness")
        state = "FAILED" if failed else "DISCOVERED"
        with self._tx():
            row = self._one(
                "SELECT * FROM analyses "
                "WHERE analysis_id=?", (analysis_id,))
            if not row:
                raise LedgerError("unknown analysis %s" % analysis_id)
            if not failed:
                errors = self._repository_manifest_errors(
                    row, require_witness=False)
                if errors:
                    raise LedgerError(
                        "repository discovery cannot finish: " + "; ".join(errors))
                expected = json.loads(row["artifact_json"])["manifest_digest"]
                if witness != expected:
                    raise LedgerError(
                        "repository discovery witness must equal the artifact "
                        "manifest digest")
            if row["discovery_state"] == state:
                if row["discovery_witness"] != witness:
                    raise InvalidTransition(
                        "repository discovery terminal witness cannot be rewritten")
                return
            if row["discovery_state"] == "FAILED":
                raise InvalidTransition(
                    "failed repository discovery requires a new analysis identity")
            if row["discovery_state"] not in {"PLANNED", "DISCOVERED"}:
                raise InvalidTransition(
                    "unknown repository discovery state %r" % row["discovery_state"])
            if row["discovery_state"] == "DISCOVERED" and state != "FAILED":
                raise InvalidTransition("repository discovery is already terminal")
            key = "repository-finish:%s:%s:%s" % (
                analysis_id, state, digest_value(witness))
            event_id = self._event(
                analysis_id=analysis_id, entity_type="analysis",
                entity_id=analysis_id, event_type="repository_discovery_finished",
                actor_kind=actor_kind, from_state=row["discovery_state"],
                to_state=state, proof_digest=digest_value(witness),
                payload={"witness": witness}, idempotency_key=key)
            cur = self._db.execute(
                "UPDATE analyses SET discovery_state=?,discovery_witness=?,updated_at=? "
                "WHERE analysis_id=?", (state, witness, _now(), analysis_id))
            if cur.rowcount != 1:
                raise LedgerError("repository discovery update was not applied")
            self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))

    # --------------------------------------------------------------- universes
    def current_universe(self, analysis_id: str, class_id: int) \
            -> Optional[Dict[str, Any]]:
        """Return the single live generation for a class, if one exists."""
        if class_id not in CLASS_SPECS:
            raise LedgerError("unknown class id %r" % class_id)
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM universes WHERE analysis_id=? AND class_id=? "
                "AND state<>'SUPERSEDED' ORDER BY generation DESC",
                (analysis_id, class_id)).fetchall()
            if len(rows) > 1:
                raise LedgerError(
                    "class has multiple current universe generations")
            return dict(rows[0]) if rows else None

    def declare_universe(self, analysis_id: str, class_id: int, generation: int,
                         definition: Any, *, applicable: bool,
                         applicability_evidence: str = "",
                         supersedes: str = "", supersession_reason: str = "") -> str:
        if class_id not in CLASS_SPECS:
            raise LedgerError("unknown class id %r" % class_id)
        definition_digest = digest_value(definition)
        universe_id = digest_value({
            "analysis_id": analysis_id, "class_id": class_id,
            "generation": generation, "definition": definition_digest})
        now = _now()
        with self._tx():
            existing = self._one(
                "SELECT * FROM universes WHERE universe_id=?", (universe_id,))
            if existing:
                if (existing["definition_digest"] != definition_digest or
                        existing["applicable"] != int(applicable)):
                    raise LedgerError("universe identity collision")
                return universe_id
            currents = self._db.execute(
                "SELECT * FROM universes WHERE analysis_id=? AND class_id=? "
                "AND state<>'SUPERSEDED'", (analysis_id, class_id)).fetchall()
            if currents:
                if len(currents) != 1 or not supersedes or \
                        currents[0]["universe_id"] != supersedes:
                    raise InvalidTransition(
                        "a class may have only one current universe generation; "
                        "replacement must atomically name it")
                old = currents[0]
                if generation <= old["generation"] or not supersession_reason:
                    raise InvalidTransition(
                        "replacement universe requires a newer generation and reason")
            elif supersedes:
                raise InvalidTransition("superseded universe is not the current generation")
            self._db.execute(
                "INSERT OR IGNORE INTO universes(universe_id,analysis_id,class_id,"
                "generation,definition_digest,definition_json,completeness_kind,"
                "applicable,applicability_evidence,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (universe_id, analysis_id, class_id, generation,
                 definition_digest, canonical_json(definition),
                 CLASS_SPECS[class_id].completeness_kind.value,
                 int(applicable), applicability_evidence, now, now))
            if currents:
                old = currents[0]
                counts = self._one(
                    "SELECT (SELECT COUNT(*) FROM universe_members WHERE universe_id=?) "
                    "AS members,(SELECT COUNT(*) FROM candidates WHERE universe_id=?) "
                    "AS candidates",
                    (old["universe_id"], old["universe_id"]))
                # Supersession is the invalidation mechanism, not an eraser.
                # Historical materialization gaps and every unresolved candidate
                # remain included by class_completeness().  Recording this event
                # atomically with the new generation makes the reason and the
                # carried obligation counts part of the ledger commitment.
                event_id = self._event(
                    analysis_id=analysis_id, entity_type="universe",
                    entity_id=old["universe_id"],
                    event_type="universe_superseded",
                    actor_kind=ActorKind.DETERMINISTIC.value,
                    actor_id="ledger.declare_universe",
                    from_state=old["state"],
                    to_state=UniverseState.SUPERSEDED.value,
                    proof_digest=digest_value(supersession_reason),
                    payload={
                        "reason": supersession_reason,
                        "new_universe_id": universe_id,
                        "carried_members": counts["members"],
                        "carried_candidates": counts["candidates"],
                    },
                    idempotency_key="universe-supersede:%s:%s" % (
                        old["universe_id"], universe_id))
                self._db.execute(
                    "UPDATE universes SET state='SUPERSEDED',"
                    "fixed_point_state='INVALIDATED',fixed_point_witness=?,"
                    "superseded_by=?,updated_at=? WHERE universe_id=?",
                    (supersession_reason, universe_id, now, old["universe_id"]))
                self._db.execute(
                    "UPDATE fixed_point_rounds SET state='SUPERSEDED',"
                    "outcome='INVALIDATED',updated_at=? WHERE universe_id=? "
                    "AND state='OPEN'", (now, old["universe_id"]))
                self._db.execute(
                    "UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
        return universe_id

    def add_universe_member(self, universe_id: str, member_key: str,
                            payload: Any, *, evidence_digest: str,
                            expected_candidates: int = 1) -> str:
        if expected_candidates < 0:
            raise LedgerError("expected candidate count cannot be negative")
        member_id = digest_value({"universe": universe_id, "member": member_key})
        now = _now()
        with self._tx():
            universe = self._one(
                "SELECT state FROM universes WHERE universe_id=?", (universe_id,))
            if not universe:
                raise LedgerError("unknown universe %s" % universe_id)
            existing = self._one(
                "SELECT * FROM universe_members WHERE member_id=?", (member_id,))
            if existing:
                if (existing["evidence_digest"] != evidence_digest or
                        existing["payload_json"] != canonical_json(payload) or
                        int(existing["expected_candidates"]) != expected_candidates):
                    raise LedgerError("universe member identity collision")
                return member_id
            if universe["state"] not in {
                    UniverseState.PLANNED.value,
                    UniverseState.ENUMERATING.value}:
                raise InvalidTransition(
                    "universe enumeration is terminal; a new member requires "
                    "a superseding universe")
            self._db.execute(
                "INSERT INTO universe_members(member_id,universe_id,"
                "member_key,evidence_digest,payload_json,expected_candidates,"
                "created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                (member_id, universe_id, member_key, evidence_digest,
                 canonical_json(payload), expected_candidates, now, now))
        return member_id

    def mark_member_no_candidate(self, member_id: str, *, reason: str,
                                 proof_digest: str,
                                 actor_kind: str = "deterministic",
                                 actor_id: str = "",
                                 idempotency_key: str = "") -> None:
        if not reason or not proof_digest:
            raise LedgerError("no-candidate disposition requires reason and proof")
        actor_kind = _completion_actor(actor_kind)
        with self._tx():
            row = self._one(
                "SELECT m.*,u.analysis_id FROM universe_members m JOIN universes u "
                "ON u.universe_id=m.universe_id WHERE m.member_id=?", (member_id,))
            if not row:
                raise LedgerError("unknown universe member %s" % member_id)
            if row["materialization_state"] == "NO_CANDIDATE":
                event = self._one(
                    "SELECT proof_digest,payload_json FROM events WHERE "
                    "entity_type='universe_member' AND entity_id=? "
                    "AND to_state='NO_CANDIDATE' ORDER BY created_at DESC LIMIT 1",
                    (member_id,))
                if (row["no_candidate_reason"] != reason or not event or
                        event["proof_digest"] != proof_digest):
                    raise InvalidTransition(
                        "no-candidate terminal disposition cannot be rewritten")
                return
            universe = self._one(
                "SELECT candidate_generation_state FROM universes WHERE "
                "universe_id=?", (row["universe_id"],))
            if (universe and universe["candidate_generation_state"] not in {
                    CandidateGenerationState.PLANNED.value,
                    CandidateGenerationState.GENERATING.value}):
                raise InvalidTransition(
                    "candidate generation is terminal; a new no-candidate "
                    "disposition requires a superseding universe")
            if row["materialization_state"] != "PLANNED":
                raise InvalidTransition(
                    "a materialized member cannot be reclassified as no-candidate")
            key = idempotency_key or "no-candidate:%s:%s" % (
                member_id, proof_digest)
            event_id = self._event(
                analysis_id=row["analysis_id"], entity_type="universe_member",
                entity_id=member_id, event_type="no_candidate",
                actor_kind=actor_kind, actor_id=actor_id,
                from_state=row["materialization_state"], to_state="NO_CANDIDATE",
                proof_digest=proof_digest, payload={"reason": reason},
                idempotency_key=key)
            cur = self._db.execute(
                "UPDATE universe_members SET materialization_state='NO_CANDIDATE',"
                "no_candidate_reason=?,updated_at=? WHERE member_id=?",
                (reason, _now(), member_id))
            if cur.rowcount != 1:
                raise LedgerError("no-candidate disposition was not applied")
            self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))

    @staticmethod
    def _unwrap_class_definition(definition: Any) -> Any:
        if (isinstance(definition, Mapping) and
                definition.get("schema") == "prism-fixed-point-universe/1"):
            return definition.get("class_definition")
        return definition

    def _universe_identity_errors(self, universe: sqlite3.Row) -> List[str]:
        """Rebuild the immutable compiler identity of one universe row."""
        errors: List[str] = []
        try:
            definition = json.loads(universe["definition_json"])
        except (TypeError, ValueError):
            return ["universe definition is malformed"]
        if canonical_json(definition) != universe["definition_json"]:
            errors.append("universe definition is not canonically encoded")
        definition_digest = digest_value(definition)
        if universe["definition_digest"] != definition_digest:
            errors.append("universe definition digest is stale")
        expected_id = digest_value({
            "analysis_id": universe["analysis_id"],
            "class_id": int(universe["class_id"]),
            "generation": int(universe["generation"]),
            "definition": definition_digest,
        })
        if universe["universe_id"] != expected_id:
            errors.append("universe id does not match its definition identity")
        expected_kind = CLASS_SPECS[
            int(universe["class_id"])].completeness_kind.value
        if universe["completeness_kind"] != expected_kind:
            errors.append("universe completeness kind differs from the registry")
        return errors

    def _finite_sir_certificate(
            self, universe: sqlite3.Row) -> Tuple[Optional[Dict[str, Any]], List[str]]:
        """Validate one canonical finite-SIR v2 definition.

        The certificate binds the exact selected identities.  Selected
        DYNAMIC/UNRESOLVED rows are attributed and remain ordinary candidate
        obligations.  Only ``unresolved_ir`` is unattributed uncertainty.
        """
        errors: List[str] = self._universe_identity_errors(universe)
        try:
            raw = json.loads(universe["definition_json"])
        except (TypeError, ValueError):
            return None, errors
        definition = self._unwrap_class_definition(raw)
        finite = definition.get("finite_sir") if isinstance(definition, Mapping) else None
        if not isinstance(finite, Mapping):
            return None, ["enumerable universe lacks a finite-SIR v2 certificate"]
        finite = dict(finite)
        if set(finite) != _FINITE_SIR_KEYS:
            errors.append("finite-SIR certificate fields are incomplete or unknown")
        if finite.get("schema") != FINITE_SIR_UNIVERSE_SCHEMA:
            errors.append("finite-SIR certificate schema is not v2")
        if finite.get("claim_scope") != "finite-supplied-security-ir":
            errors.append("finite-SIR certificate has the wrong claim scope")
        if (not isinstance(finite.get("class_id"), int) or
                isinstance(finite.get("class_id"), bool) or
                finite.get("class_id") != int(universe["class_id"])):
            errors.append("finite-SIR certificate belongs to another class")
        if not _is_sha256(finite.get("sir_digest")):
            errors.append("finite-SIR supplied-SIR digest is malformed")
        if not _is_sha256(finite.get("plan_digest")):
            errors.append("finite-SIR plan digest is malformed")
        else:
            # The selected SIR content root is supplied by the analysis-bound
            # deterministic extractor and cannot be rebuilt from this ledger's
            # intentionally compact fact digests.  The plan itself *is*
            # canonical repository code and is independently checkable here.
            from .universe import CLASS_UNIVERSE_PLANS
            expected_plan = digest_value(
                CLASS_UNIVERSE_PLANS[int(universe["class_id"])].payload())
            if finite.get("plan_digest") != expected_plan:
                errors.append("finite-SIR plan digest is not canonical")
        if finite.get("sir_exhausted") is not True:
            errors.append("finite-SIR enumerator did not exhaust the supplied SIR")
        if finite.get("repository_completeness_claimed") is not False:
            errors.append("finite-SIR certificate may not claim repository completeness")
        selected = finite.get("selected_members")
        unresolved = finite.get("unresolved_ir")
        if not isinstance(selected, list) or not isinstance(unresolved, list):
            errors.append("finite-SIR certificate identity lists are malformed")
            selected = []
            unresolved = []
        from .universe import CLASS_UNIVERSE_PLANS
        selected_families = {
            selector.family.value for selector in
            CLASS_UNIVERSE_PLANS[int(universe["class_id"])].selectors}
        for label, rows in (("selected", selected), ("unresolved", unresolved)):
            keys = []
            for item in rows:
                if not isinstance(item, Mapping) or set(item) != _FINITE_MEMBER_KEYS:
                    errors.append("finite-SIR %s identity is malformed" % label)
                    continue
                resolution = item.get("resolution")
                if resolution not in {
                        "resolved", "dynamic", "unresolved"}:
                    errors.append("finite-SIR %s identity has unknown resolution" % label)
                reason = item.get("unresolved_reason")
                if not isinstance(reason, str):
                    errors.append("finite-SIR %s unresolved reason is malformed" % label)
                elif ((resolution in {"dynamic", "unresolved"} and not reason) or
                      (resolution == "resolved" and reason)):
                    errors.append("finite-SIR %s resolution reason is inconsistent" % label)
                member_key = item.get("member_key")
                if not isinstance(member_key, str) or not member_key:
                    errors.append("finite-SIR %s member key is empty" % label)
                    member_key = ""
                family, separator, member_digest = member_key.partition(":")
                if not separator or not _is_sha256(member_digest):
                    errors.append("finite-SIR %s member key is malformed" % label)
                elif (label == "selected" and family not in selected_families):
                    errors.append("finite-SIR selected member has the wrong primitive family")
                elif label == "unresolved" and family != "unresolved-ir":
                    errors.append("finite-SIR unattributed identity is not unresolved IR")
                if label == "unresolved" and resolution != "unresolved":
                    errors.append("finite-SIR unattributed identity is not unresolved")
                if not _is_sha256(item.get("evidence_digest")):
                    errors.append("finite-SIR %s evidence digest is malformed" % label)
                if (not isinstance(item.get("expected_candidates"), int) or
                        isinstance(item.get("expected_candidates"), bool) or
                        item.get("expected_candidates") < 0):
                    errors.append("finite-SIR %s identity has invalid candidate count" % label)
                keys.append(member_key)
            if len(keys) != len(set(keys)) or keys != sorted(keys):
                errors.append("finite-SIR %s identities are not unique/canonical" % label)
        selected_keys = {item.get("member_key") for item in selected
                         if isinstance(item, Mapping) and
                         isinstance(item.get("member_key"), str)}
        unresolved_keys = {item.get("member_key") for item in unresolved
                           if isinstance(item, Mapping) and
                           isinstance(item.get("member_key"), str)}
        if selected_keys & unresolved_keys:
            errors.append("selected and unattributed finite-SIR identities overlap")
        if (not _is_sha256(finite.get("selected_member_root")) or
                finite.get("selected_member_root") != digest_value(selected)):
            errors.append("finite-SIR selected-member root is stale")
        if (not _is_sha256(finite.get("unresolved_ir_root")) or
                finite.get("unresolved_ir_root") != digest_value(unresolved)):
            errors.append("finite-SIR unresolved-IR root is stale")
        counts = {
            "member_count": len(selected),
            "dynamic_member_count": sum(
                item.get("resolution") == "dynamic" for item in selected
                if isinstance(item, Mapping)),
            "unresolved_member_count": sum(
                item.get("resolution") == "unresolved" for item in selected
                if isinstance(item, Mapping)),
            "non_resolved_member_count": sum(
                item.get("resolution") != "resolved" for item in selected
                if isinstance(item, Mapping)),
            "unattributed_ir_uncertainty_count": len(unresolved),
        }
        for key, expected in counts.items():
            if (not isinstance(finite.get(key), int) or
                    isinstance(finite.get(key), bool) or
                    finite.get(key) != expected):
                errors.append("finite-SIR %s is stale" % key)
        witness_payload = {key: value for key, value in finite.items()
                           if key != "exhaustion_witness"}
        if (not _is_sha256(finite.get("exhaustion_witness")) or
                finite.get("exhaustion_witness") != digest_value(witness_payload)):
            errors.append("finite-SIR exhaustion witness is stale")
        if (universe["state"] in {
                UniverseState.EXHAUSTED.value,
                UniverseState.BOUNDED_EXHAUSTED.value} and
                universe["enumeration_witness"] !=
                finite.get("exhaustion_witness")):
            errors.append("ledger enumeration witness is not the finite-SIR certificate")

        # A fixed-point generation may carry already-materialized identities
        # from its predecessor.  Search the complete class lineage, but require
        # every selected identity to exist exactly and reject changed evidence.
        persisted = self._db.execute(
            "SELECT m.member_key,m.evidence_digest,m.expected_candidates,"
            "m.payload_json FROM universe_members m JOIN universes u ON "
            "u.universe_id=m.universe_id WHERE u.analysis_id=? AND u.class_id=?",
            (universe["analysis_id"], universe["class_id"])).fetchall()
        by_key: Dict[str, List[sqlite3.Row]] = {}
        for row in persisted:
            by_key.setdefault(str(row["member_key"]), []).append(row)
        for item in selected:
            if not isinstance(item, Mapping):
                continue
            matches = by_key.get(str(item.get("member_key")), [])
            exact = []
            for row in matches:
                try:
                    payload = json.loads(row["payload_json"])
                except (TypeError, ValueError):
                    payload = {}
                exact.append(
                    row["evidence_digest"] == item.get("evidence_digest") and
                    int(row["expected_candidates"]) ==
                    int(item.get("expected_candidates", -1)) and
                    isinstance(payload, Mapping) and
                    payload.get("resolution") == item.get("resolution") and
                    payload.get("unresolved_reason", "") ==
                    item.get("unresolved_reason", ""))
            if not matches or not any(exact):
                errors.append("finite-SIR selected member is not materialized: %s" %
                              item.get("member_key"))
            if matches and not all(exact):
                errors.append("finite-SIR selected member changed across generations: %s" %
                              item.get("member_key"))
        return finite, errors

    @staticmethod
    def _expected_universe_state(kind: CompletenessKind) -> UniverseState:
        return {
            CompletenessKind.ENUMERABLE: UniverseState.EXHAUSTED,
            CompletenessKind.BOUNDED: UniverseState.BOUNDED_EXHAUSTED,
            CompletenessKind.HEURISTIC: UniverseState.HEURISTIC_STOPPED,
            CompletenessKind.RUNTIME_DEPENDENT: UniverseState.BOUNDED_EXHAUSTED,
            CompletenessKind.ENVIRONMENT_DEPENDENT: UniverseState.BOUNDED_EXHAUSTED,
        }[kind]

    @staticmethod
    def _expected_generation_state(
            kind: CompletenessKind) -> CandidateGenerationState:
        return {
            CompletenessKind.ENUMERABLE: CandidateGenerationState.EXHAUSTED,
            CompletenessKind.BOUNDED: CandidateGenerationState.BOUNDED_EXHAUSTED,
            CompletenessKind.HEURISTIC: CandidateGenerationState.HEURISTIC_STOPPED,
            CompletenessKind.RUNTIME_DEPENDENT:
                CandidateGenerationState.BOUNDED_EXHAUSTED,
            CompletenessKind.ENVIRONMENT_DEPENDENT:
                CandidateGenerationState.BOUNDED_EXHAUSTED,
        }[kind]

    def finish_universe(self, universe_id: str, state: UniverseState, *,
                        witness: str, actor_kind: str = "deterministic") -> None:
        state = UniverseState(_enum_value(state))
        actor_kind = _completion_actor(actor_kind)
        if state not in {UniverseState.EXHAUSTED, UniverseState.BOUNDED_EXHAUSTED,
                         UniverseState.HEURISTIC_STOPPED, UniverseState.FAILED}:
            raise LedgerError("not a universe finish state: %s" % state.value)
        if not witness:
            raise LedgerError("universe finish requires an exhaustion/stop witness")
        with self._tx():
            row = self._one(
                "SELECT * FROM universes "
                "WHERE universe_id=?", (universe_id,))
            if not row:
                raise LedgerError("unknown universe %s" % universe_id)
            if row["state"] == state.value:
                if row["enumeration_witness"] != witness:
                    raise InvalidTransition(
                        "universe terminal witness cannot be rewritten")
                return
            if row["state"] not in {
                    UniverseState.PLANNED.value, UniverseState.ENUMERATING.value}:
                raise InvalidTransition(
                    "universe terminal state %s cannot become %s" %
                    (row["state"], state.value))
            if state != UniverseState.FAILED:
                kind = CLASS_SPECS[int(row["class_id"])].completeness_kind
                expected = self._expected_universe_state(kind)
                if kind == CompletenessKind.ENUMERABLE:
                    finite, errors = self._finite_sir_certificate(row)
                    if errors:
                        raise LedgerError(
                            "enumerable universe cannot finish: " + "; ".join(errors))
                    assert finite is not None
                    uncertainty = int(
                        finite["unattributed_ir_uncertainty_count"])
                    required = (UniverseState.BOUNDED_EXHAUSTED
                                if uncertainty else UniverseState.EXHAUSTED)
                    if state != required:
                        raise InvalidTransition(
                            "enumerable universe with %d unattributed IR "
                            "uncertainty item(s) requires %s, not %s" %
                            (uncertainty, required.value, state.value))
                    if witness != finite["exhaustion_witness"]:
                        raise LedgerError(
                            "universe witness is not the finite-SIR v2 certificate")
                else:
                    identity_errors = self._universe_identity_errors(row)
                    if identity_errors:
                        raise LedgerError(
                            "universe identity is invalid: " +
                            "; ".join(identity_errors))
                    if state != expected:
                        raise InvalidTransition(
                            "%s universe requires %s, not %s" %
                            (kind.value, expected.value, state.value))
            key = "universe-finish:%s:%s:%s" % (
                universe_id, state.value, digest_value(witness))
            event_id = self._event(
                analysis_id=row["analysis_id"], entity_type="universe",
                entity_id=universe_id, event_type="universe_finished",
                actor_kind=actor_kind, from_state=row["state"],
                to_state=state.value, proof_digest=digest_value(witness),
                payload={"witness": witness}, idempotency_key=key)
            cur = self._db.execute(
                "UPDATE universes SET state=?,enumeration_witness=?,updated_at=? "
                "WHERE universe_id=?", (state.value, witness, _now(), universe_id))
            if cur.rowcount != 1:
                raise LedgerError("universe finish was not applied")
            self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))

    def _candidate_generation_certificate(
            self, universe: sqlite3.Row, state: CandidateGenerationState, *,
            declared_reason: str) -> Tuple[Dict[str, Any], List[str]]:
        members = self._db.execute(
            "SELECT * FROM universe_members WHERE universe_id=? ORDER BY member_id",
            (universe["universe_id"],)).fetchall()
        member_rows = []
        missing = []
        generator_identities = set()
        candidate_ids = []
        for member in members:
            candidates = self._db.execute(
                "SELECT candidate_id,generator,generator_version,candidate_key,"
                "evidence_digest FROM candidates WHERE member_id=? "
                "ORDER BY candidate_id", (member["member_id"],)).fetchall()
            exact_candidates = [{
                "candidate_id": row["candidate_id"],
                "generator": row["generator"],
                "generator_version": row["generator_version"],
                "candidate_key": row["candidate_key"],
                "evidence_digest": row["evidence_digest"],
            } for row in candidates]
            for row in candidates:
                generator_identities.add(
                    (str(row["generator"]), str(row["generator_version"])))
                candidate_ids.append(str(row["candidate_id"]))
            no_candidate_proof = ""
            if member["materialization_state"] == "NO_CANDIDATE":
                event = self._one(
                    "SELECT proof_digest FROM events WHERE "
                    "entity_type='universe_member' AND entity_id=? AND "
                    "to_state='NO_CANDIDATE' AND applied=1 ORDER BY created_at "
                    "DESC,event_id DESC LIMIT 1", (member["member_id"],))
                no_candidate_proof = str(event["proof_digest"]) if event else ""
                if not no_candidate_proof:
                    missing.append(str(member["member_id"]))
            elif len(candidates) < int(member["expected_candidates"]):
                missing.append(str(member["member_id"]))
            member_rows.append({
                "member_id": member["member_id"],
                "member_key": member["member_key"],
                "evidence_digest": member["evidence_digest"],
                "expected_candidates": int(member["expected_candidates"]),
                "materialization_state": member["materialization_state"],
                "no_candidate_reason": member["no_candidate_reason"],
                "no_candidate_proof_digest": no_candidate_proof,
                "candidates": exact_candidates,
            })
        certificate = {
            "schema": CANDIDATE_GENERATION_CERTIFICATE_SCHEMA,
            "analysis_id": universe["analysis_id"],
            "class_id": int(universe["class_id"]),
            "universe_id": universe["universe_id"],
            "generation": int(universe["generation"]),
            "state": state.value,
            "definition_digest": universe["definition_digest"],
            "universe_state": universe["state"],
            "enumeration_witness_digest": digest_value(
                universe["enumeration_witness"]),
            "members": member_rows,
            "member_set_root": digest_value(member_rows),
            "candidate_ids": sorted(candidate_ids),
            "candidate_set_root": digest_value(sorted(candidate_ids)),
            "generator_identities": [
                {"generator": generator, "generator_version": version}
                for generator, version in sorted(generator_identities)],
            "unresolved_member_ids": sorted(missing),
            "declared_reason": declared_reason,
        }
        return certificate, sorted(missing)

    def _candidate_generation_certificate_is_current(
            self, universe: sqlite3.Row) -> Tuple[bool, str]:
        try:
            stored = json.loads(universe["candidate_generation_witness"])
        except (TypeError, ValueError):
            return False, "candidate-generation certificate is missing or malformed"
        if (not isinstance(stored, Mapping) or
                stored.get("schema") !=
                CANDIDATE_GENERATION_CERTIFICATE_SCHEMA):
            return False, "candidate-generation certificate is not canonical"
        try:
            state = CandidateGenerationState(
                universe["candidate_generation_state"])
        except ValueError:
            return False, "candidate-generation state is unknown"
        expected, _missing = self._candidate_generation_certificate(
            universe, state,
            declared_reason=str(stored.get("declared_reason", "")))
        if canonical_json(stored) != canonical_json(expected):
            return False, "candidate-generation certificate is stale"
        return True, ""

    def finish_candidate_generation(
            self, universe_id: str, state: CandidateGenerationState, *,
            witness: str, actor_kind: str = "deterministic") -> None:
        state = CandidateGenerationState(_enum_value(state))
        actor_kind = _completion_actor(actor_kind)
        if state not in {CandidateGenerationState.EXHAUSTED,
                         CandidateGenerationState.BOUNDED_EXHAUSTED,
                         CandidateGenerationState.HEURISTIC_STOPPED,
                         CandidateGenerationState.FAILED}:
            raise LedgerError("not a candidate-generation finish state")
        if not witness:
            raise LedgerError("candidate generation requires a witness")
        with self._tx():
            universe = self._one(
                "SELECT * FROM universes WHERE universe_id=?",
                (universe_id,))
            if not universe:
                raise LedgerError("unknown universe %s" % universe_id)
            if universe["candidate_generation_state"] == state.value:
                current, reason = \
                    self._candidate_generation_certificate_is_current(universe)
                try:
                    stored = json.loads(
                        universe["candidate_generation_witness"])
                except (TypeError, ValueError):
                    stored = {}
                if (not current or
                        stored.get("declared_reason") != witness):
                    raise InvalidTransition(
                        "candidate-generation terminal certificate cannot be "
                        "rewritten%s" % (": " + reason if reason else ""))
                return
            if universe["candidate_generation_state"] not in {
                    CandidateGenerationState.PLANNED.value,
                    CandidateGenerationState.GENERATING.value}:
                raise InvalidTransition(
                    "candidate-generation terminal state %s cannot become %s" %
                    (universe["candidate_generation_state"], state.value))
            if state != CandidateGenerationState.FAILED:
                if universe["state"] not in {
                        UniverseState.EXHAUSTED.value,
                        UniverseState.BOUNDED_EXHAUSTED.value,
                        UniverseState.HEURISTIC_STOPPED.value}:
                    raise InvalidTransition(
                        "candidate generation cannot finish before universe enumeration")
                kind = CLASS_SPECS[int(universe["class_id"])].completeness_kind
                identity_errors = self._universe_identity_errors(universe)
                if kind == CompletenessKind.ENUMERABLE:
                    _finite, finite_errors = self._finite_sir_certificate(universe)
                    identity_errors = list(dict.fromkeys(
                        identity_errors + finite_errors))
                if identity_errors:
                    raise LedgerError(
                        "candidate generation has an invalid universe identity: " +
                        "; ".join(identity_errors))
                expected = self._expected_generation_state(kind)
                if kind == CompletenessKind.ENUMERABLE:
                    required = (CandidateGenerationState.BOUNDED_EXHAUSTED
                                if universe["state"] ==
                                UniverseState.BOUNDED_EXHAUSTED.value else
                                CandidateGenerationState.EXHAUSTED)
                else:
                    required = expected
                if state != required:
                    raise InvalidTransition(
                        "%s candidate generation requires %s, not %s" %
                        (kind.value, required.value, state.value))
            certificate, missing = self._candidate_generation_certificate(
                universe, state, declared_reason=witness)
            if state != CandidateGenerationState.FAILED and missing:
                raise LedgerError(
                    "candidate generation cannot finish; %d universe member(s) remain" %
                    len(missing))
            certificate_json = canonical_json(certificate)
            key = "candidate-generation-finish:%s:%s:%s" % (
                universe_id, state.value, digest_value(certificate))
            event_id = self._event(
                analysis_id=universe["analysis_id"], entity_type="universe",
                entity_id=universe_id,
                event_type="candidate_generation_finished",
                actor_kind=actor_kind,
                from_state=universe["candidate_generation_state"],
                to_state=state.value, proof_digest=digest_value(certificate),
                payload={"certificate": certificate}, idempotency_key=key)
            cur = self._db.execute(
                "UPDATE universes SET candidate_generation_state=?,"
                "candidate_generation_witness=?,updated_at=? WHERE universe_id=?",
                (state.value, certificate_json, _now(), universe_id))
            if cur.rowcount != 1:
                raise LedgerError("candidate-generation finish was not applied")
            self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))

    @staticmethod
    def _without_times(row: Mapping[str, Any]) -> Dict[str, Any]:
        return {key: value for key, value in row.items()
                if key not in {"created_at", "updated_at"}}

    def _fixed_point_frontier_snapshot_locked(
            self, analysis_id: str, class_id: int) -> Dict[str, Any]:
        memory_rows = self._db.execute(
            "SELECT fact_id,scope_key,predicate,value_json,evidence_digest,"
            "producer FROM memory_facts WHERE analysis_id=? AND "
            "invalidates_universes=1 ORDER BY fact_id", (analysis_id,)).fetchall()
        memory = [{
            "fact_id": row["fact_id"], "scope_key": row["scope_key"],
            "predicate": row["predicate"], "value": json.loads(row["value_json"]),
            "evidence_digest": row["evidence_digest"], "producer": row["producer"],
        } for row in memory_rows]
        members = self._db.execute(
            "SELECT m.* FROM universe_members m JOIN universes u ON "
            "u.universe_id=m.universe_id WHERE u.analysis_id=? AND u.class_id=? "
            "ORDER BY m.member_id", (analysis_id, class_id)).fetchall()
        candidates = self._db.execute(
            "SELECT * FROM candidates WHERE analysis_id=? AND class_id=? "
            "ORDER BY candidate_id", (analysis_id, class_id)).fetchall()
        runtime_rows = self._db.execute(
            "SELECT r.* FROM runtime_experiments r JOIN candidates c ON "
            "c.candidate_id=r.candidate_id WHERE r.analysis_id=? AND c.class_id=? "
            "ORDER BY r.experiment_id", (analysis_id, class_id)).fetchall()
        model_rows = self._db.execute(
            "SELECT * FROM model_calls WHERE analysis_id=? AND class_id=? "
            "ORDER BY call_id", (analysis_id, class_id)).fetchall()
        member_ids = sorted(str(row["member_id"]) for row in members)
        candidate_ids = sorted(str(row["candidate_id"]) for row in candidates)
        unresolved = sorted(
            str(row["candidate_id"]) for row in candidates
            if not self._candidate_effectively_resolved(row))
        memory_root = digest_value(memory)
        progress_payload = {
            "memory_root": memory_root,
            "members": [self._without_times(dict(row)) for row in members],
            "candidates": [self._without_times(dict(row)) for row in candidates],
            "runtime": [self._without_times(dict(row)) for row in runtime_rows],
            "model": [self._without_times(dict(row)) for row in model_rows],
        }
        return {
            "schema": FIXED_POINT_ROUND_SCHEMA,
            "analysis_id": analysis_id,
            "class_id": class_id,
            "security_memory": memory,
            "security_memory_root": memory_root,
            "member_ids": member_ids,
            "member_set_root": digest_value(member_ids),
            "candidate_ids": candidate_ids,
            "candidate_set_root": digest_value(candidate_ids),
            "unresolved_candidate_ids": unresolved,
            "unresolved_root": digest_value(unresolved),
            "progress_root": digest_value(progress_payload),
        }

    def fixed_point_frontier_snapshot(
            self, analysis_id: str, class_id: int) -> Dict[str, Any]:
        if class_id not in CLASS_SPECS:
            raise LedgerError("unknown class id %r" % class_id)
        with self._lock:
            if not self._one(
                    "SELECT 1 FROM analyses WHERE analysis_id=?", (analysis_id,)):
                raise LedgerError("unknown analysis %s" % analysis_id)
            return self._fixed_point_frontier_snapshot_locked(
                analysis_id, class_id)

    @staticmethod
    def _witness_roots(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
        return {key: snapshot[key] for key in sorted(_FRONTIER_ROOT_KEYS)}

    def begin_fixed_point_round(
            self, universe_id: str, *, round_number: int,
            actor_kind: str = "deterministic", actor_id: str) -> Dict[str, Any]:
        actor_kind = _actor_kind(actor_kind)
        if actor_kind != ActorKind.DETERMINISTIC.value:
            raise LedgerError(
                "only a deterministic actor may begin a fixed-point round")
        if not actor_id:
            raise LedgerError("fixed-point round requires an actor id")
        if (not isinstance(round_number, int) or isinstance(round_number, bool) or
                round_number < 0):
            raise LedgerError("fixed-point round number must be non-negative")
        with self._tx():
            universe = self._one(
                "SELECT * FROM universes WHERE universe_id=?", (universe_id,))
            if not universe:
                raise LedgerError("unknown universe %s" % universe_id)
            if universe["fixed_point_state"] != FixedPointState.OPEN.value:
                raise InvalidTransition(
                    "fixed-point round requires an OPEN current universe")
            current = self.current_universe(
                universe["analysis_id"], int(universe["class_id"]))
            if not current or current["universe_id"] != universe_id:
                raise InvalidTransition(
                    "fixed-point round requires the current universe generation")
            existing = self._one(
                "SELECT * FROM fixed_point_rounds WHERE universe_id=? AND "
                "round_number=? AND actor_id=?",
                (universe_id, round_number, actor_id))
            if existing:
                if existing["state"] != "OPEN":
                    raise InvalidTransition("fixed-point round is already terminal")
                return {
                    "round_id": existing["round_id"],
                    "before": json.loads(existing["before_json"]),
                }
            before = self._fixed_point_frontier_snapshot_locked(
                universe["analysis_id"], int(universe["class_id"]))
            round_payload = {
                "schema": FIXED_POINT_ROUND_SCHEMA,
                "analysis_id": universe["analysis_id"],
                "class_id": int(universe["class_id"]),
                "universe_id": universe_id,
                "generation": int(universe["generation"]),
                "round": round_number,
                "actor_id": actor_id,
                "before": before,
            }
            round_id = digest_value(round_payload)
            now = _now()
            self._db.execute(
                "INSERT INTO fixed_point_rounds(round_id,analysis_id,universe_id,"
                "class_id,generation,round_number,actor_id,before_json,created_at,"
                "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (round_id, universe["analysis_id"], universe_id,
                 int(universe["class_id"]), int(universe["generation"]),
                 round_number, actor_id, canonical_json(before), now, now))
            self._event(
                analysis_id=universe["analysis_id"], entity_type="fixed_point_round",
                entity_id=round_id, event_type="fixed_point_round_begun",
                actor_kind=actor_kind, actor_id=actor_id,
                proof_digest=digest_value(before), payload=round_payload,
                idempotency_key="fixed-point-round-begin:%s" % round_id)
            self._db.execute(
                "UPDATE events SET applied=1 WHERE idempotency_key=?",
                ("fixed-point-round-begin:%s" % round_id,))
            return {"round_id": round_id, "before": before}

    @staticmethod
    def _dimension_projection(value: Mapping[str, Any]) -> Dict[str, Any]:
        return {
            "status": value["status"], "complete": bool(value["complete"]),
            "exhaustive": bool(value["exhaustive"]),
            "reasons": list(value["reasons"]),
        }

    def mark_fixed_point(
            self, universe_id: str, state: FixedPointState, *, round_id: str,
            actor_kind: str = "deterministic", actor_id: str,
            reason: str = "", detail: Optional[Mapping[str, Any]] = None) -> str:
        state = FixedPointState(_enum_value(state))
        actor_kind = _actor_kind(actor_kind)
        if state not in {FixedPointState.CONVERGED,
                         FixedPointState.BOUND_EXHAUSTED}:
            raise LedgerError("not a caller-owned fixed-point result state")
        if actor_kind != ActorKind.DETERMINISTIC.value or not actor_id:
            raise LedgerError(
                "fixed-point completion requires an identified deterministic actor")
        with self._tx():
            universe = self._one(
                "SELECT * FROM universes WHERE universe_id=?", (universe_id,))
            if not universe:
                raise LedgerError("unknown universe %s" % universe_id)
            if universe["fixed_point_state"] == state.value:
                valid, why = self._fixed_point_witness_is_current(
                    universe, prerequisites=None)
                if not valid:
                    raise InvalidTransition(
                        "fixed-point terminal witness is invalid: %s" % why)
                return str(universe["fixed_point_witness"])
            if universe["fixed_point_state"] != FixedPointState.OPEN.value:
                raise InvalidTransition(
                    "fixed-point terminal state %s cannot become %s" %
                    (universe["fixed_point_state"], state.value))
            round_row = self._one(
                "SELECT * FROM fixed_point_rounds WHERE round_id=?", (round_id,))
            if (not round_row or round_row["state"] != "OPEN" or
                    round_row["analysis_id"] != universe["analysis_id"] or
                    round_row["universe_id"] != universe_id or
                    int(round_row["class_id"]) != int(universe["class_id"]) or
                    int(round_row["generation"]) != int(universe["generation"]) or
                    round_row["actor_id"] != actor_id):
                raise InvalidTransition(
                    "fixed-point result lacks its matching open durable round")
            before = json.loads(round_row["before_json"])
            after = self._fixed_point_frontier_snapshot_locked(
                universe["analysis_id"], int(universe["class_id"]))
            completeness = self.class_completeness(
                universe["analysis_id"], int(universe["class_id"]))
            prerequisite_names = ("universe", "candidate", "resolution", "runtime")
            prerequisites = {
                key: self._dimension_projection(completeness[key])
                for key in prerequisite_names
            }
            no_new = {
                "no_new_security_facts": (
                    before["security_memory_root"] ==
                    after["security_memory_root"]),
                "no_new_universe_members": (
                    before["member_set_root"] == after["member_set_root"]),
                "no_new_candidates": (
                    before["candidate_set_root"] == after["candidate_set_root"]),
            }
            if state == FixedPointState.CONVERGED:
                gaps = [key for key, value in prerequisites.items()
                        if not value["complete"]]
                if gaps:
                    raise InvalidTransition(
                        "fixed point cannot converge; incomplete prerequisite(s): %s" %
                        ", ".join(gaps))
                if not all(no_new.values()):
                    raise InvalidTransition(
                        "fixed point cannot converge; frontier changed during "
                        "the durable round")
                if after["unresolved_candidate_ids"]:
                    raise InvalidTransition(
                        "fixed point cannot converge; %d candidate obligation(s) "
                        "remain unresolved" %
                        len(after["unresolved_candidate_ids"]))
            evidence_kind = (
                "deterministic-ledger-frontier-empty" if
                state == FixedPointState.CONVERGED else "execution-bound")
            witness = {
                "schema": FIXED_POINT_WITNESS_SCHEMA,
                "analysis_id": universe["analysis_id"],
                "class_id": int(universe["class_id"]),
                "universe_id": universe_id,
                "generation": int(universe["generation"]),
                "round": int(round_row["round_number"]),
                "round_id": round_id,
                "actor_id": actor_id,
                "evidence_kind": evidence_kind,
                "before": self._witness_roots(before),
                "after": {
                    **self._witness_roots(after),
                    "unresolved_count": len(after["unresolved_candidate_ids"]),
                },
                **no_new,
                "prerequisites": prerequisites,
                "reason": (reason or ("deterministic_frontier_empty" if
                                      state == FixedPointState.CONVERGED else
                                      "execution_bound")),
                "detail": dict(detail or {}),
            }
            witness_json = canonical_json(witness)
            key = "fixed-point:%s:%s:%s" % (
                universe_id, state.value, digest_value(witness))
            event_id = self._event(
                analysis_id=universe["analysis_id"], entity_type="universe",
                entity_id=universe_id, event_type="fixed_point_finished",
                actor_kind=actor_kind, actor_id=actor_id,
                from_state=universe["fixed_point_state"], to_state=state.value,
                proof_digest=digest_value(witness), payload={"witness": witness},
                idempotency_key=key)
            now = _now()
            cur = self._db.execute(
                "UPDATE universes SET fixed_point_state=?,fixed_point_witness=?,"
                "updated_at=? WHERE universe_id=?",
                (state.value, witness_json, now, universe_id))
            if cur.rowcount != 1:
                raise LedgerError("fixed-point update was not applied")
            self._db.execute(
                "UPDATE fixed_point_rounds SET state='COMMITTED',outcome=?,"
                "witness_json=?,updated_at=? WHERE round_id=? AND state='OPEN'",
                (state.value, witness_json, now, round_id))
            self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
            return witness_json

    def _fixed_point_witness_is_current(
            self, universe: sqlite3.Row,
            prerequisites: Optional[Mapping[str, Mapping[str, Any]]]) \
            -> Tuple[bool, str]:
        try:
            witness = json.loads(universe["fixed_point_witness"])
        except (TypeError, ValueError):
            return False, "witness is missing or malformed"
        expected_keys = {
            "schema", "analysis_id", "class_id", "universe_id", "generation",
            "round", "round_id", "actor_id", "evidence_kind", "before", "after",
            "no_new_security_facts", "no_new_universe_members",
            "no_new_candidates", "prerequisites", "reason", "detail",
        }
        if not isinstance(witness, Mapping) or set(witness) != expected_keys:
            return False, "witness fields are incomplete or unknown"
        if (witness.get("schema") != FIXED_POINT_WITNESS_SCHEMA or
                witness.get("analysis_id") != universe["analysis_id"] or
                witness.get("class_id") != int(universe["class_id"]) or
                witness.get("universe_id") != universe["universe_id"] or
                witness.get("generation") != int(universe["generation"]) or
                not witness.get("actor_id")):
            return False, "witness identity does not match its universe"
        expected_kind = (
            "deterministic-ledger-frontier-empty" if
            universe["fixed_point_state"] == FixedPointState.CONVERGED.value else
            "execution-bound" if universe["fixed_point_state"] ==
            FixedPointState.BOUND_EXHAUSTED.value else "")
        if witness.get("evidence_kind") != expected_kind:
            return False, "witness evidence kind does not match its state"
        round_row = self._one(
            "SELECT * FROM fixed_point_rounds WHERE round_id=?",
            (witness.get("round_id"),))
        if (not round_row or round_row["state"] != "COMMITTED" or
                round_row["outcome"] != universe["fixed_point_state"] or
                round_row["universe_id"] != universe["universe_id"] or
                round_row["actor_id"] != witness.get("actor_id") or
                int(round_row["round_number"]) != witness.get("round") or
                round_row["witness_json"] != universe["fixed_point_witness"]):
            return False, "witness is not backed by its committed durable round"
        try:
            before = json.loads(round_row["before_json"])
        except (TypeError, ValueError):
            return False, "durable round snapshot is malformed"
        if (not isinstance(witness.get("before"), Mapping) or
                set(witness["before"]) != _FRONTIER_ROOT_KEYS or
                dict(witness["before"]) != self._witness_roots(before)):
            return False, "witness before-roots differ from its durable round"
        current = self._fixed_point_frontier_snapshot_locked(
            universe["analysis_id"], int(universe["class_id"]))
        after = witness.get("after")
        if (not isinstance(after, Mapping) or
                set(after) != (_FRONTIER_ROOT_KEYS | {"unresolved_count"}) or
                {key: after.get(key) for key in _FRONTIER_ROOT_KEYS} !=
                self._witness_roots(current) or
                after.get("unresolved_count") !=
                len(current["unresolved_candidate_ids"])):
            return False, "witness after-roots are stale"
        if universe["fixed_point_state"] == FixedPointState.CONVERGED.value:
            no_new = {
                "no_new_security_facts": "security_memory_root",
                "no_new_universe_members": "member_set_root",
                "no_new_candidates": "candidate_set_root",
            }
            for flag, root in no_new.items():
                if (witness.get(flag) is not True or
                        witness["before"].get(root) != after.get(root)):
                    return False, "convergence witness has a false no-new claim"
            if current["unresolved_candidate_ids"]:
                return False, "convergence witness has unresolved candidates"
            if prerequisites is not None:
                expected = {
                    key: self._dimension_projection(value)
                    for key, value in prerequisites.items()
                }
                if witness.get("prerequisites") != expected:
                    return False, "convergence prerequisites are stale"
                if not all(value["complete"] for value in expected.values()):
                    return False, "convergence prerequisites are incomplete"
        return True, ""

    def supersede_universe(self, old_universe_id: str, new_universe_id: str,
                           *, reason: str) -> None:
        raise LedgerError(
            "non-atomic universe supersession is disabled; pass supersedes= and "
            "supersession_reason= to declare_universe")

    def _dynamic_runtime_obligation_candidate_ids(
            self, analysis_id: str, class_id: int) -> Tuple[str, ...]:
        """Return monotonic candidate-level runtime escalations.

        Current state is insufficient: resumable work can move from
        NEEDS_RUNTIME back through PLANNED/LEASED.  Applied transition history
        and any persisted experiment keep that obligation visible.
        """
        rows = self._db.execute(
            "SELECT DISTINCT c.candidate_id FROM candidates c WHERE "
            "c.analysis_id=? AND c.class_id=? AND ("
            "EXISTS (SELECT 1 FROM events e WHERE e.entity_type='candidate' "
            "AND e.entity_id=c.candidate_id AND e.applied=1 "
            "AND (e.to_state IN (?,?,?) OR e.actor_kind='executor')) OR "
            "c.resolution_basis='runtime' OR "
            "EXISTS (SELECT 1 FROM runtime_experiments r WHERE "
            "r.candidate_id=c.candidate_id)) ORDER BY c.candidate_id",
            (analysis_id, class_id,
             CandidateState.NEEDS_RUNTIME.value,
             CandidateState.RUNTIME_PENDING.value,
             CandidateState.RUNTIME_INCONCLUSIVE.value)).fetchall()
        return tuple(str(item["candidate_id"]) for item in rows)

    def _runtime_obligation_candidate_ids(
            self, analysis_id: str, class_id: int) -> Tuple[str, ...]:
        """Return class-declared plus dynamically escalated obligations."""
        spec = CLASS_SPECS[class_id]
        if spec.runtime_strategy in {
                RuntimeStrategy.REQUIRED_CRUCIBLE,
                RuntimeStrategy.SCHEDULED_CRUCIBLE,
                RuntimeStrategy.EXTERNAL_EVALUATION,
                RuntimeStrategy.EXTERNAL_ENVIRONMENT}:
            rows = self._db.execute(
                "SELECT candidate_id FROM candidates WHERE analysis_id=? "
                "AND class_id=? ORDER BY candidate_id",
                (analysis_id, class_id)).fetchall()
            return tuple(str(item["candidate_id"]) for item in rows)
        return self._dynamic_runtime_obligation_candidate_ids(
            analysis_id, class_id)

    # --------------------------------------------------------------- candidates
    def declare_candidate(self, analysis_id: str, universe_id: str,
                          member_id: str, class_id: int, *, generator: str,
                          generator_version: str, candidate_key: str,
                          evidence_digest: str) -> str:
        identity = {
            "analysis": analysis_id, "universe": universe_id,
            "member": member_id, "class": class_id, "generator": generator,
            "generator_version": generator_version, "candidate": candidate_key,
            "evidence": evidence_digest,
        }
        candidate_id = digest_value(identity)
        now = _now()
        with self._tx():
            u = self._one("SELECT analysis_id,class_id,candidate_generation_state "
                          "FROM universes WHERE universe_id=?",
                          (universe_id,))
            m = self._one("SELECT universe_id FROM universe_members WHERE member_id=?",
                          (member_id,))
            if not u or not m or u["analysis_id"] != analysis_id or u["class_id"] != class_id or m["universe_id"] != universe_id:
                raise LedgerError("candidate identity does not match its analysis/universe/member")
            existing = self._one(
                "SELECT * FROM candidates WHERE candidate_id=?", (candidate_id,))
            if existing:
                expected = {
                    "analysis_id": analysis_id, "universe_id": universe_id,
                    "member_id": member_id, "class_id": class_id,
                    "generator": generator,
                    "generator_version": generator_version,
                    "candidate_key": candidate_key,
                    "evidence_digest": evidence_digest,
                }
                if any(existing[key] != value for key, value in expected.items()):
                    raise LedgerError("candidate identity collision")
                return candidate_id
            if u["candidate_generation_state"] not in {
                    CandidateGenerationState.PLANNED.value,
                    CandidateGenerationState.GENERATING.value}:
                raise InvalidTransition(
                    "candidate generation is terminal; a new candidate requires "
                    "a superseding universe")
            self._db.execute(
                "INSERT INTO candidates(candidate_id,analysis_id,universe_id,"
                "member_id,class_id,generator,generator_version,candidate_key,"
                "evidence_digest,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (candidate_id, analysis_id, universe_id, member_id, class_id,
                 generator, generator_version, candidate_key, evidence_digest,
                 now, now))
            count = self._one("SELECT COUNT(*) AS n FROM candidates WHERE member_id=?",
                              (member_id,))["n"]
            expected = self._one("SELECT expected_candidates FROM universe_members WHERE member_id=?",
                                 (member_id,))["expected_candidates"]
            if count >= expected:
                self._db.execute(
                    "UPDATE universe_members SET materialization_state='MATERIALIZED',"
                    "updated_at=? WHERE member_id=?", (now, member_id))
        return candidate_id

    def candidate(self, candidate_id: str) -> Dict[str, Any]:
        with self._lock:
            row = self._one("SELECT * FROM candidates WHERE candidate_id=?", (candidate_id,))
            if not row:
                raise LedgerError("unknown candidate %s" % candidate_id)
            return dict(row)

    def candidate_context(self, candidate_id: str) -> Dict[str, Any]:
        """Return the immutable candidate/member/universe evidence binding."""
        with self._lock:
            row = self._one(
                "SELECT c.*,u.generation AS universe_generation,"
                "u.definition_digest AS universe_definition_digest,"
                "m.member_key,m.payload_json AS member_payload_json,"
                "m.evidence_digest AS member_evidence_digest "
                "FROM candidates c JOIN universes u ON u.universe_id=c.universe_id "
                "JOIN universe_members m ON m.member_id=c.member_id "
                "WHERE c.candidate_id=?", (candidate_id,))
            if not row:
                raise LedgerError("unknown candidate %s" % candidate_id)
            out = dict(row)
            out["member_payload"] = json.loads(
                out.pop("member_payload_json"))
            return out

    def _candidate_effectively_resolved(self, row: sqlite3.Row) -> bool:
        """Only an independently substantive verdict resolves an obligation.

        ``RESOLVED_DUPLICATE`` is retained solely so historical ledgers remain
        readable.  It is never effective resolution: presentation grouping
        cannot erase a distinct content-addressed candidate.
        """
        return row["state"] in SUBSTANTIVE_RESOLUTION_STATES

    def transition_candidate(
            self, candidate_id: str, to_state: CandidateState, *,
            actor_kind: str, actor_id: str = "", proof: Any = None,
            resolution_basis: str = "", merged_into: str = "",
            payload: Any = None, idempotency_key: str,
            expected_lease_owner: str = "",
            expected_attempt_count: Optional[int] = None) -> Dict[str, Any]:
        to_state = CandidateState(_enum_value(to_state)).value
        actor_kind = _actor_kind(actor_kind)
        proof_digest = digest_value(proof) if proof is not None else ""
        with self._tx():
            row = self._one("SELECT * FROM candidates WHERE candidate_id=?", (candidate_id,))
            if not row:
                raise LedgerError("unknown candidate %s" % candidate_id)
            existing = self._one("SELECT to_state FROM events WHERE idempotency_key=?",
                                 (idempotency_key,))
            if existing:
                if existing["to_state"] != to_state or row["state"] != to_state:
                    raise LedgerError("idempotency key reused for a different transition")
                return dict(row)
            if row["state"] == CandidateState.LEASED.value:
                if (not expected_lease_owner or
                        expected_attempt_count is None):
                    raise InvalidTransition(
                        "leased transition requires owner and attempt fencing")
                if (row["lease_owner"] != expected_lease_owner or
                        int(row["attempt_count"]) !=
                        int(expected_attempt_count)):
                    raise InvalidTransition(
                        "lease fencing token no longer owns this candidate")
                if (not row["lease_expires_at"] or
                        row["lease_expires_at"] <= _now()):
                    raise InvalidTransition(
                        "candidate lease expired before transition")
            elif expected_lease_owner or expected_attempt_count is not None:
                raise InvalidTransition(
                    "lease fencing may accompany only a LEASED transition")
            allowed = _ALLOWED_TRANSITIONS.get(row["state"], set())
            if to_state not in allowed:
                raise InvalidTransition("%s -> %s is not allowed" %
                                        (row["state"], to_state))
            if to_state == CandidateState.RESOLVED_DUPLICATE.value:
                raise InvalidTransition(
                    "candidate-state duplicate resolution is disabled; "
                    "deduplication is presentation-only")
            if to_state in RESOLUTION_STATES:
                if actor_kind == ActorKind.MODEL.value:
                    raise InvalidTransition("model output cannot resolve a candidate")
                if actor_kind == ActorKind.WORKER.value:
                    raise InvalidTransition(
                        "a worker must attribute resolution to deterministic, "
                        "runtime, or human validation")
                if not proof_digest or not resolution_basis:
                    raise InvalidTransition("security resolution requires proof and a resolution basis")
                resolution_basis = _resolution_basis(resolution_basis)
                if (actor_kind == ActorKind.SYSTEM.value and
                        to_state != CandidateState.RESOLVED_DUPLICATE.value):
                    raise InvalidTransition(
                        "the system actor may resolve only deterministic duplicate aliases")
                if (actor_kind == ActorKind.EXECUTOR.value and
                        resolution_basis != ResolutionBasis.RUNTIME.value):
                    raise InvalidTransition(
                        "executor resolution requires the runtime basis")
                if actor_kind == ActorKind.EXECUTOR.value:
                    if row["state"] != CandidateState.RUNTIME_PENDING.value:
                        raise InvalidTransition(
                            "executor resolution requires a RUNTIME_PENDING "
                            "candidate")
                    if to_state != CandidateState.RESOLVED_VULNERABLE.value:
                        raise InvalidTransition(
                            "executor runtime evidence may resolve only a "
                            "reproduced vulnerability")
                    if (not isinstance(proof, Mapping) or
                            proof.get("schema") !=
                            RUNTIME_RESOLUTION_PROOF_SCHEMA or
                            proof.get("candidate_id") != candidate_id or
                            proof.get("analysis_id") != row["analysis_id"] or
                            not isinstance(proof.get("experiment"), Mapping)):
                        raise InvalidTransition(
                            "executor resolution requires a canonical "
                            "candidate-bound runtime proof")
                    embedded = dict(proof["experiment"])
                    experiment_id = str(embedded.get("experiment_id", ""))
                    experiment = self._one(
                        "SELECT * FROM runtime_experiments WHERE "
                        "experiment_id=? AND candidate_id=?",
                        (experiment_id, candidate_id))
                    if (not experiment or
                            experiment["outcome"] != "proven_vulnerable" or
                            not self._runtime_row_is_admissible(experiment)):
                        raise InvalidTransition(
                            "executor resolution is not linked to a real "
                            "admissible proven-vulnerable experiment")
                    persisted = {
                        key: value for key, value in dict(experiment).items()
                        if key not in {"created_at", "updated_at"}}
                    if embedded != persisted:
                        raise InvalidTransition(
                            "executor resolution proof does not exactly commit "
                            "the admitted runtime experiment")
                if (actor_kind == ActorKind.HUMAN.value and
                        resolution_basis != ResolutionBasis.HUMAN.value):
                    raise InvalidTransition("human resolution requires the human basis")
            elif resolution_basis or merged_into:
                raise InvalidTransition(
                    "non-resolution transitions cannot carry resolution metadata")
            if merged_into:
                raise InvalidTransition(
                    "candidate transitions may not carry presentation aliases")
            event_id = self._event(
                analysis_id=row["analysis_id"], entity_type="candidate",
                entity_id=candidate_id, event_type="transition",
                actor_kind=actor_kind, actor_id=actor_id,
                from_state=row["state"], to_state=to_state,
                proof_digest=proof_digest, payload=payload,
                idempotency_key=idempotency_key)
            self._db.execute(
                "UPDATE candidates SET state=?,resolution_basis=?,proof_digest=?,"
                "merged_into=?,lease_owner='',lease_expires_at='',updated_at=? "
                "WHERE candidate_id=?",
                (to_state, resolution_basis, proof_digest, merged_into,
                 _now(), candidate_id))
            self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
            return dict(self._one("SELECT * FROM candidates WHERE candidate_id=?",
                                  (candidate_id,)))

    def lease_next(self, analysis_id: str, owner: str, *,
                   lease_seconds: int = 300,
                   class_ids: Optional[Iterable[int]] = None) -> Optional[Dict[str, Any]]:
        if not owner or lease_seconds <= 0:
            raise LedgerError("lease owner and positive duration are required")
        ids = tuple(sorted(set(class_ids or ())))
        with self._tx():
            sql = "SELECT * FROM candidates WHERE analysis_id=? AND state='PLANNED'"
            args: List[Any] = [analysis_id]
            if ids:
                sql += " AND class_id IN (%s)" % ",".join("?" for _ in ids)
                args.extend(ids)
            sql += " ORDER BY class_id,created_at,candidate_id LIMIT 1"
            row = self._one(sql, args)
            if not row:
                return None
            expires = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat(timespec="microseconds")
            key = "lease:%s:%s:%s" % (row["candidate_id"], owner, uuid.uuid4().hex)
            event_id = self._event(
                analysis_id=analysis_id, entity_type="candidate",
                entity_id=row["candidate_id"], event_type="lease",
                actor_kind="worker", actor_id=owner,
                from_state=CandidateState.PLANNED.value,
                to_state=CandidateState.LEASED.value,
                payload={"expires_at": expires}, idempotency_key=key)
            self._db.execute(
                "UPDATE candidates SET state='LEASED',lease_owner=?,lease_expires_at=?,"
                "attempt_count=attempt_count+1,updated_at=? WHERE candidate_id=?",
                (owner, expires, _now(), row["candidate_id"]))
            self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
            return dict(self._one("SELECT * FROM candidates WHERE candidate_id=?",
                                  (row["candidate_id"],)))

    def lease_candidate(self, candidate_id: str, owner: str, *,
                        lease_seconds: int = 300,
                        idempotency_key: Optional[str] = None) -> Dict[str, Any]:
        """Lease one known candidate, used by deterministic aggregation work."""
        if not owner or lease_seconds <= 0:
            raise LedgerError("lease owner and positive duration are required")
        with self._tx():
            row = self._one("SELECT * FROM candidates WHERE candidate_id=?", (candidate_id,))
            if not row:
                raise LedgerError("unknown candidate %s" % candidate_id)
            if row["state"] == CandidateState.LEASED.value and row["lease_owner"] == owner:
                return dict(row)
            if row["state"] != CandidateState.PLANNED.value:
                raise InvalidTransition("only a planned candidate can be leased")
            expires = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat(timespec="microseconds")
            key = idempotency_key or "lease:%s:%s:%s" % (
                candidate_id, owner, uuid.uuid4().hex)
            event_id = self._event(
                analysis_id=row["analysis_id"], entity_type="candidate",
                entity_id=candidate_id, event_type="lease",
                actor_kind="worker", actor_id=owner,
                from_state=CandidateState.PLANNED.value,
                to_state=CandidateState.LEASED.value,
                payload={"expires_at": expires}, idempotency_key=key)
            self._db.execute(
                "UPDATE candidates SET state='LEASED',lease_owner=?,lease_expires_at=?,"
                "attempt_count=attempt_count+1,updated_at=? WHERE candidate_id=?",
                (owner, expires, _now(), candidate_id))
            self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
            return dict(self._one("SELECT * FROM candidates WHERE candidate_id=?",
                                  (candidate_id,)))

    def reclaim_expired_lease_ids(
            self, analysis_id: str, *, owner: Optional[str] = None,
            owner_family: Optional[str] = None,
            ) -> Tuple[str, ...]:
        """Reclaim expired leases and return their exact candidate identities.

        Exact-owner recovery remains available for legacy stable lease names.
        Family recovery matches both that exact legacy name and the canonical
        ``family:<per-process-token>`` form.  The two scopes are mutually
        exclusive so a caller cannot accidentally broaden an exact recovery.
        The legacy count API below retains all-owner behavior.
        """
        if owner is not None and owner_family is not None:
            raise LedgerError(
                "lease recovery owner and owner_family are mutually exclusive")
        now = _now()
        reclaimed: List[str] = []
        with self._tx():
            sql = (
                "SELECT * FROM candidates WHERE analysis_id=? AND state='LEASED' "
                "AND lease_expires_at<>'' AND lease_expires_at<?")
            args: List[Any] = [analysis_id, now]
            if owner is not None:
                if not owner:
                    raise LedgerError("lease recovery owner cannot be empty")
                sql += " AND lease_owner=?"
                args.append(owner)
            elif owner_family is not None:
                if not owner_family:
                    raise LedgerError(
                        "lease recovery owner_family cannot be empty")
                family_prefix = owner_family + ":"
                sql += (
                    " AND (lease_owner=? OR substr(lease_owner,1,?)=?)")
                args.extend((owner_family, len(family_prefix), family_prefix))
            sql += " ORDER BY class_id,created_at,candidate_id"
            rows = self._db.execute(sql, args).fetchall()
            for row in rows:
                key = "expired:%s:%s" % (row["candidate_id"], row["lease_expires_at"])
                event_id = self._event(
                    analysis_id=analysis_id, entity_type="candidate",
                    entity_id=row["candidate_id"], event_type="lease_expired",
                    actor_kind="system", from_state=CandidateState.LEASED.value,
                    to_state=CandidateState.PLANNED.value,
                    payload={"owner": row["lease_owner"]}, idempotency_key=key)
                self._db.execute(
                    "UPDATE candidates SET state='PLANNED',lease_owner='',"
                    "lease_expires_at='',updated_at=? WHERE candidate_id=?",
                    (now, row["candidate_id"]))
                self._db.execute("UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
                reclaimed.append(str(row["candidate_id"]))
        return tuple(reclaimed)

    def reclaim_expired_leases(self, analysis_id: str) -> int:
        return len(self.reclaim_expired_lease_ids(analysis_id))

    def requeue(self, candidate_id: str, *, reason: str,
                idempotency_key: str) -> Dict[str, Any]:
        return self.transition_candidate(
            candidate_id, CandidateState.PLANNED, actor_kind="system",
            payload={"reason": reason}, idempotency_key=idempotency_key)

    # --------------------------------------------------------- evidence packets
    def record_evidence_packet(
            self, *, analysis_id: str, candidate_id: str, class_id: int,
            primitive: str, expansion_index: int, packet: Dict[str, Any],
            parent_packet_id: str = "", source_bytes: int = 0,
            estimated_input_tokens: int = 0) -> str:
        """Persist exactly what a bounded worker may see before model dispatch.

        Packets are immutable and content addressed.  Identity fields are
        repeated inside the packet so an exported packet is self-describing;
        this method verifies them against the authoritative analysis/candidate
        rows instead of trusting the caller's JSON.
        """
        if (not isinstance(packet, dict) or not primitive or
                expansion_index < 0 or source_bytes < 0 or
                estimated_input_tokens < 0):
            raise LedgerError("invalid evidence packet metadata")
        with self._tx():
            candidate = self._one(
                "SELECT c.*,a.artifact_id FROM candidates c JOIN analyses a "
                "ON a.analysis_id=c.analysis_id WHERE c.candidate_id=?",
                (candidate_id,))
            if (not candidate or candidate["analysis_id"] != analysis_id or
                    candidate["class_id"] != class_id):
                raise LedgerError(
                    "evidence packet does not match its candidate/analysis/class")
            expected_packet_identity = {
                "analysis_id": analysis_id,
                "artifact_id": candidate["artifact_id"],
                "candidate_id": candidate_id,
                "class_id": class_id,
                "primitive": primitive,
            }
            wrong = [key for key, value in expected_packet_identity.items()
                     if packet.get(key) != value]
            if wrong:
                raise LedgerError(
                    "evidence packet identity mismatch: %s" % wrong)
            if not packet.get("schema") or not isinstance(
                    packet.get("locations"), list):
                raise LedgerError(
                    "evidence packet requires a schema and explicit locations")
            if expansion_index == 0 and parent_packet_id:
                raise LedgerError("initial evidence packet cannot have a parent")
            if expansion_index > 0:
                parent = self._one(
                    "SELECT candidate_id,expansion_index FROM evidence_packets "
                    "WHERE packet_id=?", (parent_packet_id,))
                if (not parent or parent["candidate_id"] != candidate_id or
                        parent["expansion_index"] >= expansion_index):
                    raise LedgerError(
                        "expanded evidence packet requires an earlier packet "
                        "for the same candidate")
            packet_digest = digest_value(packet)
            packet_id = digest_value({
                "analysis": analysis_id, "candidate": candidate_id,
                "expansion": expansion_index, "packet": packet_digest})
            self._db.execute(
                "INSERT OR IGNORE INTO evidence_packets VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (packet_id, analysis_id, candidate_id, class_id, primitive,
                 expansion_index, parent_packet_id or None, packet_digest,
                 canonical_json(packet), source_bytes, estimated_input_tokens,
                 _now()))
            row = self._one(
                "SELECT * FROM evidence_packets WHERE candidate_id=? AND "
                "expansion_index=?", (candidate_id, expansion_index))
            if (not row or row["packet_id"] != packet_id or
                    row["packet_json"] != canonical_json(packet)):
                raise LedgerError(
                    "evidence expansion index reused for different content")
            return packet_id

    def evidence_packet(self, packet_id: str) -> Dict[str, Any]:
        with self._lock:
            row = self._one(
                "SELECT * FROM evidence_packets WHERE packet_id=?", (packet_id,))
            if not row:
                raise LedgerError("unknown evidence packet %s" % packet_id)
            out = dict(row)
            out["packet"] = json.loads(out.pop("packet_json"))
            return out

    # -------------------------------------------------------- model and runtime
    def _validate_model_target(self, analysis_id: str, class_id: int,
                               candidate_id: str) -> None:
        if class_id not in CLASS_SPECS:
            raise LedgerError("unknown model-call class id %r" % class_id)
        if not self._one("SELECT 1 FROM analyses WHERE analysis_id=?", (analysis_id,)):
            raise LedgerError("unknown analysis %s" % analysis_id)
        if candidate_id:
            row = self._one(
                "SELECT analysis_id,class_id FROM candidates WHERE candidate_id=?",
                (candidate_id,))
            if (not row or row["analysis_id"] != analysis_id or
                    row["class_id"] != class_id):
                raise LedgerError(
                    "model call candidate does not match its analysis and class")

    def plan_model_call(self, *, call_id: str, analysis_id: str,
                        class_id: int, candidate_id: str = "",
                        primitive: str = "", attempt_number: int = 0,
                        evidence_packet_id: str = "",
                        model_tier: str, provider: str, model: str,
                        model_version: str, prompt_digest: str,
                        escalated: bool = False) -> None:
        if class_id not in CLASS_SPECS:
            raise LedgerError("unknown model-call class id %r" % class_id)
        primitive = primitive or "+".join(CLASS_SPECS[class_id].primitives)
        required = (call_id, primitive, model_tier, provider, model,
                    model_version, prompt_digest)
        if not all(required):
            raise LedgerError("planned model call requires exact provider/model/prompt identity")
        if attempt_number < 0:
            raise LedgerError("model attempt number cannot be negative")
        now = _now()
        with self._tx():
            self._validate_model_target(analysis_id, class_id, candidate_id)
            existing = self._one("SELECT * FROM model_calls WHERE call_id=?", (call_id,))
            if existing:
                expected_attempt = attempt_number or existing["attempt_number"]
                expected = (analysis_id, candidate_id, class_id, primitive,
                            expected_attempt, evidence_packet_id or None,
                            model_tier, provider, model, model_version,
                            prompt_digest)
                actual = tuple(existing[key] for key in (
                    "analysis_id", "candidate_id", "class_id", "primitive",
                    "attempt_number", "evidence_packet_id", "model_tier",
                    "provider", "model", "model_version", "prompt_digest"))
                if actual != expected:
                    raise LedgerError("model call id reused for different inputs")
                return
            if candidate_id and attempt_number == 0:
                attempt_number = 1 + self._one(
                    "SELECT COALESCE(MAX(attempt_number),0) AS n FROM model_calls "
                    "WHERE candidate_id=?", (candidate_id,))["n"]
            elif attempt_number == 0:
                attempt_number = 1
            if evidence_packet_id:
                packet = self._one(
                    "SELECT analysis_id,candidate_id,class_id,primitive FROM "
                    "evidence_packets WHERE packet_id=?", (evidence_packet_id,))
                if (not packet or packet["analysis_id"] != analysis_id or
                        packet["candidate_id"] != candidate_id or
                        packet["class_id"] != class_id or
                        packet["primitive"] != primitive):
                    raise LedgerError(
                        "model call evidence packet does not match its target")
            self._db.execute(
                "INSERT INTO model_calls(call_id,analysis_id,candidate_id,class_id,"
                "primitive,attempt_number,evidence_packet_id,model_tier,provider,"
                "model,model_version,prompt_digest,status,escalated,created_at,"
                "updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (call_id, analysis_id, candidate_id, class_id, primitive,
                 attempt_number, evidence_packet_id or None, model_tier,
                 provider, model, model_version, prompt_digest, "planned",
                 int(escalated), now, now))

    def complete_model_call(self, call_id: str, *, status: str,
                            response_digest: str = "", tokens_in: int = 0,
                            cached_input_tokens: int = 0,
                            tokens_out: int = 0, reasoning_tokens: int = 0,
                            cost_usd: float = 0.0,
                            latency_sec: float = 0.0,
                            deterministic_validation: str = "") -> None:
        if status not in MODEL_TERMINAL_STATES:
            raise LedgerError("unknown/non-terminal model attempt status %r" % status)
        if min(tokens_in, cached_input_tokens, tokens_out,
               reasoning_tokens) < 0 or min(cost_usd, latency_sec) < 0:
            raise LedgerError("model usage cannot be negative")
        if cached_input_tokens > tokens_in:
            raise LedgerError("cached input tokens cannot exceed input tokens")
        if status == "accepted" and not response_digest:
            raise LedgerError("accepted model response requires a response digest")
        with self._tx():
            row = self._one("SELECT * FROM model_calls WHERE call_id=?", (call_id,))
            if not row:
                raise LedgerError("model call was not planned before dispatch")
            if row["status"] in MODEL_TERMINAL_STATES:
                expected = (status, response_digest, tokens_in,
                            cached_input_tokens, tokens_out, reasoning_tokens,
                            float(cost_usd), float(latency_sec),
                            deterministic_validation)
                actual = tuple(row[key] for key in (
                    "status", "response_digest", "tokens_in",
                    "cached_input_tokens", "tokens_out", "reasoning_tokens",
                    "cost_usd", "latency_sec", "deterministic_validation"))
                if actual != expected:
                    raise InvalidTransition("model attempt terminal result cannot be rewritten")
                return
            if row["status"] not in {"planned", "submitted"}:
                raise InvalidTransition("invalid model attempt state %r" % row["status"])
            self._db.execute(
                "UPDATE model_calls SET response_digest=?,status=?,tokens_in=?,"
                "cached_input_tokens=?,tokens_out=?,reasoning_tokens=?,cost_usd=?,"
                "latency_sec=?,deterministic_validation=?,"
                "updated_at=? WHERE call_id=?",
                (response_digest, status, tokens_in, cached_input_tokens,
                 tokens_out, reasoning_tokens, cost_usd, latency_sec,
                 deterministic_validation, _now(), call_id))

    def submit_model_call(
            self, call_id: str, *, expected_lease_owner: str,
            expected_attempt_count: int) -> bool:
        """Atomically claim one planned attempt immediately before provider I/O.

        ``submitted`` already belongs to the canonical model-attempt state
        machine.  A replacement worker receiving ``False`` must not replay the
        delivery: without a durable receipt the outcome and spend are
        ambiguous and must first be closed visibly as a failed attempt.
        """
        if not expected_lease_owner or expected_attempt_count <= 0:
            raise LedgerError(
                "model submission requires candidate lease fencing")
        with self._tx():
            row = self._one(
                "SELECT * FROM model_calls WHERE call_id=?", (call_id,))
            if not row:
                raise LedgerError("model call was not planned before submission")
            candidate = self._one(
                "SELECT state,lease_owner,attempt_count FROM candidates "
                "WHERE candidate_id=?", (row["candidate_id"],))
            if (not candidate or
                    candidate["state"] != CandidateState.LEASED.value or
                    candidate["lease_owner"] != expected_lease_owner or
                    int(candidate["attempt_count"]) !=
                    int(expected_attempt_count)):
                raise InvalidTransition(
                    "stale model worker cannot submit provider work")
            if row["status"] == "submitted":
                return False
            if row["status"] != "planned":
                raise InvalidTransition(
                    "only a planned model attempt can be submitted")
            changed = self._db.execute(
                "UPDATE model_calls SET status='submitted',updated_at=? "
                "WHERE call_id=? AND status='planned'", (_now(), call_id))
            return changed.rowcount == 1

    def record_model_call(self, *, call_id: str, analysis_id: str,
                          class_id: int, candidate_id: str = "",
                          primitive: str = "", attempt_number: int = 0,
                          evidence_packet_id: str = "",
                          model_tier: str, provider: str, model: str,
                          model_version: str, prompt_digest: str,
                          response_digest: str = "", status: str,
                          tokens_in: int = 0, cached_input_tokens: int = 0,
                          tokens_out: int = 0, reasoning_tokens: int = 0,
                          cost_usd: float = 0.0, latency_sec: float = 0.0,
                          escalated: bool = False,
                          deterministic_validation: str = "") -> None:
        """Compatibility wrapper; dispatchers should call plan before I/O."""
        self.plan_model_call(
            call_id=call_id, analysis_id=analysis_id, class_id=class_id,
            candidate_id=candidate_id, primitive=primitive,
            attempt_number=attempt_number,
            evidence_packet_id=evidence_packet_id, model_tier=model_tier,
            provider=provider, model=model, model_version=model_version,
            prompt_digest=prompt_digest, escalated=escalated)
        if status not in {"planned", "submitted"}:
            self.complete_model_call(
                call_id, status=status, response_digest=response_digest,
                tokens_in=tokens_in, cached_input_tokens=cached_input_tokens,
                tokens_out=tokens_out, reasoning_tokens=reasoning_tokens,
                cost_usd=cost_usd,
                latency_sec=latency_sec,
                deterministic_validation=deterministic_validation)

    @staticmethod
    def _strict_dataclass_payload(
            payload: Any, dataclass_type: Any, label: str) -> Dict[str, Any]:
        """Return an exact dataclass payload without silently dropping fields."""
        if type(payload) is not dict:
            raise LedgerError("runtime admission %s must be an object" % label)
        expected = set(dataclass_type.__dataclass_fields__)
        actual = set(payload)
        if actual != expected:
            raise LedgerError(
                "runtime admission %s fields differ: missing=%s unknown=%s" % (
                    label, sorted(expected - actual), sorted(actual - expected)))
        return dict(payload)

    @classmethod
    def _runtime_protocol_objects(
            cls, proof: Mapping[str, Any]) -> Tuple[Any, Any]:
        """Reconstruct the exact canonical protocol objects in an admission."""
        from .protocol import (
            ExecutionRequest, ExecutionResponse, HarnessPackage, NetworkPolicy,
            ResourceLimits, ResourceUse, Schedule,
        )

        request_values = cls._strict_dataclass_payload(
            proof.get("request"), ExecutionRequest, "request")
        harness = request_values.get("harness")
        if harness is not None:
            request_values["harness"] = HarnessPackage(**
                cls._strict_dataclass_payload(
                    harness, HarnessPackage, "request.harness"))
        schedule = request_values.get("schedule")
        if schedule is not None:
            request_values["schedule"] = Schedule(**
                cls._strict_dataclass_payload(
                    schedule, Schedule, "request.schedule"))
        request_values["limits"] = ResourceLimits(**
            cls._strict_dataclass_payload(
                request_values.get("limits"), ResourceLimits,
                "request.limits"))
        request_values["network"] = NetworkPolicy(**
            cls._strict_dataclass_payload(
                request_values.get("network"), NetworkPolicy,
                "request.network"))
        try:
            request = ExecutionRequest(**request_values)
        except (TypeError, ValueError) as exc:
            raise LedgerError(
                "runtime admission request cannot be reconstructed: %s" % exc
            ) from exc

        response_values = cls._strict_dataclass_payload(
            proof.get("response"), ExecutionResponse, "response")
        response_values["resource_use"] = ResourceUse(**
            cls._strict_dataclass_payload(
                response_values.get("resource_use"), ResourceUse,
                "response.resource_use"))
        try:
            response = ExecutionResponse(**response_values)
        except (TypeError, ValueError) as exc:
            raise LedgerError(
                "runtime admission response cannot be reconstructed: %s" % exc
            ) from exc
        # Exact round trips prevent defaults or coercions from changing the
        # bytes whose digests and identity bindings are being admitted.
        if request.dict() != proof.get("request"):
            raise LedgerError("runtime admission request did not round-trip exactly")
        if response.dict() != proof.get("response"):
            raise LedgerError("runtime admission response did not round-trip exactly")
        return request, response

    def _validated_runtime_admission_detail(
            self, row: Mapping[str, Any], proof: Any, *,
            state: str, outcome: str, response_digest: str,
            baseline_status: str, probe_status: str, control_status: str,
            identity_verified: bool, captures_verified: bool) -> str:
        """Validate and canonicalize the proof that makes one row admissible.

        The caller's booleans are only a projection.  Authority comes from the
        complete request and response committed here and revalidated against
        the canonical protocol, analysis artifact, candidate and planned row.
        """
        from .protocol import ProtocolError

        if not isinstance(proof, Mapping):
            raise LedgerError(
                "admissible runtime evidence requires an admission proof")
        admission = dict(proof)
        expected_keys = {"schema", "archive_path", "request", "response"}
        if set(admission) != expected_keys:
            raise LedgerError(
                "runtime admission proof fields differ from the canonical schema")
        if admission.get("schema") != RUNTIME_ADMISSION_SCHEMA:
            raise LedgerError("unknown runtime admission proof schema")
        if (not isinstance(admission.get("archive_path"), str) or
                not admission["archive_path"]):
            raise LedgerError(
                "runtime admission must retain its durable archive path")
        request, response = self._runtime_protocol_objects(admission)
        try:
            request.validate_security()
            response.validate_security(request)
        except (ProtocolError, TypeError, ValueError) as exc:
            raise LedgerError(
                "runtime admission failed canonical protocol validation: %s" %
                exc) from exc

        candidate = self._one(
            "SELECT c.analysis_id,c.class_id,a.artifact_id,a.artifact_json "
            "FROM candidates c JOIN analyses a ON a.analysis_id=c.analysis_id "
            "WHERE c.candidate_id=?", (row["candidate_id"],))
        if not candidate:
            raise LedgerError("runtime admission candidate no longer exists")
        try:
            artifact = json.loads(candidate["artifact_json"])
            manifest_digest = str(artifact["manifest_digest"])
        except (KeyError, TypeError, ValueError) as exc:
            raise LedgerError(
                "runtime admission analysis artifact is malformed") from exc

        planned_identity = {
            "experiment_id": row["experiment_id"],
            "analysis_id": row["analysis_id"],
            "candidate_id": row["candidate_id"],
            "attempt_id": row["attempt_id"],
            "artifact_id": row["artifact_id"],
            "harness_digest": row["harness_digest"],
            "execution_digest": row["execution_digest"],
        }
        wrong = [name for name, value in planned_identity.items()
                 if getattr(request, name) != value]
        if wrong:
            raise LedgerError(
                "runtime admission request differs from planned identity: %s" %
                wrong)
        if (candidate["analysis_id"] != row["analysis_id"] or
                candidate["artifact_id"] != row["artifact_id"] or
                int(candidate["class_id"]) != int(request.class_id) or
                request.finding_id != row["candidate_id"] or
                request.subject_digest != manifest_digest or
                request.repo_digest != manifest_digest or
                request.workspace_digest != request.harness_digest):
            raise LedgerError(
                "runtime admission is not bound to the exact analysis subject")
        if request.digest() != row["request_digest"]:
            raise LedgerError(
                "runtime admission request digest differs from planned bytes")
        if digest_value(response.dict()) != response_digest:
            raise LedgerError(
                "runtime admission response digest differs from response bytes")
        if response_digest != row["response_digest"] and row["response_digest"]:
            raise LedgerError(
                "runtime admission response digest differs from persisted row")

        projection = {
            "state": state,
            "outcome": outcome,
            "baseline_status": baseline_status,
            "probe_status": probe_status,
            "control_status": control_status,
            "identity_verified": bool(identity_verified),
            "captures_verified": bool(captures_verified),
        }
        expected_projection = {
            "state": "completed",
            "outcome": response.outcome,
            "baseline_status": response.baseline_status,
            "probe_status": response.probe_status,
            "control_status": response.control_status,
            "identity_verified": bool(response.identity_verified),
            "captures_verified": bool(response.captures_verified),
        }
        if projection != expected_projection:
            raise LedgerError(
                "runtime attempt projection differs from admitted response")
        if response.outcome not in {"proven_vulnerable", "not_reproduced"}:
            raise LedgerError(
                "runtime admission outcome is not a canonical matched result")
        return canonical_json(admission)

    def _runtime_row_is_admissible(self, row: Mapping[str, Any]) -> bool:
        """Revalidate a persisted admission; legacy boolean rows do not count."""
        if not bool(row["admissible"]):
            return False
        try:
            proof = json.loads(str(row["detail"]))
            self._validated_runtime_admission_detail(
                row, proof, state=str(row["state"]),
                outcome=str(row["outcome"]),
                response_digest=str(row["response_digest"]),
                baseline_status=str(row["baseline_status"]),
                probe_status=str(row["probe_status"]),
                control_status=str(row["control_status"]),
                identity_verified=bool(row["identity_verified"]),
                captures_verified=bool(row["captures_verified"]))
        except (LedgerError, TypeError, ValueError, KeyError):
            return False
        return True

    def runtime_experiment_admissible(self, experiment_id: str) -> bool:
        """Whether one persisted row still passes canonical proof validation."""
        with self._lock:
            row = self._one(
                "SELECT * FROM runtime_experiments WHERE experiment_id=?",
                (experiment_id,))
            return bool(row and self._runtime_row_is_admissible(row))

    def plan_runtime_experiment(
            self, *, experiment_id: str, analysis_id: str, candidate_id: str,
            attempt_id: str, request_digest: str, artifact_id: str,
            harness_digest: str, execution_digest: str) -> None:
        if not all((experiment_id, attempt_id, request_digest, artifact_id,
                    harness_digest, execution_digest)):
            raise LedgerError("runtime attempt requires every identity digest")
        now = _now()
        with self._tx():
            analysis = self._one(
                "SELECT artifact_id FROM analyses WHERE analysis_id=?", (analysis_id,))
            candidate = self._one(
                "SELECT analysis_id,state FROM candidates WHERE candidate_id=?",
                (candidate_id,))
            if (not analysis or not candidate or
                    candidate["analysis_id"] != analysis_id):
                raise LedgerError("runtime experiment does not match its candidate/analysis")
            if candidate["state"] != CandidateState.RUNTIME_PENDING.value:
                raise InvalidTransition(
                    "candidate must be RUNTIME_PENDING before executor dispatch")
            if artifact_id != analysis["artifact_id"]:
                raise LedgerError("runtime artifact identity differs from analysis subject")
            existing = self._one(
                "SELECT * FROM runtime_experiments WHERE experiment_id=?",
                (experiment_id,))
            if existing:
                expected = (analysis_id, candidate_id, attempt_id, request_digest,
                            artifact_id, harness_digest, execution_digest)
                actual = tuple(existing[key] for key in (
                    "analysis_id", "candidate_id", "attempt_id", "request_digest",
                    "artifact_id", "harness_digest", "execution_digest"))
                if actual != expected:
                    raise LedgerError("runtime experiment id reused for different inputs")
                return
            self._db.execute(
                "INSERT INTO runtime_experiments VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (experiment_id, analysis_id, candidate_id, attempt_id,
                 request_digest, artifact_id, harness_digest, execution_digest,
                 "", "planned", "", "", "", "", 0, 0, 0, "", now, now))

    def complete_runtime_experiment(
            self, experiment_id: str, *, state: str, outcome: str = "",
            response_digest: str = "", baseline_status: str = "",
            probe_status: str = "", control_status: str = "",
            identity_verified: bool = False, captures_verified: bool = False,
            admissible: bool = False, detail: str = "",
            admission_proof: Optional[Mapping[str, Any]] = None,
            submission_claim: str = "") -> None:
        from .protocol import OUTCOMES
        if state not in RUNTIME_TERMINAL_STATES:
            raise LedgerError("unknown/non-terminal runtime attempt state %r" % state)
        if outcome and outcome not in OUTCOMES:
            raise LedgerError("unknown runtime protocol outcome %r" % outcome)
        if state == "completed" and not response_digest:
            raise LedgerError("completed runtime attempt requires a response digest")
        if admissible and not (
                state == "completed" and outcome in {
                    "proven_vulnerable", "not_reproduced"} and
                identity_verified and captures_verified and
                baseline_status == "passed" and
                probe_status in {"hazard-observed", "considered-negative"} and
                control_status == "passed"):
            raise LedgerError(
                "runtime result is not admissible without a completed canonical "
                "outcome, identity, captures and matched controls")
        with self._tx():
            row = self._one(
                "SELECT * FROM runtime_experiments WHERE experiment_id=?",
                (experiment_id,))
            if not row:
                raise LedgerError("runtime experiment was not planned before dispatch")
            claim = self._runtime_submission_claim(row["experiment_id"])
            if claim:
                if (not submission_claim or
                        submission_claim != claim["claim_token"]):
                    raise InvalidTransition(
                        "runtime completion does not own the submission claim")
                if claim["expires_at"] <= _now():
                    raise InvalidTransition(
                        "runtime submission claim expired before completion")
            elif submission_claim:
                raise InvalidTransition(
                    "runtime completion supplied an unknown submission claim")
            if admissible and not claim:
                raise InvalidTransition(
                    "admissible runtime evidence requires a durable executor "
                    "submission claim")
            if admissible:
                canonical_detail = self._validated_runtime_admission_detail(
                    row, admission_proof, state=state, outcome=outcome,
                    response_digest=response_digest,
                    baseline_status=baseline_status,
                    probe_status=probe_status,
                    control_status=control_status,
                    identity_verified=identity_verified,
                    captures_verified=captures_verified)
                if detail and detail != canonical_detail:
                    raise LedgerError(
                        "admissible runtime detail must be the canonical proof")
                detail = canonical_detail
            elif admission_proof is not None:
                raise LedgerError(
                    "an admission proof may accompany only admissible evidence")
            if row["state"] in RUNTIME_TERMINAL_STATES:
                expected = (
                    state, outcome, response_digest, baseline_status,
                    probe_status, control_status, int(identity_verified),
                    int(captures_verified), int(admissible), detail)
                actual = tuple(row[key] for key in (
                    "state", "outcome", "response_digest", "baseline_status",
                    "probe_status", "control_status", "identity_verified",
                    "captures_verified", "admissible", "detail"))
                if actual != expected:
                    raise InvalidTransition(
                        "runtime attempt terminal result cannot be rewritten")
                return
            if row["state"] not in {"planned", "submitted"}:
                raise InvalidTransition("invalid runtime attempt state %r" % row["state"])
            self._db.execute(
                "UPDATE runtime_experiments SET response_digest=?,state=?,outcome=?,"
                "baseline_status=?,probe_status=?,control_status=?,"
                "identity_verified=?,captures_verified=?,admissible=?,detail=?,"
                "updated_at=? WHERE experiment_id=?",
                (response_digest, state, outcome, baseline_status, probe_status,
                 control_status, int(identity_verified), int(captures_verified),
                 int(admissible), detail, _now(), experiment_id))

    def _runtime_submission_claim(
            self, experiment_id: str) -> Optional[Dict[str, str]]:
        event = self._one(
            "SELECT * FROM events WHERE entity_type='runtime_experiment' "
            "AND entity_id=? AND event_type IN "
            "('runtime_submission_claimed','runtime_submission_reclaimed') "
            "AND applied=1 ORDER BY created_at DESC,event_id DESC LIMIT 1",
            (experiment_id,))
        if not event:
            return None
        try:
            payload = json.loads(event["payload_json"])
        except (TypeError, ValueError) as exc:
            raise LedgerError(
                "runtime submission claim payload is malformed") from exc
        if (not isinstance(payload, dict) or
                payload.get("schema") != RUNTIME_SUBMISSION_CLAIM_SCHEMA or
                not isinstance(payload.get("expires_at"), str) or
                not payload["expires_at"] or not event["actor_id"]):
            raise LedgerError("runtime submission claim is malformed")
        return {
            "claim_token": str(event["actor_id"]),
            "expires_at": str(payload["expires_at"]),
        }

    def submit_runtime_experiment(
            self, experiment_id: str, *, claim_token: str,
            claim_seconds: int) -> bool:
        """Durably mark the delivery boundary immediately before executor I/O.

        Recovery may safely send a ``planned`` attempt.  A ``submitted`` one is
        delivery-ambiguous after a process crash and must be closed explicitly
        before a new logical attempt is created; it is never silently replayed.
        The boolean is an atomic dispatch claim: exactly the caller which
        changes ``planned`` to ``submitted`` receives ``True``.  Concurrent or
        replacement workers receive ``False`` and must not perform executor I/O.
        """
        if not claim_token or claim_seconds <= 0:
            raise LedgerError(
                "runtime submission requires a claim token and positive deadline")
        with self._tx():
            row = self._one(
                "SELECT * FROM runtime_experiments WHERE experiment_id=?",
                (experiment_id,))
            if not row:
                raise LedgerError(
                    "runtime experiment was not planned before submission")
            if row["state"] == "submitted":
                return False
            if row["state"] != "planned":
                raise InvalidTransition(
                    "only a planned runtime attempt can be submitted")
            expires_at = (
                datetime.now(timezone.utc) + timedelta(seconds=claim_seconds)
            ).isoformat(timespec="microseconds")
            event_id = self._event(
                analysis_id=row["analysis_id"],
                entity_type="runtime_experiment", entity_id=experiment_id,
                event_type="runtime_submission_claimed",
                actor_kind="worker", actor_id=claim_token,
                from_state="planned", to_state="submitted",
                payload={
                    "schema": RUNTIME_SUBMISSION_CLAIM_SCHEMA,
                    "expires_at": expires_at,
                }, idempotency_key="runtime-submit:" + experiment_id)
            changed = self._db.execute(
                "UPDATE runtime_experiments SET state='submitted',updated_at=? "
                "WHERE experiment_id=? AND state='planned'",
                (_now(), experiment_id))
            if changed.rowcount != 1:
                return False
            self._db.execute(
                "UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
            return True

    def reclaim_expired_runtime_submission(
            self, experiment_id: str, *, claim_token: str,
            claim_seconds: int) -> bool:
        """Fence an expired submitter so archived evidence can be reconciled."""
        if not claim_token or claim_seconds <= 0:
            raise LedgerError(
                "runtime submission recovery requires a token and deadline")
        with self._tx():
            row = self._one(
                "SELECT * FROM runtime_experiments WHERE experiment_id=?",
                (experiment_id,))
            if not row:
                raise LedgerError("unknown runtime experiment %s" % experiment_id)
            if row["state"] != "submitted":
                return False
            current = self._runtime_submission_claim(experiment_id)
            if not current:
                raise LedgerError("submitted runtime experiment lacks a claim")
            now = _now()
            if current["claim_token"] == claim_token:
                return current["expires_at"] > now
            if current["expires_at"] > now:
                return False
            expires_at = (
                datetime.now(timezone.utc) + timedelta(seconds=claim_seconds)
            ).isoformat(timespec="microseconds")
            event_id = self._event(
                analysis_id=row["analysis_id"],
                entity_type="runtime_experiment", entity_id=experiment_id,
                event_type="runtime_submission_reclaimed",
                actor_kind="worker", actor_id=claim_token,
                from_state="submitted", to_state="submitted",
                payload={
                    "schema": RUNTIME_SUBMISSION_CLAIM_SCHEMA,
                    "expires_at": expires_at,
                    "previous_claim_token": current["claim_token"],
                    "previous_expires_at": current["expires_at"],
                }, idempotency_key="runtime-submit-reclaim:%s:%s:%s" % (
                    experiment_id, current["claim_token"], claim_token))
            self._db.execute(
                "UPDATE runtime_experiments SET updated_at=? WHERE experiment_id=?",
                (now, experiment_id))
            self._db.execute(
                "UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
            return True

    def expire_runtime_submission(
            self, experiment_id: str, *, recovery_token: str,
            reason: str) -> bool:
        """Visibly abandon an expired delivery so a fresh attempt can resume."""
        if not recovery_token or not reason:
            raise LedgerError(
                "runtime submission expiry requires recovery attribution")
        with self._tx():
            row = self._one(
                "SELECT * FROM runtime_experiments WHERE experiment_id=?",
                (experiment_id,))
            if not row:
                raise LedgerError("unknown runtime experiment %s" % experiment_id)
            if row["state"] != "submitted":
                return False
            current = self._runtime_submission_claim(experiment_id)
            if not current:
                raise LedgerError("submitted runtime experiment lacks a claim")
            now = _now()
            if current["expires_at"] > now:
                return False
            payload = {
                "schema": RUNTIME_SUBMISSION_CLAIM_SCHEMA,
                "expired_claim_token": current["claim_token"],
                "expired_at": current["expires_at"],
                "recovery_token": recovery_token,
                "reason": reason,
                "not_a_security_verdict": True,
            }
            event_id = self._event(
                analysis_id=row["analysis_id"],
                entity_type="runtime_experiment", entity_id=experiment_id,
                event_type="runtime_submission_expired",
                actor_kind="worker", actor_id=recovery_token,
                from_state="submitted", to_state="failed", payload=payload,
                idempotency_key="runtime-submit-expired:%s:%s" % (
                    experiment_id, current["claim_token"]))
            changed = self._db.execute(
                "UPDATE runtime_experiments SET state='failed',"
                "outcome='executor_unavailable',admissible=0,detail=?,"
                "updated_at=? WHERE experiment_id=? AND state='submitted'",
                (canonical_json(payload), now, experiment_id))
            if changed.rowcount != 1:
                return False
            self._db.execute(
                "UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
            return True

    def record_runtime_experiment(
            self, *, experiment_id: str, analysis_id: str, candidate_id: str,
            attempt_id: str, request_digest: str, artifact_id: str,
            harness_digest: str, execution_digest: str, state: str,
            outcome: str = "", response_digest: str = "",
            baseline_status: str = "", probe_status: str = "",
            control_status: str = "", identity_verified: bool = False,
            captures_verified: bool = False, admissible: bool = False,
            detail: str = "",
            admission_proof: Optional[Mapping[str, Any]] = None,
            submission_claim: str = "") -> None:
        """Compatibility wrapper; dispatchers should plan before external I/O."""
        self.plan_runtime_experiment(
            experiment_id=experiment_id, analysis_id=analysis_id,
            candidate_id=candidate_id, attempt_id=attempt_id,
            request_digest=request_digest, artifact_id=artifact_id,
            harness_digest=harness_digest, execution_digest=execution_digest)
        if state not in {"planned", "submitted"}:
            self.complete_runtime_experiment(
                experiment_id, state=state, outcome=outcome,
                response_digest=response_digest,
                baseline_status=baseline_status, probe_status=probe_status,
                control_status=control_status,
                identity_verified=identity_verified,
                captures_verified=captures_verified,
                admissible=admissible, detail=detail,
                admission_proof=admission_proof,
                submission_claim=submission_claim)

    def add_memory_fact(self, analysis_id: str, *, scope_key: str,
                        predicate: str, value: Any, evidence_digest: str,
                        producer: str, invalidates_universes: bool = True) -> str:
        fact_id = digest_value({"analysis": analysis_id, "scope": scope_key,
                                "predicate": predicate, "value": value,
                                "evidence": evidence_digest})
        with self._tx():
            if not self._one(
                    "SELECT 1 FROM analyses WHERE analysis_id=?", (analysis_id,)):
                raise LedgerError("unknown analysis %s" % analysis_id)
            existing = self._one(
                "SELECT * FROM memory_facts WHERE fact_id=?", (fact_id,))
            if existing:
                expected = (
                    analysis_id, scope_key, predicate, canonical_json(value),
                    evidence_digest, producer, int(invalidates_universes))
                actual = tuple(existing[key] for key in (
                    "analysis_id", "scope_key", "predicate", "value_json",
                    "evidence_digest", "producer", "invalidates_universes"))
                if actual != expected:
                    raise LedgerError("memory fact identity collision")
                return fact_id
            now = _now()
            self._db.execute(
                "INSERT INTO memory_facts VALUES(?,?,?,?,?,?,?,?,?)",
                (fact_id, analysis_id, scope_key, predicate,
                 canonical_json(value), evidence_digest, producer,
                 int(invalidates_universes), now))
            if invalidates_universes:
                universes = self._db.execute(
                    "SELECT * FROM universes WHERE analysis_id=? "
                    "AND state<>'SUPERSEDED'", (analysis_id,)).fetchall()
                for universe in universes:
                    if (universe["fixed_point_state"] ==
                            FixedPointState.INVALIDATED.value):
                        continue
                    reason = "invalidated by security-memory fact %s" % fact_id
                    event_id = self._event(
                        analysis_id=analysis_id, entity_type="universe",
                        entity_id=universe["universe_id"],
                        event_type="fixed_point_invalidated",
                        actor_kind=ActorKind.SYSTEM.value,
                        actor_id="ledger.add_memory_fact",
                        from_state=universe["fixed_point_state"],
                        to_state=FixedPointState.INVALIDATED.value,
                        proof_digest=evidence_digest,
                        payload={
                            "fact_id": fact_id, "scope_key": scope_key,
                            "predicate": predicate, "producer": producer,
                        },
                        idempotency_key="memory-invalidate:%s:%s" % (
                            universe["universe_id"], fact_id))
                    self._db.execute(
                        "UPDATE universes SET fixed_point_state='INVALIDATED',"
                        "fixed_point_witness=?,updated_at=? WHERE universe_id=?",
                        (reason, now, universe["universe_id"]))
                    self._db.execute(
                        "UPDATE fixed_point_rounds SET state='INVALIDATED',"
                        "outcome='INVALIDATED',updated_at=? WHERE universe_id=? "
                        "AND state='OPEN'", (now, universe["universe_id"]))
                    self._db.execute(
                        "UPDATE events SET applied=1 WHERE event_id=?", (event_id,))
        return fact_id

    # ------------------------------------------------------------ evaluation
    def record_evaluation_observation(
            self, analysis_id: str, *, truth_key: str, class_id: int,
            is_vulnerable: bool, discovered: bool, candidate_generated: bool,
            reasoned_vulnerable: bool, reported_vulnerable: bool,
            repository_processed: Optional[bool] = None,
            evidence_retrieved: Optional[bool] = None,
            adjudicated_vulnerable: Optional[bool] = None,
            runtime_required: bool = False,
            runtime_generated: bool = False,
            runtime_correct: bool = False,
            failure_stage: str = "", failure_reason: str = "",
            truth_manifest_digest: str = "",
            truth_payload_digest: str = "",
            note: str = "") -> None:
        if class_id not in CLASS_SPECS or not truth_key:
            raise LedgerError("evaluation observation requires a known class and truth key")
        # The legacy projection was only callable for an existing analysis and
        # had no repository-stage flag.  Preserve that meaning: omitted means
        # the repository unit was processed, not that discovery succeeded.
        repository_processed = (True if repository_processed is None
                                else bool(repository_processed))
        evidence_retrieved = (candidate_generated if evidence_retrieved is None
                              else bool(evidence_retrieved))
        adjudicated_vulnerable = (
            reasoned_vulnerable if adjudicated_vulnerable is None
            else bool(adjudicated_vulnerable))
        ordered = [
            ("reported vulnerability", reported_vulnerable,
             adjudicated_vulnerable),
            ("adjudication observation", adjudicated_vulnerable,
             reasoned_vulnerable),
            ("reasoning observation", reasoned_vulnerable,
             evidence_retrieved),
            ("evidence observation", evidence_retrieved,
             candidate_generated),
            ("candidate observation", candidate_generated, discovered),
            ("discovery observation", discovered, repository_processed),
        ]
        for label, later, earlier in ordered:
            if later and not earlier:
                raise LedgerError("%s requires the preceding evaluation stage" % label)
        if runtime_generated and not adjudicated_vulnerable:
            raise LedgerError(
                "runtime generation requires a positive adjudication observation")
        if runtime_correct and not runtime_generated:
            raise LedgerError("runtime correctness requires a generated experiment")
        if runtime_generated and not runtime_required:
            raise LedgerError("runtime experiment cannot be required by an unmarked truth unit")
        if reported_vulnerable and runtime_required and not runtime_correct:
            raise LedgerError(
                "reporting a runtime-required truth unit requires correct runtime evidence")
        valid_stages = {
            "", "REPOSITORY", "UNIVERSE_DISCOVERY", "CANDIDATE_GENERATION",
            "EVIDENCE_RETRIEVAL", "REASONING", "ADJUDICATION",
            "RUNTIME_GENERATION", "RUNTIME_INTERPRETATION", "REPORTING",
            "FALSE_POSITIVE_SOURCE", "FALSE_POSITIVE_SINK",
            "FALSE_POSITIVE_FLOW", "FALSE_POSITIVE_REACHABILITY",
            "FALSE_POSITIVE_SANITIZER", "FALSE_POSITIVE_AUTHORIZATION",
            "FALSE_POSITIVE_ENVIRONMENT", "FALSE_POSITIVE_REASONING",
            "FALSE_POSITIVE_RUNTIME", "FALSE_POSITIVE_DUPLICATE",
            "UNATTRIBUTED_FALSE_POSITIVE",
        }
        if failure_stage not in valid_stages:
            raise LedgerError("unknown evaluation failure stage %r" % failure_stage)
        if not failure_stage:
            if is_vulnerable and not reported_vulnerable:
                if not repository_processed:
                    failure_stage = "REPOSITORY"
                elif not discovered:
                    failure_stage = "UNIVERSE_DISCOVERY"
                elif not candidate_generated:
                    failure_stage = "CANDIDATE_GENERATION"
                elif not evidence_retrieved:
                    failure_stage = "EVIDENCE_RETRIEVAL"
                elif not reasoned_vulnerable:
                    failure_stage = "REASONING"
                elif not adjudicated_vulnerable:
                    failure_stage = "ADJUDICATION"
                elif runtime_required and not runtime_generated:
                    failure_stage = "RUNTIME_GENERATION"
                elif runtime_required and not runtime_correct:
                    failure_stage = "RUNTIME_INTERPRETATION"
                else:
                    failure_stage = "REPORTING"
            elif not is_vulnerable and reported_vulnerable:
                failure_stage = "UNATTRIBUTED_FALSE_POSITIVE"
        with self._tx():
            self._db.execute(
                "INSERT INTO evaluation_observations VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(analysis_id,truth_key) DO UPDATE SET "
                "class_id=excluded.class_id,is_vulnerable=excluded.is_vulnerable,"
                "repository_processed=excluded.repository_processed,"
                "discovered=excluded.discovered,candidate_generated=excluded.candidate_generated,"
                "evidence_retrieved=excluded.evidence_retrieved,"
                "reasoned_vulnerable=excluded.reasoned_vulnerable,"
                "adjudicated_vulnerable=excluded.adjudicated_vulnerable,"
                "runtime_required=excluded.runtime_required,"
                "runtime_generated=excluded.runtime_generated,"
                "runtime_correct=excluded.runtime_correct,"
                "reported_vulnerable=excluded.reported_vulnerable,"
                "failure_stage=excluded.failure_stage,"
                "failure_reason=excluded.failure_reason,"
                "truth_manifest_digest=excluded.truth_manifest_digest,"
                "truth_payload_digest=excluded.truth_payload_digest,note=excluded.note",
                (analysis_id, truth_key, class_id, int(is_vulnerable),
                 int(repository_processed), int(discovered),
                 int(candidate_generated), int(evidence_retrieved),
                 int(reasoned_vulnerable), int(adjudicated_vulnerable),
                 int(runtime_required), int(runtime_generated),
                 int(runtime_correct), int(reported_vulnerable), failure_stage,
                 failure_reason, truth_manifest_digest, truth_payload_digest,
                 note, _now()))

    @staticmethod
    def _rate(numerator: int, denominator: int) -> Optional[float]:
        return (numerator / denominator) if denominator else None

    def metrics(self, analysis_id: str) -> Dict[str, Any]:
        with self._lock:
            obs = self._db.execute(
                "SELECT * FROM evaluation_observations WHERE analysis_id=?",
                (analysis_id,)).fetchall()
            true = [r for r in obs if r["is_vulnerable"]]
            repository_true = [r for r in true if r["repository_processed"]]
            discovered_true = [r for r in true if r["discovered"]]
            generated_true = [r for r in true if r["candidate_generated"]]
            evidence_true = [r for r in true if r["evidence_retrieved"]]
            reasoned_true = [r for r in true if r["reasoned_vulnerable"]]
            adjudicated_true = [r for r in true if r["adjudicated_vulnerable"]]
            runtime_true = [r for r in true if r["runtime_required"]]
            runtime_generated_true = [
                r for r in runtime_true if r["runtime_generated"]]
            runtime_correct_true = [
                r for r in runtime_true if r["runtime_correct"]]
            reported = [r for r in obs if r["reported_vulnerable"]]
            true_reported = [r for r in reported if r["is_vulnerable"]]
            calls = self._db.execute(
                "SELECT * FROM model_calls WHERE analysis_id=?", (analysis_id,)).fetchall()

            def model_usage_unknown(row: sqlite3.Row) -> bool:
                # The marker covers new hardened dispatch.  Status fallback
                # keeps pre-hardening ledgers honest: a failed, timed-out, or
                # still-submitted delivery never proves that provider spend
                # was zero merely because no usage receipt survived.
                return (
                    MODEL_USAGE_UNKNOWN in row["deterministic_validation"] or
                    row["status"] in {"submitted", "failed", "timeout"})

            unknown_usage_model_calls = [
                row for row in calls if model_usage_unknown(row)]
            ambiguous_model_calls = [
                row for row in unknown_usage_model_calls
                if row["deterministic_validation"] == MODEL_DELIVERY_AMBIGUITY]
            runtime_attempts = self._db.execute(
                "SELECT * FROM runtime_experiments WHERE analysis_id=?",
                (analysis_id,)).fetchall()
            candidate_rows = self._db.execute(
                "SELECT * FROM candidates WHERE analysis_id=?", (analysis_id,)).fetchall()
            unresolved = sum(
                1 for row in candidate_rows
                if not self._candidate_effectively_resolved(row))
            resolved = [row for row in candidate_rows
                        if row["state"] in SUBSTANTIVE_RESOLUTION_STATES]
            validated = sum(1 for r in resolved
                            if r["state"] == CandidateState.RESOLVED_VULNERABLE.value)
            cost = sum(float(r["cost_usd"]) for r in calls)
            # JSON object keys are strings.  Keep them strings before hashing;
            # integer keys sort numerically in memory but lexically after a
            # JSON round-trip, which would invalidate portable certificates.
            by_class: Dict[str, Dict[str, Any]] = {}
            by_candidate: Dict[str, Dict[str, Any]] = {}
            by_primitive: Dict[str, Dict[str, Any]] = {}

            def usage_row(**identity: Any) -> Dict[str, Any]:
                return {
                    **identity, "calls": 0, "tokens_in": 0,
                    "cached_input_tokens": 0, "tokens_out": 0,
                    "reasoning_tokens": 0, "cost_usd": 0.0,
                    "escalations": 0, "usage_unknown_attempts": 0,
                }

            def add_usage(entry: Dict[str, Any], row: sqlite3.Row) -> None:
                entry["calls"] += 1
                entry["tokens_in"] += row["tokens_in"]
                entry["cached_input_tokens"] += row["cached_input_tokens"]
                entry["tokens_out"] += row["tokens_out"]
                entry["reasoning_tokens"] += row["reasoning_tokens"]
                entry["cost_usd"] += row["cost_usd"]
                entry["escalations"] += row["escalated"]
                entry["usage_unknown_attempts"] += int(
                    model_usage_unknown(row))

            for row in calls:
                entry = by_class.setdefault(
                    str(row["class_id"]), usage_row(class_id=row["class_id"]))
                add_usage(entry, row)
                primitive_entry = by_primitive.setdefault(
                    row["primitive"], usage_row(primitive=row["primitive"]))
                add_usage(primitive_entry, row)
                if row["candidate_id"]:
                    candidate_entry = by_candidate.setdefault(
                        row["candidate_id"], usage_row(
                            candidate_id=row["candidate_id"],
                            class_id=row["class_id"],
                            primitive=row["primitive"]))
                    add_usage(candidate_entry, row)
            for collection in (by_class, by_candidate, by_primitive):
                for entry in collection.values():
                    entry["cost_usd"] = round(entry["cost_usd"], 8)
            tokens_total = sum(r["tokens_in"] + r["tokens_out"] for r in calls)
            failure_stages: Dict[str, int] = {}
            for row in obs:
                if row["failure_stage"]:
                    failure_stages[row["failure_stage"]] = (
                        failure_stages.get(row["failure_stage"], 0) + 1)
            completed_runtime = [
                r for r in runtime_attempts if r["state"] == "completed"]
            admissible_runtime = [
                r for r in completed_runtime
                if self._runtime_row_is_admissible(r)]
            confirmed_runtime = [
                r for r in admissible_runtime
                if r["outcome"] == "proven_vulnerable"]
            refuted_runtime = [
                r for r in admissible_runtime
                if r["outcome"] == "not_reproduced"]
            # A completed transport response is inconclusive for security when
            # admission failed, even if the executor's raw outcome string was
            # positive or negative.  This is the rate the runtime scheduler
            # needs; counting only the literal ``inconclusive`` outcome would
            # hide identity/capture/control failures.
            inconclusive_runtime = [
                r for r in completed_runtime
                if (not self._runtime_row_is_admissible(r) or
                    r["outcome"] not in {
                    "proven_vulnerable", "not_reproduced"})]
            candidate_by_id = {
                row["candidate_id"]: row for row in candidate_rows}
            obligation_candidate_ids = {
                row["candidate_id"] for row in candidate_rows}
            runtime_candidate_ids = {
                row["candidate_id"] for row in runtime_attempts}
            efficient_candidate_ids = {
                row["candidate_id"] for row in calls
                if row["candidate_id"] and not row["escalated"]
            } & obligation_candidate_ids
            efficient_resolved_ids = {
                candidate_id for candidate_id in efficient_candidate_ids
                if (candidate_id in candidate_by_id and
                    candidate_by_id[candidate_id]["state"] in
                    SUBSTANTIVE_RESOLUTION_STATES)}
            model_candidate_ids = {
                row["candidate_id"] for row in calls if row["candidate_id"]
            } & obligation_candidate_ids
            frontier_candidate_ids = {
                row["candidate_id"] for row in calls
                if row["candidate_id"] and row["escalated"]
            } & obligation_candidate_ids
            candidate_resolution_by_class: Dict[str, Dict[str, Any]] = {}
            for class_id in sorted(CLASS_SPECS):
                obligations = [
                    row for row in candidate_rows
                    if row["class_id"] == class_id]
                substantive = [
                    row for row in obligations
                    if row["state"] in SUBSTANTIVE_RESOLUTION_STATES]
                deterministic = [
                    row for row in substantive
                    if row["resolution_basis"] == ResolutionBasis.DETERMINISTIC.value]
                candidate_resolution_by_class[str(class_id)] = {
                    "class_id": class_id,
                    "candidate_obligations": len(obligations),
                    "substantively_resolved": len(substantive),
                    "deterministically_resolved": len(deterministic),
                    "substantive_resolution_rate": self._rate(
                        len(substantive), len(obligations)),
                    "deterministic_resolution_rate": self._rate(
                        len(deterministic), len(obligations)),
                }
            return {
                "definitions": {
                    "repository_processing_recall": "repository-processed vulnerable truth units / vulnerable truth units",
                    "discovery_recall": "discovered vulnerable truth units / repository-processed vulnerable truth units",
                    "candidate_generation_recall": "generated vulnerable truth units / discovered vulnerable truth units",
                    "evidence_retrieval_recall": "evidence-retrieved vulnerable truth units / generated vulnerable truth units",
                    "reasoning_recall": "reasoned-vulnerable truth units / evidence-retrieved vulnerable truth units",
                    "adjudication_recall": "adjudicated-vulnerable truth units / reasoned-vulnerable truth units",
                    "runtime_generation_recall": "generated runtime experiments / runtime-required vulnerable truth units",
                    "runtime_interpretation_recall": "correct runtime interpretations / generated runtime experiments for vulnerable truth units",
                    "end_to_end_recall": "reported vulnerable truth units / vulnerable truth units",
                    "precision": "true vulnerable reported targeted units / all labelled reported targeted units",
                    "deterministic_resolution_rate": "deterministically resolved candidate obligations / all candidate obligations",
                    "deterministic_share_of_resolutions": "deterministically resolved candidates / all substantively resolved candidates",
                    "frontier_model_escalation_rate": "distinct candidates with an escalated model attempt / distinct candidates with any model attempt",
                    "frontier_model_call_share": "escalated model calls / all model calls",
                    "cheap_model_resolution_rate": "substantively resolved candidates with a non-escalated model attempt / candidates with a non-escalated model attempt; resolution still requires independent proof",
                    "runtime_escalation_rate": "distinct candidates with a runtime experiment / all candidate obligations",
                    "runtime_inconclusive_rate": "completed runtime attempts that are inadmissible or lack a canonical considered outcome / completed runtime attempts",
                    "model_cost_usd_complete": (
                        "true only when every provider delivery has durable "
                        "usage; false means model_cost_usd is a lower bound "
                        "because at least one delivery is usage-unknown"),
                    "model_usage_unknown_attempts": (
                        "provider attempts whose exact usage was unavailable, "
                        "including receipt-less delivery ambiguity"),
                    "model_delivery_ambiguous_attempts": (
                        "submitted provider deliveries with no durable receipt "
                        "that were explicitly not replayed"),
                },
                "repository_processing_recall": self._rate(
                    len(repository_true), len(true)),
                "discovery_recall": self._rate(
                    len(discovered_true), len(repository_true)),
                "discovery_recall_end_to_end": self._rate(
                    len(discovered_true), len(true)),
                "candidate_generation_recall": self._rate(len(generated_true), len(discovered_true)),
                "evidence_retrieval_recall": self._rate(
                    len(evidence_true), len(generated_true)),
                "reasoning_recall": self._rate(
                    len(reasoned_true), len(evidence_true)),
                "adjudication_recall": self._rate(
                    len(adjudicated_true), len(reasoned_true)),
                "runtime_generation_recall": self._rate(
                    len(runtime_generated_true), len(runtime_true)),
                "runtime_interpretation_recall": self._rate(
                    len(runtime_correct_true), len(runtime_generated_true)),
                "end_to_end_recall": self._rate(len(true_reported), len(true)),
                "precision": self._rate(len(true_reported), len(reported)),
                "false_positives": len(reported) - len(true_reported),
                "unresolved_obligations": unresolved,
                "tokens_in": sum(r["tokens_in"] for r in calls),
                "cached_input_tokens": sum(
                    r["cached_input_tokens"] for r in calls),
                "tokens_out": sum(r["tokens_out"] for r in calls),
                "reasoning_tokens": sum(r["reasoning_tokens"] for r in calls),
                "tokens_per_validated_finding": (
                    tokens_total / validated if validated else None),
                "model_cost_usd": round(cost, 8),
                "model_cost_usd_complete": not unknown_usage_model_calls,
                "model_usage_unknown_attempts": len(
                    unknown_usage_model_calls),
                "model_delivery_ambiguous_attempts": len(
                    ambiguous_model_calls),
                "dollar_cost_per_validated_finding": (
                    round(cost / validated, 8) if validated else None),
                "dollar_cost_per_validated_finding_complete": (
                    not unknown_usage_model_calls),
                "deterministic_resolution_rate": self._rate(
                    sum(1 for r in resolved
                        if r["resolution_basis"] == ResolutionBasis.DETERMINISTIC.value),
                    len(candidate_rows)),
                "deterministic_share_of_resolutions": self._rate(
                    sum(1 for r in resolved
                        if r["resolution_basis"] == ResolutionBasis.DETERMINISTIC.value),
                    len(resolved)),
                "frontier_model_escalation_rate": self._rate(
                    len(frontier_candidate_ids), len(model_candidate_ids)),
                "frontier_model_call_share": self._rate(
                    sum(r["escalated"] for r in calls), len(calls)),
                "cheap_model_resolution_rate": self._rate(
                    len(efficient_resolved_ids), len(efficient_candidate_ids)),
                "evaluation_failure_stages": failure_stages,
                "runtime_attempts": len(runtime_attempts),
                "runtime_escalation_rate": self._rate(
                    len(runtime_candidate_ids & obligation_candidate_ids),
                    len(obligation_candidate_ids)),
                "runtime_admissible_rate": self._rate(
                    len(admissible_runtime), len(completed_runtime)),
                "runtime_confirmation_rate": self._rate(
                    len(confirmed_runtime), len(admissible_runtime)),
                "runtime_refutation_rate": self._rate(
                    len(refuted_runtime), len(admissible_runtime)),
                "runtime_inconclusive_rate": self._rate(
                    len(inconclusive_runtime), len(completed_runtime)),
                "model_usage_by_class": by_class,
                "model_usage_by_candidate": by_candidate,
                "model_usage_by_primitive": by_primitive,
                "candidate_resolution_by_class": candidate_resolution_by_class,
            }

    # ----------------------------------------------------------- completeness
    @staticmethod
    def _dimension(status: str, complete: bool, exhaustive: bool,
                   reasons: Iterable[str]) -> Dict[str, Any]:
        return {"status": status, "complete": bool(complete),
                "exhaustive": bool(exhaustive),
                "reasons": list(dict.fromkeys(r for r in reasons if r))}

    def class_completeness(self, analysis_id: str, class_id: int) -> Dict[str, Any]:
        spec = CLASS_SPECS[class_id]
        with self._lock:
            analysis = self._one("SELECT * FROM analyses WHERE analysis_id=?", (analysis_id,))
            if not analysis:
                raise LedgerError("unknown analysis %s" % analysis_id)
            files = self._db.execute(
                "SELECT state,path,reason FROM repository_files WHERE analysis_id=?",
                (analysis_id,)).fetchall()
            bad_files = ["%s:%s" % (r["path"], r["state"])
                         for r in files if r["state"] != "EXTRACTED"]
            manifest_errors = self._repository_manifest_errors(
                analysis, require_witness=True)
            repo_complete = (analysis["discovery_state"] == "DISCOVERED" and
                             not bad_files and not manifest_errors)
            repository = self._dimension(
                "complete" if repo_complete else "incomplete", repo_complete,
                repo_complete, ([] if repo_complete else
                                (["repository discovery is %s" % analysis["discovery_state"]]
                                 + bad_files + manifest_errors)))

            current_universes = self._db.execute(
                "SELECT * FROM universes WHERE analysis_id=? AND class_id=? "
                "AND state<>'SUPERSEDED' ORDER BY generation DESC",
                (analysis_id, class_id)).fetchall()
            if len(current_universes) != 1:
                missing = self._dimension("incomplete", False, False,
                                          ["expected exactly one current universe "
                                           "generation; found %d" %
                                           len(current_universes)])
                return {"class_id": class_id, "class_name": spec.name,
                        "completeness_kind": spec.completeness_kind.value,
                        "repository": repository, "universe": missing,
                        "candidate": missing, "resolution": missing,
                        "runtime": missing, "fixed_point": missing}
            universe = current_universes[0]

            enum_state = universe["state"]
            kind = spec.completeness_kind
            expected_enum = self._expected_universe_state(kind).value
            finite_errors: List[str] = []
            unattributed_uncertainty = 0
            if kind == CompletenessKind.ENUMERABLE:
                finite, finite_errors = self._finite_sir_certificate(universe)
                if finite is not None:
                    unattributed_uncertainty = int(
                        finite.get("unattributed_ir_uncertainty_count", 0))
            else:
                finite = None
                finite_errors = self._universe_identity_errors(universe)
            required_enum = (
                UniverseState.BOUNDED_EXHAUSTED.value
                if (kind == CompletenessKind.ENUMERABLE and
                    unattributed_uncertainty)
                else expected_enum)
            universe_terminal_valid = (
                enum_state == required_enum and not finite_errors)
            # A bounded finite-SIR enumeration is a valid terminal accounting
            # state, but unattributed IR uncertainty is still a discovery gap.
            # Candidate generation below is evaluated against the selected
            # universe independently; it must not inherit this discovery gap.
            universe_done = (
                universe_terminal_valid and
                not (kind == CompletenessKind.ENUMERABLE and
                     unattributed_uncertainty))
            qualified = kind.value if kind != CompletenessKind.ENUMERABLE else "complete"
            universe_exhaustive = universe_done and kind == CompletenessKind.ENUMERABLE and repo_complete
            universe_dim = self._dimension(
                qualified if universe_done else (
                    "bounded" if enum_state == UniverseState.BOUNDED_EXHAUSTED.value
                    else "incomplete"), universe_done,
                universe_exhaustive,
                ([] if universe_done else
                 (["universe state is %s; expected %s" %
                   (enum_state, required_enum)]
                  if enum_state != required_enum else [])
                 + finite_errors
                 + (["%d unattributed IR uncertainty item(s) prevent "
                     "enumerable exhaustion" % unattributed_uncertainty]
                    if unattributed_uncertainty else [])))

            members = self._db.execute(
                "SELECT m.*,COUNT(c.candidate_id) AS actual FROM universe_members m "
                "LEFT JOIN candidates c ON c.member_id=m.member_id "
                "WHERE m.universe_id=? GROUP BY m.member_id", (universe["universe_id"],)).fetchall()
            member_gaps = [r["member_id"] for r in members
                           if r["materialization_state"] != "NO_CANDIDATE"
                           and r["actual"] < r["expected_candidates"]]
            historical_members = self._db.execute(
                "SELECT m.*,COUNT(c.candidate_id) AS actual FROM universe_members m "
                "JOIN universes u ON u.universe_id=m.universe_id "
                "LEFT JOIN candidates c ON c.member_id=m.member_id "
                "WHERE u.analysis_id=? AND u.class_id=? AND u.state='SUPERSEDED' "
                "GROUP BY m.member_id", (analysis_id, class_id)).fetchall()
            historical_member_gaps = [
                r["member_id"] for r in historical_members
                if r["materialization_state"] != "NO_CANDIDATE" and
                r["actual"] < r["expected_candidates"]]
            expected_generation = (
                CandidateGenerationState.BOUNDED_EXHAUSTED.value
                if (kind == CompletenessKind.ENUMERABLE and
                    enum_state == UniverseState.BOUNDED_EXHAUSTED.value)
                else self._expected_generation_state(kind).value)
            generation_certificate_ok, generation_certificate_reason = \
                self._candidate_generation_certificate_is_current(universe)
            generation_done = (
                universe["candidate_generation_state"] == expected_generation and
                generation_certificate_ok)
            canonical_finite_generation = (
                kind == CompletenessKind.ENUMERABLE and not finite_errors and
                generation_certificate_ok)
            generator_gap = (bool(universe["applicable"]) and
                             spec.generator_status in {
                                 GeneratorStatus.STUB,
                                 GeneratorStatus.RUNTIME_ONLY,
                                 GeneratorStatus.PARTIAL} and
                             not canonical_finite_generation)
            candidate_done = (universe_terminal_valid and generation_done and
                              not member_gaps and not historical_member_gaps and
                              not generator_gap)
            gap_status = ("partial" if spec.generator_status == GeneratorStatus.PARTIAL
                          else "unsupported")
            candidate_status = (
                "bounded" if (candidate_done and
                              kind == CompletenessKind.ENUMERABLE and
                              unattributed_uncertainty)
                else qualified)
            candidate_dim = self._dimension(
                candidate_status if candidate_done else
                (gap_status if generator_gap else "incomplete"),
                candidate_done, candidate_done and universe_exhaustive,
                (["generator status is %s" % spec.generator_status.value]
                 if generator_gap else [])
                + (["candidate generation state is %s" % universe["candidate_generation_state"]]
                   if not generation_done else [])
                + ([generation_certificate_reason]
                   if not generation_certificate_ok and
                   generation_certificate_reason else [])
                + (["%d universe member(s) lack candidates" % len(member_gaps)]
                   if member_gaps else [])
                + (["%d superseded-universe member(s) were not carried forward" %
                    len(historical_member_gaps)] if historical_member_gaps else []))

            candidates = self._db.execute(
                "SELECT * FROM candidates WHERE universe_id=?",
                (universe["universe_id"],)).fetchall()
            all_class_candidates = self._db.execute(
                "SELECT c.* FROM candidates c JOIN universes u "
                "ON u.universe_id=c.universe_id WHERE c.analysis_id=? "
                "AND c.class_id=?", (analysis_id, class_id)).fetchall()
            open_candidates = [r["candidate_id"] for r in all_class_candidates
                               if not self._candidate_effectively_resolved(r)]
            resolution_done = candidate_done and not open_candidates
            resolution_dim = self._dimension(
                "complete" if resolution_done else "incomplete", resolution_done,
                resolution_done and universe_exhaustive,
                (["%d candidate(s) remain unresolved" % len(open_candidates)]
                 if open_candidates else ([] if candidate_done else
                                          ["candidate generation is incomplete"])))

            class_required_runtime = spec.runtime_strategy in {
                RuntimeStrategy.REQUIRED_CRUCIBLE,
                RuntimeStrategy.SCHEDULED_CRUCIBLE,
                RuntimeStrategy.EXTERNAL_EVALUATION,
                RuntimeStrategy.EXTERNAL_ENVIRONMENT,
            }
            dynamic_runtime_ids = \
                self._dynamic_runtime_obligation_candidate_ids(
                    analysis_id, class_id)
            runtime_obligation_ids = self._runtime_obligation_candidate_ids(
                analysis_id, class_id)
            required_runtime = bool(
                class_required_runtime or dynamic_runtime_ids)
            runtime_gaps = []
            if required_runtime:
                # Runtime evidence is candidate-bound, and supersession never
                # erases a candidate obligation.  Resolution already ranges
                # over ``all_class_candidates`` above; applying a narrower
                # current-generation query here could make an old candidate
                # disappear from the runtime dimension after re-enumeration.
                if not all_class_candidates and universe["applicable"]:
                    runtime_gaps.append("applicable runtime class has no durable candidates")
                for candidate_id in runtime_obligation_ids:
                    attempts = self._db.execute(
                        "SELECT * FROM runtime_experiments WHERE candidate_id=? "
                        "ORDER BY created_at,experiment_id",
                        (candidate_id,)).fetchall()
                    if not any(self._runtime_row_is_admissible(attempt)
                               for attempt in attempts):
                        runtime_gaps.append(candidate_id)
            runtime_done = not required_runtime or not runtime_gaps
            runtime_reasons = (
                ["%d runtime obligation(s) lack admissible matched evidence" %
                 len(runtime_gaps)] if runtime_gaps else [])
            if dynamic_runtime_ids and runtime_gaps:
                runtime_reasons.append(
                    "candidate-level runtime obligations: %s" %
                    ", ".join(runtime_gaps[:8]))
            runtime_dim = self._dimension(
                "not-required" if not required_runtime else
                ("complete" if runtime_done else "incomplete"),
                runtime_done, runtime_done and (not required_runtime or universe_exhaustive),
                runtime_reasons)

            fp_state = universe["fixed_point_state"]
            prerequisite_dimensions = {
                "universe": universe_dim, "candidate": candidate_dim,
                "resolution": resolution_dim, "runtime": runtime_dim,
            }
            fp_valid, fp_reason = self._fixed_point_witness_is_current(
                universe, prerequisites=prerequisite_dimensions)
            fp_done = (fp_state == FixedPointState.CONVERGED.value and fp_valid)
            fp_dim = self._dimension(
                "complete" if fp_done else
                ("bounded" if fp_state == FixedPointState.BOUND_EXHAUSTED.value
                 else "incomplete"), fp_done, fp_done and universe_exhaustive,
                [] if fp_done else (["fixed-point state is %s" % fp_state] +
                                    ([fp_reason] if fp_reason else [])))

            return {
                "class_id": class_id, "class_name": spec.name,
                "class_role": spec.class_role.value,
                "completeness_kind": kind.value,
                "universe_id": universe["universe_id"],
                "generation": universe["generation"],
                "repository": repository,
                "universe": universe_dim,
                "candidate": candidate_dim,
                "resolution": resolution_dim,
                "runtime": runtime_dim,
                "fixed_point": fp_dim,
            }

    def _analysis_commitment(self, analysis_id: str) -> Dict[str, Any]:
        """Merkle-style roots for every verdict/obligation-bearing ledger row."""
        analysis = self._one(
            "SELECT * FROM analyses WHERE analysis_id=?", (analysis_id,))
        if not analysis:
            raise LedgerError("unknown analysis %s" % analysis_id)

        queries = {
            "repository_files": (
                "SELECT * FROM repository_files WHERE analysis_id=? "
                "ORDER BY path", (analysis_id,)),
            "universes": (
                "SELECT * FROM universes WHERE analysis_id=? "
                "ORDER BY class_id,generation,universe_id", (analysis_id,)),
            "universe_members": (
                "SELECT m.* FROM universe_members m JOIN universes u "
                "ON u.universe_id=m.universe_id WHERE u.analysis_id=? "
                "ORDER BY m.universe_id,m.member_id", (analysis_id,)),
            "fixed_point_rounds": (
                "SELECT * FROM fixed_point_rounds WHERE analysis_id=? "
                "ORDER BY universe_id,round_number,round_id", (analysis_id,)),
            "candidates": (
                "SELECT * FROM candidates WHERE analysis_id=? "
                "ORDER BY class_id,candidate_id", (analysis_id,)),
            "evidence_packets": (
                "SELECT * FROM evidence_packets WHERE analysis_id=? "
                "ORDER BY candidate_id,expansion_index,packet_id", (analysis_id,)),
            "events": (
                "SELECT * FROM events WHERE analysis_id=? "
                "ORDER BY created_at,event_id", (analysis_id,)),
            "model_calls": (
                "SELECT * FROM model_calls WHERE analysis_id=? "
                "ORDER BY call_id", (analysis_id,)),
            "runtime_experiments": (
                "SELECT * FROM runtime_experiments WHERE analysis_id=? "
                "ORDER BY experiment_id", (analysis_id,)),
            "memory_facts": (
                "SELECT * FROM memory_facts WHERE analysis_id=? "
                "ORDER BY fact_id", (analysis_id,)),
            "evaluation_observations": (
                "SELECT * FROM evaluation_observations WHERE analysis_id=? "
                "ORDER BY truth_key", (analysis_id,)),
        }
        table_roots: Dict[str, Dict[str, Any]] = {}
        for table, (sql, args) in queries.items():
            rows = []
            for row in self._db.execute(sql, args).fetchall():
                item = dict(row)
                # Wall-clock timestamps do not alter a verdict or obligation.
                # Everything else—including witnesses, proof roots, merge
                # lineage, attempts and states—is committed.
                item.pop("created_at", None)
                item.pop("updated_at", None)
                rows.append(item)
            table_roots[table] = {
                "count": len(rows), "root": digest_value(rows)}
        artifact = json.loads(analysis["artifact_json"])
        analysis_payload = {
            key: analysis[key] for key in (
                "analysis_id", "artifact_id", "identity_json",
                "discovery_state", "discovery_witness")}
        return {
            "analysis_identity_root": digest_value(analysis_payload),
            "repository_manifest_digest": artifact.get("manifest_digest", ""),
            "artifact_id": analysis["artifact_id"],
            "tables": table_roots,
        }

    def completeness_snapshot(self, analysis_id: str) -> Dict[str, Any]:
        classes = [self.class_completeness(analysis_id, cid)
                   for cid in sorted(CLASS_SPECS)]
        summary = {}
        for dimension in COMPLETENESS_DIMENSIONS:
            rows = [c[dimension] for c in classes]
            summary[dimension] = {
                "complete_classes": sum(1 for r in rows if r["complete"]),
                "exhaustive_classes": sum(1 for r in rows if r["exhaustive"]),
                "total_classes": len(rows),
                "complete": all(r["complete"] for r in rows),
                "exhaustive": all(r["exhaustive"] for r in rows),
            }
        snapshot = {
            "schema": LEDGER_SCHEMA, "analysis_id": analysis_id,
            "artifact_id": self._one(
                "SELECT artifact_id FROM analyses WHERE analysis_id=?",
                (analysis_id,))["artifact_id"],
            "commitment": self._analysis_commitment(analysis_id),
            "dimensions": summary, "classes": classes,
            "metrics": self.metrics(analysis_id),
        }
        snapshot["snapshot_digest"] = coverage_snapshot_digest(snapshot)
        return snapshot

    def unresolved_obligations(self, analysis_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM candidates WHERE analysis_id=? "
                "ORDER BY class_id,created_at,candidate_id",
                (analysis_id,)).fetchall()
            return [dict(r) for r in rows
                    if not self._candidate_effectively_resolved(r)]

    def event_history(self, entity_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._db.execute(
                "SELECT * FROM events WHERE entity_id=? ORDER BY created_at,event_id",
                (entity_id,)).fetchall()]
