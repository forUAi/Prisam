"""Durable candidate-bound runtime validation through the canonical protocol.

The worker is deliberately small in authority.  It may lease an existing raw
candidate, bind a caller-supplied harness to the analysis artifact, record the
attempt before executor I/O, and interpret a response through
``ExecutionResponse.validate_security``.  It cannot invent a candidate, weaken
the protocol, or turn an unavailable/incomplete experiment into a defence.

Crash safety is at-least-once before submission and at-most-once after it: a
crash after planning leaves a ``planned`` runtime row and a ``RUNTIME_PENDING``
candidate.  Replaying the same harness reuses the exact attempt identity.  A
response archived before a crash is committed on recovery without executing
the harness again, and a delivery-ambiguous submission is closed visibly.  A
crash after the runtime row is completed is reconciled from that immutable row.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import tempfile
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from .executor import ExecutorClient
from .identity import canonical_json, digest_value
from .ledger import (
    RESUMABLE_STATES,
    SUBSTANTIVE_RESOLUTION_STATES,
    CandidateState,
    InvalidTransition,
    Ledger,
    LedgerError,
    RUNTIME_ADMISSION_SCHEMA,
    RUNTIME_RESOLUTION_PROOF_SCHEMA,
)
from .protocol import (
    ExecutionRequest,
    ExecutionResponse,
    ProtocolError,
    response_from_json,
)


RUNTIME_ATTEMPT_ID_SCHEMA = "prism-runtime-attempt-identity/1"
RUNTIME_EVIDENCE_SCHEMA = "prism-runtime-evidence/1"
RUNTIME_PROOF_SCHEMA = RUNTIME_RESOLUTION_PROOF_SCHEMA
RUNTIME_SUBMISSION_GRACE_SEC = 30


class RuntimeWorkerError(RuntimeError):
    """A runtime request cannot be bound to its durable candidate."""


class RuntimeEvidenceError(RuntimeError):
    """Exact runtime evidence could not be archived durably."""


@dataclass(frozen=True)
class RuntimeWorkerOutcome:
    candidate_id: str
    candidate_state: str
    experiment_id: str
    attempt_id: str
    attempt_state: str
    outcome: str
    admissible: bool
    status: str
    reason: str


class RuntimeEvidenceArchive:
    """Mode-0600, content-verified sidecar for exact request/response JSON.

    The Coverage Ledger remains lifecycle and identity authority.  This archive
    makes a response reconstructable without adding unbounded stdout/stderr to
    the SQLite commitment.  A conflicting replay is rejected rather than
    overwriting evidence.
    """

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        os.makedirs(self.root, mode=0o700, exist_ok=True)

    def _path(self, experiment_id: str) -> str:
        return os.path.join(
            self.root, "runtime-%s.json" % digest_value(experiment_id))

    def contains(self, experiment_id: str) -> bool:
        """Whether a complete record was atomically published for an attempt."""
        return os.path.isfile(self._path(experiment_id))

    def put(self, request: ExecutionRequest, response: ExecutionResponse, *,
            raw_response: str = "") -> Tuple[str, str]:
        request_payload = request.dict()
        response_payload = response.dict()
        request_digest = digest_value(request_payload)
        response_digest = digest_value(response_payload)
        record = {
            "schema": RUNTIME_EVIDENCE_SCHEMA,
            "experiment_id": request.experiment_id,
            "analysis_id": request.analysis_id,
            "candidate_id": request.candidate_id,
            "attempt_id": request.attempt_id,
            "request_digest": request_digest,
            "response_digest": response_digest,
            "raw_response_sha256": hashlib.sha256(
                raw_response.encode("utf-8")).hexdigest(),
            "raw_response": raw_response,
            "request": request_payload,
            "response": response_payload,
        }
        body = canonical_json(record).encode("utf-8")
        path = self._path(request.experiment_id)
        fd = -1
        temporary_path = ""
        try:
            # Publish only a fully-written, fsynced inode.  Creating the final
            # pathname before writing made a host crash capable of leaving a
            # truncated record which then looked like an immutable conflict.
            fd, temporary_path = tempfile.mkstemp(
                prefix=".runtime-evidence-", suffix=".tmp", dir=self.root)
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(body)
                fh.flush()
                os.fsync(fh.fileno())
            try:
                # A same-filesystem hard link gives us atomic no-replace
                # publication.  Concurrent identical replays converge; a
                # conflicting replay never overwrites the first record.
                os.link(temporary_path, path)
            except FileExistsError:
                try:
                    with open(path, "rb") as fh:
                        existing = fh.read()
                except OSError as exc:
                    raise RuntimeEvidenceError(
                        "cannot read existing runtime evidence: %s" % exc) from exc
                if existing != body:
                    raise RuntimeEvidenceError(
                        "runtime experiment evidence cannot be rewritten")
            else:
                directory_fd = os.open(self.root, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        except RuntimeEvidenceError:
            raise
        except OSError as exc:
            raise RuntimeEvidenceError(
                "cannot publish runtime evidence durably: %s" % exc) from exc
        finally:
            if fd >= 0:
                os.close(fd)
            if temporary_path:
                try:
                    os.unlink(temporary_path)
                except FileNotFoundError:
                    temporary_path = ""
        return path, response_digest

    def get(self, experiment_id: str) -> Dict[str, Any]:
        path = self._path(experiment_id)
        try:
            with open(path, encoding="utf-8") as fh:
                record = json.load(fh)
        except (OSError, ValueError) as exc:
            raise RuntimeEvidenceError(
                "cannot load runtime evidence: %s" % exc) from exc
        if (not isinstance(record, dict) or
                record.get("schema") != RUNTIME_EVIDENCE_SCHEMA or
                record.get("experiment_id") != experiment_id or
                digest_value(record.get("request")) !=
                record.get("request_digest") or
                digest_value(record.get("response")) !=
                record.get("response_digest") or
                hashlib.sha256(str(record.get("raw_response", "")).encode(
                    "utf-8")).hexdigest() !=
                record.get("raw_response_sha256")):
            raise RuntimeEvidenceError("runtime evidence integrity check failed")
        return record


def _row_without_times(row: Mapping[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in row.items()
            if key not in {"created_at", "updated_at"}}


class RuntimeWorker:
    """Execute one bounded runtime hypothesis without losing its obligation."""

    def __init__(self, ledger: Ledger, executor: ExecutorClient, *,
                 owner: str = "runtime-worker",
                 lease_token: Optional[str] = None,
                 archive: Optional[RuntimeEvidenceArchive] = None,
                 fault_hook: Optional[Callable[..., None]] = None):
        if not owner:
            raise RuntimeWorkerError("runtime worker owner is required")
        if executor.retry.attempts != 1:
            raise RuntimeWorkerError(
                "durable runtime delivery requires exactly one transport "
                "attempt; retries are separate ledger attempts")
        self.ledger = ledger
        self.executor = executor
        # ``owner`` is stable actor/work-family attribution.  Actual leases use
        # a unique per-instance fencing identity so a replacement process never
        # adopts an active lease merely because it has the same role name.
        self.owner = owner
        token = lease_token if lease_token is not None else uuid.uuid4().hex
        if not isinstance(token, str) or not token or ":" in token:
            raise RuntimeWorkerError(
                "runtime lease_token must be a non-empty colon-free token")
        self.lease_token = token
        self.lease_owner = owner + ":" + token
        self.submission_claim = self.lease_owner
        if archive is None:
            ledger_path = os.fspath(ledger.path)
            if not ledger_path or ledger_path == ":memory:":
                raise RuntimeWorkerError(
                    "a file-backed ledger or explicit runtime evidence archive "
                    "is required for process-durable raw responses")
            # The default must be stable across worker processes.  A fresh
            # mkdtemp directory made archived responses undiscoverable to a
            # replacement worker and subject to unrelated temp cleanup.
            archive = RuntimeEvidenceArchive(
                os.path.abspath(ledger_path) + ".runtime-evidence")
        self.archive = archive
        self.fault_hook = fault_hook

    def _fault(self, point: str, **context: Any) -> None:
        if self.fault_hook is not None:
            self.fault_hook(point, **context)

    def _analysis(self, analysis_id: str) -> Dict[str, Any]:
        with self.ledger._lock:
            row = self.ledger._one(
                "SELECT * FROM analyses WHERE analysis_id=?", (analysis_id,))
        if not row:
            raise RuntimeWorkerError("candidate analysis does not exist")
        out = dict(row)
        try:
            out["artifact"] = json.loads(out["artifact_json"])
        except (TypeError, ValueError) as exc:
            raise RuntimeWorkerError(
                "analysis artifact identity is malformed") from exc
        return out

    def _runtime_rows(self, candidate_id: str) -> Tuple[Dict[str, Any], ...]:
        with self.ledger._lock:
            rows = self.ledger._db.execute(
                "SELECT * FROM runtime_experiments WHERE candidate_id=? "
                "ORDER BY created_at,experiment_id", (candidate_id,)).fetchall()
        return tuple(dict(row) for row in rows)

    @staticmethod
    def _expected_attempt(candidate: Mapping[str, Any],
                          attempt_number: int) -> Tuple[str, str]:
        attempt_id = digest_value({
            "schema": RUNTIME_ATTEMPT_ID_SCHEMA,
            "analysis_id": candidate["analysis_id"],
            "candidate_id": candidate["candidate_id"],
            "attempt_number": attempt_number,
        })
        return attempt_id, "prism-runtime-" + attempt_id[:24]

    @staticmethod
    def _set_exact(request: ExecutionRequest, name: str, value: str) -> None:
        supplied = getattr(request, name)
        if supplied and supplied != value:
            raise RuntimeWorkerError(
                "runtime request %s does not match the durable subject" % name)
        setattr(request, name, value)

    def _bind_request(self, template: ExecutionRequest,
                      candidate: Mapping[str, Any], attempt_number: int,
                      existing: Optional[Mapping[str, Any]] = None
                      ) -> ExecutionRequest:
        request = copy.deepcopy(template)
        analysis = self._analysis(candidate["analysis_id"])
        artifact = analysis["artifact"]
        manifest_digest = str(artifact.get("manifest_digest", ""))
        if not manifest_digest:
            raise RuntimeWorkerError(
                "analysis lacks a canonical artifact manifest digest")
        if request.candidate_id != candidate["candidate_id"]:
            raise RuntimeWorkerError(
                "runtime request does not name its durable candidate")
        if request.class_id != candidate["class_id"]:
            raise RuntimeWorkerError(
                "runtime request class does not match its candidate")
        if request.harness is None:
            raise RuntimeWorkerError(
                "runtime validation requires an explicit harness")
        if request.language != request.harness.language:
            raise RuntimeWorkerError(
                "runtime request language differs from its harness")
        supported_caps = {
            "memory", "pids", "disk", "network-policy"}
        if set(request.required_capabilities) != supported_caps:
            raise RuntimeWorkerError(
                "current Crucible requires exactly memory, pids, disk and "
                "network-policy capabilities")
        if (request.build or request.code_slice or request.harness.install or
                request.schedule is not None):
            raise RuntimeWorkerError(
                "current Crucible strict validation supports only an explicit "
                "self-contained harness without build/code-slice/install/schedule")
        if request.network.mode not in {"none", "loopback"}:
            raise RuntimeWorkerError(
                "current Crucible strict validation does not support allowlists")
        if request.repair_attempts != 0:
            raise RuntimeWorkerError(
                "security experiments cannot mutate the harness through repair")
        if request.limits.build_step_wall_sec > request.timeout_sec:
            raise RuntimeWorkerError(
                "build-step deadline cannot exceed the whole runtime deadline")

        attempt_id, experiment_id = self._expected_attempt(
            candidate, attempt_number)
        if existing is not None:
            attempt_id = str(existing["attempt_id"])
            experiment_id = str(existing["experiment_id"])
        harness_digest = request.harness.digest()
        exact = {
            "analysis_id": candidate["analysis_id"],
            "candidate_id": candidate["candidate_id"],
            "attempt_id": attempt_id,
            "experiment_id": experiment_id,
            "finding_id": candidate["candidate_id"],
            "artifact_id": analysis["artifact_id"],
            "subject_digest": manifest_digest,
            "repo_digest": manifest_digest,
            "workspace_digest": harness_digest,
        }
        for name, value in exact.items():
            self._set_exact(request, name, str(value))
        request.bind_security_identity()
        request.validate_security()
        if existing is not None:
            expected = {
                "request_digest": request.digest(),
                "artifact_id": request.artifact_id,
                "harness_digest": request.harness_digest,
                "execution_digest": request.execution_digest,
            }
            wrong = [name for name, value in expected.items()
                     if existing[name] != value]
            if wrong:
                raise RuntimeWorkerError(
                    "planned runtime attempt cannot be resumed with changed "
                    "inputs: %s" % wrong)
        return request

    def _prepare_candidate(self, candidate: Mapping[str, Any]) -> Dict[str, Any]:
        state = str(candidate["state"])
        if state == CandidateState.RUNTIME_PENDING.value:
            return dict(candidate)
        if state == CandidateState.LEASED.value:
            if candidate["lease_owner"] != self.lease_owner:
                raise InvalidTransition(
                    "candidate is leased by another runtime worker")
            leased = dict(candidate)
        else:
            if (state in RESUMABLE_STATES or
                    state == CandidateState.RESOLVED_DUPLICATE.value):
                candidate = self.ledger.requeue(
                    candidate["candidate_id"],
                    reason="retry explicit candidate-bound runtime validation",
                    idempotency_key="runtime-requeue:%s:%s:%s" % (
                        candidate["candidate_id"], state,
                        int(candidate["attempt_count"]) + 1))
            elif state != CandidateState.PLANNED.value:
                raise InvalidTransition(
                    "candidate state %s cannot enter runtime validation" % state)
            leased = self.ledger.lease_candidate(
                candidate["candidate_id"], self.lease_owner,
                idempotency_key="runtime-lease:%s:%s" % (
                    candidate["candidate_id"],
                    int(candidate["attempt_count"]) + 1))
        return self.ledger.transition_candidate(
            leased["candidate_id"], CandidateState.RUNTIME_PENDING,
            actor_kind="system", actor_id=self.owner,
            payload={"reason": "candidate-bound runtime experiment planned"},
            expected_lease_owner=self.lease_owner,
            expected_attempt_count=int(leased["attempt_count"]),
            idempotency_key="runtime-pending:%s:%s" % (
                leased["candidate_id"], leased["attempt_count"]))

    @staticmethod
    def _attempt_state(response: ExecutionResponse,
                       stats_before: Mapping[str, int],
                       stats_after: Mapping[str, int]) -> str:
        delta = {key: int(stats_after.get(key, 0)) -
                 int(stats_before.get(key, 0)) for key in stats_after}
        if delta.get("cancelled", 0) > 0:
            return "cancelled"
        if delta.get("protocol_errors", 0) > 0:
            return "malformed"
        if (response.execution_status == "timeout" or
                (delta.get("timeouts", 0) > 0 and
                 response.outcome == "executor_unavailable")):
            return "timeout"
        if response.outcome == "unsupported":
            return "unsupported"
        if response.outcome == "executor_unavailable":
            return "failed"
        if response.outcome == "failed":
            return "failed"
        return "completed"

    @staticmethod
    def _candidate_failure_state(attempt_state: str,
                                 outcome: str) -> CandidateState:
        if attempt_state == "timeout":
            return CandidateState.TIMED_OUT
        if attempt_state == "malformed":
            return CandidateState.MALFORMED_RESPONSE
        if attempt_state == "cancelled":
            return CandidateState.CANCELLED
        if attempt_state == "unsupported" or outcome == "unsupported":
            return CandidateState.UNSUPPORTED
        if outcome == "executor_unavailable":
            return CandidateState.ENVIRONMENT_REQUIRED
        if attempt_state == "failed" or outcome == "failed":
            return CandidateState.ERROR
        return CandidateState.RUNTIME_INCONCLUSIVE

    @staticmethod
    def _stats(executor: ExecutorClient) -> Dict[str, int]:
        return {name: int(getattr(executor.stats, name)) for name in (
            "sent", "ok", "transport_errors", "protocol_errors",
            "timeouts", "retries", "cancelled")}

    @staticmethod
    def _admissible(request: ExecutionRequest,
                    response: ExecutionResponse) -> bool:
        try:
            response.validate_security(request)
        except ProtocolError:
            return False
        return response.outcome in {"proven_vulnerable", "not_reproduced"}

    def _complete_response(self, request: ExecutionRequest,
                           response: ExecutionResponse, *,
                           attempt_state: str, archive_path: str,
                           response_digest: str) -> bool:
        """Commit the projection of an already-durable response to the ledger."""
        admissible = self._admissible(request, response)
        detail_payload = {
            "schema": RUNTIME_EVIDENCE_SCHEMA,
            "archive_path": archive_path,
            "response_digest": response_digest,
            "executor": response.executor,
            "executor_version": response.executor_version,
            "cleanup": response.cleanup,
            "termination": response.termination,
            "notes_digest": digest_value(response.notes),
        }
        admission_proof = ({
            "schema": RUNTIME_ADMISSION_SCHEMA,
            "archive_path": archive_path,
            "request": request.dict(),
            "response": response.dict(),
        } if admissible else None)
        self.ledger.complete_runtime_experiment(
            request.experiment_id, state=attempt_state,
            outcome=response.outcome, response_digest=response_digest,
            baseline_status=response.baseline_status,
            probe_status=response.probe_status,
            control_status=response.control_status,
            identity_verified=response.identity_verified,
            captures_verified=response.captures_verified,
            admissible=admissible,
            detail="" if admissible else canonical_json(detail_payload),
            admission_proof=admission_proof,
            submission_claim=self.submission_claim)
        return admissible

    @staticmethod
    def _submission_claim_seconds(request: ExecutionRequest) -> int:
        # ExecutorClient is required to use the request timeout.  The bounded
        # grace covers response parsing and durable archive publication; a
        # transport which ignores its timeout loses authority after this fence.
        return max(1, int(request.timeout_sec)) + RUNTIME_SUBMISSION_GRACE_SEC

    @staticmethod
    def _recovered_attempt_state(request: ExecutionRequest,
                                 response: ExecutionResponse,
                                 record: Mapping[str, Any]) -> str:
        """Reconstruct ExecutorClient's terminal class from archived bytes.

        Most states are response fields.  A malformed response is established
        by reparsing the exact transport bytes; timeout/cancellation are the
        two transport conditions represented by ExecutorClient's stable,
        synthetic response notes rather than by raw bytes.
        """
        raw = record.get("raw_response", "")
        if isinstance(raw, str) and raw:
            try:
                response_from_json(raw, request)
            except ProtocolError:
                return "malformed"
        if response.outcome == "executor_unavailable":
            if response.notes.startswith("Cancelled before the experiment"):
                return "cancelled"
            if "attempt(s): timeout:" in response.notes:
                return "timeout"
        return RuntimeWorker._attempt_state(response, {}, {})

    def _recover_archived_response(
            self, request: ExecutionRequest
            ) -> Tuple[ExecutionResponse, str, str]:
        """Load an atomically archived response for a submitted attempt."""
        record = self.archive.get(request.experiment_id)
        expected_identity = {
            "analysis_id": request.analysis_id,
            "candidate_id": request.candidate_id,
            "attempt_id": request.attempt_id,
        }
        if (record.get("request") != request.dict() or
                any(record.get(name) != value
                    for name, value in expected_identity.items())):
            raise RuntimeEvidenceError(
                "archived runtime evidence does not match the planned request")
        try:
            response = response_from_json(
                canonical_json(record["response"]), request)
        except (KeyError, ProtocolError, TypeError, ValueError) as exc:
            raise RuntimeEvidenceError(
                "archived runtime response cannot be reconstructed: %s" % exc
            ) from exc
        response_digest = digest_value(response.dict())
        if response_digest != record.get("response_digest"):
            raise RuntimeEvidenceError(
                "archived runtime response changed during reconstruction")
        return (
            response,
            self._recovered_attempt_state(request, response, record),
            response_digest,
        )

    def _finalize_candidate(self, row: Mapping[str, Any]) -> RuntimeWorkerOutcome:
        candidate = self.ledger.candidate(str(row["candidate_id"]))
        admissible = self.ledger.runtime_experiment_admissible(
            str(row["experiment_id"]))
        if candidate["state"] in SUBSTANTIVE_RESOLUTION_STATES:
            return RuntimeWorkerOutcome(
                candidate_id=candidate["candidate_id"],
                candidate_state=candidate["state"],
                experiment_id=str(row["experiment_id"]),
                attempt_id=str(row["attempt_id"]),
                attempt_state=str(row["state"]), outcome=str(row["outcome"]),
                admissible=admissible, status="already_terminal",
                reason="duplicate runtime delivery ignored")
        if candidate["state"] != CandidateState.RUNTIME_PENDING.value:
            raise InvalidTransition(
                "completed runtime attempt requires a RUNTIME_PENDING candidate")

        if admissible:
            if row["outcome"] == "proven_vulnerable":
                target = CandidateState.RESOLVED_VULNERABLE
                reason = "candidate hazard reproduced by admissible matched experiment"
            elif row["outcome"] == "not_reproduced":
                # A considered negative completes this runtime obligation but
                # bounds only one harness/environment.  It is not proof of a
                # repository defence and therefore cannot close resolution.
                target = CandidateState.RUNTIME_INCONCLUSIVE
                reason = (
                    "candidate-specific hypothesis was not reproduced by an "
                    "admissible considered-negative experiment; resolution "
                    "remains open because this is not a repository safety claim")
            else:
                raise LedgerError(
                    "ledger marked a non-canonical runtime outcome admissible")
            if target == CandidateState.RESOLVED_VULNERABLE:
                proof = {
                    "schema": RUNTIME_PROOF_SCHEMA,
                    "scope": "one candidate-bound matched experiment",
                    "not_a_repository_safety_claim": True,
                    "candidate_id": candidate["candidate_id"],
                    "analysis_id": candidate["analysis_id"],
                    "experiment": _row_without_times(row),
                }
                updated = self.ledger.transition_candidate(
                    candidate["candidate_id"], target,
                    actor_kind="executor", actor_id="crucible-protocol-1.1",
                    proof=proof, resolution_basis="runtime",
                    payload={"experiment_id": row["experiment_id"],
                             "outcome": row["outcome"]},
                    idempotency_key="runtime-resolution:%s:%s:%s" % (
                        candidate["candidate_id"], row["experiment_id"],
                        target.value))
                status = "resolved"
            else:
                updated = self.ledger.transition_candidate(
                    candidate["candidate_id"], target,
                    actor_kind="executor", actor_id="crucible-protocol-1.1",
                    payload={
                        "experiment_id": row["experiment_id"],
                        "outcome": row["outcome"],
                        "admissible": True,
                        "scope": "one candidate-bound matched experiment",
                        "not_a_repository_safety_claim": True,
                    },
                    idempotency_key="runtime-considered-negative:%s:%s" % (
                        candidate["candidate_id"], row["experiment_id"]))
                status = "outstanding"
        else:
            target = self._candidate_failure_state(
                str(row["state"]), str(row["outcome"]))
            updated = self.ledger.transition_candidate(
                candidate["candidate_id"], target,
                actor_kind="executor", actor_id="crucible-protocol-1.1",
                payload={
                    "experiment_id": row["experiment_id"],
                    "attempt_state": row["state"],
                    "outcome": row["outcome"],
                    "admissible": False,
                },
                idempotency_key="runtime-outstanding:%s:%s:%s" % (
                    candidate["candidate_id"], row["experiment_id"],
                    target.value))
            status = "outstanding"
            reason = (
                "runtime attempt did not satisfy the candidate-bound "
                "admissibility contract")
        return RuntimeWorkerOutcome(
            candidate_id=candidate["candidate_id"],
            candidate_state=updated["state"],
            experiment_id=str(row["experiment_id"]),
            attempt_id=str(row["attempt_id"]),
            attempt_state=str(row["state"]), outcome=str(row["outcome"]),
            admissible=admissible, status=status, reason=reason)

    def _submitted_elsewhere(
            self, row: Mapping[str, Any], reason: str) -> RuntimeWorkerOutcome:
        """Return a visible non-terminal result without duplicate executor I/O."""
        latest = self._runtime_rows(str(row["candidate_id"]))[-1]
        if latest["state"] not in {"planned", "submitted"}:
            return self._finalize_candidate(latest)
        candidate = self.ledger.candidate(str(row["candidate_id"]))
        return RuntimeWorkerOutcome(
            candidate_id=str(row["candidate_id"]),
            candidate_state=str(candidate["state"]),
            experiment_id=str(row["experiment_id"]),
            attempt_id=str(row["attempt_id"]),
            attempt_state=str(latest["state"]), outcome="", admissible=False,
            status="busy", reason=reason)

    def process(self, template: ExecutionRequest) -> RuntimeWorkerOutcome:
        candidate = self.ledger.candidate(template.candidate_id)
        if candidate["state"] in SUBSTANTIVE_RESOLUTION_STATES:
            rows = self._runtime_rows(template.candidate_id)
            if not rows:
                raise InvalidTransition(
                    "terminal candidate has no runtime attempt to replay")
            return self._finalize_candidate(rows[-1])

        rows = self._runtime_rows(template.candidate_id)
        current = rows[-1] if rows else None
        if (current is not None and
                current["state"] not in {"planned", "submitted"} and
                candidate["state"] == CandidateState.RUNTIME_PENDING.value):
            return self._finalize_candidate(current)

        if (candidate["state"] == CandidateState.RUNTIME_PENDING.value and
                current is not None and
                current["state"] in {"planned", "submitted"}):
            request = self._bind_request(
                template, candidate, int(candidate["attempt_count"]), current)
            planned = current
        else:
            attempt_number = (
                int(candidate["attempt_count"])
                if candidate["state"] in {
                    CandidateState.LEASED.value,
                    CandidateState.RUNTIME_PENDING.value,
                }
                else int(candidate["attempt_count"]) + 1)
            # Validate all request/identity inputs before changing queue state.
            request = self._bind_request(
                template, candidate, attempt_number)
            candidate = self._prepare_candidate(candidate)
            self._fault(
                "after_candidate_pending",
                candidate_id=request.candidate_id,
                experiment_id=request.experiment_id,
            )
            self.ledger.plan_runtime_experiment(
                experiment_id=request.experiment_id,
                analysis_id=request.analysis_id,
                candidate_id=request.candidate_id,
                attempt_id=request.attempt_id,
                request_digest=request.digest(),
                artifact_id=request.artifact_id,
                harness_digest=request.harness_digest,
                execution_digest=request.execution_digest)
            planned = self._runtime_rows(request.candidate_id)[-1]

        self._fault("after_plan", candidate_id=request.candidate_id,
                    experiment_id=request.experiment_id)
        if planned["state"] == "submitted":
            if self.archive.contains(request.experiment_id):
                if not self.ledger.reclaim_expired_runtime_submission(
                        request.experiment_id,
                        claim_token=self.submission_claim,
                        claim_seconds=self._submission_claim_seconds(request)):
                    return self._submitted_elsewhere(
                        planned,
                        "another live runtime worker owns the archived "
                        "submission; completion is fenced until claim expiry")
                # Publication precedes the SQLite terminal commit.  If the
                # process died in that gap, the exact immutable response is
                # sufficient to finish the same attempt without re-execution.
                response, attempt_state, response_digest = \
                    self._recover_archived_response(request)
                admissible = self._complete_response(
                    request, response, attempt_state=attempt_state,
                    archive_path=self.archive._path(request.experiment_id),
                    response_digest=response_digest)
                self._fault(
                    "after_runtime_complete",
                    candidate_id=request.candidate_id,
                    experiment_id=request.experiment_id,
                    admissible=admissible,
                )
                return self._finalize_candidate(
                    self._runtime_rows(request.candidate_id)[-1])
            # Delivery may already have reached the executor.  Re-sending the
            # same logical attempt could execute an untrusted harness twice or
            # race a live submitter.  Leave the durable submitted obligation
            # visible; an atomically archived response can be reconciled by a
            # later pass without re-execution.
            expired = self.ledger.expire_runtime_submission(
                request.experiment_id, recovery_token=self.submission_claim,
                reason=("submission claim expired without an atomically "
                        "archived response"))
            if expired:
                self._fault(
                    "after_submission_expiry",
                    candidate_id=request.candidate_id,
                    experiment_id=request.experiment_id)
                self._finalize_candidate(
                    self._runtime_rows(request.candidate_id)[-1])
                # This process call is itself explicit runtime work.  Once the
                # expired delivery has been durably abandoned and the candidate
                # made resumable, create a fresh attempt identity.
                return self.process(template)
            return self._submitted_elsewhere(
                planned,
                "runtime delivery has a live submission claim and no archived "
                "response; duplicate dispatch and premature failure are suppressed")
        if not self.ledger.submit_runtime_experiment(
                request.experiment_id, claim_token=self.submission_claim,
                claim_seconds=self._submission_claim_seconds(request)):
            return self._submitted_elsewhere(
                planned,
                "another runtime worker atomically claimed executor dispatch")
        self._fault("after_submit", candidate_id=request.candidate_id,
                    experiment_id=request.experiment_id)
        stats_before = self._stats(self.executor)
        try:
            response = self.executor.run_validation(request)
        except Exception as exc:
            self.ledger.complete_runtime_experiment(
                request.experiment_id, state="failed", outcome="failed",
                detail=canonical_json({
                    "schema": RUNTIME_EVIDENCE_SCHEMA,
                    "error_type": type(exc).__name__,
                    "error_digest": digest_value(str(exc)),
                }), submission_claim=self.submission_claim)
            return self._finalize_candidate(
                self._runtime_rows(request.candidate_id)[-1])
        stats_after = self._stats(self.executor)
        self._fault("after_executor", candidate_id=request.candidate_id,
                    experiment_id=request.experiment_id,
                    outcome=response.outcome)
        attempt_state = self._attempt_state(
            response, stats_before, stats_after)
        archive_path, response_digest = self.archive.put(
            request, response, raw_response=self.executor.last_raw_response)
        self._fault("after_archive", candidate_id=request.candidate_id,
                    experiment_id=request.experiment_id,
                    response_digest=response_digest)
        admissible = self._complete_response(
            request, response, attempt_state=attempt_state,
            archive_path=archive_path, response_digest=response_digest)
        self._fault("after_runtime_complete", candidate_id=request.candidate_id,
                    experiment_id=request.experiment_id,
                    admissible=admissible)
        result = self._finalize_candidate(
            self._runtime_rows(request.candidate_id)[-1])
        self._fault("after_candidate_complete", candidate_id=request.candidate_id,
                    experiment_id=request.experiment_id,
                    candidate_state=result.candidate_state)
        return result
