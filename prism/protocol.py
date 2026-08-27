"""Versioned PRISM <-> CRUCIBLE execution protocol.

PRISM never executes an untrusted repository. It describes an experiment;
CRUCIBLE runs it under isolation and returns evidence. This module is the whole
of that contract: the request PRISM sends, the response it will accept, and the
validation that keeps an ill-formed or missing answer from turning into a
finding -- or, far worse, into silence.

The rule that shapes everything here: **no response may silently become "safe"**.
There is no `safe` outcome in the vocabulary. An executor that is unreachable,
times out, crashes, returns malformed JSON, or answers a question it was not
asked all resolve to an explicit non-safety outcome that the report must render.

Versioning is explicit and checked in both directions so that a newer CRUCIBLE
talking to an older PRISM fails loudly at the handshake instead of silently
dropping fields whose absence would read as "nothing happened".
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional, Tuple

PROTOCOL_VERSION = "1.1.0"

#: Versions this PRISM can talk to. Major must match; minor/patch may differ.
COMPATIBLE_MAJOR = 1


# --------------------------------------------------------------------------- #
# Outcome vocabulary
# --------------------------------------------------------------------------- #
OUTCOMES = (
    "proven_vulnerable",       # the experiment reproduced the vulnerability
    "structurally_injectable", # structure permits it; runtime did not confirm
    "not_reproduced",          # ran, did not reproduce -- NOT "safe"
    "inconclusive",            # ran, cannot decide
    "unsupported",             # executor cannot run this experiment at all
    "failed",                  # build or harness error
    "executor_unavailable",    # no executor reachable
    "contained_violation",     # the guest tried to breach containment
)

#: Outcomes that assert a vulnerability exists.
POSITIVE_OUTCOMES = {"proven_vulnerable"}

#: Outcomes that assert nothing about safety. Every one of these must be
#: rendered as an open question, never folded into a clean result.
NON_SAFETY_OUTCOMES = {
    "structurally_injectable", "not_reproduced", "inconclusive",
    "unsupported", "failed", "executor_unavailable", "contained_violation",
}

BUILD_STATUSES = ("built", "cached", "skipped", "failed", "unsupported")
EXEC_STATUSES = ("completed", "timeout", "killed", "crashed", "refused",
                 "not_attempted")
TERMINATION_STATES = ("clean", "timeout_kill", "policy_kill", "oom", "crashed",
                      "not_started")
CLEANUP_STATES = ("cleaned", "partial", "leaked", "not_attempted")


class ProtocolError(ValueError):
    """The peer sent something this version cannot safely interpret."""


# --------------------------------------------------------------------------- #
# Request
# --------------------------------------------------------------------------- #
@dataclass
class ResourceLimits:
    wall_clock_sec: int = 60
    cpu_sec: int = 30
    memory_mb: int = 2048
    pids: int = 64
    disk_mb: int = 512
    max_output_bytes: int = 1 << 20
    #: Limits CRUCIBLE actually exposes natively. CPU-seconds and aggregate
    #: output remain outer-adapter obligations until the response attests them.
    cpu_pct: int = 100
    build_step_wall_sec: int = 120


@dataclass
class NetworkPolicy:
    #: "none" is the default and the only one that needs no justification.
    mode: str = "none"                       # none | loopback | allowlist
    allowlist: List[str] = field(default_factory=list)
    justification: str = ""

    def validate(self) -> None:
        if self.mode not in ("none", "loopback", "allowlist"):
            raise ProtocolError(f"unknown network mode {self.mode!r}")
        if self.mode == "allowlist" and not self.allowlist:
            raise ProtocolError("allowlist mode with an empty allowlist")
        if self.mode != "none" and not self.justification:
            raise ProtocolError(
                "network access beyond 'none' requires a justification recorded "
                "in the request, so the evidence trail explains why the "
                "experiment was allowed to reach the network")


@dataclass
class HarnessPackage:
    """The code CRUCIBLE will run. PRISM generates it; PRISM never runs it."""
    language: str
    entrypoint: str
    files: Dict[str, str] = field(default_factory=dict)   # relpath -> content
    build_files: Dict[str, str] = field(default_factory=dict)
    install: List[str] = field(default_factory=list)

    def digest(self) -> str:
        blob = json.dumps({"l": self.language, "e": self.entrypoint,
                           "f": self.files, "b": self.build_files,
                           "i": self.install}, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class Schedule:
    """A concurrency schedule for Tier C. Empty for sequential experiments."""
    seed: int = 0
    events: List[Dict[str, Any]] = field(default_factory=list)
    max_context_switches: int = 0
    replay_of: str = ""                       # digest of a schedule being replayed

    def digest(self) -> str:
        return hashlib.sha256(json.dumps(
            {"s": self.seed, "e": self.events,
             "m": self.max_context_switches}, sort_keys=True).encode()).hexdigest()


@dataclass
class ExecutionRequest:
    experiment_id: str
    finding_id: str
    class_id: int
    repo_digest: str
    workspace_digest: str
    language: str
    build: Dict[str, Any] = field(default_factory=dict)
    code_slice: Dict[str, str] = field(default_factory=dict)
    harness: Optional[HarnessPackage] = None
    schedule: Optional[Schedule] = None
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    expected_captures: List[str] = field(default_factory=list)
    evidence_requirements: List[str] = field(default_factory=list)
    # Security-resolution binding. Kept on this one request type so the live
    # bridge cannot grow a competing ad-hoc protocol. Legacy callers may use
    # validate(); only validate_security() is admissible for closing a durable
    # candidate.
    analysis_id: str = ""
    candidate_id: str = ""
    attempt_id: str = ""
    artifact_id: str = ""
    subject_digest: str = ""
    harness_digest: str = ""
    execution_digest: str = ""
    assertion_protocol: str = "prism-hazard-assertion/1"
    repair_attempts: int = 0
    cache_policy: str = "exact-execution-identity-only"
    required_capabilities: List[str] = field(default_factory=list)
    timeout_sec: int = 120
    protocol_version: str = PROTOCOL_VERSION

    def validate(self) -> None:
        missing = [f for f in ("experiment_id", "finding_id", "repo_digest",
                               "workspace_digest", "language")
                   if not getattr(self, f)]
        if missing:
            raise ProtocolError(f"request missing required fields: {missing}")
        if self.harness is None and not self.code_slice:
            raise ProtocolError(
                "request carries neither a harness nor a code slice: there is "
                "nothing for the executor to run")
        self.network.validate()
        if self.timeout_sec <= 0:
            raise ProtocolError("timeout_sec must be positive")
        if not self.expected_captures:
            raise ProtocolError(
                "expected_captures is empty, so no returned artifact could be "
                "checked against what the experiment was for")

    def digest(self) -> str:
        return hashlib.sha256(json.dumps(
            self.dict(), sort_keys=True, default=str).encode()).hexdigest()

    def dict(self) -> Dict[str, Any]:
        return asdict(self)

    def expected_execution_digest(self) -> str:
        """Identity of what will execute, excluding the self-referential field."""
        payload = self.dict()
        payload["execution_digest"] = ""
        # A transport retry is the same execution question. attempt_id remains
        # in the binding so evidence from another durable attempt cannot cross.
        return hashlib.sha256(json.dumps(
            payload, sort_keys=True, default=str).encode()).hexdigest()

    def bind_security_identity(self) -> None:
        """Populate derived harness/execution digests after all inputs are set."""
        if self.harness is not None:
            self.harness_digest = self.harness.digest()
        self.execution_digest = self.expected_execution_digest()

    def validate_security(self) -> None:
        """Stricter gate required before runtime may resolve a candidate."""
        self.validate()
        missing = [name for name in (
            "analysis_id", "candidate_id", "attempt_id", "artifact_id",
            "subject_digest", "harness_digest", "execution_digest",
            "assertion_protocol") if not getattr(self, name)]
        if missing:
            raise ProtocolError(
                "security-validation request missing identity fields: %s" % missing)
        if self.harness is None:
            raise ProtocolError(
                "security validation requires an explicit harness manifest; a "
                "free-form code slice is not an execution identity")
        if self.harness_digest != self.harness.digest():
            raise ProtocolError("harness digest does not match harness bytes")
        if self.execution_digest != self.expected_execution_digest():
            raise ProtocolError("execution digest does not match request inputs")
        if self.repair_attempts < 0:
            raise ProtocolError("repair_attempts cannot be negative")
        if self.cache_policy != "exact-execution-identity-only":
            raise ProtocolError(
                "security validation permits cache reuse only under exact "
                "execution identity")
        if not self.required_capabilities:
            raise ProtocolError(
                "security validation must name the executor capabilities it "
                "requires so unsupported limits cannot degrade silently")


# --------------------------------------------------------------------------- #
# Response
# --------------------------------------------------------------------------- #
@dataclass
class ResourceUse:
    wall_clock_sec: float = 0.0
    cpu_sec: float = 0.0
    peak_memory_mb: float = 0.0
    disk_written_mb: float = 0.0


@dataclass
class ExecutionResponse:
    experiment_id: str
    outcome: str
    executor: str = ""
    executor_version: str = ""
    image_version: str = ""
    build_status: str = "not_attempted"
    execution_status: str = "not_attempted"
    captured: Dict[str, Any] = field(default_factory=dict)
    concurrency_trace: List[Dict[str, Any]] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    resource_use: ResourceUse = field(default_factory=ResourceUse)
    policy_violations: List[str] = field(default_factory=list)
    termination: str = "not_started"
    cleanup: str = "not_attempted"
    evidence_hashes: Dict[str, str] = field(default_factory=dict)
    # Echoed security identity and matched-experiment observations. Empty on a
    # legacy response; validate_security() rejects emptiness.
    analysis_id: str = ""
    candidate_id: str = ""
    attempt_id: str = ""
    request_digest: str = ""
    artifact_id: str = ""
    subject_digest: str = ""
    harness_digest: str = ""
    execution_digest: str = ""
    assertion_protocol: str = ""
    baseline_status: str = ""
    probe_status: str = ""
    control_status: str = ""
    identity_verified: bool = False
    captures_verified: bool = False
    applied_capabilities: List[str] = field(default_factory=list)
    cleanup_report: Dict[str, Any] = field(default_factory=dict)
    cache_provenance: Dict[str, Any] = field(default_factory=dict)
    notes: str = ""
    protocol_version: str = PROTOCOL_VERSION

    # -------------------------------------------------------------- checks
    def validate(self, request: Optional[ExecutionRequest] = None) -> None:
        check_version(self.protocol_version)
        if self.outcome not in OUTCOMES:
            raise ProtocolError(
                f"unknown outcome {self.outcome!r}. There is deliberately no "
                f"'safe' outcome; permitted: {sorted(OUTCOMES)}")
        if self.build_status not in BUILD_STATUSES:
            raise ProtocolError(f"unknown build_status {self.build_status!r}")
        if self.execution_status not in EXEC_STATUSES:
            raise ProtocolError(f"unknown execution_status {self.execution_status!r}")
        if self.termination not in TERMINATION_STATES:
            raise ProtocolError(f"unknown termination {self.termination!r}")
        if self.cleanup not in CLEANUP_STATES:
            raise ProtocolError(f"unknown cleanup {self.cleanup!r}")
        if request is not None and self.experiment_id != request.experiment_id:
            raise ProtocolError(
                f"response is for experiment {self.experiment_id!r} but the "
                f"request was {request.experiment_id!r}: an answer to a "
                f"different question must not be attributed to this one")
        if self.outcome in POSITIVE_OUTCOMES:
            if self.execution_status != "completed":
                raise ProtocolError(
                    "proven_vulnerable requires execution_status 'completed'")
            if not self.evidence_hashes:
                raise ProtocolError(
                    "proven_vulnerable requires evidence hashes; a positive "
                    "claim with no evidence is not admissible")
            if request is not None:
                missing = [c for c in request.expected_captures
                           if c not in self.captured]
                if missing:
                    raise ProtocolError(
                        f"proven_vulnerable but expected captures are absent: "
                        f"{missing}")
        if self.policy_violations and self.outcome != "contained_violation":
            raise ProtocolError(
                f"policy violations reported ({self.policy_violations}) but "
                f"outcome is {self.outcome!r}; a containment breach must be "
                f"reported as contained_violation")

    @property
    def asserts_vulnerability(self) -> bool:
        return self.outcome in POSITIVE_OUTCOMES

    @property
    def asserts_safety(self) -> bool:
        """Always False. Kept explicit so a caller cannot invent the concept."""
        return False

    def verify_evidence(self, artifacts: Dict[str, bytes]) -> List[str]:
        """Names whose bytes do not match the hash the executor reported."""
        bad = []
        for name, want in self.evidence_hashes.items():
            got = artifacts.get(name)
            if got is None:
                bad.append(f"{name}: no artifact supplied")
                continue
            if hashlib.sha256(got).hexdigest() != want:
                bad.append(f"{name}: hash mismatch")
        return bad

    def verify_inline_evidence(self) -> List[str]:
        """Verify hashes for artifacts carried directly in the response JSON.

        ``stdout`` and ``stderr`` are protocol-level inline artifacts, not
        entries in ``captured``.  CRUCIBLE may hash them in addition to named
        security captures; treating those hashes as capture names made an
        otherwise exact stream hash unverifiable.
        """
        artifacts: Dict[str, bytes] = {}
        for name, value in self.captured.items():
            if isinstance(value, str):
                artifacts[name] = value.encode("utf-8")
            else:
                artifacts[name] = json.dumps(
                    value, sort_keys=True, separators=(",", ":"),
                    default=str).encode("utf-8")
        # These names are reserved by the wire schema. The dedicated fields
        # are authoritative even if an executor also emits same-named capture
        # keys, avoiding an ambiguous hash namespace.
        artifacts["stdout"] = self.stdout.encode("utf-8")
        artifacts["stderr"] = self.stderr.encode("utf-8")
        return self.verify_evidence(artifacts)

    def validate_security(self, request: ExecutionRequest) -> None:
        """Whether this response is admissible candidate-bound evidence.

        This still does not create a safety verdict. A considered negative is
        evidence about one matched experiment and remains ``not_reproduced``.
        """
        request.validate_security()
        self.validate(request)
        expected = {
            "analysis_id": request.analysis_id,
            "candidate_id": request.candidate_id,
            "attempt_id": request.attempt_id,
            "request_digest": request.digest(),
            "artifact_id": request.artifact_id,
            "subject_digest": request.subject_digest,
            "harness_digest": request.harness_digest,
            "execution_digest": request.execution_digest,
            "assertion_protocol": request.assertion_protocol,
        }
        wrong = [name for name, value in expected.items()
                 if getattr(self, name) != value]
        if wrong:
            raise ProtocolError(
                "security response identity mismatch: %s" % wrong)
        if not self.identity_verified:
            raise ProtocolError("executor did not attest the exact subject identity")
        missing_caps = sorted(set(request.required_capabilities) -
                              set(self.applied_capabilities))
        if missing_caps:
            raise ProtocolError("required executor capabilities not applied: %s" %
                                missing_caps)
        if self.cleanup != "cleaned" or not self.cleanup_report:
            raise ProtocolError("security response lacks a verified cleanup report")
        cleanup = self.cleanup_report
        if (cleanup.get("schema") != "crucible-cleanup-attestation/1" or
                cleanup.get("complete") is not True or
                cleanup.get("leak_observed") is not False or
                cleanup.get("adapter_workspace") != "removed" or
                cleanup.get("engine_cleanup") != "attested"):
            raise ProtocolError(
                "security response cleanup attestation is incomplete or leaked")
        if self.execution_status != "completed" or self.termination != "clean":
            raise ProtocolError(
                "security response did not complete with clean termination")
        cache = self.cache_provenance
        if cache.get("policy") != request.cache_policy:
            raise ProtocolError(
                "security response does not attest the requested cache policy")
        if (cache.get("enabled") is True and
                cache.get("exact_execution_identity_keyed") is not True):
            raise ProtocolError(
                "security response used a cache not keyed by exact execution identity")
        if self.baseline_status != "passed" or self.control_status != "passed":
            raise ProtocolError(
                "instrumentation baseline and matched negative control must pass")
        missing_captures = sorted(
            set(request.expected_captures) - set(self.captured))
        missing_hashes = sorted(
            set(request.expected_captures) - set(self.evidence_hashes))
        if missing_captures or missing_hashes:
            raise ProtocolError(
                "security response lacks required capture bytes/hashes: "
                f"captures={missing_captures}, hashes={missing_hashes}")
        bad_hashes = self.verify_inline_evidence()
        if bad_hashes:
            raise ProtocolError(
                "security response capture hash verification failed: %s" %
                bad_hashes)
        if not self.captures_verified:
            raise ProtocolError("executor did not attest capture completeness")
        if self.outcome == "proven_vulnerable":
            if self.probe_status != "hazard-observed":
                raise ProtocolError(
                    "positive outcome lacks a structured hazardous assertion")
        elif self.outcome == "not_reproduced":
            if self.probe_status != "considered-negative":
                raise ProtocolError(
                    "not_reproduced lacks the harness's considered-negative assertion")

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Versioning and (de)serialisation
# --------------------------------------------------------------------------- #
_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def check_version(version: str) -> Tuple[int, int, int]:
    m = _SEMVER.match(version or "")
    if not m:
        raise ProtocolError(f"unparseable protocol version {version!r}")
    major, minor, patch = (int(x) for x in m.groups())
    if major != COMPATIBLE_MAJOR:
        raise ProtocolError(
            f"protocol major version {major} is incompatible with this PRISM "
            f"(expects {COMPATIBLE_MAJOR}.x). Refusing rather than interpreting "
            f"fields whose meaning may have changed.")
    return major, minor, patch


def response_from_json(raw: str,
                       request: Optional[ExecutionRequest] = None
                       ) -> ExecutionResponse:
    """Parse and validate an executor response. Raises on anything ambiguous."""
    try:
        data = json.loads(raw)
    except Exception as e:
        raise ProtocolError(f"response is not JSON: {type(e).__name__}: {e}")
    if not isinstance(data, dict):
        raise ProtocolError(f"response is {type(data).__name__}, expected object")
    known = {f for f in ExecutionResponse.__dataclass_fields__}
    unknown = set(data) - known
    ru = data.pop("resource_use", None)
    resp = ExecutionResponse(**{k: v for k, v in data.items() if k in known
                                and k != "resource_use"})
    if isinstance(ru, dict):
        resp.resource_use = ResourceUse(**{
            k: v for k, v in ru.items()
            if k in ResourceUse.__dataclass_fields__})
    if unknown:
        # Forward compatibility: newer minor versions may add fields. Record
        # them rather than dropping them silently.
        resp.notes = (resp.notes + f" [unknown fields ignored: "
                                   f"{sorted(unknown)}]").strip()
    resp.validate(request)
    return resp


def unavailable(experiment_id: str, reason: str) -> ExecutionResponse:
    """The response PRISM synthesises when no executor answered."""
    return ExecutionResponse(
        experiment_id=experiment_id, outcome="executor_unavailable",
        execution_status="not_attempted", termination="not_started",
        cleanup="not_attempted",
        notes=f"{reason} This is not a safety verdict: nothing was executed.")
