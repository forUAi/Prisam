"""Conservative planning and orchestration for candidate-bound runtime work.

``RuntimeWorker`` is the durable delivery boundary.  This module deliberately
does not create a second attempt protocol: it decides whether an immutable
candidate already carries a defensible matched experiment, turns that plan
into the one canonical :class:`~prism.protocol.ExecutionRequest`, and delegates
all plan-before-I/O, archive, recovery and resolution work to ``RuntimeWorker``.

The current Crucible 1.1 bridge can attest one deliberately bounded class-2
profile: an exact self-contained Python ``subprocess.run`` subject and a pinned
baseline/probe/matched-control runner.  Every other profile remains
uninterpreted and therefore inadmissible under ``ExecutionResponse``'s existing
security gate.  This planner does not weaken that gate.  Its purpose is to
prevent a weaker failure one stage earlier: dispatching a generic probe that is
unrelated to the durable candidate and later mistaking its output for candidate
evidence.

Only a plan embedded in the candidate's immutable member evidence may run.
The plan must name baseline, probe and matched negative-control arms; hold the
stimulus constant between probe and control; vary the security mechanism; bind
the same observable/runtime/capture schema across all arms; and cite concrete
candidate evidence outside the plan itself.  A content-addressed binding
manifest is injected into the harness before ``RuntimeWorker`` computes the
request and execution identities.

Absent, malformed, unsupported and scheduled plans are durable unresolved
states.  Repeating the same rejection does not churn the candidate through
requeue/lease/error cycles, and no rejection path calls the transport.
"""
from __future__ import annotations

import copy
import json
import re
import uuid
from dataclasses import dataclass, fields
from pathlib import PurePosixPath
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .identity import canonical_json, digest_value
from .ledger import (
    RESUMABLE_STATES,
    SUBSTANTIVE_RESOLUTION_STATES,
    CandidateState,
    Ledger,
)
from .protocol import (
    ExecutionRequest,
    HarnessPackage,
    NetworkPolicy,
    ResourceLimits,
)
from .registry import (
    CLASS_SPECS,
    RuntimeStrategy,
    RuntimeSupport,
)
from .runtime_worker import RuntimeWorker, RuntimeWorkerOutcome


RUNTIME_PLAN_SCHEMA = "prism-candidate-runtime-plan/1"
RUNTIME_PLAN_BINDING_SCHEMA = "prism-runtime-plan-binding/1"
RUNTIME_PLAN_REJECTION_SCHEMA = "prism-runtime-plan-rejection/1"

_REQUIRED_MATCHED_INVARIANTS = frozenset({
    "artifact-identity",
    "candidate-subject",
    "runtime-configuration",
    "observable",
    "capture-schema",
})
_REQUIRED_CAPTURES = frozenset({
    "baseline_observation",
    "probe_observation",
    "control_observation",
})
_REQUIRED_EVIDENCE = frozenset({
    "exact-subject-identity",
    "matched-baseline-probe-control",
    "capture-integrity",
    "cleanup-attestation",
})
_STRICT_CAPABILITIES = (
    "memory", "pids", "disk", "network-policy",
)
_RESERVED_MANIFEST = ".prism/runtime-plan.json"
_DIGEST = re.compile(r"^[0-9a-f]{64}$")

_PLAN_KEYS = frozenset({
    "schema", "class_id", "runtime_profile", "planner", "mechanism",
    "candidate_evidence_pointers", "matched_invariants", "control_difference",
    "arms", "harness", "expected_captures", "evidence_requirements",
    "limits", "network", "timeout_sec",
})
_ARM_KEYS = frozenset({
    "arm_id", "purpose", "stimulus_digest", "mechanism_digest",
    "observable_digest", "runtime_configuration_digest",
    "capture_schema_digest",
})
_HARNESS_KEYS = frozenset({
    "language", "entrypoint", "files", "build_files", "install",
})
_NETWORK_KEYS = frozenset({"mode", "allowlist", "justification"})
_ARM_PURPOSES = {
    "baseline": "instrumentation-baseline",
    "probe": "candidate-probe",
    "control": "matched-negative-control",
}
_TRANSIENT_RUNTIME_STATES = frozenset({
    CandidateState.ERROR.value,
    CandidateState.TIMED_OUT.value,
    CandidateState.MALFORMED_RESPONSE.value,
    CandidateState.CANCELLED.value,
    CandidateState.ENVIRONMENT_REQUIRED.value,
})


class RuntimePlanningError(ValueError):
    """An embedded plan cannot be interpreted without weakening its claim."""


@dataclass(frozen=True)
class RuntimePlan:
    """A validated request template plus its exact candidate provenance."""

    analysis_id: str
    artifact_id: str
    candidate_id: str
    class_id: int
    universe_id: str
    universe_generation: int
    member_id: str
    candidate_evidence_digest: str
    member_evidence_digest: str
    candidate_payload_digest: str
    runtime_profile: str
    planner_id: str
    planner_version: str
    mechanism: str
    plan_digest: str
    binding_digest: str
    request: ExecutionRequest


@dataclass(frozen=True)
class RuntimePlanDecision:
    candidate_id: str
    class_id: int
    status: str                 # ready | unsupported | invalid
    code: str
    reason: str
    decision_digest: str
    plan: Optional[RuntimePlan] = None


@dataclass(frozen=True)
class RuntimeOrchestrationOutcome:
    candidate_id: str
    class_id: int
    status: str
    candidate_state: str
    reason: str
    decision_digest: str = ""
    plan_digest: str = ""
    experiment_id: str = ""
    attempt_id: str = ""
    attempt_state: str = ""
    outcome: str = ""
    admissible: bool = False


@dataclass(frozen=True)
class RuntimeBatchOutcome:
    analysis_id: str
    eligible_total: int
    outcomes: Tuple[RuntimeOrchestrationOutcome, ...]
    unprocessed_candidate_ids: Tuple[str, ...]


def _strict_keys(value: Mapping[str, Any], allowed: frozenset,
                 label: str) -> None:
    extra = sorted(set(value) - set(allowed))
    if extra:
        raise RuntimePlanningError(
            "%s contains unsupported field(s): %s" % (label, extra))


def _nonempty_string(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuntimePlanningError("%s must be a non-empty string" % label)
    return value.strip()


def _sha256(value: Any, label: str) -> str:
    value = _nonempty_string(value, label)
    if not _DIGEST.fullmatch(value):
        raise RuntimePlanningError("%s must be a lowercase SHA-256 digest" % label)
    return value


def _string_list(value: Any, label: str, *, nonempty: bool = True) -> List[str]:
    if not isinstance(value, list) or any(
            not isinstance(item, str) or not item.strip() for item in value):
        raise RuntimePlanningError("%s must be a list of non-empty strings" % label)
    out = [item.strip() for item in value]
    if nonempty and not out:
        raise RuntimePlanningError("%s must not be empty" % label)
    if len(out) != len(set(out)):
        raise RuntimePlanningError("%s contains duplicate values" % label)
    return out


def _safe_path(value: Any, label: str) -> str:
    value = _nonempty_string(value, label)
    if "\\" in value or "\x00" in value:
        raise RuntimePlanningError("%s is not a portable relative path" % label)
    path = PurePosixPath(value)
    if path.is_absolute() or any(
            part in {"", ".", ".."} for part in path.parts):
        raise RuntimePlanningError("%s is not a safe relative path" % label)
    return str(path)


def _json_pointer(document: Any, pointer: str) -> Any:
    if not pointer.startswith("/") or pointer == "/":
        raise RuntimePlanningError(
            "candidate evidence pointer must be a non-root JSON pointer")
    current = document
    for encoded in pointer[1:].split("/"):
        token_chars: List[str] = []
        index = 0
        while index < len(encoded):
            char = encoded[index]
            if char != "~":
                token_chars.append(char)
                index += 1
                continue
            if index + 1 >= len(encoded) or encoded[index + 1] not in "01":
                raise RuntimePlanningError(
                    "candidate evidence pointer is not canonical: %s" % pointer)
            token_chars.append("~" if encoded[index + 1] == "0" else "/")
            index += 2
        token = "".join(token_chars)
        if _pointer_token(token) != encoded:
            raise RuntimePlanningError(
                "candidate evidence pointer is not canonical: %s" % pointer)
        if isinstance(current, dict) and token in current:
            current = current[token]
        elif (isinstance(current, list) and token.isdigit() and
                (token == "0" or not token.startswith("0")) and
                int(token) < len(current)):
            current = current[int(token)]
        else:
            raise RuntimePlanningError(
                "candidate evidence pointer does not resolve: %s" % pointer)
    return current


def _pointer_token(value: Any) -> str:
    return str(value).replace("~", "~0").replace("/", "~1")


def _walk_json(value: Any, pointer: str = ""):
    """Yield every reconstructable JSON subtree with its canonical pointer."""
    yield value, pointer
    if isinstance(value, dict):
        for key, child in value.items():
            child_pointer = pointer + "/" + _pointer_token(key)
            yield from _walk_json(child, child_pointer)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from _walk_json(child, pointer + "/" + str(index))


def _candidate_evidence_subtree(member_payload: Any, evidence_digest: str) \
        -> Tuple[Any, str]:
    """Locate the one retained subtree committed by candidate and member.

    A member payload is a provenance envelope in several canonical producers;
    its ``evidence_digest`` commits either that whole envelope or one exact
    nested evidence value.  Runtime authority belongs only to that committed
    value.  Equal copies at multiple pointers are rejected because there would
    be no unique provenance path for the executable plan.
    """
    matches = [
        (value, pointer) for value, pointer in _walk_json(member_payload)
        if digest_value(value) == evidence_digest
    ]
    if not matches:
        raise RuntimePlanningError(
            "candidate/member evidence identity is not reconstructable")
    if len(matches) != 1:
        raise RuntimePlanningError(
            "candidate/member evidence identity has multiple retained subtrees")
    return matches[0]


def _embedded_plan(evidence_payload: Any) \
        -> Tuple[Optional[Mapping[str, Any]], str]:
    """Return the sole plan anywhere inside the committed evidence subtree.

    Every ``runtime_plan`` occurrence counts, including malformed and nested
    occurrences.  Ignoring a non-object or an identical second copy would make
    executable authority depend on traversal order.
    """
    found: List[Tuple[Any, str]] = []
    for value, pointer in _walk_json(evidence_payload):
        if not isinstance(value, dict):
            continue
        for key, child in value.items():
            if key == "runtime_plan":
                found.append((child, pointer + "/runtime_plan"))
    if len(found) > 1:
        raise RuntimePlanningError(
            "candidate evidence contains multiple runtime plans")
    if not found:
        return None, ""
    raw_plan, pointer = found[0]
    if not isinstance(raw_plan, dict):
        raise RuntimePlanningError("runtime_plan must be an object")
    return raw_plan, pointer


def _bound_plan_digest(binding: Mapping[str, Any],
                       request: ExecutionRequest) -> str:
    if request.harness is None:
        raise RuntimePlanningError("bound runtime plan lacks a harness")
    return digest_value({
        "schema": RUNTIME_PLAN_BINDING_SCHEMA,
        "binding": dict(binding),
        "harness_digest": request.harness.digest(),
        "request_template": request.dict(),
    })


class RuntimePlanner:
    """Validate a candidate-embedded matched plan without changing the ledger."""

    def __init__(self, ledger: Ledger):
        self.ledger = ledger

    def _analysis(self, analysis_id: str) -> Dict[str, Any]:
        with self.ledger._lock:
            row = self.ledger._one(
                "SELECT * FROM analyses WHERE analysis_id=?", (analysis_id,))
        if not row:
            raise RuntimePlanningError("candidate analysis does not exist")
        return dict(row)

    @staticmethod
    def _decision(context: Mapping[str, Any], status: str, code: str,
                  reason: str, plan: Optional[RuntimePlan] = None
                  ) -> RuntimePlanDecision:
        identity = {
            "schema": RUNTIME_PLAN_REJECTION_SCHEMA,
            "analysis_id": context["analysis_id"],
            "candidate_id": context["candidate_id"],
            "class_id": context["class_id"],
            "universe_id": context["universe_id"],
            "member_id": context["member_id"],
            "candidate_evidence_digest": context["evidence_digest"],
            "member_evidence_digest": context["member_evidence_digest"],
            "candidate_payload_digest": digest_value(context["member_payload"]),
            "status": status,
            "code": code,
            "reason": reason,
            "plan_digest": plan.plan_digest if plan else "",
        }
        return RuntimePlanDecision(
            candidate_id=str(context["candidate_id"]),
            class_id=int(context["class_id"]), status=status, code=code,
            reason=reason, decision_digest=digest_value(identity), plan=plan)

    def plan(self, candidate_id: str) -> RuntimePlanDecision:
        context = self.ledger.candidate_context(candidate_id)
        class_id = int(context["class_id"])
        spec = CLASS_SPECS[class_id]

        # Candidate identity contains an evidence digest, while the member is
        # what retains the bytes.  Refuse orchestration unless those two
        # bindings agree and the retained payload actually reconstructs that
        # digest.  Otherwise a perfectly formed runtime plan could be attached
        # to evidence other than the evidence which created the candidate.
        retained = context["member_payload"]
        if context["evidence_digest"] != context["member_evidence_digest"]:
            return self._decision(
                context, "invalid", "candidate_evidence_binding_invalid",
                "candidate/member evidence identity is not reconstructable")
        try:
            evidence_payload, evidence_pointer = _candidate_evidence_subtree(
                retained, str(context["evidence_digest"]))
        except RuntimePlanningError as exc:
            return self._decision(
                context, "invalid", "candidate_evidence_binding_invalid",
                str(exc))

        # Structural plan cardinality is part of evidence integrity, not a
        # runtime-capability preference.  A malformed or ambiguous occurrence
        # is invalid even when the registry would later reject this class;
        # an occurrence outside ``evidence_payload`` is deliberately invisible.
        try:
            raw_plan, local_plan_pointer = _embedded_plan(evidence_payload)
        except RuntimePlanningError as exc:
            return self._decision(
                context, "invalid", "candidate_plan_invalid", str(exc))
        if raw_plan is None:
            return self._decision(
                context, "unsupported", "candidate_plan_absent",
                "candidate evidence contains no exact matched runtime plan")

        if spec.runtime_strategy not in {
                RuntimeStrategy.OPTIONAL_CRUCIBLE,
                RuntimeStrategy.REQUIRED_CRUCIBLE,
                RuntimeStrategy.SCHEDULED_CRUCIBLE}:
            return self._decision(
                context, "unsupported", "runtime_strategy_not_crucible",
                "class %d uses %s, not candidate-bound Crucible execution" %
                (class_id, spec.runtime_strategy.value))
        if spec.runtime_strategy == RuntimeStrategy.SCHEDULED_CRUCIBLE:
            return self._decision(
                context, "unsupported", "scheduled_execution_unsupported",
                "protocol 1.1/RuntimeWorker cannot execute or attest a schedule")
        if spec.runtime_support == RuntimeSupport.NOT_IMPLEMENTED:
            return self._decision(
                context, "unsupported", "registry_runtime_not_implemented",
                "the canonical registry marks runtime profile %r not implemented" %
                spec.runtime_profile)
        if spec.runtime_support == RuntimeSupport.EXTERNAL_REQUIRED:
            return self._decision(
                context, "unsupported", "external_runtime_required",
                "the class requires evidence from an external environment")

        try:
            plan_pointer = evidence_pointer + local_plan_pointer
            plan = self._validate_plan(
                context, raw_plan, plan_pointer, local_plan_pointer,
                evidence_payload, spec)
        except RuntimePlanningError as exc:
            return self._decision(
                context, "invalid", "candidate_plan_invalid", str(exc))
        return self._decision(
            context, "ready", "candidate_plan_valid",
            "candidate carries an exact matched runtime plan", plan)

    def _validate_plan(self, context: Mapping[str, Any],
                       raw_plan: Mapping[str, Any], plan_pointer: str,
                       local_plan_pointer: str, evidence_payload: Any,
                       spec: Any) -> RuntimePlan:
        _strict_keys(raw_plan, _PLAN_KEYS, "runtime plan")
        required = set(_PLAN_KEYS) - {
            "evidence_requirements", "limits", "network", "timeout_sec"}
        missing = sorted(required - set(raw_plan))
        if missing:
            raise RuntimePlanningError(
                "runtime plan missing required field(s): %s" % missing)
        if raw_plan.get("schema") != RUNTIME_PLAN_SCHEMA:
            raise RuntimePlanningError(
                "runtime plan schema must be %s" % RUNTIME_PLAN_SCHEMA)
        if (not isinstance(raw_plan.get("class_id"), int) or
                isinstance(raw_plan.get("class_id"), bool) or
                int(raw_plan["class_id"]) != int(context["class_id"])):
            raise RuntimePlanningError(
                "runtime plan class does not match its candidate")
        if raw_plan.get("runtime_profile") != spec.runtime_profile:
            raise RuntimePlanningError(
                "runtime plan profile does not match the canonical registry")

        planner = raw_plan.get("planner")
        if not isinstance(planner, dict) or set(planner) != {"id", "version"}:
            raise RuntimePlanningError(
                "runtime plan planner must contain exactly id and version")
        planner_id = _nonempty_string(planner["id"], "planner.id")
        planner_version = _nonempty_string(
            planner["version"], "planner.version")
        mechanism = _nonempty_string(raw_plan.get("mechanism"), "mechanism")
        if raw_plan.get("control_difference") != "security-mechanism":
            raise RuntimePlanningError(
                "matched control must differ by the security mechanism")

        invariants = frozenset(_string_list(
            raw_plan.get("matched_invariants"), "matched_invariants"))
        if invariants != _REQUIRED_MATCHED_INVARIANTS:
            raise RuntimePlanningError(
                "matched_invariants must be exactly %s" %
                sorted(_REQUIRED_MATCHED_INVARIANTS))

        evidence_pointers = _string_list(
            raw_plan.get("candidate_evidence_pointers"),
            "candidate_evidence_pointers")
        for pointer in evidence_pointers:
            if (pointer == local_plan_pointer or
                    pointer.startswith(local_plan_pointer + "/") or
                    local_plan_pointer.startswith(pointer + "/")):
                raise RuntimePlanningError(
                    "runtime plan cannot cite itself as candidate evidence")
            value = _json_pointer(evidence_payload, pointer)
            if value in (None, "", [], {}):
                raise RuntimePlanningError(
                    "candidate evidence pointer resolves to an empty value: %s" %
                    pointer)

        arms = raw_plan.get("arms")
        if not isinstance(arms, dict) or set(arms) != set(_ARM_PURPOSES):
            raise RuntimePlanningError(
                "runtime plan requires exactly baseline, probe and control arms")
        parsed_arms: Dict[str, Dict[str, str]] = {}
        for name in ("baseline", "probe", "control"):
            arm = arms[name]
            if not isinstance(arm, dict):
                raise RuntimePlanningError("%s arm must be an object" % name)
            _strict_keys(arm, _ARM_KEYS, "%s arm" % name)
            missing_arm = sorted(set(_ARM_KEYS) - set(arm))
            if missing_arm:
                raise RuntimePlanningError(
                    "%s arm missing field(s): %s" % (name, missing_arm))
            parsed = {
                "arm_id": _nonempty_string(
                    arm["arm_id"], "%s.arm_id" % name),
                "purpose": _nonempty_string(
                    arm["purpose"], "%s.purpose" % name),
            }
            if parsed["purpose"] != _ARM_PURPOSES[name]:
                raise RuntimePlanningError(
                    "%s arm purpose must be %s" %
                    (name, _ARM_PURPOSES[name]))
            for key in sorted(_ARM_KEYS - {"arm_id", "purpose"}):
                parsed[key] = _sha256(
                    arm[key], "%s.%s" % (name, key))
            parsed_arms[name] = parsed
        arm_ids = [parsed_arms[name]["arm_id"] for name in parsed_arms]
        if len(arm_ids) != len(set(arm_ids)):
            raise RuntimePlanningError("runtime arm ids must be distinct")
        probe, control = parsed_arms["probe"], parsed_arms["control"]
        if probe["stimulus_digest"] != control["stimulus_digest"]:
            raise RuntimePlanningError(
                "probe/control must use the same stimulus; arbitrary payload "
                "changes are not a matched negative control")
        if probe["mechanism_digest"] == control["mechanism_digest"]:
            raise RuntimePlanningError(
                "probe/control must differ in the security mechanism")
        for key in ("observable_digest", "runtime_configuration_digest",
                    "capture_schema_digest"):
            values = {parsed_arms[name][key] for name in parsed_arms}
            if len(values) != 1:
                raise RuntimePlanningError(
                    "all runtime arms must share %s" % key)

        captures = _string_list(
            raw_plan.get("expected_captures"), "expected_captures")
        missing_captures = sorted(_REQUIRED_CAPTURES - set(captures))
        if missing_captures:
            raise RuntimePlanningError(
                "matched runtime plan lacks arm capture(s): %s" %
                missing_captures)
        extras = _string_list(
            raw_plan.get("evidence_requirements", []),
            "evidence_requirements", nonempty=False)
        evidence_requirements = sorted(_REQUIRED_EVIDENCE | set(extras))

        harness_value = raw_plan.get("harness")
        if not isinstance(harness_value, dict):
            raise RuntimePlanningError("harness must be an object")
        _strict_keys(harness_value, _HARNESS_KEYS, "harness")
        harness_missing = sorted(
            {"language", "entrypoint", "files"} - set(harness_value))
        if harness_missing:
            raise RuntimePlanningError(
                "harness missing field(s): %s" % harness_missing)
        language = _nonempty_string(harness_value["language"], "harness.language")
        entrypoint = _safe_path(
            harness_value["entrypoint"], "harness.entrypoint")
        files_value = harness_value.get("files", {})
        build_files_value = harness_value.get("build_files", {})
        if not isinstance(files_value, dict) or not isinstance(
                build_files_value, dict):
            raise RuntimePlanningError(
                "harness files/build_files must be path-to-text objects")
        harness_files: Dict[str, str] = {}
        build_files: Dict[str, str] = {}
        for label, source, target in (
                ("files", files_value, harness_files),
                ("build_files", build_files_value, build_files)):
            for path, body in source.items():
                safe = _safe_path(path, "harness.%s path" % label)
                if not isinstance(body, str):
                    raise RuntimePlanningError(
                        "harness.%s[%s] must be text" % (label, safe))
                if safe in target:
                    raise RuntimePlanningError(
                        "harness contains duplicate path %s" % safe)
                target[safe] = body
        if _RESERVED_MANIFEST in harness_files or \
                _RESERVED_MANIFEST in build_files:
            raise RuntimePlanningError(
                "harness may not supply the reserved runtime binding manifest")
        overlap = sorted(set(harness_files) & set(build_files))
        if overlap:
            raise RuntimePlanningError(
                "harness files/build_files overlap: %s" % overlap)
        if entrypoint not in harness_files and entrypoint not in build_files:
            raise RuntimePlanningError(
                "harness entrypoint is not present in declared bytes")
        install = harness_value.get("install", [])
        if install not in (None, []):
            raise RuntimePlanningError(
                "strict candidate runtime plans cannot request install commands")

        timeout = raw_plan.get("timeout_sec", 120)
        if (not isinstance(timeout, int) or isinstance(timeout, bool) or
                timeout <= 0 or timeout > 3600):
            raise RuntimePlanningError(
                "timeout_sec must be an integer between 1 and 3600")
        limit_value = raw_plan.get("limits", {})
        if not isinstance(limit_value, dict):
            raise RuntimePlanningError("limits must be an object")
        limit_names = {field.name for field in fields(ResourceLimits)}
        extra_limits = sorted(set(limit_value) - limit_names)
        if extra_limits:
            raise RuntimePlanningError(
                "limits contain unsupported field(s): %s" % extra_limits)
        if any(not isinstance(value, int) or isinstance(value, bool) or value <= 0
               for value in limit_value.values()):
            raise RuntimePlanningError("every runtime limit must be a positive integer")
        limits = ResourceLimits(**limit_value)
        if limits.build_step_wall_sec > timeout:
            raise RuntimePlanningError(
                "build_step_wall_sec cannot exceed timeout_sec")

        network_value = raw_plan.get("network", {"mode": "none"})
        if not isinstance(network_value, dict):
            raise RuntimePlanningError("network must be an object")
        _strict_keys(network_value, _NETWORK_KEYS, "network")
        mode = network_value.get("mode", "none")
        allowlist = network_value.get("allowlist", [])
        justification = network_value.get("justification", "")
        if mode not in {"none", "loopback"}:
            raise RuntimePlanningError(
                "strict candidate runtime supports only none or loopback network")
        if not isinstance(allowlist, list) or allowlist:
            raise RuntimePlanningError(
                "strict candidate runtime does not support network allowlists")
        if mode == "loopback" and not isinstance(justification, str):
            raise RuntimePlanningError("network justification must be text")
        if mode == "loopback" and not justification.strip():
            raise RuntimePlanningError(
                "loopback runtime requires an attributable justification")
        network = NetworkPolicy(
            mode=str(mode), allowlist=[], justification=str(justification))

        analysis = self._analysis(str(context["analysis_id"]))
        if analysis["artifact_id"] == "":
            raise RuntimePlanningError("analysis lacks artifact identity")
        binding = {
            "schema": RUNTIME_PLAN_BINDING_SCHEMA,
            "analysis_id": context["analysis_id"],
            "artifact_id": analysis["artifact_id"],
            "candidate_id": context["candidate_id"],
            "class_id": context["class_id"],
            "universe_id": context["universe_id"],
            "universe_generation": context["universe_generation"],
            "universe_definition_digest": context["universe_definition_digest"],
            "member_id": context["member_id"],
            "member_key": context["member_key"],
            "candidate_key": context["candidate_key"],
            "candidate_evidence_digest": context["evidence_digest"],
            "member_evidence_digest": context["member_evidence_digest"],
            "candidate_payload_digest": digest_value(context["member_payload"]),
            "runtime_plan_pointer": plan_pointer,
            "runtime_plan_digest": digest_value(raw_plan),
            "runtime_profile": spec.runtime_profile,
            "planner": {"id": planner_id, "version": planner_version},
            "mechanism": mechanism,
            "candidate_evidence_pointers": evidence_pointers,
            "matched_invariants": sorted(invariants),
            "control_difference": "security-mechanism",
            "arms": parsed_arms,
            "expected_captures": captures,
            "evidence_requirements": evidence_requirements,
        }
        binding_digest = digest_value(binding)
        binding["binding_digest"] = binding_digest
        harness_files[_RESERVED_MANIFEST] = canonical_json(binding)

        total_bytes = sum(len(value.encode("utf-8")) for value in (
            list(harness_files.values()) + list(build_files.values())))
        if total_bytes > limits.disk_mb * 1024 * 1024:
            raise RuntimePlanningError(
                "declared harness bytes exceed the runtime disk limit")
        package = HarnessPackage(
            language=language, entrypoint=entrypoint,
            files=harness_files, build_files=build_files, install=[])
        request = ExecutionRequest(
            experiment_id="", finding_id="", class_id=int(context["class_id"]),
            repo_digest="", workspace_digest="", language=language,
            harness=package, limits=limits, network=network,
            expected_captures=captures,
            evidence_requirements=evidence_requirements,
            candidate_id=str(context["candidate_id"]),
            repair_attempts=0,
            required_capabilities=list(_STRICT_CAPABILITIES),
            timeout_sec=timeout,
        )
        return RuntimePlan(
            analysis_id=str(context["analysis_id"]),
            artifact_id=str(analysis["artifact_id"]),
            candidate_id=str(context["candidate_id"]), class_id=int(context["class_id"]),
            universe_id=str(context["universe_id"]),
            universe_generation=int(context["universe_generation"]),
            member_id=str(context["member_id"]),
            candidate_evidence_digest=str(context["evidence_digest"]),
            member_evidence_digest=str(context["member_evidence_digest"]),
            candidate_payload_digest=digest_value(context["member_payload"]),
            runtime_profile=str(spec.runtime_profile), planner_id=planner_id,
            planner_version=planner_version, mechanism=mechanism,
            plan_digest=_bound_plan_digest(binding, request),
            binding_digest=binding_digest, request=request)


class RuntimeOrchestrator:
    """Route only validated plans into ``RuntimeWorker`` and expose every gap."""

    def __init__(self, ledger: Ledger, worker: RuntimeWorker, *,
                 planner: Optional[RuntimePlanner] = None,
                 owner: str = "runtime-orchestrator",
                 lease_token: Optional[str] = None):
        if worker.ledger is not ledger:
            raise RuntimePlanningError(
                "runtime planner and worker must share one Coverage Ledger")
        if not owner:
            raise RuntimePlanningError("runtime orchestrator owner is required")
        self.ledger = ledger
        self.worker = worker
        self.planner = planner or RuntimePlanner(ledger)
        # Keep stable work-family attribution separate from the unique token
        # which owns/fences a concrete lease. Two concurrent orchestrators
        # must never adopt one another's active plan-rejection lease merely
        # because they share the same configured role.
        self.owner = owner
        token = lease_token if lease_token is not None else uuid.uuid4().hex
        if not isinstance(token, str) or not token or ":" in token:
            raise RuntimePlanningError(
                "runtime orchestrator lease_token must be non-empty and colon-free")
        self.lease_token = token
        self.lease_owner = owner + ":" + token

    @staticmethod
    def _worker_outcome(result: RuntimeWorkerOutcome,
                        decision: RuntimePlanDecision) \
            -> RuntimeOrchestrationOutcome:
        return RuntimeOrchestrationOutcome(
            candidate_id=result.candidate_id, class_id=decision.class_id,
            status=result.status, candidate_state=result.candidate_state,
            reason=result.reason, decision_digest=decision.decision_digest,
            plan_digest=decision.plan.plan_digest if decision.plan else "",
            experiment_id=result.experiment_id, attempt_id=result.attempt_id,
            attempt_state=result.attempt_state, outcome=result.outcome,
            admissible=result.admissible)

    def _rejection_already_recorded(
            self, candidate_id: str, decision_digest: str) -> bool:
        for event in reversed(self.ledger.event_history(candidate_id)):
            try:
                payload = json.loads(event.get("payload_json") or "{}")
            except (TypeError, ValueError):
                continue
            if (isinstance(payload, dict) and
                    payload.get("schema") == RUNTIME_PLAN_REJECTION_SCHEMA and
                    payload.get("decision_digest") == decision_digest):
                return True
        return False

    def _record_rejection(
            self, decision: RuntimePlanDecision) -> RuntimeOrchestrationOutcome:
        target = (CandidateState.ERROR if decision.status == "invalid"
                  else CandidateState.UNSUPPORTED)
        row = self.ledger.candidate(decision.candidate_id)
        if self._rejection_already_recorded(
                decision.candidate_id, decision.decision_digest):
            return RuntimeOrchestrationOutcome(
                candidate_id=decision.candidate_id, class_id=decision.class_id,
                status=decision.status, candidate_state=str(row["state"]),
                reason=decision.reason,
                decision_digest=decision.decision_digest)
        if row["state"] in SUBSTANTIVE_RESOLUTION_STATES:
            return RuntimeOrchestrationOutcome(
                candidate_id=decision.candidate_id, class_id=decision.class_id,
                status="already_terminal", candidate_state=str(row["state"]),
                reason="candidate was resolved before runtime planning",
                decision_digest=decision.decision_digest)
        if row["state"] == CandidateState.RUNTIME_PENDING.value:
            return RuntimeOrchestrationOutcome(
                candidate_id=decision.candidate_id, class_id=decision.class_id,
                status="blocked", candidate_state=str(row["state"]),
                reason=("candidate has a durable runtime attempt which must be "
                        "recovered before a plan rejection can be recorded"),
                decision_digest=decision.decision_digest)
        if row["state"] == CandidateState.LEASED.value:
            if row["lease_owner"] != self.lease_owner:
                return RuntimeOrchestrationOutcome(
                    candidate_id=decision.candidate_id,
                    class_id=decision.class_id, status="busy",
                    candidate_state=str(row["state"]),
                    reason="candidate is leased by another worker",
                    decision_digest=decision.decision_digest)
            leased = row
        else:
            if (row["state"] in RESUMABLE_STATES or
                    row["state"] == CandidateState.RESOLVED_DUPLICATE.value):
                row = self.ledger.requeue(
                    decision.candidate_id,
                    reason="record content-addressed runtime plan rejection",
                    idempotency_key="runtime-plan-requeue:%s:%s:%s" % (
                        decision.candidate_id, row["state"],
                        decision.decision_digest))
            if row["state"] != CandidateState.PLANNED.value:
                return RuntimeOrchestrationOutcome(
                    candidate_id=decision.candidate_id,
                    class_id=decision.class_id, status="blocked",
                    candidate_state=str(row["state"]),
                    reason="candidate state cannot record runtime plan rejection",
                    decision_digest=decision.decision_digest)
            leased = self.ledger.lease_candidate(
                decision.candidate_id, self.lease_owner,
                idempotency_key="runtime-plan-rejection-lease:%s:%s:%s" % (
                    decision.candidate_id, decision.decision_digest,
                    self.lease_owner))
        payload = {
            "schema": RUNTIME_PLAN_REJECTION_SCHEMA,
            "decision_digest": decision.decision_digest,
            "status": decision.status,
            "code": decision.code,
            "reason": decision.reason,
            "not_a_safety_claim": True,
            "transport_called": False,
        }
        updated = self.ledger.transition_candidate(
            decision.candidate_id, target, actor_kind="worker",
            actor_id=self.owner, payload=payload,
            expected_lease_owner=self.lease_owner,
            expected_attempt_count=int(leased["attempt_count"]),
            idempotency_key="runtime-plan-rejection:%s:%s:%s" % (
                decision.candidate_id, target.value,
                decision.decision_digest))
        return RuntimeOrchestrationOutcome(
            candidate_id=decision.candidate_id, class_id=decision.class_id,
            status=decision.status, candidate_state=str(updated["state"]),
            reason=decision.reason,
            decision_digest=decision.decision_digest)

    def _verify_bound_plan(self, decision: RuntimePlanDecision) -> None:
        """Re-derive planner output immediately before RuntimeWorker sees it.

        ``RuntimePlan`` is frozen but contains the mutable protocol dataclass and
        harness dictionaries.  Revalidation closes that mutability seam and
        also prevents a caller-supplied planner implementation from bypassing
        the canonical candidate-embedded planner.
        """
        plan = decision.plan
        if plan is None:
            raise RuntimePlanningError("ready decision lacks a runtime plan")
        # Never let an injected planner be its own trust root.  Re-run the
        # canonical validator against the immutable ledger bytes and require
        # all three content commitments to agree before inspecting the mutable
        # request object supplied by the caller.
        canonical = RuntimePlanner(self.ledger).plan(decision.candidate_id)
        if canonical.status != "ready" or canonical.plan is None:
            raise RuntimePlanningError(
                "fresh canonical runtime planning no longer accepts the plan")
        digest_mismatches = []
        if decision.decision_digest != canonical.decision_digest:
            digest_mismatches.append("decision_digest")
        if plan.plan_digest != canonical.plan.plan_digest:
            digest_mismatches.append("plan_digest")
        if plan.binding_digest != canonical.plan.binding_digest:
            digest_mismatches.append("binding_digest")
        if digest_mismatches:
            raise RuntimePlanningError(
                "caller planner differs from fresh canonical planning: %s" %
                digest_mismatches)
        context = self.ledger.candidate_context(decision.candidate_id)
        expected = {
            "analysis_id": str(context["analysis_id"]),
            "candidate_id": str(context["candidate_id"]),
            "class_id": int(context["class_id"]),
            "universe_id": str(context["universe_id"]),
            "universe_generation": int(context["universe_generation"]),
            "member_id": str(context["member_id"]),
            "candidate_evidence_digest": str(context["evidence_digest"]),
            "member_evidence_digest": str(context["member_evidence_digest"]),
            "candidate_payload_digest": digest_value(context["member_payload"]),
        }
        wrong = [name for name, value in expected.items()
                 if getattr(plan, name) != value]
        if wrong:
            raise RuntimePlanningError(
                "bound runtime plan candidate identity changed: %s" % wrong)
        with self.ledger._lock:
            analysis = self.ledger._one(
                "SELECT artifact_id FROM analyses WHERE analysis_id=?",
                (plan.analysis_id,))
        if not analysis or plan.artifact_id != analysis["artifact_id"]:
            raise RuntimePlanningError(
                "bound runtime plan artifact identity changed")
        request = plan.request
        if request.harness is None:
            raise RuntimePlanningError("bound runtime request lacks a harness")
        if (request.candidate_id != plan.candidate_id or
                request.class_id != plan.class_id or
                request.language != request.harness.language):
            raise RuntimePlanningError(
                "bound runtime request candidate/class/language changed")
        premature = [name for name in (
            "experiment_id", "finding_id", "repo_digest", "workspace_digest",
            "analysis_id", "attempt_id", "artifact_id", "subject_digest",
            "harness_digest", "execution_digest",
        ) if getattr(request, name)]
        if premature:
            raise RuntimePlanningError(
                "planner pre-populated attempt-dependent identity: %s" % premature)
        try:
            raw_manifest = request.harness.files[_RESERVED_MANIFEST]
            binding = json.loads(raw_manifest)
        except (KeyError, TypeError, ValueError) as exc:
            raise RuntimePlanningError(
                "bound harness runtime manifest is absent or malformed") from exc
        if not isinstance(binding, dict) or \
                binding.get("schema") != RUNTIME_PLAN_BINDING_SCHEMA:
            raise RuntimePlanningError(
                "bound harness runtime manifest schema changed")
        supplied_binding_digest = binding.get("binding_digest")
        digest_payload = dict(binding)
        digest_payload.pop("binding_digest", None)
        if (supplied_binding_digest != digest_value(digest_payload) or
                supplied_binding_digest != plan.binding_digest):
            raise RuntimePlanningError(
                "bound harness runtime manifest digest changed")
        manifest_expected = {
            "analysis_id": plan.analysis_id,
            "artifact_id": plan.artifact_id,
            "candidate_id": plan.candidate_id,
            "class_id": plan.class_id,
            "universe_id": plan.universe_id,
            "universe_generation": plan.universe_generation,
            "member_id": plan.member_id,
            "candidate_evidence_digest": plan.candidate_evidence_digest,
            "member_evidence_digest": plan.member_evidence_digest,
            "candidate_payload_digest": plan.candidate_payload_digest,
            "runtime_profile": plan.runtime_profile,
            "mechanism": plan.mechanism,
        }
        manifest_wrong = [name for name, value in manifest_expected.items()
                          if binding.get(name) != value]
        if manifest_wrong:
            raise RuntimePlanningError(
                "bound harness runtime manifest identity changed: %s" %
                manifest_wrong)
        if _bound_plan_digest(binding, request) != plan.plan_digest:
            raise RuntimePlanningError(
                "bound runtime plan/request bytes changed after validation")

    @staticmethod
    def _invalid_bound_decision(
            decision: RuntimePlanDecision, reason: str
            ) -> RuntimePlanDecision:
        decision_digest = digest_value({
            "schema": RUNTIME_PLAN_REJECTION_SCHEMA,
            "candidate_id": decision.candidate_id,
            "class_id": decision.class_id,
            "status": "invalid",
            "code": "bound_plan_verification_failed",
            "reason": reason,
            "source_decision_digest": decision.decision_digest,
            "source_plan_digest": (
                decision.plan.plan_digest if decision.plan else ""),
        })
        return RuntimePlanDecision(
            candidate_id=decision.candidate_id, class_id=decision.class_id,
            status="invalid", code="bound_plan_verification_failed",
            reason=reason, decision_digest=decision_digest, plan=None)

    def process_candidate(self, candidate_id: str) \
            -> RuntimeOrchestrationOutcome:
        initial = self.ledger.candidate(candidate_id)
        if initial["state"] in SUBSTANTIVE_RESOLUTION_STATES:
            return RuntimeOrchestrationOutcome(
                candidate_id=candidate_id, class_id=int(initial["class_id"]),
                status="already_terminal", candidate_state=str(initial["state"]),
                reason="candidate is already resolved")
        decision = self.planner.plan(candidate_id)
        if decision.status != "ready" or decision.plan is None:
            return self._record_rejection(decision)
        try:
            self._verify_bound_plan(decision)
        except RuntimePlanningError as exc:
            return self._record_rejection(
                self._invalid_bound_decision(decision, str(exc)))
        # The manifest and every plan constraint have been checked before this
        # call. RuntimeWorker now owns candidate leasing, request identity,
        # durable pre-dispatch planning, execution and crash recovery.
        result = self.worker.process(copy.deepcopy(decision.plan.request))
        return self._worker_outcome(result, decision)

    def _recover_expired_runtime_leases(
            self, analysis_id: str) -> Tuple[str, ...]:
        """Reclaim deadlines and retain runtime-owned optional eligibility.

        The canonical reclaimed state is ``PLANNED``; retaining the exact IDs
        prevents an optional class from becoming indistinguishable from work
        that was never escalated to runtime.  Owner-scoped ledger recovery
        prevents this worker family from reclaiming model or other leases, and
        the ledger leaves every future deadline untouched.
        """
        owner_families = tuple(sorted({self.owner, self.worker.owner}))
        candidates = tuple(sorted({
            candidate_id for owner_family in owner_families
            for candidate_id in self.ledger.reclaim_expired_lease_ids(
                analysis_id, owner_family=owner_family)
        }))
        # A concurrent recovery may already have progressed an ID.  Preserve
        # it only when it is still in the reclaimed PLANNED state.
        return tuple(candidate_id for candidate_id in candidates
                     if self.ledger.candidate(candidate_id)["state"] ==
                     CandidateState.PLANNED.value)

    def eligible_candidate_ids(
            self, analysis_id: str, *, resume_runtime_work: bool = False,
            recovered_candidate_ids: Tuple[str, ...] = ()) -> Tuple[str, ...]:
        """Select durable runtime work without implicit attempt retries.

        Optional ``PLANNED`` work waits for an explicit escalation, except for
        runtime-owned leases just recovered by ``run_pending``.  Transient
        terminal attempt states are selected only on explicit resume and only
        when a runtime experiment proves that the state came from this stage.
        ``UNSUPPORTED`` and inconclusive considered-negative work are never
        automatically retried.
        """
        required_ids = [
            class_id for class_id, spec in CLASS_SPECS.items()
            if spec.runtime_strategy == RuntimeStrategy.REQUIRED_CRUCIBLE
        ]
        with self.ledger._lock:
            sql = (
                "SELECT candidate_id FROM candidates WHERE analysis_id=? AND "
                "(state IN (?,?)")
            args: List[Any] = [
                analysis_id, CandidateState.NEEDS_RUNTIME.value,
                CandidateState.RUNTIME_PENDING.value,
            ]
            if required_ids:
                sql += " OR (state=? AND class_id IN (%s))" % \
                    ",".join("?" for _ in required_ids)
                args.append(CandidateState.PLANNED.value)
                args.extend(required_ids)
            if resume_runtime_work:
                retry_states = sorted(_TRANSIENT_RUNTIME_STATES)
                sql += (
                    " OR (state IN (%s) AND EXISTS (SELECT 1 FROM "
                    "runtime_experiments r WHERE r.candidate_id="
                    "candidates.candidate_id))" %
                    ",".join("?" for _ in retry_states))
                args.extend(retry_states)
                legacy_runtime_sources = [
                    "EXISTS (SELECT 1 FROM runtime_experiments r WHERE "
                    "r.candidate_id=candidates.candidate_id)",
                    "EXISTS (SELECT 1 FROM events e WHERE "
                    "e.entity_type='candidate' AND "
                    "e.entity_id=candidates.candidate_id AND e.applied=1 "
                    "AND e.to_state IN (?,?))",
                ]
                legacy_args: List[Any] = [
                    CandidateState.RESOLVED_DUPLICATE.value,
                    CandidateState.NEEDS_RUNTIME.value,
                    CandidateState.RUNTIME_PENDING.value,
                ]
                if required_ids:
                    legacy_runtime_sources.append(
                        "class_id IN (%s)" %
                        ",".join("?" for _ in required_ids))
                    legacy_args.extend(required_ids)
                sql += " OR (state=? AND (%s))" % " OR ".join(
                    legacy_runtime_sources)
                args.extend(legacy_args)
            recovered = tuple(sorted(set(recovered_candidate_ids)))
            if recovered:
                sql += " OR candidate_id IN (%s)" % \
                    ",".join("?" for _ in recovered)
                args.extend(recovered)
            sql += ") ORDER BY class_id,created_at,candidate_id"
            rows = self.ledger._db.execute(sql, args).fetchall()
        return tuple(str(row["candidate_id"]) for row in rows)

    def run_pending(self, analysis_id: str, *, limit: int = 0,
                    resume_runtime_work: bool = False) \
            -> RuntimeBatchOutcome:
        if limit < 0:
            raise RuntimePlanningError("runtime batch limit cannot be negative")
        recovered = self._recover_expired_runtime_leases(analysis_id)
        candidate_ids = self.eligible_candidate_ids(
            analysis_id, resume_runtime_work=resume_runtime_work,
            recovered_candidate_ids=recovered)
        selected = candidate_ids[:limit] if limit else candidate_ids
        remaining = candidate_ids[len(selected):]
        outcomes: List[RuntimeOrchestrationOutcome] = []
        for candidate_id in selected:
            try:
                outcomes.append(self.process_candidate(candidate_id))
            except Exception as exc:
                # A per-candidate orchestration bug must not make later durable
                # obligations disappear from this batch's account.  The
                # candidate itself remains in its current unresolved state.
                row = self.ledger.candidate(candidate_id)
                outcomes.append(RuntimeOrchestrationOutcome(
                    candidate_id=candidate_id, class_id=int(row["class_id"]),
                    status="error", candidate_state=str(row["state"]),
                    reason="%s: %s" % (type(exc).__name__, str(exc))))
        return RuntimeBatchOutcome(
            analysis_id=analysis_id, eligible_total=len(candidate_ids),
            outcomes=tuple(outcomes),
            unprocessed_candidate_ids=tuple(remaining))
