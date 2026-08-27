"""Bounded, candidate-derived command-injection runtime experiments.

This module is intentionally much narrower than the class-2 detector.  It can
derive a runtime experiment only when the immutable finite-SIR member names a
self-contained Python function containing one exact ``subprocess.run`` shell
sink of the form ``"echo " + <tainted-parameter>``.  Every other command
candidate remains a durable static/model obligation with no runtime plan.

The generated harness is a protocol artifact, not a second detector.  It runs
an instrumentation baseline, the exact copied subject function, and the same
subject/input with only ``subprocess.run`` replaced by an argv-separated
control.  Each arm runs in a fresh process.  The marker is the result of shell
arithmetic, so reflecting the payload cannot satisfy the hazard observation.

Crucible independently validates the fixed runner bytes, artifact manifest,
target AST, arm digests, explicit entrypoint plan, captures, and cleanup before
it may attest this profile.  Keeping the runner source constant is therefore a
security property: change it only together with Crucible's pinned digest.
"""
from __future__ import annotations

import ast
import hashlib
from dataclasses import asdict, dataclass, replace
from typing import Any, Dict, Mapping, Optional, Tuple

from .identity import ArtifactIdentity, canonical_json, digest_value
from .registry import CLASS_SPECS


COMMAND_EXPERIMENT_SCHEMA = "prism-command-injection-experiment/1"
COMMAND_CAPTURE_SCHEMA = "prism-command-injection-capture/1"
COMMAND_PLANNER_ID = "prism.runtime.command-injection"
COMMAND_PLANNER_VERSION = "1"
COMMAND_MECHANISM = "python-subprocess-run-shell-evaluation"
COMMAND_RUNNER_PATH = "runner.py"
COMMAND_SUBJECT_PATH = "subject.py"
COMMAND_CONFIG_PATH = ".prism/command-injection.json"
COMMAND_BINDING_PATH = ".prism/runtime-plan.json"

SHELL_PAYLOAD = "$((6607*3))"
SHELL_MARKER = "19821"

EXPECTED_CAPTURES = (
    "baseline_observation",
    "probe_observation",
    "control_observation",
)
MATCHED_INVARIANTS = (
    "artifact-identity",
    "candidate-subject",
    "runtime-configuration",
    "observable",
    "capture-schema",
)

_CAPTURE_SHAPE = {
    "schema": COMMAND_CAPTURE_SCHEMA,
    "arm_fields": [
        "arm_id", "capture_schema_digest", "driver_pid", "ended_ns",
        "mechanism_digest", "observable_digest", "returncode",
        "runtime_configuration_digest", "started_ns", "status", "stderr",
        "stimulus_digest", "stdout",
    ],
    "sequence": ["baseline", "probe", "control"],
    "fresh_process_per_arm": True,
}


# The runner is deliberately stdlib-only and contains no subject-specific
# values.  Crucible pins its SHA-256 and refuses a same-schema request carrying
# any other bytes.  Arm subprocesses emit JSON; only the parent emits the
# base64-framed protocol capture, so subject stdout cannot forge a capture.
COMMAND_RUNNER_SOURCE = r'''from __future__ import annotations

import base64
import importlib.util
import json
import os
import subprocess
import sys
import time

CONFIG_PATH = ".prism/command-injection.json"
BINDING_PATH = ".prism/runtime-plan.json"
CAPTURE_PREFIX = "PRISM_COMMAND_CAPTURE_V1:"


def _read(path):
    with open(path, encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(path + " is not an object")
    return value


def _subject(config):
    spec = importlib.util.spec_from_file_location(
        "prism_exact_command_subject", config["target"]["staged_path"])
    if spec is None or spec.loader is None:
        raise RuntimeError("cannot load exact subject")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    target = getattr(module, config["target"]["function"])
    if not callable(target):
        raise TypeError("target is not callable")
    return target


def _normalise(value):
    if isinstance(value, subprocess.CompletedProcess):
        value = value.stdout
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        raise TypeError("target result is not textual")
    return value


def _run_arm(name):
    config = _read(CONFIG_PATH)
    binding = _read(BINDING_PATH)
    arm = binding["arms"][name]
    started = time.time_ns()
    status = "crashed"
    stdout = ""
    stderr = ""
    returncode = 1
    try:
        if name == "baseline":
            completed = subprocess.run(
                ["sh", "-c", "printf '%s' \"$((6607*3))\""],
                capture_output=True, text=True, check=False)
            stdout, stderr, returncode = (
                completed.stdout, completed.stderr, completed.returncode)
        else:
            real_run = subprocess.run
            if name == "control":
                payload = config["stimulus"]["payload"]

                def argv_control(command, *args, **kwargs):
                    if args or command != "echo " + payload:
                        raise RuntimeError(
                            "candidate command differed from the bounded control")
                    if kwargs.get("shell") is not True:
                        raise RuntimeError("candidate did not request shell evaluation")
                    options = dict(kwargs)
                    options.pop("shell", None)
                    return real_run(["echo", payload], **options)

                subprocess.run = argv_control
            try:
                target = _subject(config)
                stdout = _normalise(target(config["stimulus"]["payload"]))
                returncode = 0
            finally:
                subprocess.run = real_run
        status = "completed" if returncode == 0 else "failed"
    except BaseException as exc:
        status = "crashed"
        stderr = type(exc).__name__ + ": " + str(exc)
        returncode = 70
    record = {
        "arm_id": arm["arm_id"],
        "capture_schema_digest": arm["capture_schema_digest"],
        "driver_pid": os.getpid(),
        "ended_ns": time.time_ns(),
        "mechanism_digest": arm["mechanism_digest"],
        "observable_digest": arm["observable_digest"],
        "returncode": returncode,
        "runtime_configuration_digest": arm["runtime_configuration_digest"],
        "started_ns": started,
        "status": status,
        "stderr": stderr,
        "stimulus_digest": arm["stimulus_digest"],
        "stdout": stdout,
    }
    sys.stdout.write(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return 0


def _run_all():
    config = _read(CONFIG_PATH)
    binding = _read(BINDING_PATH)
    arms = {}
    pids = []
    for name in ("baseline", "probe", "control"):
        child = subprocess.Popen(
            [sys.executable, __file__, "--arm", name],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        raw, driver_stderr = child.communicate()
        pids.append(child.pid)
        try:
            record = json.loads(raw)
            if not isinstance(record, dict):
                raise ValueError("arm response is not an object")
        except BaseException as exc:
            record = {
                "arm_id": name, "capture_schema_digest": "",
                "driver_pid": child.pid, "ended_ns": time.time_ns(),
                "mechanism_digest": "", "observable_digest": "",
                "returncode": child.returncode, "runtime_configuration_digest": "",
                "started_ns": 0, "status": "crashed",
                "stderr": type(exc).__name__ + ": " + str(exc) + " | " + driver_stderr,
                "stimulus_digest": "", "stdout": raw,
            }
        if record.get("driver_pid") != child.pid:
            record["status"] = "crashed"
            record["stderr"] = "arm process identity mismatch"
        arms[name] = record
    capture = {
        "arms": arms,
        "binding_digest": binding.get("binding_digest", ""),
        "experiment_id": binding.get("candidate_id", "") + ":" +
                         config["target"]["flow_id"],
        "reset": {
            "all_drivers_waited": True,
            "distinct_driver_pids": len(set(pids)) == 3,
            "fresh_process_per_arm": True,
        },
        "schema": "prism-command-injection-capture/1",
        "sequence": ["baseline", "probe", "control"],
    }
    encoded = base64.b64encode(json.dumps(
        capture, sort_keys=True, separators=(",", ":")).encode("utf-8")).decode("ascii")
    sys.stdout.write(CAPTURE_PREFIX + encoded + "\n")
    return 0 if all(row.get("status") == "completed" for row in arms.values()) else 20


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--arm" and sys.argv[2] in {
            "baseline", "probe", "control"}:
        raise SystemExit(_run_arm(sys.argv[2]))
    if len(sys.argv) != 1:
        raise SystemExit(64)
    raise SystemExit(_run_all())
'''

COMMAND_RUNNER_SHA256 = hashlib.sha256(
    COMMAND_RUNNER_SOURCE.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class CommandPlanDerivation:
    status: str                 # ready | unsupported
    reason: str
    plan: Optional[Dict[str, Any]] = None


def _literal_true(keyword: ast.keyword) -> bool:
    return keyword.arg is not None and isinstance(keyword.value, ast.Constant) \
        and keyword.value.value is True


def _target_shape(source: str, *, function: str, parameter: str,
                  sink_line: int) -> Tuple[bool, str]:
    """Independently reconstruct the one bounded executable sink shape."""
    try:
        tree = ast.parse(source, filename=COMMAND_SUBJECT_PATH)
    except (SyntaxError, ValueError) as exc:
        return False, "target source is not valid Python: %s" % exc
    if len(tree.body) != 2:
        return False, "target module is not exactly one import and one function"
    imported, target = tree.body
    if not (isinstance(imported, ast.Import) and len(imported.names) == 1 and
            imported.names[0].name == "subprocess" and
            imported.names[0].asname is None):
        return False, "target module does not begin with exact import subprocess"
    if not isinstance(target, ast.FunctionDef) or target.name != function:
        return False, "target function is not the sole top-level Python function"
    if (target.decorator_list or target.returns is not None or target.type_comment or
            getattr(target, "type_params", ()) or
            target.args.vararg or target.args.kwarg or target.args.kwonlyargs or
            target.args.posonlyargs or target.args.defaults or
            target.args.kw_defaults or len(target.args.args) != 1 or
            target.args.args[0].arg != parameter or
            target.args.args[0].annotation is not None):
        return False, "target function is not the supported one-parameter callable"
    if len(target.body) != 1 or not isinstance(target.body[0], ast.Return):
        return False, "target function is not exactly one return statement"
    returned = target.body[0].value
    if not (isinstance(returned, ast.Attribute) and returned.attr == "stdout" and
            isinstance(returned.value, ast.Call)):
        return False, "target return is not the captured subprocess stdout"
    call = returned.value
    all_calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    callee = call.func
    if (len(all_calls) != 1 or call.lineno != sink_line or
            not isinstance(callee, ast.Attribute) or callee.attr != "run" or
            not isinstance(callee.value, ast.Name) or
            callee.value.id != "subprocess"):
        return False, "target module does not contain exactly the nominated subprocess.run"
    if len(call.args) != 1:
        return False, "subprocess.run must receive one positional command"
    command = call.args[0]
    if not (isinstance(command, ast.BinOp) and isinstance(command.op, ast.Add) and
            isinstance(command.left, ast.Constant) and
            command.left.value == "echo " and
            isinstance(command.right, ast.Name) and
            command.right.id == parameter):
        return False, "command is not the bounded literal-prefix plus tainted parameter"
    if ({keyword.arg for keyword in call.keywords} !=
            {"shell", "capture_output", "text"} or
            not all(_literal_true(keyword) for keyword in call.keywords)):
        return False, "sink keywords are not exactly shell/text output capture"
    return True, ""


def _artifact_manifest(artifact: ArtifactIdentity) -> Dict[str, Any]:
    return {
        "schema": artifact.schema,
        "artifact_id": artifact.artifact_id,
        "manifest_digest": artifact.manifest_digest,
        "file_count": artifact.file_count,
        "total_bytes": artifact.total_bytes,
        "files": [asdict(item) for item in artifact.files],
        "vcs_revision": artifact.vcs_revision,
        "vcs_dirty": artifact.vcs_dirty,
    }


def derive_command_injection_plan(
        evidence: Mapping[str, Any], artifact: ArtifactIdentity
        ) -> CommandPlanDerivation:
    """Derive one exact plan, or retain a specific unsupported boundary."""
    flow = evidence.get("flow")
    source = evidence.get("source")
    sink = evidence.get("sink")
    if not all(isinstance(value, Mapping) for value in (flow, source, sink)):
        return CommandPlanDerivation(
            "unsupported", "finite member lacks reconstructable flow/source/sink evidence")
    if (flow.get("sink_kind") != "exec" or sink.get("kind") != "exec" or
            sink.get("callee") != "subprocess.run"):
        return CommandPlanDerivation(
            "unsupported", "candidate is not the bounded Python subprocess.run sink")
    if (flow.get("assumed_propagation") is not False or
            flow.get("interprocedural") is not False or
            flow.get("sanitizers") or flow.get("guards")):
        return CommandPlanDerivation(
            "unsupported", "candidate path is not a direct unsanitized intra-procedural flow")
    source_loc = source.get("loc")
    sink_loc = sink.get("loc")
    if not isinstance(source_loc, Mapping) or not isinstance(sink_loc, Mapping):
        return CommandPlanDerivation(
            "unsupported", "candidate source/sink locations are incomplete")
    repository_path = str(sink_loc.get("file") or evidence.get("owner_file") or "")
    if (not repository_path or source_loc.get("file") != repository_path or
            flow.get("loc", {}).get("file") != repository_path):
        return CommandPlanDerivation(
            "unsupported", "candidate source, flow and sink are not in one exact file")
    function_qualified = str(sink_loc.get("func") or "")
    prefix = repository_path + ":"
    if not function_qualified.startswith(prefix):
        return CommandPlanDerivation(
            "unsupported", "candidate function identity is not reconstructable")
    function = function_qualified[len(prefix):]
    if not function.isidentifier():
        return CommandPlanDerivation(
            "unsupported", "candidate is not a top-level Python function")
    parameter = str(source.get("var") or "")
    if not parameter.isidentifier():
        return CommandPlanDerivation(
            "unsupported", "candidate source is not one named function parameter")
    try:
        sink_line = int(sink_loc.get("line") or 0)
    except (TypeError, ValueError):
        sink_line = 0
    if sink_line <= 0:
        return CommandPlanDerivation("unsupported", "candidate sink line is unavailable")

    file_identity = next((item for item in artifact.files
                          if item.path == repository_path), None)
    if file_identity is None or file_identity.kind != "file":
        return CommandPlanDerivation(
            "unsupported", "candidate source file is absent or is a symlink")
    absolute = artifact.repository_root + "/" + repository_path
    try:
        with open(absolute, "rb") as stream:
            source_bytes = stream.read()
        source_text = source_bytes.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        return CommandPlanDerivation(
            "unsupported", "candidate source bytes are unavailable as UTF-8: %s" % exc)
    if (hashlib.sha256(source_bytes).hexdigest() != file_identity.sha256 or
            len(source_bytes) != file_identity.size):
        return CommandPlanDerivation(
            "unsupported", "candidate source bytes changed after artifact identity")
    valid, reason = _target_shape(
        source_text, function=function, parameter=parameter, sink_line=sink_line)
    if not valid:
        return CommandPlanDerivation("unsupported", reason)

    target = {
        "repository_path": repository_path,
        "staged_path": COMMAND_SUBJECT_PATH,
        "source_sha256": file_identity.sha256,
        "source_size": file_identity.size,
        "function": function,
        "parameter": parameter,
        "sink_line": sink_line,
        "flow_id": str(flow.get("id") or ""),
        "source_id": str(source.get("id") or ""),
        "sink_id": str(sink.get("id") or ""),
    }
    if not all(target[name] for name in ("flow_id", "source_id", "sink_id")):
        return CommandPlanDerivation(
            "unsupported", "candidate flow/source/sink identities are incomplete")
    artifact_manifest = _artifact_manifest(artifact)
    config = {
        "schema": COMMAND_EXPERIMENT_SCHEMA,
        "planner": {"id": COMMAND_PLANNER_ID, "version": COMMAND_PLANNER_VERSION},
        "class_id": 2,
        "runtime_profile": CLASS_SPECS[2].runtime_profile,
        "mechanism": COMMAND_MECHANISM,
        "artifact": artifact_manifest,
        "target": target,
        "stimulus": {"payload": SHELL_PAYLOAD, "expected_marker": SHELL_MARKER},
        "runner_sha256": COMMAND_RUNNER_SHA256,
        "capture_shape": _CAPTURE_SHAPE,
    }

    limits = {
        "wall_clock_sec": 120, "cpu_sec": 30, "memory_mb": 256,
        "pids": 32, "disk_mb": 64, "max_output_bytes": 65536,
        "cpu_pct": 100, "build_step_wall_sec": 120,
    }
    network = {"mode": "none", "allowlist": [], "justification": ""}
    runtime_configuration = {
        "language": "python", "base": "python:3.12-slim",
        "entrypoint": COMMAND_RUNNER_PATH, "limits": limits, "network": network,
        "repair_attempts": 0, "cache_policy": "exact-execution-identity-only",
    }
    observable = {
        "kind": "shell-arithmetic-evaluation",
        "payload": SHELL_PAYLOAD,
        "computed_marker": SHELL_MARKER,
        "reflection_is_not_execution": True,
    }
    common = {
        "observable_digest": digest_value(observable),
        "runtime_configuration_digest": digest_value(runtime_configuration),
        "capture_schema_digest": digest_value(_CAPTURE_SHAPE),
    }
    attack_stimulus = digest_value({
        "kind": "candidate-input", "value": SHELL_PAYLOAD,
        "target": target,
    })
    arms = {
        "baseline": {
            "arm_id": "baseline", "purpose": "instrumentation-baseline",
            "stimulus_digest": digest_value({
                "kind": "instrumentation-self-test", "value": SHELL_PAYLOAD}),
            "mechanism_digest": digest_value({
                "kind": "direct-shell-arithmetic", "shell": "sh"}),
            **common,
        },
        "probe": {
            "arm_id": "probe", "purpose": "candidate-probe",
            "stimulus_digest": attack_stimulus,
            "mechanism_digest": digest_value({
                "kind": "exact-candidate-subject", "target": target,
                "source_sha256": file_identity.sha256}),
            **common,
        },
        "control": {
            "arm_id": "control", "purpose": "matched-negative-control",
            "stimulus_digest": attack_stimulus,
            "mechanism_digest": digest_value({
                "kind": "argv-separated-subprocess-run", "target": target,
                "source_sha256": file_identity.sha256}),
            **common,
        },
    }
    plan = {
        "schema": "prism-candidate-runtime-plan/1",
        "class_id": 2,
        "runtime_profile": CLASS_SPECS[2].runtime_profile,
        "planner": {"id": COMMAND_PLANNER_ID, "version": COMMAND_PLANNER_VERSION},
        "mechanism": COMMAND_MECHANISM,
        "candidate_evidence_pointers": [
            "/flow/sink_kind", "/sink/expr", "/source/expr"],
        "matched_invariants": list(MATCHED_INVARIANTS),
        "control_difference": "security-mechanism",
        "arms": arms,
        "harness": {
            "language": "python", "entrypoint": COMMAND_RUNNER_PATH,
            "files": {
                COMMAND_RUNNER_PATH: COMMAND_RUNNER_SOURCE,
                COMMAND_SUBJECT_PATH: source_text,
                COMMAND_CONFIG_PATH: canonical_json(config),
            },
            "build_files": {}, "install": [],
        },
        "expected_captures": list(EXPECTED_CAPTURES),
        "evidence_requirements": ["mechanism-specific-discriminator"],
        "limits": limits,
        "network": network,
        "timeout_sec": 120,
    }
    return CommandPlanDerivation(
        "ready", "bounded exact-subject command experiment derived", plan)


def augment_command_class_universe(class_universe: Any,
                                   artifact: ArtifactIdentity) -> Any:
    """Attach a plan or an exact unsupported reason to every class-2 member.

    Runtime planning is a deterministic projection over the already-selected
    finite-SIR member plus the analysis-bound artifact bytes.  The supplied-SIR
    digest remains the digest of extractor output; the class certificate and
    exhaustion witness are rebuilt over the enriched, immutable member
    evidence so candidate generation cannot lose the runtime derivation.
    """
    from .universe import _class_exhaustion_witness

    if getattr(class_universe, "class_id", None) != 2:
        raise ValueError("command runtime enrichment applies only to class 2")
    members = []
    for member in class_universe.members:
        evidence = dict(member.evidence)
        if "runtime_plan" in evidence or "runtime_plan_derivation" in evidence:
            raise ValueError("finite command member already carries runtime authority")
        derivation = derive_command_injection_plan(evidence, artifact)
        evidence["runtime_plan_derivation"] = {
            "schema": "prism-runtime-plan-derivation/1",
            "class_id": 2,
            "runtime_profile": CLASS_SPECS[2].runtime_profile,
            "planner": {
                "id": COMMAND_PLANNER_ID, "version": COMMAND_PLANNER_VERSION},
            "status": derivation.status,
            "reason": derivation.reason,
        }
        if derivation.plan is not None:
            evidence["runtime_plan"] = derivation.plan
        members.append(replace(
            member, evidence=evidence, evidence_digest=digest_value(evidence)))
    enriched = tuple(sorted(members, key=lambda member: member.member_key))
    witness = _class_exhaustion_witness(
        class_universe.class_id, class_universe.sir_digest,
        class_universe.plan_digest, enriched, class_universe.unresolved_ir)
    result = replace(
        class_universe, members=enriched, exhaustion_witness=witness)
    result.validate()
    return result


__all__ = [
    "COMMAND_BINDING_PATH", "COMMAND_CAPTURE_SCHEMA", "COMMAND_CONFIG_PATH",
    "COMMAND_EXPERIMENT_SCHEMA", "COMMAND_MECHANISM", "COMMAND_PLANNER_ID",
    "COMMAND_PLANNER_VERSION", "COMMAND_RUNNER_PATH", "COMMAND_RUNNER_SHA256",
    "COMMAND_RUNNER_SOURCE", "COMMAND_SUBJECT_PATH", "CommandPlanDerivation",
    "EXPECTED_CAPTURES", "SHELL_MARKER", "SHELL_PAYLOAD",
    "augment_command_class_universe", "derive_command_injection_plan",
]
