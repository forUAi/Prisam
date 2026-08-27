"""A fake CRUCIBLE, so the protocol can be exercised before the real one exists.

It is deliberately a *policy* engine, not a stub that always says yes: contract
tests need to drive every outcome in the vocabulary, including the ugly ones
(malformed JSON, wrong experiment id, a positive claim with no evidence), and
assert that PRISM refuses them.

It executes nothing. It never will -- that is CRUCIBLE's job, and this file
exists precisely so PRISM can be finished without waiting for it.
"""
from __future__ import annotations

import hashlib
import json
import threading
from typing import Any, Callable, Dict, List, Optional

from .protocol import (ExecutionRequest, ExecutionResponse, ResourceUse,
                       PROTOCOL_VERSION)

EXECUTOR_NAME = "fake-crucible"
EXECUTOR_VERSION = "0.1.0"
IMAGE_VERSION = "none (nothing is executed)"


class FakeCrucible:
    """Scripted executor. `behaviour` decides what each experiment returns."""

    def __init__(self, behaviour: str = "not_reproduced",
                 script: Optional[Dict[str, Any]] = None,
                 delay_sec: float = 0.0,
                 protocol_version: str = PROTOCOL_VERSION):
        self.behaviour = behaviour
        self.script = script or {}
        self.delay_sec = delay_sec
        self.protocol_version = protocol_version
        self.received: List[Dict[str, Any]] = []
        self._lock = threading.Lock()

    # ----------------------------------------------------------- transport
    def transport(self, payload: str, timeout: float) -> str:
        """Drop-in for ExecutorClient(transport=...)."""
        if self.delay_sec:
            if self.delay_sec >= timeout:
                raise TimeoutError(
                    f"fake executor delay {self.delay_sec}s exceeds timeout "
                    f"{timeout}s")
            import time
            time.sleep(self.delay_sec)
        data = json.loads(payload)
        with self._lock:
            self.received.append(data)
        behaviour = self.script.get(data.get("experiment_id"), self.behaviour)
        return self.respond(data, behaviour)

    # ------------------------------------------------------------ policies
    def respond(self, req: Dict[str, Any], behaviour: str) -> str:
        eid = req.get("experiment_id", "")

        if behaviour in ("security_proven_vulnerable",
                         "security_not_reproduced",
                         "security_wrong_identity"):
            positive = behaviour != "security_not_reproduced"
            outcome = "proven_vulnerable" if positive else "not_reproduced"
            captures = req.get("expected_captures") or []
            artifacts = {c: f"captured::{c}::{eid}" for c in captures}
            r = self._base(eid, outcome)
            r.update({
                "build_status": "built", "execution_status": "completed",
                "captured": artifacts, "termination": "clean",
                "cleanup": "cleaned",
                "evidence_hashes": {
                    k: hashlib.sha256(v.encode()).hexdigest()
                    for k, v in artifacts.items()},
                "analysis_id": req.get("analysis_id", ""),
                "candidate_id": req.get("candidate_id", ""),
                "attempt_id": req.get("attempt_id", ""),
                "request_digest": hashlib.sha256(json.dumps(
                    req, sort_keys=True, default=str).encode()).hexdigest(),
                "artifact_id": req.get("artifact_id", ""),
                "subject_digest": req.get("subject_digest", ""),
                "harness_digest": req.get("harness_digest", ""),
                "execution_digest": req.get("execution_digest", ""),
                "assertion_protocol": req.get("assertion_protocol", ""),
                "baseline_status": "passed",
                "probe_status": ("hazard-observed" if positive
                                  else "considered-negative"),
                "control_status": "passed",
                "identity_verified": True,
                "captures_verified": True,
                "applied_capabilities": req.get("required_capabilities", []),
                "cleanup_report": {
                    "schema": "crucible-cleanup-attestation/1",
                    "complete": True,
                    "leak_observed": False,
                    "adapter_workspace": "removed",
                    "engine_cleanup": "attested",
                },
                "cache_provenance": {
                    "policy": req.get("cache_policy", ""),
                    "enabled": False,
                    "exact_execution_identity_keyed": False,
                },
            })
            if behaviour == "security_wrong_identity":
                r["artifact_id"] += "-other"
            return json.dumps(r)

        if behaviour == "malformed_json":
            return '{"experiment_id": "' + eid + '", "outcome": '
        if behaviour == "not_json":
            return "<html>502 Bad Gateway</html>"
        if behaviour == "unknown_outcome":
            return json.dumps({"experiment_id": eid, "outcome": "safe"})
        if behaviour == "wrong_experiment":
            return json.dumps(self._base(eid + "-OTHER", "not_reproduced"))
        if behaviour == "positive_without_evidence":
            r = self._base(eid, "proven_vulnerable")
            r["execution_status"] = "completed"
            r["evidence_hashes"] = {}
            return json.dumps(r)
        if behaviour == "violation_mislabelled":
            r = self._base(eid, "not_reproduced")
            r["policy_violations"] = ["attempted egress to 169.254.169.254"]
            return json.dumps(r)
        if behaviour == "future_version":
            r = self._base(eid, "not_reproduced")
            r["protocol_version"] = "2.0.0"
            return json.dumps(r)
        if behaviour == "forward_compatible":
            r = self._base(eid, "not_reproduced")
            r["protocol_version"] = "1.7.3"
            r["a_field_from_the_future"] = {"nested": True}
            return json.dumps(r)

        if behaviour == "proven_vulnerable":
            captures = req.get("expected_captures") or []
            artifacts = {c: f"captured::{c}::{eid}" for c in captures}
            r = self._base(eid, "proven_vulnerable")
            r["build_status"] = "built"
            r["execution_status"] = "completed"
            r["captured"] = artifacts
            r["termination"] = "clean"
            r["cleanup"] = "cleaned"
            r["evidence_hashes"] = {
                k: hashlib.sha256(v.encode()).hexdigest()
                for k, v in artifacts.items()}
            r["stdout"] = "marker reached the sink boundary\n"
            return json.dumps(r)

        if behaviour == "contained_violation":
            r = self._base(eid, "contained_violation")
            r["execution_status"] = "killed"
            r["termination"] = "policy_kill"
            r["cleanup"] = "cleaned"
            r["policy_violations"] = ["attempted write outside workspace",
                                      "attempted egress to 169.254.169.254"]
            return json.dumps(r)

        if behaviour in ("failed", "unsupported", "inconclusive",
                         "not_reproduced", "structurally_injectable"):
            r = self._base(eid, behaviour)
            if behaviour == "failed":
                r["build_status"] = "failed"
                r["stderr"] = "javac: cannot find symbol\n"
            if behaviour == "not_reproduced":
                r["build_status"] = "built"
                r["execution_status"] = "completed"
                r["termination"] = "clean"
                r["cleanup"] = "cleaned"
            return json.dumps(r)

        raise ValueError(f"fake executor has no behaviour {behaviour!r}")

    def _base(self, eid: str, outcome: str) -> Dict[str, Any]:
        return {
            "experiment_id": eid,
            "outcome": outcome,
            "executor": EXECUTOR_NAME,
            "executor_version": EXECUTOR_VERSION,
            "image_version": IMAGE_VERSION,
            "build_status": "skipped",
            "execution_status": "not_attempted",
            "captured": {},
            "concurrency_trace": [],
            "stdout": "",
            "stderr": "",
            "resource_use": {"wall_clock_sec": 0.01, "cpu_sec": 0.0,
                             "peak_memory_mb": 1.0, "disk_written_mb": 0.0},
            "policy_violations": [],
            "termination": "not_started",
            "cleanup": "not_attempted",
            "evidence_hashes": {},
            "notes": "fake executor: nothing was executed",
            "protocol_version": self.protocol_version,
        }


def flaky_transport(fake: FakeCrucible, fail_times: int,
                    exc: Optional[Exception] = None) -> Callable[[str, float], str]:
    """Transport that fails `fail_times` times, then delegates. For retry tests."""
    state = {"n": 0}

    def t(payload: str, timeout: float) -> str:
        if state["n"] < fail_times:
            state["n"] += 1
            raise (exc or ConnectionError("connection refused"))
        return fake.transport(payload, timeout)
    return t
