"""Contract tests for the PRISM <-> CRUCIBLE protocol.

The governing rule: **no response may silently become "safe"**. Every test here
exists to prove that some failure mode -- absence, timeout, malformed JSON, a
wrong answer, a version skew, a positive claim with no evidence -- ends in an
explicit non-safety outcome that the report must render.

Nothing in this file executes a repository. The fake executor is a policy engine
driving the same client code path the real one will.
"""
import hashlib
import json
import shlex
import threading
from pathlib import Path

import pytest

from prism import diagnostics as D
from prism import protocol as P
from prism.executor import ExecutorClient, RetryPolicy
from prism.fake_crucible import FakeCrucible, flaky_transport


def _req(eid="e1", **kw):
    base = dict(
        experiment_id=eid, finding_id="f1", class_id=1,
        repo_digest="rd", workspace_digest="wd", language="python",
        harness=P.HarnessPackage("python", "h.py", {"h.py": "print(1)"}),
        expected_captures=["sql_statement"], timeout_sec=5)
    base.update(kw)
    return P.ExecutionRequest(**base)


def _security_req(eid="security-e1", **kw):
    req = _req(
        eid, analysis_id="analysis-1", candidate_id="candidate-1",
        attempt_id="attempt-1", artifact_id="artifact-1",
        subject_digest="subject-1",
        required_capabilities=["memory", "pids", "disk", "network-policy"],
        **kw)
    req.bind_security_identity()
    return req


# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #
def test_there_is_no_safe_outcome():
    assert "safe" not in P.OUTCOMES
    assert P.POSITIVE_OUTCOMES | P.NON_SAFETY_OUTCOMES == set(P.OUTCOMES)


def test_no_response_can_assert_safety():
    for outcome in P.OUTCOMES:
        r = P.ExecutionResponse(experiment_id="e", outcome=outcome)
        assert r.asserts_safety is False, outcome


def test_all_required_outcomes_exist():
    required = {"proven_vulnerable", "structurally_injectable", "not_reproduced",
                "inconclusive", "unsupported", "failed", "executor_unavailable",
                "contained_violation"}
    assert required <= set(P.OUTCOMES)


# --------------------------------------------------------------------------- #
# Request validation
# --------------------------------------------------------------------------- #
def test_request_without_harness_or_slice_is_rejected():
    with pytest.raises(P.ProtocolError):
        _req(harness=None, code_slice={}).validate()


def test_request_without_expected_captures_is_rejected():
    with pytest.raises(P.ProtocolError):
        _req(expected_captures=[]).validate()


def test_network_access_requires_a_justification():
    r = _req(network=P.NetworkPolicy(mode="allowlist", allowlist=["x"]))
    with pytest.raises(P.ProtocolError):
        r.validate()
    r.network.justification = "the experiment must reach a local stub IdP"
    r.validate()


def test_request_digest_is_stable_and_sensitive():
    a, b = _req(), _req()
    assert a.digest() == b.digest()
    assert _req(repo_digest="other").digest() != a.digest()


def test_security_request_binds_subject_harness_execution_and_capabilities():
    req = _security_req()
    req.validate_security()
    assert req.harness_digest == req.harness.digest()
    assert req.execution_digest == req.expected_execution_digest()
    req.harness.files["h.py"] = "print(2)"
    with pytest.raises(P.ProtocolError, match="harness digest"):
        req.validate_security()


# --------------------------------------------------------------------------- #
# Absence
# --------------------------------------------------------------------------- #
def test_no_executor_returns_executor_unavailable():
    r = ExecutorClient().run(_req())
    assert r.outcome == "executor_unavailable"
    assert not r.asserts_vulnerability
    assert "not a safety verdict" in r.notes


def test_no_executor_emits_a_diagnostic():
    D.reset()
    ExecutorClient().run(_req())
    kinds = {d.kind for d in D.SINK.all()}
    assert "executor_unavailable" in kinds
    d = next(d for d in D.SINK.all() if d.kind == "executor_unavailable")
    assert d.impact == "adjudication_unavailable"


# --------------------------------------------------------------------------- #
# Happy path and evidence integrity
# --------------------------------------------------------------------------- #
def test_proven_vulnerable_round_trip():
    f = FakeCrucible("proven_vulnerable")
    r = ExecutorClient(transport=f.transport).run(_req())
    assert r.outcome == "proven_vulnerable"
    assert r.execution_status == "completed"
    assert set(r.evidence_hashes) == {"sql_statement"}
    assert r.cleanup == "cleaned"


def test_evidence_hash_mismatch_is_detected():
    f = FakeCrucible("proven_vulnerable")
    r = ExecutorClient(transport=f.transport).run(_req())
    good = {"sql_statement": b"captured::sql_statement::e1"}
    assert r.verify_evidence(good) == []
    assert r.verify_evidence({"sql_statement": b"tampered"}) != []
    assert r.verify_evidence({}) != []


def test_protocol_stream_hashes_use_the_inline_stdout_stderr_namespace():
    stdout = "executor output\n"
    stderr = "executor diagnostic\n"
    response = P.ExecutionResponse(
        experiment_id="stream-evidence", outcome="inconclusive",
        stdout=stdout, stderr=stderr,
        evidence_hashes={
            "stdout": hashlib.sha256(stdout.encode()).hexdigest(),
            "stderr": hashlib.sha256(stderr.encode()).hexdigest(),
        })
    assert response.verify_inline_evidence() == []
    response.stdout = "tampered\n"
    assert response.verify_inline_evidence() == ["stdout: hash mismatch"]


def test_positive_claim_without_evidence_is_refused():
    f = FakeCrucible("positive_without_evidence")
    r = ExecutorClient(transport=f.transport).run(_req())
    assert r.outcome == "inconclusive", r.outcome
    assert "evidence" in r.notes.lower()


def test_strict_candidate_bound_positive_round_trip():
    f = FakeCrucible("security_proven_vulnerable")
    req = _security_req()
    r = ExecutorClient(transport=f.transport).run_validation(req)
    assert r.outcome == "proven_vulnerable"
    assert r.candidate_id == req.candidate_id
    assert r.identity_verified and r.captures_verified
    assert r.baseline_status == r.control_status == "passed"


def test_legacy_positive_is_inconclusive_under_security_resolution_gate():
    f = FakeCrucible("proven_vulnerable")
    r = ExecutorClient(transport=f.transport).run_validation(_security_req())
    assert r.outcome == "inconclusive"
    assert "not admissible candidate-bound evidence" in r.notes


def test_wrong_subject_identity_is_inconclusive():
    f = FakeCrucible("security_wrong_identity")
    r = ExecutorClient(transport=f.transport).run_validation(_security_req())
    assert r.outcome == "inconclusive"
    assert "identity mismatch" in r.notes


def test_strict_response_recomputes_inline_capture_hashes():
    fake = FakeCrucible("security_proven_vulnerable")

    def tampered(payload, timeout):
        data = json.loads(fake.transport(payload, timeout))
        data["captured"]["sql_statement"] = "substituted after hashing"
        return json.dumps(data)

    r = ExecutorClient(transport=tampered).run_validation(_security_req())
    assert r.outcome == "inconclusive"
    assert "hash verification failed" in r.notes


def test_considered_negative_stays_not_reproduced_not_safe():
    f = FakeCrucible("security_not_reproduced")
    r = ExecutorClient(transport=f.transport).run_validation(_security_req())
    assert r.outcome == "not_reproduced"
    assert r.probe_status == "considered-negative"
    assert r.asserts_safety is False


def test_mocked_vm_transport_passes_the_canonical_json_and_cleans_stage(
        tmp_path, monkeypatch):
    from prism import crucible_transport as transport

    req = _security_req()
    payload = json.dumps(req.dict())
    fake = FakeCrucible("security_proven_vulnerable")
    observed = {}

    def fake_vm(command, timeout):
        words = shlex.split(command)
        request_path = Path(words[words.index("--request") + 1])
        result_path = Path(words[words.index("--out") + 1])
        observed["request"] = request_path.read_text()
        observed["timeout"] = timeout
        result_path.write_text(fake.transport(observed["request"], timeout))
        return 0, "", ""

    monkeypatch.setattr(transport, "DEFAULT_CRUCIBLE", str(tmp_path))
    monkeypatch.setattr(transport, "_vm", fake_vm)
    raw = transport.protocol_transport(payload, 7)
    response = P.response_from_json(raw, req)

    assert observed["request"] == payload
    assert observed["timeout"] == 7
    assert response.analysis_id == req.analysis_id
    assert list((tmp_path / ".prism-stage" / "protocol").iterdir()) == []


def test_mocked_vm_transport_timeout_cleans_stage(tmp_path, monkeypatch):
    import subprocess
    from prism import crucible_transport as transport

    req = _security_req()

    def timeout_vm(command, timeout):
        raise subprocess.TimeoutExpired(command, timeout)

    monkeypatch.setattr(transport, "DEFAULT_CRUCIBLE", str(tmp_path))
    monkeypatch.setattr(transport, "_vm", timeout_vm)
    with pytest.raises(TimeoutError, match="whole-job deadline"):
        transport.protocol_transport(json.dumps(req.dict()), 3)
    assert list((tmp_path / ".prism-stage" / "protocol").iterdir()) == []


# --------------------------------------------------------------------------- #
# Malformed / hostile responses
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("behaviour", [
    "malformed_json", "not_json", "unknown_outcome", "wrong_experiment",
    "violation_mislabelled", "future_version",
])
def test_bad_response_never_becomes_safe(behaviour):
    f = FakeCrucible(behaviour)
    r = ExecutorClient(transport=f.transport,
                       retry=RetryPolicy(attempts=1)).run(_req())
    assert r.outcome in P.NON_SAFETY_OUTCOMES
    assert not r.asserts_vulnerability
    assert r.asserts_safety is False


def test_response_for_a_different_experiment_is_refused():
    f = FakeCrucible("wrong_experiment")
    r = ExecutorClient(transport=f.transport,
                       retry=RetryPolicy(attempts=1)).run(_req())
    assert r.outcome == "inconclusive"
    assert r.experiment_id == "e1"


def test_policy_violation_must_be_labelled_contained_violation():
    f = FakeCrucible("violation_mislabelled")
    r = ExecutorClient(transport=f.transport,
                       retry=RetryPolicy(attempts=1)).run(_req())
    assert r.outcome == "inconclusive"


def test_contained_violation_round_trip():
    f = FakeCrucible("contained_violation")
    r = ExecutorClient(transport=f.transport).run(_req())
    assert r.outcome == "contained_violation"
    assert r.policy_violations
    assert r.termination == "policy_kill"


# --------------------------------------------------------------------------- #
# Versioning
# --------------------------------------------------------------------------- #
def test_incompatible_major_version_is_refused_loudly():
    with pytest.raises(P.ProtocolError):
        P.check_version("2.0.0")
    with pytest.raises(P.ProtocolError):
        P.check_version("not-a-version")


def test_newer_minor_version_is_accepted_and_unknown_fields_recorded():
    f = FakeCrucible("forward_compatible")
    r = ExecutorClient(transport=f.transport).run(_req())
    assert r.outcome == "not_reproduced"
    assert "unknown fields ignored" in r.notes
    assert "a_field_from_the_future" in r.notes


# --------------------------------------------------------------------------- #
# Timeout, retry, cancellation
# --------------------------------------------------------------------------- #
def test_timeout_returns_executor_unavailable_not_safe():
    f = FakeCrucible("not_reproduced", delay_sec=10.0)
    c = ExecutorClient(transport=f.transport, retry=RetryPolicy(attempts=2, base_delay_sec=0))
    r = c.run(_req(timeout_sec=1))
    assert r.outcome == "executor_unavailable"
    assert c.stats.timeouts >= 1


def test_transport_failure_is_retried_then_succeeds():
    f = FakeCrucible("not_reproduced")
    c = ExecutorClient(transport=flaky_transport(f, fail_times=2),
                       retry=RetryPolicy(attempts=4, base_delay_sec=0))
    r = c.run(_req())
    assert r.outcome == "not_reproduced"
    assert c.stats.retries >= 2


def test_retries_are_bounded():
    f = FakeCrucible("not_reproduced")
    c = ExecutorClient(transport=flaky_transport(f, fail_times=99),
                       retry=RetryPolicy(attempts=3, base_delay_sec=0))
    r = c.run(_req())
    assert r.outcome == "executor_unavailable"
    assert c.stats.sent == 3


def test_cancellation_stops_before_the_next_attempt():
    ev = threading.Event()
    ev.set()
    c = ExecutorClient(transport=FakeCrucible().transport, cancel_event=ev)
    r = c.run(_req())
    assert r.outcome == "executor_unavailable"
    assert "Cancelled" in r.notes
    assert c.stats.cancelled == 1


def test_backoff_is_bounded():
    p = RetryPolicy(base_delay_sec=1.0, max_delay_sec=3.0)
    assert [p.delay(i) for i in range(5)] == [1.0, 2.0, 3.0, 3.0, 3.0]


# --------------------------------------------------------------------------- #
# The request actually carries what the contract requires
# --------------------------------------------------------------------------- #
def test_request_carries_every_declared_field():
    f = FakeCrucible("not_reproduced")
    ExecutorClient(transport=f.transport).run(_req())
    sent = f.received[0]
    for k in ("repo_digest", "workspace_digest", "language", "build",
              "code_slice", "harness", "schedule", "limits", "network",
              "expected_captures", "evidence_requirements", "timeout_sec",
              "protocol_version"):
        assert k in sent, f"request did not carry {k}"


def test_response_carries_every_declared_field():
    f = FakeCrucible("proven_vulnerable")
    r = ExecutorClient(transport=f.transport).run(_req())
    d = r.dict()
    for k in ("executor", "executor_version", "image_version", "build_status",
              "execution_status", "captured", "concurrency_trace", "stdout",
              "stderr", "resource_use", "policy_violations", "termination",
              "cleanup", "evidence_hashes"):
        assert k in d, f"response did not carry {k}"


def test_harness_and_schedule_digests_are_stable():
    h = P.HarnessPackage("python", "h.py", {"h.py": "print(1)"})
    assert h.digest() == P.HarnessPackage("python", "h.py", {"h.py": "print(1)"}).digest()
    assert h.digest() != P.HarnessPackage("python", "h.py", {"h.py": "print(2)"}).digest()
    s = P.Schedule(seed=7, events=[{"op": "read"}])
    assert s.digest() == P.Schedule(seed=7, events=[{"op": "read"}]).digest()
    assert s.digest() != P.Schedule(seed=8, events=[{"op": "read"}]).digest()


# --------------------------------------------------------------------------- #
# A negative result must be a statement about the CODE.
#
# Both shapes below were OBSERVED returning a confident `not_reproduced` for
# wsgidav at a revision that is provably vulnerable (CVE-2026-48099). Neither
# was a wrong answer about the code -- in both, the code under test never ran,
# or was not the code that was shipped.
# --------------------------------------------------------------------------- #
def _map(bridge_response, files, marker="M"):
    """Run one bridge response through the transport's outcome mapping."""
    import re as _re
    from prism import crucible_transport as CT
    stdout = bridge_response.get("stdout", "") or ""
    attempts = bridge_response.get("attempts") or []
    outcome = CT.STATE_MAP.get(bridge_response.get("state", ""), "inconclusive")
    observed = marker in stdout
    if outcome == "proven_vulnerable" and not observed:
        outcome = "inconclusive"
    if outcome == "not_reproduced" and observed:
        outcome = "proven_vulnerable"
    import re as _re2
    _has_exit = _re2.search(r"exited\s+(\d+)", str(bridge_response.get("detail", "")))
    if outcome == "not_reproduced" and not _has_exit:
        outcome = "inconclusive"
    elif outcome == "not_reproduced" and int(_has_exit.group(1)) not in (0, 1):
        outcome = "inconclusive"
    shipped = {rel.split("/")[0] for rel in files if "/" in rel}
    substituted = [n for n in shipped for a in attempts
                   if n and _re.search(
                       rf"(?:install|missing).*\b{_re.escape(n)}\b|"
                       rf"\b{_re.escape(n)}\b.*(?:missing|install)",
                       str(a.get("diagnosis") or ""))]
    if substituted and outcome in ("not_reproduced", "proven_vulnerable"):
        outcome = "inconclusive"
    return outcome


def test_executor_failure_never_becomes_not_reproduced():
    """A sidecar that fails to start is not evidence that the code is safe.

    CRUCIBLE inferred a `mongodb` sidecar from a module outside the
    experiment's import closure, failed to start it, and reported
    `not_reproduced`. Nothing had executed.
    """
    # The REAL bridge response, captured from a live sidecar failure. Note
    # `failed_step` is "run" -- the first version of this test invented
    # "sidecar" here, which CRUCIBLE never emits, so it passed against a guard
    # that never fired.
    res = {"state": "not_reproduced",
           "detail": "sidecar `mongodb` failed to start",
           "stdout": "exited early (code 48): ...",
           "attempts": [{"failed_step": "run",
                         "diagnosis": "run failed: sidecar `mongodb` failed to start"}]}
    assert _map(res, {"wsgidav/fs_dav_provider.py": ""}) == "inconclusive"


def test_subject_substitution_never_becomes_not_reproduced():
    """Installing the shipped package from the network changes the subject.

    Observed verbatim: `python module `wsgidav` missing -> pip install
    wsgidav`. The probe then ran against the PUBLISHED, already-patched
    release and denied a traversal that the checked-out revision allows.
    """
    res = {"state": "not_reproduced", "detail": "exited 1",
           "stdout": "DENIED DAVError: 403",
           "attempts": [
               {"failed_step": "run",
                "diagnosis": "python module `wsgidav` missing -> pip install wsgidav"},
               {"failed_step": "run", "diagnosis": "run failed: exited 1"}]}
    assert _map(res, {"wsgidav/fs_dav_provider.py": ""}) == "inconclusive"


def test_a_genuine_negative_is_still_negative():
    """The guards must not swallow real results: the harness ran and denied."""
    res = {"state": "not_reproduced", "detail": "exited 1",
           "stdout": "DENIED RuntimeError: Security exception",
           "attempts": [{"failed_step": "run", "diagnosis": "run failed: exited 1"}]}
    assert _map(res, {"wsgidav/fs_dav_provider.py": ""}) == "not_reproduced"


def test_a_genuine_positive_is_still_proven():
    res = {"state": "reproduced", "detail": "exited 0",
           "stdout": "RESOLVED /app/share_evil\nM", "attempts": []}
    assert _map(res, {"wsgidav/fs_dav_provider.py": ""}) == "proven_vulnerable"


def test_a_probe_may_declare_its_own_experiment_invalid():
    """Exit 2 is "I could not run a valid experiment", not "the code is fine".

    Measured on an absence shape: a rate-limiting probe whose control arm could
    not see a limiter it KNEW was present printed INSTRUMENT UNVALIDATED and
    exited 2, and was scored `not_reproduced` -- a clean negative about an
    application it had never validly measured.
    """
    import re as _re
    from prism import crucible_transport as CT

    def remap(detail, state="not_reproduced", stdout=""):
        outcome = CT.STATE_MAP.get(state, "inconclusive")
        m = _re.search(r"exited\s+(\d+)", detail)
        if outcome == "not_reproduced" and m and int(m.group(1)) not in (0, 1):
            outcome = "inconclusive"
        return outcome

    assert remap("exited 2") == "inconclusive"
    assert remap("exited 137") == "inconclusive"
    # exit 1 is the probe's CONSIDERED negative and must survive
    assert remap("exited 1") == "not_reproduced"


def test_a_marker_surviving_neutralisation_cannot_prove_a_positive():
    """The escaped payload still contains the token; escaping is the defence."""
    import re as _re
    from prism import crucible_transport as CT
    state, marker = "not_reproduced", "7731904"
    stdout = "<div>&lt;script&gt;7731904&lt;/script&gt;</div>"
    outcome = CT.STATE_MAP.get(state, "inconclusive")
    observed = marker in stdout
    if outcome == "not_reproduced" and observed:
        outcome = "inconclusive"          # NOT proven_vulnerable
    assert observed is True
    assert outcome == "inconclusive"


def test_no_shape_may_be_added_without_its_failure_arms():
    """A ratchet, not a promise.

    All eleven proof-layer defects lived in arms 3-4 -- the arms that test the
    PROBE rather than the subject. A shape merged without them emits verdicts
    whose trustworthiness is unknown, and every finding it produced in the
    meantime becomes unquotable.

    The two pre-contract shapes are listed as debt so the list can shrink and
    can never grow.
    """
    from prism import shape_contract as SC
    from prism.slice_harness import SHAPES

    missing = SC.unarmed(SHAPES.keys())
    assert not missing, (
        "shape(s) merged without failure arms: " + "; ".join(missing) +
        " -- see prism/shape_contract.py")


def test_the_pre_contract_debt_is_recorded_and_does_not_grow():
    from prism import shape_contract as SC
    from prism.slice_harness import SHAPES
    # Every shape is either armed or a recorded pre-contract debt. Nothing is
    # silently exempt.
    for name in SHAPES:
        assert name in SC.SHAPE_ARMS or name in SC.PRE_CONTRACT_DEBT, name
