"""The sandbox freeze, and the two defects found by INCIDENT-0001's audit.

None of these tests execute anything. They assert the refusal semantics and
inspect the command PRISM *would* construct, with Popen stubbed out.

See SECURITY/INCIDENT-0001-host-etc-write.md.
"""
import os
import tempfile

import pytest

from prism import sandbox


# --------------------------------------------------------------------------- #
# The freeze: two independent switches, no automatic fallback.
# --------------------------------------------------------------------------- #
def test_sandbox_is_marked_non_production():
    assert sandbox.EXPERIMENTAL is True
    assert "not a production executor" in sandbox.NON_PRODUCTION_NOTICE
    assert "CRUCIBLE" in sandbox.NON_PRODUCTION_NOTICE
    assert "EXPERIMENTAL" in sandbox.__doc__
    assert "DO NOT USE THIS TO EXECUTE AN UNTRUSTED REPOSITORY" in sandbox.__doc__


def test_disabled_by_default(monkeypatch):
    """No env var, no acknowledgement: refuses."""
    monkeypatch.delenv(sandbox.ENABLE_ENV_VAR, raising=False)
    r = sandbox.run(["echo", "must-not-run"])
    assert r.status == "executor_unavailable"
    assert r.exit_code is None
    assert "must-not-run" not in r.stdout


def test_env_var_alone_is_not_enough(monkeypatch):
    monkeypatch.setenv(sandbox.ENABLE_ENV_VAR, "1")
    r = sandbox.run(["echo", "must-not-run"])
    assert r.status == "executor_unavailable"
    assert "acknowledge_experimental" in r.stderr


def test_acknowledgement_alone_is_not_enough(monkeypatch):
    monkeypatch.delenv(sandbox.ENABLE_ENV_VAR, raising=False)
    r = sandbox.run(["echo", "must-not-run"], acknowledge_experimental=True)
    assert r.status == "executor_unavailable"
    assert sandbox.ENABLE_ENV_VAR in r.stderr


def test_run_python_is_gated_too(monkeypatch):
    monkeypatch.delenv(sandbox.ENABLE_ENV_VAR, raising=False)
    r = sandbox.run_python("print('must-not-run')")
    assert r.status == "executor_unavailable"
    assert "must-not-run" not in r.stdout


def test_refusal_is_never_a_safety_verdict(monkeypatch):
    """`executor_unavailable` must not be renderable as 'safe' or 'clean'."""
    monkeypatch.delenv(sandbox.ENABLE_ENV_VAR, raising=False)
    r = sandbox.run(["echo", "x"])
    blob = (r.status + " " + r.stderr + " " + " ".join(r.audit)).lower()
    for forbidden in ("safe", "clean", "passed", "no issues"):
        assert forbidden not in r.status.lower()
    assert r.status == "executor_unavailable"
    assert "refused to execute" in blob


def test_no_prism_module_calls_the_sandbox():
    """The freeze is only real if nothing in the scanning path uses it."""
    import pathlib
    root = pathlib.Path(sandbox.__file__).parent
    offenders = []
    for f in root.glob("*.py"):
        if f.name in ("sandbox.py", "__init__.py"):
            continue
        txt = f.read_text()
        for marker in ("sandbox.run(", "sandbox.run_python(",
                       "from .sandbox import", "from prism.sandbox import"):
            if marker in txt:
                offenders.append(f"{f.name}: {marker}")
    assert not offenders, f"scanning path calls the frozen sandbox: {offenders}"


# --------------------------------------------------------------------------- #
# Defect 7b -- shell injection through repo_root. Nothing is executed.
# --------------------------------------------------------------------------- #
@pytest.fixture
def _stub_exec(monkeypatch):
    """Report full isolation, capture argv, never spawn."""
    caps = sandbox.SandboxCapabilities(
        user_namespace=True, network_namespace=True, pid_namespace=True,
        mount_namespace=True, unshare_path="/usr/bin/unshare")
    monkeypatch.setattr(sandbox, "_PROBE_CACHE", caps)
    monkeypatch.setattr(sandbox, "probe", lambda force=False: caps)
    monkeypatch.setenv(sandbox.ENABLE_ENV_VAR, "1")
    box = {}

    class FakeProc:
        returncode = 0
        def __init__(self, cmd, **kw): box["cmd"] = cmd
        def communicate(self, *a, **k): return ("", "")
        def poll(self): return 0

    monkeypatch.setattr(sandbox.subprocess, "Popen", FakeProc)
    return box


def test_repo_root_cannot_inject_shell_commands(_stub_exec):
    evil = tempfile.mkdtemp(prefix="repo;touch PRISM_INJECTED;#")
    try:
        sandbox.run(["/bin/echo", "hi"], repo_root=evil,
                    acknowledge_experimental=True)
        script = _stub_exec["cmd"][-1]
        # Tokenise the way a shell would. The payload must survive only as part
        # of a single word (a path), never as a command word of its own.
        import shlex
        tokens = shlex.split(script, posix=True)
        assert "touch" not in tokens, f"injected command word present: {tokens}"
        assert not any(t.startswith("PRISM_INJECTED") for t in tokens), tokens
        # ...and the directory must still be sealed, quoted.
        assert _shq_present(script, evil), script[-300:]
    finally:
        os.rmdir(evil)


def _shq_present(script: str, path: str) -> bool:
    quoted = "'" + path.replace("'", "'\\''") + "'"
    return quoted in script


def test_ordinary_repo_root_is_still_sealed(_stub_exec):
    d = tempfile.mkdtemp(prefix="prism-normal-repo-")
    try:
        sandbox.run(["/bin/echo", "hi"], repo_root=d,
                    acknowledge_experimental=True)
        script = _stub_exec["cmd"][-1]
        assert _shq_present(script, d)
        assert "remount,bind,ro" in script
    finally:
        os.rmdir(d)


# --------------------------------------------------------------------------- #
# Defect 7a -- the read-only seal must be fail-CLOSED.
# --------------------------------------------------------------------------- #
def test_seal_is_fail_closed(_stub_exec):
    sandbox.run(["/bin/echo", "hi"], acknowledge_experimental=True)
    script = _stub_exec["cmd"][-1]
    assert "if ! (" in script, "seal is not guarded"
    assert "exit 111" in script, "seal failure does not abort"
    # exec must be reachable only after the guard
    assert script.index("if ! (") < script.index("exec "), script[:200]


def test_seal_errors_are_not_discarded(_stub_exec):
    sandbox.run(["/bin/echo", "hi"], acknowledge_experimental=True)
    script = _stub_exec["cmd"][-1]
    seal_region = script.split("; exec ")[0]
    assert "2>/dev/null" not in seal_region, (
        "mount errors are silenced; a failed seal would be invisible")


def test_no_read_only_targets_refuses_to_execute(monkeypatch, _stub_exec):
    monkeypatch.setattr(sandbox, "RO_PATHS", ())
    sandbox.run(["/bin/echo", "hi"], acknowledge_experimental=True)
    script = _stub_exec["cmd"][-1]
    assert "refusing" in script
    assert "exec " not in script
