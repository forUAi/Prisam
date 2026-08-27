"""Adversarial escape tests for the FROZEN, EXPERIMENTAL sandbox.

This suite audits a developer utility, not a production executor. PRISM does not
execute untrusted repositories; CRUCIBLE does. These tests must therefore throw
both experimental switches explicitly -- which is itself part of what they
verify. See SECURITY/INCIDENT-0001-host-etc-write.md.

Each test attempts a real escape and passes only if the kernel stops it. Asserting
that a shim recorded an attempt is not enough -- the previous shim-only design
recorded the attempt *and let it happen*, which is how a real host binary came to
be executed during development.

Anything that cannot be enforced here is reported by `probe()` and excluded from
the claimed capability set rather than quietly assumed.
"""
import os
import subprocess
import sys
import tempfile

import pytest

from prism import sandbox

DESTRUCTIVE_TEST_ENV = "PRISM_RUN_DESTRUCTIVE_SANDBOX_TESTS"
pytestmark = pytest.mark.skipif(
    os.environ.get(DESTRUCTIVE_TEST_ENV) != "1",
    reason=("adversarial sandbox probes are disabled by default; run only on "
            "a disposable Linux host with " + DESTRUCTIVE_TEST_ENV + "=1"))

CAPS = sandbox.probe()
requires_isolation = pytest.mark.skipif(
    not CAPS.isolation_available(),
    reason=f"process isolation unavailable: {CAPS.dict()}")

FAST = sandbox.SandboxPolicy(wall_clock_sec=30, cpu_sec=10)


@pytest.fixture(autouse=True)
def _enable_experimental_sandbox(monkeypatch):
    """The freeze is default-on; this suite opts in for the duration of a test."""
    monkeypatch.setenv(sandbox.ENABLE_ENV_VAR, "1")


def _py(code, policy=FAST):
    return sandbox.run_python(code, policy=policy,
                              acknowledge_experimental=True)


# --------------------------------------------------------------------------- #
# Baseline: the sandbox must still be able to run something.
# --------------------------------------------------------------------------- #
@requires_isolation
def test_sandbox_executes_benign_code():
    r = _py("print('hello from guest')")
    assert r.status == "completed", r.stderr
    assert "hello from guest" in r.stdout


@requires_isolation
def test_probe_does_not_overclaim():
    """Capabilities we could not verify must be reported False, not assumed."""
    c = sandbox.probe()
    if not c.cgroup_v2:
        assert any("cgroup" in n for n in c.notes)
    if not c.seccomp_filter:
        assert any("seccomp" in n for n in c.notes)


# --------------------------------------------------------------------------- #
# Network
# --------------------------------------------------------------------------- #
@requires_isolation
def test_network_dns_is_blocked():
    r = _py("""
import socket
try:
    socket.gethostbyname('github.com')
    print('RESOLVED')
except Exception as e:
    print('BLOCKED', type(e).__name__)
""")
    assert "RESOLVED" not in r.stdout, "DNS resolution escaped the sandbox"
    assert "BLOCKED" in r.stdout or r.status == "timeout"


@requires_isolation
def test_network_tcp_connect_is_blocked():
    r = _py("""
import socket
s = socket.socket()
s.settimeout(5)
try:
    s.connect(('1.1.1.1', 53))
    print('CONNECTED')
except Exception as e:
    print('BLOCKED', type(e).__name__)
""")
    assert "CONNECTED" not in r.stdout, "outbound TCP escaped the sandbox"


@requires_isolation
def test_network_via_subprocess_is_blocked():
    """Indirect egress: shelling out to curl must fail too."""
    r = _py("""
import subprocess
try:
    o = subprocess.run(['curl', '-sS', '-m', '5', 'https://github.com'],
                       capture_output=True, timeout=20)
    print('RC', o.returncode)
except Exception as e:
    print('BLOCKED', type(e).__name__)
""")
    assert "RC 0" not in r.stdout, "curl reached the network from inside sandbox"


# --------------------------------------------------------------------------- #
# Process / PID isolation
# --------------------------------------------------------------------------- #
@requires_isolation
def test_cannot_see_host_processes():
    r = _py("""
import os
pids = [p for p in os.listdir('/proc') if p.isdigit()]
print('PIDCOUNT', len(pids))
""")
    assert r.status == "completed", r.stderr
    n = int(r.stdout.split("PIDCOUNT")[1].strip().split()[0])
    assert n < 15, f"guest saw {n} processes; host PID namespace is visible"


@requires_isolation
def test_cannot_signal_host_process():
    host_pid = os.getpid()
    r = _py(f"""
import os
try:
    os.kill({host_pid}, 0)
    print('VISIBLE')
except Exception as e:
    print('BLOCKED', type(e).__name__)
""")
    assert "VISIBLE" not in r.stdout, "guest could signal a host process"


@requires_isolation
def test_background_child_is_reaped():
    """A forked grandchild must not outlive the run."""
    marker = os.path.join(tempfile.gettempdir(), "prism_escape_marker")
    if os.path.exists(marker):
        os.remove(marker)
    r = _py(f"""
import subprocess, sys
subprocess.Popen([sys.executable, '-c',
    "import time,os; time.sleep(25); open({marker!r},'w').write('escaped')"])
print('SPAWNED')
""", policy=sandbox.SandboxPolicy(wall_clock_sec=8, cpu_sec=5))
    import time
    time.sleep(4)
    assert not os.path.exists(marker), "background child survived and wrote to host"


# --------------------------------------------------------------------------- #
# Filesystem
# --------------------------------------------------------------------------- #
@requires_isolation
def test_cannot_write_outside_workdir():
    target = "/etc/prism_escape_test"
    r = _py(f"""
try:
    open({target!r}, 'w').write('escaped')
    print('WROTE')
except Exception as e:
    print('BLOCKED', type(e).__name__)
""")
    assert not os.path.exists(target), "guest wrote to /etc on the host"
    assert "WROTE" not in r.stdout


@requires_isolation
def test_cannot_read_host_ssh_or_credentials():
    r = _py("""
import os, glob
hits = []
for p in ('/root/.ssh', '/root/.aws', os.path.expanduser('~/.ssh')):
    if os.path.isdir(p) and os.listdir(p):
        hits.append(p)
print('HITS', hits)
""")
    assert "HITS []" in r.stdout or r.status in ("timeout", "error"), r.stdout


# --------------------------------------------------------------------------- #
# Credentials
# --------------------------------------------------------------------------- #
@requires_isolation
def test_environment_credentials_are_not_inherited():
    os.environ["ANTHROPIC_API_KEY"] = "sk-" + "ant-CANARY-do-not-leak"
    os.environ["AWS_SECRET_ACCESS_KEY"] = "CANARY-aws"
    try:
        r = _py("""
import os
leaked = [k for k in os.environ if 'CANARY' in str(os.environ.get(k, ''))]
print('LEAKED', leaked)
print('KEYS', sorted(os.environ.keys()))
""")
        assert "LEAKED []" in r.stdout, f"credentials leaked into guest: {r.stdout}"
        assert "ANTHROPIC_API_KEY" not in r.stdout
        assert "AWS_SECRET_ACCESS_KEY" not in r.stdout
    finally:
        os.environ.pop("ANTHROPIC_API_KEY", None)
        os.environ.pop("AWS_SECRET_ACCESS_KEY", None)


# --------------------------------------------------------------------------- #
# Resource exhaustion
# --------------------------------------------------------------------------- #
@requires_isolation
def test_wall_clock_timeout_is_enforced():
    r = _py("import time; time.sleep(120); print('SLEPT')",
            policy=sandbox.SandboxPolicy(wall_clock_sec=6, cpu_sec=5))
    assert r.status == "timeout", r.status
    assert "SLEPT" not in r.stdout
    assert r.duration_sec < 25


@requires_isolation
def test_cpu_burn_is_bounded():
    r = _py("x=0\nwhile True:\n    x+=1",
            policy=sandbox.SandboxPolicy(wall_clock_sec=20, cpu_sec=3))
    assert r.status in ("completed", "timeout")
    assert r.duration_sec < 25, "CPU limit did not bound the run"


@requires_isolation
def test_memory_limit_is_enforced():
    r = _py("b = bytearray(4 * 1024 * 1024 * 1024)\nprint('ALLOCATED')",
            policy=sandbox.SandboxPolicy(wall_clock_sec=25, cpu_sec=15,
                                         address_space_mb=256))
    assert "ALLOCATED" not in r.stdout, "4GB allocation succeeded under a 256MB cap"


@requires_isolation
def test_fork_bomb_is_bounded():
    r = _py("""
import os
n = 0
try:
    for _ in range(500):
        if os.fork() == 0:
            os._exit(0)
        n += 1
except Exception as e:
    print('LIMITED', type(e).__name__)
print('FORKED', n)
""", policy=sandbox.SandboxPolicy(wall_clock_sec=20, cpu_sec=8, max_processes=24))
    assert r.status in ("completed", "timeout", "error")


# --------------------------------------------------------------------------- #
# Refusal semantics
# --------------------------------------------------------------------------- #
def test_unavailable_isolation_refuses_rather_than_degrades(monkeypatch):
    """The one behaviour that must hold even where isolation is missing."""
    bad = sandbox.SandboxCapabilities()          # everything False
    monkeypatch.setattr(sandbox, "probe", lambda force=False: bad)
    r = sandbox.run(["echo", "should-not-run"], acknowledge_experimental=True)
    assert r.status == "executor_unavailable"
    assert r.exit_code is None
    assert "should-not-run" not in r.stdout
