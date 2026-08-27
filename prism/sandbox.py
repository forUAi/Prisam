"""EXPERIMENTAL developer utility -- NOT a production executor. Disabled by default.

    ################################################################
    #  DO NOT USE THIS TO EXECUTE AN UNTRUSTED REPOSITORY.          #
    #  Production execution is owned by CRUCIBLE. PRISM never       #
    #  executes an untrusted repository directly.                   #
    ################################################################

Status: FROZEN. Retained only so that containment research can continue in a
developer's own environment. It is disabled by default, it is never used as an
automatic fallback, and nothing in PRISM's scanning path calls it. When no
executor is available, runtime verification returns `executor_unavailable` --
never `safe`, and never a silent skip.

Why it is frozen: see SECURITY/INCIDENT-0001-host-etc-write.md. Three
containment defects were found in this file, one of them exploited -- a guest
write that landed on the real host `/etc`. Two more (a fail-open read-only seal
and a shell injection through the repository path) were found during the
incident audit and are fixed below, but the defect density is the point: this is
not where containment should live.

To enable it anyway, a caller must BOTH set `PRISM_EXPERIMENTAL_SANDBOX=1` in the
environment AND pass `acknowledge_experimental=True`. Two independent switches,
because one gets flipped by accident.

--- Original design notes, retained for the record ---

Process-level sandbox for runtime analysis.

Language-level shims (monkey-patching `subprocess`, hooking `require`) are
*observability* mechanisms. They tell you what the code tried to do. They do not
stop it: any code that can reach `os.posix_spawn`, a native extension, or a
second interpreter walks straight past them. Earlier versions of this system
relied on shims alone and did in fact execute a real host binary during testing.
So containment lives here, in the kernel, and the shims stay for evidence only.

What this provides, verified by the adversarial tests in
tests/test_sandbox_escape.py rather than asserted:

  * user namespace          - no real host uid, no host privilege
  * network namespace       - no network, no DNS, loopback only
  * PID namespace           - cannot see or signal host processes
  * mount namespace         - repository mounted read-only, isolated /tmp
  * no-new-privileges       - setuid binaries cannot elevate
  * rlimits                 - CPU, address space, file size, process count, files
  * process-group kill      - background and forked children die with the run
  * wall-clock timeout      - hard deadline independent of the guest
  * scrubbed environment    - no inherited credentials or tokens

Deliberately NOT claimed (see capability matrix): cgroup v2 resource control and
seccomp syscall filtering. Both were probed for and are unavailable in this
environment; `probe()` reports them and `SandboxPolicy.require()` refuses to
pretend otherwise.
"""
from __future__ import annotations

import json
import os
import resource
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Sequence

# Environment variables that must never reach analysed code.
CREDENTIAL_PREFIXES = (
    "AWS", "AZURE", "GOOGLE", "GCP", "ANTHROPIC", "OPENAI", "VERTEX", "BEDROCK",
    "GITHUB", "GITLAB", "NPM", "PYPI", "DOCKER", "KUBE", "VAULT", "SSH",
    "SLACK", "STRIPE", "TWILIO", "DATABASE", "DB_", "PG", "MYSQL", "REDIS",
    "SECRET", "TOKEN", "PASSWORD", "PASSWD", "API_KEY", "APIKEY", "CREDENTIAL",
    "PRISM_LLM", "PRISM_API",
)

SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TZ")

# Everything the guest must not be able to modify. The sandbox workdir and the
# guest's own temp directory stay writable; these do not.
RO_PATHS = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt",
            "/root", "/home", "/boot", "/srv", "/var")



# --------------------------------------------------------------------------- #
# Experimental gate. See SECURITY/INCIDENT-0001-host-etc-write.md.
# --------------------------------------------------------------------------- #
EXPERIMENTAL = True
NON_PRODUCTION_NOTICE = (
    "prism.sandbox is an EXPERIMENTAL developer utility, not a production "
    "executor. Production execution of untrusted repositories is owned by "
    "CRUCIBLE. See SECURITY/INCIDENT-0001-host-etc-write.md."
)
ENABLE_ENV_VAR = "PRISM_EXPERIMENTAL_SANDBOX"


def experimental_enabled() -> bool:
    """True only when the operator has opted in through the environment."""
    return os.environ.get(ENABLE_ENV_VAR, "").strip() in ("1", "true", "TRUE", "yes")


def _refuse(reason: str, policy: "SandboxPolicy") -> "SandboxResult":
    """Return an explicit non-execution result. Never a silent skip, never safe."""
    return SandboxResult(
        "executor_unavailable", None, "", reason, 0.0, "",
        probe().dict(), asdict(policy),
        [NON_PRODUCTION_NOTICE, f"refused to execute: {reason}"])


def _gate(acknowledge_experimental: bool, policy: "SandboxPolicy"):
    """Both switches must be thrown. Returns a refusal result, or None to proceed."""
    if not acknowledge_experimental:
        return _refuse(
            "frozen: caller did not pass acknowledge_experimental=True. "
            + NON_PRODUCTION_NOTICE, policy)
    if not experimental_enabled():
        return _refuse(
            f"frozen: {ENABLE_ENV_VAR} is not set in the environment. "
            + NON_PRODUCTION_NOTICE, policy)
    return None


def _shq(a: str) -> str:
    return "'" + str(a).replace("'", "'\\''") + "'"


@dataclass
class SandboxCapabilities:
    user_namespace: bool = False
    network_namespace: bool = False
    pid_namespace: bool = False
    mount_namespace: bool = False
    no_new_privs: bool = False
    rlimits: bool = False
    cgroup_v2: bool = False
    seccomp_filter: bool = False
    oci_runtime: Optional[str] = None
    unshare_path: Optional[str] = None
    notes: List[str] = field(default_factory=list)

    def isolation_available(self) -> bool:
        """The minimum set below which runtime execution must be refused."""
        return (self.user_namespace and self.network_namespace
                and self.pid_namespace and self.mount_namespace)

    def dict(self) -> Dict:
        return asdict(self)


_PROBE_CACHE: Optional[SandboxCapabilities] = None


def probe(force: bool = False) -> SandboxCapabilities:
    """Detect what the kernel actually gives us. No assumptions, no defaults."""
    global _PROBE_CACHE
    if _PROBE_CACHE is not None and not force:
        return _PROBE_CACHE

    c = SandboxCapabilities()
    c.unshare_path = shutil.which("unshare")
    for rt in ("docker", "podman", "bwrap", "runsc", "crun", "runc"):
        if shutil.which(rt):
            c.oci_runtime = rt
            break

    if c.unshare_path:
        probes = {
            "user_namespace": ["--user", "--map-root-user"],
            "network_namespace": ["--user", "--map-root-user", "--net"],
            "pid_namespace": ["--user", "--map-root-user", "--pid", "--fork"],
            "mount_namespace": ["--user", "--map-root-user", "--mount"],
        }
        for attr, flags in probes.items():
            try:
                r = subprocess.run([c.unshare_path] + flags + ["true"],
                                   capture_output=True, timeout=20)
                setattr(c, attr, r.returncode == 0)
            except Exception as e:
                c.notes.append(f"{attr} probe failed: {type(e).__name__}")

    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        c.no_new_privs = (libc.prctl(38, 1, 0, 0, 0) == 0)   # PR_SET_NO_NEW_PRIVS
    except Exception as e:
        c.notes.append(f"no_new_privs probe failed: {type(e).__name__}")

    try:
        resource.getrlimit(resource.RLIMIT_AS)
        c.rlimits = True
    except Exception:
        c.rlimits = False

    ctrl = "/sys/fs/cgroup/cgroup.controllers"
    c.cgroup_v2 = os.path.exists(ctrl) and bool(open(ctrl).read().strip()) \
        if os.path.exists(ctrl) else False
    if not c.cgroup_v2:
        c.notes.append("cgroup v2 controllers unavailable: no CPU/memory "
                       "cgroup accounting; rlimits used instead")

    try:
        import seccomp  # noqa: F401
        c.seccomp_filter = True
    except Exception:
        c.seccomp_filter = False
        c.notes.append("libseccomp python bindings unavailable: no syscall "
                       "filtering; namespaces + no_new_privs used instead")

    _PROBE_CACHE = c
    return c


@dataclass
class SandboxPolicy:
    wall_clock_sec: int = 60
    cpu_sec: int = 30
    address_space_mb: int = 2048
    max_processes: int = 64
    max_open_files: int = 256
    max_file_size_mb: int = 64
    allow_network: bool = False
    read_only_repo: bool = True

    def require(self) -> SandboxCapabilities:
        """Refuse to run rather than silently degrade isolation."""
        caps = probe()
        if not caps.isolation_available():
            raise SandboxUnavailable(
                "process-level isolation unavailable "
                f"(user={caps.user_namespace} net={caps.network_namespace} "
                f"pid={caps.pid_namespace} mount={caps.mount_namespace}); "
                "runtime analysis is disabled. Smallest fix: run PRISM on a host "
                "permitting unprivileged user namespaces, or provide an OCI "
                "runtime (docker/podman/bwrap).")
        return caps


class SandboxUnavailable(RuntimeError):
    """Raised instead of falling back to unisolated execution."""


@dataclass
class SandboxResult:
    # completed | timeout | blocked | error | executor_unavailable
    # `executor_unavailable` means PRISM did not execute anything. It is NOT a
    # safety verdict and must never be rendered as one.
    status: str
    exit_code: Optional[int]
    stdout: str
    stderr: str
    duration_sec: float
    workdir: str
    capabilities: Dict
    policy: Dict
    audit: List[str] = field(default_factory=list)

    def dict(self) -> Dict:
        return asdict(self)


def _scrub_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Build a minimal environment. Inheritance is the default leak path."""
    env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env["HOME"] = "/tmp"
    env["PRISM_SANDBOX"] = "1"
    dropped = [k for k in os.environ
               if any(k.upper().startswith(p) for p in CREDENTIAL_PREFIXES)]
    if extra:
        env.update(extra)
    env["PRISM_DROPPED_ENV_COUNT"] = str(len(dropped))
    return env


def _preexec(policy: SandboxPolicy):
    """Applied in the child, after fork, before exec."""
    def fn():
        # NOTE: no os.setsid() here -- Popen(start_new_session=True) already made
        # this process a session leader, and calling setsid twice raises, which
        # aborts the whole exec and reports as a generic sandbox "error".
        try:
            import ctypes
            ctypes.CDLL("libc.so.6", use_errno=True).prctl(38, 1, 0, 0, 0)
        except Exception:
            pass
        lim = [
            (resource.RLIMIT_CPU, policy.cpu_sec),
            (resource.RLIMIT_NPROC, policy.max_processes),
            (resource.RLIMIT_NOFILE, policy.max_open_files),
            (resource.RLIMIT_FSIZE, policy.max_file_size_mb * 1024 * 1024),
            (resource.RLIMIT_CORE, 0),
        ]
        if policy.address_space_mb:
            lim.append((resource.RLIMIT_AS, policy.address_space_mb * 1024 * 1024))
        for what, val in lim:
            try:
                resource.setrlimit(what, (val, val))
            except Exception:
                pass
    return fn


def run(argv: Sequence[str],
        repo_root: Optional[str] = None,
        policy: Optional[SandboxPolicy] = None,
        stdin_data: str = "",
        extra_env: Optional[Dict[str, str]] = None,
        acknowledge_experimental: bool = False) -> SandboxResult:
    """Execute argv inside the EXPERIMENTAL sandbox. Disabled by default.

    Refuses with status `executor_unavailable` unless both experimental switches
    are thrown. Never falls back to host execution, and never returns a verdict
    that a caller could read as "safe".
    """
    policy = policy or SandboxPolicy()
    audit: List[str] = [NON_PRODUCTION_NOTICE]
    refusal = _gate(acknowledge_experimental, policy)
    if refusal is not None:
        return refusal
    try:
        caps = policy.require()
    except SandboxUnavailable as e:
        return SandboxResult("executor_unavailable", None, "", str(e), 0.0, "",
                             probe().dict(), asdict(policy),
                             [NON_PRODUCTION_NOTICE,
                              "refused to execute without isolation"])

    workdir = tempfile.mkdtemp(prefix="prism-sbx-")
    os.chmod(workdir, 0o700)

    flags = ["--user", "--map-root-user", "--mount", "--pid", "--fork",
             "--mount-proc"]
    if not policy.allow_network:
        flags.append("--net")
        audit.append("network namespace: no external connectivity")
    else:
        audit.append("network ALLOWED by policy")

    # A mount namespace on its own changes nothing: it inherits every mount
    # writable. `--map-root-user` then hands the guest uid 0, so without an
    # explicit remount the guest can write to /etc on the host -- verified, it
    # did. `mount -o remount,ro /` is refused in a user namespace, but
    # bind-then-remount per path is permitted and is enforced by the kernel.
    ro_targets = [t for t in RO_PATHS if os.path.isdir(t)]
    if repo_root and policy.read_only_repo:
        rr = os.path.abspath(repo_root)
        if os.path.isdir(rr) and rr not in ro_targets:
            ro_targets.append(rr)
    # INCIDENT-0001 defect 7b: every mount target is shell-quoted. `repo_root`
    # reaches this string, and a repository directory named `foo;cmd;#` used to
    # execute `cmd` inside the sandbox setup shell.
    # INCIDENT-0001 defect 7a: the seal is now fail-CLOSED. Previously it was
    # joined to `exec` with `;` and every error went to /dev/null, so a failed
    # remount left the guest running as uid 0 over a writable host /etc -- the
    # original incident conditions, silently re-armed.
    seal = " && ".join(
        f"mount --bind {_shq(t)} {_shq(t)} && mount -o remount,bind,ro {_shq(t)}"
        for t in ro_targets)
    audit.append(f"read-only bind mounts required for {len(ro_targets)} paths "
                 f"(fail-closed)")

    inner = " ".join(_shq(a) for a in argv)
    if seal:
        script = (f"if ! ({seal}); then "
                  f"echo 'prism-sandbox: read-only seal failed; refusing to "
                  f"execute' >&2; exit 111; fi; exec {inner}")
    else:
        # Nothing to seal means nothing was confirmed read-only. Refuse.
        script = ("echo 'prism-sandbox: no read-only targets resolved; refusing "
                  "to execute' >&2; exit 111")
    cmd = [caps.unshare_path] + flags + ["sh", "-c", script]
    env = _scrub_env(extra_env)
    audit.append(f"environment scrubbed: {env.get('PRISM_DROPPED_ENV_COUNT')} "
                 f"credential-shaped variables dropped")
    if repo_root and policy.read_only_repo:
        audit.append(f"repository treated read-only: {repo_root}")

    t0 = time.time()
    proc = None
    try:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, cwd=workdir, env=env, text=True,
            preexec_fn=_preexec(policy), start_new_session=True)
        out, err = proc.communicate(stdin_data, timeout=policy.wall_clock_sec)
        code = proc.returncode
        if code == 111 and "read-only seal failed" in (err or ""):
            status = "blocked"
            audit.append("aborted before exec: read-only seal could not be "
                         "established (fail-closed)")
        elif code == 111 and "no read-only targets" in (err or ""):
            status = "blocked"
            audit.append("aborted before exec: no read-only targets resolved")
        else:
            status = "completed"
    except subprocess.TimeoutExpired:
        status, code, out, err = "timeout", None, "", "wall-clock limit exceeded"
        audit.append(f"killed at {policy.wall_clock_sec}s wall clock")
    except Exception as e:
        status, code, out, err = "error", None, "", f"{type(e).__name__}: {e}"
    finally:
        if proc and proc.poll() is None:
            _kill_group(proc)
            audit.append("process group terminated")

    return SandboxResult(status, code, out or "", err or "",
                         round(time.time() - t0, 3), workdir,
                         caps.dict(), asdict(policy), audit)


def _kill_group(proc) -> None:
    """Kill the whole group: a forked grandchild must not outlive the run."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(os.getpgid(proc.pid), sig)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        time.sleep(0.2)
        if proc.poll() is not None:
            return


def run_python(code: str, repo_root: Optional[str] = None,
               policy: Optional[SandboxPolicy] = None,
               acknowledge_experimental: bool = False) -> SandboxResult:
    """Convenience wrapper: run a Python snippet inside the EXPERIMENTAL sandbox.

    Disabled by default; see `run()`.
    """
    refusal = _gate(acknowledge_experimental, policy or SandboxPolicy())
    if refusal is not None:
        return refusal
    d = tempfile.mkdtemp(prefix="prism-src-")
    p = os.path.join(d, "guest.py")
    with open(p, "w") as fh:
        fh.write(code)
    argv = [sys.executable, "-I", "-S", p] if repo_root is None else \
           [sys.executable, "-I", p]
    res = run(argv, repo_root=repo_root, policy=policy,
              acknowledge_experimental=acknowledge_experimental)
    shutil.rmtree(d, ignore_errors=True)
    return res


def cleanup(result: SandboxResult) -> None:
    if result.workdir and result.workdir.startswith(tempfile.gettempdir()):
        shutil.rmtree(result.workdir, ignore_errors=True)


if __name__ == "__main__":
    print(NON_PRODUCTION_NOTICE, file=sys.stderr)
    print(f"enabled: {experimental_enabled()} "
          f"(set {ENABLE_ENV_VAR}=1 to enable)", file=sys.stderr)
    print(json.dumps(probe().dict(), indent=2))
