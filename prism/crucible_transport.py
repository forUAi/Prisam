"""A real transport from PRISM to CRUCIBLE. Not a fake, not a contract stub.

CRUCIBLE needs Linux containment primitives -- cgroup v2, overlayfs, user
namespaces, project quotas -- which macOS does not have. Its own release
evidence was produced in a Lima VM for exactly this reason. So the transport
ships the harness into a Linux VM, runs CRUCIBLE's JSON bridge there as root,
and brings back a result. That indirection is not a workaround; it is where the
sandbox actually is.

THE HARNESS CONTRACT
--------------------
CRUCIBLE plans a repository: it detects the language, installs dependencies and
runs the project's entrypoint under containment. It is not a test runner, and
bending it into one would mean depending on its planner's archetype heuristics.

So the harness's MAIN PROGRAM is the probe. It exercises the sink and, if and
only if the sink observation actually occurs, prints a per-experiment marker to
stdout and exits 0.

Two independent signals are required to call something reproduced:

    exit code 0   AND   the marker appears in stdout

Either alone is not enough. A program can exit 0 for a hundred reasons that have
nothing to do with the vulnerability, and a marker can appear in a build log
that echoes the source. Requiring both is what stops "the harness ran" from
being mistaken for "the vulnerability is real".

NOTHING HERE MAY PRODUCE "SAFE"
-------------------------------
A VM that is down, a build that failed, a timeout, a missing runtime -- each maps
to its own non-safety outcome. `not_reproduced` means the probe ran to
completion and the marker did not appear. It does not mean the code is safe, and
PRISM's protocol has no vocabulary in which it could.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
import uuid
from typing import Any, Dict, Optional, Tuple

from .protocol import OUTCOMES, check_version

#: Where CRUCIBLE's source lives, and which VM has the containment primitives.
DEFAULT_VM = os.environ.get("PRISM_CRUCIBLE_VM", "crucible")
DEFAULT_CRUCIBLE = os.environ.get(
    "PRISM_CRUCIBLE_SRC", "crucible")

#: CRUCIBLE bridge state -> PRISM outcome. Every branch is explicit; there is no
#: default that could quietly become a negative result.
STATE_MAP = {
    "reproduced":            "proven_vulnerable",
    "not_reproduced":        "not_reproduced",
    "build_failed":          "failed",
    "resource_exhausted":    "inconclusive",
    "containment_violation": "contained_violation",
    "unsupported":           "unsupported",
    "error":                 "failed",
}


class CrucibleUnavailable(RuntimeError):
    """The executor could not be reached. Never a statement about the code."""


def _vm(cmd: str, timeout: int = 900) -> Tuple[int, str, str]:
    p = subprocess.run(["limactl", "shell", DEFAULT_VM, "bash", "-lc", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def vm_available() -> Tuple[bool, str]:
    """Is there a running VM with CRUCIBLE's mandatory capabilities?"""
    try:
        p = subprocess.run(["limactl", "list", "--format", "{{.Name}} {{.Status}}"],
                           capture_output=True, text=True, timeout=60)
    except FileNotFoundError:
        return False, "limactl not installed on this host"
    except Exception as e:  # prism: observable-via the returned (False, reason) pair, which the caller renders as executor_unavailable
        return False, f"limactl failed: {e}"
    running = {ln.split()[0] for ln in p.stdout.splitlines()
               if ln.strip().endswith("Running")}
    if DEFAULT_VM not in running:
        return False, (f"VM {DEFAULT_VM!r} is not running "
                       f"(running: {sorted(running) or 'none'})")
    rc, out, err = _vm(f"cd {shlex.quote(DEFAULT_CRUCIBLE)} && "
                       f"sudo python3 -m crucible --preflight . 2>&1 | tail -3", 300)
    if "0 mandatory capability" not in out:
        return False, f"CRUCIBLE preflight not satisfied in {DEFAULT_VM}: {out[-200:]}"
    return True, ""


def protocol_transport(payload: str, timeout: float) -> str:
    """Send one canonical protocol request through the real Lima bridge.

    This is intentionally a ``ExecutorClient`` callable transport, not another
    request/response model.  The JSON bytes are passed to Crucible unchanged;
    its bridge owns harness materialisation and returns the canonical response.
    The temporary host request/result files are exact, per-call paths and are
    removed on every normal, malformed, non-zero, and timeout path.
    """
    if not isinstance(payload, str):
        raise TypeError("protocol payload must be JSON text")
    if len(payload.encode("utf-8")) > 16 * 1024 * 1024:
        raise ValueError("protocol payload exceeds the 16 MiB bridge limit")
    try:
        request = json.loads(payload)
    except Exception as exc:
        raise ValueError(f"protocol payload is not JSON: {exc}") from exc
    if not isinstance(request, dict):
        raise ValueError("protocol payload must be a JSON object")
    check_version(str(request.get("protocol_version", "")))

    stage_root = os.environ.get(
        "PRISM_PROTOCOL_STAGE",
        os.path.join(DEFAULT_CRUCIBLE, ".prism-stage", "protocol"))
    os.makedirs(stage_root, mode=0o700, exist_ok=True)
    tag = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
    request_fd, request_path = tempfile.mkstemp(
        prefix=f"request-{tag}-", suffix=".json", dir=stage_root, text=True)
    os.close(request_fd)
    result_fd, result_path = tempfile.mkstemp(
        prefix=f"result-{tag}-", suffix=".json", dir=stage_root, text=True)
    os.close(result_fd)
    try:
        with open(request_path, "w", encoding="utf-8") as fh:
            fh.write(payload)
        # ``timeout`` is the whole adapter deadline.  It includes VM command
        # dispatch, Crucible preflight, materialisation, execution and cleanup.
        # The bridge receives the same value inside the signed request; this
        # outer deadline prevents setup or teardown from escaping it.
        command = (
            f"cd {shlex.quote(DEFAULT_CRUCIBLE)} && "
            f"sudo python3 -m crucible.prism_bridge "
            f"--request {shlex.quote(request_path)} "
            f"--out {shlex.quote(result_path)}")
        try:
            rc, stdout, stderr = _vm(command, max(1, int(timeout)))
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(
                f"Crucible exceeded the {timeout:g}s whole-job deadline") from exc
        except FileNotFoundError as exc:
            raise CrucibleUnavailable("limactl is not installed") from exc
        if rc != 0:
            raise CrucibleUnavailable(
                "Crucible bridge failed before returning a response: "
                + (stderr or stdout)[-1000:])
        try:
            with open(result_path, encoding="utf-8") as fh:
                response = fh.read()
        except OSError as exc:
            raise CrucibleUnavailable(
                f"Crucible did not export its protocol response: {exc}") from exc
        # Do not normalize, enrich, or map the response here.  The canonical
        # protocol parser and its strict security gate must see exactly what
        # the bridge emitted.
        return response
    finally:
        cleanup_errors = []
        for path in (request_path, result_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                continue
            except OSError as exc:
                cleanup_errors.append(f"{path}: {exc}")
        if cleanup_errors and sys.exc_info()[0] is None:
            raise CrucibleUnavailable(
                "host protocol staging cleanup failed: "
                + "; ".join(cleanup_errors))


#: Files whose contents define a workspace's "shape" for CRUCIBLE's cache.
_MANIFEST_IDENTITY = {
    "go.mod":           lambda b, e: b.replace("module probe", f"module probe{e}", 1),
    "package.json":     lambda b, e: b.replace('"name":"probe"', f'"name":"probe{e}"', 1)
                                      .replace('"name": "probe"', f'"name": "probe{e}"', 1),
    "pom.xml":          lambda b, e: b.replace("<artifactId>probe</artifactId>",
                                               f"<artifactId>probe{e}</artifactId>", 1),
    "requirements.txt": lambda b, e: f"# experiment {e}\n{b}",
    "pyproject.toml":   lambda b, e: b.replace('name = "probe"', f'name = "probe{e}"', 1),
    # A Dockerfile-declared harness may carry NO dependency manifest at all --
    # the Java probe is one .java file and a Dockerfile. Two such experiments
    # are then byte-identical in every file CRUCIBLE keys on, and the second
    # replays the first's build: observed, a SAFE Java probe returning the
    # vulnerable probe's marker and scoring proven_vulnerable. The declared plan
    # is itself part of the identity, so it gets the tag too.
    "Dockerfile":       lambda b, e: b.replace(
        "\nWORKDIR", f"\nLABEL prism.experiment=\"{e}\"\nWORKDIR", 1),
}


def _write_harness(workspace: str, language: str, files: Dict[str, str],
                   experiment_id: str = "") -> None:
    """Materialise the harness, giving each experiment a unique manifest identity.

    CRUCIBLE caches build snapshots keyed on the dependency-manifest SHAPE, not
    on source content. That is right for a build agent -- re-resolving identical
    dependencies is waste -- and wrong for a security probe, where two
    experiments share a manifest and differ only in the program.

    Observed before this: a Go probe returned the marker of a PREVIOUS
    experiment, because `go.mod` was byte-identical so the snapshot hit and the
    cached binary ran. A stale answer to a security question is worse than no
    answer, and it is worse still because it looks like a result.

    Rather than defeat CRUCIBLE's caching -- which is correct for its own
    purpose, and whose internals are not this boundary's business -- each
    experiment declares a distinct module/package/artifact name. Different
    experiment, different shape, no collision, cache still doing its job within
    an experiment's own retries.

    THE IDENTITY IS THE CONTENT, NOT THE NAME
    -----------------------------------------
    It used to be the last 12 alphanumerics of the experiment id. Measured: a
    matched pair -- `...-v-go-package-level-func` and `...-s-go-package-level-func`
    -- agrees in its last 12 alphanumerics, so the SAFE Go harness and the SAFE
    Java harness both replayed the VULNERABLE one's cached build and were scored
    `proven_vulnerable` while their own source prints "denied". A false positive
    manufactured by a cache key, in the exact shape this function was written to
    prevent, because the mitigation trusted callers to make their names differ
    in a suffix they cannot see.

    So the tag is a digest of the experiment id AND every harness file. Two
    experiments that differ anywhere in what they will run get different
    identities without anyone having to name them carefully, and a retry of the
    same experiment ships the same bytes and still hits its own cache.
    """
    os.makedirs(workspace, exist_ok=True)
    ident = hashlib.sha256()
    ident.update((experiment_id or "").encode())
    for rel in sorted(files):
        ident.update(b"\0")
        ident.update(rel.encode())
        ident.update(b"\0")
        ident.update(files[rel].encode())
    tag = ident.hexdigest()[:12]
    for rel, body in files.items():
        fn = os.path.basename(rel)
        if fn in _MANIFEST_IDENTITY:
            body = _MANIFEST_IDENTITY[fn](body, tag)
        p = os.path.join(workspace, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(body)


def execute(language: str, files: Dict[str, str], marker: str,
            experiment_id: str = "", timeout_sec: int = 180,
            budget: int = 2, mem_mb: int = 2048) -> Dict[str, Any]:
    """Run one harness in CRUCIBLE and map the result onto a PRISM outcome."""
    # IDENTITY IS CONTENT, NOT NAME -- a second time, one layer up.
    #
    # `_write_harness` already derives the dependency-manifest tag from the
    # harness bytes, which fixed CRUCIBLE replaying a cached BUILD. But the
    # request_id handed to the bridge is whatever the caller chose, and the
    # bridge plans against it: rerunning the same experiment_id with completely
    # different files replayed the earlier run's EXECUTION PLAN.
    #
    # Measured: an experiment that once shipped `prop_man/mongo_property_manager.py`
    # left a `mongodb` sidecar in its plan. A later run under the same id shipped
    # 25 modules, none of which mentions mongo -- and CRUCIBLE still tried to
    # start mongodb, failed, and the run was scored against an application that
    # never booted. Same failure class as the original cache collision, and the
    # same fix: the name must not be able to outlive the content it named.
    _content = hashlib.sha256()
    for _rel in sorted(files):
        _content.update(_rel.encode()); _content.update(b"\0")
        _content.update(files[_rel].encode()); _content.update(b"\0")
    _cdig = _content.hexdigest()[:12]
    experiment_id = (f"{experiment_id}-{_cdig}" if experiment_id
                     else f"exp-{uuid.uuid4().hex[:12]}-{_cdig}")
    started = time.time()
    base = {
        "experiment_id": experiment_id,
        "language": language,
        "marker": marker,
        "outcome": "executor_unavailable",
        "crucible_state": "",
        "detail": "",
        "stdout": "", "stderr": "", "exit_code": None,
        "evidence_fp": "", "crucible_version": "", "bridge_version": "",
        "elapsed_sec": 0.0, "marker_observed": False,
        "cleanup_verified": False,
    }

    ok, why = vm_available()
    if not ok:
        base["detail"] = why
        base["elapsed_sec"] = round(time.time() - started, 3)
        return base

    guest_ws = f"/tmp/prism-harness/{experiment_id}"
    rc, home, _ = _vm("echo $HOME", 60)
    # The harness is WRITTEN on the host and COPIED from inside the guest, so
    # the staging directory must be one the VM actually mounts. `/tmp` is not:
    # the guest has its own. Every probe then failed to stage and reported
    # `executor_unavailable` -- honest, but it made CRUCIBLE quietly unusable
    # by default, and an executor that is never reached proves nothing while
    # looking like an environment problem. Default to a directory inside the
    # CRUCIBLE checkout, which is mounted by construction.
    host_stage = os.path.join(
        os.environ.get("PRISM_HARNESS_STAGE",
                       os.path.join(DEFAULT_CRUCIBLE, ".prism-stage")),
        "prism-harness", experiment_id)
    _write_harness(host_stage, language, files, experiment_id)

    # Ship the harness in through the VM's own filesystem, then run it from a
    # guest-local path: a host mount would put the sandbox's writes back on the
    # host, which is exactly what the containment is for.
    quoted = shlex.quote(host_stage)
    rc, out, err = _vm(f"rm -rf {shlex.quote(guest_ws)} && "
                       f"mkdir -p {shlex.quote(os.path.dirname(guest_ws))} && "
                       f"cp -r {quoted} {shlex.quote(guest_ws)} && "
                       f"ls {shlex.quote(guest_ws)}", 300)
    if rc != 0:
        base["detail"] = (
            f"could not stage harness into the VM from {host_stage!r}: "
            f"{err[-300:]} -- the staging directory must be inside a path the "
            f"VM mounts; set PRISM_HARNESS_STAGE to one")
        base["elapsed_sec"] = round(time.time() - started, 3)
        return base

    req = {"request_id": experiment_id, "workspace": guest_ws,
           "budget": budget, "mem_mb": mem_mb, "timeout_sec": timeout_sec,
           "network": "hermetic", "use_cache": False}
    rc, out, err = _vm(
        f"printf %s {shlex.quote(json.dumps(req))} > {shlex.quote(guest_ws)}.req.json && "
        f"cd {shlex.quote(DEFAULT_CRUCIBLE)} && "
        f"sudo python3 -m crucible.prism_bridge "
        f"--request {shlex.quote(guest_ws)}.req.json",
        timeout_sec + 600)

    body = out[out.find("{"):out.rfind("}") + 1] if "{" in out else ""
    try:
        res = json.loads(body)
    except Exception as e:  # prism: observable-via the structured outcome below, which names the parse failure and never becomes a negative result
        base["outcome"] = "failed"
        base["detail"] = (f"bridge produced no parseable result "
                          f"({type(e).__name__}): {(err or out)[-400:]}")
        base["elapsed_sec"] = round(time.time() - started, 3)
        return base

    if os.environ.get("PRISM_CRUCIBLE_DEBUG"):
        base["_bridge_raw"] = res
    base["crucible_state"] = res.get("state", "")
    base["detail"] = res.get("detail", "")
    base["stdout"] = res.get("stdout", "")
    base["stderr"] = res.get("stderr", "")
    base["exit_code"] = res.get("exit_code")
    base["evidence_fp"] = res.get("evidence_fp", "")
    base["crucible_version"] = res.get("crucible_version", "")
    base["bridge_version"] = res.get("bridge_version", "")
    base["elapsed_sec"] = round(time.time() - started, 3)

    haystack = (res.get("stdout", "") or "") + "\n" + "\n".join(
        (a.get("stdout") or "") for a in (res.get("attempts") or []))
    base["marker_observed"] = marker in haystack

    outcome = STATE_MAP.get(res.get("state", ""), "inconclusive")
    if outcome == "proven_vulnerable" and not base["marker_observed"]:
        # The harness exited 0 without emitting its marker. That is not a
        # reproduction; it is a harness that did not do what it claimed. Calling
        # it proven would let any exit-0 program manufacture a vulnerability.
        outcome = "inconclusive"
        base["detail"] = ((base["detail"] + " | ") if base["detail"] else "") + (
            "exit 0 but the experiment marker never appeared in stdout; the "
            "probe did not demonstrate what it asserts")
    if outcome == "not_reproduced" and base["marker_observed"]:
        # The harness says no and the marker says yes. That is a CONTRADICTION,
        # not a proof, and promoting it to `proven_vulnerable` manufactures a
        # positive from a single signal -- the mirror of the exit-0 rule above,
        # which refuses to manufacture one from an exit code alone.
        #
        # Measured: a reflected-XSS probe whose safe variant HTML-escapes the
        # payload emits `&lt;script&gt;7731904&lt;/script&gt;`, which still
        # contains the marker `7731904`. The escaping is the whole defence, and
        # the marker surviving in neutralised form is evidence of SAFETY. The
        # promotion scored it `proven_vulnerable`.
        #
        # A marker that can survive its own neutralisation cannot carry the
        # verdict, and the transport cannot know which form is dangerous -- only
        # the probe knows that. So the disagreement is reported rather than
        # resolved.
        outcome = "inconclusive"
        base["detail"] = ((base["detail"] + " | ") if base["detail"] else "") + (
            "the harness reported no reproduction but its marker appears in the "
            "output; a marker that survives neutralisation (an escaped payload "
            "still contains it) cannot decide this, so the disagreement is "
            "reported rather than resolved")

    # ---- a probe may declare its own experiment invalid ---------------------
    # Exit 2 is reserved: "I could not run a valid experiment". CRUCIBLE maps
    # every non-zero exit to `not_reproduced`, which conflates the probe's
    # considered negative (exit 1: the payload did not reproduce) with its
    # refusal to answer.
    #
    # Measured on an absence shape. A rate-limiting probe whose control arm
    # cannot see a limiter it KNOWS is present printed "INSTRUMENT UNVALIDATED"
    # and exited 2 -- and was scored `not_reproduced`, a clean negative about an
    # application it had never validly measured. The probe did the honest thing
    # and the transport overrode it.
    #
    # Any exit code other than 0 or 1 is treated the same way: a considered
    # negative is exit 1 and nothing else. Mis-reading an unusual exit code as
    # inconclusive costs a proof; reading it as `not_reproduced` costs a false
    # assurance, and only one of those is recoverable.
    _m = re.search(r"exited\s+(\d+)", str(res.get("detail", "")))
    if outcome == "not_reproduced" and _m and int(_m.group(1)) not in (0, 1):
        outcome = "inconclusive"
        base["detail"] = ((base["detail"] + " | ") if base["detail"] else "") + (
            f"the harness exited {_m.group(1)}, which is not its considered "
            f"negative (exit 1); it did not report that the payload failed to "
            f"reproduce, so this is not a statement about the code")

    # ---- a negative result must be a statement about the CODE ---------------
    # Both of the following were observed producing a confident
    # `not_reproduced` for a repository that is, in fact, vulnerable.
    attempts = res.get("attempts") or []

    # 1. The harness never ran. CRUCIBLE inferred a `mongodb` sidecar from a
    #    module that the experiment's import closure never touches, failed to
    #    start it, and reported `not_reproduced`. Nothing was executed, so
    #    "did not reproduce" was a statement about the executor.
    #
    #    The FIRST version of this guard tested `failed_step != "run"`, which
    #    looked right and was dead on arrival: the bridge reports
    #    `failed_step: "run"` even for a sidecar failure -- its diagnosis is
    #    "run failed: sidecar `mongodb` failed to start". The guard was verified
    #    against a hand-made attempts dict carrying `failed_step: "sidecar"`, a
    #    value CRUCIBLE never emits, so the test passed and the guard never
    #    fired. Checking a guard against a fabricated input is not checking it.
    #
    #    The real signal is simpler and does not depend on the bridge's
    #    vocabulary: A HARNESS THAT RAN REPORTS AN EXIT CODE. Every genuine
    #    result carries "exited N" in `detail`; the sidecar failure carries no
    #    exit code at all, because nothing exited.
    if outcome == "not_reproduced" and not _m:
        outcome = "inconclusive"
        outcome_detail = str(res.get("detail", ""))[:160] or "no detail"
        base["detail"] = ((base["detail"] + " | ") if base["detail"] else "") + (
            f"the harness reported no exit code, so it did not run to a "
            f"verdict ({outcome_detail}); 'did not reproduce' would describe "
            f"the executor, not the code")

    # 2. The subject was substituted. When a shipped package fails to import,
    #    CRUCIBLE's repair step installs it FROM THE NETWORK -- so the probe
    #    ran against the published, already-patched release instead of the
    #    checkout under test, and reported `not_reproduced`. Observed exactly
    #    this on wsgidav: `python module `wsgidav` missing -> pip install
    #    wsgidav`, which then denied the traversal that the checked-out
    #    revision allows.
    shipped = {rel.split("/")[0] for rel in files if "/" in rel}
    substituted = sorted(
        name for name in shipped
        for a in attempts
        if name and re.search(rf"(?:install|missing).*\b{re.escape(name)}\b|"
                              rf"\b{re.escape(name)}\b.*(?:missing|install)",
                              str(a.get("diagnosis") or "")))
    if substituted:
        base["subject_substituted"] = substituted
        if outcome in ("not_reproduced", "proven_vulnerable"):
            outcome = "inconclusive"
            base["detail"] = ((base["detail"] + " | ") if base["detail"] else "") + (
                f"the executor installed {substituted} from the network after a "
                f"failed import, so the code under test was not the code shipped")
    base["outcome"] = outcome
    assert outcome in OUTCOMES, outcome

    rc2, _, _ = _vm(f"sudo rm -rf {shlex.quote(guest_ws)} {shlex.quote(guest_ws)}.req.json && "
                    f"test ! -e {shlex.quote(guest_ws)} && echo GONE", 120)
    base["cleanup_verified"] = rc2 == 0
    return base
