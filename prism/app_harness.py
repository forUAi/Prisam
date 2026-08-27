"""Stand a real application up in the sandbox, drive it over loopback, tear it down.

WHY THIS EXISTS
---------------
The unit-level harness builder attempts proof on 4.3% of what PRISM reports and
succeeds on 0% (G19). The 91.8% it cannot reach are classes proven by driving a
RUNNING APPLICATION -- XSS, untrusted data in a response, log injection, missing
rate limiting, mass assignment, file upload. Every one is "send a request,
observe a response or a side effect", which is the simplest proof technology in
the system and the one that covers the most findings.

It was believed impossible under hermetic isolation. Measured otherwise (G20):
hermetic forbids EGRESS, not loopback. A server on 127.0.0.1 driven from the
same container works, and an in-process SQLite satisfies a SQL probe with no
sidecar at all.

WHERE THE DEFECTS WILL BE
-------------------------
Eleven of eleven proof-layer defects so far have been in failure handling, not
happy paths. So the lifecycle here is written failure-first, and every stage that
can fail has exactly one honest outcome:

    startup crashed          -> exit 2   could not run a valid experiment
    never became ready       -> exit 2   could not run a valid experiment
    endpoint echoes nothing  -> exit 2   the instrument is unvalidated
    payload reflected        -> exit 0   reproduced
    payload not reflected    -> exit 1   the probe's CONSIDERED negative

Exit 2 is the contract's reserved "I could not measure this", and the transport
maps anything other than 0 or 1 to `inconclusive`. RULE 0 decides every one of
these: mis-reading a startup failure as `inconclusive` costs a proof; reading it
as `not_reproduced` costs a false assurance about an application that never ran.
Only one of those is recoverable.

THE REACHABILITY CONTROL IS NOT OPTIONAL
----------------------------------------
Contract rule 3 was written for absence shapes -- prove you can see the control
before reporting it missing. Building this made it clear the rule is more general
than that, because a TAINT shape fails the same way in the opposite direction:

    absence shape, probe misses the control  -> false VULNERABLE
    taint shape,   probe misses the sink     -> false SAFE

An XSS probe that requests the wrong path, or the right path with the wrong
parameter name, sees no reflection and concludes the application escapes its
input. It does not. So before a payload is judged neutralised, the probe sends a
BENIGN token and requires it back: an endpoint that will not echo an innocuous
string cannot demonstrate anything about a dangerous one.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

#: Reserved exit codes. The transport already maps anything but 0/1 to
#: `inconclusive`; these name the reasons so a reader of stdout knows which.
EXIT_REPRODUCED = 0
EXIT_NOT_REPRODUCED = 1
EXIT_CANNOT_MEASURE = 2

DEFAULT_PORT = 8099
#: Seconds to wait for the application to begin serving. Generous: a slow start
#: misread as a startup failure costs a proof, which rule 0 prefers to the
#: alternative, but there is no reason to spend proofs on impatience.
DEFAULT_READY_TIMEOUT = 40


@dataclass
class AppProbe:
    """An application, a way to start it, and one experiment to run against it."""
    language: str
    #: The application's own source, relative path -> contents.
    files: Dict[str, str]
    #: Shell command that starts the server in the foreground.
    start: str
    #: Path that must answer before probing begins.
    ready_path: str = "/"
    port: int = DEFAULT_PORT
    #: Path and query parameter the experiment drives.
    probe_path: str = "/"
    param: str = "q"
    #: Payload, and the exact text whose presence proves reproduction. The
    #: marker MUST be a form the defence destroys -- contract rule 2.
    payload: str = ""
    marker: str = ""
    expects: str = "reproduces"          # reproduces | does_not_reproduce
    note: str = ""
    ready_timeout: int = DEFAULT_READY_TIMEOUT

    @property
    def digest(self) -> str:
        h = hashlib.sha256()
        for k in sorted(self.files):
            h.update(k.encode()); h.update(b"\0"); h.update(self.files[k].encode())
        h.update(self.start.encode()); h.update(self.payload.encode())
        return h.hexdigest()[:16]


_PY_DRIVER = '''\
import os, signal, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

PORT = {port}
BASE = "http://127.0.0.1:%d" % PORT
READY_PATH = {ready_path!r}
PROBE_PATH = {probe_path!r}
PARAM = {param!r}
PAYLOAD = {payload!r}
MARKER = {marker!r}
READY_TIMEOUT = {ready_timeout}
BENIGN = "reachability-{benign}"


def get(path, timeout=8):
    """(status, body). A transport error is not a 200 with an empty body."""
    try:
        r = urllib.request.urlopen(BASE + path, timeout=timeout)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as exc:
        return None, "%s: %s" % (type(exc).__name__, exc)


def cannot_measure(why):
    print("CANNOT MEASURE: %s" % why)
    return EXIT


app = subprocess.Popen({start!r}, shell=True, cwd="/app",
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       preexec_fn=os.setsid, text=True)
EXIT = 2
code = 2
try:
    # ---- stage 1: did it start, and did it stay up? ----------------------
    deadline = time.time() + READY_TIMEOUT
    ready = False
    while time.time() < deadline:
        if app.poll() is not None:
            out = app.stdout.read() if app.stdout else ""
            print("APPLICATION EXITED DURING STARTUP rc=%s" % app.returncode)
            print(out[-1500:])
            raise SystemExit(cannot_measure("the application never served"))
        st, _ = get(READY_PATH, timeout=3)
        if st is not None:
            ready = True
            break
        time.sleep(0.4)
    if not ready:
        print("APPLICATION NEVER BECAME READY within %ss" % READY_TIMEOUT)
        raise SystemExit(cannot_measure("readiness timeout"))
    print("READY: %s answered" % READY_PATH)

    # ---- stage 2: prove the instrument before trusting a negative --------
    # Contract rule 3. An endpoint that will not echo a BENIGN token cannot
    # demonstrate anything about a dangerous one, and "not reflected" would
    # then mean "wrong endpoint" rather than "input is escaped".
    ctl_url = "%s?%s=%s" % (PROBE_PATH, PARAM, urllib.parse.quote(BENIGN))
    st, body = get(ctl_url)
    print("CONTROL %s -> %s" % (ctl_url, st))
    if st is None or BENIGN not in body:
        print("CONTROL BODY: %s" % body[:400])
        raise SystemExit(cannot_measure(
            "the endpoint did not echo a benign token, so it cannot show "
            "whether a payload was neutralised"))
    print("INSTRUMENT VALIDATED: benign token echoed")

    # ---- stage 3: the experiment ----------------------------------------
    url = "%s?%s=%s" % (PROBE_PATH, PARAM, urllib.parse.quote(PAYLOAD))
    st, body = get(url)
    print("SUBJECT %s -> %s" % (url, st))
    print("BODY: %s" % body[:600])
    if MARKER in body:
        print(MARKER)
        code = 0
    else:
        print("NOT REPRODUCED: the marker does not appear in the response")
        code = 1
finally:
    # ---- stage 4: teardown, verified ------------------------------------
    try:
        os.killpg(os.getpgid(app.pid), signal.SIGTERM)
        app.wait(timeout=10)
    except Exception:
        try:
            os.killpg(os.getpgid(app.pid), signal.SIGKILL)
        except Exception:
            pass
    st, _ = get(READY_PATH, timeout=2)
    print("TEARDOWN: port still answering" if st is not None else "TEARDOWN: down")
sys.exit(code)
'''


def build(probe: AppProbe) -> Tuple[Dict[str, str], str]:
    """(files, marker) ready for crucible_transport.execute."""
    if probe.language != "python":
        raise ValueError(
            "only python applications are driven today; %r would need its own "
            "driver, and shipping a driver that cannot run is worse than "
            "declining" % probe.language)
    driver = _PY_DRIVER.format(
        port=probe.port, ready_path=probe.ready_path, probe_path=probe.probe_path,
        param=probe.param, payload=probe.payload, marker=probe.marker,
        ready_timeout=probe.ready_timeout, start=probe.start,
        benign=probe.digest[:8])
    files = dict(probe.files)
    files["driver.py"] = driver
    files.setdefault("Dockerfile",
                     "FROM python:3.12-slim\nWORKDIR /app\nCOPY . /app\n"
                     'CMD ["python3", "driver.py"]\n')
    return files, probe.marker
