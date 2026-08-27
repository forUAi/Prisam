"""Client for the PRISM <-> CRUCIBLE protocol.

Every failure path in this file resolves to an explicit non-safety outcome. That
is the whole design constraint: a scanner whose executor is down must say so, not
report a shorter findings list. There is no code path here that can produce a
verdict a caller could read as "safe".

PRISM never executes the repository. This client sends a description of an
experiment and interprets what comes back.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace
from typing import Callable, Dict, List, Optional

from . import diagnostics as _D
from .protocol import (ExecutionRequest, ExecutionResponse, ProtocolError,
                       PROTOCOL_VERSION, response_from_json, unavailable)


@dataclass
class RetryPolicy:
    attempts: int = 3
    base_delay_sec: float = 0.2
    max_delay_sec: float = 5.0
    #: Outcomes worth retrying. A `failed` build will fail again; an unreachable
    #: executor might not be.
    retry_on_transport: bool = True

    def delay(self, attempt: int) -> float:
        return min(self.max_delay_sec, self.base_delay_sec * (2 ** attempt))


class Cancelled(RuntimeError):
    pass


@dataclass
class ExecutorStats:
    sent: int = 0
    ok: int = 0
    transport_errors: int = 0
    protocol_errors: int = 0
    timeouts: int = 0
    retries: int = 0
    cancelled: int = 0


class ExecutorClient:
    """Talks to a CRUCIBLE endpoint, or reports that it cannot.

    `transport` exists so the fake executor and the contract tests can drive the
    same code path the real one does; there is no separate "test mode".
    """

    def __init__(self, endpoint: Optional[str] = None,
                 transport: Optional[Callable[[str, float], str]] = None,
                 retry: Optional[RetryPolicy] = None,
                 cancel_event: Optional[threading.Event] = None):
        self.endpoint = endpoint
        self._transport = transport
        self.retry = retry or RetryPolicy()
        self.cancel = cancel_event or threading.Event()
        self.stats = ExecutorStats()
        # Exact transport bytes from the most recent delivery.  The strict
        # runtime worker archives these before committing an attempt so a
        # malformed or inadmissible response remains diagnosable.  Executor
        # clients are intentionally sequential (run_all is sequential too).
        self.last_raw_response = ""

    # ------------------------------------------------------------------ #
    @property
    def available(self) -> bool:
        return bool(self.endpoint or self._transport)

    def run(self, req: ExecutionRequest) -> ExecutionResponse:
        """Execute one experiment. Never raises; never returns a safety verdict."""
        self.last_raw_response = ""
        req.protocol_version = PROTOCOL_VERSION
        try:
            req.validate()
        except ProtocolError as e:
            _D.caught("executor", "malformed_request", e, severity="error",
                      impact="adjudication_unavailable",
                      remediation="PRISM built an invalid experiment; this is a "
                                  "PRISM bug. Nothing was executed.")
            return unavailable(req.experiment_id,
                               f"PRISM produced an invalid request: {e}")

        if not self.available:
            _D.caught("executor", "executor_unavailable",
                      RuntimeError("no CRUCIBLE endpoint configured"),
                      severity="degraded", impact="adjudication_unavailable",
                      affects=["runtime-evidence"],
                      message="No CRUCIBLE executor is configured, so no runtime "
                              "evidence was obtained. Runtime-required classes "
                              "report executor_unavailable, which is not a "
                              "safety verdict.",
                      remediation="Configure a CRUCIBLE endpoint to obtain "
                                  "runtime evidence.")
            return unavailable(req.experiment_id,
                               "No CRUCIBLE executor is configured.")

        payload = json.dumps(req.dict(), default=str)
        last: Optional[str] = None
        for attempt in range(max(1, self.retry.attempts)):
            if self.cancel.is_set():
                self.stats.cancelled += 1
                return unavailable(req.experiment_id,
                                   "Cancelled before the experiment completed.")
            if attempt:
                self.stats.retries += 1
                time.sleep(self.retry.delay(attempt - 1))
            self.stats.sent += 1
            try:
                raw = self._send(payload, float(req.timeout_sec))
            except TimeoutError as e:
                self.stats.timeouts += 1
                last = f"timeout: {e}"
                continue
            except Cancelled:
                self.stats.cancelled += 1
                return unavailable(req.experiment_id,
                                   "Cancelled before the experiment completed.")
            except Exception as e:  # prism: observable-via the executor_unreachable diagnostic and the executor_unavailable outcome returned below
                self.stats.transport_errors += 1
                last = f"{type(e).__name__}: {e}"
                if not self.retry.retry_on_transport:
                    break
                continue

            self.last_raw_response = raw

            try:
                resp = response_from_json(raw, req)
            except ProtocolError as e:
                # A malformed answer is not an answer. It must never decay into
                # "nothing found".
                self.stats.protocol_errors += 1
                _D.caught("executor", "malformed_response", e, severity="error",
                          impact="adjudication_unavailable",
                          affects=["runtime-evidence"],
                          remediation="The executor returned something this "
                                      "protocol version cannot safely interpret. "
                                      "Treated as inconclusive, never as clean.")
                return ExecutionResponse(
                    experiment_id=req.experiment_id, outcome="inconclusive",
                    execution_status="not_attempted",
                    notes=f"Executor response could not be interpreted: {e}")
            self.stats.ok += 1
            return resp

        _D.caught("executor", "executor_unreachable",
                  RuntimeError(last or "unknown"), severity="degraded",
                  impact="adjudication_unavailable", affects=["runtime-evidence"],
                  message=f"CRUCIBLE did not answer after "
                          f"{self.retry.attempts} attempt(s): {last}",
                  remediation="No runtime evidence was obtained; this is not a "
                              "safety verdict.")
        return unavailable(req.experiment_id,
                           f"CRUCIBLE did not answer after "
                           f"{self.retry.attempts} attempt(s): {last}.")

    def run_validation(self, req: ExecutionRequest) -> ExecutionResponse:
        """Run the strict candidate-bound contract.

        ``run`` remains available for legacy workload experiments. Only this
        method checks subject/harness/execution identity and matched controls,
        and therefore only its accepted response may be written as runtime
        evidence capable of resolving a durable candidate.
        """
        try:
            req.validate_security()
        except ProtocolError as exc:
            _D.caught(
                "executor", "malformed_security_request", exc,
                severity="error", impact="adjudication_unavailable",
                affects=["runtime-evidence"],
                remediation="Rebuild the candidate-bound experiment with exact "
                            "artifact, harness, execution and capability identity.")
            return unavailable(
                req.experiment_id,
                f"PRISM produced an inadmissible security request: {exc}")
        response = self.run(req)
        try:
            response.validate_security(req)
        except ProtocolError as exc:
            _D.caught(
                "executor", "inadmissible_security_response", exc,
                severity="error", impact="adjudication_unavailable",
                affects=["runtime-evidence"],
                remediation="The executor response was retained as an attempt "
                            "but cannot resolve the candidate.")
            # Preserve the executor's exact canonical response fields for the
            # durable attempt archive.  Discarding them here used to erase the
            # very identity/capture/cleanup evidence needed to diagnose why an
            # experiment was inadmissible.  A potentially resolving positive
            # or considered-negative is normalized to ``inconclusive``; the
            # already non-safety outcomes retain their more precise category.
            outcome = ("inconclusive" if response.outcome in {
                "proven_vulnerable", "not_reproduced"
            } else response.outcome)
            note = ("Executor response is not admissible candidate-bound "
                    f"evidence: {exc}")
            if response.notes:
                note += " Original executor note: " + response.notes
            return replace(response, outcome=outcome, notes=note)
        return response

    # ------------------------------------------------------------------ #
    def _send(self, payload: str, timeout: float) -> str:
        if self._transport is not None:
            return self._transport(payload, timeout)
        rq = urllib.request.Request(
            self.endpoint, data=payload.encode(),
            headers={"Content-Type": "application/json",
                     "X-PRISM-Protocol": PROTOCOL_VERSION})
        try:
            with urllib.request.urlopen(rq, timeout=timeout) as fh:
                return fh.read().decode("utf-8", "replace")
        except urllib.error.URLError as e:
            if isinstance(getattr(e, "reason", None), TimeoutError):
                raise TimeoutError(str(e))
            raise
        except TimeoutError:
            raise

    def run_all(self, reqs: List[ExecutionRequest]) -> List[ExecutionResponse]:
        return [self.run(r) for r in reqs]
