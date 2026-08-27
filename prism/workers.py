"""Ledger-controlled deterministic/model workers for bounded candidates.

This module owns dispatch mechanics, not security truth.  It leases an existing
candidate, archives a bounded evidence packet, records every provider attempt
*before* provider I/O, validates structured output, and moves the candidate to
an explicit resumable state when no trusted terminal proof exists.

A model response can never resolve a candidate directly.  Terminal resolution
is available only through the fail-closed ``DeterministicAdjudicator``, which
runs on the persisted packet before provider I/O.  Its named validators receive
the evidence packet, not model prose, and must return reproducible
citation-derived facts.  Without independently validated proof, even a
syntactically valid ``vulnerable`` or ``defended`` proposal becomes
``NEEDS_ESCALATION``.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .adjudication import (
    AdjudicationError,
    AdjudicationStatus,
    DeterministicAdjudicator,
)
from .evidence import (
    ATTEMPT_RECEIPT_SCHEMA,
    AttemptReceipt,
    CandidateEvidence,
    EvidenceArchive,
    EvidenceError,
    EvidencePacket,
    EvidencePacketBuilder,
)
from .identity import canonical_json, digest_value
from .ledger import (
    MODEL_DELIVERY_AMBIGUITY,
    MODEL_USAGE_UNKNOWN,
    SUBSTANTIVE_RESOLUTION_STATES,
    CandidateState,
    InvalidTransition,
    Ledger,
)
from .modelgate import (
    ModelGate,
    ModelResult,
    build_prompt,
    est_tokens,
    validate_schema,
)
from .registry import CLASS_SPECS


MODEL_RESULT_SCHEMA_ID = "prism-model-candidate-result/1"
MODEL_RESULT_SCHEMA = {
    "type": "object",
    "required": [
        "schema", "candidate_id", "verdict", "supporting_evidence",
        "counter_evidence", "exploit_preconditions", "mitigations",
        "missing_evidence", "runtime_needed", "confidence",
        "confidence_semantics", "new_security_facts",
        "candidate_expansion_hints",
    ],
    "additionalProperties": False,
    "properties": {
        "schema": {"type": "string", "enum": [MODEL_RESULT_SCHEMA_ID]},
        "candidate_id": {"type": "string", "maxLength": 128},
        "verdict": {
            "type": "string",
            "enum": [
                "vulnerable", "defended", "not_applicable", "unreachable",
                "needs_evidence", "needs_runtime", "uncertain",
            ],
        },
        "supporting_evidence": {
            "type": "array", "maxItems": 32,
            "items": {
                "type": "object", "required": ["evidence_id", "claim"],
                "additionalProperties": False,
                "properties": {
                    "evidence_id": {"type": "string", "maxLength": 128},
                    "claim": {"type": "string", "maxLength": 1200},
                },
            },
        },
        "counter_evidence": {
            "type": "array", "maxItems": 32,
            "items": {
                "type": "object", "required": ["evidence_id", "claim"],
                "additionalProperties": False,
                "properties": {
                    "evidence_id": {"type": "string", "maxLength": 128},
                    "claim": {"type": "string", "maxLength": 1200},
                },
            },
        },
        "exploit_preconditions": {
            "type": "array", "maxItems": 24,
            "items": {"type": "string", "maxLength": 600},
        },
        "mitigations": {
            "type": "array", "maxItems": 24,
            "items": {"type": "string", "maxLength": 600},
        },
        "missing_evidence": {
            "type": "array", "maxItems": 24,
            "items": {"type": "string", "maxLength": 600},
        },
        "runtime_needed": {"type": "boolean"},
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "confidence_semantics": {
            "type": "string", "enum": ["model_estimate_not_proof"],
        },
        "new_security_facts": {
            "type": "array", "maxItems": 16,
            "items": {
                "type": "object",
                "required": ["kind", "value", "supporting_evidence"],
                "additionalProperties": False,
                "properties": {
                    "kind": {"type": "string", "maxLength": 100},
                    "value": {"type": "string", "maxLength": 1200},
                    "supporting_evidence": {
                        "type": "array", "maxItems": 12,
                        "items": {"type": "string", "maxLength": 128},
                    },
                },
            },
        },
        "candidate_expansion_hints": {
            "type": "array", "maxItems": 12,
            "items": {"type": "string", "maxLength": 160},
        },
    },
}


MODEL_QUESTION = """Resolve only the candidate identified in this evidence packet.
Return one JSON object matching the schema below. Evidence references must be
the packet's evidence_id values or its candidate evidence reference. If context
is insufficient, use only system-issued expansion handles; never invent paths.
Your confidence is an estimate, not proof. You cannot close the obligation or
declare security/completeness. The deterministic engine will validate every
claim and decide the next ledger transition.

JSON SCHEMA:
""" + canonical_json(MODEL_RESULT_SCHEMA)


class WorkerError(RuntimeError):
    pass


@dataclass(frozen=True)
class ValidatedModelResult:
    schema: str
    candidate_id: str
    verdict: str
    supporting_evidence: Tuple[Mapping[str, str], ...]
    counter_evidence: Tuple[Mapping[str, str], ...]
    exploit_preconditions: Tuple[str, ...]
    mitigations: Tuple[str, ...]
    missing_evidence: Tuple[str, ...]
    runtime_needed: bool
    confidence: float
    confidence_semantics: str
    new_security_facts: Tuple[Mapping[str, Any], ...]
    candidate_expansion_hints: Tuple[str, ...]
    result_digest: str

    def identity_payload(self) -> Dict[str, Any]:
        """Canonical structured result whose digest was validated at ingress."""
        value = asdict(self)
        value.pop("result_digest")
        value["supporting_evidence"] = [
            dict(item) for item in self.supporting_evidence]
        value["counter_evidence"] = [
            dict(item) for item in self.counter_evidence]
        value["new_security_facts"] = [
            dict(item) for item in self.new_security_facts]
        value["candidate_expansion_hints"] = list(
            self.candidate_expansion_hints)
        return value

    def dict(self) -> Dict[str, Any]:
        return {**self.identity_payload(), "result_digest": self.result_digest}


def candidate_evidence_reference(packet: EvidencePacket) -> str:
    return "candidate:" + packet.candidate_evidence_digest


def model_question(packet: EvidencePacket) -> str:
    """Add system-owned opaque identities outside the redacted data channel.

    Digest-shaped identifiers deliberately trigger the generic high-entropy
    redactor when embedded in repository data. They are not repository data or
    secrets, however: the model must echo the candidate ID and cite exact
    evidence IDs. Supplying only this closed, system-generated control block in
    the question preserves both requirements without weakening redaction for
    any repository-controlled field.
    """
    control = {
        "candidate_id": packet.candidate_id,
        "packet_id": packet.packet_id,
        "allowed_evidence_ids": [
            candidate_evidence_reference(packet),
            *(excerpt.evidence_id for excerpt in packet.excerpts),
            *(fact.evidence_id for fact in packet.facts),
        ],
        "allowed_expansion_handles": [
            option.handle for option in packet.expansion_options],
    }
    return (MODEL_QUESTION + "\n\nSYSTEM-ISSUED CONTROL IDENTIFIERS "
            "(not repository data):\n" + canonical_json(control))


def validate_model_result(value: Any, packet: EvidencePacket) -> ValidatedModelResult:
    """Validate identity, schema, citations, and bounded expansion capabilities."""
    problems = validate_schema(value, MODEL_RESULT_SCHEMA)
    if problems:
        raise WorkerError("model result schema rejected: %s" % problems[:8])
    assert isinstance(value, dict)  # established by validate_schema
    if value["candidate_id"] != packet.candidate_id:
        raise WorkerError("model result belongs to a different candidate")

    allowed_evidence = {
        candidate_evidence_reference(packet),
        *(excerpt.evidence_id for excerpt in packet.excerpts),
        *(fact.evidence_id for fact in packet.facts),
    }
    cited: List[str] = []
    for item in value["supporting_evidence"] + value["counter_evidence"]:
        if not item["claim"].strip():
            raise WorkerError("model evidence claims cannot be empty")
        cited.append(item["evidence_id"])
    for fact in value["new_security_facts"]:
        if not fact["kind"].strip() or not fact["value"].strip():
            raise WorkerError("proposed security facts require a kind and value")
        if not fact["supporting_evidence"]:
            raise WorkerError("proposed security facts require cited packet evidence")
        cited.extend(fact["supporting_evidence"])
    unknown_evidence = sorted(set(cited) - allowed_evidence)
    if unknown_evidence:
        raise WorkerError("model cited evidence absent from its packet: %s" %
                          unknown_evidence)

    terminal_proposals = {"vulnerable", "defended", "not_applicable", "unreachable"}
    if value["verdict"] in terminal_proposals and not value["supporting_evidence"]:
        raise WorkerError("a terminal proposal requires cited supporting evidence")
    if value["verdict"] == "needs_runtime" and not value["runtime_needed"]:
        raise WorkerError("needs_runtime verdict must set runtime_needed")
    if not math.isfinite(float(value["confidence"])):
        raise WorkerError("model confidence must be finite")

    options = {option.handle for option in packet.expansion_options}
    raw_hints = value["candidate_expansion_hints"]
    if len(raw_hints) != len(set(raw_hints)):
        raise WorkerError("model repeated an expansion handle")
    hints = tuple(raw_hints)
    unknown_hints = sorted(set(hints) - options)
    if unknown_hints:
        raise WorkerError("model requested unissued expansion handles: %s" %
                          unknown_hints)
    canonical = {
        "schema": value["schema"],
        "candidate_id": value["candidate_id"],
        "verdict": value["verdict"],
        "supporting_evidence": value["supporting_evidence"],
        "counter_evidence": value["counter_evidence"],
        "exploit_preconditions": value["exploit_preconditions"],
        "mitigations": value["mitigations"],
        "missing_evidence": value["missing_evidence"],
        "runtime_needed": value["runtime_needed"],
        "confidence": value["confidence"],
        "confidence_semantics": value["confidence_semantics"],
        "new_security_facts": value["new_security_facts"],
        "candidate_expansion_hints": list(hints),
    }
    return ValidatedModelResult(
        schema=value["schema"], candidate_id=value["candidate_id"],
        verdict=value["verdict"],
        supporting_evidence=tuple(value["supporting_evidence"]),
        counter_evidence=tuple(value["counter_evidence"]),
        exploit_preconditions=tuple(value["exploit_preconditions"]),
        mitigations=tuple(value["mitigations"]),
        missing_evidence=tuple(value["missing_evidence"]),
        runtime_needed=bool(value["runtime_needed"]),
        confidence=float(value["confidence"]),
        confidence_semantics=value["confidence_semantics"],
        new_security_facts=tuple(value["new_security_facts"]),
        candidate_expansion_hints=hints,
        result_digest=digest_value(canonical))


@dataclass
class ModelRoute:
    """Exact provider/model identity and pricing for one replaceable worker."""

    gate: ModelGate
    provider: str
    model: str
    model_version: str
    tier: str = "efficient"
    escalated: bool = False
    input_usd_per_1k: float = 0.0
    output_usd_per_1k: float = 0.0

    def __post_init__(self) -> None:
        if not all((self.provider, self.model, self.model_version, self.tier)):
            raise WorkerError("model routes require exact provider/model/version/tier")
        if (not math.isfinite(self.input_usd_per_1k) or
                not math.isfinite(self.output_usd_per_1k) or
                min(self.input_usd_per_1k, self.output_usd_per_1k) < 0):
            raise WorkerError("model route prices must be finite and non-negative")
        if (self.input_usd_per_1k != self.gate.budget.usd_per_1k_in or
                self.output_usd_per_1k != self.gate.budget.usd_per_1k_out):
            raise WorkerError(
                "model route pricing differs from its enforced gate budget")
        if self.gate.provider != self.provider:
            raise WorkerError("model route provider differs from its governed gate")
        adapter = self.gate.adapter
        try:
            transport_attempts = int(getattr(
                adapter, "transport_attempts_per_complete", 1))
        except (TypeError, ValueError) as exc:
            raise WorkerError(
                "model adapter transport retry policy is malformed") from exc
        if transport_attempts != 1:
            raise WorkerError(
                "model adapter must disable internal transport retries; "
                "worker retries require one durable row per provider attempt")
        actual_model = getattr(adapter, "model", getattr(adapter, "model_id", ""))
        if actual_model and str(actual_model) != self.model:
            raise WorkerError("model route identity differs from its adapter")

    def identity(self) -> Dict[str, Any]:
        budget = self.gate.budget
        limiter = self.gate.limiter
        adapter = self.gate.adapter
        return {
            "provider": self.provider, "model": self.model,
            "model_version": self.model_version, "tier": self.tier,
            "escalated": self.escalated,
            "input_usd_per_1k": self.input_usd_per_1k,
            "output_usd_per_1k": self.output_usd_per_1k,
            # These limits change which durable candidates can actually reach
            # a provider in one analysis.  They therefore belong to analysis
            # identity, not merely to transient worker configuration.
            "gate_policy": {
                "attempts": self.gate.attempts,
                "base_delay_sec": self.gate.base_delay_sec,
                "timeout": self.gate.timeout_policy(),
                "budget": {
                    "max_calls": budget.max_calls,
                    "max_tokens": budget.max_tokens,
                    "max_usd": budget.max_usd,
                    "usd_per_1k_in": budget.usd_per_1k_in,
                    "usd_per_1k_out": budget.usd_per_1k_out,
                },
                "rate_limit": {
                    "per_minute": limiter.per_minute,
                    "concurrency": limiter.concurrency,
                },
            },
            # Explicit routes need the same boundary provenance as the legacy
            # single-adapter path.  Never include credentials or headers.
            "adapter": {
                "implementation": (
                    "%s.%s" % (type(adapter).__module__,
                                type(adapter).__qualname__)
                    if adapter is not None else "none"),
                "endpoint": str(
                    getattr(adapter, "url", getattr(adapter, "endpoint", ""))
                    or ""),
                "transport_attempts_per_complete": int(getattr(
                    adapter, "transport_attempts_per_complete", 1)),
            },
        }

    @property
    def digest(self) -> str:
        return digest_value(self.identity())


FaultInjector = Callable[[str, Mapping[str, Any]], None]


@dataclass(frozen=True)
class WorkerOutcome:
    candidate_id: str
    status: str
    candidate_state: str
    packet_ids: Tuple[str, ...]
    call_ids: Tuple[str, ...]
    providers: Tuple[str, ...]
    reason: str = ""


def _ledger_attempt_status(result: ModelResult,
                           validation_error: str = "") -> str:
    if validation_error or result.status in {"invalid", "injected"}:
        return "malformed"
    if result.status == "ok":
        return "accepted"
    if result.status == "refused":
        return "refused"
    if result.status == "rate":
        return "rate_limited"
    if result.status == "budget":
        return "budget_exhausted"
    if "timeout" in result.reason.lower() or "timed out" in result.reason.lower():
        return "timeout"
    if "cancel" in result.reason.lower():
        return "cancelled"
    return "failed"


class ModelWorker:
    """Process one bounded obligation with durable, at-least-once delivery."""

    def __init__(self, ledger: Ledger, packet_builder: EvidencePacketBuilder,
                 archive: EvidenceArchive, routes: Sequence[ModelRoute], *,
                 owner: str, lease_seconds: int = 300,
                 adjudicator: Optional[DeterministicAdjudicator] = None,
                 fault_injector: Optional[FaultInjector] = None):
        if not owner or lease_seconds <= 0:
            raise WorkerError("model workers require an owner and positive lease")
        if (adjudicator is not None and
                type(adjudicator) is not DeterministicAdjudicator):
            raise WorkerError(
                "adjudicator must be the fail-closed DeterministicAdjudicator; "
                "raw callbacks are untrusted and non-terminal")
        if not routes and adjudicator is None:
            raise WorkerError(
                "candidate workers require a deterministic adjudicator or at "
                "least one provider route")
        self.ledger = ledger
        self.packet_builder = packet_builder
        self.archive = archive
        self.routes = tuple(routes)
        # ``owner`` is the stable work-family/actor identity used for
        # attribution and expired-family recovery.  Every live worker gets a
        # distinct fencing token: two processes in the same family must never
        # mistake each other's active lease for their own.
        self.owner = owner
        self.lease_owner = "%s:%s" % (owner, uuid.uuid4().hex)
        self.lease_seconds = lease_seconds
        self.adjudicator = adjudicator
        self.fault_injector = fault_injector
        self._process_lock = threading.Lock()

    def _fault(self, phase: str, **context: Any) -> None:
        if self.fault_injector is not None:
            self.fault_injector(phase, context)

    def _validate_binding(self, evidence: CandidateEvidence,
                          row: Mapping[str, Any]) -> None:
        expected = {
            "analysis_id": evidence.analysis_id,
            "universe_id": evidence.universe_id,
            "member_id": evidence.member_id,
            "class_id": evidence.class_id,
            "candidate_key": evidence.candidate_key,
            "evidence_digest": evidence.candidate_evidence_digest,
        }
        mismatches = [key for key, value in expected.items() if row[key] != value]
        if row["candidate_id"] != evidence.candidate_id:
            mismatches.append("candidate_id")
        if mismatches:
            raise WorkerError("evidence does not match ledger candidate fields: %s" %
                              sorted(set(mismatches)))
        if evidence.analysis_id != self.packet_builder.analysis_id:
            raise WorkerError("worker packet builder is bound to another analysis")
        if evidence.artifact_id != self.packet_builder.artifact.artifact_id:
            raise WorkerError("worker packet builder is bound to another artifact")
        canonical = tuple(CLASS_SPECS[evidence.class_id].primitives)
        if tuple(evidence.primitives) != canonical:
            raise WorkerError("candidate primitives differ from the canonical registry")

    def _lease(self, evidence: CandidateEvidence) -> Tuple[Mapping[str, Any], bool]:
        row = self.ledger.candidate(evidence.candidate_id)
        self._validate_binding(evidence, row)
        if row["state"] in SUBSTANTIVE_RESOLUTION_STATES:
            return row, False
        # Runtime escalation is monotonic.  Requeueing can make the current
        # state PLANNED again, so inspect applied history and experiment rows,
        # not only the state column.  Packet-only proof must never erase a
        # previously established runtime obligation.
        runtime_states = {
            CandidateState.NEEDS_RUNTIME.value,
            CandidateState.RUNTIME_PENDING.value,
            CandidateState.RUNTIME_INCONCLUSIVE.value,
        }
        runtime_history = any(
            event["applied"] and (
                event["to_state"] in runtime_states or
                event["actor_kind"] == "executor")
            for event in self.ledger.event_history(evidence.candidate_id))
        runtime_experiment = self.ledger._one(
            "SELECT 1 AS present FROM runtime_experiments "
            "WHERE candidate_id=? LIMIT 1", (evidence.candidate_id,))
        if (row["state"] in runtime_states or runtime_history or
                runtime_experiment is not None):
            raise WorkerError(
                "candidate has a monotonic runtime obligation and is not "
                "eligible for static deterministic/model resolution")
        if row["state"] == CandidateState.LEASED.value:
            if row["lease_owner"] != self.lease_owner:
                raise WorkerError("candidate is leased by another worker instance")
            return row, True
        if row["state"] != CandidateState.PLANNED.value:
            try:
                row = self.ledger.requeue(
                    evidence.candidate_id,
                    reason="resume ledger-visible model obligation",
                    idempotency_key="model-requeue:%s:%s:%s" % (
                        evidence.candidate_id, row["state"], row["attempt_count"]))
            except InvalidTransition as exc:
                raise WorkerError("candidate is not eligible for model work: %s" %
                                  row["state"]) from exc
        leased = self.ledger.lease_candidate(
            evidence.candidate_id, self.lease_owner,
            lease_seconds=self.lease_seconds,
            idempotency_key="model-lease:%s:%s:%s" % (
                evidence.candidate_id, self.lease_owner,
                row["attempt_count"] + 1))
        return leased, True

    @staticmethod
    def _call_id(candidate_id: str, lease_attempt: int,
                 packet_id: str, route: ModelRoute,
                 provider_attempt: int) -> str:
        return digest_value({
            "kind": "bounded-model-attempt", "candidate_id": candidate_id,
            "lease_attempt": lease_attempt, "packet_id": packet_id,
            "route": route.identity(),
            # One durable model_calls row represents at most one provider
            # boundary crossing.  This ordinal makes governed retries distinct
            # without changing candidate or packet identity.
            "provider_attempt": provider_attempt,
        })

    def _new_receipt(self, call_id: str, packet: EvidencePacket,
                     route: ModelRoute) -> AttemptReceipt:
        result = route.gate.ask_once(
            model_question(packet), packet.model_data,
            MODEL_RESULT_SCHEMA)
        self._fault("after_provider", candidate_id=packet.candidate_id,
                    call_id=call_id, provider=route.provider)
        validation_error = ""
        structured: Optional[Mapping[str, Any]] = None
        if result.status == "ok":
            try:
                validated = validate_model_result(result.data, packet)
                structured = dict(result.data)
                response_digest = validated.result_digest
            except (WorkerError, EvidenceError, TypeError, ValueError) as exc:
                validation_error = str(exc)
                structured = dict(result.data) if isinstance(result.data, dict) else None
                response_digest = digest_value(structured) if structured is not None else ""
        else:
            structured = dict(result.data) if isinstance(result.data, dict) else None
            response_digest = digest_value(structured) if structured is not None else ""
        status = _ledger_attempt_status(result, validation_error)
        cached_input_tokens = int(getattr(result, "cached_input_tokens", 0) or 0)
        reasoning_tokens = int(getattr(result, "reasoning_tokens", 0) or 0)
        estimated_cost = (
            result.tokens_in / 1000.0 * route.input_usd_per_1k +
            result.tokens_out / 1000.0 * route.output_usd_per_1k)
        provider_cost = getattr(result, "cost_usd", None)
        cost = estimated_cost if provider_cost is None else float(provider_cost)
        validation = (
            "contract-valid:%s;packet:%s" % (response_digest, packet.packet_id)
            if status == "accepted" else
            ("contract-rejected:%s" % validation_error if validation_error else
             ("provider-outcome:%s;%s" % (result.status, MODEL_USAGE_UNKNOWN)
              if result.status == "unavailable" and result.attempts > 0 else
              "provider-outcome:%s" % result.status)))
        receipt = AttemptReceipt(
            schema=ATTEMPT_RECEIPT_SCHEMA, call_id=call_id,
            candidate_id=packet.candidate_id, packet_id=packet.packet_id,
            route_digest=route.digest, ledger_status=status,
            provider_response_digest=result.response_hash,
            response_digest=response_digest,
            structured_result=structured,
            reason=(validation_error or result.reason)[:2000],
            tokens_in=result.tokens_in,
            cached_input_tokens=cached_input_tokens,
            tokens_out=result.tokens_out, reasoning_tokens=reasoning_tokens,
            cost_usd=round(cost, 8), latency_sec=result.latency_sec,
            deterministic_validation=validation)
        receipt.verify()
        self.archive.put_receipt(receipt)
        self._fault("after_receipt", candidate_id=packet.candidate_id,
                    call_id=call_id, provider=route.provider)
        return receipt

    @staticmethod
    def _validate_receipt_binding(
            receipt: AttemptReceipt, packet: EvidencePacket,
            route: ModelRoute) -> None:
        if (receipt.candidate_id != packet.candidate_id or
                receipt.packet_id != packet.packet_id or
                receipt.route_digest != route.digest):
            raise EvidenceError(
                "archived model receipt differs from its candidate/packet/route")

    def _complete_receipt(
            self, receipt: AttemptReceipt, packet: EvidencePacket,
            route: ModelRoute) -> ValidatedModelResult:
        self._validate_receipt_binding(receipt, packet, route)
        self.ledger.complete_model_call(
            receipt.call_id, status=receipt.ledger_status,
            response_digest=receipt.response_digest,
            tokens_in=receipt.tokens_in,
            cached_input_tokens=receipt.cached_input_tokens,
            tokens_out=receipt.tokens_out,
            reasoning_tokens=receipt.reasoning_tokens,
            cost_usd=receipt.cost_usd, latency_sec=receipt.latency_sec,
            deterministic_validation=receipt.deterministic_validation)
        self._fault("after_complete", candidate_id=packet.candidate_id,
                    call_id=receipt.call_id, provider=route.provider)
        if receipt.ledger_status != "accepted" or receipt.structured_result is None:
            raise _AttemptFailure((receipt,))
        validated = validate_model_result(receipt.structured_result, packet)
        self._persist_model_proposals(packet, receipt, validated)
        return validated

    def _attempt_once(
            self, leased: Mapping[str, Any], packet: EvidencePacket,
            route: ModelRoute, provider_attempt: int
            ) -> Tuple[AttemptReceipt, ValidatedModelResult]:
        call_id = self._call_id(
            packet.candidate_id, int(leased["attempt_count"]),
            packet.packet_id, route, provider_attempt)
        # ModelGate hashes this same deterministic pair. It is built here
        # before any provider I/O so the exact prompt identity can be
        # committed first without storing proprietary prompt bytes.
        system_prompt, user, _redactions = build_prompt(
            model_question(packet), packet.model_data)
        prompt_digest = hashlib.sha256(
            (system_prompt + user).encode("utf-8")).hexdigest()
        self.ledger.plan_model_call(
            call_id=call_id, analysis_id=packet.analysis_id,
            candidate_id=packet.candidate_id, class_id=packet.class_id,
            primitive=packet.primitive,
            evidence_packet_id=packet.packet_id,
            model_tier=route.tier, provider=route.provider,
            model=route.model, model_version=route.model_version,
            prompt_digest=prompt_digest, escalated=route.escalated)
        self._fault("after_plan", candidate_id=packet.candidate_id,
                    call_id=call_id, provider=route.provider)
        receipt = self.archive.get_receipt(call_id)
        if receipt is None:
            if not self.ledger.submit_model_call(
                    call_id, expected_lease_owner=self.lease_owner,
                    expected_attempt_count=int(leased["attempt_count"])):
                raise WorkerError(
                    "submitted model delivery has no durable receipt and "
                    "cannot be replayed")
            self._fault("after_submit", candidate_id=packet.candidate_id,
                        call_id=call_id, provider=route.provider)
            receipt = self._new_receipt(call_id, packet, route)
        validated = self._complete_receipt(receipt, packet, route)
        return receipt, validated

    def _attempt(self, leased: Mapping[str, Any], packet: EvidencePacket,
                 route: ModelRoute
                 ) -> Tuple[AttemptReceipt, ValidatedModelResult,
                            Tuple[AttemptReceipt, ...]]:
        committed_call_ids = self._committed_receipt_call_ids(
            packet.candidate_id)
        reusable = self.archive.reusable_receipt(
            candidate_id=packet.candidate_id, packet_id=packet.packet_id,
            route_digest=route.digest,
            exclude_call_ids=tuple(committed_call_ids))
        if reusable is not None:
            receipt = reusable
            validated = self._complete_receipt(receipt, packet, route)
            return receipt, validated, (receipt,)

        attempts: List[AttemptReceipt] = []
        limit = max(1, route.gate.attempts)
        for provider_attempt in range(1, limit + 1):
            if provider_attempt > 1 and route.gate.base_delay_sec:
                time.sleep(min(
                    8.0,
                    route.gate.base_delay_sec * (2 ** (provider_attempt - 2))))
            try:
                receipt, validated = self._attempt_once(
                    leased, packet, route, provider_attempt)
            except _AttemptFailure as failed:
                attempts.extend(failed.receipts)
                retryable = failed.receipt.ledger_status in {"failed", "timeout"}
                if retryable and provider_attempt < limit:
                    continue
                raise _AttemptFailure(tuple(attempts))
            attempts.append(receipt)
            return receipt, validated, tuple(attempts)
        raise WorkerError("bounded model attempt loop produced no outcome")

    def _committed_receipt_call_ids(self, candidate_id: str) -> set:
        """Model calls already consumed by an applied candidate transition."""
        committed = set()
        for event in self.ledger.event_history(candidate_id):
            if event["event_type"] != "transition" or not event["applied"]:
                continue
            try:
                payload = json.loads(event["payload_json"])
            except (TypeError, ValueError):
                raise WorkerError(
                    "candidate transition payload is not reconstructable")
            call_id = payload.get("model_call_id")
            if isinstance(call_id, str) and call_id:
                committed.add(call_id)
        return committed

    def _reconcile_submitted_calls(
            self, candidate_id: str) -> Tuple[Tuple[str, str], ...]:
        """Close delivery-ambiguous attempts before any new provider I/O.

        A durable receipt wins and is projected into the ledger.  Without one,
        the provider may already have consumed the request, so the old attempt
        is failed with an explicit unknown-usage marker and is never replayed.
        The candidate remains leased and can proceed with a fresh logical
        attempt whose call id and attempt number are distinct.
        """
        rows = self.ledger._db.execute(
            "SELECT * FROM model_calls WHERE candidate_id=? "
            "AND status='submitted' ORDER BY attempt_number",
            (candidate_id,)).fetchall()
        reconciled: List[Tuple[str, str]] = []
        for row in rows:
            receipt = self.archive.get_receipt(row["call_id"])
            if receipt is None:
                self.ledger.complete_model_call(
                    row["call_id"], status="failed",
                    deterministic_validation=MODEL_DELIVERY_AMBIGUITY)
            else:
                if (receipt.candidate_id != row["candidate_id"] or
                        receipt.packet_id != row["evidence_packet_id"]):
                    raise EvidenceError(
                        "submitted model receipt differs from its ledger target")
                matching_routes = [
                    route for route in self.routes
                    if (route.provider, route.model, route.model_version,
                        route.tier) ==
                    (row["provider"], row["model"], row["model_version"],
                     row["model_tier"])
                ]
                if (matching_routes and
                        all(route.digest != receipt.route_digest
                            for route in matching_routes)):
                    raise EvidenceError(
                        "submitted model receipt route identity changed")
                self.ledger.complete_model_call(
                    receipt.call_id, status=receipt.ledger_status,
                    response_digest=receipt.response_digest,
                    tokens_in=receipt.tokens_in,
                    cached_input_tokens=receipt.cached_input_tokens,
                    tokens_out=receipt.tokens_out,
                    reasoning_tokens=receipt.reasoning_tokens,
                    cost_usd=receipt.cost_usd,
                    latency_sec=receipt.latency_sec,
                    deterministic_validation=receipt.deterministic_validation)
            reconciled.append((row["call_id"], row["provider"]))
        return tuple(reconciled)

    def _persist_model_proposals(
            self, packet: EvidencePacket, receipt: AttemptReceipt,
            result: ValidatedModelResult) -> None:
        """Persist model-discovered facts as untrusted invalidating proposals.

        A proposal is durable input for a later deterministic learner. It is
        deliberately namespaced and never becomes a trusted SIR fact or a
        candidate resolution merely because the model emitted it.
        """
        for fact in result.new_security_facts:
            normalized = re.sub(
                r"[^a-z0-9_.-]+", "_", str(fact["kind"]).strip().lower())
            predicate = "model_proposal." + (normalized or "unspecified")
            citations = sorted(set(fact["supporting_evidence"]))
            value = {
                "status": "untrusted-model-proposal",
                "candidate_id": packet.candidate_id,
                "class_id": packet.class_id,
                "primitive": packet.primitive,
                "packet_id": packet.packet_id,
                "model_result_digest": result.result_digest,
                "proposal": fact["value"],
                "supporting_evidence": citations,
                "confidence": result.confidence,
                "confidence_semantics": result.confidence_semantics,
            }
            evidence_digest = digest_value({
                "packet_id": packet.packet_id,
                "model_result_digest": result.result_digest,
                "kind": fact["kind"], "value": fact["value"],
                "supporting_evidence": citations,
            })
            self.ledger.add_memory_fact(
                packet.analysis_id,
                scope_key="candidate:" + packet.candidate_id,
                predicate=predicate, value=value,
                evidence_digest=evidence_digest,
                producer="model-proposal:" + receipt.call_id,
                invalidates_universes=True)

    def _transition(self, candidate_id: str, state: CandidateState, *,
                    receipt: Optional[AttemptReceipt], reason: str,
                    lease: Mapping[str, Any]) -> WorkerOutcome:
        source = receipt.call_id if receipt is not None else digest_value(reason)
        payload = {"reason": reason}
        if receipt is not None:
            payload["model_call_id"] = receipt.call_id
        row = self.ledger.transition_candidate(
            candidate_id, state, actor_kind="system", actor_id=self.owner,
            payload=payload,
            expected_lease_owner=self.lease_owner,
            expected_attempt_count=int(lease["attempt_count"]),
            idempotency_key="model-worker:%s:%s:%s" %
            (candidate_id, state.value, source))
        return WorkerOutcome(
            candidate_id=candidate_id, status="outstanding",
            candidate_state=row["state"], packet_ids=(), call_ids=(),
            providers=(), reason=reason)

    def _record_packet(self, packet: EvidencePacket) -> None:
        """Commit the exact model-visible packet to the canonical ledger first."""
        payload = packet.payload(include_packet_id=False)
        system, user, _redactions = build_prompt(
            model_question(packet), packet.model_data)
        packet_id = self.ledger.record_evidence_packet(
            analysis_id=packet.analysis_id, candidate_id=packet.candidate_id,
            class_id=packet.class_id, primitive=packet.primitive,
            expansion_index=packet.expansion_round, packet=payload,
            parent_packet_id=packet.parent_packet_id,
            source_bytes=sum(
                len(excerpt.supplied_text.encode("utf-8"))
                for excerpt in packet.excerpts),
            estimated_input_tokens=est_tokens(system + user))
        if packet_id != packet.packet_id:
            raise WorkerError(
                "evidence builder identity differs from canonical ledger identity")
        # The sidecar is only a reconstructable crash-recovery copy; ledger v3
        # remains packet identity and lifecycle authority.
        self.archive.put_packet(packet)

    def _adjudicate_packet(
            self, packet: EvidencePacket,
            proposal: Optional[ValidatedModelResult] = None):
        """Run the one canonical authority with identity fencing on both sides."""
        if self.adjudicator is None:
            return None
        self.adjudicator.assert_identity()
        outcome = self.adjudicator.adjudicate(packet, proposal)
        self.adjudicator.assert_identity()
        return outcome

    def _apply_adjudication(
            self, evidence: CandidateEvidence, leased: Mapping[str, Any],
            packet: EvidencePacket, adjudication, *,
            proposal: Optional[ValidatedModelResult],
            receipt: Optional[AttemptReceipt], packet_ids: Sequence[str],
            call_ids: Sequence[str], providers: Sequence[str]
            ) -> Optional[WorkerOutcome]:
        """Commit a terminal/fail-closed adjudication result, or return None.

        ``None`` means every registered validator reproducibly abstained and
        routing may continue.  Invalid or conflicting authority never falls
        through to a model, because doing so would silently ignore a governed
        validator failure.
        """
        if adjudication is None or adjudication.status == \
                AdjudicationStatus.ABSTAINED:
            return None
        if adjudication.status == AdjudicationStatus.NEEDS_RUNTIME:
            outcome = self._transition(
                evidence.candidate_id, CandidateState.NEEDS_RUNTIME,
                receipt=receipt,
                reason="deterministic adjudication requires runtime evidence",
                lease=leased)
            return WorkerOutcome(
                candidate_id=outcome.candidate_id, status=outcome.status,
                candidate_state=outcome.candidate_state,
                packet_ids=tuple(packet_ids), call_ids=tuple(call_ids),
                providers=tuple(providers), reason=outcome.reason)
        if adjudication.status in {
                AdjudicationStatus.INVALID, AdjudicationStatus.CONFLICT}:
            outcome = self._transition(
                evidence.candidate_id, CandidateState.NEEDS_ESCALATION,
                receipt=receipt,
                reason=("deterministic adjudication failed closed: " +
                        " | ".join(adjudication.diagnostics))[:2000],
                lease=leased)
            return WorkerOutcome(
                candidate_id=outcome.candidate_id, status=outcome.status,
                candidate_state=outcome.candidate_state,
                packet_ids=tuple(packet_ids), call_ids=tuple(call_ids),
                providers=tuple(providers), reason=outcome.reason)
        if not adjudication.terminal:
            raise WorkerError(
                "deterministic adjudicator returned an unknown non-terminal "
                "outcome")

        decision = adjudication.decision
        assert decision is not None
        expected_model_digest = (
            proposal.result_digest if proposal is not None else "")
        if (decision.candidate_id != evidence.candidate_id or
                decision.packet_id != packet.packet_id or
                decision.model_result_digest != expected_model_digest):
            raise WorkerError("adjudication decision lost its evidence binding")
        # Recheck the authority immediately before committing its proof.  The
        # adjudicator itself also checks after validator execution; this outer
        # fence protects the worker-to-ledger handoff.
        assert self.adjudicator is not None
        self.adjudicator.assert_identity()
        self._fault(
            "after_adjudication", candidate_id=evidence.candidate_id,
            call_id=receipt.call_id if receipt is not None else "",
            adjudication_digest=decision.adjudication_digest)
        self.adjudicator.assert_identity()
        payload = {
            "packet_id": decision.packet_id,
            "model_result_digest": decision.model_result_digest,
            "adjudication_digest": decision.adjudication_digest,
            # The event is the durable proof record; candidate.proof_digest
            # commits these exact bytes.
            "adjudication_proof": dict(decision.proof),
        }
        if receipt is not None:
            payload["model_call_id"] = receipt.call_id
        row = self.ledger.transition_candidate(
            evidence.candidate_id, decision.state,
            actor_kind="deterministic", actor_id=decision.validator_id,
            proof=dict(decision.proof),
            resolution_basis=decision.resolution_basis, payload=payload,
            expected_lease_owner=self.lease_owner,
            expected_attempt_count=int(leased["attempt_count"]),
            idempotency_key="deterministic-adjudication:%s:%s" %
            (evidence.candidate_id, decision.adjudication_digest))
        return WorkerOutcome(
            candidate_id=evidence.candidate_id, status="resolved",
            candidate_state=row["state"], packet_ids=tuple(packet_ids),
            call_ids=tuple(call_ids), providers=tuple(providers),
            reason="terminal proof committed by %s" % decision.validator_id)

    def process(self, evidence: CandidateEvidence) -> WorkerOutcome:
        """Process one delivery without overlapping this worker's lease token."""
        if not self._process_lock.acquire(blocking=False):
            raise WorkerError(
                "one model worker instance cannot process overlapping deliveries")
        try:
            return self._process(evidence)
        finally:
            self._process_lock.release()

    def _process(self, evidence: CandidateEvidence) -> WorkerOutcome:
        leased, should_process = self._lease(evidence)
        if not should_process:
            return WorkerOutcome(
                candidate_id=evidence.candidate_id, status="already_terminal",
                candidate_state=leased["state"], packet_ids=(), call_ids=(),
                providers=(), reason="duplicate delivery ignored")
        self._fault("after_lease", candidate_id=evidence.candidate_id,
                    lease_attempt=leased["attempt_count"])

        packet = self.packet_builder.build(evidence)
        self._record_packet(packet)
        packet_ids: List[str] = [packet.packet_id]
        call_ids: List[str] = []
        providers: List[str] = []
        failures: List[AttemptReceipt] = []
        last_valid: Optional[Tuple[AttemptReceipt, ValidatedModelResult]] = None
        adjudication_diagnostics: List[str] = []

        # The packet is durable before trusted code sees it.  A process crash
        # after this fence leaves the leased obligation and exact validator
        # input recoverable without recording a phantom provider attempt.
        self._fault("after_packet", candidate_id=evidence.candidate_id,
                    packet_id=packet.packet_id)
        reconciled = self._reconcile_submitted_calls(evidence.candidate_id)
        call_ids.extend(call_id for call_id, _provider in reconciled)
        providers.extend(provider for _call_id, provider in reconciled)
        if self.adjudicator is not None:
            try:
                adjudication = self._adjudicate_packet(packet)
            except AdjudicationError as exc:
                outcome = self._transition(
                    evidence.candidate_id, CandidateState.NEEDS_ESCALATION,
                    receipt=None,
                    reason=("deterministic adjudication authority changed: " +
                            str(exc))[:2000], lease=leased)
                return WorkerOutcome(
                    candidate_id=outcome.candidate_id, status=outcome.status,
                    candidate_state=outcome.candidate_state,
                    packet_ids=tuple(packet_ids), call_ids=(), providers=(),
                    reason=outcome.reason)
            assert adjudication is not None
            adjudication_diagnostics.extend(adjudication.diagnostics)
            deterministic = self._apply_adjudication(
                evidence, leased, packet, adjudication, proposal=None,
                receipt=None, packet_ids=packet_ids, call_ids=call_ids,
                providers=providers)
            if deterministic is not None:
                return deterministic

        if not self.routes:
            outcome = self._transition(
                evidence.candidate_id, CandidateState.NEEDS_ESCALATION,
                receipt=None,
                reason=("deterministic validators abstained and no model "
                        "routes are configured"), lease=leased)
            return WorkerOutcome(
                candidate_id=outcome.candidate_id, status=outcome.status,
                candidate_state=outcome.candidate_state,
                packet_ids=tuple(packet_ids), call_ids=(), providers=(),
                reason=outcome.reason)

        for route in self.routes:
            while True:
                try:
                    receipt, validated, route_attempts = self._attempt(
                        leased, packet, route)
                except _AttemptFailure as failed:
                    failures.extend(failed.receipts)
                    for item in failed.receipts:
                        if item.call_id not in call_ids:
                            call_ids.append(item.call_id)
                            providers.append(route.provider)
                    break
                for item in route_attempts:
                    if item.call_id not in call_ids:
                        call_ids.append(item.call_id)
                        providers.append(route.provider)
                last_valid = (receipt, validated)

                hints = validated.candidate_expansion_hints
                if hints:
                    try:
                        packet = self.packet_builder.expand(evidence, packet, hints)
                    except EvidenceError as exc:
                        outcome = self._transition(
                            evidence.candidate_id, CandidateState.BUDGET_EXHAUSTED,
                            receipt=receipt,
                            reason="controlled evidence expansion stopped: %s" % exc,
                            lease=leased)
                        return WorkerOutcome(
                            candidate_id=outcome.candidate_id,
                            status=outcome.status,
                            candidate_state=outcome.candidate_state,
                            packet_ids=tuple(packet_ids), call_ids=tuple(call_ids),
                            providers=tuple(providers), reason=outcome.reason)
                    self._record_packet(packet)
                    packet_ids.append(packet.packet_id)
                    self._fault(
                        "after_packet", candidate_id=evidence.candidate_id,
                        packet_id=packet.packet_id)
                    if self.adjudicator is not None:
                        try:
                            expanded_adjudication = self._adjudicate_packet(
                                packet)
                        except AdjudicationError as exc:
                            outcome = self._transition(
                                evidence.candidate_id,
                                CandidateState.NEEDS_ESCALATION,
                                receipt=receipt,
                                reason=(
                                    "deterministic adjudication authority "
                                    "changed: " + str(exc))[:2000],
                                lease=leased)
                            return WorkerOutcome(
                                candidate_id=outcome.candidate_id,
                                status=outcome.status,
                                candidate_state=outcome.candidate_state,
                                packet_ids=tuple(packet_ids),
                                call_ids=tuple(call_ids),
                                providers=tuple(providers),
                                reason=outcome.reason)
                        assert expanded_adjudication is not None
                        adjudication_diagnostics.extend(
                            expanded_adjudication.diagnostics)
                        deterministic = self._apply_adjudication(
                            evidence, leased, packet,
                            expanded_adjudication, proposal=None,
                            receipt=receipt, packet_ids=packet_ids,
                            call_ids=call_ids, providers=providers)
                        if deterministic is not None:
                            return deterministic
                    continue

                # A runtime requirement is monotonic.  It is checked before
                # static adjudication as well as inside the adjudication seam,
                # so a terminal-looking proposal cannot bypass the runtime
                # obligation through a validator.
                if validated.runtime_needed or validated.verdict == "needs_runtime":
                    outcome = self._transition(
                        evidence.candidate_id, CandidateState.NEEDS_RUNTIME,
                        receipt=receipt,
                        reason="validated model proposal requires runtime evidence",
                        lease=leased)
                    return WorkerOutcome(
                        candidate_id=outcome.candidate_id, status=outcome.status,
                        candidate_state=outcome.candidate_state,
                        packet_ids=tuple(packet_ids), call_ids=tuple(call_ids),
                        providers=tuple(providers), reason=outcome.reason)

                if self.adjudicator is not None:
                    try:
                        adjudication = self._adjudicate_packet(
                            packet, validated)
                    except AdjudicationError as exc:
                        outcome = self._transition(
                            evidence.candidate_id,
                            CandidateState.NEEDS_ESCALATION,
                            receipt=receipt,
                            reason=(
                                "deterministic adjudication authority changed: " +
                                str(exc))[:2000],
                            lease=leased)
                        return WorkerOutcome(
                            candidate_id=outcome.candidate_id,
                            status=outcome.status,
                            candidate_state=outcome.candidate_state,
                            packet_ids=tuple(packet_ids),
                            call_ids=tuple(call_ids),
                            providers=tuple(providers), reason=outcome.reason)
                    assert adjudication is not None
                    adjudication_diagnostics.extend(adjudication.diagnostics)
                    deterministic = self._apply_adjudication(
                        evidence, leased, packet, adjudication,
                        proposal=validated, receipt=receipt,
                        packet_ids=packet_ids, call_ids=call_ids,
                        providers=providers)
                    if deterministic is not None:
                        return deterministic

                if validated.missing_evidence or validated.verdict == "needs_evidence":
                    outcome = self._transition(
                        evidence.candidate_id, CandidateState.NEEDS_EVIDENCE,
                        receipt=receipt,
                        reason="validated model proposal names unavailable evidence",
                        lease=leased)
                    return WorkerOutcome(
                        candidate_id=outcome.candidate_id, status=outcome.status,
                        candidate_state=outcome.candidate_state,
                        packet_ids=tuple(packet_ids), call_ids=tuple(call_ids),
                        providers=tuple(providers), reason=outcome.reason)
                # A stronger/challenger route may inspect the same closed
                # packet. No accepted model proposal is terminal by itself.
                break

        if last_valid is not None:
            receipt, _validated = last_valid
            detail = (
                "; adjudication: " + " | ".join(adjudication_diagnostics[-4:])
                if adjudication_diagnostics else "")
            outcome = self._transition(
                evidence.candidate_id, CandidateState.NEEDS_ESCALATION,
                receipt=receipt,
                reason=("model proposal lacks independent deterministic proof" +
                        detail)[:2000], lease=leased)
        else:
            receipt = failures[-1] if failures else None
            status = receipt.ledger_status if receipt is not None else "failed"
            state = {
                "timeout": CandidateState.TIMED_OUT,
                "malformed": CandidateState.MALFORMED_RESPONSE,
                "budget_exhausted": CandidateState.BUDGET_EXHAUSTED,
                "cancelled": CandidateState.CANCELLED,
                "refused": CandidateState.NEEDS_ESCALATION,
            }.get(status, CandidateState.ERROR)
            outcome = self._transition(
                evidence.candidate_id, state, receipt=receipt,
                reason="all bounded model routes failed: %s" % status,
                lease=leased)
        return WorkerOutcome(
            candidate_id=outcome.candidate_id, status=outcome.status,
            candidate_state=outcome.candidate_state,
            packet_ids=tuple(packet_ids), call_ids=tuple(call_ids),
            providers=tuple(providers), reason=outcome.reason)


class _AttemptFailure(Exception):
    def __init__(self, receipts: Sequence[AttemptReceipt]):
        if not receipts:
            raise WorkerError("attempt failure requires durable attempt history")
        self.receipts = tuple(receipts)
        self.receipt = self.receipts[-1]
        super().__init__(self.receipt.reason or self.receipt.ledger_status)
