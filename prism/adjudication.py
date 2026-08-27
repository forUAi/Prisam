"""Fail-closed deterministic adjudication for bounded evidence packets.

The model result is a proposal, never security proof.  A validator registered
here receives only the immutable :class:`~prism.evidence.EvidencePacket`; it is
not given model prose or model-proposed facts.  It must derive named facts from
exact packet evidence and cite those identities.  The engine then binds the
independent validation to the packet and, when a model proposal exists, to the
already validated model-result digest before a worker may request a terminal
ledger transition.  The same canonical seam also admits packet-only
adjudication before any provider call; an empty model-result digest then means
exactly that no model result participated in the decision.

This is intentionally a seam rather than a generic "trust this callback"
escape hatch.  The engine checks validator identity/version, repeats each pure
validator to detect non-deterministic output, verifies every evidence
commitment, rejects conflicting facts or dispositions, and admits only the
``deterministic`` resolution basis.  Malformation, exceptions, disagreement,
or missing evidence produce a non-terminal outcome.
"""
from __future__ import annotations

import hashlib
import inspect
import math
import os
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Mapping, Optional, Protocol, Sequence, Tuple

from .evidence import EvidencePacket
from .identity import canonical_json, digest_value
from .ledger import CandidateState, ResolutionBasis


ADJUDICATION_SCHEMA = "prism-deterministic-adjudication/2"
MAX_FACTS = 64
MAX_CITATIONS_PER_FACT = 32
MAX_REPORT_BYTES = 64 * 1024
MAX_DECISION_BYTES = 256 * 1024
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/+@-]{0,199}$")
_EVIDENCE_IDENTIFIER = re.compile(r"^[^\s\x00-\x1f\x7f]{1,256}$")


class AdjudicationError(RuntimeError):
    """The adjudication boundary was configured incorrectly."""


class AdjudicationStatus(str, Enum):
    RESOLVED = "resolved"
    NEEDS_RUNTIME = "needs_runtime"
    ABSTAINED = "abstained"
    INVALID = "invalid"
    CONFLICT = "conflict"


class ValidatedProposal(Protocol):
    """The small identity surface required from a validated model result."""

    candidate_id: str
    verdict: str
    runtime_needed: bool
    result_digest: str

    def identity_payload(self) -> Mapping[str, Any]:
        ...


@dataclass(frozen=True)
class DeterministicFact:
    """One validator-derived fact and the packet evidence it was derived from."""

    predicate: str
    value: Any
    evidence_citations: Tuple[str, ...]


@dataclass(frozen=True)
class ValidatorReport:
    """Raw report returned by one named, pure packet validator.

    Fields are intentionally repeated.  The adjudication engine verifies them
    against both the registered validator and the packet rather than trusting
    a report to identify itself.
    """

    validator_id: str
    validator_version: str
    candidate_id: str
    packet_id: str
    state: CandidateState
    resolution_basis: str
    facts: Tuple[DeterministicFact, ...]
    proof: Mapping[str, Any]


class PacketValidator(Protocol):
    """A deterministic validator derives facts from packet contents only."""

    validator_id: str
    validator_version: str

    def validate(self, packet: EvidencePacket) -> Optional[ValidatorReport]:
        ...


@dataclass(frozen=True)
class DeterministicDecision:
    """A fully bound terminal decision safe to submit to the ledger."""

    candidate_id: str
    state: CandidateState
    resolution_basis: str
    validator_id: str
    validator_version: str
    packet_id: str
    # Empty only for a packet-only decision made before any model dispatch.
    model_result_digest: str
    evidence_citations: Tuple[str, ...]
    proof: Mapping[str, Any]
    adjudication_digest: str


@dataclass(frozen=True)
class AdjudicationOutcome:
    status: AdjudicationStatus
    decision: Optional[DeterministicDecision]
    diagnostics: Tuple[str, ...]
    validators_considered: Tuple[str, ...]

    @property
    def terminal(self) -> bool:
        return self.status == AdjudicationStatus.RESOLVED and self.decision is not None


def _strict_json(value: Any, path: str = "$", depth: int = 0) -> Any:
    """Return a detached JSON value; reject repr-based or unstable objects."""
    if depth > 24:
        raise ValueError("%s exceeds the adjudication nesting bound" % path)
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("%s contains a non-finite number" % path)
        return value
    if isinstance(value, (list, tuple)):
        return [_strict_json(item, "%s[]" % path, depth + 1) for item in value]
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for key in sorted(value):
            if not isinstance(key, str) or not key:
                raise ValueError("%s contains a non-string/empty key" % path)
            out[key] = _strict_json(value[key], "%s.%s" % (path, key), depth + 1)
        return out
    raise ValueError("%s contains non-JSON value %s" %
                     (path, type(value).__name__))


def _identity(value: Any) -> str:
    return value.value if isinstance(value, Enum) else str(value)


def _source_identity(value: Any, *, label: str) -> Dict[str, str]:
    """Return a content identity for one exact Python implementation.

    Class provenance alone is insufficient when ``validate`` is inherited
    from a base class in another module (or is replaced after registration).
    Bind the exact callable that Python will invoke, including its defining
    module bytes and its own source bytes.  Paths are deliberately omitted so
    equivalent checkouts retain the same identity.
    """
    target = value.__func__ if inspect.ismethod(value) else value
    if not (inspect.isfunction(target) or inspect.ismethod(target) or
            inspect.isbuiltin(target)):
        call = getattr(type(target), "__call__", None)
        if call is None:
            raise AdjudicationError("%s is not attributable Python code" % label)
        target = call
    try:
        module_path = inspect.getsourcefile(target) or inspect.getfile(target)
    except (OSError, TypeError) as exc:
        raise AdjudicationError(
            "%s has no attributable implementation file: %s" %
            (label, exc)) from exc
    if not module_path or not os.path.isfile(module_path):
        raise AdjudicationError("%s has no attributable implementation file" % label)
    try:
        with open(module_path, "rb") as stream:
            module_sha256 = hashlib.sha256(stream.read()).hexdigest()
        source = inspect.getsource(target).encode("utf-8")
    except (OSError, TypeError) as exc:
        raise AdjudicationError(
            "%s implementation/source cannot be identified: %s" %
            (label, exc)) from exc
    return {
        "implementation": "%s.%s" % (
            getattr(target, "__module__", type(target).__module__),
            getattr(target, "__qualname__", type(target).__qualname__)),
        "module_sha256": module_sha256,
        "source_sha256": hashlib.sha256(source).hexdigest(),
    }


def _validator_provenance(validator: PacketValidator) -> Dict[str, Any]:
    """Bind trusted validator code and constructor state into analysis identity.

    A validator id/version is a label, not an artifact identity.  Reusing an
    analysis after the Python implementation or rule configuration changed
    would apply old completion state under new proof semantics.  We therefore
    commit both the defining module bytes and the loaded class source when it
    is available, plus a strict-JSON digest of instance configuration captured
    before the validator is allowed to run.
    """
    cls = type(validator)
    module_path = inspect.getsourcefile(cls) or inspect.getfile(cls)
    if not module_path or not os.path.isfile(module_path):
        raise AdjudicationError(
            "validator %s has no attributable implementation file" %
            getattr(validator, "validator_id", type(validator).__name__))
    try:
        with open(module_path, "rb") as stream:
            module_sha256 = hashlib.sha256(stream.read()).hexdigest()
    except OSError as exc:
        raise AdjudicationError(
            "validator implementation cannot be identified: %s" % exc) from exc
    try:
        source = inspect.getsource(cls).encode("utf-8")
        class_source_sha256 = hashlib.sha256(source).hexdigest()
    except (OSError, TypeError) as exc:
        raise AdjudicationError(
            "validator class source cannot be identified: %s" % exc) from exc
    validate_identity = _source_identity(
        getattr(validator, "validate", None),
        label="validator %s validate callable" %
        getattr(validator, "validator_id", type(validator).__name__))
    try:
        configuration = _strict_json(dict(vars(validator)), "$.validator_config")
    except ValueError as exc:
        raise AdjudicationError(
            "validator instance configuration is not identity-safe: %s" % exc) from exc
    return {
        "validator_id": str(validator.validator_id),
        "validator_version": str(validator.validator_version),
        "implementation": "%s.%s" % (cls.__module__, cls.__qualname__),
        "module_sha256": module_sha256,
        "class_source_sha256": class_source_sha256,
        "validate_implementation": validate_identity["implementation"],
        "validate_module_sha256": validate_identity["module_sha256"],
        "validate_source_sha256": validate_identity["source_sha256"],
        "configuration_digest": digest_value(configuration),
    }


def _evidence_catalog(packet: EvidencePacket) -> Dict[str, Dict[str, Any]]:
    """Build unambiguous content commitments for every citable packet item."""
    catalog: Dict[str, Dict[str, Any]] = {}

    def add(evidence_id: str, commitment: Mapping[str, Any]) -> None:
        if not evidence_id or not _EVIDENCE_IDENTIFIER.fullmatch(evidence_id):
            raise ValueError("packet contains an invalid evidence identity")
        detached = _strict_json(commitment)
        if evidence_id in catalog and catalog[evidence_id] != detached:
            raise ValueError("packet evidence identity is ambiguous: %s" % evidence_id)
        catalog[evidence_id] = detached

    add("candidate:" + packet.candidate_evidence_digest, {
        "kind": "candidate-payload",
        "candidate_id": packet.candidate_id,
        "class_id": packet.class_id,
        "universe_id": packet.universe_id,
        "universe_generation": packet.universe_generation,
        "member_id": packet.member_id,
        "candidate_key": packet.candidate_key,
        "candidate_evidence_digest": packet.candidate_evidence_digest,
    })
    for excerpt in packet.excerpts:
        add(excerpt.evidence_id, {
            "kind": "source-excerpt",
            "artifact_id": packet.artifact_id,
            "path": excerpt.path,
            "start_line": excerpt.start_line,
            "end_line": excerpt.end_line,
            "function": excerpt.function,
            "artifact_file_sha256": excerpt.artifact_file_sha256,
            "source_excerpt_sha256": excerpt.source_excerpt_sha256,
            "supplied_text_sha256": excerpt.supplied_text_sha256,
        })
    for fact in packet.facts:
        add(fact.evidence_id, {
            "kind": "security-fact",
            "fact_kind": fact.kind,
            "value_digest": digest_value(_strict_json(fact.value)),
            "producer": fact.producer,
            "source_digest": fact.source_digest,
            "locations": [location.dict() for location in fact.locations],
        })
    return catalog


class DeterministicAdjudicator:
    """Validate packet-only reports and emit one conflict-free decision."""

    validator_id = "prism-deterministic-adjudicator"
    validator_version = "1"

    def __init__(self, validators: Sequence[PacketValidator]):
        if not validators:
            raise AdjudicationError("deterministic adjudication requires validators")
        identities = []
        for validator in validators:
            validator_id = str(getattr(validator, "validator_id", ""))
            version = str(getattr(validator, "validator_version", ""))
            if (not _IDENTIFIER.fullmatch(validator_id) or
                    not _IDENTIFIER.fullmatch(version)):
                raise AdjudicationError(
                    "validators require bounded explicit identity and version")
            if not callable(getattr(validator, "validate", None)):
                raise AdjudicationError("validator %s has no validate method" % validator_id)
            identities.append((validator_id, version))
        if len(identities) != len(set(identities)):
            raise AdjudicationError("validator identities must be unique")
        governed = sorted(
            ((_validator_provenance(validator), validator)
             for validator in validators),
            key=lambda item: (
                item[0]["validator_id"], item[0]["validator_version"]))
        self._validator_identities = tuple(item[0] for item in governed)
        self.validators = tuple(item[1] for item in governed)

    def assert_identity(self) -> None:
        """Fail if registered code, callable dispatch, or state has changed.

        Validators are required to be pure.  Reconstructing provenance at the
        use boundary catches configuration mutation, class monkey-patching,
        instance method replacement, and mutation performed by a validator
        while it executes.
        """
        for expected, validator in zip(
                self._validator_identities, self.validators):
            try:
                current = _validator_provenance(validator)
            except Exception as exc:
                raise AdjudicationError(
                    "validator %s@%s provenance is no longer reconstructable: %s" %
                    (expected["validator_id"], expected["validator_version"],
                     exc)) from exc
            if current != expected:
                raise AdjudicationError(
                    "validator %s@%s code, validate callable, or configuration "
                    "changed after analysis identity" %
                    (expected["validator_id"], expected["validator_version"]))

    @property
    def identity(self) -> Mapping[str, Any]:
        self.assert_identity()
        return {
            "schema": ADJUDICATION_SCHEMA,
            "engine": self.validator_id,
            "engine_version": self.validator_version,
            "validators": [dict(item) for item in self._validator_identities],
            "reproducibility_runs": 2,
        }

    def _check_report(
            self, validator: PacketValidator, report: Any,
            packet: EvidencePacket, catalog: Mapping[str, Mapping[str, Any]]) -> Dict[str, Any]:
        if not isinstance(report, ValidatorReport):
            raise ValueError("validator did not return a ValidatorReport")
        if (report.validator_id != validator.validator_id or
                report.validator_version != validator.validator_version):
            raise ValueError("validator report identity does not match its registration")
        if report.candidate_id != packet.candidate_id or report.packet_id != packet.packet_id:
            raise ValueError("validator report does not match candidate/packet identity")
        try:
            state = CandidateState(_identity(report.state))
        except ValueError as exc:
            raise ValueError("validator returned an unknown candidate state") from exc
        if state not in {
                CandidateState.RESOLVED_VULNERABLE,
                CandidateState.RESOLVED_DEFENDED,
                CandidateState.RESOLVED_NOT_APPLICABLE,
                CandidateState.RESOLVED_UNREACHABLE,
        }:
            raise ValueError("validator may return only substantive terminal states")
        if _identity(report.resolution_basis) != ResolutionBasis.DETERMINISTIC.value:
            raise ValueError("validator resolution basis must be deterministic")
        if not isinstance(report.facts, tuple) or not report.facts:
            raise ValueError("terminal validation requires citation-derived facts")
        if len(report.facts) > MAX_FACTS:
            raise ValueError("validator report exceeds the fact bound")
        if not isinstance(report.proof, Mapping) or not report.proof:
            raise ValueError("terminal validation requires a structured proof")

        facts = []
        seen: Dict[str, str] = {}
        citations = set()
        for fact in report.facts:
            if not isinstance(fact, DeterministicFact):
                raise ValueError("validator facts must be DeterministicFact values")
            if not _IDENTIFIER.fullmatch(fact.predicate):
                raise ValueError("validator fact has an invalid predicate")
            if (not isinstance(fact.evidence_citations, tuple) or
                    not fact.evidence_citations or
                    len(fact.evidence_citations) > MAX_CITATIONS_PER_FACT):
                raise ValueError("every deterministic fact requires bounded citations")
            normalized_citations = tuple(sorted(set(fact.evidence_citations)))
            if len(normalized_citations) != len(fact.evidence_citations):
                raise ValueError("deterministic fact citations must be unique")
            unknown = sorted(set(normalized_citations) - set(catalog))
            if unknown:
                raise ValueError("validator cited evidence absent from packet: %s" % unknown)
            value = _strict_json(fact.value, "$.facts.%s" % fact.predicate)
            value_digest = digest_value(value)
            if fact.predicate in seen and seen[fact.predicate] != value_digest:
                raise ValueError("validator asserted conflicting values for %s" %
                                 fact.predicate)
            seen[fact.predicate] = value_digest
            citations.update(normalized_citations)
            facts.append({
                "predicate": fact.predicate,
                "value": value,
                "evidence_citations": list(normalized_citations),
            })
        normalized = {
            "validator_id": report.validator_id,
            "validator_version": report.validator_version,
            "candidate_id": report.candidate_id,
            "packet_id": report.packet_id,
            "state": state.value,
            "resolution_basis": ResolutionBasis.DETERMINISTIC.value,
            "facts": sorted(facts, key=lambda item: (
                item["predicate"], digest_value(item["value"]),
                item["evidence_citations"])),
            "proof": _strict_json(report.proof, "$.proof"),
            "evidence_citations": sorted(citations),
        }
        if len(canonical_json(normalized).encode("utf-8")) > MAX_REPORT_BYTES:
            raise ValueError("validator report exceeds the byte bound")
        return normalized

    @staticmethod
    def _invalid(
            status: AdjudicationStatus, diagnostic: str,
            validators: Sequence[str]) -> AdjudicationOutcome:
        return AdjudicationOutcome(
            status=status, decision=None, diagnostics=(diagnostic[:2000],),
            validators_considered=tuple(validators))

    def adjudicate(
            self, packet: EvidencePacket,
            proposal: Optional[ValidatedProposal] = None) -> AdjudicationOutcome:
        """Return a terminal decision only after all deterministic checks pass.

        ``proposal=None`` is the deterministic-first path.  It is not a fake
        model response: the resulting proof explicitly records a packet-only
        input and carries no model-result digest.
        """
        validators = tuple(
            "%s@%s" % (item["validator_id"], item["validator_version"])
            for item in self._validator_identities)
        try:
            self.assert_identity()
            packet.verify()
            if proposal is not None:
                if proposal.candidate_id != packet.candidate_id:
                    raise ValueError(
                        "validated proposal belongs to another candidate")
                proposal_payload = _strict_json(proposal.identity_payload())
                if digest_value(proposal_payload) != proposal.result_digest:
                    raise ValueError(
                        "validated proposal digest is not reconstructable")
            catalog = _evidence_catalog(packet)
        except Exception as exc:
            return self._invalid(
                AdjudicationStatus.INVALID,
                "adjudication input rejected: %s" % exc, validators)

        # Runtime requirements are monotonic at this boundary.  A model may not
        # use a terminal-looking verdict to bypass its own runtime requirement,
        # and no packet-only validator may erase it.
        if (proposal is not None and
                (proposal.runtime_needed or
                 proposal.verdict == "needs_runtime")):
            return self._invalid(
                AdjudicationStatus.NEEDS_RUNTIME,
                "validated proposal requires runtime evidence", validators)

        reports = []
        diagnostics = []
        for expected, validator in zip(
                self._validator_identities, self.validators):
            label = "%s@%s" % (
                expected["validator_id"], expected["validator_version"])
            try:
                if _validator_provenance(validator) != expected:
                    raise AdjudicationError(
                        "validator identity changed immediately before execution")
                first_raw = validator.validate(packet)
                if _validator_provenance(validator) != expected:
                    raise AdjudicationError(
                        "validator identity changed during execution")
                packet.verify()
                first = (
                    None if first_raw is None else
                    self._check_report(validator, first_raw, packet, catalog))
                if _validator_provenance(validator) != expected:
                    raise AdjudicationError(
                        "validator identity changed immediately before rerun")
                second_raw = validator.validate(packet)
                if _validator_provenance(validator) != expected:
                    raise AdjudicationError(
                        "validator identity changed during reproducibility rerun")
                packet.verify()
                second = (
                    None if second_raw is None else
                    self._check_report(validator, second_raw, packet, catalog))
                if first is None and second is None:
                    continue
                if (first is None) != (second is None):
                    raise ValueError("validator output is non-deterministic")
                if digest_value(first) != digest_value(second):
                    raise ValueError("validator output is non-deterministic")
                assert first is not None
                reports.append(first)
            except Exception as exc:
                diagnostics.append("%s rejected: %s" % (label, exc))

        # A broken registered validator is an outstanding obligation, not an
        # ignorable warning beside a convenient result from another validator.
        if diagnostics:
            return AdjudicationOutcome(
                status=AdjudicationStatus.INVALID, decision=None,
                diagnostics=tuple(item[:2000] for item in diagnostics),
                validators_considered=validators)
        if not reports:
            return AdjudicationOutcome(
                status=AdjudicationStatus.ABSTAINED, decision=None,
                diagnostics=("no deterministic validator established terminal proof",),
                validators_considered=validators)

        try:
            self.assert_identity()
        except AdjudicationError as exc:
            return self._invalid(
                AdjudicationStatus.INVALID,
                "adjudication authority changed before decision: %s" % exc,
                validators)

        states = {report["state"] for report in reports}
        fact_values: Dict[str, set] = {}
        for report in reports:
            for fact in report["facts"]:
                fact_values.setdefault(fact["predicate"], set()).add(
                    digest_value(fact["value"]))
        conflicting_facts = sorted(
            predicate for predicate, values in fact_values.items()
            if len(values) > 1)
        if len(states) != 1 or conflicting_facts:
            detail = {
                "states": sorted(states),
                "conflicting_fact_predicates": conflicting_facts,
            }
            return self._invalid(
                AdjudicationStatus.CONFLICT,
                "deterministic validators conflict: %s" % canonical_json(detail),
                validators)

        citations = sorted({
            evidence_id
            for report in reports
            for evidence_id in report["evidence_citations"]
        })
        proposal_digest = proposal.result_digest if proposal is not None else ""
        proof = {
            "schema": ADJUDICATION_SCHEMA,
            "engine": dict(self.identity),
            "candidate": {
                "analysis_id": packet.analysis_id,
                "artifact_id": packet.artifact_id,
                "candidate_id": packet.candidate_id,
                "class_id": packet.class_id,
                "primitive": packet.primitive,
                "universe_id": packet.universe_id,
                "universe_generation": packet.universe_generation,
                "member_id": packet.member_id,
                "candidate_key": packet.candidate_key,
                "candidate_evidence_digest": packet.candidate_evidence_digest,
            },
            "packet_id": packet.packet_id,
            "adjudication_input": (
                "model-proposal" if proposal is not None else "packet-only"),
            "model_result_digest": proposal_digest,
            "resolution_basis": ResolutionBasis.DETERMINISTIC.value,
            "state": next(iter(states)),
            "evidence_citations": citations,
            "evidence_commitments": {
                evidence_id: catalog[evidence_id] for evidence_id in citations},
            "validator_reports": reports,
        }
        proof = _strict_json(proof)
        if len(canonical_json(proof).encode("utf-8")) > MAX_DECISION_BYTES:
            return self._invalid(
                AdjudicationStatus.INVALID,
                "deterministic adjudication proof exceeds the byte bound",
                validators)
        adjudication_digest = digest_value(proof)
        if len(reports) == 1:
            actor_id = reports[0]["validator_id"]
            actor_version = reports[0]["validator_version"]
        else:
            actor_id = self.validator_id
            actor_version = self.validator_version
        decision = DeterministicDecision(
            candidate_id=packet.candidate_id,
            state=CandidateState(next(iter(states))),
            resolution_basis=ResolutionBasis.DETERMINISTIC.value,
            validator_id=actor_id,
            validator_version=actor_version,
            packet_id=packet.packet_id,
            model_result_digest=proposal_digest,
            evidence_citations=tuple(citations), proof=proof,
            adjudication_digest=adjudication_digest)
        return AdjudicationOutcome(
            status=AdjudicationStatus.RESOLVED, decision=decision,
            diagnostics=(), validators_considered=validators)
