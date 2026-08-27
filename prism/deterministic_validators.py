"""Production packet validators for the canonical deterministic adjudicator.

These validators do not introduce a second authority or proof format.  They
return :class:`prism.adjudication.ValidatorReport` values which are subjected to
the canonical reproducibility, citation, conflict, provenance, and ledger
checks in :class:`prism.adjudication.DeterministicAdjudicator`.

The first production rule is intentionally narrow: it can defend a finite-SIR
taint-path candidate only when the packet contains one exact, resolved universe
member and the flow records the structurally recognized ``parameterized_query``
sanitizer for a sink that ``model.SANITIZER_FOR`` declares it neutralizes.
Missing, dynamic, assumed, contradictory, or non-canonical evidence causes
abstention, never a safety claim.
"""
from __future__ import annotations

from typing import Any, Mapping, Optional, Tuple

from .adjudication import (
    DeterministicAdjudicator,
    DeterministicFact,
    ValidatorReport,
)
from .evidence import EvidencePacket
from .identity import digest_value
from .ledger import CandidateState, ResolutionBasis
from .model import SANITIZER_FOR, SINK_KINDS, SOURCE_KINDS
from .universe import (
    CLASS_UNIVERSE_PLANS,
    MEMBER_SCHEMA,
    MemberResolution,
    PrimitiveFamily,
    UniverseEnumerationError,
    UniverseMember,
)


class NeutralizedTaintFlowValidator:
    """Prove a resolved finite-SIR flow defended by a matching sanitizer."""

    validator_id = "prism.neutralized-taint-flow"
    validator_version = "1"

    def __init__(self) -> None:
        # Imported module globals are mutable Python objects.  Snapshot the
        # exact semantics into immutable, strict-JSON-compatible instance
        # configuration so DeterministicAdjudicator provenance fencing detects
        # any replacement between analysis identity and use.
        self.sanitizer_semantics = tuple(sorted(
            (name, tuple(sorted(sinks)))
            for name, sinks in SANITIZER_FOR.items()))
        # This is a proof allow-list, not a discovery vocabulary.  Other SIR
        # sanitizer labels remain useful for prioritization, but several are
        # context- or policy-sensitive and are not yet strong enough for a
        # production safety resolution.
        self.admitted_sanitizers = ("parameterized_query",)
        self.source_kinds = tuple(sorted(SOURCE_KINDS))
        self.sink_kinds = tuple(sorted(SINK_KINDS))

    @staticmethod
    def _string_list(value: Any) -> Optional[Tuple[str, ...]]:
        if not isinstance(value, list):
            return None
        if any(not isinstance(item, str) or not item for item in value):
            return None
        rows = tuple(value)
        if len(rows) != len(set(rows)):
            return None
        return rows

    @staticmethod
    def _mapping(value: Any) -> Optional[Mapping[str, Any]]:
        return value if isinstance(value, Mapping) else None

    @classmethod
    def _location(cls, value: Any) -> Optional[Mapping[str, Any]]:
        location = cls._mapping(value)
        if location is None:
            return None
        if set(location) != {"file", "line", "end_line", "func"}:
            return None
        line = location.get("line")
        end_line = location.get("end_line")
        if (not isinstance(location.get("file"), str) or
                not location["file"] or
                not isinstance(line, int) or isinstance(line, bool) or
                line <= 0 or
                not isinstance(end_line, int) or isinstance(end_line, bool) or
                end_line < 0 or
                not isinstance(location.get("func"), str)):
            return None
        if end_line and end_line < line:
            return None
        return location

    def validate(self, packet: EvidencePacket) -> Optional[ValidatorReport]:
        """Return a citation-derived defended verdict, otherwise abstain.

        Every equality below reconstructs a join already required by the
        finite-SIR universe.  Repeating those joins here is deliberate: a
        packet is an untrusted serialization boundary and a safety decision
        must not rely on one conveniently shaped nested field.
        """
        try:
            return self._validate(packet)
        except (KeyError, TypeError, ValueError, UniverseEnumerationError):
            # Malformed candidate data is not evidence that a defense exists.
            # Abstention keeps the obligation visible for another resolver.
            return None

    def _validate(self, packet: EvidencePacket) -> Optional[ValidatorReport]:
        payload = self._mapping(packet.candidate_payload)
        if payload is None:
            return None

        member_facts = tuple(
            fact for fact in packet.facts
            if fact.kind == "candidate-universe-member")
        if len(member_facts) != 1:
            return None
        sir_fact = member_facts[0]
        member = self._mapping(sir_fact.value)
        if member is None:
            return None
        if (member.get("schema") != MEMBER_SCHEMA or
                member.get("family") != PrimitiveFamily.TAINT_PATH.value or
                member.get("resolution") != MemberResolution.RESOLVED.value or
                member.get("unresolved_reason") not in {"", None}):
            return None

        identity = self._mapping(member.get("identity"))
        traits = self._mapping(member.get("traits"))
        evidence = self._mapping(member.get("evidence"))
        if identity is None or traits is None or evidence is None:
            return None
        if any(not isinstance(key, str) or not isinstance(value, str)
               for key, value in traits.items()):
            return None
        evidence_digest = digest_value(evidence)
        if (evidence != payload or
                member.get("evidence_digest") != evidence_digest or
                evidence_digest != packet.candidate_evidence_digest or
                sir_fact.source_digest != evidence_digest or
                sir_fact.evidence_id != "sir:" + evidence_digest or
                sir_fact.producer != "finite-sir-enumerator"):
            return None

        try:
            family = PrimitiveFamily(str(member["family"]))
            resolution = MemberResolution(str(member["resolution"]))
            universe_member = UniverseMember(
                member_key=packet.candidate_key,
                family=family,
                identity=dict(identity), evidence=dict(evidence),
                evidence_digest=evidence_digest,
                traits=tuple(sorted(traits.items())),
                resolution=resolution,
                unresolved_reason=str(member.get("unresolved_reason") or ""),
            )
            universe_member.validate()
        except (KeyError, TypeError, ValueError):
            return None

        plan = CLASS_UNIVERSE_PLANS.get(packet.class_id)
        if plan is None or not any(
                selector.matches(universe_member)
                for selector in plan.selectors):
            return None

        flow = self._mapping(payload.get("flow"))
        source = self._mapping(payload.get("source"))
        sink = self._mapping(payload.get("sink"))
        if flow is None or source is None or sink is None:
            return None
        path = self._string_list(flow.get("path"))
        sanitizers = self._string_list(flow.get("sanitizers"))
        guards = self._string_list(flow.get("guards"))
        missing_path_symbols = self._string_list(
            payload.get("missing_path_symbols"))
        if any(value is None for value in (
                path, sanitizers, guards, missing_path_symbols)):
            return None
        assert path is not None and sanitizers is not None
        assert guards is not None and missing_path_symbols is not None
        if missing_path_symbols:
            return None
        if (type(flow.get("assumed_propagation")) is not bool or
                flow["assumed_propagation"]):
            return None
        if type(flow.get("interprocedural")) is not bool:
            return None

        flow_location = self._location(flow.get("loc"))
        source_location = self._location(source.get("loc"))
        sink_location = self._location(sink.get("loc"))
        if (flow_location is None or source_location is None or
                sink_location is None):
            return None

        flow_id = flow.get("id")
        source_id = flow.get("source_id")
        sink_id = flow.get("sink_id")
        sink_kind = flow.get("sink_kind")
        owner_file = payload.get("owner_file")
        if any(not isinstance(value, str) or not value for value in (
                flow_id, source_id, sink_id, sink_kind, owner_file)):
            return None
        if (source.get("id") != source_id or sink.get("id") != sink_id or
                sink.get("kind") != sink_kind or
                identity.get("flow_id") != flow_id or
                identity.get("source_id") != source_id or
                identity.get("sink_id") != sink_id or
                identity.get("sink_kind") != sink_kind or
                identity.get("owner_file") != owner_file or
                identity.get("path") != list(path) or
                identity.get("location") != dict(flow_location) or
                payload.get("source_file") != source_location["file"] or
                payload.get("sink_file") != sink_location["file"] or
                traits.get("record_kind") != "flow" or
                traits.get("sink_kind") != sink_kind or
                traits.get("source_kind") != source.get("kind")):
            return None
        if (source.get("kind") not in self.source_kinds or
                source.get("precision") != "value" or
                not isinstance(source.get("expr"), str) or
                not source.get("expr") or
                sink_kind not in self.sink_kinds or
                not isinstance(sink.get("callee"), str) or
                not sink.get("callee") or
                not isinstance(sink.get("expr"), str) or
                not sink.get("expr")):
            return None

        # Unknown sanitizer names make the serialized path semantics
        # ambiguous.  A known but non-matching sanitizer is allowed only beside
        # at least one matching sanitizer; each name still has canonical
        # semantics in SANITIZER_FOR.
        sanitizer_semantics = dict(self.sanitizer_semantics)
        if (not sanitizers or
                any(name not in sanitizer_semantics for name in sanitizers)):
            return None
        applicable = tuple(sorted(
            name for name in sanitizers
            if (name in self.admitted_sanitizers and
                sink_kind in sanitizer_semantics[name])))
        if not applicable:
            return None

        citations = (
            "candidate:" + packet.candidate_evidence_digest,
            sir_fact.evidence_id,
        )
        proof = {
            "algorithm": "canonical-sir-sink-sanitizer-membership-v1",
            "member_key": universe_member.member_key,
            "member_evidence_digest": evidence_digest,
            "flow_id": flow_id,
            "source_id": source_id,
            "sink_id": sink_id,
            "sink_kind": sink_kind,
            "applicable_sanitizers": list(applicable),
            "admitted_sanitizers": list(self.admitted_sanitizers),
            "sanitizer_semantics_digest": digest_value({
                name: list(sanitizer_semantics[name]) for name in applicable}),
            "assumed_propagation": False,
            "missing_path_symbols": [],
        }
        return ValidatorReport(
            validator_id=self.validator_id,
            validator_version=self.validator_version,
            candidate_id=packet.candidate_id,
            packet_id=packet.packet_id,
            state=CandidateState.RESOLVED_DEFENDED,
            resolution_basis=ResolutionBasis.DETERMINISTIC.value,
            facts=(
                DeterministicFact(
                    predicate="taint.flow.neutralized", value=True,
                    evidence_citations=citations),
                DeterministicFact(
                    predicate="taint.flow.sink_kind", value=sink_kind,
                    evidence_citations=citations),
                DeterministicFact(
                    predicate="taint.flow.applicable_sanitizers",
                    value=list(applicable), evidence_citations=citations),
            ),
            proof=proof,
        )


def production_deterministic_adjudicator() -> DeterministicAdjudicator:
    """Return the canonical authority with the shipped production validators."""
    return DeterministicAdjudicator((NeutralizedTaintFlowValidator(),))


__all__ = [
    "NeutralizedTaintFlowValidator",
    "production_deterministic_adjudicator",
]
