"""Finite-Security-IR defended-universe enumeration.

This module turns the canonical :class:`~prism.model.SecurityFacts` records into
stable, content-addressed universe members.  It deliberately stops at the SIR
boundary: exhausting these members means only that every matching fact in the
*supplied finite SIR* was enumerated.  It says nothing about whether repository
discovery or extraction found every fact that should exist.  Those are separate
coverage-ledger dimensions.

The layer is intentionally independent of ``compiler.py`` and ``ledger.py``.
Integration code can declare ``ClassUniverse.definition_payload()`` as a ledger
universe, add each member using ``member_key``, ``ledger_payload()`` and
``evidence_digest``, and then record the returned exhaustion witness.  Candidate
generation must still either materialize or explicitly disposition every
member; enumeration does not resolve a candidate.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict, Iterable, Mapping, Optional, Sequence, Tuple

from .identity import digest_value
from .model import RESPONSE_CONTEXTS, SecurityFacts
from .registry import CLASS_SPECS, CompletenessKind


UNIVERSE_SCHEMA = "prism-finite-sir-universe/2"
MEMBER_SCHEMA = "prism-finite-sir-member/1"


class UniverseEnumerationError(RuntimeError):
    """The supplied SIR cannot be enumerated without losing an obligation."""


class UnsupportedClassUniverse(UniverseEnumerationError):
    """No canonical finite-SIR plan exists for this class."""


class DuplicateSIRIdentity(UniverseEnumerationError):
    """Two SIR facts produced the same stable universe identity."""


class PrimitiveFamily(str, Enum):
    """Reusable finite primitive families represented by ``SecurityFacts``."""

    TAINT_PATH = "taint-path"
    TAINT_SINK = "taint-sink"
    ENTRYPOINT = "entrypoint"
    OBJECT_LIFECYCLE = "object-lifecycle"
    CRYPTO_USE = "crypto-use"
    DEPENDENCY = "dependency"
    CONFIG = "config"
    EXCEPTION_STATE = "exception-state"
    RESPONSE_HEADER = "response-header"
    SECRET = "secret"
    UNRESOLVED = "unresolved-ir"


class MemberResolution(str, Enum):
    """Whether the SIR member itself has enough structure to be adjudicated."""

    RESOLVED = "resolved"
    DYNAMIC = "dynamic"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class UniverseMember:
    """One durable obligation in a primitive or class universe.

    ``member_key`` hashes identity only.  ``evidence_digest`` hashes the exact
    evidence payload.  Keeping the two separate lets a caller detect an
    identity collision instead of silently replacing changed evidence.
    """

    member_key: str
    family: PrimitiveFamily
    identity: Mapping[str, Any]
    evidence: Mapping[str, Any]
    evidence_digest: str
    traits: Tuple[Tuple[str, str], ...]
    resolution: MemberResolution = MemberResolution.RESOLVED
    unresolved_reason: str = ""
    expected_candidates: int = 1

    def trait(self, name: str) -> str:
        return dict(self.traits).get(name, "")

    def validate(self) -> None:
        expected_key = "%s:%s" % (self.family.value, digest_value({
            "schema": MEMBER_SCHEMA,
            "family": self.family.value,
            "identity": dict(self.identity),
        }))
        if self.member_key != expected_key:
            raise UniverseEnumerationError(
                "universe member identity mutated after enumeration")
        if self.evidence_digest != digest_value(self.evidence):
            raise UniverseEnumerationError(
                "universe member evidence mutated after enumeration")

    def ledger_payload(self) -> Dict[str, Any]:
        """Return the canonical payload to persist beside this member."""
        self.validate()
        return {
            "schema": MEMBER_SCHEMA,
            "family": self.family.value,
            "identity": dict(self.identity),
            "evidence": dict(self.evidence),
            "evidence_digest": self.evidence_digest,
            "traits": dict(self.traits),
            "resolution": self.resolution.value,
            "unresolved_reason": self.unresolved_reason,
        }


@dataclass(frozen=True)
class PrimitiveIndex:
    """All supported primitive families exhausted over one supplied SIR."""

    schema: str
    sir_digest: str
    families: Mapping[PrimitiveFamily, Tuple[UniverseMember, ...]]

    def members(self, family: PrimitiveFamily) -> Tuple[UniverseMember, ...]:
        return self.families.get(family, ())

    def validate(self) -> None:
        if self.schema != UNIVERSE_SCHEMA:
            raise UniverseEnumerationError("primitive index schema changed")
        if set(self.families) != set(PrimitiveFamily):
            raise UniverseEnumerationError(
                "primitive index family set is incomplete or unknown")
        for family, members in self.families.items():
            keys = []
            for member in members:
                if member.family != family:
                    raise UniverseEnumerationError(
                        "primitive index contains a member under the wrong family")
                member.validate()
                keys.append(member.member_key)
            if len(keys) != len(set(keys)):
                raise DuplicateSIRIdentity(
                    "primitive index contains duplicate member keys")
            if tuple(sorted(members, key=lambda member: member.member_key)) != members:
                raise UniverseEnumerationError(
                    "primitive index member order is not canonical")
        if self.sir_digest != _primitive_index_digest(self.families):
            raise UniverseEnumerationError(
                "primitive index contents mutated after enumeration")

    @property
    def member_count(self) -> int:
        return sum(len(rows) for rows in self.families.values())


@dataclass(frozen=True)
class MemberSelector:
    """Declarative projection from a primitive family into a class universe."""

    family: PrimitiveFamily
    include: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
    exclude: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()

    def matches(self, member: UniverseMember) -> bool:
        traits = dict(member.traits)
        for name, allowed in self.include:
            if traits.get(name, "") not in allowed:
                return False
        for name, denied in self.exclude:
            if traits.get(name, "") in denied:
                return False
        return True

    def payload(self) -> Dict[str, Any]:
        return {
            "family": self.family.value,
            "include": {name: list(values) for name, values in self.include},
            "exclude": {name: list(values) for name, values in self.exclude},
        }


@dataclass(frozen=True)
class ClassUniversePlan:
    class_id: int
    selectors: Tuple[MemberSelector, ...]

    def payload(self) -> Dict[str, Any]:
        return {
            "class_id": self.class_id,
            "selectors": [selector.payload() for selector in self.selectors],
        }


@dataclass(frozen=True)
class ClassUniverse:
    """A class projection whose only completion claim is finite-SIR exhaustion."""

    schema: str
    class_id: int
    class_name: str
    sir_digest: str
    plan_digest: str
    members: Tuple[UniverseMember, ...]
    unresolved_ir: Tuple[UniverseMember, ...]
    exhaustion_witness: str
    sir_exhausted: bool = True
    repository_completeness_claimed: bool = False

    @property
    def applicable_to_supplied_sir(self) -> bool:
        return bool(self.members)

    def definition_payload(self) -> Dict[str, Any]:
        """Return a stable ledger universe definition, not a verdict."""
        self.validate()
        selected_members = [_certificate_member(member)
                            for member in self.members]
        unresolved_ir = [_certificate_member(member)
                         for member in self.unresolved_ir]
        certificate = {
            "schema": self.schema,
            "claim_scope": "finite-supplied-security-ir",
            "class_id": self.class_id,
            "sir_digest": self.sir_digest,
            "plan_digest": self.plan_digest,
            "selected_members": selected_members,
            "selected_member_root": digest_value(selected_members),
            "unresolved_ir": unresolved_ir,
            "unresolved_ir_root": digest_value(unresolved_ir),
            "member_count": len(self.members),
            "dynamic_member_count": sum(
                member.resolution == MemberResolution.DYNAMIC
                for member in self.members),
            "unresolved_member_count": sum(
                member.resolution == MemberResolution.UNRESOLVED
                for member in self.members),
            "non_resolved_member_count": sum(
                member.resolution != MemberResolution.RESOLVED
                for member in self.members),
            "unattributed_ir_uncertainty_count": len(self.unresolved_ir),
            "sir_exhausted": self.sir_exhausted,
            "repository_completeness_claimed": False,
        }
        certificate["exhaustion_witness"] = digest_value(certificate)
        if certificate["exhaustion_witness"] != self.exhaustion_witness:
            raise UniverseEnumerationError(
                "class universe definition and exhaustion witness diverged")
        return certificate

    def validate(self) -> None:
        if self.schema != UNIVERSE_SCHEMA or self.class_id not in CLASS_UNIVERSE_PLANS:
            raise UniverseEnumerationError("class universe schema or class plan changed")
        if self.repository_completeness_claimed or not self.sir_exhausted:
            raise UniverseEnumerationError(
                "class universe completion scope mutated after enumeration")
        if self.plan_digest != digest_value(CLASS_UNIVERSE_PLANS[self.class_id].payload()):
            raise UniverseEnumerationError("class universe plan digest changed")
        keys = []
        for member in self.members + self.unresolved_ir:
            member.validate()
            keys.append(member.member_key)
        if len(keys) != len(set(keys)):
            raise DuplicateSIRIdentity(
                "class universe members and unresolved inputs overlap")
        member_keys = [member.member_key for member in self.members]
        if len(member_keys) != len(set(member_keys)):
            raise DuplicateSIRIdentity("class universe contains duplicate member keys")
        if tuple(sorted(self.members, key=lambda member: member.member_key)) != self.members:
            raise UniverseEnumerationError("class universe member order is not canonical")
        expected_witness = _class_exhaustion_witness(
            self.class_id, self.sir_digest, self.plan_digest,
            self.members, self.unresolved_ir)
        if self.exhaustion_witness != expected_witness:
            raise UniverseEnumerationError(
                "class universe exhaustion witness no longer matches its members")


def _loc(value: Any, fallback_file: str) -> Dict[str, Any]:
    if value is None:
        return {"file": fallback_file, "line": 0, "end_line": 0, "func": ""}
    return {
        "file": value.file or fallback_file,
        "line": value.line,
        "end_line": value.end_line,
        "func": value.func,
    }


def _status(reasons: Iterable[Tuple[MemberResolution, str]]) \
        -> Tuple[MemberResolution, str]:
    rows = [(state, reason) for state, reason in reasons if reason]
    if not rows:
        return MemberResolution.RESOLVED, ""
    priority = {
        MemberResolution.RESOLVED: 0,
        MemberResolution.DYNAMIC: 1,
        MemberResolution.UNRESOLVED: 2,
    }
    state = max((row[0] for row in rows), key=lambda item: priority[item])
    return state, "; ".join(sorted({reason for _state, reason in rows}))


def _make_member(family: PrimitiveFamily, identity: Mapping[str, Any],
                 evidence: Mapping[str, Any], *,
                 traits: Optional[Mapping[str, str]] = None,
                 resolution: MemberResolution = MemberResolution.RESOLVED,
                 unresolved_reason: str = "") -> UniverseMember:
    if resolution != MemberResolution.RESOLVED and not unresolved_reason:
        raise UniverseEnumerationError(
            "dynamic/unresolved member requires an explicit reason")
    identity_payload = {
        "schema": MEMBER_SCHEMA,
        "family": family.value,
        "identity": dict(identity),
    }
    return UniverseMember(
        member_key="%s:%s" % (family.value, digest_value(identity_payload)),
        family=family,
        identity=dict(identity),
        evidence=dict(evidence),
        evidence_digest=digest_value(evidence),
        traits=tuple(sorted((str(k), str(v)) for k, v in (traits or {}).items())),
        resolution=resolution,
        unresolved_reason=unresolved_reason,
    )


def _insert(target: Dict[str, UniverseMember], member: UniverseMember) -> None:
    previous = target.get(member.member_key)
    if previous is not None:
        raise DuplicateSIRIdentity(
            "duplicate %s identity %s; refusing to collapse two SIR obligations" %
            (member.family.value, member.member_key))
    target[member.member_key] = member


def _primitive_index_digest(
        families: Mapping[PrimitiveFamily, Tuple[UniverseMember, ...]]) -> str:
    return digest_value({
        "schema": UNIVERSE_SCHEMA,
        "families": {
            family.value: [member.ledger_payload() for member in members]
            for family, members in sorted(families.items(), key=lambda row: row[0].value)
        },
    })


def _dynamic_config(value: Any) -> bool:
    if value is None:
        return True
    if not isinstance(value, str):
        return False
    return any(marker in value for marker in ("${", "{{", "$(", "%(", "<dynamic>"))


_DESERIALIZER_FAMILIES = (
    (re.compile(r"\b(?:c?pickle)\.(?:load|loads)\b", re.I), "python-pickle"),
    (re.compile(r"\bmarshal\.loads\b", re.I), "python-marshal"),
    (re.compile(r"\bdill\.load", re.I), "python-dill"),
    (re.compile(r"\b(?:yaml\.(?:load|unsafe_load)|SnakeYAML|new\s+Yaml\b)", re.I),
     "yaml-object-loader"),
    (re.compile(r"\b(?:ObjectInputStream|readObject)\b", re.I),
     "java-object-stream"),
    (re.compile(r"\bXMLDecoder\b", re.I), "java-xml-decoder"),
    (re.compile(r"\bXStream\b", re.I), "java-xstream"),
    (re.compile(r"\b(?:ObjectMapper|readValue)\b", re.I), "jackson-databind"),
    (re.compile(r"\bunserialize\b", re.I), "php-serialization"),
    (re.compile(r"\b(?:node-serialize|funcster)\b", re.I),
     "javascript-object-serialization"),
    (re.compile(r"\bJSON\.parse\b.*\breviver\b", re.I),
     "javascript-json-reviver"),
    (re.compile(r"\b(?:gob\.NewDecoder|encoding/gob)\b", re.I), "go-gob"),
    (re.compile(r"\b(?:NSKeyedUnarchiver|NSCoding)\b", re.I),
     "apple-keyed-archive"),
)
_DECLARED_JAVA_TYPE = re.compile(
    r"\breadValue\s*\(+[\s\S]*?,\s*"
    r"([A-Za-z_$][\w.$]*(?:\s*<[^>]+>)?(?:\[\])?\s*\.class)\b")


def _deserialization_semantics(sink: Any) \
        -> Tuple[Dict[str, str], Tuple[Tuple[MemberResolution, str], ...]]:
    """Extract only lexical serializer facts the existing Sink can defend.

    This is deliberately not a gadget oracle.  The current Security IR has no
    classpath/runtime gadget inventory and no normalized serializer policy.
    Every deserialization path therefore remains dynamic even when a literal
    serializer and declared target type can be named from the call itself.
    """
    text = "%s %s" % (getattr(sink, "callee", ""),
                       getattr(sink, "expr", ""))
    serializer = "unknown"
    for pattern, family in _DESERIALIZER_FAMILIES:
        if pattern.search(text):
            serializer = family
            break
    declared = _DECLARED_JAVA_TYPE.search(text)
    if declared:
        type_constraint = declared.group(1).replace(" ", "")
    elif serializer in {"python-pickle", "python-marshal", "python-dill"}:
        # These direct APIs have no target-type parameter.  That says nothing
        # about runtime gadget availability, but the absence of a call-site
        # type constraint itself is decidable from the recognized API shape.
        type_constraint = "none-in-call-api"
    else:
        type_constraint = "unknown"
    reasons = [(
        MemberResolution.DYNAMIC,
        "runtime deserialization gadget space is outside the finite SIR")]
    if serializer == "unknown":
        reasons.append((MemberResolution.DYNAMIC,
                        "serializer family is not statically normalized"))
    if type_constraint == "unknown":
        reasons.append((MemberResolution.DYNAMIC,
                        "deserializer type constraint is not statically known"))
    return ({
        "serializer_family": serializer,
        "type_constraint": type_constraint,
        "gadget_space": "outside-finite-sir",
    }, tuple(reasons))


def enumerate_primitive_families(facts: Sequence[SecurityFacts]) -> PrimitiveIndex:
    """Exhaust every supported primitive family in ``facts`` exactly once.

    Duplicate stable identities raise :class:`DuplicateSIRIdentity`; they are
    never deduplicated.  Output order is by content-addressed key and is
    independent of the order of per-file ``SecurityFacts`` records.
    """
    buckets: Dict[PrimitiveFamily, Dict[str, UniverseMember]] = {
        family: {} for family in PrimitiveFamily
    }
    sources: Dict[str, Tuple[str, Any]] = {}
    sinks: Dict[str, Tuple[str, Any]] = {}
    symbols: Dict[str, Tuple[str, Any]] = {}

    for fact in facts:
        for source in fact.sources:
            if source.id in sources:
                raise DuplicateSIRIdentity(
                    "duplicate source id %s; taint paths cannot be joined uniquely" %
                    source.id)
            sources[source.id] = (fact.file, source)
        for sink in fact.sinks:
            if sink.id in sinks:
                raise DuplicateSIRIdentity(
                    "duplicate sink id %s; taint paths cannot be joined uniquely" % sink.id)
            sinks[sink.id] = (fact.file, sink)
        for symbol in fact.symbols:
            if symbol.id in symbols:
                raise DuplicateSIRIdentity(
                    "duplicate symbol id %s; paths cannot be resolved uniquely" % symbol.id)
            symbols[symbol.id] = (fact.file, symbol)

    for fact in facts:
        for flow in fact.flows:
            source_row = sources.get(flow.source_id)
            sink_row = sinks.get(flow.sink_id)
            source = source_row[1] if source_row else None
            sink = sink_row[1] if sink_row else None
            missing_symbols = sorted(set(flow.path) - set(symbols))
            reasons = []
            if source is None:
                reasons.append((MemberResolution.UNRESOLVED,
                                "source id is absent from supplied SIR"))
            if sink is None:
                reasons.append((MemberResolution.UNRESOLVED,
                                "sink id is absent from supplied SIR"))
            if sink is not None and sink.kind != flow.sink_kind:
                reasons.append((MemberResolution.UNRESOLVED,
                                "flow sink kind disagrees with referenced sink"))
            if missing_symbols:
                reasons.append((MemberResolution.UNRESOLVED,
                                "path references symbols absent from supplied SIR: " +
                                ",".join(missing_symbols)))
            if flow.assumed_propagation:
                reasons.append((MemberResolution.UNRESOLVED,
                                "path includes assumed propagation"))
            if source is not None and source.precision == "object":
                reasons.append((MemberResolution.DYNAMIC,
                                "source is an object-level boundary observation"))
            context = ""
            semantic_traits: Dict[str, str] = {}
            if flow.sink_kind == "response_body":
                context = (sink.response_context
                           if sink is not None and sink.kind == "response_body" and
                           sink.response_context in RESPONSE_CONTEXTS else "unknown")
                if context == "unknown":
                    reasons.append((MemberResolution.DYNAMIC,
                                    "response rendering context is unknown"))
                elif sink is not None and not sink.context_basis:
                    reasons.append((MemberResolution.DYNAMIC,
                                    "response rendering context has no supporting basis"))
                semantic_traits["response_context_basis"] = (
                    sink.context_basis if sink is not None else "")
            if flow.sink_kind == "deserialize":
                deserialize_traits, deserialize_reasons = \
                    _deserialization_semantics(sink)
                semantic_traits.update(deserialize_traits)
                reasons.extend(deserialize_reasons)
            resolution, reason = _status(reasons)
            evidence = {
                "owner_file": fact.file,
                "flow": asdict(flow),
                "source": asdict(source) if source is not None else None,
                "source_file": source_row[0] if source_row else "",
                "sink": asdict(sink) if sink is not None else None,
                "sink_file": sink_row[0] if sink_row else "",
                "missing_path_symbols": missing_symbols,
            }
            identity = {
                "owner_file": fact.file,
                "flow_id": flow.id,
                "source_id": flow.source_id,
                "sink_id": flow.sink_id,
                "sink_kind": flow.sink_kind,
                "path": list(flow.path),
                "location": _loc(flow.loc, fact.file),
            }
            traits = {
                "sink_kind": flow.sink_kind,
                "source_kind": source.kind if source is not None else "unknown",
                "response_context": context,
                "record_kind": "flow",
            }
            traits.update(semantic_traits)
            _insert(buckets[PrimitiveFamily.TAINT_PATH], _make_member(
                PrimitiveFamily.TAINT_PATH, identity, evidence, traits=traits,
                resolution=resolution, unresolved_reason=reason))

        for sink in fact.sinks:
            reasons = []
            if not sink.callee or not sink.expr:
                reasons.append((MemberResolution.DYNAMIC,
                                "sink callee or expression is not statically known"))
            context = ""
            semantic_traits = {}
            if sink.kind == "response_body":
                context = (sink.response_context
                           if sink.response_context in RESPONSE_CONTEXTS else "unknown")
                if context == "unknown":
                    reasons.append((MemberResolution.DYNAMIC,
                                    "response rendering context is unknown"))
                elif not sink.context_basis:
                    reasons.append((MemberResolution.DYNAMIC,
                                    "response rendering context has no supporting basis"))
                semantic_traits["response_context_basis"] = sink.context_basis
            if sink.kind == "deserialize":
                deserialize_traits, deserialize_reasons = \
                    _deserialization_semantics(sink)
                semantic_traits.update(deserialize_traits)
                reasons.extend(deserialize_reasons)
            resolution, reason = _status(reasons)
            traits = {"sink_kind": sink.kind, "response_context": context,
                      "record_kind": "sink"}
            traits.update(semantic_traits)
            _insert(buckets[PrimitiveFamily.TAINT_SINK], _make_member(
                PrimitiveFamily.TAINT_SINK,
                {"owner_file": fact.file, "sink_id": sink.id,
                 "kind": sink.kind, "location": _loc(sink.loc, fact.file),
                 "arg_index": sink.arg_index},
                {"owner_file": fact.file, "sink": asdict(sink)},
                traits=traits,
                resolution=resolution, unresolved_reason=reason))

        for symbol in fact.symbols:
            if not symbol.is_entrypoint:
                continue
            reasons = []
            if not symbol.entry_kind:
                reasons.append((MemberResolution.DYNAMIC,
                                "entrypoint kind is not statically known"))
            resolution, reason = _status(reasons)
            _insert(buckets[PrimitiveFamily.ENTRYPOINT], _make_member(
                PrimitiveFamily.ENTRYPOINT,
                {"owner_file": fact.file, "symbol_id": symbol.id,
                 "location": _loc(symbol.loc, fact.file)},
                {"owner_file": fact.file, "symbol": asdict(symbol)},
                traits={"entry_kind": symbol.entry_kind or "unknown",
                        "http_method": symbol.http_method or "",
                        "record_kind": "entrypoint"},
                resolution=resolution, unresolved_reason=reason))

        for obj in fact.objects:
            reasons = []
            if not obj.type:
                reasons.append((MemberResolution.DYNAMIC,
                                "constructed object type is not statically known"))
            resolution, reason = _status(reasons)
            _insert(buckets[PrimitiveFamily.OBJECT_LIFECYCLE], _make_member(
                PrimitiveFamily.OBJECT_LIFECYCLE,
                {"owner_file": fact.file, "object_id": obj.id,
                 "type": obj.type, "location": _loc(obj.loc, fact.file)},
                {"owner_file": fact.file, "object": asdict(obj)},
                traits={"object_type": obj.type or "unknown",
                        "committed": "true" if obj.committed_by else "false",
                        "record_kind": "object"},
                resolution=resolution, unresolved_reason=reason))

        for crypto in fact.crypto:
            reasons = []
            if not crypto.algorithm:
                reasons.append((MemberResolution.DYNAMIC,
                                "cryptographic algorithm is not statically known"))
            for name, value in (("key source", crypto.key_source),
                                ("randomness", crypto.randomness),
                                ("PQC risk", crypto.pqc_risk)):
                if not value or value == "unknown":
                    reasons.append((MemberResolution.DYNAMIC,
                                    "%s is unknown" % name))
            resolution, reason = _status(reasons)
            _insert(buckets[PrimitiveFamily.CRYPTO_USE], _make_member(
                PrimitiveFamily.CRYPTO_USE,
                {"owner_file": fact.file, "crypto_id": crypto.id,
                 "location": _loc(crypto.loc, fact.file)},
                {"owner_file": fact.file, "crypto_use": asdict(crypto)},
                traits={"algorithm": crypto.algorithm or "unknown",
                        "key_source": crypto.key_source or "unknown",
                        "pqc_risk": crypto.pqc_risk or "unknown",
                        "record_kind": "crypto-use"},
                resolution=resolution, unresolved_reason=reason))

        dependency_occurrences: Dict[str, int] = {}
        for dependency in sorted(fact.deps, key=lambda row: digest_value(asdict(row))):
            reasons = []
            if not dependency.version:
                reasons.append((MemberResolution.DYNAMIC,
                                "dependency version is not statically known"))
            resolution, reason = _status(reasons)
            dependency_identity = {
                "owner_file": fact.file, "manifest_file": dependency.file,
                "ecosystem": dependency.ecosystem, "name": dependency.name,
                "version": dependency.version, "direct": dependency.direct,
                "licence": dependency.licence,
            }
            dependency_base = digest_value(dependency_identity)
            occurrence = dependency_occurrences.get(dependency_base, 0)
            dependency_occurrences[dependency_base] = occurrence + 1
            dependency_identity["occurrence"] = occurrence
            _insert(buckets[PrimitiveFamily.DEPENDENCY], _make_member(
                PrimitiveFamily.DEPENDENCY,
                dependency_identity,
                {"owner_file": fact.file, "dependency": asdict(dependency)},
                traits={"ecosystem": dependency.ecosystem,
                        "direct": "true" if dependency.direct else "false",
                        "record_kind": "dependency"},
                resolution=resolution, unresolved_reason=reason))

        config_occurrences: Dict[str, int] = {}
        for config in sorted(fact.config, key=lambda row: digest_value(asdict(row))):
            dynamic = _dynamic_config(config.value)
            reason = "configuration value is dynamic or unavailable" if dynamic else ""
            config_identity = {
                "owner_file": fact.file, "config_id": config.id,
                "file": config.file, "key": config.key, "line": config.line,
                # Several structured formats repeat a key (for example each
                # Maven dependency has its own artifactId/version).  The
                # current SIR id does not distinguish those nodes and often
                # has no source line, so the value digest is a required part
                # of the fact identity.  This preserves every distinct node.
                "value_digest": digest_value(config.value),
            }
            config_base = digest_value(config_identity)
            occurrence = config_occurrences.get(config_base, 0)
            config_occurrences[config_base] = occurrence + 1
            # Exact repeated records are also retained rather than silently
            # deduplicated.  Since they are byte-identical, their ordinal set
            # is stable under input reordering.
            config_identity["occurrence"] = occurrence
            _insert(buckets[PrimitiveFamily.CONFIG], _make_member(
                PrimitiveFamily.CONFIG,
                config_identity,
                {"owner_file": fact.file, "config": asdict(config)},
                traits={"key": config.key, "record_kind": "config"},
                resolution=(MemberResolution.DYNAMIC if dynamic
                            else MemberResolution.RESOLVED),
                unresolved_reason=reason))

        for exception in fact.exceptions:
            reasons = []
            if not exception.caught:
                reasons.append((MemberResolution.DYNAMIC,
                                "caught exception type is not statically known"))
            resolution, reason = _status(reasons)
            _insert(buckets[PrimitiveFamily.EXCEPTION_STATE], _make_member(
                PrimitiveFamily.EXCEPTION_STATE,
                {"owner_file": fact.file, "record_kind": "exception",
                 "exception_id": exception.id,
                 "location": _loc(exception.loc, fact.file)},
                {"owner_file": fact.file, "exception": asdict(exception)},
                traits={"record_kind": "exception",
                        "fail_open": "true" if exception.fail_open else "false",
                        "swallows": "true" if exception.swallows else "false"},
                resolution=resolution, unresolved_reason=reason))
        for state in fact.state:
            dynamic = not state.kind
            _insert(buckets[PrimitiveFamily.EXCEPTION_STATE], _make_member(
                PrimitiveFamily.EXCEPTION_STATE,
                {"owner_file": fact.file, "record_kind": "state",
                 "state_id": state.id, "location": _loc(state.loc, fact.file)},
                {"owner_file": fact.file, "state": asdict(state)},
                traits={"record_kind": "state", "state_kind": state.kind or "unknown",
                        "synchronized": "true" if state.synchronized else "false"},
                resolution=(MemberResolution.DYNAMIC if dynamic
                            else MemberResolution.RESOLVED),
                unresolved_reason=("state kind is not statically known" if dynamic else "")))

        for header in fact.response_headers:
            dynamic = not header.decidable or header.value_origin != "literal"
            reasons = []
            if not header.decidable:
                reasons.append((MemberResolution.DYNAMIC,
                                "response header name is dynamic or unknown"))
            if header.value_origin != "literal":
                reasons.append((MemberResolution.DYNAMIC,
                                "response header value is dynamic or unknown"))
            resolution, reason = _status(reasons)
            _insert(buckets[PrimitiveFamily.RESPONSE_HEADER], _make_member(
                PrimitiveFamily.RESPONSE_HEADER,
                {"owner_file": fact.file, "header_id": header.id,
                 "location": _loc(header.loc, fact.file)},
                {"owner_file": fact.file, "response_header": asdict(header)},
                traits={"header_name": header.name or "unknown",
                        "scope": header.scope, "record_kind": "response-header"},
                resolution=(MemberResolution.DYNAMIC if dynamic else resolution),
                unresolved_reason=reason))

        for secret in fact.secrets:
            _insert(buckets[PrimitiveFamily.SECRET], _make_member(
                PrimitiveFamily.SECRET,
                {"owner_file": fact.file, "secret_id": secret.id,
                 "location": _loc(secret.loc, fact.file)},
                {"owner_file": fact.file, "secret": asdict(secret)},
                traits={"secret_kind": secret.kind,
                        "record_kind": "secret"}))

        for ordinal, unresolved in enumerate(sorted(fact.unresolved)):
            _insert(buckets[PrimitiveFamily.UNRESOLVED], _make_member(
                PrimitiveFamily.UNRESOLVED,
                {"owner_file": fact.file, "ordinal": ordinal,
                 "description": unresolved},
                {"owner_file": fact.file, "unresolved": unresolved},
                traits={"record_kind": "unresolved-ir"},
                resolution=MemberResolution.UNRESOLVED,
                unresolved_reason="extractor recorded an unresolved SIR fact"))

    families = {
        family: tuple(sorted(rows.values(), key=lambda member: member.member_key))
        for family, rows in buckets.items()
    }
    # This digest binds the exact supported finite projection, including every
    # unresolved record.  It is not an artifact or repository-discovery digest.
    index = PrimitiveIndex(
        UNIVERSE_SCHEMA, _primitive_index_digest(families), families)
    index.validate()
    return index


def _selector(family: PrimitiveFamily, **traits: Tuple[str, ...]) -> MemberSelector:
    return MemberSelector(
        family=family,
        include=tuple(sorted((name, tuple(values)) for name, values in traits.items())))


def _class_exhaustion_witness(
        class_id: int, sir_digest: str, plan_digest: str,
        members: Tuple[UniverseMember, ...],
        unresolved: Tuple[UniverseMember, ...]) -> str:
    selected_members = [_certificate_member(member) for member in members]
    unresolved_ir = [_certificate_member(member) for member in unresolved]
    return digest_value({
        "schema": UNIVERSE_SCHEMA,
        "claim_scope": "finite-supplied-security-ir",
        "class_id": class_id,
        "sir_digest": sir_digest,
        "plan_digest": plan_digest,
        "selected_members": selected_members,
        "selected_member_root": digest_value(selected_members),
        "unresolved_ir": unresolved_ir,
        "unresolved_ir_root": digest_value(unresolved_ir),
        "member_count": len(members),
        "dynamic_member_count": sum(
            member.resolution == MemberResolution.DYNAMIC for member in members),
        "unresolved_member_count": sum(
            member.resolution == MemberResolution.UNRESOLVED for member in members),
        "non_resolved_member_count": sum(
            member.resolution != MemberResolution.RESOLVED for member in members),
        "unattributed_ir_uncertainty_count": len(unresolved),
        "sir_exhausted": True,
        "repository_completeness_claimed": False,
    })


def _certificate_member(member: UniverseMember) -> Dict[str, Any]:
    """Return the exact identity carried by the finite-SIR certificate.

    Selected dynamic/unresolved members are attributed obligations and therefore
    remain in ``selected_members``.  Only the separate ``unresolved_ir`` list is
    unattributed uncertainty that prevents an exhaustive class-universe claim.
    """
    member.validate()
    return {
        "member_key": member.member_key,
        "evidence_digest": member.evidence_digest,
        "resolution": member.resolution.value,
        "unresolved_reason": member.unresolved_reason,
        "expected_candidates": member.expected_candidates,
    }


_MARKUP_CONTEXTS = ("html_text", "html_attribute", "javascript", "url", "unknown")
_NON_MARKUP_CONTEXTS = ("json", "header", "redirect", "file")
_MODEL_DERIVED_OR_UNRESOLVED = (
    "llm_output", "tool_result", "retrieved_doc", "agent_memory", "unknown")


# This is a projection table, not a second taxonomy.  Import-time validation
# below forces it to cover exactly the classes the canonical registry calls
# enumerable and no others.
CLASS_UNIVERSE_PLANS: Dict[int, ClassUniversePlan] = {
    1: ClassUniversePlan(1, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("sql", "nosql")),)),
    2: ClassUniversePlan(2, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("exec",)),)),
    3: ClassUniversePlan(3, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("ldap", "xpath")),)),
    4: ClassUniversePlan(4, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("template",)),)),
    5: ClassUniversePlan(5, (
        _selector(PrimitiveFamily.OBJECT_LIFECYCLE,
                  object_type=("DocumentBuilderFactory", "SAXParserFactory",
                               "XMLInputFactory")),
        _selector(PrimitiveFamily.TAINT_SINK, sink_kind=("xml_parse",)),
    )),
    6: ClassUniversePlan(6, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("response_header",)),)),
    7: ClassUniversePlan(7, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("mail_header",)),)),
    8: ClassUniversePlan(8, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("response_body",),
        response_context=_MARKUP_CONTEXTS),)),
    13: ClassUniversePlan(13, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("http_out",)),)),
    15: ClassUniversePlan(15, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("redirect",)),)),
    17: ClassUniversePlan(17, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("fs_path", "file_write")),)),
    22: ClassUniversePlan(22, (
        MemberSelector(PrimitiveFamily.SECRET),)),
    36: ClassUniversePlan(36, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("log",)),)),
    47: ClassUniversePlan(47, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("deserialize",)),)),
    57: ClassUniversePlan(57, (_selector(
        PrimitiveFamily.EXCEPTION_STATE, record_kind=("exception",)),)),
    70: ClassUniversePlan(70, (_selector(
        PrimitiveFamily.TAINT_PATH,
        sink_kind=("exec", "sql", "eval", "code_exec", "response_body", "file_write"),
        source_kind=_MODEL_DERIVED_OR_UNRESOLVED),)),
    79: ClassUniversePlan(79, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("eval", "code_exec"),
        source_kind=_MODEL_DERIVED_OR_UNRESOLVED),)),
    86: ClassUniversePlan(86, (_selector(
        PrimitiveFamily.TAINT_PATH, sink_kind=("response_body",),
        response_context=_NON_MARKUP_CONTEXTS),)),
}


_ENUMERABLE_CLASS_IDS = {
    class_id for class_id, spec in CLASS_SPECS.items()
    if spec.completeness_kind == CompletenessKind.ENUMERABLE
}
if set(CLASS_UNIVERSE_PLANS) != _ENUMERABLE_CLASS_IDS:
    raise AssertionError(
        "finite-SIR universe plans must cover enumerable registry classes exactly; "
        "missing=%r extra=%r" %
        (sorted(_ENUMERABLE_CLASS_IDS - set(CLASS_UNIVERSE_PLANS)),
         sorted(set(CLASS_UNIVERSE_PLANS) - _ENUMERABLE_CLASS_IDS)))


def enumerate_class_universe(class_id: int, facts: Sequence[SecurityFacts], *,
                             index: Optional[PrimitiveIndex] = None) -> ClassUniverse:
    """Project the supplied finite SIR into one canonical class universe."""
    plan = CLASS_UNIVERSE_PLANS.get(class_id)
    if plan is None:
        kind = (CLASS_SPECS[class_id].completeness_kind.value
                if class_id in CLASS_SPECS else "unknown")
        raise UnsupportedClassUniverse(
            "class %s has no finite-SIR enumerable plan (completeness kind: %s)" %
            (class_id, kind))
    primitive_index = index or enumerate_primitive_families(facts)
    primitive_index.validate()
    selected: Dict[str, UniverseMember] = {}
    for selector in plan.selectors:
        for member in primitive_index.members(selector.family):
            if selector.matches(member):
                _insert(selected, member)
    members = tuple(sorted(selected.values(), key=lambda member: member.member_key))
    unresolved = primitive_index.members(PrimitiveFamily.UNRESOLVED)
    plan_payload = plan.payload()
    plan_digest = digest_value(plan_payload)
    universe = ClassUniverse(
        schema=UNIVERSE_SCHEMA,
        class_id=class_id,
        class_name=CLASS_SPECS[class_id].name,
        sir_digest=primitive_index.sir_digest,
        plan_digest=plan_digest,
        members=members,
        unresolved_ir=unresolved,
        exhaustion_witness=_class_exhaustion_witness(
            class_id, primitive_index.sir_digest, plan_digest, members, unresolved),
    )
    universe.validate()
    return universe


def enumerate_all_class_universes(
        facts: Sequence[SecurityFacts],
        class_ids: Optional[Iterable[int]] = None) -> Dict[int, ClassUniverse]:
    """Enumerate selected finite-SIR class universes using one shared index."""
    wanted = sorted(set(class_ids if class_ids is not None
                        else CLASS_UNIVERSE_PLANS))
    index = enumerate_primitive_families(facts)
    return {
        class_id: enumerate_class_universe(class_id, facts, index=index)
        for class_id in wanted
    }
