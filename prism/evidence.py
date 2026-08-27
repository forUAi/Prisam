"""Bounded, reconstructable evidence packets for one durable candidate.

The repository is not a prompt.  A model worker receives a content-addressed
packet for exactly one already-persisted candidate.  Every excerpt is selected
by a deterministic source span, checked against the immutable artifact
manifest, label/secret redacted, and recorded with both source and supplied
digests.

Expansion is capability based: the model may name only handles the deterministic
builder put in ``expansion_options``.  It cannot request an arbitrary path or
silently widen a packet to the whole repository.

The archive in this module is deliberately a sidecar, not a second lifecycle
state machine. Candidate, packet, and attempt authority remains exclusively in
``prism.ledger``. Ledger v3 stores the exact model-visible packet bytes and
response digests; the sidecar preserves accepted structured response bytes for
crash recovery.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import stat
import tempfile
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .evidence_slice import redact_labels
from .identity import ArtifactIdentity, canonical_json, digest_value
from .modelgate import redact


EVIDENCE_PACKET_SCHEMA = "prism-evidence-packet/1"
ATTEMPT_RECEIPT_SCHEMA = "prism-model-attempt-receipt/1"
ATTEMPT_RECEIPT_STATUSES = frozenset({
    "accepted", "malformed", "timeout", "failed", "cancelled",
    "budget_exhausted", "context_exhausted", "rate_limited", "refused",
})


class EvidenceError(RuntimeError):
    """Evidence cannot be bounded, identified, or reconstructed safely."""


def _stable_redaction(text: str) -> Tuple[str, Dict[str, int]]:
    """Reach the redactor's fixed point before committing model-visible bytes."""
    current = text
    totals: Dict[str, int] = {}
    for _round in range(8):
        updated, counts = redact(current)
        for kind, count in counts.items():
            totals[kind] = totals.get(kind, 0) + count
        if updated == current:
            return current, totals
        current = updated
    raise EvidenceError("packet redaction did not reach a bounded fixed point")


def _redact_structure(value: Any) -> Tuple[Any, Dict[str, int]]:
    """Redact string leaves while preserving valid JSON structure."""
    if isinstance(value, str):
        return _stable_redaction(value)
    if isinstance(value, Mapping):
        output: Dict[str, Any] = {}
        totals: Dict[str, int] = {}
        for raw_key, raw_value in value.items():
            key, key_counts = _stable_redaction(str(raw_key))
            child, child_counts = _redact_structure(raw_value)
            if key in output:
                raise EvidenceError("redaction collapsed distinct evidence keys")
            output[key] = child
            for counts in (key_counts, child_counts):
                for kind, count in counts.items():
                    totals[kind] = totals.get(kind, 0) + count
        return output, totals
    if isinstance(value, (list, tuple)):
        output_list: List[Any] = []
        totals = {}
        for item in value:
            child, counts = _redact_structure(item)
            output_list.append(child)
            for kind, count in counts.items():
                totals[kind] = totals.get(kind, 0) + count
        return output_list, totals
    return value, {}


def _normal_path(path: str) -> str:
    value = str(path).replace("\\", "/")
    if not value or value.startswith("/"):
        raise EvidenceError("evidence paths must be non-empty repository-relative paths")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise EvidenceError("evidence path is not normalized: %r" % path)
    return value


@dataclass(frozen=True)
class SourceSpan:
    """A deterministic request for a closed, line-addressed source range."""

    path: str
    start_line: int
    end_line: int
    purpose: str
    function: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", _normal_path(self.path))
        if self.start_line <= 0 or self.end_line < self.start_line:
            raise EvidenceError("source spans require a positive ordered line range")
        if not self.purpose.strip():
            raise EvidenceError("source spans require a purpose")

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExpansionOption:
    """A system-issued capability for one possible bounded expansion."""

    handle: str
    spans: Tuple[SourceSpan, ...]
    reason: str

    def __post_init__(self) -> None:
        if not self.handle or len(self.handle) > 160:
            raise EvidenceError("expansion handles must be non-empty and bounded")
        if not self.spans:
            raise EvidenceError("an expansion option must name at least one source span")
        if not self.reason.strip():
            raise EvidenceError("an expansion option requires a reason")

    def dict(self) -> Dict[str, Any]:
        return {
            "handle": self.handle,
            "spans": [span.dict() for span in self.spans],
            "reason": self.reason,
        }


@dataclass(frozen=True)
class EvidenceFact:
    """A supplied SIR/security-memory/runtime fact with explicit provenance."""

    evidence_id: str
    kind: str
    value: Any
    producer: str
    source_digest: str
    locations: Tuple[SourceSpan, ...] = ()

    def __post_init__(self) -> None:
        if not all((self.evidence_id, self.kind, self.producer,
                    self.source_digest)):
            raise EvidenceError("facts require identity, kind, producer, and provenance")

    def dict(self) -> Dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "kind": self.kind,
            "value": self.value,
            "producer": self.producer,
            "source_digest": self.source_digest,
            "locations": [location.dict() for location in self.locations],
        }


@dataclass(frozen=True)
class SuppliedExcerpt:
    """The exact redacted text sent to a model and its artifact provenance."""

    evidence_id: str
    path: str
    start_line: int
    end_line: int
    function: str
    purpose: str
    artifact_file_sha256: str
    source_excerpt_sha256: str
    supplied_text_sha256: str
    supplied_text: str
    redactions: Mapping[str, int] = field(default_factory=dict)
    corpus_labels_redacted: int = 0

    def dict(self) -> Dict[str, Any]:
        value = asdict(self)
        value["redactions"] = dict(sorted(self.redactions.items()))
        return value


@dataclass(frozen=True)
class EvidenceBudget:
    max_packet_bytes: int = 64 * 1024
    max_excerpt_bytes: int = 16 * 1024
    max_excerpts: int = 12
    max_expansions: int = 2

    def __post_init__(self) -> None:
        if min(self.max_packet_bytes, self.max_excerpt_bytes,
               self.max_excerpts) <= 0 or self.max_expansions < 0:
            raise EvidenceError("evidence budgets must be positive and finite")
        if self.max_excerpt_bytes > self.max_packet_bytes:
            raise EvidenceError("an excerpt cannot exceed the entire packet budget")

    def dict(self) -> Dict[str, int]:
        return asdict(self)


@dataclass(frozen=True)
class CandidateEvidence:
    """Inputs supplied by the candidate generator before worker dispatch.

    ``candidate_payload`` is the original raw detector evidence, not a new SIR.
    It is bound to ``candidate_evidence_digest`` and archived in the packet.
    """

    analysis_id: str
    artifact_id: str
    candidate_id: str
    class_id: int
    primitives: Tuple[str, ...]
    universe_id: str
    universe_generation: int
    member_id: str
    candidate_key: str
    candidate_evidence_digest: str
    candidate_payload: Any
    initial_spans: Tuple[SourceSpan, ...] = ()
    facts: Tuple[EvidenceFact, ...] = ()
    questions: Tuple[str, ...] = ()
    expansion_options: Tuple[ExpansionOption, ...] = ()

    def __post_init__(self) -> None:
        required = (self.analysis_id, self.artifact_id, self.candidate_id,
                    self.universe_id, self.member_id, self.candidate_key,
                    self.candidate_evidence_digest)
        if not all(required) or self.class_id <= 0 or self.universe_generation < 0:
            raise EvidenceError("candidate evidence requires complete ledger identity")
        if not self.primitives:
            raise EvidenceError("candidate evidence requires at least one canonical primitive")
        if digest_value(self.candidate_payload) != self.candidate_evidence_digest:
            raise EvidenceError("candidate payload does not match its persisted evidence digest")
        handles = [option.handle for option in self.expansion_options]
        if len(handles) != len(set(handles)):
            raise EvidenceError("expansion handles must be unique")


@dataclass(frozen=True)
class EvidencePacket:
    schema: str
    packet_id: str
    analysis_id: str
    artifact_id: str
    manifest_digest: str
    vcs_revision: str
    vcs_dirty: Optional[bool]
    candidate_id: str
    class_id: int
    primitives: Tuple[str, ...]
    universe_id: str
    universe_generation: int
    member_id: str
    candidate_key: str
    candidate_evidence_digest: str
    candidate_payload: Any
    expansion_round: int
    parent_packet_id: str
    used_expansion_handles: Tuple[str, ...]
    facts: Tuple[EvidenceFact, ...]
    excerpts: Tuple[SuppliedExcerpt, ...]
    questions: Tuple[str, ...]
    expansion_options: Tuple[ExpansionOption, ...]
    budget: EvidenceBudget
    model_data: str
    packet_redactions: Mapping[str, int]

    @property
    def primitive(self) -> str:
        """Canonical ledger attribution for a potentially composite primitive."""
        return "+".join(self.primitives)

    def content_payload(self) -> Dict[str, Any]:
        """Structured pre-redaction content used to reconstruct ``model_data``."""
        return {
            "schema": self.schema,
            "analysis_id": self.analysis_id,
            "artifact_id": self.artifact_id,
            "manifest_digest": self.manifest_digest,
            "vcs_revision": self.vcs_revision,
            "vcs_dirty": self.vcs_dirty,
            "candidate_id": self.candidate_id,
            "class_id": self.class_id,
            "primitive": self.primitive,
            "primitives": list(self.primitives),
            "universe_id": self.universe_id,
            "universe_generation": self.universe_generation,
            "member_id": self.member_id,
            "candidate_key": self.candidate_key,
            "candidate_evidence_digest": self.candidate_evidence_digest,
            "candidate_evidence_id": "candidate:" + self.candidate_evidence_digest,
            "candidate_payload": self.candidate_payload,
            "expansion_round": self.expansion_round,
            "parent_packet_id": self.parent_packet_id,
            "used_expansion_handles": list(self.used_expansion_handles),
            "facts": [fact.dict() for fact in self.facts],
            "excerpts": [excerpt.dict() for excerpt in self.excerpts],
            "locations": [{
                "evidence_id": excerpt.evidence_id,
                "path": excerpt.path,
                "start_line": excerpt.start_line,
                "end_line": excerpt.end_line,
                "function": excerpt.function,
                "artifact_file_sha256": excerpt.artifact_file_sha256,
                "source_excerpt_sha256": excerpt.source_excerpt_sha256,
                "supplied_text_sha256": excerpt.supplied_text_sha256,
            } for excerpt in self.excerpts],
            "questions": list(self.questions),
            "expansion_options": [option.dict() for option in self.expansion_options],
            "budget": self.budget.dict(),
        }

    def payload(self, *, include_packet_id: bool = True) -> Dict[str, Any]:
        """Canonical ledger packet containing the exact model-visible bytes."""
        content = self.content_payload()
        value = {
            "schema": self.schema,
            "analysis_id": self.analysis_id,
            "artifact_id": self.artifact_id,
            "candidate_id": self.candidate_id,
            "class_id": self.class_id,
            "primitive": self.primitive,
            "expansion_round": self.expansion_round,
            "parent_packet_id": self.parent_packet_id,
            "locations": content["locations"],
            "model_data_encoding": "canonical-json-utf8-redacted",
            "model_data_sha256": hashlib.sha256(
                self.model_data.encode("utf-8")).hexdigest(),
            "model_data": self.model_data,
            "packet_redactions": dict(sorted(self.packet_redactions.items())),
            "budget": self.budget.dict(),
        }
        if include_packet_id:
            value["packet_id"] = self.packet_id
        return value

    @property
    def byte_size(self) -> int:
        return len(canonical_json(self.payload()).encode("utf-8"))

    def verify(self) -> None:
        if self.schema != EVIDENCE_PACKET_SCHEMA:
            raise EvidenceError("unknown evidence packet schema")
        redacted_content, redactions = _redact_structure(self.content_payload())
        reconstructed = canonical_json(redacted_content)
        if reconstructed != self.model_data:
            raise EvidenceError("model-visible evidence bytes are not reconstructable")
        if dict(redactions) != dict(self.packet_redactions):
            raise EvidenceError("evidence packet redaction accounting mismatch")
        # ModelGate applies the same outbound policy. Requiring a fixed point
        # means it cannot silently change the bytes after ledger persistence.
        if redact(self.model_data)[0] != self.model_data:
            raise EvidenceError("model-visible evidence is not fully redacted")
        packet_digest = digest_value(self.payload(include_packet_id=False))
        expected = digest_value({
            "analysis": self.analysis_id,
            "candidate": self.candidate_id,
            "expansion": self.expansion_round,
            "packet": packet_digest,
        })
        if expected != self.packet_id:
            raise EvidenceError("evidence packet digest mismatch")
        if self.byte_size > self.budget.max_packet_bytes:
            raise EvidenceError("evidence packet exceeds its declared byte budget")
        if len(self.excerpts) > self.budget.max_excerpts:
            raise EvidenceError("evidence packet exceeds its excerpt-count budget")
        if self.expansion_round > self.budget.max_expansions:
            raise EvidenceError("evidence packet exceeds its expansion-round budget")
        for excerpt in self.excerpts:
            supplied = excerpt.supplied_text.encode("utf-8")
            if hashlib.sha256(supplied).hexdigest() != excerpt.supplied_text_sha256:
                raise EvidenceError("supplied excerpt digest mismatch")
            if len(supplied) > self.budget.max_excerpt_bytes:
                raise EvidenceError("supplied excerpt exceeds its byte budget")


class EvidencePacketBuilder:
    """Build and expand packets against one immutable artifact manifest."""

    def __init__(self, artifact: ArtifactIdentity, analysis_id: str, *,
                 budget: Optional[EvidenceBudget] = None):
        if not analysis_id:
            raise EvidenceError("packet builder requires an analysis identity")
        self.artifact = artifact
        self.analysis_id = analysis_id
        self.budget = budget or EvidenceBudget()
        self._files = {item.path: item for item in artifact.files}

    @staticmethod
    def _metadata(path: str) -> Tuple[str, bool, str]:
        try:
            current = os.lstat(path)
        except OSError as exc:
            raise EvidenceError("cannot stat evidence source %s: %s" %
                                (path, exc)) from exc
        is_link = stat.S_ISLNK(current.st_mode)
        target = os.readlink(path) if is_link else ""
        return ("symlink" if is_link else "file",
                bool(current.st_mode & 0o111), target)

    def _excerpt(self, span: SourceSpan) -> SuppliedExcerpt:
        identity = self._files.get(span.path)
        if identity is None:
            raise EvidenceError("source span is outside the identified artifact: %s" % span.path)
        absolute = os.path.join(
            self.artifact.repository_root, span.path.replace("/", os.sep))
        before = self._metadata(absolute)
        expected_metadata = (
            identity.kind, identity.executable, identity.symlink_target)
        if before != expected_metadata:
            raise EvidenceError(
                "artifact metadata changed before evidence retrieval: %s" % span.path)
        try:
            with open(absolute, "rb") as fh:
                body = fh.read()
        except OSError as exc:
            raise EvidenceError("cannot reconstruct evidence source %s: %s" %
                                (span.path, exc)) from exc
        whole_digest = hashlib.sha256(body).hexdigest()
        if whole_digest != identity.sha256:
            raise EvidenceError(
                "artifact changed before evidence retrieval: %s" % span.path)
        if self._metadata(absolute) != before:
            raise EvidenceError(
                "artifact metadata changed during evidence retrieval: %s" % span.path)
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EvidenceError("source evidence is not UTF-8: %s" % span.path) from exc
        lines = text.splitlines(keepends=True)
        if span.start_line > len(lines):
            raise EvidenceError("source span starts beyond EOF: %s:%d" %
                                (span.path, span.start_line))
        if span.end_line > len(lines):
            raise EvidenceError("source span ends beyond EOF: %s:%d" %
                                (span.path, span.end_line))
        end = span.end_line
        raw = "".join(lines[span.start_line - 1:end])
        raw_digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        without_labels, label_count = redact_labels(raw)
        supplied, redactions = redact(without_labels)
        encoded = supplied.encode("utf-8")
        if len(encoded) > self.budget.max_excerpt_bytes:
            raise EvidenceError(
                "source excerpt exceeds bounded per-excerpt budget: %s:%d-%d" %
                (span.path, span.start_line, span.end_line))
        evidence_id = digest_value({
            "artifact": self.artifact.artifact_id,
            "path": span.path,
            "start": span.start_line,
            "end": end,
            "source_excerpt": raw_digest,
            "supplied": hashlib.sha256(encoded).hexdigest(),
        })
        return SuppliedExcerpt(
            evidence_id=evidence_id, path=span.path,
            start_line=span.start_line, end_line=end,
            function=span.function, purpose=span.purpose,
            artifact_file_sha256=identity.sha256,
            source_excerpt_sha256=raw_digest,
            supplied_text_sha256=hashlib.sha256(encoded).hexdigest(),
            supplied_text=supplied, redactions=redactions,
            corpus_labels_redacted=label_count)

    def build(self, evidence: CandidateEvidence) -> EvidencePacket:
        if evidence.analysis_id != self.analysis_id:
            raise EvidenceError("candidate and packet-builder analysis identities differ")
        if evidence.artifact_id != self.artifact.artifact_id:
            raise EvidenceError("candidate and packet-builder artifact identities differ")
        excerpts = tuple(self._excerpt(span) for span in evidence.initial_spans)
        return self._packet(evidence, excerpts=excerpts, expansion_round=0,
                            parent_packet_id="", used_handles=())

    def expand(self, evidence: CandidateEvidence, packet: EvidencePacket,
               handles: Sequence[str]) -> EvidencePacket:
        packet.verify()
        if packet.candidate_id != evidence.candidate_id:
            raise EvidenceError("cannot expand evidence for a different candidate")
        if packet.expansion_round >= self.budget.max_expansions:
            raise EvidenceError("controlled evidence expansion budget exhausted")
        requested = tuple(dict.fromkeys(str(handle) for handle in handles))
        if not requested:
            raise EvidenceError("evidence expansion requires at least one handle")
        options = {option.handle: option for option in evidence.expansion_options}
        unknown = sorted(set(requested) - set(options))
        if unknown:
            raise EvidenceError("model requested unissued expansion handles: %s" % unknown)
        already = set(packet.used_expansion_handles)
        repeated = sorted(set(requested) & already)
        if repeated:
            raise EvidenceError("evidence expansion handles were already consumed: %s" % repeated)
        additions: List[SuppliedExcerpt] = []
        existing = {excerpt.evidence_id for excerpt in packet.excerpts}
        for handle in requested:
            for span in options[handle].spans:
                excerpt = self._excerpt(span)
                if excerpt.evidence_id not in existing:
                    additions.append(excerpt)
                    existing.add(excerpt.evidence_id)
        excerpts = packet.excerpts + tuple(additions)
        if len(excerpts) > self.budget.max_excerpts:
            raise EvidenceError("controlled evidence expansion exceeds excerpt count")
        return self._packet(
            evidence, excerpts=excerpts,
            expansion_round=packet.expansion_round + 1,
            parent_packet_id=packet.packet_id,
            used_handles=packet.used_expansion_handles + requested)

    def _packet(self, evidence: CandidateEvidence, *,
                excerpts: Tuple[SuppliedExcerpt, ...], expansion_round: int,
                parent_packet_id: str,
                used_handles: Tuple[str, ...]) -> EvidencePacket:
        available = tuple(
            option for option in evidence.expansion_options
            if option.handle not in set(used_handles))
        base = EvidencePacket(
            schema=EVIDENCE_PACKET_SCHEMA, packet_id="",
            analysis_id=evidence.analysis_id, artifact_id=evidence.artifact_id,
            manifest_digest=self.artifact.manifest_digest,
            vcs_revision=self.artifact.vcs_revision,
            vcs_dirty=self.artifact.vcs_dirty,
            candidate_id=evidence.candidate_id, class_id=evidence.class_id,
            primitives=evidence.primitives, universe_id=evidence.universe_id,
            universe_generation=evidence.universe_generation,
            member_id=evidence.member_id, candidate_key=evidence.candidate_key,
            candidate_evidence_digest=evidence.candidate_evidence_digest,
            candidate_payload=evidence.candidate_payload,
            expansion_round=expansion_round,
            parent_packet_id=parent_packet_id,
            used_expansion_handles=used_handles, facts=evidence.facts,
            excerpts=excerpts, questions=evidence.questions,
            expansion_options=available, budget=self.budget,
            model_data="", packet_redactions={})
        redacted_content, packet_redactions = _redact_structure(
            base.content_payload())
        model_data = canonical_json(redacted_content)
        if redact(model_data)[0] != model_data:
            raise EvidenceError(
                "structured packet redaction did not preserve its JSON boundary")
        identified = EvidencePacket(**{
            **base.__dict__, "model_data": model_data,
            "packet_redactions": packet_redactions,
        })
        packet_digest = digest_value(
            identified.payload(include_packet_id=False))
        packet_id = digest_value({
            "analysis": evidence.analysis_id,
            "candidate": evidence.candidate_id,
            "expansion": expansion_round,
            "packet": packet_digest,
        })
        packet = EvidencePacket(**{
            **identified.__dict__, "packet_id": packet_id,
        })
        packet.verify()
        return packet


@dataclass(frozen=True)
class AttemptReceipt:
    """Durable, reconstructable result bytes for one planned model call."""

    schema: str
    call_id: str
    candidate_id: str
    packet_id: str
    route_digest: str
    ledger_status: str
    provider_response_digest: str
    response_digest: str
    structured_result: Optional[Mapping[str, Any]]
    reason: str
    tokens_in: int
    cached_input_tokens: int
    tokens_out: int
    reasoning_tokens: int
    cost_usd: float
    latency_sec: float
    deterministic_validation: str

    def payload(self) -> Dict[str, Any]:
        value = asdict(self)
        value["structured_result"] = (
            dict(self.structured_result) if self.structured_result is not None
            else None)
        return value

    def verify(self) -> None:
        if self.schema != ATTEMPT_RECEIPT_SCHEMA:
            raise EvidenceError("unknown model-attempt receipt schema")
        if not all((self.call_id, self.candidate_id, self.packet_id,
                    self.route_digest, self.ledger_status)):
            raise EvidenceError("model-attempt receipt has incomplete identity")
        if self.ledger_status not in ATTEMPT_RECEIPT_STATUSES:
            raise EvidenceError("unknown/non-terminal model-attempt receipt status")
        if min(self.tokens_in, self.cached_input_tokens, self.tokens_out,
               self.reasoning_tokens) < 0:
            raise EvidenceError("model-attempt token usage cannot be negative")
        if self.cached_input_tokens > self.tokens_in:
            raise EvidenceError("cached input tokens cannot exceed input tokens")
        if (not math.isfinite(self.cost_usd) or
                not math.isfinite(self.latency_sec) or
                min(self.cost_usd, self.latency_sec) < 0):
            raise EvidenceError(
                "model-attempt cost and latency must be finite and non-negative")
        if self.ledger_status == "accepted":
            if self.structured_result is None or not self.response_digest:
                raise EvidenceError("accepted receipt requires reconstructable result bytes")
        if self.structured_result is not None and self.response_digest:
            if digest_value(dict(self.structured_result)) != self.response_digest:
                raise EvidenceError("model-attempt receipt response digest mismatch")


class EvidenceArchive:
    """Append-only, atomic sidecar for packets and attempt receipts."""

    def __init__(self, root: str):
        self.root = os.path.abspath(root)
        self.packet_root = os.path.join(self.root, "packets")
        self.receipt_root = os.path.join(self.root, "model-attempts")
        os.makedirs(self.packet_root, exist_ok=True)
        os.makedirs(self.receipt_root, exist_ok=True)

    @staticmethod
    def _name(identifier: str) -> str:
        return hashlib.sha256(identifier.encode("utf-8")).hexdigest() + ".json"

    @staticmethod
    def _load(path: str) -> Optional[Dict[str, Any]]:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                value = json.load(fh)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            raise EvidenceError("cannot read evidence archive entry %s: %s" %
                                (path, exc)) from exc
        if not isinstance(value, dict):
            raise EvidenceError("evidence archive entry is not an object: %s" % path)
        return value

    @staticmethod
    def _put_once(path: str, payload: Mapping[str, Any]) -> None:
        encoded = (canonical_json(dict(payload)) + "\n").encode("utf-8")
        existing = EvidenceArchive._load(path)
        if existing is not None:
            if canonical_json(existing) != canonical_json(dict(payload)):
                raise EvidenceError("append-only evidence entry cannot be rewritten")
            return
        parent = os.path.dirname(path)
        fd, temporary = tempfile.mkstemp(prefix=".staging-", dir=parent)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(encoded)
                fh.flush()
                os.fsync(fh.fileno())
            # Hard-link publication is atomic and refuses to overwrite an
            # entry another worker created between our read and publication.
            try:
                os.link(temporary, path)
            except FileExistsError:
                concurrent = EvidenceArchive._load(path)
                if (concurrent is None or
                        canonical_json(concurrent) != canonical_json(dict(payload))):
                    raise EvidenceError("concurrent evidence identity collision")
            os.unlink(temporary)
            temporary = ""
            try:
                directory_fd = os.open(parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError as exc:
                # Durability cannot be claimed if the platform cannot sync the
                # containing directory; make that limitation observable.
                raise EvidenceError("evidence directory fsync failed: %s" % exc) from exc
        finally:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)

    def put_packet(self, packet: EvidencePacket) -> str:
        packet.verify()
        path = os.path.join(self.packet_root, self._name(packet.packet_id))
        self._put_once(path, packet.payload())
        return path

    def get_packet_payload(self, packet_id: str) -> Optional[Dict[str, Any]]:
        value = self._load(os.path.join(self.packet_root, self._name(packet_id)))
        if value is None:
            return None
        if value.get("schema") != EVIDENCE_PACKET_SCHEMA:
            raise EvidenceError("unknown archived evidence packet schema")
        if value.get("packet_id") != packet_id:
            raise EvidenceError("evidence packet archive identity collision")
        committed = dict(value)
        committed.pop("packet_id", None)
        expected = digest_value({
            "analysis": committed.get("analysis_id"),
            "candidate": committed.get("candidate_id"),
            "expansion": committed.get("expansion_round"),
            "packet": digest_value(committed),
        })
        if expected != packet_id:
            raise EvidenceError("archived evidence packet digest mismatch")
        return value

    def put_receipt(self, receipt: AttemptReceipt) -> str:
        receipt.verify()
        path = os.path.join(self.receipt_root, self._name(receipt.call_id))
        self._put_once(path, receipt.payload())
        return path

    def get_receipt(self, call_id: str) -> Optional[AttemptReceipt]:
        value = self._load(os.path.join(self.receipt_root, self._name(call_id)))
        if value is None:
            return None
        receipt = AttemptReceipt(**value)
        receipt.verify()
        if receipt.call_id != call_id:
            raise EvidenceError("model-attempt archive identity collision")
        return receipt

    def reusable_receipt(self, *, candidate_id: str, packet_id: str,
                         route_digest: str,
                         exclude_call_ids: Sequence[str] = ()) -> Optional[AttemptReceipt]:
        """Find an unconsumed accepted delivery after a post-call worker crash.

        The number of receipts for one bounded candidate is itself bounded by
        routing and expansion limits, so this recovery scan cannot grow with the
        repository size. ``exclude_call_ids`` are receipts already consumed by
        an applied candidate transition; explicit requeue must never turn those
        historical results into an implicit result cache.
        """
        matches: List[AttemptReceipt] = []
        excluded = set(exclude_call_ids)
        try:
            names = sorted(os.listdir(self.receipt_root))
        except OSError as exc:
            raise EvidenceError("cannot enumerate model-attempt archive: %s" % exc) from exc
        for name in names:
            if not name.endswith(".json"):
                continue
            value = self._load(os.path.join(self.receipt_root, name))
            if value is None:
                continue
            receipt = AttemptReceipt(**value)
            receipt.verify()
            if (receipt.candidate_id == candidate_id and
                    receipt.packet_id == packet_id and
                    receipt.route_digest == route_digest and
                    receipt.call_id not in excluded and
                    receipt.ledger_status == "accepted"):
                matches.append(receipt)
        if len(matches) > 1:
            digests = {receipt.response_digest for receipt in matches}
            if len(digests) != 1:
                raise EvidenceError(
                    "multiple accepted model deliveries disagree for one route and packet")
        return matches[0] if matches else None
