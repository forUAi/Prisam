"""Security relationships as first-class graph entities.

PRISM had a call graph with security facts hung off symbols. That is enough to
find a flow and not enough to justify one: "which guard protects which
operation" and "which writes belong to the same transaction" are relationships
between entities, and a fact attached to a symbol cannot express either.

The consequence was concrete. Blocking promotion could not consult guard scope,
because there was nothing connecting a guard to the operation it protects; and a
finding could not say what it depended on, because dependency was implicit in
whichever query happened to build it.

A relationship carries the evidence for its own existence:

    origin, destination, kind, evidence, scope, confidence basis,
    resolution state, effect, uncertainty, provenance

`resolution` is the field that matters most. A relationship PRISM inferred is
not the same as one it observed, and a conclusion resting on an inferred
relationship is not verified -- which is exactly what dependency-scoped
confidence needs to know.
"""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

RELATIONS_FORMAT = "prism-security-relations/1"

#: What one entity does to or for another.
RELATION_KINDS = (
    "calls",            # symbol -> symbol
    "introduces",       # boundary -> source
    "flows_to",         # source/value -> value/sink  (transfer)
    "transforms",       # transformation applied to a value
    "sanitizes",        # control -> flow, for specific sink contexts
    "guards",           # control -> operation, with subject and resource
    "reads_state",      # symbol -> state object
    "writes_state",     # symbol -> state object
    "in_transaction",   # operation -> transaction
    "audits",           # audit write -> state change
    "conditioned_on",   # relationship -> path condition
    "adjudicates",      # oracle verdict -> flow
)

#: How well PRISM knows the relationship exists. Anything but `observed` means a
#: conclusion resting on it is not verified.
RESOLUTIONS = (
    "observed",      # directly present in the source
    "resolved",      # derived with positive evidence (a bound call, a type)
    "inferred",      # derived from a summary or a convention
    "assumed",       # taken as true because the alternative could not be ruled out
    "ambiguous",     # several possibilities, none preferred
    "unresolved",    # known to exist, target unknown
)

#: Resolutions strong enough for a conclusion to be called verified.
VERIFIED_RESOLUTIONS = {"observed", "resolved"}

#: Why PRISM believes it. Recorded so a reader can weigh the claim without
#: re-deriving it.
CONFIDENCE_BASES = (
    "syntactic",         # read directly off the AST
    "type_directed",     # a declared or inferred type decided it
    "dataflow",          # intra-procedural dataflow
    "summary",           # a method summary
    "convention",        # naming or framework convention
    "config",            # a configuration file
    "absence",           # the evidence is that something is NOT there
    "heuristic",         # none of the above
)


@dataclass
class Relation:
    kind: str
    src: str                       # entity id
    dst: str                       # entity id
    resolution: str = "inferred"
    confidence_basis: str = "heuristic"
    evidence: str = ""             # the source text or fact that shows it
    scope: str = ""                # method | class | route | statement | global
    effect: str = ""               # restrict | permit | disable | encode | none
    contexts: List[str] = field(default_factory=list)   # sink families affected
    uncertainty: str = ""          # why this might be wrong
    provenance: str = ""           # which pass/rule produced it
    loc_file: str = ""
    loc_line: int = 0

    @property
    def id(self) -> str:
        return hashlib.sha256(
            f"{self.kind}\x1f{self.src}\x1f{self.dst}\x1f{self.loc_file}"
            f"\x1f{self.loc_line}".encode()).hexdigest()[:16]

    @property
    def verified(self) -> bool:
        return self.resolution in VERIFIED_RESOLUTIONS

    def dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["id"] = self.id
        d["verified"] = self.verified
        return d


class RelationStore:
    """Typed relationships, indexed for the questions queries actually ask."""

    def __init__(self) -> None:
        self._rels: List[Relation] = []
        self._by_kind: Dict[str, List[int]] = defaultdict(list)
        self._by_src: Dict[str, List[int]] = defaultdict(list)
        self._by_dst: Dict[str, List[int]] = defaultdict(list)

    def add(self, rel: Relation) -> Relation:
        if rel.kind not in RELATION_KINDS:
            raise ValueError(f"unknown relation kind {rel.kind!r}")
        if rel.resolution not in RESOLUTIONS:
            raise ValueError(f"unknown resolution {rel.resolution!r}")
        if rel.confidence_basis not in CONFIDENCE_BASES:
            raise ValueError(f"unknown confidence basis {rel.confidence_basis!r}")
        i = len(self._rels)
        self._rels.append(rel)
        self._by_kind[rel.kind].append(i)
        self._by_src[rel.src].append(i)
        self._by_dst[rel.dst].append(i)
        return rel

    # ------------------------------------------------------------------ #
    def of_kind(self, *kinds: str) -> List[Relation]:
        out: List[Relation] = []
        for k in kinds:
            out.extend(self._rels[i] for i in self._by_kind.get(k, ()))
        return out

    def from_(self, src: str, *kinds: str) -> List[Relation]:
        rs = [self._rels[i] for i in self._by_src.get(src, ())]
        return [r for r in rs if not kinds or r.kind in kinds]

    def to(self, dst: str, *kinds: str) -> List[Relation]:
        rs = [self._rels[i] for i in self._by_dst.get(dst, ())]
        return [r for r in rs if not kinds or r.kind in kinds]

    def all(self) -> List[Relation]:
        return list(self._rels)

    def __len__(self) -> int:
        return len(self._rels)

    # ---- the questions the graph must be able to answer ---------------- #
    def guards_on(self, operation: str,
                  context: str = "") -> List[Relation]:
        """Controls protecting an operation, optionally in a sink context."""
        out = []
        for r in self.to(operation, "guards"):
            if context and r.contexts and context not in r.contexts:
                continue
            out.append(r)
        return out

    def sanitizers_for(self, flow_id: str, context: str = "") -> List[Relation]:
        out = []
        for r in self.to(flow_id, "sanitizes"):
            if context and r.contexts and context not in r.contexts:
                continue
            out.append(r)
        return out

    def boundary_of(self, source_id: str) -> Optional[Relation]:
        rs = self.to(source_id, "introduces")
        return rs[0] if rs else None

    def transaction_of(self, operation: str) -> Optional[Relation]:
        rs = self.from_(operation, "in_transaction")
        return rs[0] if rs else None

    def summary(self) -> Dict[str, Any]:
        by_kind: Dict[str, int] = defaultdict(int)
        by_res: Dict[str, int] = defaultdict(int)
        by_basis: Dict[str, int] = defaultdict(int)
        for r in self._rels:
            by_kind[r.kind] += 1
            by_res[r.resolution] += 1
            by_basis[r.confidence_basis] += 1
        return {
            "format": RELATIONS_FORMAT,
            "total": len(self._rels),
            "by_kind": dict(by_kind),
            "by_resolution": dict(by_res),
            "by_confidence_basis": dict(by_basis),
            "verified": sum(1 for r in self._rels if r.verified),
            "unverified": sum(1 for r in self._rels if not r.verified),
        }


# --------------------------------------------------------------------------- #
# Dependency-scoped evidence
# --------------------------------------------------------------------------- #
#: What a conclusion of each shape actually rests on. A local finding depends on
#: one observed fact; penalising it for path concepts it never used is as wrong
#: as promoting a taint finding that never verified its boundary.
DEPENDENCY_SETS = {
    "local_property": ("the observed construct itself",),
    "object_configuration": ("construction", "configuration calls", "hand-off"),
    "taint_path": ("boundary", "source", "transfers", "call bindings",
                   "transformations", "sanitizers", "guards", "sink",
                   "adjudication"),
    "absence": ("carrier presence", "peer evidence"),
}


@dataclass
class Dependency:
    """One thing a conclusion rests on, and how well it is known."""
    name: str
    resolution: str
    detail: str = ""
    relation_id: str = ""

    @property
    def verified(self) -> bool:
        return self.resolution in VERIFIED_RESOLUTIONS

    def dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["verified"] = self.verified
        return d


@dataclass
class EvidenceScope:
    """The complete dependency set of one conclusion."""
    shape: str
    dependencies: List[Dependency] = field(default_factory=list)

    @property
    def unverified(self) -> List[Dependency]:
        return [d for d in self.dependencies if not d.verified]

    @property
    def complete(self) -> bool:
        """Every dependency this conclusion actually uses is verified."""
        return not self.unverified

    def explain(self) -> str:
        if self.complete:
            return (f"{self.shape}: every dependency verified "
                    f"({', '.join(d.name for d in self.dependencies)})")
        return "; ".join(
            f"{d.name} is {d.resolution}" + (f" ({d.detail})" if d.detail else "")
            for d in self.unverified)

    def dict(self) -> Dict[str, Any]:
        return {
            "shape": self.shape,
            "complete": self.complete,
            "dependencies": [d.dict() for d in self.dependencies],
            "unverified": [d.name for d in self.unverified],
            "explanation": self.explain(),
        }
