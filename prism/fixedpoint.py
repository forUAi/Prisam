"""Live fixed-point orchestration over the canonical Coverage Ledger.

The :class:`~prism.ledger.Ledger` remains the authority for state transitions
and completeness.  This module only coordinates work around those invariants:

* universe generations are declared through the ledger's atomic supersession
  operation;
* callbacks may add evidence, candidates, runtime attempts, or security-memory
  facts, but their return value is never treated as a completion claim;
* a learned invalidating fact or a newly expanded universe/candidate set forces
  a fresh generation;
* convergence is attempted only with a content-addressed, ledger-derived empty
  frontier witness; and
* execution bounds and callback failures become durable ``BOUND_EXHAUSTED``
  states.  A later invocation resumes by atomically superseding that generation
  while retaining every historical obligation.

The runner is deliberately synchronous and provider-independent.  A frontier
callback can drive deterministic resolvers, model workers, or Crucible, but all
of those workers must first persist their own attempts and transitions in the
ledger.  Returning ``True`` or the string ``"finished"`` has no effect.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from .identity import canonical_json, digest_value
from .ledger import (
    CandidateGenerationState,
    FIXED_POINT_WITNESS_SCHEMA,
    FixedPointState,
    InvalidTransition,
    Ledger,
    LedgerError,
    UniverseState,
)
from .registry import CLASS_SPECS


GENERATION_DEFINITION_SCHEMA = "prism-fixed-point-universe/1"


class RunDisposition(str, Enum):
    """Result of one bounded invocation of the fixed-point runner."""

    CONVERGED = "CONVERGED"
    BOUND_EXHAUSTED = "BOUND_EXHAUSTED"


@dataclass(frozen=True)
class FixedPointPolicy:
    """Local execution bounds; they never erase or complete obligations."""

    max_rounds: int = 32
    max_new_generations: int = 8
    stop_on_stall: bool = True
    # Interactive/resume workers normally advance a durable bound.  A
    # repository compiler replay uses False so an unchanged bounded frontier
    # is idempotent; any root change still makes the bound stale and resumes.
    resume_bounds: bool = True

    def __post_init__(self) -> None:
        if self.max_rounds <= 0:
            raise ValueError("max_rounds must be positive")
        if self.max_new_generations <= 0:
            raise ValueError("max_new_generations must be positive")


@dataclass(frozen=True)
class SecurityMemoryFact:
    fact_id: str
    scope_key: str
    predicate: str
    value: Any
    evidence_digest: str
    producer: str


@dataclass(frozen=True)
class SecurityMemorySnapshot:
    facts: Tuple[SecurityMemoryFact, ...]
    root: str

    @property
    def fact_ids(self) -> Tuple[str, ...]:
        return tuple(fact.fact_id for fact in self.facts)


@dataclass(frozen=True)
class GenerationPlan:
    """Caller-owned portion of a universe generation definition."""

    definition: Any
    applicable: bool = True
    applicability_evidence: str = ""


@dataclass(frozen=True)
class GenerationPlanningContext:
    analysis_id: str
    class_id: int
    generation: int
    predecessor_universe_id: str
    cause: str
    security_memory: SecurityMemorySnapshot


@dataclass(frozen=True)
class GenerationContext:
    analysis_id: str
    class_id: int
    generation: int
    universe_id: str
    predecessor_universe_id: str
    cause: str
    security_memory: SecurityMemorySnapshot
    historical_candidate_ids: Tuple[str, ...]
    historical_unresolved_candidate_ids: Tuple[str, ...]


@dataclass(frozen=True)
class FrontierContext:
    analysis_id: str
    class_id: int
    universe_id: str
    generation: int
    round_number: int
    security_memory: SecurityMemorySnapshot
    candidate_ids: Tuple[str, ...]
    unresolved_candidate_ids: Tuple[str, ...]
    completeness: Mapping[str, Any]


@dataclass(frozen=True)
class FixedPointRunResult:
    analysis_id: str
    class_id: int
    disposition: RunDisposition
    universe_id: str
    generation: int
    rounds: int
    new_generations: int
    unresolved_candidate_ids: Tuple[str, ...]
    reason: str
    witness_digest: str

    @property
    def converged(self) -> bool:
        return self.disposition == RunDisposition.CONVERGED

    @property
    def resumable(self) -> bool:
        return self.disposition == RunDisposition.BOUND_EXHAUSTED


GenerationPlanner = Callable[[GenerationPlanningContext], GenerationPlan]
GenerationPreparer = Callable[[Ledger, GenerationContext], None]
FrontierAdvancer = Callable[[Ledger, FrontierContext], Any]


_ENUMERATION_TERMINAL = frozenset({
    UniverseState.EXHAUSTED.value,
    UniverseState.BOUNDED_EXHAUSTED.value,
    UniverseState.HEURISTIC_STOPPED.value,
})
_GENERATION_TERMINAL = frozenset({
    CandidateGenerationState.EXHAUSTED.value,
    CandidateGenerationState.BOUNDED_EXHAUSTED.value,
    CandidateGenerationState.HEURISTIC_STOPPED.value,
})
_CONVERGENCE_PREREQUISITES = ("universe", "candidate", "resolution", "runtime")


def unwrap_generation_definition(
        definition: Any, *, analysis_id: str = "",
        class_id: Optional[int] = None) -> Any:
    """Return the caller-owned class definition from an engine generation.

    Consumers such as the compiler must recognize an engine-owned envelope on
    resume without duplicating its schema keys.  Non-engine definitions are
    returned unchanged for generation-0/backward-compatible rows.
    """
    value = json.loads(definition) if isinstance(definition, str) else definition
    if not (isinstance(value, Mapping) and
            value.get("schema") == GENERATION_DEFINITION_SCHEMA):
        return value
    if "class_definition" not in value:
        raise LedgerError("fixed-point generation lacks class_definition")
    if analysis_id and value.get("analysis_id") != analysis_id:
        raise LedgerError("fixed-point generation belongs to another analysis")
    if class_id is not None and value.get("class_id") != class_id:
        raise LedgerError("fixed-point generation belongs to another class")
    return value["class_definition"]


class FixedPointEngine:
    """Drive one vulnerability class until convergence or a durable bound.

    ``prepare_generation`` must idempotently enumerate the supplied universe,
    materialize/disposition every member, and finish universe and candidate
    generation through :class:`Ledger`.  It may safely be called again after a
    process crash while a generation is still open.

    ``advance_frontier`` gets every outstanding class candidate, including
    candidates from superseded generations.  Its return value is intentionally
    ignored.  Only changes committed to the ledger count as progress.
    """

    def __init__(
            self, ledger: Ledger, analysis_id: str, class_id: int, *,
            prepare_generation: GenerationPreparer,
            advance_frontier: Optional[FrontierAdvancer] = None,
            plan_generation: Optional[GenerationPlanner] = None,
            policy: Optional[FixedPointPolicy] = None,
            actor_id: str = "prism.fixedpoint") -> None:
        if class_id not in CLASS_SPECS:
            raise LedgerError("unknown class id %r" % class_id)
        if not analysis_id:
            raise LedgerError("fixed-point execution requires an analysis id")
        with ledger._lock:
            if not ledger._one(
                    "SELECT 1 FROM analyses WHERE analysis_id=?", (analysis_id,)):
                raise LedgerError("unknown analysis %s" % analysis_id)
        if not callable(prepare_generation):
            raise TypeError("prepare_generation must be callable")
        if advance_frontier is not None and not callable(advance_frontier):
            raise TypeError("advance_frontier must be callable")
        if plan_generation is not None and not callable(plan_generation):
            raise TypeError("plan_generation must be callable")
        self.ledger = ledger
        self.analysis_id = analysis_id
        self.class_id = class_id
        self.prepare_generation = prepare_generation
        self.advance_frontier = advance_frontier
        self.plan_generation = plan_generation or self._default_plan
        self.policy = policy or FixedPointPolicy()
        if not actor_id:
            raise ValueError("actor_id must be non-empty")
        self.actor_id = actor_id

    # Ledger reads are kept here so orchestration never becomes a second state
    # store.  Mutations always use public Ledger transition methods.
    def _memory(self) -> SecurityMemorySnapshot:
        with self.ledger._lock:
            rows = self.ledger._db.execute(
                "SELECT fact_id,scope_key,predicate,value_json,evidence_digest,"
                "producer FROM memory_facts WHERE analysis_id=? "
                "AND invalidates_universes=1 ORDER BY fact_id",
                (self.analysis_id,)).fetchall()
        facts = tuple(SecurityMemoryFact(
            fact_id=row["fact_id"], scope_key=row["scope_key"],
            predicate=row["predicate"], value=json.loads(row["value_json"]),
            evidence_digest=row["evidence_digest"], producer=row["producer"])
            for row in rows)
        payload = [{
            "fact_id": fact.fact_id,
            "scope_key": fact.scope_key,
            "predicate": fact.predicate,
            "value": fact.value,
            "evidence_digest": fact.evidence_digest,
            "producer": fact.producer,
        } for fact in facts]
        return SecurityMemorySnapshot(facts=facts, root=digest_value(payload))

    def _class_candidates(self) -> Tuple[Dict[str, Any], ...]:
        with self.ledger._lock:
            rows = self.ledger._db.execute(
                "SELECT * FROM candidates WHERE analysis_id=? AND class_id=? "
                "ORDER BY candidate_id", (self.analysis_id, self.class_id)).fetchall()
            return tuple(dict(row) for row in rows)

    def _members(self) -> Tuple[Dict[str, Any], ...]:
        with self.ledger._lock:
            rows = self.ledger._db.execute(
                "SELECT m.* FROM universe_members m JOIN universes u "
                "ON u.universe_id=m.universe_id WHERE u.analysis_id=? "
                "AND u.class_id=? ORDER BY m.member_id",
                (self.analysis_id, self.class_id)).fetchall()
            return tuple(dict(row) for row in rows)

    def _runtime_rows(self) -> Tuple[Dict[str, Any], ...]:
        with self.ledger._lock:
            rows = self.ledger._db.execute(
                "SELECT r.* FROM runtime_experiments r JOIN candidates c "
                "ON c.candidate_id=r.candidate_id WHERE r.analysis_id=? "
                "AND c.class_id=? ORDER BY r.experiment_id",
                (self.analysis_id, self.class_id)).fetchall()
            return tuple(dict(row) for row in rows)

    def _model_rows(self) -> Tuple[Dict[str, Any], ...]:
        with self.ledger._lock:
            rows = self.ledger._db.execute(
                "SELECT * FROM model_calls WHERE analysis_id=? AND class_id=? "
                "ORDER BY call_id", (self.analysis_id, self.class_id)).fetchall()
            return tuple(dict(row) for row in rows)

    @staticmethod
    def _without_times(row: Mapping[str, Any]) -> Dict[str, Any]:
        return {key: value for key, value in row.items()
                if key not in {"created_at", "updated_at"}}

    def _frontier_snapshot(self) -> Dict[str, Any]:
        return self._frontier_from_ledger(
            self.ledger.fixed_point_frontier_snapshot(
                self.analysis_id, self.class_id))

    @staticmethod
    def _frontier_from_ledger(snapshot: Mapping[str, Any]) -> Dict[str, Any]:
        facts = tuple(SecurityMemoryFact(
            fact_id=row["fact_id"], scope_key=row["scope_key"],
            predicate=row["predicate"], value=row["value"],
            evidence_digest=row["evidence_digest"], producer=row["producer"])
            for row in snapshot["security_memory"])
        out = dict(snapshot)
        out["security_memory"] = SecurityMemorySnapshot(
            facts=facts, root=snapshot["security_memory_root"])
        out["member_ids"] = tuple(snapshot["member_ids"])
        out["candidate_ids"] = tuple(snapshot["candidate_ids"])
        out["unresolved_candidate_ids"] = tuple(
            snapshot["unresolved_candidate_ids"])
        return out

    def _later_invalidating_facts(self, universe: Mapping[str, Any]) \
            -> Tuple[str, ...]:
        # This is intentionally the same global/conservative predicate used by
        # Ledger.mark_fixed_point.  The v3 schema has no class-impact relation,
        # so orchestration must not invent one and hide a relevant fact.
        with self.ledger._lock:
            rows = self.ledger._db.execute(
                "SELECT fact_id FROM memory_facts WHERE analysis_id=? "
                "AND invalidates_universes=1 AND created_at>? ORDER BY fact_id",
                (self.analysis_id, universe["created_at"])).fetchall()
        return tuple(row["fact_id"] for row in rows)

    def _default_plan(self, context: GenerationPlanningContext) -> GenerationPlan:
        spec = CLASS_SPECS[self.class_id]
        return GenerationPlan(definition={
            "analysis_universe": spec.analysis_universe,
            "candidate_generation": spec.candidate_generation,
            "primitives": list(spec.primitives),
        }, applicable=True,
            applicability_evidence="conservative default: class retained")

    def _declare_generation(self, *, predecessor: Optional[Mapping[str, Any]],
                            cause: str) -> Dict[str, Any]:
        generation = int(predecessor["generation"]) + 1 if predecessor else 0
        memory = self._memory()
        planning = GenerationPlanningContext(
            analysis_id=self.analysis_id, class_id=self.class_id,
            generation=generation,
            predecessor_universe_id=(predecessor["universe_id"]
                                     if predecessor else ""),
            cause=cause, security_memory=memory)
        try:
            plan = self.plan_generation(planning)
            if not isinstance(plan, GenerationPlan):
                raise TypeError("generation planner must return GenerationPlan")
            planning_error = ""
        except Exception as exc:  # prism: observable-via planner error is persisted in the generation bound witness
            # Declare a conservative generation before stopping so even a
            # planner failure is durable.  Exception text is not persisted;
            # its type and digest are enough to correlate external logs.
            planning_error = "%s:%s" % (
                type(exc).__name__, digest_value(str(exc)))
            plan = self._default_plan(planning)
        definition = {
            "schema": GENERATION_DEFINITION_SCHEMA,
            "analysis_id": self.analysis_id,
            "class_id": self.class_id,
            "generation": generation,
            "predecessor_universe_id": planning.predecessor_universe_id,
            "cause": cause,
            "security_memory_root": memory.root,
            "class_definition": plan.definition,
        }
        universe_id = self.ledger.declare_universe(
            self.analysis_id, self.class_id, generation, definition,
            applicable=bool(plan.applicable),
            applicability_evidence=(plan.applicability_evidence or
                                    "fixed-point generation plan"),
            supersedes=planning.predecessor_universe_id,
            supersession_reason=(cause if predecessor else ""))
        universe = self.ledger.current_universe(self.analysis_id, self.class_id)
        if not universe or universe["universe_id"] != universe_id:
            raise LedgerError("declared universe did not become the current generation")
        if planning_error:
            self._mark_bound(
                universe, reason="generation_planner_error",
                detail={"error": planning_error})
            # _mark_bound is authoritative and returns no row.  Refresh so the
            # caller cannot continue preparing a generation whose planner has
            # already durably stopped it.
            universe = self.ledger.current_universe(
                self.analysis_id, self.class_id)
            if not universe or universe["universe_id"] != universe_id:
                raise LedgerError(
                    "planner-failed universe ceased to be current")
        return universe

    def _generation_context(self, universe: Mapping[str, Any], cause: str) \
            -> GenerationContext:
        candidates = self._class_candidates()
        unresolved = {
            row["candidate_id"] for row in
            self.ledger.unresolved_obligations(self.analysis_id)
            if row["class_id"] == self.class_id
        }
        historical = tuple(sorted(
            row["candidate_id"] for row in candidates
            if row["universe_id"] != universe["universe_id"]))
        try:
            definition = json.loads(universe["definition_json"])
            predecessor = definition.get("predecessor_universe_id", "")
        except (TypeError, ValueError, AttributeError):
            predecessor = ""
        return GenerationContext(
            analysis_id=self.analysis_id, class_id=self.class_id,
            generation=int(universe["generation"]),
            universe_id=universe["universe_id"],
            predecessor_universe_id=predecessor,
            cause=cause, security_memory=self._memory(),
            historical_candidate_ids=historical,
            historical_unresolved_candidate_ids=tuple(
                candidate_id for candidate_id in historical
                if candidate_id in unresolved))

    def _canonical_convergence_is_current(
            self, universe: Mapping[str, Any], snapshot: Mapping[str, Any]) -> bool:
        completeness = self.ledger.class_completeness(
            self.analysis_id, self.class_id)
        return bool(completeness["fixed_point"]["complete"] and
                    not snapshot["unresolved_candidate_ids"])

    def _canonical_bound_is_current(
            self, universe: Mapping[str, Any], snapshot: Mapping[str, Any]) -> bool:
        row = self.ledger._one(
            "SELECT * FROM universes WHERE universe_id=?",
            (universe["universe_id"],))
        if not row:
            return False
        valid, _reason = self.ledger._fixed_point_witness_is_current(
            row, prerequisites=None)
        return valid

    def _mark_bound(self, universe: Mapping[str, Any], *, reason: str,
                    detail: Optional[Mapping[str, Any]] = None,
                    round_number: int = 0, round_id: str = "") -> str:
        current = self.ledger.current_universe(self.analysis_id, self.class_id)
        if (current and current["universe_id"] == universe["universe_id"] and
                current["fixed_point_state"] == FixedPointState.OPEN.value):
            if round_id:
                row = self.ledger._one(
                    "SELECT universe_id,state FROM fixed_point_rounds WHERE "
                    "round_id=?", (round_id,))
                if (not row or row["universe_id"] != universe["universe_id"] or
                        row["state"] != "OPEN"):
                    round_id = ""
            if not round_id:
                begun = self.ledger.begin_fixed_point_round(
                    universe["universe_id"], round_number=round_number,
                    actor_kind="deterministic", actor_id=self.actor_id)
                round_id = begun["round_id"]
            return self.ledger.mark_fixed_point(
                universe["universe_id"], FixedPointState.BOUND_EXHAUSTED,
                round_id=round_id, actor_kind="deterministic",
                actor_id=self.actor_id, reason=reason, detail=detail)
        return str(universe.get("fixed_point_witness", ""))

    def _result(self, *, disposition: RunDisposition,
                universe: Mapping[str, Any], rounds: int,
                new_generations: int, reason: str, witness: str) \
            -> FixedPointRunResult:
        snapshot = self._frontier_snapshot()
        return FixedPointRunResult(
            analysis_id=self.analysis_id, class_id=self.class_id,
            disposition=disposition,
            universe_id=universe["universe_id"],
            generation=int(universe["generation"]), rounds=rounds,
            new_generations=new_generations,
            unresolved_candidate_ids=snapshot["unresolved_candidate_ids"],
            reason=reason, witness_digest=digest_value(witness))

    def _bound_result(self, universe: Mapping[str, Any], *, rounds: int,
                      new_generations: int, reason: str,
                      detail: Optional[Mapping[str, Any]] = None,
                      round_id: str = "") \
            -> FixedPointRunResult:
        witness = self._mark_bound(
            universe, reason=reason, detail=detail, round_number=rounds,
            round_id=round_id)
        return self._result(
            disposition=RunDisposition.BOUND_EXHAUSTED,
            universe=universe, rounds=rounds,
            new_generations=new_generations, reason=reason, witness=witness)

    def run(self) -> FixedPointRunResult:
        rounds = 0
        new_generations = 0
        cause = "initial_generation"
        active_round_id = ""

        while rounds < self.policy.max_rounds:
            universe = self.ledger.current_universe(
                self.analysis_id, self.class_id)
            replacement_reason = ""
            if universe is None:
                replacement_reason = "initial_generation"
            else:
                snapshot = self._frontier_snapshot()
                later_facts = self._later_invalidating_facts(universe)
                completeness = self.ledger.class_completeness(
                    self.analysis_id, self.class_id)
                prerequisite_gap = any(
                    not completeness[key]["complete"]
                    for key in _CONVERGENCE_PREREQUISITES)
                if universe["state"] == UniverseState.FAILED.value:
                    replacement_reason = "failed_universe_generation"
                elif (universe["candidate_generation_state"] ==
                      CandidateGenerationState.FAILED.value):
                    replacement_reason = "failed_candidate_generation"
                elif (universe["fixed_point_state"] ==
                      FixedPointState.BOUND_EXHAUSTED.value):
                    if (not self.policy.resume_bounds and
                            self._canonical_bound_is_current(
                                universe, snapshot)):
                        return self._result(
                            disposition=RunDisposition.BOUND_EXHAUSTED,
                            universe=universe, rounds=rounds,
                            new_generations=new_generations,
                            reason="already_bound",
                            witness=universe["fixed_point_witness"])
                    replacement_reason = "resume_bound_exhausted"
                elif (universe["fixed_point_state"] ==
                      FixedPointState.INVALIDATED.value):
                    replacement_reason = "resume_%s" % (
                        universe["fixed_point_state"].lower())
                elif later_facts:
                    replacement_reason = "security_memory_invalidated:%s" % (
                        digest_value(later_facts))
                elif universe["fixed_point_state"] == FixedPointState.CONVERGED.value:
                    if (not prerequisite_gap and
                            self._canonical_convergence_is_current(
                                universe, snapshot)):
                        return self._result(
                            disposition=RunDisposition.CONVERGED,
                            universe=universe, rounds=rounds,
                            new_generations=new_generations,
                            reason="already_converged",
                            witness=universe["fixed_point_witness"])
                    replacement_reason = "convergence_witness_stale"

            if replacement_reason:
                if new_generations >= self.policy.max_new_generations:
                    if universe is None:
                        raise LedgerError(
                            "generation budget exhausted before an initial "
                            "durable universe could be declared")
                    return self._bound_result(
                        universe, rounds=rounds,
                        new_generations=new_generations,
                        reason="generation_bound_exhausted",
                        detail={"pending_reason": replacement_reason})
                predecessor = universe
                universe = self._declare_generation(
                    predecessor=predecessor, cause=replacement_reason)
                new_generations += 1
                cause = replacement_reason
                if (universe["fixed_point_state"] ==
                        FixedPointState.BOUND_EXHAUSTED.value):
                    return self._result(
                        disposition=RunDisposition.BOUND_EXHAUSTED,
                        universe=universe, rounds=rounds,
                        new_generations=new_generations,
                        reason="generation_planner_error",
                        witness=universe["fixed_point_witness"])

            if (universe["state"] not in _ENUMERATION_TERMINAL or
                    universe["candidate_generation_state"] not in
                    _GENERATION_TERMINAL):
                try:
                    self.prepare_generation(
                        self.ledger, self._generation_context(universe, cause))
                except Exception as exc:
                    return self._bound_result(
                        universe, rounds=rounds,
                        new_generations=new_generations,
                        reason="generation_preparation_error",
                        detail={
                            "error_type": type(exc).__name__,
                            "error_digest": digest_value(str(exc)),
                        })
                refreshed = self.ledger.current_universe(
                    self.analysis_id, self.class_id)
                if not refreshed or refreshed["universe_id"] != universe["universe_id"]:
                    cause = "generation_changed_during_preparation"
                    continue
                universe = refreshed
                if (universe["state"] not in _ENUMERATION_TERMINAL or
                        universe["candidate_generation_state"] not in
                        _GENERATION_TERMINAL):
                    return self._bound_result(
                        universe, rounds=rounds,
                        new_generations=new_generations,
                        reason="generation_preparation_incomplete")

            begun = self.ledger.begin_fixed_point_round(
                universe["universe_id"], round_number=rounds + 1,
                actor_kind="deterministic", actor_id=self.actor_id)
            active_round_id = begun["round_id"]
            before = self._frontier_from_ledger(begun["before"])
            completeness = self.ledger.class_completeness(
                self.analysis_id, self.class_id)
            frontier = FrontierContext(
                analysis_id=self.analysis_id, class_id=self.class_id,
                universe_id=universe["universe_id"],
                generation=int(universe["generation"]),
                round_number=rounds + 1,
                security_memory=before["security_memory"],
                candidate_ids=before["candidate_ids"],
                unresolved_candidate_ids=before["unresolved_candidate_ids"],
                completeness=completeness)
            rounds += 1
            if self.advance_frontier is not None:
                try:
                    # Completion is derived below.  Do not inspect this return
                    # value: in particular, an LLM saying "finished" is inert.
                    self.advance_frontier(self.ledger, frontier)
                except Exception as exc:
                    return self._bound_result(
                        universe, rounds=rounds,
                        new_generations=new_generations,
                        reason="frontier_execution_error",
                        round_id=active_round_id,
                        detail={
                            "error_type": type(exc).__name__,
                            "error_digest": digest_value(str(exc)),
                        })

            current = self.ledger.current_universe(
                self.analysis_id, self.class_id)
            if not current or current["universe_id"] != universe["universe_id"]:
                cause = "generation_changed_during_frontier"
                continue
            universe = current
            after = self._frontier_snapshot()

            structural_changes = []
            if before["security_memory_root"] != after["security_memory_root"]:
                structural_changes.append("security_memory")
            if before["member_set_root"] != after["member_set_root"]:
                structural_changes.append("universe_members")
            if before["candidate_set_root"] != after["candidate_set_root"]:
                structural_changes.append("candidates")
            if structural_changes:
                cause = "frontier_expanded:%s" % ",".join(structural_changes)
                # The next loop atomically supersedes because either a memory
                # fact is later than this generation or the current terminal
                # universe/candidate witness no longer covers its expanded set.
                if "security_memory" not in structural_changes:
                    # Member/candidate expansion need not create a memory fact,
                    # so explicitly replace on the next iteration.
                    if new_generations >= self.policy.max_new_generations:
                        return self._bound_result(
                            universe, rounds=rounds,
                            new_generations=new_generations,
                            reason="generation_bound_exhausted",
                            detail={"pending_reason": cause})
                    universe = self._declare_generation(
                        predecessor=universe, cause=cause)
                    new_generations += 1
                    if (universe["fixed_point_state"] ==
                            FixedPointState.BOUND_EXHAUSTED.value):
                        return self._result(
                            disposition=RunDisposition.BOUND_EXHAUSTED,
                            universe=universe, rounds=rounds,
                            new_generations=new_generations,
                            reason="generation_planner_error",
                            witness=universe["fixed_point_witness"])
                continue

            completeness = self.ledger.class_completeness(
                self.analysis_id, self.class_id)
            prerequisites_complete = all(
                completeness[key]["complete"]
                for key in _CONVERGENCE_PREREQUISITES)
            if not after["unresolved_candidate_ids"] and prerequisites_complete:
                try:
                    witness = self.ledger.mark_fixed_point(
                        universe["universe_id"], FixedPointState.CONVERGED,
                        round_id=active_round_id,
                        actor_kind="deterministic", actor_id=self.actor_id,
                        reason="deterministic_frontier_empty")
                except InvalidTransition:
                    # A concurrent fact/obligation can race the witness.  It is
                    # still in the ledger; retry from the newly visible state.
                    continue
                committed = self.ledger.current_universe(
                    self.analysis_id, self.class_id)
                committed_snapshot = self._frontier_snapshot()
                if (not committed or
                        committed["universe_id"] != universe["universe_id"] or
                        not self._canonical_convergence_is_current(
                            committed, committed_snapshot)):
                    # Ledger.mark_fixed_point revalidates unresolved work and
                    # later facts transactionally.  This post-commit check also
                    # closes the narrower race where a fully resolved candidate
                    # is appended between our snapshot and that transaction.
                    # Supersede immediately so a stale convergence state is
                    # never the current generation, even if the local budget is
                    # now exhausted.
                    latest = committed or universe
                    replacement = self._declare_generation(
                        predecessor=latest,
                        cause="post_commit_frontier_change")
                    new_generations += 1
                    if new_generations >= self.policy.max_new_generations:
                        return self._bound_result(
                            replacement, rounds=rounds,
                            new_generations=new_generations,
                            reason="generation_bound_exhausted",
                            detail={
                                "pending_reason":
                                "post_commit_frontier_change"})
                    cause = "post_commit_frontier_change"
                    continue
                return self._result(
                    disposition=RunDisposition.CONVERGED,
                    universe=universe, rounds=rounds,
                    new_generations=new_generations,
                    reason="deterministic_frontier_empty", witness=witness)

            if (self.policy.stop_on_stall and
                    before["progress_root"] == after["progress_root"]):
                gaps = {
                    key: completeness[key]["reasons"]
                    for key in _CONVERGENCE_PREREQUISITES
                    if not completeness[key]["complete"]
                }
                return self._bound_result(
                    universe, rounds=rounds,
                    new_generations=new_generations,
                    reason="frontier_stalled",
                    round_id=active_round_id,
                    detail={"completeness_gaps": gaps})

        universe = self.ledger.current_universe(
            self.analysis_id, self.class_id)
        if universe is None:  # Defensive; policy guarantees an initial attempt.
            raise LedgerError("fixed-point runner ended without a durable universe")
        return self._bound_result(
            universe, rounds=rounds, new_generations=new_generations,
            reason="round_bound_exhausted", round_id=active_round_id)


__all__ = [
    "FIXED_POINT_WITNESS_SCHEMA",
    "GENERATION_DEFINITION_SCHEMA",
    "FixedPointEngine",
    "FixedPointPolicy",
    "FixedPointRunResult",
    "FrontierContext",
    "GenerationContext",
    "GenerationPlan",
    "GenerationPlanningContext",
    "RunDisposition",
    "SecurityMemoryFact",
    "SecurityMemorySnapshot",
    "unwrap_generation_definition",
]
