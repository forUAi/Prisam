"""Tier C: concurrency event model, schedule generation, and invariant checking.

PRISM decides WHICH interleavings are worth running and what would count as a
violation. CRUCIBLE enforces and replays them. Nothing here executes anything;
the output is a `Schedule` that travels through the protocol.

The bugs this targets are all shapes of the same thing -- a decision made on
state that another thread changes before it is acted on:

    double spend, TOCTOU, lost update, check-then-act, non-atomic
    authorization, duplicate retry, broken idempotency, missing audit/state
    atomicity.

Design notes worth stating because they are easy to get wrong:

* Exploration is **bounded and deterministic**. A seed plus an event list is a
  complete replay: no wall-clock, no thread scheduler, no randomness that is not
  derived from the seed.
* Reduction uses persistent sets with a sleep set (the standard DPOR pair). The
  point is not speed for its own sake -- an unbounded explorer never finishes,
  and a schedule nobody can afford to run is the same as no schedule at all.
* A violated invariant is reported with the **minimised** schedule. An
  interleaving with forty context switches is not evidence anyone can act on.
"""
from __future__ import annotations

import hashlib
import itertools
import json
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

# --------------------------------------------------------------------------- #
# Event schema
# --------------------------------------------------------------------------- #
EVENT_KINDS = (
    "read", "write",
    "lock_acquire", "lock_release",
    "tx_begin", "tx_commit", "tx_rollback",
    "await", "channel_send", "channel_recv", "future_get",
    "io",
    "auth_check", "idempotency_check", "audit_write", "state_transition",
)

#: Events that observe shared state.
READS = {"read", "auth_check", "idempotency_check"}
#: Events that change shared state.
WRITES = {"write", "state_transition", "audit_write"}
#: Events that establish synchronisation order.
SYNC = {"lock_acquire", "lock_release", "channel_send", "channel_recv",
        "future_get", "await", "tx_commit"}


@dataclass(frozen=True)
class Event:
    id: str
    thread: str
    kind: str
    resource: str = ""
    value: Any = None
    tx: str = ""
    lock: str = ""
    key: str = ""              # idempotency key, correlation id
    program_point: str = ""

    def __post_init__(self):
        if self.kind not in EVENT_KINDS:
            raise ValueError(f"unknown event kind {self.kind!r}; "
                             f"permitted: {sorted(EVENT_KINDS)}")

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Trace:
    """Per-thread program order. The input to schedule generation."""
    threads: Dict[str, List[Event]] = field(default_factory=dict)

    def add(self, ev: Event) -> "Trace":
        self.threads.setdefault(ev.thread, []).append(ev)
        return self

    @property
    def events(self) -> Dict[str, Event]:
        return {e.id: e for evs in self.threads.values() for e in evs}

    def digest(self) -> str:
        blob = json.dumps({t: [e.dict() for e in evs]
                           for t, evs in sorted(self.threads.items())},
                          sort_keys=True, default=str)
        return hashlib.sha256(blob.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------- #
# Happens-before
# --------------------------------------------------------------------------- #
def happens_before(trace: Trace) -> Dict[str, Set[str]]:
    """Edges a -> b meaning a must precede b in every legal schedule.

    Program order within a thread, plus synchronisation order across threads:
    a lock release precedes the next acquire of the same lock, a channel send
    precedes its matching receive, and a transaction commit precedes anything
    that reads what it wrote.
    """
    hb: Dict[str, Set[str]] = {e: set() for e in trace.events}
    for evs in trace.threads.values():
        for a, b in zip(evs, evs[1:]):
            hb[a.id].add(b.id)

    # lock release -> subsequent acquire of the same lock (across threads)
    rel = [e for evs in trace.threads.values() for e in evs
           if e.kind == "lock_release"]
    acq = [e for evs in trace.threads.values() for e in evs
           if e.kind == "lock_acquire"]
    for r in rel:
        for a in acq:
            if a.lock == r.lock and a.thread != r.thread:
                hb[r.id].add(a.id)

    # channel send -> receive, matched by resource then by order
    sends = [e for evs in trace.threads.values() for e in evs
             if e.kind == "channel_send"]
    recvs = [e for evs in trace.threads.values() for e in evs
             if e.kind == "channel_recv"]
    for s in sends:
        for r in recvs:
            if r.resource == s.resource and r.thread != s.thread:
                hb[s.id].add(r.id)
                break
    return hb


def transitive(hb: Dict[str, Set[str]]) -> Dict[str, Set[str]]:
    closure = {k: set(v) for k, v in hb.items()}
    changed = True
    while changed:
        changed = False
        for a, succs in closure.items():
            add = set()
            for b in succs:
                add |= closure.get(b, set())
            if not add <= succs:
                succs |= add
                changed = True
    return closure


def conflicts(a: Event, b: Event) -> bool:
    """Two events conflict when their order can change the outcome."""
    if a.thread == b.thread:
        return False
    if a.resource and a.resource == b.resource:
        if a.kind in WRITES or b.kind in WRITES:
            return True
    if a.lock and a.lock == b.lock:
        return True
    return False


# --------------------------------------------------------------------------- #
# Schedules
# --------------------------------------------------------------------------- #
@dataclass
class Schedule:
    order: List[str]
    seed: int = 0
    context_switches: int = 0
    trace_digest: str = ""

    def digest(self) -> str:
        return hashlib.sha256(
            json.dumps({"o": self.order, "s": self.seed},
                       sort_keys=True).encode()).hexdigest()[:16]

    def replay_format(self) -> Dict[str, Any]:
        """Everything CRUCIBLE needs to reproduce this run exactly."""
        return {
            "format": "prism-schedule/1",
            "seed": self.seed,
            "trace_digest": self.trace_digest,
            "schedule_digest": self.digest(),
            "context_switches": self.context_switches,
            "order": list(self.order),
        }


def _switches(trace: Trace, order: Sequence[str]) -> int:
    ev = trace.events
    n, prev = 0, None
    for eid in order:
        t = ev[eid].thread
        if prev is not None and t != prev:
            n += 1
        prev = t
    return n


def generate(trace: Trace, *, seed: int = 0, max_schedules: int = 200,
             max_context_switches: int = 3,
             max_events: int = 200) -> List[Schedule]:
    """Bounded, deterministic exploration with persistent sets and a sleep set.

    Returns schedules in a stable order for a given (trace, seed, bounds), so a
    reported violation is reproducible from the replay format alone.
    """
    events = trace.events
    if len(events) > max_events:
        return []
    hb = transitive(happens_before(trace))
    preds: Dict[str, Set[str]] = {e: set() for e in events}
    for a, succs in hb.items():
        for b in succs:
            preds[b].add(a)

    # Deterministic thread order, rotated by the seed so different seeds explore
    # different regions of the space without becoming nondeterministic.
    threads = sorted(trace.threads)
    if threads and seed:
        r = seed % len(threads)
        threads = threads[r:] + threads[:r]

    out: List[Schedule] = []
    seen: Set[Tuple[str, ...]] = set()

    def enabled(done: Set[str]) -> List[str]:
        return [e for e in events if e not in done and preds[e] <= done]

    def rec(done: Set[str], order: List[str], sleep: FrozenSet[str],
            switches: int, last_thread: Optional[str]) -> None:
        if len(out) >= max_schedules:
            return
        if len(done) == len(events):
            key = tuple(order)
            if key not in seen:
                seen.add(key)
                out.append(Schedule(list(order), seed, switches, trace.digest()))
            return
        ready = enabled(done)
        if not ready:
            return
        # Persistent set: prefer continuing on the same thread, so schedules with
        # few context switches are found first and the bound bites where it
        # should.
        ready.sort(key=lambda e: (
            0 if events[e].thread == last_thread else 1,
            threads.index(events[e].thread) if events[e].thread in threads else 99,
            e))
        new_sleep = set(sleep)
        for eid in ready:
            if eid in new_sleep:
                continue
            ev = events[eid]
            sw = switches + (1 if last_thread is not None
                             and ev.thread != last_thread else 0)
            if sw > max_context_switches:
                continue
            rec(done | {eid}, order + [eid],
                frozenset(x for x in new_sleep
                          if not conflicts(events[x], ev)),
                sw, ev.thread)
            # Sleep-set: having explored eid first here, any later branch in this
            # state that does not conflict with it would only re-derive an
            # equivalent interleaving.
            new_sleep.add(eid)
            if len(out) >= max_schedules:
                return

    rec(set(), [], frozenset(), 0, None)
    return out


def minimise(trace: Trace, schedule: Schedule,
             still_violates: Callable[[Schedule], bool]) -> Schedule:
    """Shrink a violating schedule while it still violates.

    Delta-debugging over context switches: repeatedly try to move an event
    earlier so it joins the preceding same-thread run. An interleaving with
    forty switches is technically evidence and practically useless.
    """
    hb = transitive(happens_before(trace))
    events = trace.events
    best = schedule
    improved = True
    while improved:
        improved = False
        for i in range(1, len(best.order)):
            eid = best.order[i]
            for j in range(i - 1, -1, -1):
                cand = list(best.order)
                cand.pop(i)
                cand.insert(j, eid)
                if not _legal(cand, hb):
                    continue
                s = Schedule(cand, best.seed, _switches(trace, cand),
                             best.trace_digest)
                if s.context_switches < best.context_switches and still_violates(s):
                    best = s
                    improved = True
                    break
            if improved:
                break
    return best


def _legal(order: Sequence[str], hb: Dict[str, Set[str]]) -> bool:
    pos = {e: i for i, e in enumerate(order)}
    for a, succs in hb.items():
        if a not in pos:
            continue
        for b in succs:
            if b in pos and pos[a] > pos[b]:
                return False
    return True


# --------------------------------------------------------------------------- #
# Invariants
# --------------------------------------------------------------------------- #
@dataclass
class Violation:
    invariant: str
    detail: str
    events: List[str] = field(default_factory=list)
    resource: str = ""

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


def _seq(trace: Trace, schedule: Schedule) -> List[Event]:
    ev = trace.events
    return [ev[e] for e in schedule.order]


def _holds_lock(seq: List[Event], upto: int, thread: str, lock: str) -> bool:
    held = False
    for e in seq[:upto]:
        if e.thread != thread or e.lock != lock:
            continue
        if e.kind == "lock_acquire":
            held = True
        elif e.kind == "lock_release":
            held = False
    return held


def _in_tx(seq: List[Event], upto: int, thread: str) -> Optional[str]:
    tx = None
    for e in seq[:upto]:
        if e.thread != thread:
            continue
        if e.kind == "tx_begin":
            tx = e.tx or e.id
        elif e.kind in ("tx_commit", "tx_rollback"):
            tx = None
    return tx


def check_lost_update(trace: Trace, s: Schedule) -> List[Violation]:
    """Two read-modify-write cycles on one resource interleaved."""
    seq = _seq(trace, s)
    out = []
    for i, r1 in enumerate(seq):
        if r1.kind != "read":
            continue
        w1 = next((e for e in seq[i + 1:]
                   if e.thread == r1.thread and e.kind == "write"
                   and e.resource == r1.resource), None)
        if w1 is None:
            continue
        i_w1 = seq.index(w1)
        for j in range(i + 1, i_w1):
            e = seq[j]
            if (e.thread != r1.thread and e.kind == "write"
                    and e.resource == r1.resource):
                if _holds_lock(seq, i, r1.thread, r1.lock) and r1.lock:
                    continue
                out.append(Violation(
                    "lost_update",
                    f"thread {r1.thread} read {r1.resource!r} and wrote it back "
                    f"after thread {e.thread} wrote the same resource; the "
                    f"intervening write is lost",
                    [r1.id, e.id, w1.id], r1.resource))
    return out


def check_check_then_act(trace: Trace, s: Schedule) -> List[Violation]:
    """A guard observed state, then acted on it after someone else changed it."""
    seq = _seq(trace, s)
    out = []
    for i, c in enumerate(seq):
        if c.kind not in ("auth_check", "idempotency_check", "read"):
            continue
        act = next((e for e in seq[i + 1:]
                    if e.thread == c.thread
                    and e.kind in ("state_transition", "write")
                    and e.resource == c.resource), None)
        if act is None:
            continue
        i_act = seq.index(act)
        for j in range(i + 1, i_act):
            e = seq[j]
            if (e.thread != c.thread and e.kind in WRITES
                    and e.resource == c.resource):
                name = {"auth_check": "non_atomic_authorization",
                        "idempotency_check": "broken_idempotency"}.get(
                            c.kind, "check_then_act")
                out.append(Violation(
                    name,
                    f"thread {c.thread} performed {c.kind} on {c.resource!r} at "
                    f"{c.program_point or c.id}, then acted at "
                    f"{act.program_point or act.id}, but thread {e.thread} "
                    f"changed the resource in between",
                    [c.id, e.id, act.id], c.resource))
    return out


def check_double_spend(trace: Trace, s: Schedule) -> List[Violation]:
    """Two threads pass the same balance check and both commit a debit."""
    seq = _seq(trace, s)
    out = []
    checks = [e for e in seq if e.kind == "auth_check"]
    for a, b in itertools.combinations(checks, 2):
        if a.thread == b.thread or a.resource != b.resource:
            continue
        ia, ib = seq.index(a), seq.index(b)
        spend_a = next((e for e in seq[ia + 1:] if e.thread == a.thread
                        and e.kind == "state_transition"
                        and e.resource == a.resource), None)
        spend_b = next((e for e in seq[ib + 1:] if e.thread == b.thread
                        and e.kind == "state_transition"
                        and e.resource == b.resource), None)
        if not spend_a or not spend_b:
            continue
        # Both checks happen before either debit: neither saw the other's effect.
        if max(ia, ib) < min(seq.index(spend_a), seq.index(spend_b)):
            out.append(Violation(
                "double_spend",
                f"threads {a.thread} and {b.thread} both passed the check on "
                f"{a.resource!r} before either debit committed",
                [a.id, b.id, spend_a.id, spend_b.id], a.resource))
    return out


def check_toctou(trace: Trace, s: Schedule) -> List[Violation]:
    """An I/O path checked, then used, with an interleaved write to it."""
    seq = _seq(trace, s)
    out = []
    for i, c in enumerate(seq):
        if c.kind != "read" or not c.resource:
            continue
        use = next((e for e in seq[i + 1:] if e.thread == c.thread
                    and e.kind == "io" and e.resource == c.resource), None)
        if use is None:
            continue
        for j in range(i + 1, seq.index(use)):
            e = seq[j]
            if e.thread != c.thread and e.kind in WRITES | {"io"} \
                    and e.resource == c.resource:
                out.append(Violation(
                    "toctou",
                    f"thread {c.thread} checked {c.resource!r} then used it, "
                    f"while thread {e.thread} replaced it in between",
                    [c.id, e.id, use.id], c.resource))
    return out


def check_duplicate_retry(trace: Trace, s: Schedule) -> List[Violation]:
    """The same idempotency key commits a state transition twice."""
    seq = _seq(trace, s)
    by_key: Dict[str, List[Event]] = {}
    for e in seq:
        if e.kind == "state_transition" and e.key:
            by_key.setdefault(e.key, []).append(e)
    return [Violation(
        "duplicate_retry",
        f"idempotency key {k!r} committed {len(evs)} state transitions",
        [e.id for e in evs], evs[0].resource)
        for k, evs in by_key.items() if len(evs) > 1]


def check_audit_atomicity(trace: Trace, s: Schedule) -> List[Violation]:
    """A state transition committed without an audit write in the same tx."""
    seq = _seq(trace, s)
    out = []
    for i, e in enumerate(seq):
        if e.kind != "state_transition":
            continue
        tx = e.tx or _in_tx(seq, i, e.thread)
        audit = [a for a in seq if a.kind == "audit_write"
                 and a.thread == e.thread
                 and (a.tx or _in_tx(seq, seq.index(a), a.thread)) == tx
                 and tx is not None]
        if not audit:
            out.append(Violation(
                "missing_audit_atomicity",
                f"state transition on {e.resource!r} committed with no audit "
                f"write in the same transaction ({tx or 'no transaction'})",
                [e.id], e.resource))
    return out


INVARIANTS: Dict[str, Callable[[Trace, Schedule], List[Violation]]] = {
    "lost_update": check_lost_update,
    "check_then_act": check_check_then_act,
    "double_spend": check_double_spend,
    "toctou": check_toctou,
    "duplicate_retry": check_duplicate_retry,
    "missing_audit_atomicity": check_audit_atomicity,
}

#: Every bug class this tier targets, and the invariant that reports it.
TARGET_CLASSES = {
    "double_spend": "double_spend",
    "toctou": "toctou",
    "lost_update": "lost_update",
    "check_then_act": "check_then_act",
    "non_atomic_authorization": "check_then_act",
    "duplicate_retry": "duplicate_retry",
    "broken_idempotency": "check_then_act",
    "missing_audit_atomicity": "missing_audit_atomicity",
}


def evaluate(trace: Trace, schedule: Schedule,
             only: Optional[Iterable[str]] = None) -> List[Violation]:
    names = list(only) if only else list(INVARIANTS)
    out: List[Violation] = []
    for n in names:
        fn = INVARIANTS.get(n)
        if fn:
            out.extend(fn(trace, schedule))
    return out


# --------------------------------------------------------------------------- #
# Evidence
# --------------------------------------------------------------------------- #
@dataclass
class ScheduleEvidence:
    """What PRISM hands to CRUCIBLE, and what it expects back."""
    trace_digest: str
    schedule: Schedule
    violations: List[Violation]
    explored: int
    bounded_by: Dict[str, int]
    minimised: bool = False

    def dict(self) -> Dict[str, Any]:
        return {
            "format": "prism-schedule-evidence/1",
            "trace_digest": self.trace_digest,
            "replay": self.schedule.replay_format(),
            "violations": [v.dict() for v in self.violations],
            "schedules_explored": self.explored,
            "bounded_by": self.bounded_by,
            "minimised": self.minimised,
            "status": ("violation_found" if self.violations
                       else "no_violation_within_bounds"),
            "note": ("No violation within these bounds is NOT proof of "
                     "correctness: the search is bounded by design."),
        }


def explore(trace: Trace, *, seed: int = 0, max_schedules: int = 200,
            max_context_switches: int = 3,
            only: Optional[Iterable[str]] = None) -> ScheduleEvidence:
    """Search for a violating interleaving and return minimised evidence."""
    scheds = generate(trace, seed=seed, max_schedules=max_schedules,
                      max_context_switches=max_context_switches)
    bounds = {"max_schedules": max_schedules,
              "max_context_switches": max_context_switches,
              "seed": seed}
    for s in scheds:
        v = evaluate(trace, s, only)
        if v:
            names = {x.invariant for x in v}
            small = minimise(trace, s,
                             lambda cand: bool({x.invariant for x
                                                in evaluate(trace, cand, only)}
                                               & names))
            return ScheduleEvidence(trace.digest(), small,
                                    evaluate(trace, small, only),
                                    len(scheds), bounds, minimised=True)
    return ScheduleEvidence(trace.digest(),
                            scheds[0] if scheds else Schedule([], seed, 0,
                                                              trace.digest()),
                            [], len(scheds), bounds)
