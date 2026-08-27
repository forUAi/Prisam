"""Tier C: schedules, invariants, minimisation and replay.

Every vulnerable trace here has a matched SAFE control that differs only in the
synchronisation. A checker that fires on both is not detecting a race, it is
detecting concurrency.

Nothing here executes anything. PRISM decides which interleavings are worth
running; CRUCIBLE enforces and replays them.
"""
import pytest

from prism.schedule import (Event, Schedule, Trace, EVENT_KINDS, INVARIANTS,
                            TARGET_CLASSES, evaluate, explore, generate,
                            happens_before, minimise, transitive)


def _double_spend(locked=False):
    t = Trace()
    for th in ("t1", "t2"):
        if locked:
            t.add(Event(f"{th}_acq", th, "lock_acquire", "acct:1", lock="L"))
        t.add(Event(f"{th}_chk", th, "auth_check", "acct:1", lock="L" if locked else ""))
        t.add(Event(f"{th}_deb", th, "state_transition", "acct:1",
                    lock="L" if locked else ""))
        if locked:
            t.add(Event(f"{th}_rel", th, "lock_release", "acct:1", lock="L"))
    return t


def _lost_update(locked=False):
    t = Trace()
    for th in ("t1", "t2"):
        if locked:
            t.add(Event(f"{th}_acq", th, "lock_acquire", "ctr", lock="L"))
        t.add(Event(f"{th}_r", th, "read", "ctr", lock="L" if locked else ""))
        t.add(Event(f"{th}_w", th, "write", "ctr", lock="L" if locked else ""))
        if locked:
            t.add(Event(f"{th}_rel", th, "lock_release", "ctr", lock="L"))
    return t


def _toctou():
    t = Trace()
    t.add(Event("a_chk", "t1", "read", "/tmp/f"))
    t.add(Event("a_use", "t1", "io", "/tmp/f"))
    t.add(Event("b_swap", "t2", "write", "/tmp/f"))
    return t


# --------------------------------------------------------------------------- #
# Schema
# --------------------------------------------------------------------------- #
def test_event_kinds_cover_the_declared_surface():
    for k in ("read", "write", "lock_acquire", "lock_release", "tx_begin",
              "tx_commit", "await", "channel_send", "channel_recv",
              "future_get", "io"):
        assert k in EVENT_KINDS


def test_unknown_event_kind_is_rejected():
    with pytest.raises(ValueError):
        Event("x", "t1", "teleport")


def test_every_target_class_maps_to_an_implemented_invariant():
    for target, inv in TARGET_CLASSES.items():
        assert inv in INVARIANTS, f"{target} maps to missing invariant {inv}"


# --------------------------------------------------------------------------- #
# Happens-before
# --------------------------------------------------------------------------- #
def test_program_order_is_happens_before():
    t = _lost_update()
    hb = happens_before(t)
    assert "t1_w" in hb["t1_r"]
    assert "t2_r" not in hb["t1_r"]


def test_lock_release_precedes_a_later_acquire():
    t = _double_spend(locked=True)
    hb = happens_before(t)
    assert "t2_acq" in hb["t1_rel"]


def test_channel_send_precedes_receive():
    t = Trace()
    t.add(Event("s", "t1", "channel_send", "ch"))
    t.add(Event("r", "t2", "channel_recv", "ch"))
    assert "r" in happens_before(t)["s"]


def test_transitive_closure():
    hb = {"a": {"b"}, "b": {"c"}, "c": set()}
    assert transitive(hb)["a"] == {"b", "c"}


# --------------------------------------------------------------------------- #
# Generation: bounded, deterministic, ordering-legal
# --------------------------------------------------------------------------- #
def test_generation_is_deterministic_for_a_seed():
    t = _lost_update()
    a = [s.order for s in generate(t, seed=7)]
    b = [s.order for s in generate(t, seed=7)]
    assert a == b


def test_different_seeds_explore_differently():
    t = _lost_update()
    a = [s.order for s in generate(t, seed=0, max_schedules=4)]
    b = [s.order for s in generate(t, seed=1, max_schedules=4)]
    assert a != b or len(a) <= 1


def test_every_schedule_respects_happens_before():
    t = _double_spend(locked=True)
    hb = transitive(happens_before(t))
    for s in generate(t, max_schedules=50):
        pos = {e: i for i, e in enumerate(s.order)}
        for a, succs in hb.items():
            for b in succs:
                assert pos[a] < pos[b], f"{a} must precede {b}"


def test_context_switch_bound_is_enforced():
    t = _lost_update()
    for s in generate(t, max_context_switches=1, max_schedules=100):
        assert s.context_switches <= 1


def test_schedule_count_bound_is_enforced():
    t = _lost_update()
    assert len(generate(t, max_schedules=3)) <= 3


def test_every_schedule_is_a_permutation_of_the_events():
    t = _double_spend()
    ids = set(t.events)
    for s in generate(t, max_schedules=20):
        assert set(s.order) == ids and len(s.order) == len(ids)


# --------------------------------------------------------------------------- #
# Invariants: vulnerable vs matched-safe control
# --------------------------------------------------------------------------- #
def test_double_spend_is_found():
    ev = explore(_double_spend(), only=["double_spend"])
    assert ev.violations, ev.dict()
    assert ev.violations[0].invariant == "double_spend"


def test_double_spend_control_with_a_lock_is_clean():
    ev = explore(_double_spend(locked=True), only=["double_spend"])
    assert not ev.violations, [v.detail for v in ev.violations]


def test_lost_update_is_found():
    ev = explore(_lost_update(), only=["lost_update"])
    assert ev.violations and ev.violations[0].invariant == "lost_update"


def test_lost_update_control_with_a_lock_is_clean():
    ev = explore(_lost_update(locked=True), only=["lost_update"])
    assert not ev.violations


def test_toctou_is_found():
    ev = explore(_toctou(), only=["toctou"])
    assert ev.violations and ev.violations[0].invariant == "toctou"


def test_toctou_control_single_threaded_is_clean():
    t = Trace()
    t.add(Event("chk", "t1", "read", "/tmp/f"))
    t.add(Event("use", "t1", "io", "/tmp/f"))
    assert not explore(t, only=["toctou"]).violations


def test_duplicate_retry_is_found():
    t = Trace()
    t.add(Event("a", "t1", "state_transition", "order:9", key="idem-1"))
    t.add(Event("b", "t2", "state_transition", "order:9", key="idem-1"))
    ev = explore(t, only=["duplicate_retry"])
    assert ev.violations and ev.violations[0].invariant == "duplicate_retry"


def test_duplicate_retry_control_distinct_keys_is_clean():
    t = Trace()
    t.add(Event("a", "t1", "state_transition", "order:9", key="idem-1"))
    t.add(Event("b", "t2", "state_transition", "order:9", key="idem-2"))
    assert not explore(t, only=["duplicate_retry"]).violations


def test_missing_audit_atomicity_is_found():
    t = Trace()
    t.add(Event("bx", "t1", "tx_begin", tx="tx1"))
    t.add(Event("st", "t1", "state_transition", "acct:1", tx="tx1"))
    t.add(Event("cm", "t1", "tx_commit", tx="tx1"))
    ev = explore(t, only=["missing_audit_atomicity"])
    assert ev.violations


def test_audit_in_the_same_transaction_is_clean():
    t = Trace()
    t.add(Event("bx", "t1", "tx_begin", tx="tx1"))
    t.add(Event("st", "t1", "state_transition", "acct:1", tx="tx1"))
    t.add(Event("au", "t1", "audit_write", "audit", tx="tx1"))
    t.add(Event("cm", "t1", "tx_commit", tx="tx1"))
    assert not explore(t, only=["missing_audit_atomicity"]).violations


def test_non_atomic_authorization_is_reported_by_name():
    ev = explore(_double_spend(), only=["check_then_act"])
    assert any(v.invariant == "non_atomic_authorization" for v in ev.violations)


def test_broken_idempotency_is_reported_by_name():
    t = Trace()
    t.add(Event("c", "t1", "idempotency_check", "order:9"))
    t.add(Event("w", "t2", "write", "order:9"))
    t.add(Event("a", "t1", "state_transition", "order:9"))
    ev = explore(t, only=["check_then_act"])
    assert any(v.invariant == "broken_idempotency" for v in ev.violations)


# --------------------------------------------------------------------------- #
# Minimisation and replay
# --------------------------------------------------------------------------- #
def test_minimisation_reduces_context_switches_and_keeps_the_violation():
    t = _double_spend()
    scheds = generate(t, max_schedules=200, max_context_switches=6)
    bad = next(s for s in scheds
               if any(v.invariant == "double_spend"
                      for v in evaluate(t, s, ["double_spend"])))
    small = minimise(t, bad, lambda c: bool(evaluate(t, c, ["double_spend"])))
    assert small.context_switches <= bad.context_switches
    assert evaluate(t, small, ["double_spend"])


def test_replay_format_is_complete_and_stable():
    ev = explore(_double_spend(), only=["double_spend"])
    r = ev.schedule.replay_format()
    for k in ("format", "seed", "trace_digest", "schedule_digest",
              "context_switches", "order"):
        assert k in r
    assert r == ev.schedule.replay_format()


def test_schedule_digest_distinguishes_orders():
    a = Schedule(["x", "y"], 0)
    b = Schedule(["y", "x"], 0)
    assert a.digest() != b.digest()


def test_evidence_says_bounded_search_is_not_proof():
    ev = explore(_double_spend(locked=True), only=["double_spend"])
    d = ev.dict()
    assert d["status"] == "no_violation_within_bounds"
    assert "NOT proof of correctness" in d["note"]
    assert d["bounded_by"]["max_context_switches"] >= 1


def test_evidence_carries_the_replay_and_the_bounds():
    d = explore(_double_spend(), only=["double_spend"]).dict()
    assert d["format"] == "prism-schedule-evidence/1"
    assert d["replay"]["order"]
    assert d["schedules_explored"] >= 1


def test_schedule_travels_through_the_protocol():
    from prism.executor import ExecutorClient
    from prism.fake_crucible import FakeCrucible
    from prism.protocol import ExecutionRequest, HarnessPackage, Schedule as PSchedule
    ev = explore(_double_spend(), only=["double_spend"])
    r = ev.schedule.replay_format()
    req = ExecutionRequest(
        experiment_id="tierc-1", finding_id="f1", class_id=50,
        repo_digest="rd", workspace_digest="wd", language="python",
        harness=HarnessPackage("python", "h.py", {"h.py": "pass"}),
        schedule=PSchedule(seed=r["seed"], events=[{"id": e} for e in r["order"]],
                           max_context_switches=r["context_switches"]),
        expected_captures=["concurrency_trace"], timeout_sec=5)
    req.validate()
    resp = ExecutorClient(transport=FakeCrucible("proven_vulnerable").transport).run(req)
    assert resp.outcome == "proven_vulnerable"
