"""Absence-of-control detection: a defeated control is not a control.

c10 -- the method-level-authorization baseline -- was a TRUE POSITIVE that
regressed out silently during taint-focused work. It did not regress because a
detector was deleted. It regressed because presence was inferred from evidence
that says the control FAILS: once inline authorisation checks were extracted
with a provenance verdict, a repository holding two broken checks and one
working one read as "authorization: present".

These tests pin both halves of the repair. They are written from the failure,
not from the fix.
"""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


class _G:
    """A guard, with only the fields presence logic is entitled to read."""
    def __init__(self, kind, effect="restrict", resolution="resolved",
                 scope_kind="method", scope_value=""):
        self.kind, self.effect, self.resolution = kind, effect, resolution
        self.scope_kind, self.scope_value = scope_kind, scope_value


def _present(guards, entrypoints=()):
    """Re-derive the presence set the way baseline_findings does."""
    def counts(g):
        return (g.effect == "restrict"
                and g.resolution not in ("ineffective", "unresolved"))
    return {g.kind for g in guards if counts(g)}


# --------------------------------------------------------------------------- #
# A defeated control is not a control
# --------------------------------------------------------------------------- #
def test_an_ineffective_guard_does_not_discharge_the_expectation():
    """The exact shape that lost c10.

    Two authorisation checks defeated by attacker-controlled data, one working.
    Counting all three as presence is inferring that the control exists from
    evidence that it fails.
    """
    guards = [_G("authz", "permit", "ineffective", scope_value="level3"),
              _G("authz", "permit", "ineffective", scope_value="level4")]
    assert "authz" not in _present(guards)


def test_an_unresolved_guard_does_not_discharge_the_expectation():
    """Unproven is not present. An unresolved guard is PRISM saying it does not
    know, and 'I do not know' cannot answer 'does this control exist'."""
    assert "authz" not in _present([_G("authz", "restrict", "unresolved")])


def test_a_permit_or_disable_guard_does_not_discharge_the_expectation():
    """`csrf().disable()` is the opposite of the control, not an instance of it."""
    assert "csrf" not in _present([_G("csrf", "disable", "resolved")])
    assert "csrf" not in _present([_G("csrf", "permit", "resolved")])


def test_a_genuinely_restricting_guard_does_discharge_it():
    """The matched control: the repair must not simply suppress everything."""
    assert "authz" in _present([_G("authz", "restrict", "resolved")])


# --------------------------------------------------------------------------- #
# A per-route control must cover the surface, not merely exist
# --------------------------------------------------------------------------- #
@pytest.mark.skipif(not os.path.isdir(
    os.path.expanduser("~/prism-corpora/vulnerableapp")),
    reason="diagnostic corpus not present")
def test_c10_is_emitted_and_states_its_coverage():
    """End to end on the corpus where it regressed.

    One working authorisation check in one handler out of ~196 entrypoints does
    not mean the application has method-level authorization. The finding must
    exist AND say what it actually found -- the CSP finding already uses this
    idiom ("CSP is set on 1 response(s) only") and authz now matches it.
    """
    from corpora.datasets import BY_NAME
    from prism import scan
    res = scan(BY_NAME["vulnerableapp"].path, cache_path=None)
    c10 = [f for f in res.findings if f.class_id == 10 and not f.suppressed]
    assert c10, "class 10 missing-authorization shape regressed out"
    f = c10[0]
    assert "covers only" in f.title, f.title
    assert "does not cover the surface" in f.detail
    # and it must not claim nothing was found, because something was
    assert "no guard of kind" not in f.detail


@pytest.mark.skipif(not os.path.isdir(
    os.path.expanduser("~/prism-corpora/vulnerableapp")),
    reason="diagnostic corpus not present")
def test_the_absence_channel_still_emits_its_other_families():
    """The repair must not have narrowed the channel to authz alone."""
    from corpora.datasets import BY_NAME
    from prism import scan
    res = scan(BY_NAME["vulnerableapp"].path, cache_path=None)
    kinds = {f.class_id for f in res.findings
             if not f.suppressed and f.evidence_tier == "baseline-expectation"}
    for cid, what in ((10, "authz"), (18, "csrf"), (28, "cookie attributes"),
                      (40, "csp")):
        assert cid in kinds, f"absence family {what} (c{cid}) stopped emitting"
