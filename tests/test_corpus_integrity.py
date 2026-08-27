"""A spent corpus must not be able to masquerade as a blind one.

This has now happened twice. securibench-micro was consumed on 2026-08-19 and
vulnerableapp on 2026-08-20, and in both cases the registry kept a prose note
asserting the corpus was untouched. vulnerableapp's read:

    "Never inspected beyond counting its labels; never scanned."

By the time anyone read that, it had been scanned in full, its recall published,
twenty of its findings frozen into an evidence package, and product fixes
scheduled because of them. Prose does not enforce anything, so the state is now
a field (`consumed_on`) and a derived predicate (`measures_generalisation`) that
tooling can check.
"""
from __future__ import annotations

import re

from corpora.datasets import BY_NAME, CORPORA, ROLES


def test_every_corpus_has_a_declared_role():
    for c in CORPORA:
        assert c.role in ROLES, f"{c.name}: unknown role {c.role!r}"


def test_only_an_unread_holdout_claims_to_measure_generalisation():
    """The predicate every publishing path must consult."""
    for c in CORPORA:
        if c.measures_generalisation:
            assert c.role == "holdout" and not c.consumed_on, c.name


def test_a_consumed_corpus_is_not_still_labelled_holdout():
    """Consumption and reclassification must happen together.

    A corpus with `consumed_on` set but `role="holdout"` is exactly the state
    that produced the false claim above.
    """
    for c in CORPORA:
        if c.consumed_on:
            assert c.role != "holdout", (
                f"{c.name} was consumed on {c.consumed_on} but is still "
                f"role='holdout'. Reclassify it 'diagnostic'.")
            assert c.former_role, f"{c.name}: consumed but former_role is empty"


def test_no_corpus_note_claims_it_was_never_scanned_while_consumed():
    """Catch the specific sentence that misled, and its close relatives."""
    never = re.compile(r"never (?:scanned|inspected|consulted|run)|"
                       r"not (?:been )?(?:scanned|inspected)", re.I)
    for c in CORPORA:
        if c.consumed_on and never.search(c.note):
            # Allowed only when quoted as a statement about the PAST that the
            # note itself corrects.
            assert re.search(r"was false|no longer|previously said|removed",
                             c.note, re.I), (
                f"{c.name}: note claims it was never scanned, but it was "
                f"consumed on {c.consumed_on}")


def test_vulnerableapp_is_recorded_as_spent():
    """Named regression for the corpus this session spent."""
    c = BY_NAME["vulnerableapp"]
    assert c.role == "diagnostic"
    assert c.consumed_on == "2026-08-20"
    assert c.former_role == "holdout"
    assert not c.measures_generalisation


def test_there_is_currently_no_blind_holdout_and_that_is_stated():
    """Guard rail, not an aspiration.

    If someone seals a replacement, this test starts asserting the replacement
    is genuinely blind instead. Until then it records the true state: PRISM has
    no corpus that can support a generalisation claim.
    """
    blind = [c.name for c in CORPORA if c.measures_generalisation]
    if not blind:
        return                      # the honest current state
    for name in blind:
        c = BY_NAME[name]
        assert not c.consumed_on
        assert c.role == "holdout"
