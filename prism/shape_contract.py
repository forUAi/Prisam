"""What a runtime shape must ship with before it may be merged.

Eleven defects have been found in the proof layer. Every one of them lived in
the same place:

    arms 1-2 (vulnerable app, defended app)   the happy path   0 defects
    arms 3-4 (mis-instrumented, broken control) the failure path  11 defects

So the arms are not a test suite to be written after the shapes. They ARE the
shape's specification, and a shape without them produces verdicts nobody can
tell the trustworthiness of. Retrofitting is cheap at five shapes and
unaffordable at fifty -- and in the interval, every finding those shapes emitted
becomes unquotable, which is a worse position than today: today's zero proof
rate at least carries a zero FALSE-proof rate with it.

A RATCHET THAT NEVER ENGAGES IS WORSE THAN NONE, BECAUSE IT READS LIKE
PROTECTION. The guard below was checked against all five violation cases --
missing arms, partial arms, and an absence shape lacking arm 4 -- before it was
trusted. Anything added here should be checked the same way.

THE ASYMMETRY THAT DECIDES EVERY AMBIGUOUS CASE
-----------------------------------------------
Mis-reading an unusual signal as INCONCLUSIVE costs a proof.
Reading it as NOT_REPRODUCED costs a false assurance.
Only one of those is recoverable.

That governs exit codes, marker matches, sidecar failures, subject substitution
and anything else this layer meets. When in doubt, refuse to answer.
"""
from __future__ import annotations

from typing import Dict, FrozenSet, List

#: The four arms. 1-2 test the SUBJECT; 3-4 test the PROBE.
ARMS = {
    1: "vulnerable application            -> proven_vulnerable",
    2: "defended application              -> not_reproduced",
    3: "an application the probe MIS-INSTRUMENTS -> must report inconclusive, "
       "never a verdict. Written first as an absence-shape rule; building the "
       "reflected-XSS shape showed it governs EVERY shape, and that the two "
       "kinds fail in OPPOSITE directions: an absence probe that misses its "
       "control reports a false VULNERABLE, a taint probe that misses its sink "
       "reports a false SAFE. Measured both ways -- an unlimited path made a "
       "rate-limited app look vulnerable, and a wrong parameter name made a "
       "genuinely XSS-vulnerable app look safe.",
    4: "absence shapes only: control present but the probe's control arm "
       "broken -> inconclusive, never a verdict",
}

#: Arms every shape must declare. Arm 3 is not optional for any shape: the
#: direction of its failure differs, its necessity does not.
REQUIRED_ARMS = frozenset({1, 2, 3})

#: Arms an ABSENCE shape must additionally declare.
REQUIRED_ARMS_ABSENCE = frozenset({1, 2, 3, 4})

#: shape name -> arms it ships with. A new shape MUST appear here.
#:
#: `xss_reflected` is the first shape written to this contract. Its arms run
#: real applications inside the sandbox (prism/app_harness.py) rather than
#: harnessing a callable, and all four cases behave:
#:   arm 1  vulnerable app                      -> proven_vulnerable
#:   arm 2  defended app (HTML-escapes)         -> not_reproduced
#:   arm 3  defended app, wrong parameter       -> inconclusive
#:   arm 3b VULNERABLE app, wrong parameter     -> inconclusive
#: and with arm 3's control REMOVED, arm 3b becomes `not_reproduced` -- a false
#: clean bill on a real vulnerability. That is why the arm exists.
SHAPE_ARMS: Dict[str, FrozenSet[int]] = {
    "xss_reflected": frozenset({1, 2, 3}),
}

#: Shapes that predate this contract. They owe their arms and the debt is
#: recorded rather than waived: the test below allows exactly these and fails
#: for anything new, so the list can shrink and can never grow.
PRE_CONTRACT_DEBT = frozenset({"command_injection", "path_traversal"})


def unarmed(shapes, absence_shapes=()) -> List[str]:
    """Shapes that may not be merged: no arms, or missing a required arm."""
    out = []
    for name in sorted(shapes):
        if name in PRE_CONTRACT_DEBT:
            continue
        need = REQUIRED_ARMS_ABSENCE if name in absence_shapes else REQUIRED_ARMS
        have = SHAPE_ARMS.get(name)
        if have is None:
            out.append(f"{name}: declares no arms")
        elif not need <= have:
            out.append(f"{name}: missing arm(s) {sorted(need - have)}")
    return out
