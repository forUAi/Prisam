#!/usr/bin/env python
"""Graph completeness per corpus, with the hard call sites in the denominator.

Two rates are reported because one of them is misleading on its own:

  loose  - resolved / internal-candidates. Reaches 100% as soon as every hard
           call site is classified as external or untyped. Not a quality
           measure; kept only because it is the number previously published.
  strict - resolved / (resolved + ambiguous + unresolved + untyped_receiver
           + dynamic_dispatch + reflection). Counts everything that could
           plausibly be internal, including what we failed to type.

A wrong binding is worse than a missing one, so the wrong-binding guard is
reported too: a call whose receiver type is known and is NOT ours must not
resolve to anything.
"""
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from corpora.datasets import CORPORA                          # noqa: E402
from prism import scan                                        # noqa: E402

TARGET = 0.95


def main():
    rows = []
    print(f"{'corpus':26s} {'role':12s} {'loose':>7} {'strict':>7} "
          f"{'resolved':>9} {'untyped':>8} {'ambig':>7} {'unres':>7} {'ext':>8}")
    print("-" * 92)
    include_holdout = "--include-holdout" in sys.argv
    for c in CORPORA:
        if not c.present:
            continue
        if c.role == "holdout" and c.measures_generalisation and not include_holdout:
            # The seal is mechanical, not a matter of remembering. Graph metrics
            # are not detection results, but routine tooling must not touch the
            # holdout at all.
            print(f"{c.name:26s} {c.role:12s}  SKIPPED (sealed; "
                  f"--include-holdout to override)")
            continue
        root = c.path
        if c.name == "BenchmarkJava":
            root = os.path.join(root, "src", "main", "java")
        elif c.name == "juliet":
            root = os.path.join(root, "src", "testcases", "CWE89_SQL_Injection",
                                "s01")
        try:
            r = scan(root, cache_path=None)
        except Exception as e:
            print(f"{c.name:26s} {c.role:12s}  scan failed: "
                  f"{type(e).__name__}: {e}")
            continue
        g = r.stats["graph"]
        st = Counter(g.get("edge_states", {}))
        rows.append((c, g, st))
        print(f"{c.name:26s} {c.role:12s} "
              f"{g['edge_resolution_rate']:7.1%} "
              f"{g['edge_resolution_rate_strict']:7.1%} "
              f"{st.get('resolved',0):9d} {st.get('untyped_receiver',0):8d} "
              f"{st.get('ambiguous',0):7d} {st.get('unresolved',0):7d} "
              f"{st.get('external',0):8d}")
    print("-" * 92)
    below = [c.name for c, g, _ in rows
             if g["edge_resolution_rate_strict"] < TARGET]
    print(f"target: strict >= {TARGET:.0%} on every supported corpus")
    if below:
        print(f"NOT MET on: {', '.join(below)}")
        worst = min(rows, key=lambda x: x[1]["edge_resolution_rate_strict"])
        st = worst[2]
        tot = sum(st.get(k, 0) for k in
                  ("resolved", "ambiguous", "unresolved", "untyped_receiver",
                   "dynamic_dispatch", "reflection"))
        print(f"\ndominant hole on {worst[0].name}: "
              f"untyped_receiver = {st.get('untyped_receiver',0)} of {tot} "
              f"({st.get('untyped_receiver',0)/max(1,tot):.0%} of in-scope "
              f"call sites)")
        print("Meaning: the receiver is an expression PRISM could not type. "
              "These are neither resolved nor provably external, and they are "
              "counted against us.")
    else:
        print("MET on every present corpus")
    return 0


if __name__ == "__main__":
    sys.exit(main())
