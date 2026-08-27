#!/usr/bin/env python
"""Measure Java guard extraction against reviewed ground truth.

Reported separately from vulnerability detection, because a guard SUPPRESSES a
finding: an invented guard is a false negative in the vulnerability report, and
those are invisible. Precision therefore matters at least as much as recall.
"""
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "corpora", "java_guards")
sys.path.insert(0, ROOT)
sys.path.insert(0, CORPUS)

import guard_ground_truth as G                                    # noqa: E402
from prism.extract import extract_source                    # noqa: E402


def guards_for(rel):
    p = os.path.join(CORPUS, rel)
    f = extract_source(p, io.open(p, "rb").read())
    return list(f.guards) if f else []


def _mech(g):
    return (getattr(g, "mechanism", "") or "").replace("\n", " ")


def _effect(g):
    return getattr(g, "effect", "restrict")


def _scope_kind(g):
    sc = getattr(g, "scope", None)
    return getattr(sc, "kind", "") if sc is not None else ""


def _resolution(g):
    return getattr(g, "resolution", "resolved")


def main():
    by_file = {}
    for rel in sorted({r for r, *_ in
                       G.POSITIVE + [(a, b) for a, b, *_ in G.NEGATIVE] +
                       [(a, b) for a, b, *_ in G.ANTI_GUARD] +
                       [(a, b) for a, b, *_ in G.INEFFECTIVE] +
                       [(a, b) for a, b, *_ in G.AMBIGUOUS]}):
        by_file[rel] = guards_for(rel)

    # ---- recall over reviewed positives ---------------------------------- #
    tp, fn = [], []
    for rel, anchor, kind, effect, scope_kind, subject in G.POSITIVE:
        hits = [g for g in by_file.get(rel, [])
                if anchor in _mech(g) and g.kind == kind
                and _effect(g) == "restrict"]
        (tp if hits else fn).append((rel, anchor, kind))

    # ---- precision: every extracted RESTRICTING guard must be justified --- #
    justified_anchors = {(r, a) for r, a, *_ in G.POSITIVE}
    ambiguous_anchors = {(r, a) for r, a, *_ in G.AMBIGUOUS}
    fp = []
    extracted_restricting = 0
    for rel, gs in by_file.items():
        for g in gs:
            # Precision is measured over guards that would actually SUPPRESS a
            # finding. An ineffective or ambiguous guard is recorded but does
            # not protect, so counting it here would measure the wrong thing.
            if not getattr(g, "protects", _effect(g) == "restrict"):
                continue
            extracted_restricting += 1
            if not any(a in _mech(g) for r, a in justified_anchors if r == rel):
                fp.append((rel, g.kind, _mech(g)[:64]))

    # ---- anti-guards must be recognised as permit/disable ---------------- #
    anti_ok, anti_miss = [], []
    for rel, anchor, kind, effect in G.ANTI_GUARD:
        hits = [g for g in by_file.get(rel, []) if anchor in _mech(g)]
        if hits and all(_effect(g) in ("permit", "disable") for g in hits):
            anti_ok.append((rel, anchor))
        elif hits:
            anti_miss.append((rel, anchor, "extracted as restrict"))
        else:
            anti_miss.append((rel, anchor, "not extracted at all"))

    # ---- ineffective checks must not become restricting guards ----------- #
    ineff_ok, ineff_bad = [], []
    for rel, method, why in G.INEFFECTIVE:
        bad = [g for g in by_file.get(rel, [])
               if _effect(g) == "restrict"
               and method in " ".join(getattr(g, "covers", []) or [])]
        (ineff_bad if bad else ineff_ok).append((rel, method, why))

    # ---- ambiguity must be reported, not guessed ------------------------- #
    amb_ok, amb_bad = [], []
    for rel, anchor, why in G.AMBIGUOUS:
        hits = [g for g in by_file.get(rel, []) if anchor in _mech(g)]
        if hits and any(_resolution(g) == "ambiguous" for g in hits):
            amb_ok.append((rel, anchor))
        else:
            amb_bad.append((rel, anchor,
                            "resolved" if hits else "not extracted"))

    # ---- scope: a guard must not be reported as covering a method it does not
    scope_ok, scope_bad = [], []
    for rel, method, why in getattr(G, "SCOPE_MUST_NOT_COVER", []):
        import io as _io
        src = _io.open(os.path.join(CORPUS, rel)).read()
        bad = []
        for g in by_file.get(rel, []):
            if not getattr(g, "protects", False):
                continue
            if getattr(g, "scope_value", "").endswith("." + method):
                bad.append(g)
        (scope_bad if bad else scope_ok).append((rel, method, why))

    # Precision and recall are over DIFFERENT populations and must not share a
    # numerator: `tp` counts ground-truth entries that were found, while
    # precision is over extracted guards that claim to protect. Dividing one by
    # the other produced 120%.
    matched_guards = extracted_restricting - len(fp)
    prec = matched_guards / max(1, extracted_restricting)
    rec = len(tp) / max(1, len(G.POSITIVE))
    f1 = 2 * prec * rec / max(1e-9, prec + rec)

    print("Java guard extraction — reviewed ground truth")
    print("=" * 62)
    print(f"positives    recall     {len(tp):2d}/{len(G.POSITIVE):2d}  = {rec:6.1%}")
    print(f"extracted    protecting {extracted_restricting:3d}  "
          f"({matched_guards} justified)  precision = {prec:6.1%}")
    print(f"F1                                  {f1:6.1%}")
    print(f"anti-guards  recognised  {len(anti_ok):2d}/{len(G.ANTI_GUARD):2d}")
    print(f"ineffective  rejected    {len(ineff_ok):2d}/{len(G.INEFFECTIVE):2d}")
    print(f"ambiguous    reported    {len(amb_ok):2d}/{len(G.AMBIGUOUS):2d}")
    print(f"scope        respected   {len(scope_ok):2d}/"
          f"{len(getattr(G, 'SCOPE_MUST_NOT_COVER', [])):2d}")
    if fn:
        print("\nMISSED (false negatives — a real protection PRISM cannot see):")
        for r, a, k in fn:
            print(f"  {k:16s} {r:42s} {a}")
    if fp:
        print("\nINVENTED (false positives — these SUPPRESS real findings):")
        for r, k, m in fp:
            print(f"  {k:16s} {r:42s} {m}")
    if anti_miss:
        print("\nANTI-GUARD MISCLASSIFIED (false-safe: removes protection but"
              " counted as one):")
        for r, a, why in anti_miss:
            print(f"  {r:42s} {a[:34]:36s} {why}")
    if ineff_bad:
        print("\nINEFFECTIVE ACCEPTED (protects nothing but suppresses):")
        for r, m, why in ineff_bad:
            print(f"  {r:42s} {m:16s} {why}")
    if scope_bad:
        print("\nSCOPE VIOLATION (a guard reported as covering a method it does"
              " not protect):")
        for r, m, why in scope_bad:
            print(f"  {r:42s} {m:16s} {why}")
    if amb_bad:
        print("\nAMBIGUITY NOT REPORTED:")
        for r, a, st in amb_bad:
            print(f"  {r:42s} {a[:34]:36s} {st}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
