#!/usr/bin/env python
"""SEALED holdout: OWASP VulnerableApp.

Sealed 2026-08-19, replacing securibench-micro. Chosen for the property the
previous holdout lacked: a POWERED negative class. 64 vulnerable route levels to
102 safe ones, so a false-positive rate is actually measurable -- securibench
had 15 negatives, which made the <=10% blocking gate 1.5 cases wide.

Ground truth is the corpus's own annotations, not a label file PRISM authored:

    @VulnerableAppRequestMapping(value = LEVEL_n, ...)   a route level
    @AttackVector(vulnerabilityExposed = ..., ...)       this level is VULNERABLE

A mapped level WITHOUT @AttackVector is the corrected control for the same
vulnerability, usually in the same class. That gives matched pairs inside a real
Spring Boot application rather than synthetic micro-tests.

Rules of use:
  * run at declared checkpoints only;
  * every run is appended to holdout-runs.log;
  * no per-case failure output, so it cannot be tuned against;
  * if a fix is made because a case here failed, the holdout is SPENT.
"""
import datetime
import json
import os
import re
import sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from corpora.datasets import BY_NAME                          # noqa: E402
from prism import scan                                        # noqa: E402
from prism import tiers as T                                  # noqa: E402

RUN_LOG = os.path.join(ROOT, "holdout-runs.log")

_MAP = "@VulnerableAppRequestMapping"
_ATK = re.compile(r"@AttackVector\s*\(")
_TYPE = re.compile(r"vulnerabilityExposed\s*=\s*VulnerabilityType\.(\w+)")
_METHOD = re.compile(r"public\s+[\w<>,\s\[\]]+?\s+(\w+)\s*\(")
#: The corpus's own word for "this level is the corrected control".
#: `@AttackVector` alone was being read as "vulnerable", so a level that
#: explicitly declares itself SECURE -- and carries an @AttackVector only to
#: DESCRIBE the vulnerability it corrects, e.g. IDOR_LEVEL_5_SECURE_RBAC -- was
#: scored as a vulnerable case PRISM had to detect. 35 route levels declare it.
_SECURE_VARIANT = re.compile(r"variant\s*=\s*Variant\.SECURE")

#: VulnerabilityType -> PRISM class ids that could legitimately cover it.
#: Types with no mapping are EXCLUDED with a reason rather than counted as
#: misses: PRISM does not claim them.
COVERED = {
    "SQL_INJECTION": {1}, "BLIND_SQL_INJECTION": {1},
    "COMMAND_INJECTION": {2},
    "XSS": {8}, "REFLECTED_XSS": {8}, "PERSISTENT_XSS": {8},
    "PATH_TRAVERSAL": {17}, "FILE_UPLOAD": {17},
    "XXE": {5, 46}, "EXTERNAL_ENTITY_ATTACK": {5, 46},
    "USE_OF_BROKEN_CRYPTOGRAPHIC_ALGORITHM": {21},
    "WEAK_CRYPTOGRAPHIC_HASH": {21},
    "INSECURE_DIRECT_OBJECT_REFERENCE": {11},
    "CLIENT_SIDE_VULNERABLE_JWT": {29}, "INSECURE_CONFIGURATION_JWT": {29},
    "SERVER_SIDE_REQUEST_FORGERY": {13},
    "UNRESTRICTED_FILE_UPLOAD": {17},
    "OPEN_REDIRECT_3XX": {15}, "OPEN_REDIRECT": {15},
    "CSRF": {18},
    "LDAP_INJECTION": {3},
    "HEADER_INJECTION": {6},
    "INSECURE_CRYPTOGRAPHIC_STORAGE": {21},
    "WEB_CACHE_POISONING": {41},
    "UNION_BASED_SQL_INJECTION": {1},
    "SIMPLE_SSRF": {13},
    "SERVER_SIDE_VULNERABLE_JWT": {29},
    "SESSION_FIXATION": {28}, "PREDICTABLE_SESSION_ID": {28},
    "OBSCURED_PREDICTABLE_SESSION_ID": {28},
    "MISSING_LOGOUT_INVALIDATION": {28},
}


def levels(corpus_path):
    """Delegates to the shared, corrected ground truth.

    This used to derive labels with a `[-900:]` look-back before
    @VulnerableAppRequestMapping. The corpus routinely puts a verbose
    @ChallengeCard between @AttackVector and the mapping, so the marker fell
    outside the window and the level was scored as CORRECTED. `"select * from
    cars where id=" + id` -- raw concatenation, no sanitiser -- was in the
    negative class, so detecting it counted as a false positive.

    Every FPR this tool printed before 2026-08-21 was inflated by that, and
    every recall denominator was wrong. See corpora/vulnerableapp_truth.py.
    """
    from corpora.vulnerableapp_truth import levels4
    return levels4(corpus_path)


def main():
    c = BY_NAME["vulnerableapp"]
    if not c.present:
        print("sealed holdout not present", file=sys.stderr)
        return 2
    if not c.measures_generalisation:
        # Refusing outright would delete a useful runner; printing nothing would
        # let a spent corpus keep producing numbers that read as blind ones.
        print(f"NOTICE: {c.name} was SPENT on {c.consumed_on} and is now "
              f"role={c.role!r}.\n"
              f"        Its results have been read and product fixes were "
              f"chosen because of them.\n"
              f"        Anything printed below is a FIT measure. It must not be "
              f"quoted as evidence\n"
              f"        that PRISM generalises. See "
              f"evidence/HOLDOUT-2-PROTOCOL.md for the replacement.",
              file=sys.stderr)
    if not c.pinned():
        print(f"REFUSING: at {c.actual_commit()[:12]}, sealed at {c.commit}",
              file=sys.stderr)
        return 2

    lv = levels(c.path)
    # A safe level is the CORRECTED sibling of the vulnerable levels in the same
    # class -- that is why this corpus was chosen ("matched vulnerable and
    # corrected levels in the same class"). It asserts that THIS family is fixed
    # here. It does not assert the file is free of every other defect.
    #
    # Charging any finding of any class against it makes the negative
    # untargeted, which is the same defect already found and fixed in the frozen
    # HOLDOUT-2 scorer's `_same_place`: there, an empty path meant "a
    # same-family finding anywhere counts", and it awarded a TP for a
    # vulnerability that was never found. Here it charges an FP for a defect the
    # corpus never claimed to have corrected.
    #
    # The family of a safe level is taken from its annotated siblings in the
    # same file. Both numbers are reported below; neither replaces the other.
    sibling_types = defaultdict(set)
    for fn, _m, vulnerable, vtype in lv:
        if vulnerable and vtype:
            sibling_types[fn].add(vtype)
    if not lv:
        print("no ground truth found; the convention may have changed",
              file=sys.stderr)
        return 2

    res = scan(os.path.join(c.path, "src", "main", "java"), cache_path=None)
    by_method = defaultdict(lambda: defaultdict(set))
    for f in res.findings:
        if f.suppressed:
            continue
        meth = (f.loc.func or "").split(".")[-1]
        d = T.disposition_of(f)
        if d in ("blocking", "investigative"):
            by_method[os.path.basename(f.loc.file)][meth].add((d, f.class_id))

    tiers = ("blocking", "investigative", "investigative_coverage")
    stats = {t: Counter() for t in tiers}
    stats_untargeted = {t: Counter() for t in tiers}
    excluded = Counter()
    scored = 0
    untargeted_only = Counter()
    for fn, meth, vulnerable, vtype in lv:
        want = COVERED.get(vtype)
        if vulnerable and not want:
            excluded[vtype or "<no type recorded>"] += 1
            continue
        hits = by_method.get(fn, {}).get(meth, set())

        # Targeted: on a safe level, only the family its siblings demonstrate.
        if vulnerable:
            aim = want
        else:
            aim = set()
            for t in sibling_types.get(fn, ()):
                aim |= COVERED.get(t, set())
            aim = aim or None          # no annotated sibling: fall back to any

        def _hit(disp, aimed):
            return any(d == disp and (not aimed or cid in aimed) for d, cid in hits)

        got_b, got_i = _hit("blocking", aim), _hit("investigative", aim)
        ub, ui = _hit("blocking", want), _hit("investigative", want)
        scored += 1
        if not vulnerable and (ub or ui) and not (got_b or got_i):
            for _d, cid in hits:
                untargeted_only[cid] += 1
        for t, got, ugot in (("blocking", got_b, ub),
                             ("investigative", got_i, ui),
                             ("investigative_coverage", got_b or got_i, ub or ui)):
            for store, g in ((stats, got), (stats_untargeted, ugot)):
                k = store[t]
                if vulnerable:
                    k["tp" if g else "fn"] += 1
                else:
                    k["fp" if g else "tn"] += 1

    nv = sum(1 for x in lv if x[2])
    banner = ("PRISM SEALED HOLDOUT" if c.measures_generalisation
              else f"PRISM SPENT HOLDOUT ({c.consumed_on}) — fit measure only")
    print(f"{banner} — OWASP VulnerableApp @ {c.commit}")
    print(f"{len(lv)} annotated route levels: {nv} vulnerable, {len(lv)-nv} safe")
    print(f"scored {scored}; excluded {sum(excluded.values())} "
          f"(vulnerability types PRISM does not claim)")
    print("=" * 82)
    print(f"{'tier':26s} {'TP':>5} {'FN':>5} {'FP':>5} {'TN':>5} "
          f"{'TPR':>7} {'FPR':>7} {'prec':>7} {'F1':>7}")
    print("-" * 82)
    out = {}
    for t in tiers:
        k = stats[t]
        tp, fn_, fp, tn = k["tp"], k["fn"], k["fp"], k["tn"]
        tpr = tp / max(1, tp + fn_)
        fpr = fp / max(1, fp + tn)
        prec = tp / max(1, tp + fp)
        f1 = 2 * prec * tpr / max(1e-9, prec + tpr)
        out[t] = {"tp": tp, "fn": fn_, "fp": fp, "tn": tn,
                  "tpr": round(tpr, 4), "fpr": round(fpr, 4),
                  "precision": round(prec, 4), "f1": round(f1, 4)}
        print(f"{t:26s} {tp:5d} {fn_:5d} {fp:5d} {tn:5d} "
              f"{tpr:6.1%} {fpr:6.1%} {prec:6.1%} {f1:6.1%}")
    print("-" * 82)
    print("\nTARGETED: on a safe level, only findings of the family its annotated\n"
          "siblings demonstrate are charged. A corrected level asserts that THIS\n"
          "vulnerability is fixed there, not that the file is free of every defect.\n")
    print("UNTARGETED (the number reported before 2026-08-21): any finding of any\n"
          "class on a safe level counted as a false positive.")
    print("-" * 82)
    print(f"{'tier':26s} {'TP':>5} {'FN':>5} {'FP':>5} {'TN':>5} {'TPR':>7} {'FPR':>7}")
    for t in tiers:
        k = stats_untargeted[t]
        tp, fn_, fp, tn = k["tp"], k["fn"], k["fp"], k["tn"]
        print(f"{t:26s} {tp:5d} {fn_:5d} {fp:5d} {tn:5d} "
              f"{tp/max(1,tp+fn_):6.1%} {fp/max(1,fp+tn):6.1%}")
        out.setdefault("untargeted", {})[t] = {
            "tp": tp, "fn": fn_, "fp": fp, "tn": tn,
            "tpr": round(tp/max(1,tp+fn_), 4), "fpr": round(fp/max(1,fp+tn), 4)}
    print("-" * 82)
    print("RECALL IS IDENTICAL IN BOTH. Targeting changes only which findings are\n"
          "charged against a corrected level; it removes no finding and no route.")
    if untargeted_only:
        print("\ncharged only by the untargeted rule (classes the corrected level\n"
              "never claimed to have fixed):")
        for cid, n in untargeted_only.most_common(10):
            print(f"  class {cid:3d}  x{n}")
    if excluded:
        print("\nexclusions (reason: PRISM does not claim this vulnerability type):")
        for k, v in excluded.most_common():
            print(f"  {v:4d}  {k}")
    entry = {"when": datetime.datetime.now().isoformat(timespec="seconds"),
             "corpus": c.name, "commit": c.commit, "results": out,
             "scored": scored, "excluded": dict(excluded)}
    with open(RUN_LOG, "a") as fh:
        fh.write(json.dumps(entry) + "\n")
    print(f"\nThis holdout has been consulted {sum(1 for _ in open(RUN_LOG))} "
          f"time(s) in total (all corpora). See holdout-runs.log.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
