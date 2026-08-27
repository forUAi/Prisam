#!/usr/bin/env python
"""Per-evidence-tier scoring on the development and validation corpora.

Each tier is measured on its own, because they are optimised for different
things and a combined number hides both:

  blocking                gates CI. Precision-first; FPR ceiling 10%, target 5%.
  investigative           never gates CI. Recall-first.
  coverage_gap            not a finding; reported for visibility, not scored
                          as a detection.
  investigative_coverage  blocking OR investigative -- what a reviewer sees if
                          they look at everything actionable. This is the
                          honest recall number.

Usage: score_tiers.py [corpus ...]      (default: development + validation)
"""
import csv
import io
import os
import re
import shutil
import sys
import tempfile
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from corpora.datasets import BY_NAME, CORPORA                 # noqa: E402
from prism import scan                                        # noqa: E402
from prism import tiers as T                                  # noqa: E402

TIERS = ("blocking", "investigative", "investigative_coverage")

OWASP_CLASSES = {
    "sqli": {1}, "cmdi": {2}, "ldapi": {3}, "xpathi": {3}, "pathtraver": {17},
    "xss": {8}, "crypto": {21}, "hash": {21}, "weakrand": {21},
    "securecookie": {28}, "trustbound": {28, 34},
}
JULIET_CLASSES = {
    "CWE89_SQL_Injection": {1}, "CWE78_OS_Command_Injection": {2},
    "CWE90_LDAP_Injection": {3}, "CWE643_Xpath_Injection": {3},
    "CWE327_Use_Broken_Crypto": {21}, "CWE328_Reversible_One_Way_Hash": {21},
    "CWE338_Weak_PRNG": {21}, "CWE614_Sensitive_Cookie_Without_Secure": {28},
    "CWE315_Plaintext_Storage_in_Cookie": {28},
    "CWE501_Trust_Boundary_Violation": {28, 34},
}
JULIET_STRIDE = 7
_GOOD = re.compile(r"\bgood", re.I)


def _blank():
    return {t: Counter() for t in TIERS}


def _record(stats, tier_hits, vulnerable):
    for t in TIERS:
        k = stats[t]
        got = tier_hits.get(t, False)
        if vulnerable:
            k["tp" if got else "fn"] += 1
        else:
            k["fp" if got else "tn"] += 1


def _hits(findings_here, want):
    by = defaultdict(bool)
    for f in findings_here:
        if f.class_id not in want or f.suppressed:
            continue
        d = getattr(f, "disposition", "investigative")
        if d in ("blocking", "investigative"):
            by[d] = True
            by["investigative_coverage"] = True
    return by


# --------------------------------------------------------------------------- #
def score_owasp(c):
    # The REPOSITORY, not the java subtree. 133 of these cases read their
    # algorithm from `benchmark.properties`, which lives under
    # src/main/resources -- so scanning src/main/java alone hid the file that
    # decides them, and PRISM was judged on a program it had only half of.
    # It cuts both ways and is not a lenience: benchmark.properties turns
    # BenchmarkTest00618 from an apparent ECB cipher into the AES/CCM it really
    # is (labelled NOT vulnerable), and BenchmarkTest01766 from an apparent
    # SHA-512 into the MD5 it really is (labelled vulnerable).
    root = c.path
    exp = {}
    with open(os.path.join(c.path, "expectedresults-1.2.csv")) as fh:
        for r in csv.reader(fh):
            if not r or r[0].startswith("#"):
                continue
            exp[r[0].strip()] = (r[1].strip(), r[2].strip().lower() == "true")
    res = scan(root, cache_path=None)
    byfile = defaultdict(list)
    for f in res.findings:
        b = os.path.basename(f.loc.file)
        if b.startswith("BenchmarkTest"):
            byfile[os.path.splitext(b)[0]].append(f)
    stats, per_cat = _blank(), defaultdict(_blank)
    for name, (cat, real) in exp.items():
        want = OWASP_CLASSES.get(cat, set())
        if not want:
            continue
        h = _hits(byfile.get(name, []), want)
        _record(stats, h, real)
        _record(per_cat[cat], h, real)
    return stats, per_cat, res


def score_juliet(c):
    picked = []
    for cwe in sorted(JULIET_CLASSES):
        d = os.path.join(c.path, "src", "testcases", cwe)
        if not os.path.isdir(d):
            continue
        files = sorted(os.path.join(dp, f)
                       for dp, _, fs in os.walk(d) for f in fs
                       if f.endswith(".java") and "_base" not in f)
        # Sample by TEST CASE, not by file. Juliet splits a case across
        # `_51a.java`, `_51b.java`, `_51c.java`; taking every Nth file orphaned
        # the sink halves, whose parameters then looked like entrypoint sources
        # and produced blocking false positives that were entirely an artifact
        # of the sampling.
        groups = {}
        for f in files:
            stem = os.path.splitext(os.path.basename(f))[0]
            groups.setdefault(re.sub(r"[a-z]$", "", stem), []).append(f)
        for key in sorted(groups)[::JULIET_STRIDE]:
            picked.extend((cwe, f) for f in groups[key])
    stage = tempfile.mkdtemp(prefix="prism-score-")
    for cwe, path in picked:
        dest = os.path.join(stage, cwe, os.path.basename(path))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        shutil.copy2(path, dest)
    sup = os.path.join(c.path, "src", "testcasesupport")
    if os.path.isdir(sup):
        shutil.copytree(sup, os.path.join(stage, "testcasesupport"),
                        dirs_exist_ok=True)
    res = scan(stage, cache_path=None)
    byfile = defaultdict(list)
    for f in res.findings:
        byfile[os.path.basename(f.loc.file)].append(f)

    def path_of(m):
        for suf in ("Sink", "Source", "Helper"):
            if m.endswith(suf) and len(m) > len(suf):
                m = m[: -len(suf)]
        return m

    stats, per_cat = _blank(), defaultdict(_blank)
    for cwe, path in picked:
        want = JULIET_CLASSES[cwe]
        base = os.path.basename(path)
        src = io.open(path, encoding="utf-8", errors="replace").read()
        methods = set(re.findall(
            r"(?:public|private|protected)\s+(?:static\s+)?\w[\w<>\[\]. ]*\s+"
            r"(\w+)\s*\(", src))
        paths = {}
        for m in methods:
            low = m.lower()
            if low.startswith("bad"):
                paths.setdefault(path_of(m), ["bad", set()])[1].add(m)
            elif low.startswith("good"):
                paths.setdefault(path_of(m), ["good", set()])[1].add(m)
        here = byfile.get(base, [])
        for pth, (kind, ms) in paths.items():
            sel = [f for f in here
                   if (f.loc.func or "").split(".")[-1] in ms]
            h = _hits(sel, want)
            _record(stats, h, kind == "bad")
            _record(per_cat[cwe], h, kind == "bad")
    shutil.rmtree(stage, ignore_errors=True)
    return stats, per_cat, res


def show(title, stats, res=None):
    print(f"\n{title}")
    print("=" * 84)
    print(f"{'tier':26s} {'TP':>6} {'FN':>6} {'FP':>6} {'TN':>6} "
          f"{'TPR':>7} {'FPR':>7} {'prec':>7} {'F1':>7}  gate")
    print("-" * 84)
    for t in TIERS:
        k = stats[t]
        tp, fn, fp, tn = k["tp"], k["fn"], k["fp"], k["tn"]
        tpr = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)
        prec = tp / max(1, tp + fp)
        f1 = 2 * prec * tpr / max(1e-9, prec + tpr)
        ceil = T.FPR_CEILING.get(t)
        gate = ""
        if ceil is not None:
            gate = "MET" if fpr <= ceil else f"OVER (<= {ceil:.0%})"
            if fpr <= (T.FPR_TARGET.get(t) or 0):
                gate = "MET (target)"
        print(f"{t:26s} {tp:6d} {fn:6d} {fp:6d} {tn:6d} "
              f"{tpr:6.1%} {fpr:6.1%} {prec:6.1%} {f1:6.1%}  {gate}")
    if res is not None:
        d = res.stats.get("dispositions", {})
        print(f"\nreported: blocking={d.get('blocking',0)} "
              f"investigative={d.get('investigative',0)} "
              f"coverage_gap={d.get('coverage_gap',0)} "
              f"suppressed={d.get('suppressed',0)}")


def show_cats(per_cat, only_tier="blocking"):
    print(f"\nper category — {only_tier} tier")
    print(f"{'category':40s} {'TPR':>7} {'FPR':>7} {'prec':>7}")
    print("-" * 66)
    for cat in sorted(per_cat):
        k = per_cat[cat][only_tier]
        tp, fn, fp, tn = k["tp"], k["fn"], k["fp"], k["tn"]
        print(f"{cat:40s} {tp/max(1,tp+fn):6.1%} {fp/max(1,fp+tn):6.1%} "
              f"{tp/max(1,tp+fp):6.1%}")


def main():
    which = sys.argv[1:] or ["BenchmarkJava", "juliet"]
    for name in which:
        c = BY_NAME.get(name)
        if c is None or not c.present:
            print(f"{name}: not present", file=sys.stderr)
            continue
        if c.role == "holdout" and c.measures_generalisation:
            print(f"{name}: REFUSING -- this is the sealed holdout. Use "
                  f"tools/sealed_holdout.py at a declared checkpoint.",
                  file=sys.stderr)
            continue
        if name == "BenchmarkJava":
            stats, per_cat, res = score_owasp(c)
        elif name == "juliet":
            stats, per_cat, res = score_juliet(c)
        else:
            print(f"{name}: no scorer (no per-case ground truth)",
                  file=sys.stderr)
            continue
        label = f"{c.name}  [{c.role}]  @{c.commit[:12]}"
        if c.role == "diagnostic":
            label += f"  -- SPENT holdout ({c.consumed_on}); fit measure, NOT generalisation"
        show(label, stats, res)
        show_cats(per_cat, "blocking")
        show_cats(per_cat, "investigative_coverage")
    return 0


if __name__ == "__main__":
    sys.exit(main())
