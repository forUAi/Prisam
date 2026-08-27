"""Corpus separation: development, validation, diagnostic, and a blind holdout.

The OWASP Benchmark has been tuned against for two cycles. Gates met on it are
evidence that PRISM fits that corpus, not that it generalises, and no external
quality claim may rest on it alone.

    development  - used to choose fixes. Overfitting here is expected.
    validation   - used to check that a fix did not break something else.
                   Not used to pick between candidate fixes.
    diagnostic   - a SPENT holdout. Its results have been read, and fixes have
                   been chosen because of them, so it can no longer measure
                   generalisation. Usable exactly like `development`; a number
                   from it is a fit measure and must never be reported as
                   evidence that PRISM generalises.
    holdout      - LOCKED. Run only at declared checkpoints, never consulted
                   while choosing an individual fix. If a fix is made because a
                   holdout case failed, the holdout is spent and must be
                   reclassified `diagnostic` and replaced.

`diagnostic` exists because the alternative was worse. Twice now a holdout has
been consumed and left carrying `role="holdout"` with a note claiming it had
never been inspected, which is how a spent corpus keeps being quoted as a blind
one. A spent holdout is not a validation corpus either -- validation is defined
as "not used to pick between candidate fixes", and a spent holdout is used for
exactly that. Naming the state honestly is cheaper than remembering it.

Every corpus is pinned to an immutable commit, and its ground truth is derived
by a recorded rule rather than by hand-labelling, so it can be regenerated and
checksummed.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from dataclasses import dataclass, asdict
from typing import Any, Dict, List

CORPORA_ROOT = os.environ.get(
    "PRISM_CORPORA", os.path.expanduser("~/prism-corpora"))

ROLES = ("development", "validation", "diagnostic", "holdout")


#: Measured share of a corpus's flows that depend on the interprocedural join,
#: and the date measured. A corpus can only validate a mechanism it EXERCISES.
#: BenchmarkJava reaches 93.4% file coverage with TWO interprocedural flows --
#: three tuning cycles optimised a path carrying 0.0% of its own flows and ~100%
#: of a real repository's, and every generalisation failure in this project
#: follows from that. See evidence/G5-CONJUNCT-COUNTERS.md.
INTERPROCEDURAL_SHARE = {
    "BenchmarkJava": 0.000,   # 2 of 7,622 flows
    "vulnerableapp": 0.619,   # 180 of 291
    "juliet":        0.715,   # 14,142 of 19,784
}
MEASURED_AT = "2026-08-21"


@dataclass
class Corpus:
    name: str
    role: str
    repo: str
    commit: str
    languages: List[str]
    ground_truth: str
    note: str = ""
    subset: str = ""
    #: ISO date a sealed holdout was spent, empty if it never was. Set together
    #: with role="diagnostic" so the transition is a recorded event and not an
    #: edit to a prose note that someone later trusts.
    consumed_on: str = ""
    #: What it was before being consumed. Preserves the audit trail.
    former_role: str = ""

    @property
    def measures_generalisation(self) -> bool:
        """True only for a corpus whose results have never been read.

        Anything else -- development, validation, or a spent holdout -- yields a
        fit measure. Callers that publish a number should consult this rather
        than re-deriving the rule from `role`.
        """
        return self.role == "holdout" and not self.consumed_on

    @property
    def path(self) -> str:
        return os.path.join(CORPORA_ROOT, self.name)

    @property
    def present(self) -> bool:
        return os.path.isdir(self.path)

    def actual_commit(self) -> str:
        try:
            return subprocess.run(
                ["git", "-C", self.path, "rev-parse", "HEAD"],
                capture_output=True, text=True, timeout=60).stdout.strip()
        except Exception:  # prism: observable-via the empty string, reported by check() as a pin mismatch
            return ""

    def pinned(self) -> bool:
        a = self.actual_commit()
        return bool(a) and a.startswith(self.commit)

    def dict(self) -> Dict[str, Any]:
        return {**asdict(self), "present": self.present,
                "pinned": self.pinned(), "actual_commit": self.actual_commit()}


CORPORA: List[Corpus] = [
    Corpus(
        name="BenchmarkJava", role="development",
        repo="https://github.com/OWASP-Benchmark/BenchmarkJava",
        commit="77b68fbaacb504961d3626a03938d50aae2685dc",
        languages=["java"],
        ground_truth="expectedresults-1.2.csv, shipped with the corpus",
        note="Tuned against across three cycles. Results here are a fit measure, "
             "not a generalisation measure. AND NARROWER THAN THAT: measured "
             "2026-08-21, 2 of its 7,622 flows are interprocedural (0.0%). It "
             "reaches 93.4% file coverage entirely through intra-procedural "
             "taint, because its source and sink sit in the same method. It "
             "measures intra-procedural taint and nothing else, and NO decision "
             "about interprocedural work may be validated on it. The 91.0% "
             "combined figure was never wrong and was never evidence of "
             "whole-program capability."),
    Corpus(
        name="spring-security-samples", role="validation",
        repo="https://github.com/spring-projects/spring-security-samples",
        commit="472a9b7", languages=["java"],
        ground_truth="none; used for guard-extraction behaviour, not for "
                     "vulnerability scoring",
        note="Canonical Spring Security guard idioms."),
    Corpus(
        name="spring-petclinic", role="validation",
        repo="https://github.com/spring-projects/spring-petclinic",
        commit="88e37c1", languages=["java"],
        ground_truth="none; a real application with few controls",
        note="Negative control: a normal application must not light up."),
    Corpus(
        name="webgoat", role="validation",
        repo="https://github.com/WebGoat/WebGoat",
        commit="7517acc", languages=["java"],
        ground_truth="none; deliberately vulnerable, used for guard precision",
        note="Rich in guard-lookalike strings; catches keyword matching."),
    Corpus(
        name="juliet", role="validation",
        repo="https://github.com/find-sec-bugs/juliet-test-suite",
        commit="b2c6df37", languages=["java"],
        ground_truth="method-name convention: bad() is vulnerable, good*() is "
                     "safe. Documented by NIST and stable across the suite.",
        subset="every 7th file per CWE after sorting by path; no seed, fully "
               "reproducible",
        note="WAS the blind holdout; RECLASSIFIED to validation on 2026-08-19. "
             "Its cases influenced product changes -- the non-HTTP source "
             "families, interprocedural parameter summaries and the graph-hole "
             "classification were all added after reading its structure -- so "
             "its numbers can no longer be read as blind. Kept as validation "
             "because it is large, labelled and still catches regressions. "
             "Measured 2026-08-21: 71.5% of its flows are interprocedural "
             "(14,142 of 19,784), above VulnerableApp's 61.9%, so it DOES "
             "exercise the join and can validate summary construction. Caveat: "
             "only 4.1% of its symbols carry a summary, so a few shapes serve "
             "many joins -- improving it here may improve one shape rather than "
             "the diversity real code presents."),

    Corpus(
        name="securibench-micro", role="validation",
        repo="https://github.com/too4words/securibench-micro",
        commit="6a5a724", languages=["java"],
        ground_truth="@servlet vuln_count = \"N\" in each test class's Javadoc; "
                     "the corpus's own documented convention",
        subset="all 125 test classes",
        note="CONSUMED as a holdout on 2026-08-19 and reclassified to "
             "validation. Two reasons, both disqualifying: its results were "
             "read and reported, and it is too imbalanced to measure the gate "
             "that matters -- 109 vulnerable to 15 clean, so one false "
             "positive moves FPR by 6.7 points and the <=10% gate is 1.5 cases "
             "wide. Choosing a recall-heavy benchmark as the blind holdout was "
             "a design error."),

    Corpus(
        name="vulnerableapp", role="diagnostic",
        consumed_on="2026-08-20", former_role="holdout",
        repo="https://github.com/SasanLabs/VulnerableApp",
        commit="fd46c7f", languages=["java"],
        ground_truth="@VulnerableAppRequestMapping marks a route level; "
                     "@AttackVector on the same method marks it vulnerable. "
                     "Absence of @AttackVector on a mapped level is the "
                     "corrected control. The corpus's own annotations.",
        subset="166 route levels across 23 files",
        note="SEALED 2026-08-19 replacing securibench-micro, and SPENT "
             "2026-08-20. It has been scanned in full, its 8.3% combined "
             "recall read and published, twenty of its findings frozen into "
             "evidence/E5-PACKAGE.md, independently adjudicated, and Stage 1 "
             "fixes chosen because of them. The registry previously said "
             "'never inspected beyond counting its labels; never scanned' -- "
             "that statement was false by the time anyone read it and is "
             "removed rather than softened. Treat exactly like development: "
             "any number from it is a fit measure. The 8.3% figure remains "
             "quotable as the state at the moment of unsealing, but nothing "
             "measured after 2026-08-20 generalises. A replacement holdout is "
             "required before any new generalisation claim -- see "
             "evidence/HOLDOUT-2-PROTOCOL.md."),

    Corpus(
        name="nodegoat", role="validation",
        repo="https://github.com/OWASP/NodeGoat",
        commit="c5cb68a", languages=["javascript"],
        ground_truth="none; OWASP Top 10 vulnerabilities documented in the "
                     "tutorial, not per-case labels",
        note="Cross-language coverage check. PRISM claims Node support; without "
             "a Node corpus that claim rested on fixtures alone."),
]

BY_NAME = {c.name: c for c in CORPORA}
BY_ROLE = {r: [c for c in CORPORA if c.role == r] for r in ROLES}


def manifest() -> Dict[str, Any]:
    body = {"corpora": [c.dict() for c in CORPORA], "roles": list(ROLES)}
    body["digest"] = hashlib.sha256(
        json.dumps(body, sort_keys=True).encode()).hexdigest()
    return body


def check() -> List[str]:
    """Problems that would make a measurement unreproducible."""
    out = []
    for c in CORPORA:
        if not c.present:
            out.append(f"{c.name}: not present at {c.path}")
        elif not c.pinned():
            out.append(f"{c.name}: at {c.actual_commit()[:12]}, pinned to "
                       f"{c.commit}")
    return out
