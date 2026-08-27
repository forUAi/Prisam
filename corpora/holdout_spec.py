"""Frozen evaluation configuration for the replacement blind holdout.

A holdout is not just a corpus. If the scorer, the class-family mapping, the
exclusions, the deduplication rule or the confidence thresholds can move between
sealing and unsealing, then the number that comes out at the checkpoint is not a
measurement of the product -- it is a measurement of whatever the scoring code
happened to be that day. VulnerableApp was sealed without freezing any of these,
and the consequence was visible immediately: its finding count moved 103 -> 92
purely because a deduplication change landed eighteen minutes after the evidence
package was frozen.

Everything here is therefore data, hashed into the sealed manifest. Changing any
value changes the spec digest, which invalidates the seal -- loudly, at the
moment of comparison, rather than silently.

Nothing in this module inspects a candidate repository. It states requirements.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Tuple

SPEC_VERSION = "prism-holdout-spec/2"

# --------------------------------------------------------------------------- #
# What a candidate must be, stated WITHOUT looking at any candidate
# --------------------------------------------------------------------------- #
#: Requirements a custodian checks mechanically. Written before any candidate is
#: named, so that "does it qualify?" is a property of the rule and not of taste.
CANDIDATE_REQUIREMENTS: Dict[str, str] = {
    "not_previously_used":
        "The repository must not appear in corpora/datasets.py at any role, and "
        "must not be a fork, subset, superset or regenerated variant of one. "
        "BenchmarkJava, juliet, securibench-micro, webgoat, spring-petclinic, "
        "spring-security-samples, nodegoat and vulnerableapp are all excluded.",
    "machine_derivable_ground_truth":
        "Labels must follow a rule that can be re-derived from the repository "
        "itself -- an annotation, a naming convention, a shipped CSV, or a "
        "vulnerable/fixed commit pair. No hand labelling, so the ground truth "
        "can be regenerated and checksummed.",
    "paired_revisions_preferred":
        "Prefer vulnerability/fix pairs: the same code at a vulnerable revision "
        "and at its fix. A pair yields a matched positive and negative for the "
        "same construct, which is the only way an FPR means anything. Where no "
        "pair exists, the corpus must carry an explicit negative class.",
    "powered_negative_class":
        "At least 40 negatives. securibench-micro had 15, which made a 10% FPR "
        "gate 1.5 cases wide -- one false positive moved the metric by 6.7 "
        "points. Below 40 the gate cannot distinguish a real regression from "
        "sampling noise.",
    "real_application_shape":
        "At least one candidate must be an application rather than a suite of "
        "micro-tests: framework wiring, dependency injection, configuration and "
        "cross-file call chains. Micro-tests do not exercise the interprocedural "
        "path, which is where PRISM's measured link rate is ~12%.",
    "language_coverage":
        "PRISM claims Java, Node, Go and Python. The holdout must cover at "
        "least two of those, and must include at least one language other than "
        "Java, or a 'generalisation' claim is a claim about Java only.",
    "size_bound":
        "Between 2k and 500k LOC per candidate. Below 2k there is nothing to "
        "generalise from; above 500k a single scan stops being cheap enough to "
        "run at every checkpoint.",
    "license_permits_local_analysis":
        "An OSI-approved licence. PRISM only reads the source, but the corpus "
        "manifest is published.",
    "public_and_pinnable":
        "Publicly reachable at an immutable commit SHA, so an outside party can "
        "reproduce the seal.",
}

#: How the custodian chooses, so that selection is a rule rather than judgement.
#: Applied AFTER filtering by CANDIDATE_REQUIREMENTS.
SELECTION_RULE = (
    "1. The custodian assembles a candidate pool from a source the implementation "
    "session has not read.\n"
    "2. Discard every candidate failing any CANDIDATE_REQUIREMENTS check.\n"
    "3. Sort the survivors by sha256(repo_url + '@' + commit), ascending. This is "
    "a fixed function of the candidates themselves -- no seed, no discretion, and "
    "reproducible by anyone holding the same pool.\n"
    "4. Take the first candidate for each required language, then continue down "
    "the ordering until the negative-class floor of 40 is met in aggregate.\n"
    "5. Record the ENTIRE pool in the manifest, including rejected candidates and "
    "the requirement each failed. A selection rule whose inputs are not published "
    "cannot be checked."
)

# --------------------------------------------------------------------------- #
# Frozen scoring configuration
# --------------------------------------------------------------------------- #
#: PRISM class id -> the vulnerability family it is allowed to score against.
#: Frozen so that "we widened the mapping" cannot masquerade as "recall improved".
CLASS_FAMILY_MAP: Dict[int, str] = {
    1: "sqli", 2: "nosqli", 3: "ldapi", 4: "cmdi", 5: "xpathi",
    6: "header_injection", 8: "xss", 12: "authz", 10: "authz",
    17: "pathtraver", 18: "csrf", 20: "clickjacking", 21: "crypto",
    22: "secret", 23: "upload", 25: "crypto_inventory", 27: "authn",
    28: "securecookie", 33: "trustbound", 39: "cors", 40: "csp",
    43: "deserialization", 48: "rate_limit", 58: "ssrf",
}

#: Findings PRISM emits that are NOT application defects and must never enter a
#: detection metric in either direction. Kept as data so the exclusion list is
#: auditable rather than scattered through the scorer.
SCORING_EXCLUSIONS: Dict[str, str] = {
    "class:46": "graph reachability -- a scanner self-diagnostic, not an "
                "application defect. Belongs in the coverage channel.",
    "class:25": "cryptographic inventory (CBOM) -- an inventory statement, not "
                "a detection. Scored separately if at all.",
    "disposition:coverage_gap": "by definition not a finding.",
    "tier:baseline-expectation": "absence-of-expected-control findings are "
                                 "scored as a separate family; they have no "
                                 "per-case ground truth in a vuln/fix corpus.",
}

#: Deduplication, frozen. `alternate_paths` merging changed the visible count on
#: VulnerableApp by 11 rows between two commits eighteen minutes apart.
DEDUP_RULE = {
    "key": ["class_id", "loc.file", "loc.line", "sink_id"],
    "merge_into_alternate_paths": True,
    "invariant": "raw = visible + merged. Any run whose accounting fails this "
                 "invariant is void, not rounded.",
}

#: Confidence and disposition thresholds, frozen.
THRESHOLDS = {
    "drop_below_priority": 0.12,
    "blocking_min_confidence": 0.60,
    "blocking_requires": ["proof_verdict", "no_unresolved_edges",
                          "no_assumed_propagation", "resolved_boundary"],
}

#: Declared BEFORE the seal. Written here so it cannot be adjusted after seeing
#: a result. These are the numbers the checkpoint is allowed to conclude from.
PREDECLARED_GATES = {
    "blocking_fpr_max": 0.10,
    "blocking_fpr_target": 0.05,
    "investigative_coverage_recall_floor": 0.35,
    "note": "The floor is deliberately far below the 85.9% measured on the "
            "tuned development corpus and modestly above the 8.3% measured on "
            "VulnerableApp at unsealing. Setting it near either number would "
            "make the gate a restatement of what is already known.",
}

#: How many times this holdout may be consulted before it is spent.
CONSULTATION_BUDGET = 1


#: The ONLY languages that may satisfy the coverage quota.
#:
#: The previous list admitted php, ruby, c, cpp, csharp, rust and scala, so a
#: Ruby-and-PHP holdout satisfied "two languages, at least one non-Java" while
#: PRISM has no extractor grammar, no sink rules and no framework rules for
#: either. Measuring generalisation on languages the product does not claim
#: measures nothing; it would have produced a recall figure near zero and
#: attributed it to PRISM rather than to the corpus.
SUPPORTED_LANGUAGES: Dict[str, str] = {
    # alias -> canonical
    "java": "java", "kotlin": "java", "kt": "java",
    "javascript": "javascript", "js": "javascript", "node": "javascript",
    "nodejs": "javascript", "typescript": "javascript", "ts": "javascript",
    "go": "go", "golang": "go",
    "python": "python", "py": "python", "python3": "python",
}


def canonical_language(name: str) -> str:
    """Canonical PRISM language for a dataset's label, or "" if unsupported."""
    return SUPPORTED_LANGUAGES.get(str(name or "").strip().lower(), "")


def required_languages() -> Tuple[str, ...]:
    return ("java", "javascript", "go", "python")


#: The numeric quotas. These were previously constants inside
#: tools/holdout2_select.py, which meant they were NOT part of the spec digest:
#: lowering MIN_NEGATIVES from 40 to 20 would not have voided a seal, and a
#: "frozen" quota that can move after a result is seen is not frozen. They live
#: here so any change to them changes the digest and invalidates the seal.
MIN_NEGATIVES = 40
MIN_LANGUAGES = 2
MIN_LOC = 2_000
MAX_LOC = 500_000
MIN_APPLICATION_LOC = 10_000

QUOTAS = {
    "min_negatives": MIN_NEGATIVES,
    "min_supported_languages": MIN_LANGUAGES,
    "min_loc": MIN_LOC,
    "max_loc": MAX_LOC,
    "min_application_loc": MIN_APPLICATION_LOC,
}

#: Counts that appear in the spec, the handoff and commit messages, and must not
#: be mistaken for a holdout's candidate count by the leak check.
PUBLISHED_COUNTS = frozenset(
    {str(v) for v in QUOTAS.values()} | {"0", "1", "2"})


#: How a location is derived when the dataset does not supply one.
#:
#: Frozen here, before any dataset is precommitted, because a rule invented
#: after seeing candidates is a rule chosen to fit them. Many CVE datasets carry
#: repo + vulnerable commit + fix commit and no file path, and without a path an
#: assertion is unlocated: excluded from targeted gating, which makes the whole
#: run invalid. The fix commit does contain the answer -- but only sometimes,
#: and the rule must say when.
#:
#: A fix commit that touches exactly ONE source file in a supported language
#: identifies that file. That is a fact about the commit, not a guess. If it
#: touches several, choosing one would be a guess, and the candidate is rejected
#: rather than assigned a convenient location -- refill then takes a
#: replacement from the frozen ordering.
LOCATION_DERIVATION = {
    "rule": "single_changed_source_file",
    "applies_when": "the index supplies no `path` for the case",
    "procedure":
        "git diff --name-only <vuln_commit>..<fix_commit> in the checkout, "
        "restricted to source files in PRISM's supported languages (test, "
        "vendored, generated and non-source paths excluded). Exactly one "
        "remaining file gives the path. Within that file, exactly one changed "
        "hunk additionally gives a line and precision 'line'; more than one hunk "
        "gives precision 'file' and no line.",
    "ambiguous_outcome":
        "REJECTED with reason `location_underivable`. Never assigned a location. "
        "Zero changed source files is equally ambiguous and equally rejected.",
    "precision_recorded": ["line", "file"],
    "note":
        "A file-level location is a real location, not a guess: it says the "
        "defect is in this file. It is weaker than a line and is recorded as "
        "such so a reader can tell the two apart.",
    #: Extensions considered source for this purpose. Deliberately narrower than
    #: the scanner's own set: a fix that only touches build files or resources
    #: does not identify a code location.
    "source_extensions": [".java", ".kt", ".js", ".jsx", ".ts", ".tsx", ".go",
                          ".py"],
    "excluded_path_patterns": [
        "(^|/)(test|tests|spec|specs|__tests__|testdata|fixtures?)(/|$)",
        "(^|/)(node_modules|vendor|third_party|generated|dist|build|target)(/|$)",
        r"(Test|Tests|Spec)\.[A-Za-z]+$", r"_test\.[A-Za-z]+$",
        r"\.min\.js$", r"\.pb\.go$", r"_pb2\.py$",
    ],
}


#: What happens when `measure` rejects a candidate after checkout.
#:
#: Rejection was previously terminal: the pool shrank, quotas were never
#: rechecked, and a holdout could be sealed with thirty-one negatives after
#: being selected with forty. Refill is declared HERE, before any real candidate
#: is inspected, so that taking more candidates cannot become a way to reach a
#: preferred set.
REFILL_RULE = {
    "policy": "deterministic_next_in_ordering",
    "description":
        "When a selected candidate is rejected at measure time, the next "
        "eligible candidate in the frozen sha256(repo@vuln_commit) ordering "
        "that is not already selected is taken, and the quotas are recomputed. "
        "Repeated until every quota is met or the eligible pool is exhausted. "
        "The custodian never chooses the replacement and never sees it before "
        "the rule picks it.",
    "max_rounds": 10,
    "on_exhaustion":
        "The selection is reported UNMET and cannot be sealed. Widening the "
        "index requires a new precommitment, which is recorded.",
}


@dataclass
class HoldoutSpec:
    version: str = SPEC_VERSION
    candidate_requirements: Dict[str, str] = field(
        default_factory=lambda: dict(CANDIDATE_REQUIREMENTS))
    selection_rule: str = SELECTION_RULE
    class_family_map: Dict[int, str] = field(
        default_factory=lambda: dict(CLASS_FAMILY_MAP))
    scoring_exclusions: Dict[str, str] = field(
        default_factory=lambda: dict(SCORING_EXCLUSIONS))
    dedup_rule: Dict = field(default_factory=lambda: json.loads(json.dumps(DEDUP_RULE)))
    thresholds: Dict = field(default_factory=lambda: json.loads(json.dumps(THRESHOLDS)))
    gates: Dict = field(default_factory=lambda: json.loads(json.dumps(PREDECLARED_GATES)))
    consultation_budget: int = CONSULTATION_BUDGET
    supported_languages: Dict[str, str] = field(
        default_factory=lambda: dict(SUPPORTED_LANGUAGES))
    refill_rule: Dict = field(default_factory=lambda: json.loads(json.dumps(REFILL_RULE)))
    quotas: Dict = field(default_factory=lambda: dict(QUOTAS))
    location_derivation: Dict = field(
        default_factory=lambda: json.loads(json.dumps(LOCATION_DERIVATION)))
    #: Hashes of the ground-truth and scoring modules. Either changing changes
    #: the spec digest, which voids a seal -- a scorer that can move after a
    #: result is seen is not a measurement.
    groundtruth_digest: str = ""
    scorer_digest: str = ""

    def canonical(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    def digest(self) -> str:
        return hashlib.sha256(self.canonical().encode()).hexdigest()


def _module_digest(name: str) -> str:
    import os
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), name)
    try:
        with open(p, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:32]
    except OSError:
        return ""


SPEC = HoldoutSpec(groundtruth_digest=_module_digest("holdout_groundtruth.py"),
                   scorer_digest=_module_digest("holdout_score.py"))


def spec_digest() -> str:
    return SPEC.digest()
