"""Executable ground truth for HOLDOUT-2, and the scan units it implies.

The previous check was `ground_truth_rule` being a non-empty string that was not
one of six literals. "banana" passed. That is a paper assertion: it records that
somebody typed something, and a holdout scored against it would be scored
against nothing.

Two things had to change together.

**Ground truth must be derivable and checkable.** Each rule below is code. It
takes a candidate record and produces `CaseAssertion`s, or it fails with a
reason. A candidate whose ground truth cannot be evaluated cannot be sealed.

**A fixed revision is not a safe repository.** The old design counted every
`fix_commit` as a negative and then never checked it out. Even had it done so,
scoring "no findings anywhere in the fixed repo" as TN would be wrong twice
over: the fix establishes that ONE vulnerability at ONE place is gone, and a
real application has other defects. So an assertion is targeted --
(unit, family, path) -- and scoring asks only about that family at that place.
Findings elsewhere are neither TP nor FP; they are counted and reported as
unscored, because silently discarding them would hide the bulk of the output.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

#: Vulnerability families a case may be labelled with. Frozen, and deliberately
#: the value set of holdout_spec.CLASS_FAMILY_MAP so a case can never be labelled
#: with something no PRISM class can ever produce.
FAMILIES = (
    "sqli", "nosqli", "ldapi", "cmdi", "xpathi", "header_injection", "xss",
    "authz", "pathtraver", "csrf", "clickjacking", "crypto", "secret",
    "upload", "crypto_inventory", "authn", "securecookie", "trustbound",
    "cors", "csp", "deserialization", "rate_limit", "ssrf",
)

#: CWE -> family. Datasets label with CWE; PRISM scores families. The mapping is
#: frozen here so it cannot be widened after a result is seen -- widening it is
#: the cheapest possible way to turn a false negative into a true positive.
CWE_TO_FAMILY: Dict[str, str] = {
    "CWE-89": "sqli", "CWE-943": "nosqli", "CWE-90": "ldapi",
    "CWE-77": "cmdi", "CWE-78": "cmdi", "CWE-643": "xpathi",
    "CWE-113": "header_injection", "CWE-79": "xss", "CWE-80": "xss",
    "CWE-285": "authz", "CWE-862": "authz", "CWE-863": "authz",
    "CWE-639": "authz", "CWE-22": "pathtraver", "CWE-23": "pathtraver",
    "CWE-352": "csrf", "CWE-1021": "clickjacking",
    "CWE-327": "crypto", "CWE-328": "crypto", "CWE-326": "crypto",
    "CWE-330": "crypto", "CWE-916": "crypto",
    "CWE-798": "secret", "CWE-259": "secret", "CWE-321": "secret",
    "CWE-434": "upload", "CWE-287": "authn", "CWE-306": "authn",
    "CWE-614": "securecookie", "CWE-1004": "securecookie",
    "CWE-501": "trustbound", "CWE-942": "cors", "CWE-1275": "csp",
    "CWE-502": "deserialization", "CWE-770": "rate_limit",
    "CWE-307": "rate_limit", "CWE-918": "ssrf",
}

#: How close a reported finding must be to the asserted location to count as
#: hitting it. A fix commit usually touches a few lines; a detector legitimately
#: anchors a line or two away (a sink line vs the statement that builds it).
#: Wide enough not to punish that, narrow enough that "somewhere in the file"
#: does not count.
LOCATION_TOLERANCE_LINES = 25


@dataclass(frozen=True)
class CaseAssertion:
    """One thing the ground truth claims, about one revision of one repository."""
    unit_id: str                 # case id + role, the scan unit this applies to
    case_id: str
    repo: str
    commit: str
    role: str                    # "vulnerable" | "fixed"
    family: str
    #: True when a finding of `family` at `path` SHOULD exist.
    expect_finding: bool
    path: str = ""               # repository-relative, "" when unknown
    line: int = 0
    #: "line" | "file" | "" -- how precisely the location is known. A file-level
    #: location is real but weaker, and a reader must be able to tell.
    location_precision: str = ""
    basis: str = ""              # how this assertion was derived

    def dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class DerivationResult:
    assertions: List[CaseAssertion] = field(default_factory=list)
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and bool(self.assertions)


# --------------------------------------------------------------------------- #
def _family_of(rec: Dict[str, object]) -> Tuple[str, str]:
    """(family, basis) or ("", reason). Explicit `family` wins over CWE."""
    fam = str(rec.get("family", "") or "").strip().lower()
    if fam:
        if fam not in FAMILIES:
            return "", f"family {fam!r} is not in the frozen family vocabulary"
        return fam, "explicit family column"
    cwe = str(rec.get("cwe", "") or "").strip().upper()
    if not cwe:
        return "", "neither `family` nor `cwe` is present, so no family can be derived"
    if cwe not in CWE_TO_FAMILY:
        return "", (f"{cwe} has no frozen family mapping; PRISM cannot be scored "
                    f"against a family it has no class for")
    return CWE_TO_FAMILY[cwe], f"CWE_TO_FAMILY[{cwe}]"


_SHA = re.compile(r"^[0-9a-f]{7,40}$")


def derive_vuln_fix_pair(rec: Dict[str, object],
                         checkout_root: str = "") -> DerivationResult:
    """The rule for a vulnerability/fix dataset.

    Produces TWO scan units from one case:

        <id>@vulnerable   repo at vuln_commit, expect a `family` finding
        <id>@fixed        repo at fix_commit,  expect NO `family` finding there

    The negative is targeted at the same family and, when the dataset supplies
    it, the same path. It is emphatically not "this repository is clean": the
    fix establishes that this defect is gone, nothing more.
    """
    case_id = str(rec.get("id", "")).strip()
    repo = str(rec.get("repo", "")).strip()
    v = str(rec.get("vuln_commit", "")).strip().lower()
    fx = str(rec.get("fix_commit", "")).strip().lower()
    if not case_id or not repo:
        return DerivationResult(error="id and repo are required")
    if not _SHA.match(v):
        return DerivationResult(error=f"vuln_commit {v!r} is not a commit sha")
    if not fx:
        return DerivationResult(
            error="vuln_fix_pair requires fix_commit; without it there is no "
                  "negative, and counting one anyway is how the previous design "
                  "reported forty negatives it had never scanned")
    if not _SHA.match(fx):
        return DerivationResult(error=f"fix_commit {fx!r} is not a commit sha")
    if v == fx:
        return DerivationResult(error="vuln_commit and fix_commit are identical")

    family, basis = _family_of(rec)
    if not family:
        return DerivationResult(error=basis)

    path = str(rec.get("path", "") or "").strip()
    try:
        line = int(rec.get("line", 0) or 0)
    except (TypeError, ValueError):
        line = 0

    prec = str(rec.get("location_precision", "") or
               ("line" if (path and line) else "file" if path else ""))
    return DerivationResult([
        CaseAssertion(f"{case_id}@vulnerable", case_id, repo, v, "vulnerable",
                      family, True, path, line, prec, f"vuln_fix_pair; {basis}"),
        CaseAssertion(f"{case_id}@fixed", case_id, repo, fx, "fixed",
                      family, False, path, line, prec,
                      f"vuln_fix_pair; {basis}; targeted negative -- asserts "
                      f"only that this family is absent here, not that the "
                      f"repository is clean"),
    ])


def derive_annotation(rec: Dict[str, object],
                      checkout_root: str = "") -> DerivationResult:
    """Corpus-annotated ground truth: a marker in the source names each case.

    Requires the checkout, because the assertion is derived from the repository
    rather than from the index. Validated at `measure` time, which is the first
    point at which the code exists on disk.
    """
    case_id = str(rec.get("id", "")).strip()
    marker = str(rec.get("annotation_marker", "") or "").strip()
    if not marker:
        return DerivationResult(
            error="annotation rule requires `annotation_marker` naming the "
                  "annotation that marks a vulnerable site")
    if not checkout_root or not os.path.isdir(checkout_root):
        return DerivationResult(error="annotation rule requires a checkout to "
                                      "derive from; not available yet")
    family, basis = _family_of(rec)
    if not family:
        return DerivationResult(error=basis)
    rx = re.compile(re.escape(marker))
    out: List[CaseAssertion] = []
    for dp, dn, fn in os.walk(checkout_root):
        dn[:] = [d for d in dn if d != ".git"]
        for f in fn:
            p = os.path.join(dp, f)
            try:
                with open(p, "rb") as fh:
                    text = fh.read(400_000).decode("utf8", "replace")
            except OSError:
                continue
            for i, ln in enumerate(text.splitlines(), 1):
                if rx.search(ln):
                    out.append(CaseAssertion(
                        f"{case_id}@vulnerable", case_id,
                        str(rec.get("repo", "")), str(rec.get("vuln_commit", "")),
                        "vulnerable", family, True,
                        os.path.relpath(p, checkout_root), i, "line",
                        f"annotation {marker!r}; {basis}"))
    if not out:
        return DerivationResult(error=f"annotation {marker!r} not found in the checkout")
    return DerivationResult(out)


def derive_location_from_diff(repo_dir: str, vuln_commit: str,
                              fix_commit: str) -> Tuple[str, int, str, str]:
    """(path, line, precision, reason) from the fix commit, or ("", 0, "", why).

    Implements holdout_spec.LOCATION_DERIVATION, frozen before any dataset is
    precommitted. A fix touching exactly one supported-language source file
    identifies that file -- a fact about the commit. Touching several would make
    any choice a guess, so nothing is returned and the caller rejects the
    candidate. A convenient location is worse than no location: it produces a
    targeted metric that is not targeted at anything.
    """
    from .holdout_spec import LOCATION_DERIVATION as LD

    def git(*args):
        return subprocess.run(["git", "-C", repo_dir, *args],
                              capture_output=True, text=True, timeout=120).stdout

    names = [x.strip() for x in
             git("diff", "--name-only", f"{vuln_commit}..{fix_commit}").splitlines()
             if x.strip()]
    if not names:
        return "", 0, "", ("the fix commit changes no files reachable from the "
                           "vulnerable commit; the range may be wrong")

    excl = [re.compile(p) for p in LD["excluded_path_patterns"]]
    exts = tuple(LD["source_extensions"])
    src = [n for n in names
           if n.lower().endswith(exts) and not any(rx.search(n) for rx in excl)]
    if len(src) != 1:
        return "", 0, "", (f"{len(src)} supported-language source file(s) changed "
                           f"({len(names)} files total); a single location cannot "
                           f"be identified without guessing")

    path = src[0]
    hunks = [ln for ln in
             git("diff", "-U0", f"{vuln_commit}..{fix_commit}", "--", path).splitlines()
             if ln.startswith("@@")]
    if len(hunks) == 1:
        m = re.search(r"@@\s*-(\d+)", hunks[0])
        if m:
            return (path, int(m.group(1)), "line",
                    "single changed source file, single changed hunk")
    return (path, 0, "file",
            f"single changed source file, {len(hunks)} changed hunk(s); "
            f"file-level location only")


#: Frozen registry. A candidate names one of these; anything else is refused.
GROUND_TRUTH_RULES = {
    "vuln_fix_pair": derive_vuln_fix_pair,
    "annotation": derive_annotation,
}


def derive(rec: Dict[str, object], checkout_root: str = "") -> DerivationResult:
    rule = str(rec.get("ground_truth_rule", "")).strip().lower()
    fn = GROUND_TRUTH_RULES.get(rule)
    if fn is None:
        return DerivationResult(
            error=f"ground_truth_rule {rule!r} is not one of "
                  f"{sorted(GROUND_TRUTH_RULES)}. A rule PRISM cannot execute "
                  f"cannot score anything.")
    return fn(rec, checkout_root)


def scan_units(assertions: Sequence[CaseAssertion]) -> Dict[str, Dict[str, object]]:
    """unit_id -> what to check out and scan. One entry per revision."""
    units: Dict[str, Dict[str, object]] = {}
    for a in assertions:
        u = units.setdefault(a.unit_id, {
            "unit_id": a.unit_id, "case_id": a.case_id, "repo": a.repo,
            "commit": a.commit, "role": a.role, "assertions": []})
        u["assertions"].append(a.dict())
    return units


def digest(assertions: Sequence[CaseAssertion]) -> str:
    body = "\n".join(
        f"{a.unit_id}|{a.commit}|{a.role}|{a.family}|{a.expect_finding}|"
        f"{a.path}|{a.line}"
        for a in sorted(assertions, key=lambda x: (x.unit_id, x.family, x.path)))
    return hashlib.sha256(body.encode()).hexdigest()
