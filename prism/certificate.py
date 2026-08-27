"""Coverage certificates: versioned, hash-verifiable, and diffable.

The certificate -- not the findings list -- is the product artifact. A findings
list answers "what did you find"; a certificate answers "what did you look at,
with what evidence, and what did you *not* look at", which is the question an
auditor actually has and the only one that makes an empty result meaningful.

Three properties this module adds to the body `report.certificate()` builds:

* **Pinned.** Every version that could change a verdict is recorded: rule set,
  IR schema, extractor fingerprint, taxonomy, model, executor and protocol,
  benchmark corpus. A certificate that does not say which rules produced it
  cannot be compared with one produced by different rules.
* **Verifiable.** Canonical serialisation plus SHA-256, and an optional HMAC
  signature. Verification recomputes rather than trusting the stored value, so
  an edited certificate fails.
* **Diffable.** Two certificates reduce to per-class transitions, so a reviewer
  sees "class 17 went from analysed to partial because a parser was lost", not
  a JSON blob that changed.

Every one of the 86 classes appears exactly once, in exactly one state.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

CERTIFICATE_FORMAT = "prism-coverage-certificate/2"

#: One of these, per class, per certificate. No class may be absent, and none
#: may carry two.
CLASS_STATES = ("findings", "not-applicable", "partial", "analysed",
                "runtime-required",
                # Initialisation or a required stage failed. Distinct from
                # `partial`, which means "analysed, with named holes":
                # `incomplete` means the analysis did not run at all.
                "incomplete")

#: Evidence tiers a class may cite, ordered strongest first. `runtime-required`
#: means the evidence does not exist yet, not that the class is clean.
EVIDENCE_TIERS = ("structural-proof", "shimmed-execution", "model-assisted",
                  "static-inference", "convention-anomaly",
                  "baseline-expectation", "runtime-required")


def _canonical(obj: Any) -> str:
    """Byte-stable serialisation. Key order and separators must not drift."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def digest(obj: Any) -> str:
    return hashlib.sha256(_canonical(obj).encode()).hexdigest()


# --------------------------------------------------------------------------- #
# Version pinning
# --------------------------------------------------------------------------- #
def versions(res=None, *, benchmark: str = "",
             executor: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Everything whose change could change a verdict."""
    from . import __version__
    from . import protocol as _proto
    from .pipeline import CACHE_VERSION
    from .taxonomy import TAXONOMY

    rules_hash = _module_hash("rules")
    out = {
        "prism": __version__,
        "certificate_format": CERTIFICATE_FORMAT,
        "rule_set": rules_hash,
        "ir_schema": _module_hash("model"),
        "extractor": CACHE_VERSION,
        "taxonomy": {"classes": len(TAXONOMY), "hash": _module_hash("taxonomy")},
        "analysis_registry": _module_hash("registry"),
        "coverage_ledger": _module_hash("ledger"),
        "query_engine": _module_hash("queries"),
        "oracles": _module_hash("prove"),
        "protocol": _proto.PROTOCOL_VERSION,
        "executor": executor or {"name": "none", "version": "",
                                 "image": "", "status": "executor_unavailable"},
        "model": {"adapter": "null", "provider_state": "contract_tested",
                  "real_calls": 0},
        "benchmark": benchmark or "not-measured-in-this-run",
    }
    if res is not None:
        out["model"] = {
            "adapter": res.stats.get("llm_adapter", "null"),
            "provider_state": ("contract_tested"
                               if res.stats.get("llm", {}).get("llm_calls", 0) == 0
                               else "integration-tested"),
            "real_calls": res.stats.get("llm", {}).get("llm_calls", 0),
        }
        ex = res.stats.get("executor") or {}
        if ex:
            out["executor"] = {
                "name": ex.get("production_executor", "crucible"),
                "version": "", "image": "",
                "status": ex.get("runtime_status", "executor_unavailable"),
            }
    return out


def _module_hash(name: str) -> str:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), f"{name}.py")
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:16]
    except OSError as e:  # prism: observable-via the 'unreadable:' marker embedded in the returned value
        return f"unreadable:{type(e).__name__}"


# --------------------------------------------------------------------------- #
# Build / sign / verify
# --------------------------------------------------------------------------- #
def finalise(body: Dict[str, Any], res=None, *, benchmark: str = "",
             key: Optional[bytes] = None) -> Dict[str, Any]:
    """Attach versions, evidence summary, digest, and an optional signature."""
    cert = dict(body)
    cert["format"] = CERTIFICATE_FORMAT
    cert["versions"] = versions(res, benchmark=benchmark)
    cert["evidence_summary"] = _evidence_summary(cert)
    cert["completeness"] = completeness(cert)
    cert.pop("digest", None)
    cert.pop("signature", None)
    cert["digest"] = digest(cert)
    if key:
        if len(key) < 16:
            raise ValueError(
                "PRISM_CERT_KEY is shorter than 16 bytes. A short key makes the "
                "signature field decorative, and a decorative signature is worse "
                "than none because a reader treats it as provenance.")
        cert["signature"] = {
            "alg": "HMAC-SHA256",
            "value": hmac.new(key, cert["digest"].encode(),
                              hashlib.sha256).hexdigest(),
            # Stated on the artifact so a reader cannot infer more than it
            # supports. HMAC is symmetric: anyone who can verify can also forge.
            "proves": "the certificate has not been altered since it was "
                      "produced by a holder of the shared key",
            "does_not_prove": "provenance to a third party. HMAC is symmetric, "
                              "so any verifier can also produce a valid "
                              "signature. Attribution to a specific producer "
                              "requires asymmetric signing, which PRISM does "
                              "not implement.",
        }
    else:
        cert["signature"] = {
            "alg": "none",
            "proves": "nothing. The digest still detects accidental or "
                      "unsigned modification, because verification recomputes "
                      "it rather than trusting the stored value.",
        }
    return cert


#: A certificate must never imply a complete analysis while any of these hold.
COMPLETENESS_BLOCKERS = (
    "initialization_incomplete", "required_capability_missing",
    "parser_unavailable", "sql_oracle_unavailable", "detector_raised",
    "implausible_extraction", "budget_exhausted", "stage_skipped",
)


def completeness(cert):
    """Whether this certificate may be read as a complete analysis, and why not.

    Presence of findings is not the question. The question is whether every
    stage PRISM claims to run actually ran over everything it claims to cover.
    """
    reasons = []
    if cert.get("initialization_incomplete"):
        reasons.append("initialisation failed: a required capability was missing")
    for d in (cert.get("diagnostics") or []):
        if d.get("kind") in COMPLETENESS_BLOCKERS:
            reasons.append(f"{d['kind']}: {(d.get('message') or '')[:120]}")
        elif d.get("severity") == "error":
            reasons.append(f"{d.get('kind')}: error-severity diagnostic")
    if cert.get("analysis_degraded"):
        reasons.append("analysis degraded: some facts were not extracted")
    for st in (cert.get("stages_skipped") or []):
        reasons.append(f"stage did not run: {st}")
    if cert.get("budget_exhausted"):
        reasons.append("a budget was exhausted before analysis finished")
    g = cert.get("graph") or {}
    strict = g.get("edge_resolution_rate_strict")
    if strict is not None and strict < 0.95:
        reasons.append(
            f"graph incomplete: strict call-edge resolution {strict:.1%} is "
            f"below the 95% target")
    if g.get("unresolved_boundaries"):
        reasons.append(f"{g['unresolved_boundaries']} untrusted source(s) with "
                       f"no resolvable trust boundary")
    for c in cert.get("classes", []):
        if c.get("status") == "runtime-required":
            reasons.append("runtime evidence unavailable for at least one class")
            break
    ledger = cert.get("coverage_ledger") or {}
    if cert.get("analysis_id"):
        try:
            from .ledger import COMPLETENESS_DIMENSIONS, LEDGER_SCHEMA
            dimensions = ledger.get("dimensions") or {}
            if ledger.get("schema") != LEDGER_SCHEMA:
                reasons.append("coverage ledger schema is missing or incompatible")
            if set(dimensions) != set(COMPLETENESS_DIMENSIONS):
                reasons.append("coverage ledger does not contain exactly the six "
                               "canonical completeness dimensions")
            for name in COMPLETENESS_DIMENSIONS:
                dimension = dimensions.get(name) or {}
                if not dimension.get("complete"):
                    reasons.append(
                        "coverage ledger %s completeness is false (%s/%s classes complete)" %
                        (name, dimension.get("complete_classes", 0),
                         dimension.get("total_classes", "?")))
        except Exception as exc:
            reasons.append("coverage ledger completeness could not be validated: %s" % exc)
    seen, ordered = set(), []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            ordered.append(r)
    return {
        "complete_analysis": not ordered,
        "reasons_incomplete": ordered,
        "note": ("This certificate may be read as a complete analysis."
                 if not ordered else
                 "This certificate must NOT be read as a complete analysis. "
                 "Absence of findings in the affected scope is not evidence of "
                 "their absence."),
    }


def _evidence_summary(cert: Dict[str, Any]) -> Dict[str, Any]:
    """Which evidence tiers actually carried this certificate.

    A certificate that does not distinguish deterministic evidence from a model's
    opinion is not auditable.
    """
    tiers: Dict[str, int] = {}
    for c in cert.get("classes", []):
        for t in c.get("evidence_tiers", []) or []:
            tiers[t] = tiers.get(t, 0) + 1
    states: Dict[str, int] = {}
    for c in cert.get("classes", []):
        states[c.get("status", "?")] = states.get(c.get("status", "?"), 0) + 1
    return {
        "by_evidence_tier": tiers,
        "by_state": states,
        "deterministic_only": not tiers.get("model-assisted"),
        "runtime_evidence_present": bool(tiers.get("shimmed-execution")),
        "classes_with_uncertainty": sum(
            1 for c in cert.get("classes", []) if c.get("uncertainty")),
    }


def verify(cert: Dict[str, Any], key: Optional[bytes] = None) -> List[str]:
    """Problems with this certificate. Empty means it verifies.

    Recomputes rather than trusting the stored digest, so an edited certificate
    fails even though its own digest field is self-consistent.
    """
    problems: List[str] = []
    if cert.get("format") != CERTIFICATE_FORMAT:
        problems.append(f"unknown certificate format {cert.get('format')!r}")
    stated = cert.get("digest")
    if not stated:
        problems.append("certificate carries no digest")
    else:
        body = {k: v for k, v in cert.items() if k not in ("digest", "signature")}
        if digest(body) != stated:
            problems.append("digest mismatch: the certificate has been altered "
                            "since it was produced")
    sig = cert.get("signature") or {}
    if key:
        if sig.get("alg") in (None, "none") or not sig.get("value"):
            problems.append("a key was supplied but the certificate is unsigned")
        elif not hmac.compare_digest(
                sig.get("value", ""),
                hmac.new(key, str(stated).encode(), hashlib.sha256).hexdigest()):
            problems.append("signature does not verify")
    elif sig.get("value"):
        # A signature nobody checked is not evidence. Say so rather than letting
        # the presence of the field imply verification happened.
        problems.append(
            "certificate carries a signature but no key was supplied to verify "
            "it; the signature field has not been checked")
    problems += _state_problems(cert)
    problems += _ledger_problems(cert)
    comp = cert.get("completeness")
    if comp is None:
        problems.append("certificate carries no completeness assessment")
    else:
        recomputed = completeness(cert)
        if recomputed["complete_analysis"] != comp.get("complete_analysis"):
            problems.append(
                "completeness claim does not match the certificate contents: "
                f"stored {comp.get('complete_analysis')}, recomputed "
                f"{recomputed['complete_analysis']}")
    if cert.get("initialization_incomplete"):
        bad = [c["id"] for c in cert.get("classes", [])
               if c.get("status") in ("analysed", "findings", "not-applicable")]
        if bad:
            problems.append(
                f"initialisation was incomplete but {len(bad)} classes still "
                f"claim a completed state")
    return problems


def _ledger_problems(cert: Dict[str, Any]) -> List[str]:
    """Validate the portable commitment for ledger-backed certificates."""
    if not cert.get("analysis_id"):
        return []
    from .ledger import (COMPLETENESS_DIMENSIONS, LEDGER_SCHEMA,
                         coverage_snapshot_digest)
    from .taxonomy import TAXONOMY

    out: List[str] = []
    ledger = cert.get("coverage_ledger")
    if not isinstance(ledger, dict) or not ledger:
        return ["ledger-backed certificate carries no coverage ledger snapshot"]
    if ledger.get("schema") != LEDGER_SCHEMA:
        out.append("coverage ledger schema does not match this verifier")
    if ledger.get("analysis_id") != cert.get("analysis_id"):
        out.append("coverage ledger analysis identity does not match certificate")
    if ledger.get("artifact_id") != cert.get("artifact_id"):
        out.append("coverage ledger artifact identity does not match certificate")
    commitment = ledger.get("commitment") or {}
    if commitment.get("artifact_id") != cert.get("artifact_id"):
        out.append("coverage ledger commitment is not bound to the certificate artifact")
    dimensions = ledger.get("dimensions")
    if not isinstance(dimensions, dict) or \
            set(dimensions) != set(COMPLETENESS_DIMENSIONS):
        out.append("coverage ledger must contain exactly the six canonical dimensions")
    else:
        for name in COMPLETENESS_DIMENSIONS:
            row = dimensions[name]
            if row.get("total_classes") != len(TAXONOMY):
                out.append("coverage ledger %s dimension has invalid taxonomy total" % name)
            for field in ("complete_classes", "exhaustive_classes"):
                value = row.get(field)
                if not isinstance(value, int) or not 0 <= value <= len(TAXONOMY):
                    out.append("coverage ledger %s %s is invalid" % (name, field))
    classes = ledger.get("classes")
    if not isinstance(classes, list) or \
            {row.get("class_id") for row in classes or []} != {
                item.id for item in TAXONOMY}:
        out.append("coverage ledger class projection does not cover taxonomy exactly")
    tables = commitment.get("tables")
    required_tables = {
        "repository_files", "universes", "universe_members",
        "fixed_point_rounds", "candidates",
        "evidence_packets", "events", "model_calls", "runtime_experiments",
        "memory_facts",
        "evaluation_observations",
    }
    if not isinstance(tables, dict) or set(tables) != required_tables:
        out.append("coverage ledger commitment does not bind every canonical table")
    else:
        for table, row in tables.items():
            if (not isinstance(row.get("count"), int) or row["count"] < 0 or
                    not re.fullmatch(r"[0-9a-f]{64}", str(row.get("root", "")))):
                out.append("coverage ledger table commitment is malformed: %s" % table)
    stated = ledger.get("snapshot_digest")
    if not stated or coverage_snapshot_digest(ledger) != stated:
        out.append("coverage ledger snapshot digest mismatch")
    return out


def _state_problems(cert: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    seen: Dict[int, str] = {}
    for c in cert.get("classes", []):
        cid = c.get("id")
        st = c.get("status")
        if cid in seen:
            out.append(f"class {cid} appears twice ({seen[cid]}, {st})")
        seen[cid] = st
        if st not in CLASS_STATES:
            out.append(f"class {cid} has unknown state {st!r}")
        if st == "analysed" and c.get("findings", 0) > 0:
            out.append(f"class {cid} is 'analysed' but reports "
                       f"{c['findings']} findings; it should be 'findings'")
    try:
        from .taxonomy import TAXONOMY
        missing = {v.id for v in TAXONOMY} - set(seen)
        if missing:
            out.append(f"{len(missing)} classes absent from the certificate: "
                       f"{sorted(missing)[:10]}")
    except Exception as e:  # prism: observable-via the problem appended to the returned list
        out.append(f"taxonomy unavailable for completeness check: {e}")
    return out


# --------------------------------------------------------------------------- #
# Diff
# --------------------------------------------------------------------------- #
@dataclass
class ClassDelta:
    class_id: int
    name: str
    was: str
    now: str
    findings_was: int = 0
    findings_now: int = 0
    reason: str = ""

    @property
    def regressed(self) -> bool:
        """Did coverage get weaker, or did findings appear?"""
        rank = {"findings": 0, "analysed": 1, "runtime-required": 2,
                "partial": 3, "not-applicable": 4}
        if self.now == "findings" and self.was != "findings":
            return True
        return rank.get(self.now, 9) > rank.get(self.was, 9)

    def dict(self) -> Dict[str, Any]:
        return {"class_id": self.class_id, "name": self.name, "was": self.was,
                "now": self.now, "findings_was": self.findings_was,
                "findings_now": self.findings_now, "reason": self.reason,
                "regressed": self.regressed}


def diff(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Per-class transitions between two certificates."""
    o = {c["id"]: c for c in old.get("classes", [])}
    n = {c["id"]: c for c in new.get("classes", [])}
    deltas: List[ClassDelta] = []
    for cid in sorted(set(o) | set(n)):
        a, b = o.get(cid), n.get(cid)
        if a is None:
            deltas.append(ClassDelta(cid, b.get("name", ""), "(absent)",
                                     b.get("status", ""), 0,
                                     b.get("findings", 0),
                                     "class added to the certificate"))
        elif b is None:
            deltas.append(ClassDelta(cid, a.get("name", ""),
                                     a.get("status", ""), "(absent)",
                                     a.get("findings", 0), 0,
                                     "class no longer certified"))
        elif (a.get("status") != b.get("status")
              or a.get("findings") != b.get("findings")):
            deltas.append(ClassDelta(cid, b.get("name", ""), a.get("status", ""),
                                     b.get("status", ""), a.get("findings", 0),
                                     b.get("findings", 0),
                                     b.get("reason", "")))
    vo, vn = old.get("versions", {}), new.get("versions", {})
    version_changes = {k: {"was": vo.get(k), "now": vn.get(k)}
                       for k in sorted(set(vo) | set(vn))
                       if vo.get(k) != vn.get(k)}
    return {
        "format": "prism-certificate-diff/1",
        "old_digest": old.get("digest", ""),
        "new_digest": new.get("digest", ""),
        "version_changes": version_changes,
        "comparable": not version_changes,
        "class_deltas": [d.dict() for d in deltas],
        "regressions": [d.dict() for d in deltas if d.regressed],
        "unchanged": len(set(o) & set(n)) - len(
            [d for d in deltas if d.was != "(absent)" and d.now != "(absent)"]),
        "note": ("A version change makes two certificates not directly "
                 "comparable: a class may move because the rules moved, not "
                 "because the code did."
                 if version_changes else
                 "Same rule set, IR schema, taxonomy, model and executor: "
                 "differences reflect the code."),
    }


def render_diff(d: Dict[str, Any]) -> str:
    L = [f"# Coverage certificate diff", "",
         f"- old digest: `{d['old_digest'][:16]}`",
         f"- new digest: `{d['new_digest'][:16]}`",
         f"- comparable: **{d['comparable']}** — {d['note']}", ""]
    if d["version_changes"]:
        L += ["## Version changes", "", "| component | was | now |", "|---|---|---|"]
        L += [f"| `{k}` | `{v['was']}` | `{v['now']}` |"
              for k, v in d["version_changes"].items()]
        L.append("")
    if d["regressions"]:
        L += [f"## Regressions ({len(d['regressions'])})", "",
              "| class | name | was | now | findings |", "|---|---|---|---|---|"]
        L += [f"| {r['class_id']} | {r['name']} | {r['was']} | {r['now']} | "
              f"{r['findings_was']} → {r['findings_now']} |"
              for r in d["regressions"]]
        L.append("")
    other = [x for x in d["class_deltas"] if not x["regressed"]]
    if other:
        L += [f"## Other changes ({len(other)})", "",
              "| class | name | was | now |", "|---|---|---|---|"]
        L += [f"| {x['class_id']} | {x['name']} | {x['was']} | {x['now']} |"
              for x in other]
    if not d["class_deltas"]:
        L.append("No class changed state.")
    return "\n".join(L)
