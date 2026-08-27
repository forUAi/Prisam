"""Reporting: SARIF for tooling, markdown for humans, and the coverage certificate.

The certificate is the piece no swarm can produce. Every scanner reports what it
found; substantiating what it did *not* find -- with the carrier evidence behind
each N/A -- is what carries audit weight and what a per-class agent fleet
structurally cannot do, because it never knows what it missed.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from collections import Counter, defaultdict
from typing import Any, Dict, List, Sequence

from . import diagnostics as _D
from .model import ClassCoverage, Finding, ScanResult
from .taxonomy import BY_ID, TAXONOMY

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
               "low": "note", "info": "note"}


def to_sarif(res: ScanResult) -> Dict[str, Any]:
    rules, seen = [], set()
    for f in res.findings:
        if f.class_id in seen:
            continue
        seen.add(f.class_id)
        vc = BY_ID[f.class_id]
        rules.append({
            "id": f"PRISM-{vc.id:03d}",
            "name": vc.name.replace(" ", ""),
            "shortDescription": {"text": vc.name},
            "fullDescription": {"text": f"{vc.owasp} :: {vc.name}"},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(vc.severity, "warning")},
            "properties": {"owasp": vc.owasp, "tags": vc.tags or []},
        })
    results = []
    for f in res.findings:
        if f.suppressed:
            continue
        results.append({
            "ruleId": f"PRISM-{f.class_id:03d}",
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.title + (f"\n{f.detail}" if f.detail else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.loc.file},
                "region": {"startLine": max(1, f.loc.line)}}}],
            "partialFingerprints": {"prismFingerprint/v1": f.fingerprint},
            "properties": {
                "confidence": f.confidence, "evidenceTier": f.evidence_tier,
                "priority": f.priority, "impact": f.impact_score,
                "trace": f.trace, "remediation": f.remediation,
                "proof": f.proof or {},
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "PRISM", "informationUri": "https://internal/prism",
                                "version": "0.1.0", "rules": rules}},
            "results": results,
            "invocations": [{"executionSuccessful": True,
                             "properties": {"stats": res.stats}}],
        }],
    }


def certificate(res: ScanResult) -> Dict[str, Any]:
    """Signed, diffable per-class coverage record."""
    body = {
        "repo": res.repo,
        "frameworks": res.frameworks,
        "graph": res.stats.get("graph", {}),
        "classes": [{
            "id": c.class_id, "name": c.name, "owasp": c.owasp,
            "status": c.status, "reason": c.reason,
            "findings": c.findings, "carriers_found": c.carriers_found,
            "evidence": c.evidence,
            # Which evidence tiers carried this class, and everything that
            # widens its uncertainty. A certificate that cannot distinguish
            # deterministic evidence from a model's opinion is not auditable.
            "evidence_tiers": list(c.evidence_tiers),
            "uncertainty": list(c.uncertainty),
        } for c in res.coverage],
        "summary": res.stats.get("coverage_summary", {}),
        "limitations": _limitations(res),
    }
    body["boundaries"] = res.stats.get("graph", {}).get("boundaries", {})
    body["unresolved_boundaries"] = res.stats.get("graph", {}).get(
        "unresolved_boundaries", 0)
    body["diagnostics"] = res.stats.get("diagnostics", [])
    body["analysis_degraded"] = bool(res.stats.get("analysis_degraded"))
    body["initialization_incomplete"] = bool(
        res.stats.get("initialization_incomplete"))
    body["preflight"] = res.stats.get("preflight", {})
    body["dispositions"] = res.stats.get("dispositions", {})
    from . import tiers as _T
    body["coverage_gaps"] = _T.coverage_gaps(res)
    body["tier_contract"] = res.stats.get("tier_contract", {})
    body["stages_skipped"] = res.stats.get("stages_skipped", [])
    body["budget_exhausted"] = bool(res.stats.get("budget_exhausted"))
    body["lost_capabilities"] = res.stats.get("lost_capabilities", [])
    # Ledger-backed compilation binds the legacy class projection to the exact
    # subject and publishes six independent completeness dimensions. A regular
    # scan may omit this while migration is in progress; omission is not filled
    # with invented defaults.
    if res.stats.get("analysis_id"):
        body["analysis_id"] = res.stats["analysis_id"]
        body["artifact_id"] = res.stats.get("artifact_id", "")
        body["coverage_ledger"] = res.stats.get("coverage_ledger", {})
    body["digest"] = hashlib.sha256(
        json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
    return body


def _limitations(res: ScanResult) -> List[str]:
    out = []
    # Capability loss first: a short findings list means nothing until the
    # reader knows which analyses did not run.
    g0 = res.stats.get("graph", {})
    ub = g0.get("unresolved_boundaries") or 0
    if ub:
        out.append(
            f"{ub} untrusted source(s) could not be attached to a trust boundary. "
            f"Their flows are preserved and are NOT treated as dead code, but "
            f"their reachability is unknown rather than absent. Findings that "
            f"depend on reachability are correspondingly uncertain.")
    lost = res.stats.get("lost_capabilities") or []
    errs = [d for d in (res.stats.get("diagnostics") or [])
            if d.get("severity") == "error"]
    for d in errs:
        out.append(
            f"ANALYSIS DEGRADED -- {d['kind']}: {d['message']} "
            f"Affected: {', '.join(d.get('affects') or []) or 'n/a'}. "
            f"Remediation: {d.get('remediation') or 'n/a'} "
            f"Absence of findings in the affected scope is NOT evidence of "
            f"their absence.")
    if lost and not errs:
        out.append(f"Reduced coverage for: {', '.join(lost)}.")
    g = res.stats.get("graph", {})
    rate = g.get("edge_resolution_rate", 1.0)
    if rate < 0.9:
        out.append(
            f"Call-graph edge resolution is {rate:.0%} ({g.get('unresolved_edges')} unresolved "
            f"call sites). Interprocedural classes are correspondingly incomplete. This is the "
            f"dominant correctness risk in dependency-injected and dynamically dispatched code.")
    if res.stats.get("llm_adapter") == "null":
        out.append("Pass 6 (logic) did not run: no model adapter configured. Classes 14, 49, "
                   "50, 55, 56 are covered only by their static heuristics.")
    tiers = res.stats.get("by_evidence_tier", {})
    if tiers.get("baseline-expectation"):
        out.append(f"{tiers['baseline-expectation']} findings rest on stack-baseline expectation "
                   f"rather than in-repo evidence; confirm the control is not enforced upstream "
                   f"(gateway, service mesh, platform).")
    fallback = sum(1 for f in res.facts if f.extractor == "regex-fallback")
    if fallback:
        out.append(f"{fallback} files were parsed with the regex fallback (no grammar); "
                   f"extraction recall for those files is materially lower.")
    return out


def cbom(res: ScanResult) -> Dict[str, Any]:
    """Class 25: crypto inventory with a PQC lens, CycloneDX-flavoured."""
    comps = []
    agg: Dict[str, int] = Counter()
    for f in res.facts:
        for c in f.crypto:
            agg[f"{c.algorithm}|{c.mode}|{c.key_bits}|{c.pqc_risk}|{c.key_source}"] += 1
    for k, n in sorted(agg.items(), key=lambda x: -x[1]):
        algo, mode, bits, pqc, src = k.split("|")
        comps.append({
            "type": "cryptographic-asset", "name": algo,
            "cryptoProperties": {
                "assetType": "algorithm", "mode": mode or None,
                "parameterSetIdentifier": bits if bits != "0" else None,
                "keySource": src,
                "quantumSecurityLevel": {"broken": 0, "quantum_vulnerable": 1,
                                         "pqc_ready": 5}.get(pqc, 2),
                "pqcRisk": pqc,
            },
            "occurrences": n,
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "application", "name": os.path.basename(res.repo)}},
            "components": comps}


def markdown(res: ScanResult, top: int = 60) -> str:
    s = res.stats
    active = [f for f in res.findings if not f.suppressed]
    L = []
    L.append(f"# PRISM scan — {os.path.basename(res.repo)}\n")
    L.append(f"`{res.repo}`  \n"
             f"{s['files_scanned']} files · {s['loc']:,} LOC · "
             f"{s['elapsed_sec']}s · stacks: {', '.join(res.frameworks) or 'none detected'}\n")

    L.append("## Economics\n")
    L.append(f"| metric | value |\n|---|---|")
    L.append(f"| source bytes read | {s['source_bytes']:,} |")
    L.append(f"| IR bytes emitted | {s['ir_bytes']:,} |")
    L.append(f"| — graph IR (symbols, call edges) | {s.get('ir_graph_bytes',0):,} "
             f"· {s.get('ir_graph_ratio',0):.1%} of source · 0 tokens |")
    L.append(f"| — security IR (sources, sinks, flows, guards) | "
             f"{s.get('ir_security_bytes',0):,} · {s.get('ir_security_ratio',0):.1%} "
             f"of source · model-visible |")
    L.append(f"| cache hits / misses | {s['cache_hits']} / {s['cache_misses']} |")
    L.append(f"| model calls | {s['llm']['llm_calls']} ({s['llm_adapter']}) |")
    L.append(f"| model tokens | {s['llm']['tokens_total']:,} |")
    L.append(f"| taxonomy classes evaluated | {len(TAXONOMY)} (0 additional reads) |\n")
    L.append("> Graph IR is walked in-process by deterministic algorithms and is "
             "never serialised to a model, so it costs no tokens. Only the security "
             "IR could ever be sent, and Pass 6 sends one flow slice at a time "
             "rather than the whole surface. On small repos both ratios are "
             "dominated by fixed per-file overhead and mean little.\n")

    L.append("## Trust boundaries\n")
    _g = res.stats.get("graph", {})
    _b = _g.get("boundaries") or {}
    if _b:
        L.append("Every untrusted source is attached to a boundary, an ambient "
                 "boundary, or an explicit unresolved-boundary diagnostic. There "
                 "is no silent fourth state.\n")
        L.append("| resolution | boundary kind | sources |")
        L.append("|---|---|---:|")
        for key in sorted(_b, key=lambda k: (-_b[k], k)):
            resn, _, kind = key.partition(":")
            L.append(f"| {resn} | `{kind}` | {_b[key]} |")
        if _g.get("unresolved_boundaries"):
            L.append(f"\n> **{_g['unresolved_boundaries']} source(s) have an "
                     f"unresolved boundary.** Unresolved means the entrypoint "
                     f"could not be named -- it does not mean unreachable, and "
                     f"the flows are retained.")
        L.append("")

    L.append("## Graph\n")
    g = s["graph"]
    L.append(f"| metric | value |\n|---|---|")
    for k in ("symbols", "entrypoints", "call_edges", "edge_resolution_rate",
              "unresolved_edges", "reachable_symbols", "flows", "guards"):
        L.append(f"| {k.replace('_',' ')} | {g[k]} |")
    L.append("")

    _d = res.stats.get("dispositions", {})
    L.append("## Evidence tiers\n")
    L.append("A single precision/recall trade-off cannot serve both gating a "
             "build and finding vulnerabilities. Each tier is measured "
             "separately.\n")
    L.append("| tier | count | gates CI | meaning |")
    L.append("|---|---:|---|---|")
    L.append(f"| **blocking** | {_d.get('blocking', 0)} | yes | strong evidence: "
             f"an oracle proved the value reaches the sink |")
    L.append(f"| investigative | {_d.get('investigative', 0)} | no | real "
             f"evidence short of proof; needs review, never blocks |")
    L.append(f"| coverage gap | {_d.get('coverage_gap', 0)} | no | **not a "
             f"finding**: what was not analysed. Never a safe conclusion |")
    L.append(f"| suppressed | {_d.get('suppressed', 0)} | no | retired by a "
             f"protecting control, with the basis recorded |")
    L.append("")
    L.append(f"Combined investigative coverage (blocking + investigative): "
             f"**{_d.get('investigative_coverage', 0)}**\n")

    from . import tiers as _T
    _cg = _T.coverage_gaps(res)
    if _cg["total"]:
        L.append("## Coverage gaps\n")
        L.append(f"{_cg['total']} area(s) PRISM did **not** analyse. "
                 f"{_cg['note']}\n")
        L.append("| kind | scope | detail |")
        L.append("|---|---|---|")
        for x in _cg["gaps"][:30]:
            L.append(f"| `{x['kind']}` | {x['scope'][:40]} | "
                     f"{(x.get('detail') or '')[:110].replace('|', '/')} |")
        if _cg["total"] > 30:
            L.append(f"\n_{_cg['total'] - 30} further gap(s) not shown._")
        L.append("")

    L.append("## Findings\n")
    L.append(f"{len(active)} active, {s['findings_suppressed']} suppressed "
             f"(logged with reason, not deleted)\n")
    sev = s["by_severity"]
    L.append("| severity | n |\n|---|---|")
    for k in ("critical", "high", "medium", "low", "info"):
        if sev.get(k):
            L.append(f"| {k} | {sev[k]} |")
    L.append("")
    L.append("| evidence tier | n |\n|---|---|")
    for k, v in sorted(s["by_evidence_tier"].items(), key=lambda x: -x[1]):
        L.append(f"| {k} | {v} |")
    L.append("")

    if s.get("proof"):
        L.append(f"**Tier A oracle verdicts:** " +
                 ", ".join(f"{k}={v}" for k, v in s["proof"].items() if v) + "\n")

    L.append("### Top findings\n")
    for f in active[:top]:
        vc = BY_ID[f.class_id]
        L.append(f"**[{f.severity.upper()}] class {f.class_id} · {vc.name}** — {f.title}  ")
        L.append(f"`{f.loc.file}:{f.loc.line}`"
                 + (f" · fn `{f.loc.func.split(':')[-1]}`" if f.loc.func else "")
                 + f" · confidence {f.confidence:.2f} · {f.evidence_tier} "
                   f"· priority {f.priority}  ")
        if f.detail:
            L.append(f"{f.detail}  ")
        if f.proof:
            L.append(f"*proof ({f.proof['oracle']}): {f.proof['verdict']} — "
                     f"{f.proof.get('notes','')}*  ")
            if f.proof.get("reconstructed"):
                L.append(f"```\n{f.proof['reconstructed'][:200]}\n```")
        if f.trace and len(f.trace) > 1:
            L.append(f"trace: {' → '.join(t.split(':')[-1] for t in f.trace[:6])}  ")
        if f.remediation:
            L.append(f"→ {f.remediation}  ")
        L.append("")

    diags = res.stats.get("diagnostics") or []
    if diags:
        sev = res.stats.get("diagnostics_by_severity", {})
        L.append("## Diagnostics\n")
        L.append(f"PRISM survived {sum(sev.values())} failure(s) during this scan "
                 f"(errors={sev.get('error',0)}, degraded={sev.get('degraded',0)}, "
                 f"warnings={sev.get('warning',0)}). Every one of them is listed "
                 f"here rather than absorbed into a shorter findings list.\n")
        if res.stats.get("analysis_degraded"):
            L.append("> **This scan did not analyse everything it was asked to.** "
                     "Read this section before treating any class as clear.\n")
        L.append("| sev | component | kind | n | impact | detail |")
        L.append("|---|---|---|---:|---|---|")
        for d in diags[:40]:
            L.append(f"| {d['severity']} | {d['component']} | `{d['kind']}` | "
                     f"{d['count']} | {d['impact']} | "
                     f"{(d['message'] or '')[:110].replace('|', '/')} |")
        if len(diags) > 40:
            L.append(f"\n_{len(diags) - 40} further diagnostic kind(s) not shown._")
        L.append("")

    L.append("## Coverage certificate\n")
    cs = s["coverage_summary"]
    L.append(", ".join(f"**{v}** {k}" for k, v in sorted(cs.items())) + "\n")
    L.append("| # | class | OWASP | status | findings | note |")
    L.append("|---|---|---|---|---|---|")
    for c in res.coverage:
        L.append(f"| {c.class_id} | {c.name} | {c.owasp} | {c.status} | {c.findings} | "
                 f"{(c.reason or '')[:90]} |")
    L.append("")

    lim = _limitations(res)
    if lim:
        L.append("## Stated limitations\n")
        for x in lim:
            L.append(f"- {x}")
        L.append("")

    conf = s.get("conformity") or {}
    if conf:
        L.append("## Convention conformity (Pass 3 calibration)\n")
        L.append("| peer set | peers | observed norms |\n|---|---|---|")
        for k, v in list(conf.items())[:20]:
            norms = ", ".join(f"{a} {b:.0%}" for a, b in v["conformity"].items()) or "—"
            L.append(f"| {k} | {v['peers']} | {norms} |")
        L.append("")

    if s.get("harnesses"):
        L.append("## Generated verification harnesses\n")
        for h in s["harnesses"][:20]:
            L.append(f"- `{h}`")
        L.append("")
    return "\n".join(L)


def _final_certificate(res: ScanResult) -> Dict[str, Any]:
    """Version-pinned, hash-verifiable certificate.

    Signed when PRISM_CERT_KEY is set; hash-verifiable either way, since
    verification recomputes the digest rather than trusting the stored one.
    """
    from . import certificate as _C
    key = os.environ.get("PRISM_CERT_KEY", "").encode() or None
    return _C.finalise(certificate(res), res, key=key)


def write_all(res: ScanResult, out_dir: str) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    artifacts = {
        "prism-report.md": markdown(res),
        "prism.sarif": json.dumps(to_sarif(res), indent=2),
        "prism-certificate.json": json.dumps(_final_certificate(res), indent=2),
        "prism-cbom.json": json.dumps(cbom(res), indent=2),
        "prism-findings.json": res.json(),
    }
    manifest = {
        "schema": "prism-report-bundle/1",
        "analysis_id": res.stats.get("analysis_id", ""),
        "artifact_id": res.stats.get("artifact_id", ""),
        "coverage_snapshot_digest": (
            res.stats.get("coverage_ledger") or {}).get("snapshot_digest", ""),
        "files": {
            name: {"sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                   "bytes": len(body.encode("utf-8"))}
            for name, body in sorted(artifacts.items())
        },
    }
    artifacts["prism-bundle.json"] = json.dumps(manifest, indent=2)

    stage = tempfile.mkdtemp(prefix=".prism-bundle-", dir=out_dir)
    paths: List[str] = []
    try:
        for name, body in artifacts.items():
            staged = os.path.join(stage, name)
            with open(staged, "w", encoding="utf-8") as fh:
                fh.write(body)
                fh.flush()
                os.fsync(fh.fileno())
        # The manifest is the commit marker and is replaced last. A crash while
        # replacing an earlier file leaves a manifest mismatch, never a
        # self-consistent bundle assembled from different analyses.
        for name in artifacts:
            if name == "prism-bundle.json":
                continue
            target = os.path.join(out_dir, name)
            os.replace(os.path.join(stage, name), target)
            paths.append(target)
        manifest_path = os.path.join(out_dir, "prism-bundle.json")
        os.replace(os.path.join(stage, "prism-bundle.json"), manifest_path)
        paths.append(manifest_path)
        try:
            fd = os.open(out_dir, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            # File fsyncs and atomic replacements still hold; directory fsync is
            # unavailable on some platforms/filesystems.
            _D.caught(
                "report", "directory_fsync_unavailable", exc,
                severity="warning", impact="bundle_durability_reduced",
                remediation="Store reports on a filesystem that supports "
                            "directory fsync for the strongest crash guarantee.")
        return paths
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def verify_bundle(out_dir: str) -> List[str]:
    """Check that every published file matches the last bundle commit marker."""
    problems = []
    path = os.path.join(out_dir, "prism-bundle.json")
    try:
        with open(path, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except Exception as exc:  # prism: observable-via structured problem returned to caller
        return ["bundle manifest is missing or malformed: %s" % exc]
    if manifest.get("schema") != "prism-report-bundle/1":
        problems.append("unknown bundle manifest schema")
    for name, expected in (manifest.get("files") or {}).items():
        try:
            with open(os.path.join(out_dir, name), "rb") as fh:
                body = fh.read()
        except OSError as exc:
            problems.append("%s is missing: %s" % (name, exc))
            continue
        if len(body) != expected.get("bytes"):
            problems.append("%s byte count mismatch" % name)
        if hashlib.sha256(body).hexdigest() != expected.get("sha256"):
            problems.append("%s digest mismatch" % name)
    return problems
