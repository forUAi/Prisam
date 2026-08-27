"""PRISM command line.

    prism scan <repo> -o out/ --cache .prism-cache.json -v
    prism scan <repo> --classes 1,13,22,43 --emit-harness harnesses/
    prism scan <repo> --llm bedrock            # enables Pass 6
    prism prove "\\"SELECT * FROM t WHERE id='\\" + userId + \\"'\\""
    prism explain 58
    prism executor                             # runtime executor status
    prism ledger migrate coverage.sqlite       # explicit v2 -> v3 upgrade
    prism evaluate-all REPO OUT                 # all-class measured artifact run
    prism compare-cost bounded.sqlite bounded-eval.json baseline.sqlite baseline-eval.json

Runtime execution of an untrusted repository is owned by CRUCIBLE, never by
PRISM. `prism executor` reports which executor is wired; with none, runtime
verification reports `executor_unavailable` and never a safety verdict.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
import os
import sys
from typing import Optional, Set

from . import prove as prove_mod
from . import report
from .compiler import (ArtifactChangedDuringAnalysis, RepositoryDiscoveryFailed,
                       compile_repository)
from .llm import get_llm
from .taxonomy import BY_ID, TAXONOMY


def _classes(s: Optional[str]) -> Optional[Set[int]]:
    if not s:
        return None
    out: Set[int] = set()
    for part in s.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-")
            out |= set(range(int(a), int(b) + 1))
        elif part.upper().startswith("A") or part.upper() in ("LLM", "ASI"):
            out |= {c.id for c in TAXONOMY if c.owasp.upper() == part.upper()}
        elif part:
            out.add(int(part))
    return out or None


#: Exit codes. 3 is reserved for a refusal to analyse, so a CI job can tell
#: "PRISM ran and found nothing" from "PRISM could not run".
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_INIT_FAILED = 3


def _runtime_client(endpoint: Optional[str] = None):
    """Build the one-attempt canonical CRUCIBLE delivery client."""
    from .executor import ExecutorClient, RetryPolicy
    endpoint = endpoint or os.environ.get("PRISM_CRUCIBLE_ENDPOINT") or ""
    retry = RetryPolicy(attempts=1, base_delay_sec=0, max_delay_sec=0)
    if endpoint:
        return ExecutorClient(endpoint=endpoint, retry=retry)
    from .crucible_transport import protocol_transport
    return ExecutorClient(transport=protocol_transport, retry=retry)


def cmd_scan(a) -> int:
    from .preflight import InitializationError, OVERRIDE_ENV
    from .ledger_migration import LedgerMigrationError
    try:
        return _scan(a)
    except InitializationError as e:
        print("PRISM refused to analyse: required capabilities are missing.\n",
              file=sys.stderr)
        for f in e.failures:
            print(f"  MISSING  {f.name}: {f.summary}", file=sys.stderr)
            print(f"           fix: {f.remediation}", file=sys.stderr)
            if f.affects:
                print(f"           affects: {', '.join(f.affects[:8])}",
                      file=sys.stderr)
        print(f"\nNo report was written. A partial scan would have produced a "
              f"report\nindistinguishable from a complete one, and its shorter "
              f"findings list\nwould have read as a cleaner repository.\n"
              f"\nTo proceed anyway and accept an explicitly INCOMPLETE "
              f"certificate:\n  {OVERRIDE_ENV}=1 prism scan ...",
              file=sys.stderr)
        return EXIT_INIT_FAILED
    except (ArtifactChangedDuringAnalysis, RepositoryDiscoveryFailed) as e:
        print("PRISM refused to certify the repository scope: %s" % e,
              file=sys.stderr)
        print("The coverage ledger retains the failed discovery obligation; "
              "no complete certificate was produced.", file=sys.stderr)
        return EXIT_INIT_FAILED
    except LedgerMigrationError as e:
        print("PRISM refused to open the coverage ledger: %s" % e,
              file=sys.stderr)
        print("No scan was started and the ledger was not partially migrated.",
              file=sys.stderr)
        return EXIT_INIT_FAILED
    except (TypeError, ValueError) as e:
        print("PRISM refused invalid scan configuration: %s" % e,
              file=sys.stderr)
        return EXIT_INIT_FAILED


def _scan(a) -> int:
    runtime_executor = None
    if getattr(a, "run_runtime", False):
        runtime_executor = _runtime_client(
            getattr(a, "crucible_endpoint", None))
    excludes = [os.path.abspath(a.out)] if a.out else []
    repo_key = hashlib.sha256(os.path.abspath(a.repo).encode()).hexdigest()[:24]
    state_root = os.environ.get(
        "PRISM_STATE_DIR", os.path.expanduser("~/.local/state/prism"))
    ledger_path = a.ledger or os.path.join(
        state_root, "ledgers", repo_key + ".sqlite")
    # Schema opening remains fail-closed in Ledger itself.  The CLI owns the
    # one explicit compatibility edge: an exact v2 state ledger is backed up,
    # verified and transactionally upgraded before compile_repository opens it.
    from .ledger_migration import ensure_current_ledger
    migration = ensure_current_ledger(ledger_path)
    if migration:
        print("Migrated coverage ledger v2 -> v3; recovery backup: %s" %
              migration.backup_path, file=sys.stderr)
    from .deterministic_validators import production_deterministic_adjudicator
    res = compile_repository(
        a.repo, ledger_path=ledger_path, llm=get_llm(a.llm), cache_path=a.cache,
        adjudicator=production_deterministic_adjudicator(),
        only_classes=_classes(a.classes), include=a.include or None,
        prove_findings=not a.no_prove, harness_dir=a.emit_harness,
        drop_below=a.drop_below, verbose=a.verbose,
        resume_model_work=getattr(a, "resume_model_work", False),
        executor=runtime_executor,
        run_runtime_work=getattr(a, "run_runtime", False),
        resume_runtime_work=getattr(a, "resume_runtime_work", False),
        runtime_limit=getattr(a, "runtime_limit", 0),
        exclude_paths=excludes)
    if a.out:
        paths = report.write_all(res, a.out)
        print("\n".join(paths))
    else:
        print(report.markdown(res, top=a.top))
    active = [f for f in res.findings if not f.suppressed]
    if res.stats.get("initialization_incomplete"):
        print("\nWARNING: this scan ran with a REQUIRED capability missing "
              "(override in effect).\nThe certificate is marked incomplete and "
              "no class is certified as analysed.", file=sys.stderr)
        return EXIT_INIT_FAILED
    from . import tiers as T
    d = res.stats.get("dispositions", {})
    # The headline must count STRUCTURAL coverage gaps too, not only findings
    # dispositioned as such. A scan whose extraction collapsed used to print
    # "coverage gaps 0" beside a blocking finding, which is the one number a
    # reader trusts and the one that was wrong.
    _cg = T.coverage_gaps(res)
    _incomplete = [g for g in _cg.get("gaps", ())
                   if g.get("severity") == "error"]
    print(f"\nblocking {d.get('blocking', 0)}  |  investigative "
          f"{d.get('investigative', 0)}  |  coverage gaps "
          f"{d.get('coverage_gap', 0) + _cg.get('total', 0)}"
          f"{f' ({len(_incomplete)} incomplete)' if _incomplete else ''}"
          f"  |  suppressed {d.get('suppressed', 0)}",
          file=sys.stderr)
    for g in _incomplete:
        print(f"  INCOMPLETE [{g['kind']}] {g['detail']}", file=sys.stderr)
    if _incomplete:
        print("  Findings above, and their absence, are unreliable for the "
              "affected scope. This is not a clean result.", file=sys.stderr)
    if a.fail_on:
        rc = T.gate_exit_code(res.findings, fail_on=a.fail_on,
                              include_investigative=a.fail_on_investigative)
        if rc:
            which = ("blocking or investigative" if a.fail_on_investigative
                     else "blocking")
            print(f"FAILING: a {which} finding at or above severity "
                  f"{a.fail_on!r}.", file=sys.stderr)
        elif not a.fail_on_investigative and d.get("investigative"):
            print(f"NOT failing on {d['investigative']} investigative "
                  f"finding(s); they need review but do not gate CI. "
                  f"Use --fail-on-investigative to include them.",
                  file=sys.stderr)
        return rc
    return 0


def cmd_prove(a) -> int:
    fn = {"sql": prove_mod.prove_sql, "html": prove_mod.prove_html,
          "shell": prove_mod.prove_shell, "path": prove_mod.prove_path}[a.oracle]
    p = fn(a.expression)
    print(json.dumps(p.dict(), indent=2))
    # 0 is reserved for a protection claim carrying a strong-evidence basis.
    # inconclusive/unsupported must NOT exit 0: a caller that treats exit 0 as
    # "clean" would read "we could not tell" as "safe".
    from . import verdicts as V
    if V.is_safety_claim(p.verdict):
        return 0
    if p.verdict == "structurally_injectable":
        return 1
    if p.verdict == "unsupported":
        return 3
    return 2


def cmd_executor(a) -> int:
    """Report the runtime executor status. Never claims safety."""
    from . import sandbox
    endpoint = os.environ.get("PRISM_CRUCIBLE_ENDPOINT", "")
    if endpoint:
        crucible_wired = True
        runtime_status = "configured-remote-endpoint-unprobed"
        runtime_detail = "remote endpoint configured"
    else:
        from .crucible_transport import vm_available
        crucible_wired, runtime_detail = vm_available()
        runtime_status = ("available" if crucible_wired
                          else "executor_unavailable")
    caps = sandbox.probe()
    state = {
        "production_executor": "crucible",
        "crucible_wired": crucible_wired,
        "runtime_status": runtime_status,
        "runtime_detail": runtime_detail,
        "runtime_verification": (
            "candidate-bound protocol available; response admission remains "
            "subject to matched-arm identity/capture attestations"
            if crucible_wired else
            "unavailable -- structural evidence only"),
        "internal_sandbox": {
            "status": "frozen / experimental / non-production",
            "enabled": sandbox.experimental_enabled(),
            "enable_with": f"{sandbox.ENABLE_ENV_VAR}=1 + "
                           f"acknowledge_experimental=True",
            "notice": sandbox.NON_PRODUCTION_NOTICE,
            "incident": "SECURITY/INCIDENT-0001-host-etc-write.md",
            "probed_capabilities": caps.dict(),
        },
    }
    print(json.dumps(state, indent=2))
    print("\nPRISM does not execute untrusted repositories. Runtime evidence "
          "requires CRUCIBLE.\nWithout it, runtime-required classes are reported "
          "`executor_unavailable`, not `safe`.", file=sys.stderr)
    return 0


def cmd_cert(a) -> int:
    """Verify or diff coverage certificates."""
    from . import certificate as C
    key = os.environ.get("PRISM_CERT_KEY", "").encode() or None
    if a.action == "verify":
        cert = json.load(open(a.path))
        problems = C.verify(cert, key)
        if problems:
            print(f"certificate FAILED verification ({len(problems)} problem(s)):")
            for p in problems:
                print(f"  - {p}")
            return 1
        v = cert.get("versions", {})
        # Report the ALGORITHM, not the presence of the block: an unsigned
        # certificate now carries a signature block that says so, and printing
        # signed=True for it would be exactly the inference this audit removed.
        alg = (cert.get("signature") or {}).get("alg", "none")
        print(f"certificate OK  digest={cert.get('digest','')[:16]}  "
              f"signature={alg}"
              f"{' (not checked: no PRISM_CERT_KEY)' if alg != 'none' and not key else ''}")
        print(f"  prism={v.get('prism')} rules={v.get('rule_set')} "
              f"executor={(v.get('executor') or {}).get('status')}")
        return 0
    old = json.load(open(a.path))
    new = json.load(open(a.other))
    d = C.diff(old, new)
    print(C.render_diff(d))
    return 1 if d["regressions"] else 0


def cmd_explain(a) -> int:
    if a.class_id:
        vc = BY_ID.get(a.class_id)
        if not vc:
            print(f"no class {a.class_id}")
            return 2
        print(f"{vc.id:>3} {vc.name}  [{vc.owasp}] severity={vc.severity}")
        print(f"    tags     : {', '.join(vc.tags) or '-'}")
        print(f"    carriers : {', '.join(vc.carriers)}")
        print(f"    detector : {vc.detector or '(aggregation only)'}")
        if vc.note:
            print(f"    note     : {vc.note}")
    else:
        for vc in TAXONOMY:
            print(f"{vc.id:>3} [{vc.owasp:<4}] {vc.name:<42} "
                  f"{'/'.join(vc.tags) or '':<16} {vc.detector or '-'}")
    return 0


def cmd_ledger(a) -> int:
    """Run an explicit, independently recoverable coverage-ledger migration."""
    from .ledger_migration import LedgerMigrationError, migrate_v2_to_v3
    try:
        result = migrate_v2_to_v3(a.path)
    except LedgerMigrationError as exc:
        print("coverage ledger migration refused: %s" % exc, file=sys.stderr)
        return EXIT_INIT_FAILED
    print(json.dumps(result.dict(), indent=2, sort_keys=True))
    return EXIT_OK


def cmd_compare_cost(a) -> int:
    """Compare model cost beside semantically verified truth/quality vectors."""
    from .cost_comparison import (
        CostComparisonError,
        compare_cost_runs,
        measure_cost_run,
    )
    from .evaluation import EvaluationError, verify_evaluation_sidecar
    from .ledger import Ledger, LedgerError
    try:
        bounded_evaluation = verify_evaluation_sidecar(a.bounded_evaluation)
        baseline_evaluation = verify_evaluation_sidecar(a.baseline_evaluation)
        with Ledger(a.bounded_ledger) as bounded_ledger:
            bounded = measure_cost_run(
                bounded_ledger, bounded_evaluation,
                architecture=a.bounded_label,
                wall_time_sec=a.bounded_wall_seconds)
        with Ledger(a.baseline_ledger) as baseline_ledger:
            baseline = measure_cost_run(
                baseline_ledger, baseline_evaluation,
                architecture=a.baseline_label,
                wall_time_sec=a.baseline_wall_seconds)
        comparison = compare_cost_runs(bounded, baseline)
    except (CostComparisonError, EvaluationError, LedgerError, OSError) as exc:
        print("cost comparison refused: %s" % exc, file=sys.stderr)
        return EXIT_INIT_FAILED
    print(json.dumps(comparison, indent=2, sort_keys=True))
    return EXIT_OK


def cmd_evaluate_all(a) -> int:
    """Run every registry class and commit the canonical evaluation artifacts."""
    from .all86_evaluation import (
        All86EvaluationError,
        run_all86_evaluation,
    )
    from .evaluation import EvaluationError, load_truth_manifest
    from .ledger import LedgerError
    from .ledger_migration import LedgerMigrationError, ensure_current_ledger
    from .preflight import InitializationError

    truth = None
    try:
        if a.truth_manifest:
            truth = load_truth_manifest(a.truth_manifest)
        output = os.path.abspath(a.out)
        ensure_current_ledger(os.path.join(output, "coverage.sqlite3"))
        runtime_executor = (
            _runtime_client(a.crucible_endpoint) if a.run_runtime else None)
        run = run_all86_evaluation(
            a.repo, output,
            truth_manifest=truth,
            llm=get_llm(a.llm),
            prove_findings=not a.no_prove,
            executor=runtime_executor,
            resume_model_work=a.resume_model_work,
            run_runtime_work=a.run_runtime,
            resume_runtime_work=a.resume_runtime_work,
            runtime_limit=a.runtime_limit,
        )
    except (All86EvaluationError, EvaluationError, LedgerError,
            LedgerMigrationError, InitializationError,
            ArtifactChangedDuringAnalysis, RepositoryDiscoveryFailed,
            OSError, RuntimeError, TypeError, ValueError) as exc:
        print("all-class evaluation refused: %s" % exc, file=sys.stderr)
        return EXIT_INIT_FAILED
    print(json.dumps({
        "analysis_id": run.summary["analysis_id"],
        "artifact_id": run.summary["artifact_id"],
        "classes_executed": run.summary["classes_executed"],
        "unresolved_obligations": run.summary["candidate_totals"]["unresolved"],
        "quality": run.summary["quality"]["headline"],
        "summary": run.summary_path,
    }, indent=2, sort_keys=True))
    return EXIT_OK


def cmd_runtime(a) -> int:
    """Resume candidate-bound runtime work for one identity-pinned analysis."""
    from .compiler import _executor_policy
    from .identity import digest_value
    from .ledger import Ledger, LedgerError
    from .runtime_orchestration import RuntimeOrchestrator, RuntimePlanningError
    from .runtime_worker import RuntimeEvidenceArchive, RuntimeWorker

    client = _runtime_client(a.crucible_endpoint)
    try:
        with Ledger(a.ledger) as ledger:
            with ledger._lock:
                analysis = ledger._one(
                    "SELECT identity_json FROM analyses WHERE analysis_id=?",
                    (a.analysis_id,))
            if not analysis:
                raise LedgerError("unknown analysis %s" % a.analysis_id)
            identity = json.loads(analysis["identity_json"])
            expected_executor = digest_value(_executor_policy(client))
            if identity.get("executor_policy_digest") != expected_executor:
                raise RuntimePlanningError(
                    "executor policy differs from the analysis identity; "
                    "recompile with --run-runtime and this exact CRUCIBLE route")
            owner = "compiler-runtime-worker:" + a.analysis_id[:16]
            archive = RuntimeEvidenceArchive(
                a.evidence_dir or (os.path.abspath(a.ledger) +
                                   ".runtime-evidence"))
            worker = RuntimeWorker(
                ledger, client, owner=owner, archive=archive)
            outcome = RuntimeOrchestrator(
                ledger, worker, owner=owner).run_pending(
                    a.analysis_id, limit=a.limit,
                    resume_runtime_work=a.resume)
    except (LedgerError, RuntimePlanningError, OSError, ValueError) as exc:
        print("runtime orchestration refused: %s" % exc, file=sys.stderr)
        return EXIT_INIT_FAILED
    print(json.dumps(asdict(outcome), indent=2, sort_keys=True))
    return EXIT_OK


def main(argv=None) -> int:
    p = argparse.ArgumentParser("prism", description="Compile-don't-crawl security scanner")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan a repository")
    s.add_argument("repo")
    s.add_argument("-o", "--out", help="output directory for md/sarif/certificate/cbom")
    s.add_argument("--cache", default=".prism-cache.json",
                   help="IR cache path (incremental runs cost ~nothing)")
    s.add_argument("--ledger", default=None,
                   help="durable completeness ledger (default: PRISM_STATE_DIR/"
                        "ledgers/<repository-key>.sqlite)")
    s.add_argument("--classes", help="e.g. 1,13,22 or 1-20 or A01 or LLM or ASI")
    s.add_argument("--include", action="append", help="glob filter, repeatable")
    s.add_argument("--llm", default=None,
                   help="null|anthropic|bedrock|vertex|http (default: $PRISM_LLM or null)")
    s.add_argument(
        "--resume-model-work", action="store_true",
        help=("retry transient ledger-visible model failures; expired leases "
              "are reclaimed automatically"))
    s.add_argument(
        "--run-runtime", action="store_true",
        help=("dispatch ledger-eligible candidate-bound runtime plans through "
              "CRUCIBLE; never treats an unavailable/inadmissible result as safe"))
    s.add_argument(
        "--resume-runtime-work", action="store_true",
        help=("with --run-runtime, retry transient prior runtime failures; "
              "immutable unsupported plans are not retried"))
    s.add_argument(
        "--runtime-limit", type=int, default=0,
        help="maximum runtime candidates this invocation (0 means all eligible)")
    s.add_argument(
        "--crucible-endpoint", default=None,
        help=("remote CRUCIBLE protocol endpoint; otherwise use the configured "
              "local Lima CRUCIBLE bridge"))
    s.add_argument("--no-prove", action="store_true", help="skip Tier A oracles")
    s.add_argument("--emit-harness", help="directory for generated Tier B harnesses")
    s.add_argument("--drop-below", type=float, default=0.12,
                   help="priority threshold for auditable suppression")
    s.add_argument("--fail-on", choices=["info", "low", "medium", "high", "critical"],
                   help="fail the build on a BLOCKING finding at this severity")
    s.add_argument("--fail-on-investigative", action="store_true",
                   help="also fail on investigative findings (recall-first "
                        "tier; expect false positives)")
    s.add_argument("--top", type=int, default=40)
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(fn=cmd_scan)

    pr = sub.add_parser("prove", help="run a Tier A oracle on one sink expression")
    pr.add_argument("expression")
    pr.add_argument("--oracle", default="sql", choices=["sql", "html", "shell", "path"])
    # exit: 0 protected(with basis) | 1 structurally_injectable | 2 inconclusive | 3 unsupported
    pr.set_defaults(fn=cmd_prove)

    xo = sub.add_parser("executor",
                        help="runtime executor status (CRUCIBLE / frozen sandbox)")
    xo.set_defaults(fn=cmd_executor)

    ct = sub.add_parser("cert", help="verify or diff a coverage certificate")
    ct.add_argument("action", choices=["verify", "diff"])
    ct.add_argument("path")
    ct.add_argument("other", nargs="?", help="second certificate, for diff")
    ct.set_defaults(fn=cmd_cert)

    lm = sub.add_parser(
        "ledger", help="coverage-ledger maintenance (safe explicit migration)")
    lm.add_argument("action", choices=["migrate"])
    lm.add_argument("path", help="existing coverage-ledger SQLite path")
    lm.set_defaults(fn=cmd_ledger)

    cc = sub.add_parser(
        "compare-cost",
        help="quality-matched bounded-evidence versus baseline cost evaluation")
    cc.add_argument("bounded_ledger")
    cc.add_argument("bounded_evaluation")
    cc.add_argument("baseline_ledger")
    cc.add_argument("baseline_evaluation")
    cc.add_argument("--bounded-wall-seconds", type=float, required=True)
    cc.add_argument("--baseline-wall-seconds", type=float, required=True)
    cc.add_argument("--bounded-label", default="bounded-evidence")
    cc.add_argument("--baseline-label", default="whole-repository")
    cc.set_defaults(fn=cmd_compare_cost)

    ev = sub.add_parser(
        "evaluate-all",
        help="execute all registered classes and persist measured artifacts")
    ev.add_argument("repo", help="repository to analyze")
    ev.add_argument("out", help="durable evaluation artifact directory")
    ev.add_argument(
        "--truth-manifest", default=None,
        help=("canonical artifact-bound prism-ground-truth-manifest/1; omit "
              "to retain null recall/precision metrics"))
    ev.add_argument(
        "--llm", default="null",
        help="null|anthropic|bedrock|vertex|http (default: null)")
    ev.add_argument("--resume-model-work", action="store_true")
    ev.add_argument("--run-runtime", action="store_true")
    ev.add_argument("--resume-runtime-work", action="store_true")
    ev.add_argument("--runtime-limit", type=int, default=0)
    ev.add_argument("--crucible-endpoint", default=None)
    ev.add_argument("--no-prove", action="store_true")
    ev.set_defaults(fn=cmd_evaluate_all)

    rt = sub.add_parser(
        "runtime", help="resume identity-bound CRUCIBLE candidate work")
    rt.add_argument("ledger", help="coverage-ledger SQLite path")
    rt.add_argument("analysis_id", help="exact analysis identity to resume")
    rt.add_argument("--resume", action="store_true",
                    help="retry transient prior runtime failures")
    rt.add_argument("--limit", type=int, default=0,
                    help="maximum candidates this invocation (0 means all)")
    rt.add_argument("--evidence-dir", default=None,
                    help="runtime evidence archive (default: LEDGER.runtime-evidence)")
    rt.add_argument("--crucible-endpoint", default=None,
                    help="remote endpoint; otherwise use local Lima bridge")
    rt.set_defaults(fn=cmd_runtime)

    ex = sub.add_parser("explain", help="show the taxonomy")
    ex.add_argument("class_id", nargs="?", type=int)
    ex.set_defaults(fn=cmd_explain)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
