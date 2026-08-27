"""Startup capability contract: what PRISM must have before it may analyse.

The failure this exists to prevent is reproducible from a release artifact:

    pip install --no-deps prism_security-0.3.0a0-py3-none-any.whl
    prism scan fixtures/polyrepo -o out/     # exit 0, full report, 37 of 84
                                             # findings, 25 classes still
                                             # certified "analysed"

Diagnostics fired and the certificate degraded some classes -- but the process
exited 0 and produced a report that reads like any other. In CI that is a green
build over a scanner that saw less than half the repository.

The architectural assumption that allowed it: **every capability was optional**.
`_TS`, `_SQLGLOT` and `yaml` each degrade to a fallback, so the only reachable
outcome was "degraded but still reporting". There was no way to express "this
absence invalidates the run".

So capabilities are now declared, with a required/optional distinction that has
teeth:

* a missing **required** capability is a fatal initialisation failure -- PRISM
  refuses to analyse, the CLI exits non-zero, and any certificate produced is
  stamped `incomplete`, never `analysed`;
* a missing **optional** capability degrades, is named in diagnostics, and
  narrows the certificate.

Adding a capability here is how a future component gets the same treatment
without rediscovering this failure.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional

from . import diagnostics as _D

#: Operators can proceed over a fatal failure deliberately, never by accident.
OVERRIDE_ENV = "PRISM_ALLOW_DEGRADED"


class InitializationError(RuntimeError):
    """A required capability is missing. PRISM must not produce a normal report."""

    def __init__(self, failures: List["CapabilityStatus"]):
        self.failures = failures
        names = ", ".join(f.name for f in failures)
        super().__init__(
            f"PRISM cannot analyse: {len(failures)} required capability/ies "
            f"unavailable ({names}). Findings would be silently incomplete. "
            f"Install the missing dependencies, or re-run with "
            f"{OVERRIDE_ENV}=1 to accept an explicitly INCOMPLETE result.")


@dataclass
class Capability:
    name: str
    required: bool
    probe: Callable[[], bool]
    summary: str
    remediation: str
    affects: List[str] = field(default_factory=list)
    #: What the certificate must say when this is missing.
    impact: str = "family_unavailable"


@dataclass
class CapabilityStatus:
    name: str
    required: bool
    available: bool
    summary: str = ""
    remediation: str = ""
    affects: List[str] = field(default_factory=list)
    impact: str = "none"
    detail: str = ""

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Probes. Each reports what PRISM is ACTUALLY running with, not what happens to
# be importable: re-importing consults sys.modules and would report a capability
# as present while the module-level flag set at import time is False.
# --------------------------------------------------------------------------- #
def _probe_tree_sitter() -> bool:
    from . import extract
    return bool(getattr(extract, "_TS", False))


def _probe_sqlglot() -> bool:
    from . import prove
    return bool(getattr(prove, "_SQLGLOT", False))


def _probe_yaml() -> bool:
    try:
        import yaml  # noqa: F401
        return True
    except Exception:  # prism: observable-via the False return, which becomes a CapabilityStatus
        return False


def _probe_taxonomy() -> bool:
    """The taxonomy is the certificate's completeness contract."""
    from .taxonomy import TAXONOMY, BY_ID
    return len(TAXONOMY) == 86 and len(BY_ID) == 86


def _probe_rules() -> bool:
    from . import rules
    return bool(getattr(rules, "C_SINKS", None) or getattr(rules, "SINKS", None))


def _probe_detectors() -> bool:
    """Every taxonomy class naming a detector must have one registered."""
    from .queries import REGISTRY
    from .taxonomy import TAXONOMY
    named = {v.detector for v in TAXONOMY if v.detector}
    return bool(named) and named <= set(REGISTRY)


def _probe_python() -> bool:
    return sys.version_info >= (3, 9)


def _probe_parsers_for_core_languages() -> bool:
    """The pack can import yet still fail to build a parser for a language."""
    from . import extract
    if not getattr(extract, "_TS", False):
        return False
    try:
        from tree_sitter_language_pack import get_parser
        for lang in ("python", "java", "javascript", "go"):
            get_parser(lang)
        return True
    except Exception:  # prism: observable-via the False return, which becomes a CapabilityStatus
        return False


CAPABILITIES: List[Capability] = [
    Capability("python_runtime", True, _probe_python,
               "Python >= 3.9", "Install a supported Python.",
               ["everything"], "language_unavailable"),
    Capability("taxonomy", True, _probe_taxonomy,
               "86-class vulnerability taxonomy loads intact",
               "Reinstall PRISM; the release artifact is damaged.",
               ["certificate"], "family_unavailable"),
    Capability("rules", True, _probe_rules,
               "Sink/source/guard rule tables compile",
               "Reinstall PRISM; the release artifact is damaged.",
               ["extraction"], "family_unavailable"),
    Capability("detectors", True, _probe_detectors,
               "Every taxonomy class naming a detector has one registered",
               "Reinstall PRISM; the release artifact is damaged.",
               ["queries"], "family_unavailable"),
    Capability("tree_sitter", True, _probe_tree_sitter,
               "tree-sitter parsers for multi-language extraction",
               "pip install 'tree-sitter-language-pack>=1.14'",
               ["java", "go", "javascript", "typescript", "kotlin", "swift",
                "c_sharp", "ruby", "php", "rust", "python"],
               "language_unavailable"),
    Capability("tree_sitter_core_grammars", True,
               _probe_parsers_for_core_languages,
               "Parsers build for python/java/javascript/go",
               "Reinstall tree-sitter-language-pack; grammars are missing or "
               "ABI-incompatible with the installed tree-sitter.",
               ["python", "java", "javascript", "go"], "language_unavailable"),
    Capability("sqlglot", True, _probe_sqlglot,
               "SQL oracle (statement-level adjudication)",
               "pip install 'sqlglot>=25.0'", ["sql", "nosql"],
               "adjudication_unavailable"),
    Capability("yaml", True, _probe_yaml,
               "YAML config, Kubernetes manifest and CI workflow parsing",
               "pip install 'PyYAML>=6.0'", ["k8s", "ci", "config"],
               "family_unavailable"),
]


@dataclass
class PreflightResult:
    statuses: List[CapabilityStatus]

    @property
    def failures(self) -> List[CapabilityStatus]:
        return [s for s in self.statuses if s.required and not s.available]

    @property
    def degradations(self) -> List[CapabilityStatus]:
        return [s for s in self.statuses if not s.required and not s.available]

    @property
    def ok(self) -> bool:
        return not self.failures

    def dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "required_missing": [s.name for s in self.failures],
            "optional_missing": [s.name for s in self.degradations],
            "capabilities": [s.dict() for s in self.statuses],
        }


def run(emit: bool = True) -> PreflightResult:
    """Probe every declared capability. Emits a diagnostic for each absence."""
    out: List[CapabilityStatus] = []
    for cap in CAPABILITIES:
        try:
            ok = bool(cap.probe())
            detail = ""
        except Exception as e:  # prism: observable-via the CapabilityStatus.detail field and the diagnostic emitted below
            ok, detail = False, f"{type(e).__name__}: {e}"
        st = CapabilityStatus(cap.name, cap.required, ok, cap.summary,
                              cap.remediation, list(cap.affects),
                              cap.impact if not ok else "none", detail)
        out.append(st)
        if not ok and emit:
            _D.emit(_D.Diagnostic(
                component="preflight",
                kind=("required_capability_missing" if cap.required
                      else "optional_capability_missing"),
                severity="error" if cap.required else "degraded",
                impact=cap.impact,
                message=(f"{'REQUIRED' if cap.required else 'Optional'} "
                         f"capability {cap.name!r} is unavailable: {cap.summary}. "
                         f"{detail} Findings in the affected scope would be "
                         f"incomplete, and their absence is NOT evidence of "
                         f"safety."),
                remediation=cap.remediation,
                affects=list(cap.affects)))
    return PreflightResult(out)


def allow_degraded() -> bool:
    return os.environ.get(OVERRIDE_ENV, "").strip() in ("1", "true", "TRUE", "yes")


def enforce(result: Optional[PreflightResult] = None,
            allow_override: bool = True) -> PreflightResult:
    """Raise InitializationError if a required capability is missing.

    The override exists so an operator can deliberately accept an incomplete
    result; it does not make the result look complete. Everything downstream
    stamps the run `incomplete`.
    """
    res = result or run()
    if res.failures and not (allow_override and allow_degraded()):
        raise InitializationError(res.failures)
    return res
