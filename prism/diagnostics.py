"""Structured diagnostics: every failure PRISM survives must still be visible.

The failure mode this module exists to prevent was measured, not imagined. Three
`except Exception:` handlers around optional imports took fixture recall from
100% to 40.5% while the scan still exited 0 and still printed findings. An
operator reading a shorter list would have read it as a cleaner repository.

So the rule is: PRISM may degrade, but it may never degrade *quietly*. Anything
caught and survived becomes a `Diagnostic` carrying what broke, what analysis was
lost as a result, and what would restore it. Diagnostics flow into the scan
result, the report, and the coverage certificate, where they widen uncertainty
rather than vanishing.

`except: pass` is not permitted anywhere in the scanning path. `tests/
test_no_silent_failures.py` enforces that by walking the AST.
"""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional

# Severity drives whether a diagnostic can silently narrow coverage.
SEVERITIES = ("error", "degraded", "warning", "info")

#: What a diagnostic costs the analysis. The certificate uses this to decide
#: which classes must drop from `analysed` to `partial`.
IMPACT = {
    "none": "No analysis lost.",
    "file_skipped": "One file contributed no facts.",
    "facts_partial": "Some facts in this file were not extracted.",
    "family_unavailable": "An entire sink or fact family cannot be analysed.",
    "language_unavailable": "A whole language cannot be parsed.",
    "adjudication_unavailable": "Findings cannot be adjudicated; verdicts stay inconclusive.",
    "edges_unresolved": "Call edges could not be bound; reachability is incomplete.",
}


@dataclass
class Diagnostic:
    component: str                  # extract | graph | queries | prove | pipeline | llm
    kind: str                       # stable machine key, e.g. "parser_unavailable"
    message: str
    severity: str = "warning"
    impact: str = "none"
    path: str = ""
    line: int = 0
    exc_type: str = ""
    remediation: str = ""
    affects: List[str] = field(default_factory=list)   # languages / families / classes
    count: int = 1

    def key(self):
        return (self.component, self.kind, self.path)

    def dict(self) -> Dict:
        return asdict(self)


class DiagnosticSink:
    """Collects diagnostics, de-duplicating repeats into a count."""

    def __init__(self):
        self._lock = threading.Lock()
        self._items: Dict[tuple, Diagnostic] = {}

    def emit(self, d: Diagnostic) -> Diagnostic:
        if d.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {d.severity!r}")
        if d.impact not in IMPACT:
            raise ValueError(f"unknown impact {d.impact!r}")
        with self._lock:
            cur = self._items.get(d.key())
            if cur is None:
                self._items[d.key()] = d
                return d
            cur.count += 1
            return cur

    def caught(self, component: str, kind: str, exc: BaseException, *,
               severity: str = "warning", impact: str = "facts_partial",
               path: str = "", line: int = 0, remediation: str = "",
               affects: Optional[List[str]] = None,
               message: str = "") -> Diagnostic:
        """Record a survived exception. The replacement for `except: pass`."""
        return self.emit(Diagnostic(
            component=component, kind=kind,
            message=message or f"{type(exc).__name__}: {exc}",
            severity=severity, impact=impact, path=path, line=line,
            exc_type=type(exc).__name__, remediation=remediation,
            affects=list(affects or [])))

    def all(self) -> List[Diagnostic]:
        with self._lock:
            return sorted(self._items.values(),
                          key=lambda d: (SEVERITIES.index(d.severity),
                                         -d.count, d.component, d.kind))

    def dicts(self) -> List[Dict]:
        return [d.dict() for d in self.all()]

    def by_severity(self) -> Dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for d in self.all():
            out[d.severity] += d.count
        return out

    def degrades_coverage(self) -> bool:
        """True when some analysis was lost; the certificate must say so."""
        return any(d.impact != "none" for d in self.all())

    def lost_capabilities(self) -> List[str]:
        """Fact families / languages that could not be analysed at all."""
        out = []
        for d in self.all():
            if d.impact in ("family_unavailable", "language_unavailable",
                            "adjudication_unavailable"):
                out.extend(d.affects or [d.kind])
        return sorted(set(out))

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


#: Process-wide default sink. A scan resets it at the start of each run.
SINK = DiagnosticSink()


def emit(d: Diagnostic) -> Diagnostic:
    return SINK.emit(d)


def caught(component: str, kind: str, exc: BaseException, **kw) -> Diagnostic:
    return SINK.caught(component, kind, exc, **kw)


def reset() -> None:
    SINK.clear()


# --------------------------------------------------------------------------- #
# Capability probes for the optional dependencies that used to fail silently.
# --------------------------------------------------------------------------- #
REQUIRED_CAPABILITIES = {
    "tree_sitter_language_pack": dict(
        component="extract", kind="parser_unavailable", severity="error",
        impact="language_unavailable",
        affects=["java", "go", "javascript", "typescript", "kotlin", "swift",
                 "c_sharp", "ruby", "php", "rust"],
        remediation="pip install tree-sitter-language-pack",
        message="tree-sitter parsers are unavailable: every non-Python language "
                "falls back to regex extraction and most sinks will not be "
                "extracted at all. Findings absent for these languages are NOT "
                "evidence of their absence."),
    "sqlglot": dict(
        component="prove", kind="sql_oracle_unavailable", severity="error",
        impact="adjudication_unavailable", affects=["sql", "nosql"],
        remediation="pip install sqlglot",
        message="sqlglot is unavailable: the SQL oracle cannot adjudicate. Every "
                "SQL finding stays inconclusive; none becomes safe."),
    "yaml": dict(
        component="extract", kind="yaml_unavailable", severity="degraded",
        impact="family_unavailable", affects=["k8s", "ci", "config"],
        remediation="pip install PyYAML",
        message="PyYAML is unavailable: YAML configuration, Kubernetes "
                "manifests and CI workflows are not parsed."),
}


def _capability_state() -> Dict[str, bool]:
    """What PRISM is ACTUALLY running with, not what happens to be importable.

    Re-importing would consult sys.modules and report a capability as present
    even when the feature flag PRISM set at import time is False. The flags are
    the ground truth for what the analysis can do.
    """
    state = {}
    try:
        from . import extract as _ex
        state["tree_sitter_language_pack"] = bool(getattr(_ex, "_TS", False))
    except Exception:  # prism: observable-via this function's own return value
        state["tree_sitter_language_pack"] = False
    try:
        from . import prove as _pv
        state["sqlglot"] = bool(getattr(_pv, "_SQLGLOT", False))
    except Exception:  # prism: observable-via this function's own return value
        state["sqlglot"] = False
    try:
        import yaml  # noqa: F401
        state["yaml"] = True
    except Exception:  # prism: observable-via this function's own return value
        state["yaml"] = False
    return state


def probe_capabilities(sink: Optional[DiagnosticSink] = None) -> List[Diagnostic]:
    """Emit a diagnostic for each hard dependency PRISM is running without."""
    sink = sink or SINK
    out = []
    state = _capability_state()
    for mod, spec in REQUIRED_CAPABILITIES.items():
        if state.get(mod, False):
            continue
        d = Diagnostic(exc_type="ModuleNotFoundError", **dict(spec))
        out.append(sink.emit(d))
    return out
