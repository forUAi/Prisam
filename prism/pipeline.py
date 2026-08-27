"""Pass 0, 4, 6, 7 and the orchestration that binds all seven passes.

Pass 0 -- Map          deterministic inventory + carrier evaluation (0 tokens)
Pass 1 -- Refract      the only full-corpus read, cached by content hash
Pass 2 -- Fuse         property graph + reachability (0 tokens)
Pass 3 -- Negative     convention mining + stack baseline (0 tokens)
Pass 4 -- Triage       evidence-value-per-token budget allocation
Pass 5 -- Prove        Tier A structural oracles, no third-party dependencies
Pass 6 -- Logic        the only expensive model use, over IR slices not source
Pass 7 -- Certify      per-class coverage with evidence for every N/A
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import capabilities as _CAP
from . import constprop as _CP
from . import extract, negative, prove, queries
from .graph import SPG
from .llm import LLM, Budget, LOGIC_SYSTEM, NullLLM, est_tokens, get_llm
from . import diagnostics as _D
from . import preflight as _PF
from . import callref as _CR
from . import relations as _REL
from . import tiers as _T
from . import protocol as _PROTO
from .model import (ClassCoverage, Finding, FrameworkEvidence, Loc, ScanResult,
                    SecurityFacts)
from .rules import (CONFIG_EXTS, KEY_MATERIAL_EXTS, LANG_BY_EXT,
                    UNSUPPORTED_SRC_EXT,
                    MAX_FILE_BYTES, SKIP_DIRS)
from .taxonomy import BY_ID, SEVERITY_WEIGHT, TAXONOMY

def _extractor_fingerprint() -> str:
    """Cache key must change when extraction logic changes, or a rules edit silently
    yields stale IR and the scan reports yesterday's answer."""
    h = hashlib.sha256()
    for mod in (extract, __import__("prism.rules", fromlist=["x"])):
        try:
            with open(mod.__file__, "rb") as fh:
                h.update(fh.read())
        except Exception as e:
            _D.caught("pipeline", "rule_digest_incomplete", e,
                      path=getattr(mod, "__file__", "?"), severity="warning",
                      impact="none",
                      remediation="The rule-version digest is incomplete, so the "
                                  "cache key and the certificate's rule version "
                                  "may not change when rules change.")
    return h.hexdigest()[:12]


CACHE_VERSION = "prism-ir-4:" + _extractor_fingerprint()


# =========================================================================== #
# Pass 0 -- Map
# =========================================================================== #
@dataclass
class Inventory:
    root: str
    files: List[str] = field(default_factory=list)
    languages: Counter = field(default_factory=Counter)
    roles: Counter = field(default_factory=Counter)
    frameworks: Set[str] = field(default_factory=set)
    #: framework name -> the single fact that established it, first in file
    #: order. Membership stays a set for cheap `fw:` carrier checks, but every
    #: ITERATION over frameworks must go through `frameworks_ordered`: set
    #: iteration order over strings depends on PYTHONHASHSEED, and a detector
    #: that let "the last framework wins" decide a message emitted different
    #: text for identical input (measured: class 18 alternated between "CSRF
    #: protection" and "CSRF middleware" across seeds 0-7).
    framework_provenance: Dict[str, FrameworkEvidence] = field(default_factory=dict)
    #: Frameworks that were proposed and refused, with the reason. Kept so the
    #: gate is auditable rather than a silent filter.
    framework_rejections: List = field(default_factory=list)
    #: Repository-declared annotations composed from a framework entrypoint
    #: annotation, name -> entry_kind. A cross-file fact, so it is discovered
    #: before extraction rather than during it.
    composed_entrypoints: Dict[str, str] = field(default_factory=dict)
    sink_kinds: Set[str] = field(default_factory=set)
    #: language -> file count for source PRISM has no extractor for.
    #: Recorded so a scan can never imply coverage it does not have.
    unsupported: Counter = field(default_factory=Counter)
    unsupported_bytes: Counter = field(default_factory=Counter)
    unsupported_files: Dict[str, List[str]] = field(default_factory=dict)
    #: Every file that is security-analysis scope, including unsupported,
    #: oversized and binary inputs. Used by artifact identity; ignored files do
    #: not silently enter the subject hash.
    scope_files: List[str] = field(default_factory=list)
    mobile_binaries: List[str] = field(default_factory=list)
    skipped_paths: List[str] = field(default_factory=list)
    discovery_errors: List[str] = field(default_factory=list)
    excluded_paths: List[str] = field(default_factory=list)
    has_git: bool = False
    has_mobile_binary: bool = False
    has_dep_manifest: bool = False
    total_bytes: int = 0
    loc: int = 0
    skipped: List[str] = field(default_factory=list)

    @property
    def frameworks_ordered(self) -> List[str]:
        """Deterministic iteration order for frameworks. Use this, never the set."""
        return sorted(self.frameworks)

    def framework_reason(self, fw: str) -> str:
        """The fact that established `fw`, as text, or a plain statement that
        the provenance was not recorded. Never invents a reason."""
        ev = self.framework_provenance.get(fw)
        return ev.describe() if ev is not None else f"{fw} (provenance not recorded)"

    def carrier_present(self, carrier: str) -> Tuple[bool, str]:
        if carrier.startswith("lang:"):
            l = carrier[5:]
            return (self.languages.get(l, 0) > 0, f"{self.languages.get(l,0)} {l} files")
        if carrier.startswith("role:"):
            r = carrier[5:]
            return (self.roles.get(r, 0) > 0, f"{self.roles.get(r,0)} {r} files")
        if carrier.startswith("sink:"):
            k = carrier[5:]
            return (k in self.sink_kinds, f"{k} sink {'present' if k in self.sink_kinds else 'absent'}")
        if carrier.startswith("fw:"):
            f = carrier[3:]
            return (f in self.frameworks, f"framework {f} {'detected' if f in self.frameworks else 'not detected'}")
        if carrier.startswith("glob:"):
            pat = carrier[5:]
            hits = [f for f in self.files if fnmatch.fnmatch(f, pat) or
                    fnmatch.fnmatch(os.path.basename(f), os.path.basename(pat))]
            return (bool(hits), f"{len(hits)} files matching {pat}")
        if carrier == "dep:any":
            return (self.has_dep_manifest, "dependency manifest "
                    + ("present" if self.has_dep_manifest else "absent"))
        if carrier == "git":
            return (self.has_git, ".git " + ("present" if self.has_git else "absent"))
        if carrier == "binary:mobile":
            return (self.has_mobile_binary,
                    "APK/IPA " + ("in scope" if self.has_mobile_binary else "not in scope"))
        return (False, f"unknown carrier {carrier}")


def pass0_map(root: str, include: Optional[List[str]] = None,
              exclude: Optional[List[str]] = None) -> Inventory:
    inv = Inventory(root=os.path.abspath(root))
    inv.has_git = os.path.isdir(os.path.join(root, ".git"))
    excluded = []
    for item in exclude or []:
        absolute = item if os.path.isabs(item) else os.path.join(root, item)
        rel = os.path.relpath(os.path.abspath(absolute), os.path.abspath(root))
        if rel != os.pardir and not rel.startswith(os.pardir + os.sep):
            excluded.append(rel.replace(os.sep, "/").rstrip("/"))
    inv.excluded_paths = sorted(set(excluded))

    def is_excluded(rel: str) -> bool:
        rel = rel.replace(os.sep, "/")
        return any(rel == item or rel.startswith(item + "/")
                   for item in inv.excluded_paths)

    def walk_error(exc: OSError) -> None:
        path = getattr(exc, "filename", "") or root
        rel = os.path.relpath(path, root) if os.path.isabs(path) else path
        inv.discovery_errors.append(
            f"{rel}: {type(exc).__name__}: {exc}")

    # os.walk yields readdir order, which is filesystem-dependent and differs
    # across machines. Anything downstream that resolves a tie by "first file
    # wins" -- framework provenance, for one -- would then be machine-dependent.
    # Sorting here makes file order part of the analysis contract.
    for dirpath, dirnames, filenames in os.walk(root, onerror=walk_error):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and d != ".git" and not is_excluded(
                os.path.relpath(os.path.join(dirpath, d), root)))
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            if is_excluded(rel):
                continue
            ext = os.path.splitext(fn)[1].lower()
            lower_name = fn.lower()
            is_mobile = ext in (".apk", ".ipa", ".aab")
            if include and not any(fnmatch.fnmatch(rel, p) for p in include):
                continue
            if is_mobile:
                inv.has_mobile_binary = True
                inv.mobile_binaries.append(rel)
            is_src = ext in LANG_BY_EXT
            is_requirements = (lower_name.startswith("requirements") and
                               lower_name.endswith(".txt"))
            is_cfg = ext in CONFIG_EXTS or lower_name in (
                "dockerfile", "containerfile", "jenkinsfile", "makefile", "podfile",
                "gemfile", "gemfile.lock", "go.sum", "go.mod", "package.json",
                "package-lock.json", "pom.xml") or is_requirements
            is_key = ext in KEY_MATERIAL_EXTS or lower_name in (
                "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519")
            unsup = UNSUPPORTED_SRC_EXT.get(ext)
            if not (is_src or is_cfg or is_key or unsup or is_mobile):
                continue
            inv.scope_files.append(rel)
            try:
                sz = os.path.getsize(full)
            except OSError as exc:
                inv.discovery_errors.append(f"{rel}: {type(exc).__name__}: {exc}")
                continue
            if sz > MAX_FILE_BYTES:
                inv.skipped.append(f"{rel} (>{MAX_FILE_BYTES} bytes)")
                inv.skipped_paths.append(rel)
                continue
            if not (is_src or is_cfg or is_key):
                # Not analysable -- but if it is SOURCE, say so. Dropping it
                # silently is what let a Rust crate report 42 LOC and zero
                # findings with no indication that its actual source was never
                # opened.
                if unsup:
                    inv.unsupported[unsup] += 1
                    inv.unsupported_bytes[unsup] += sz
                    inv.unsupported_files.setdefault(unsup, []).append(rel)
                continue
            inv.files.append(rel)
            inv.total_bytes += sz
            lang = LANG_BY_EXT.get(ext)
            if lang:
                inv.languages[lang] += 1
            role = extract.classify_role(rel, lang or "config")
            inv.roles[role] += 1
            if role == "build" or lower_name in (
                    "go.sum", "package-lock.json", "pom.xml",
                    "gemfile.lock") or is_requirements:
                inv.has_dep_manifest = True
    return inv


# =========================================================================== #
# Pass 1 -- Refract (with content-hash cache; incremental runs cost ~nothing)
# =========================================================================== #
class IRCache:
    def __init__(self, path: Optional[str]):
        self.path = path
        self.data: Dict[str, dict] = {}
        self.hits = 0
        self.misses = 0
        if path and os.path.exists(path):
            try:
                with open(path) as fh:
                    d = json.load(fh)
                if d.get("version") == CACHE_VERSION:
                    self.data = d.get("entries", {})
            except Exception as e:
                _D.caught("pipeline", "cache_unreadable", e, path=path,
                          severity="warning", impact="none",
                          remediation="IR cache could not be read; this run is "
                                      "cold. No analysis is lost.")

    def get(self, sha: str) -> Optional[dict]:
        v = self.data.get(sha)
        if v is not None:
            self.hits += 1
        else:
            self.misses += 1
        return v

    def put(self, sha: str, facts: SecurityFacts):
        self.data[sha] = facts.to_json()

    def save(self):
        if not self.path:
            return
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(self.path, "w") as fh:
                json.dump({"version": CACHE_VERSION, "entries": self.data}, fh)
        except Exception as e:
            _D.caught("pipeline", "cache_unwritable", e, path=self.path,
                      severity="warning", impact="none",
                      remediation="IR cache could not be written; subsequent runs "
                                  "stay cold. No analysis is lost.")


def _facts_subset_size(f: SecurityFacts, fields: Sequence[str]) -> int:
    """Compact size of only the named IR fields, measured as a model would read it."""
    def prune(o):
        if isinstance(o, dict):
            return {k: prune(v) for k, v in o.items()
                    if v not in (None, "", [], {}, 0, 0.0, False)}
        if isinstance(o, list):
            return [prune(v) for v in o]
        return o
    blob = f.to_json()
    subset = {k: blob[k] for k in fields if k in blob}
    return len(json.dumps(prune(subset), separators=(",", ":")))


def _compact_size(f: SecurityFacts) -> int:
    """Measure the IR the way a model would consume it: empty fields dropped.
    The verbose dataclass dump is a storage format, not the token cost."""
    def prune(o):
        if isinstance(o, dict):
            return {k: prune(v) for k, v in o.items()
                    if v not in (None, "", [], {}, 0, 0.0, False)}
        if isinstance(o, list):
            return [prune(v) for v in o]
        return o
    return len(json.dumps(prune(f.to_json()), separators=(",", ":")))


def _rehydrate(d: dict) -> SecurityFacts:
    """Rebuild cached IR.

    Every field of SecurityFacts must be restored here. `objects` was omitted,
    and because ObjectUse is the sole carrier for absence-at-object-granularity,
    a warm cache silently dropped every class-28 cookie finding -- a BLOCKING
    class. Measured on VulnerableApp before the fix: cold 92 findings, warm 88,
    class 28 going 4 -> 0. `test_ir_cache.py` now asserts field-by-field
    round-tripping so a future field cannot be forgotten the same way.
    """
    from .model import (ConfigFact, CryptoUse, Dependency, ExceptionHandler, Flow,
                        FrameworkEvidence, Guard, Loc, ObjectUse,
                        ResponseHeaderWrite, SecretCandidate, Sink, Source,
                        StateUse, Symbol)
    def L(x): return Loc(**x) if isinstance(x, dict) else (x or Loc(""))
    def LO(x): return Loc(**x) if isinstance(x, dict) else None

    def T(rows):
        """JSON has no tuple. Symbol's summary fields are declared List[tuple]
        and are compared with `in` during extraction, so a cache hit that
        returned lists would make a fresh tuple never equal a cached row. Restore
        the declared type instead of leaving cold and warm runs structurally
        different."""
        return [tuple(tuple(x) if isinstance(x, list) else x for x in row)
                if isinstance(row, (list, tuple)) else row for row in (rows or [])]

    def SYM(s):
        d2 = {**s, "loc": L(s["loc"])}
        for k in ("param_sinks", "tainted_call_args", "param_calls",
                  "field_writes", "field_reads"):
            if k in d2:
                d2[k] = T(d2[k])
        return Symbol(**d2)
    f = SecurityFacts(file=d["file"], language=d["language"], role=d["role"],
                      sha256=d["sha256"], loc_count=d.get("loc_count", 0),
                      data_labels=d.get("data_labels", []), imports=d.get("imports", []),
                      frameworks=d.get("frameworks", []), unresolved=d.get("unresolved", []),
                      extractor=d.get("extractor", "deterministic"), notes=d.get("notes", []),
                      class_bases={k: list(v) for k, v in
                                   (d.get("class_bases") or {}).items()})
    f.symbols = [SYM(s) for s in d.get("symbols", [])]
    f.sources = [Source(**{**s, "loc": L(s["loc"])}) for s in d.get("sources", [])]
    f.sinks = [Sink(**{**s, "loc": L(s["loc"])}) for s in d.get("sinks", [])]
    f.flows = [Flow(**{**s, "loc": L(s["loc"]) if s.get("loc") else None})
               for s in d.get("flows", [])]
    f.guards = [Guard(**{**s, "loc": L(s["loc"])}) for s in d.get("guards", [])]
    f.crypto = [CryptoUse(**{**s, "loc": L(s["loc"]) if s.get("loc") else None})
                for s in d.get("crypto", [])]
    f.secrets = [SecretCandidate(**{**s, "loc": L(s["loc"])}) for s in d.get("secrets", [])]
    f.exceptions = [ExceptionHandler(**{**s, "loc": L(s["loc"])}) for s in d.get("exceptions", [])]
    f.state = [StateUse(**{**s, "loc": L(s["loc"])}) for s in d.get("state", [])]
    f.config = [ConfigFact(**s) for s in d.get("config", [])]
    f.deps = [Dependency(**s) for s in d.get("deps", [])]
    f.objects = [ObjectUse(**{**s, "loc": L(s["loc"]),
                              "commit_loc": LO(s.get("commit_loc"))})
                 for s in d.get("objects", [])]
    f.framework_evidence = [FrameworkEvidence(**s)
                            for s in d.get("framework_evidence", [])]
    f.response_headers = [ResponseHeaderWrite(**{**s, "loc": LO(s.get("loc"))})
                          for s in d.get("response_headers", [])]
    return f


def _discover_composed_annotations(root: str, inv: Inventory) -> Dict[str, str]:
    """Whole-repository sweep for `@interface X` declarations, before extraction.

    Spring composed annotations are a cross-file fact: the declaration of
    @VulnerableAppRequestMapping lives in one file and its uses in twenty others.
    Extraction is per-file, so the mapping has to exist before any file is
    extracted or the uses cannot be recognised. This is a cheap regex sweep over
    source files only -- no parse -- and the second read of each file is served
    from the page cache.
    """
    decls: Dict[str, List[str]] = {}
    for rel in inv.files:
        if os.path.splitext(rel)[1].lower() not in (".java", ".kt", ".kts"):
            continue
        try:
            with open(os.path.join(root, rel), "rb") as fh:
                head = fh.read(200_000)
        except OSError:
            continue
        if b"@interface" not in head:
            continue
        decls.update(extract.annotation_declarations(
            head.decode("utf8", "replace")))
    resolved = extract.resolve_composed_entrypoints(decls)
    extract.set_composed_entrypoints(resolved, extract.resolve_composed_roots(decls))
    return resolved


def pass1_refract(root: str, inv: Inventory, cache: IRCache,
                  progress=None) -> List[SecurityFacts]:
    out: List[SecurityFacts] = []
    # A repository's configuration is part of its source of truth. Loaded once
    # per scan and made available to extraction, so a value read with
    # `getProperty(key, default)` resolves to what the program will ACTUALLY
    # see. Reading only the in-line default is wrong in both directions -- it
    # invents an ECB cipher the config replaces with AES/CCM, and it misses an
    # MD5 the config substitutes for SHA-512.
    extract.set_repo_config(_CP.load_config_values(root))
    inv.composed_entrypoints = {
        k: v for k, v in _discover_composed_annotations(root, inv).items()
        if k not in extract.R.COMPOSABLE_ENTRYPOINTS}
    for i, rel in enumerate(inv.files):
        full = os.path.join(root, rel)
        try:
            with open(full, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        sha = extract.sha256_of(raw)
        cached = cache.get(sha)
        if cached and cached.get("file") == rel:
            out.append(_rehydrate(cached))
            continue
        ext = os.path.splitext(rel)[1].lower()
        base = os.path.basename(rel).lower()
        if ext in LANG_BY_EXT:
            facts = extract.extract_source(rel, raw)
        elif ext in KEY_MATERIAL_EXTS or base in (
                "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"):
            facts = extract.extract_key_material(rel, raw)
        else:
            facts = extract.extract_config(rel, raw)
        if facts is None:
            continue
        cache.put(sha, facts)
        out.append(facts)
        if progress and i % 50 == 0:
            progress(i, len(inv.files))
    proposed: Dict[str, List[FrameworkEvidence]] = defaultdict(list)
    corroboration: List[str] = []
    for f in out:
        # First evidence in file order owns the tag. `inv.files` is sorted in
        # pass0, so "first" is a stable fact about the repository rather than a
        # fact about this machine's readdir order.
        for ev in f.framework_evidence:
            proposed[ev.framework].append(ev)
        corroboration.extend(f.imports)
        corroboration.extend(f"{d.name} {d.version}" for d in f.deps)
        inv.sink_kinds |= {s.kind for s in f.sinks}
        inv.loc += f.loc_count

    # A framework is ESTABLISHED by a declaration, not by a code shape. Without
    # this gate, an entrypoint rule whose job is "is this a request handler?"
    # also answered "what framework is this project built on?", and a Java
    # accessor named getTool() put `agent` into the inventory -- which gated
    # four ASI detector families into firing on a Spring application.
    accepted, verdicts = _CAP.gate(
        proposed, list(inv.languages), "\n".join(corroboration))
    inv.frameworks |= accepted
    for v in verdicts:
        if not v.accepted:
            continue
        if v.mechanism == "corroborated":
            # The accepting evidence is the corroborating declaration, not the
            # code shape that proposed it. Recording the shape would make
            # framework_reason() report the weakest fact in the chain as though
            # it were the deciding one.
            inv.framework_provenance.setdefault(v.framework, FrameworkEvidence(
                framework=v.framework, file="(repository imports/dependencies)",
                mechanism="corroborated", rule="", matched=v.evidence))
        else:
            inv.framework_provenance.setdefault(
                v.framework, _strongest_ev(proposed[v.framework]))
    # Rejections are recorded, not dropped: "why is X not detected?" has to be
    # answerable, and a silent filter is how the original defect survived.
    inv.framework_rejections = [v for v in verdicts if not v.accepted]
    return out


def _strongest_ev(evidence):
    declarative = [e for e in evidence if e.mechanism in _CAP.DECLARATIVE]
    return (declarative or list(evidence))[0]


# =========================================================================== #
# Pass 4 -- Triage economics
# =========================================================================== #
EXPOSURE_BOOST = {"http": 1.0, "graphql": 1.0, "agent_tool": 0.95, "agent": 0.9,
                  "queue": 0.7, "cron": 0.5, "cli": 0.4, "mobile": 0.8, "": 0.35}
TIER_WEIGHT = {"structural-proof": 1.0, "shimmed-execution": 0.95,
               "convention-anomaly": 0.8, "baseline-expectation": 0.6,
               "static-inference": 0.55, "runtime-required": 0.4}


def _graph_uncertain(f, spg) -> bool:
    """Does this finding's call path contain edges we could not bind?"""
    if not getattr(f, "flow", ""):
        return False
    fl = next((x for x in spg.flows if x.id == f.flow), None)
    if fl is None:
        return False
    if getattr(fl, "assumed_propagation", False):
        return True
    for sid in (fl.path or []):
        sym = spg.symbols.get(sid)
        if sym is not None and sym.unresolved_calls:
            return True
    return False


def _boundary_unresolved(f, spg) -> bool:
    if not getattr(f, "flow", ""):
        return False
    fl = next((x for x in spg.flows if x.id == f.flow), None)
    if fl is None:
        return False
    b = spg.source_boundary.get(fl.source_id)
    return b is not None and b.resolution == "unresolved"


def _evidence_scope(f, spg):
    """The dependency set this finding actually uses, with each resolution."""
    D, ES = _REL.Dependency, _REL.EvidenceScope
    fl = None
    if getattr(f, "flow", ""):
        fl = next((x for x in spg.flows if x.id == f.flow), None)

    if fl is None:
        # No path: the conclusion is a local property or a configuration
        # absence. It depends on the construct PRISM directly observed.
        shape = ("object_configuration"
                 if "without" in (f.title or "") else "local_property")
        return ES(shape, [D("observed construct", "observed",
                            f.loc.file + ":" + str(f.loc.line))])

    deps = []
    b = spg.source_boundary.get(fl.source_id)
    deps.append(D("boundary",
                  "observed" if b and b.resolution == "resolved"
                  else "inferred" if b and b.resolution == "ambient"
                  else "unresolved",
                  b.kind if b else "no boundary attached"))
    src = spg.sources.get(fl.source_id)
    deps.append(D("source", "observed" if src else "unresolved",
                  src.kind if src else ""))

    if getattr(fl, "assumed_propagation", False):
        deps.append(D("transfers", "assumed",
                      "propagation through an unresolved callee"))
    elif fl.interprocedural:
        deps.append(D("transfers", "resolved", "interprocedural summary"))
    else:
        deps.append(D("transfers", "observed", "intra-procedural dataflow"))

    # Ambiguity that matters is ambiguity ON THE TAINT PATH, not anywhere in a
    # symbol that happens to be on it. Counting every call in every path symbol
    # marked a finding ambiguous because some unrelated method called
    # `toString()`, which is defined in many classes. Measured on the
    # development corpus: 2,904 findings marked ambiguous versus 704 resolved;
    # scoped to the calls taint actually passes through it is 1,200 versus
    # 2,408 -- a 3.4x over-marking that vetoed most of the blocking tier.
    amb = unres = 0
    for sid in (fl.path or []):
        sym = spg.symbols.get(sid)
        if sym is not None and sym.unresolved_calls:
            unres += 1
    for v in [x[4:] for x in fl.sanitizers if x.startswith("via:")]:
        if len(spg.sym_by_name.get(v, ())) > 1:
            amb += 1
    deps.append(D("call bindings",
                  "unresolved" if unres else
                  ("ambiguous" if amb else "resolved"),
                  f"{unres} unresolved, {amb} ambiguous on path"))

    sanitizers = [x for x in fl.sanitizers if not x.startswith("via:")]
    deps.append(D("sanitizers", "observed" if sanitizers else "observed",
                  ", ".join(sanitizers) if sanitizers
                  else "none applied to this flow"))

    guards = spg.relations.guards_on(
        (fl.path or [None])[0] or "", fl.sink_kind) if fl.path else []
    deps.append(D("guards",
                  "observed" if guards else "observed",
                  f"{len(guards)} protecting control(s) in this sink context"))

    snk = spg.sinks.get(fl.sink_id)
    deps.append(D("sink", "observed" if snk else "unresolved",
                  snk.kind if snk else ""))

    verdict = (getattr(f, "proof", None) or {}).get("verdict", "")
    src = spg.sources.get(fl.source_id) if fl else None
    if src is not None and getattr(src, "precision", "value") == "object":
        # The flow starts at a boundary OBJECT, not a value. No value-level
        # oracle can adjudicate an object, so this is not an adjudication
        # failure -- it is a question the oracle layer cannot be asked. Reported
        # as unsupported so it is visible as a capability limit, and capped at
        # investigative by construction.
        deps.append(D("adjudication", "unsupported",
                      f"source is the boundary object {src.var or src.kind!r}, "
                      f"not a value; coarse reachability evidence only"))
        return ES("taint_reachability", deps)
    deps.append(D("adjudication",
                  "observed" if verdict in ("structurally_injectable",
                                            "structurally_protected")
                  else "unresolved" if verdict in ("", "unsupported")
                  else "inferred",
                  verdict or "not adjudicated"))
    return ES("taint_path", deps)


def merge_duplicate_findings(findings):
    """Collapse findings that describe the SAME defect by a different path.

    Five interprocedural paths into one sink are one vulnerability, not five.
    The surviving finding records how many alternate paths reached it, so the
    evidence is kept while the alert volume reflects what a user must fix.
    """
    by_fp = {}
    out = []
    for f in findings:
        fp = f.fingerprint or f.id
        prev = by_fp.get(fp)
        if prev is None:
            by_fp[fp] = f
            out.append(f)
            continue
        prev.alternate_paths += 1
        # Keep the strongest evidence seen for this defect.
        if f.confidence > prev.confidence:
            prev.confidence = f.confidence
        if f.evidence_tier == "structural-proof":
            prev.evidence_tier = "structural-proof"
            if f.proof:
                prev.proof = f.proof
    return out


def pass4_triage(findings: List[Finding], spg: SPG, facts: Sequence[SecurityFacts],
                 drop_below: float = 0.12) -> Dict[str, int]:
    sensitive_files = {f.file for f in facts
                       if any(queries.SENSITIVE_RX.search(s.expr) for s in f.sinks)}
    qual_to_entry = {}
    er = spg.entry_reachability()
    for sid, (e, d) in er.items():
        s = spg.symbols.get(sid)
        if s:
            qual_to_entry[s.qualified] = spg.symbols[e].entry_kind if e in spg.symbols else ""

    # Findings on declarative artefacts have no enclosing function -- a Dockerfile
    # directive or an agent tool grant is ambient, in force at deploy time whatever
    # the call graph says. Scoring them with the dead-code penalty (0.35) buried
    # every container, IaC, mobile-manifest and agent finding below threshold.
    role_of = {f.file: f.role for f in facts}
    AMBIENT_ROLE = {"agent_def": 0.95, "container": 0.85, "iac": 0.85,
                    "ci": 0.8, "mobile_manifest": 0.8, "config": 0.7}

    def exposure_for(f: Finding) -> float:
        if f.loc.func:
            return EXPOSURE_BOOST.get(qual_to_entry.get(f.loc.func, ""), 0.35)
        r = role_of.get(f.loc.file)
        if r in AMBIENT_ROLE:
            return AMBIENT_ROLE[r]
        # repo-level synthetic locations, e.g. "(stack baseline)"
        if f.loc.file.startswith("("):
            return 0.8
        return 0.5

    tally = Counter()
    for f in findings:
        sev = SEVERITY_WEIGHT.get(f.severity, 0.4)
        exposure = exposure_for(f)
        data = 1.25 if f.loc.file in sensitive_files else 1.0
        blast = 1.0
        sym = next((s for s in spg.symbols.values() if s.qualified == f.loc.func), None)
        if sym:
            blast = 1.0 + min(0.5, len(spg.callers.get(sym.id, ())) / 20)
        f.impact_score = round(min(1.5, sev * exposure * data * blast), 3)
        f.priority = round(f.confidence * TIER_WEIGHT.get(f.evidence_tier, 0.5)
                           * f.impact_score, 4)
        # Disposition, with every demotion reason recorded. Graph and boundary
        # uncertainty are known here, so they are passed in rather than guessed.
        scope = _evidence_scope(f, spg)
        f.evidence_scope = scope.dict()
        f.disposition, f.disposition_reasons = _T.classify(f, scope=scope)

        if f.suppressed:
            tally["suppressed_by_oracle"] += 1
            continue
        if f.priority < drop_below and f.disposition == "blocking":
            # Low priority DEMOTES, it does not delete. Deleting a finding for
            # being uncertain is how a scanner quietly stops finding things --
            # and it is the exact behaviour the evidence tiers exist to remove.
            f.disposition = "investigative"
            f.disposition_reasons.append(
                f"priority {f.priority} below {drop_below}; demoted rather than "
                f"dropped")
            tally["demoted_low_priority"] += 1
        tally[f.disposition] += 1
    findings.sort(key=lambda x: (-x.priority, x.class_id))
    return dict(tally)


# =========================================================================== #
# Pass 6 -- Logic (IR slices, never source)
# =========================================================================== #
LOGIC_CLASSES = {14, 49, 50, 55, 56}


def build_flow_slice(spg: SPG, entry_id: str, max_symbols: int = 40) -> Dict[str, object]:
    """The compression that makes Pass 6 affordable: one business flow, expressed
    entirely in IR, typically 3-8k tokens instead of the whole repo."""
    reach = spg.reachable_from(entry_id, 5)
    syms = list(reach)[:max_symbols]
    qual = {spg.symbols[s].qualified for s in syms if s in spg.symbols}
    entry = spg.symbols[entry_id]
    return {
        "entrypoint": {"name": entry.name, "route": entry.route,
                       "method": entry.http_method, "kind": entry.entry_kind,
                       "params": entry.params[:10], "annotations": entry.annotations[:6]},
        "guards": sorted(spg.guards_on_path(syms)),
        "call_path": [spg.symbols[s].qualified.split(":")[-1] for s in syms[:20]
                      if s in spg.symbols],
        "writes": [{"sink": spg.sinks[f.sink_id].kind,
                    "expr": spg.sinks[f.sink_id].expr[:120]}
                   for f in spg.flows
                   if f.path and f.path[0] in reach and f.sink_id in spg.sinks
                   and spg.sinks[f.sink_id].kind in ("sql", "nosql", "file_write")][:20],
        "reads": [{"source": spg.sources[f.source_id].kind,
                   "expr": spg.sources[f.source_id].expr[:100]}
                  for f in spg.flows
                  if f.path and f.path[0] in reach and f.source_id in spg.sources][:20],
        "transaction_markers": [s.expr[:80] for s in spg.sinks.values()
                                if s.loc.func in qual and
                                any(k in s.expr.lower() for k in
                                    ("transaction", "commit", "rollback", "atomic", "begin"))][:8],
        "unresolved_calls": [c for s in syms if s in spg.symbols
                             for c in spg.symbols[s].unresolved_calls][:15],
    }


def pass6_logic(spg: SPG, llm: LLM, budget: Budget,
                max_flows: int = 60) -> List[Finding]:
    if isinstance(llm, NullLLM):
        return []
    out: List[Finding] = []
    entries = sorted(spg.entrypoints,
                     key=lambda e: -len(spg.reachable_from(e, 4)))[:max_flows]
    for e in entries:
        slice_ = build_flow_slice(spg, e)
        if not slice_["writes"]:
            continue
        user = json.dumps(slice_, indent=1)[:60000]
        est = est_tokens(user) + est_tokens(LOGIC_SYSTEM)
        if not budget.can_spend(est):
            break
        try:
            resp = llm.json(LOGIC_SYSTEM, user, max_tokens=2000)
        except Exception as e:
            _D.caught("pipeline", "model_call_failed", e, severity="degraded",
                      impact="facts_partial", affects=["logic-classes"],
                      remediation="A model-assisted pass failed for one symbol; "
                                  "its logic classes were not enriched. "
                                  "Deterministic results are unaffected.")
            continue
        budget.record(est, 600)
        sym = spg.symbols[e]
        for item in (resp.get("findings") or [])[:8]:
            cid = int(item.get("class_id", 49))
            if cid not in LOGIC_CLASSES:
                cid = 49
            out.append(queries.mk(
                cid, str(item.get("title", "logic defect"))[:160], sym.loc,
                conf=float(item.get("confidence", 0.5)), tier="static-inference",
                detail=(str(item.get("detail", ""))[:400] +
                        (f" | falsifying property: {item.get('invariant','')}"[:200]
                         if item.get("invariant") else "")),
                remediation=str(item.get("remediation", ""))[:300]))
    return out


# =========================================================================== #
# Pass 7 -- Coverage certificate
# =========================================================================== #
#: The declared edge-resolution target. Below it, interprocedural conclusions
#: are incomplete and the certificate has to say so rather than reporting
#: `analysed`. The previous threshold was 0.60, which never fired: measured
#: resolution is 78.5% on the OWASP Benchmark and 74.9% on the stdlib corpus,
#: so every class certified as fully analysed over a graph with a fifth of its
#: call sites unbound.
EDGE_RESOLUTION_TARGET = 0.95

#: Classes whose verdict depends on interprocedural reachability.
INTERPROCEDURAL_CLASSES = frozenset({1, 2, 4, 8, 10, 11, 13, 14, 17, 47,
                                     49, 50, 55, 56})


def pass7_certify(inv: Inventory, findings: Sequence[Finding],
                  spg: SPG, ran: Set[int],
                  initialization_incomplete: bool = False) -> List[ClassCoverage]:
    by_class: Dict[int, int] = Counter(f.class_id for f in findings if not f.suppressed)
    # The STRICT rate, deliberately. The loose rate divides by internal
    # candidates only, so it reads 1.0 once every hard call site is classified
    # as external or untyped -- and the certificate then stops widening
    # uncertainty exactly when the graph is at its least complete.
    _gs = spg.stats()
    res_rate = float(_gs.get("edge_resolution_rate_strict",
                             _gs["edge_resolution_rate"]))
    lost_caps = set(_D.SINK.lost_capabilities())
    out: List[ClassCoverage] = []
    for vc in TAXONOMY:
        hits, evidence = [], []
        for c in vc.carriers:
            ok, why = inv.carrier_present(c)
            evidence.append(f"{c}: {why}")
            if ok:
                hits.append(c)
        n = by_class.get(vc.id, 0)

        # Uncertainty is computed for EVERY class, including analysed ones. A
        # class with zero findings and an unparseable carrier language is not
        # the same as a class with zero findings and full coverage, and the
        # certificate has to be able to tell a reader which one it is looking at.
        unc: List[str] = []
        blind_langs = sorted(
            {c.split(":", 1)[1] for c in hits
             if c.startswith("lang:") and c.split(":", 1)[1] in lost_caps})
        if blind_langs:
            unc.append(
                f"CAPABILITY LOST: no parser for {', '.join(blind_langs)}; "
                f"carriers in {'that language' if len(blind_langs) == 1 else 'those languages'} "
                f"contributed no sinks or call edges. Zero findings here is not "
                f"evidence of absence.")
        blind_fams = sorted(set(vc.tags) & lost_caps)
        if blind_fams:
            unc.append(f"CAPABILITY LOST: adjudication unavailable for "
                       f"{', '.join(blind_fams)}.")
        if res_rate < EDGE_RESOLUTION_TARGET:
            unc.append(
                f"Graph holes: strict call-edge resolution {res_rate:.1%} is "
                f"below the {EDGE_RESOLUTION_TARGET:.0%} target "
                f"({_gs.get('untyped_receiver_edges', 0)} call sites with an "
                f"untyped receiver, {spg.unresolved_edges} unresolved). Any "
                f"interprocedural conclusion is incomplete by that margin.")

        if initialization_incomplete:
            # A required capability was missing. No class may claim it was
            # analysed, whatever the detectors happened to produce.
            status, reason = "incomplete", (
                "Initialisation failed: a required capability was unavailable "
                "and the run proceeded only under an explicit override. Nothing "
                "in this certificate is a complete analysis.")
            unc.append("initialization_incomplete: required capability missing")
        elif vc.runtime:
            status, reason = "runtime-required", (
                "Class is runtime-observable only; static surface reported. "
                "Runtime verification is owned by CRUCIBLE and returned "
                "executor_unavailable, which is not a safety verdict.")
            unc.append("executor_unavailable: no runtime evidence was obtained.")
        elif not hits and not vc.always:
            status, reason = "not-applicable", "No carrier present in scope."
        elif not vc.detector and n > 0:
            # No static detector is bound, yet findings exist -- they arrived by
            # aggregation or by reclassification from another class. The
            # certificate must say `findings`, because that is what happened.
            # Reporting `partial` here would have let a class hold real findings
            # while the coverage certificate described it as not fully analysed.
            status, reason = "findings", (
                f"{n} finding(s) reached this class without a static detector "
                f"of its own (aggregation or reclassification); see the "
                f"findings list.")
        elif not vc.detector:
            status, reason = "partial", "No static detector bound; handled in aggregation."
        elif vc.id not in ran:
            status, reason = "partial", "Detector not executed (budget or filter)."
        elif blind_langs:
            status, reason = "partial", (
                f"Carrier language(s) {', '.join(blind_langs)} could not be parsed; "
                f"this class was not actually analysed over them.")
        elif blind_fams:
            status, reason = "partial", (
                f"Adjudication unavailable for {', '.join(blind_fams)}.")
        elif n > 0:
            # A class that found something reports `findings`, even when the
            # graph is incomplete: the finding is real and the incompleteness is
            # recorded as uncertainty rather than by hiding the finding behind a
            # coverage state.
            status, reason = "findings", (
                f"{n} finding(s) with evidence; see the findings list.")
        elif res_rate < EDGE_RESOLUTION_TARGET and vc.id in INTERPROCEDURAL_CLASSES:
            status, reason = "partial", (
                f"Call-graph edge resolution is {res_rate:.1%}; interprocedural coverage "
                f"for this class is incomplete. Unresolved edges: {spg.unresolved_edges}.")
        else:
            # `analysed` means analysed WITH NO FINDING. Overloading it to also
            # mean "analysed and found something" left the certificate unable to
            # express the four required states.
            status, reason = "analysed", (
                "Analysed with no finding.")
        out.append(ClassCoverage(vc.id, vc.name, vc.owasp, status, reason,
                                 carriers_found=len(hits), findings=n,
                                 evidence=evidence[:6], uncertainty=unc,
                                 evidence_tiers=sorted(
                                     {f.evidence_tier for f in findings
                                      if f.class_id == vc.id and not f.suppressed})))
    return out


# =========================================================================== #
# Orchestration
# =========================================================================== #
def scan(root: str, *, llm: Optional[LLM] = None, cache_path: Optional[str] = None,
         only_classes: Optional[Set[int]] = None, include: Optional[List[str]] = None,
         exclude_paths: Optional[List[str]] = None,
         prove_findings: bool = True, harness_dir: Optional[str] = None,
         drop_below: float = 0.12, verbose: bool = False,
         executor: Optional["ExecutorClient"] = None,
         observer=None) -> ScanResult:
    t0 = time.time()
    log = (lambda m: print(f"[prism] {m}", flush=True)) if verbose else (lambda m: None)

    # A scan owns its diagnostics. Preflight runs BEFORE any analysis: a missing
    # required capability is a fatal initialisation failure, not a degradation,
    # because a scanner that saw half the repository must not produce a report
    # that reads like one that saw all of it.
    _D.reset()
    pre = _PF.run()
    _PF.enforce(pre)                       # raises InitializationError
    degraded_run = bool(pre.failures)      # only reachable via the override
    for f in pre.failures:
        log(f"REQUIRED CAPABILITY MISSING: {f.name} -- {f.summary}")
    for f in pre.degradations:
        log(f"optional capability missing: {f.name} -- {f.summary}")

    log("pass 0 -- map")
    inv = pass0_map(root, include, exclude_paths)
    log(f"        {len(inv.files)} files, langs={dict(inv.languages)}")
    # Declare unreadable source. A scan that opened 3 of 32 source files and
    # reported zero findings looks exactly like a clean repository, and nothing
    # downstream could tell the difference. One diagnostic per unsupported
    # language, with `language_unavailable` impact so `analysis_degraded` is set
    # and the certificate has to carry it.
    if inv.unsupported:
        _scanned_src = sum(inv.languages.values())
        _all_src = _scanned_src + sum(inv.unsupported.values())
        for _lang, _n in sorted(inv.unsupported.items(),
                                key=lambda kv: (-kv[1], kv[0])):
            # Impact is `language_unavailable` either way -- that language
            # genuinely cannot be parsed, and `analysis_degraded` means exactly
            # "some analysis was lost". Severity carries the MAGNITUDE, so one
            # shell script in a Python repository does not read like a Rust
            # crate whose every source file is invisible.
            _share = _n / max(1, _all_src)
            _sev = "degraded" if (_share >= 0.10 or _scanned_src == 0) else "warning"
            _D.emit(_D.Diagnostic(
                component="pipeline", kind="language_unsupported",
                message=(f"{_n} {_lang} source file(s) "
                         f"({_share:.0%} of this repository's source) were not "
                         f"analysed: PRISM "
                         f"has no {_lang} extractor. They are not included in "
                         f"any coverage or finding count."),
                severity=_sev, impact="language_unavailable",
                remediation=(f"Findings for {_lang} code cannot be produced. Do "
                             f"not read an absence of findings in {_lang} as an "
                             f"absence of vulnerabilities."),
                affects=[f"lang:{_lang}"]))
        _unsup_total = sum(inv.unsupported.values())
        log(f"        UNANALYSED SOURCE: {_unsup_total} file(s) in "
            f"{dict(inv.unsupported)} -- no extractor; "
            f"{_scanned_src} analysable source file(s) scanned")

    log("pass 1 -- refract")
    cache = IRCache(cache_path)
    facts = pass1_refract(root, inv, cache,
                          progress=lambda i, n: log(f"        {i}/{n}") if verbose else None)
    cache.save()
    if observer is not None:
        observer.after_extraction(inv, facts)
    log(f"        cache hits={cache.hits} misses={cache.misses}; "
        f"frameworks={sorted(inv.frameworks)}")

    log("pass 2 -- fuse")
    spg = SPG(facts)
    gs = spg.stats()
    if observer is not None:
        # Graph construction can add interprocedural flows that do not exist in
        # the per-file extraction cache.  Universe enumeration therefore runs
        # at this boundary, before any detector is allowed to emit a candidate.
        observer.after_graph(inv, facts, spg)
    log(f"        {gs['symbols']} symbols, {gs['entrypoints']} entrypoints, "
        f"edge resolution {gs['edge_resolution_rate']:.0%}")

    ctx = queries.Ctx(spg, inv, facts)

    log("pass 3+detectors -- queries over the IR")
    findings = queries.run_all(ctx, only_classes)
    findings += negative.baseline_findings(ctx)
    ran = {vc.id for vc in TAXONOMY
           if vc.detector and (not only_classes or vc.id in only_classes)}

    proof_tally: Dict[str, int] = {}
    if prove_findings:
        log("pass 5 -- prove (Tier A structural oracles)")
        proof_tally = prove.adjudicate(findings, spg)
        log(f"        {proof_tally}")

    budget = Budget()
    llm = llm or get_llm()
    if not isinstance(llm, NullLLM):
        log(f"pass 6 -- logic ({llm.name})")
        findings += pass6_logic(spg, llm, budget)

    log("pass 4 -- triage")
    if observer is not None:
        # The observer sees every candidate path after proof/reclassification
        # and before presentation deduplication. If this callback or a later
        # phase crashes, the universe is not marked exhausted and the work is
        # retried; no raw candidate is inferred away from a merged report.
        observer.before_dedup(findings)
    before_merge = len(findings)
    findings = merge_duplicate_findings(findings)
    merged_away = before_merge - len(findings)
    triage = pass4_triage(findings, spg, facts, drop_below)

    harnesses: List[str] = []
    harness_status: Dict[str, int] = {}
    unsupported_harness: List[Dict[str, object]] = []
    if harness_dir:
        for f in findings:
            if f.suppressed or f.evidence_tier != "structural-proof":
                continue
            oc = prove.emit_harness(harness_dir, f, spg, facts, repo_root=root)
            harness_status[oc.status] = harness_status.get(oc.status, 0) + 1
            if oc.status == "unsupported":
                unsupported_harness.append(
                    {"finding": f.id, "class": f.class_id, "file": f.loc.file,
                     "language": oc.language, "reason": oc.reason})
            if oc.path:
                harnesses.append(oc.path)

    log("pass 7 -- certify")
    coverage = pass7_certify(inv, findings, spg, ran,
                             initialization_incomplete=degraded_run)

    # Deduplication happens exactly once, in merge_duplicate_findings(), which
    # COUNTS what it collapses. A second silent pass used to run here and drop
    # 28 further findings on VulnerableApp with no accounting -- the same class
    # of silent loss this codebase exists to eliminate.
    findings = sorted(findings, key=lambda x: (-x.priority, x.class_id))

    active = [f for f in findings if not f.suppressed]
    res = ScanResult(repo=os.path.abspath(root), facts=facts, findings=findings,
                     coverage=coverage, frameworks=sorted(inv.frameworks))
    res.stats = {
        "elapsed_sec": round(time.time() - t0, 2),
        "files_scanned": len(inv.files), "loc": inv.loc,
        "source_bytes": inv.total_bytes,
        "ir_bytes": sum(_compact_size(f) for f in facts),
        "cache_hits": cache.hits, "cache_misses": cache.misses,
        "graph": gs,
        "findings_total": len(findings), "findings_active": len(active),
        "findings_suppressed": len(findings) - len(active),
        "by_severity": dict(Counter(f.severity for f in active)),
        "by_evidence_tier": dict(Counter(f.evidence_tier for f in active)),
        "triage": triage, "proof": proof_tally,
        "dispositions": _T.summarise(findings),
        "duplicate_paths_merged": merged_away,
        "tier_contract": _T.contract(),
        "llm": budget.summary(), "llm_adapter": llm.name,
        "harnesses": harnesses,
        "harness_status": harness_status,
        "harness_unsupported": unsupported_harness,
        "coverage_summary": dict(Counter(c.status for c in coverage)),
        "conformity": negative.conformity_report(ctx),
        # Everything PRISM survived rather than crashed on. A short findings
        # list means nothing until these are read.
        "executor": {
            "production_executor": "crucible",
            "available": bool(executor and executor.available),
            "protocol_version": _PROTO.PROTOCOL_VERSION,
            # With no executor, runtime-required classes are reported
            # `executor_unavailable`. That is a coverage statement, never a
            # safety verdict, and the certificate says so per class.
            "runtime_status": ("available" if (executor and executor.available)
                               else "executor_unavailable"),
        },
        "preflight": pre.dict(),
        # Stages that did not run, and budgets that ran out. A certificate must
        # not imply a complete analysis over a stage that was skipped or a
        # budget that was exhausted.
        "stages_skipped": [n for n, skipped in (
            ("tier_a_oracles", not prove_findings),
            ("class_filter", bool(only_classes)),
            ("path_filter", bool(include)),
            ("model_pass", llm.name == "null"),
        ) if skipped],
        "budget_exhausted": bool(
            budget.calls >= getattr(budget, "max_calls", 10 ** 9)
            or (budget.tokens_in + budget.tokens_out)
            >= getattr(budget, "max_tokens", 10 ** 9)),
        # True only when a REQUIRED capability was missing and the operator
        # explicitly overrode the refusal. Nothing in this run may be presented
        # as a complete analysis.
        "initialization_incomplete": degraded_run,
        "diagnostics": _D.SINK.dicts(),
        "diagnostics_by_severity": _D.SINK.by_severity(),
        "analysis_degraded": _D.SINK.degrades_coverage(),
        # Source PRISM cannot parse, reported alongside what it could, so an
        # empty result set can never be mistaken for a clean repository.
        "unsupported_source": {
            "by_language": dict(inv.unsupported),
            "files": sum(inv.unsupported.values()),
            "bytes": sum(inv.unsupported_bytes.values()),
            "analysable_source_files": sum(inv.languages.values()),
            "share_of_source_files": (
                round(sum(inv.unsupported.values())
                      / max(1, sum(inv.unsupported.values())
                            + sum(inv.languages.values())), 3)),
        },
        "lost_capabilities": _D.SINK.lost_capabilities(),
    }
    res.stats["ir_compression"] = (
        round(res.stats["ir_bytes"] / max(1, res.stats["source_bytes"]), 4))
    # A single IR/source ratio is misleading. Most of the IR is the symbol and
    # call-edge table, which exists to be walked by graph algorithms in-process and
    # is never serialised to a model. The only portion that could ever cost tokens
    # is the security surface, so report the two separately rather than one number
    # that looks alarming on small repos (fixed per-file overhead dominates there).
    sec_b, graph_b = 0, 0
    for f in facts:
        sec_b += _facts_subset_size(f, ("sources", "sinks", "flows", "guards",
                                        "crypto", "secrets", "config", "data_labels",
                                        "exceptions", "state"))
        graph_b += _facts_subset_size(f, ("symbols", "imports", "deps"))
    res.stats["ir_security_bytes"] = sec_b
    res.stats["ir_graph_bytes"] = graph_b
    res.stats["ir_security_ratio"] = round(sec_b / max(1, res.stats["source_bytes"]), 4)
    res.stats["ir_graph_ratio"] = round(graph_b / max(1, res.stats["source_bytes"]), 4)
    if observer is not None:
        observer.scan_completed(res)
    return res
