"""Pass 2 -- Fuse.

Stitches per-file SecurityFacts into one Security Property Graph and computes
global reachability *deterministically* over LLM/parser-extracted local facts.

This is the seam the whole design rests on: models are good at local semantics
("this regex is not a sanitiser for this sink"), bad at multi-hop graph reasoning.
Traditional SAST is the reverse. Everything graph-shaped happens here, in code,
for zero tokens and with unit-testable behaviour.
"""
from __future__ import annotations

import os
import re
from collections import defaultdict, deque
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from . import boundaries as _B
from . import callref as _CR
from . import relations as _REL
from . import diagnostics as _D
from .identity import digest_value
from .model import Flow, Guard, SecurityFacts, Sink, Source, Symbol, Loc

MAX_DEPTH = 8
DANGEROUS_SINKS = {"sql", "nosql", "exec", "eval", "code_exec", "deserialize",
                   "fs_path", "file_write", "template", "ldap", "xpath", "http_out",
                   "tool_invoke", "prompt", "memory_write"}
# A source that only exists because something *else* was attacker-influenced.
DERIVED_SOURCES = {"llm_output", "tool_result", "retrieved_doc", "agent_memory",
                   "db_read", "file_read"}


def _owning_class(qualified: str) -> str:
    """`<file>:<Class>.<method>` -> `Class`."""
    tail = qualified.split(":")[-1]
    return tail.rsplit(".", 1)[0] if "." in tail else ""


def _class_in_call(raw: str) -> str:
    """Class the call text itself names, if any. Delegates to the parser."""
    return _CR.parse(raw).named_class


def _class_in_call_legacy(raw: str) -> str:
    """`a.b.Utils.getOSCommandString` -> `Utils`; `x.foo` -> "".

    Also handles `(new Helper()).method()`, which names its class directly and
    is the strongest evidence available -- without it, a call on a freshly
    constructed object fell through to the package fallback.
    """
    ctor = re.search(r"new\s+([A-Za-z_][\w.]*)\s*\(", raw)
    if ctor:
        return ctor.group(1).split(".")[-1]
    head = raw.split("(")[0].strip()
    parts = [p for p in head.split(".") if p]
    if len(parts) < 2:
        return ""
    owner = parts[-2]
    return owner if owner[:1].isupper() else ""


def _package_in_call(raw: str) -> str:
    """`org.owasp.helpers.Utils.f` -> `org.owasp.helpers`."""
    head = raw.split("(")[0].strip()
    parts = [p for p in head.split(".") if p]
    pkg = [p for p in parts[:-1] if p[:1].islower()]
    return ".".join(pkg) if len(pkg) >= 2 else ""


_GENERATED_FLOW_ID_SCHEMA = "prism-generated-flow-identity/1"


def _flow_semantic_payload(flow: Flow, origin: str) -> Dict[str, object]:
    """Identity-relevant semantics for a graph-generated flow.

    A source/sink pair is not a path identity.  The same endpoints can be
    reached through two wrappers, under different sanitizers, or through an
    assumed virtual dispatch.  Collapsing those rows loses a candidate before
    the defended universe can see it.  Set-like guard and sanitizer order, on
    the other hand, must not manufacture a second obligation.

    ``interprocedural`` is derived later by ``exposed_flows`` and is therefore
    deliberately absent.  The ordered symbol path records that distinction
    without making the id mutable after construction.
    """
    loc = flow.loc
    return {
        "schema": _GENERATED_FLOW_ID_SCHEMA,
        "origin": origin,
        "source_id": flow.source_id,
        "sink_id": flow.sink_id,
        "sink_kind": flow.sink_kind,
        "sanitizers": sorted(set(flow.sanitizers)),
        "guards": sorted(set(flow.guards)),
        "path": list(flow.path),
        "assumed_propagation": bool(flow.assumed_propagation),
        "location": ({
            "file": loc.file,
            "line": loc.line,
            "end_line": loc.end_line,
            "func": loc.func,
        } if loc is not None else None),
    }


def _generated_flow_id(flow: Flow, origin: str) -> str:
    return "flw:%s:%s" % (origin, digest_value(
        _flow_semantic_payload(flow, origin)))


def _same_flow_obligation(left: Flow, right: Flow) -> bool:
    """True only for an exact semantic duplicate, independent of its id."""
    # Keep the endpoint comparison explicit: endpoints are necessary, but the
    # full payload below makes clear that they are not sufficient.
    return (left.source_id == right.source_id and
            left.sink_id == right.sink_id and
            _flow_semantic_payload(left, "semantic") ==
            _flow_semantic_payload(right, "semantic"))


class SPG:
    def __init__(self, facts: Sequence[SecurityFacts]):
        self.facts = list(facts)
        self.by_file: Dict[str, SecurityFacts] = {f.file: f for f in facts}
        self.symbols: Dict[str, Symbol] = {}
        self.sym_by_name: Dict[str, List[str]] = defaultdict(list)
        self.file_of: Dict[str, str] = {}
        self.sources: Dict[str, Source] = {}
        self.sinks: Dict[str, Sink] = {}
        self.flows: List[Flow] = []
        self.guards: List[Guard] = []
        self.guards_by_symbol: Dict[str, Set[str]] = defaultdict(set)
        #: Controls that exist but do NOT protect: anti-guards, ineffective
        #: checks, and guards whose coverage is ambiguous. Kept so the report
        #: can say "a control is present but does not apply" instead of
        #: silently treating the code as unguarded -- or, worse, as guarded.
        self.weak_guards_by_symbol: Dict[str, Set] = defaultdict(set)
        self.callers: Dict[str, Set[str]] = defaultdict(set)
        self.callees: Dict[str, Set[str]] = defaultdict(set)
        self.entrypoints: List[str] = []
        self.unresolved_edges = 0     # internal candidates we failed to bind
        self.ambiguous_edges = 0      # several plausible targets, none preferred
        #: Graph holes, first-class. Reporting a single "resolution rate" hides
        #: which kind of hole you have, and a rate of 100% achieved by
        #: reclassifying every hard call site as external is worse than a
        #: truthful 83%.
        self.edge_states: Dict[str, int] = defaultdict(int)
        self.sym_by_class_method: Dict[Tuple[str, str], List[str]] = defaultdict(list)
        #: Class names defined in THIS repository. Used to tell a call into our
        #: own code from a call into a library whose method name merely collides.
        self.repo_classes: Set[str] = set()
        self.total_edges = 0          # every observed call site
        self.internal_candidates = 0  # call sites naming a symbol defined in this repo
        self.external_edges = 0       # calls into libraries/framework -- correctly unresolved
        self._reach_cache: Dict[str, Dict[str, int]] = {}
        #: source id -> Boundary. Every source gets one; see _build_boundaries.
        self.source_boundary: Dict[str, "_B.Boundary"] = {}
        #: Typed security relationships. See prism/relations.py.
        self.relations = _REL.RelationStore()
        self._build()

    # ------------------------------------------------------------------ #
    def _build(self):
        for f in self.facts:
            for s in f.symbols:
                self.symbols[s.id] = s
                self.file_of[s.id] = f.file
                self.sym_by_name[s.name].append(s.id)
                short = s.qualified.split(":")[-1]
                if short != s.name:
                    self.sym_by_name[short].append(s.id)
                if s.is_entrypoint:
                    self.entrypoints.append(s.id)
                owner = _owning_class(s.qualified)
                if owner:
                    self.sym_by_class_method[(owner, s.name)].append(s.id)
                    self.repo_classes.add(owner)
            for s in f.sources:
                self.sources[s.id] = s
            for s in f.sinks:
                self.sinks[s.id] = s
            self.flows.extend(f.flows)
            for g in f.guards:
                self.guards.append(g)
                for c in g.covers:
                    # Only a resolved, effective, restricting control may enter
                    # the set that suppresses findings. A permit/disable
                    # anti-guard or an ineffective check must never do so.
                    if g.protects:
                        self.guards_by_symbol[c].add(g.kind)
                    else:
                        self.weak_guards_by_symbol[c].add(
                            (g.kind, g.effect, g.resolution,
                             g.ineffective_reason))

        # ---- call edge resolution
        for f in self.facts:
            for s in f.symbols:
                types = s.call_types or []
                for i, raw in enumerate(s.calls):
                    self.total_edges += 1
                    name = self._short(raw)
                    internal = self._is_internal_candidate(
                        raw, name, types[i] if i < len(types) else "")
                    if internal:
                        self.internal_candidates += 1
                    else:
                        self.external_edges += 1
                    rtype = types[i] if i < len(types) else ""
                    tgt = self._resolve(raw, f, rtype)
                    # Classify AFTER attempting resolution: a call with several
                    # same-named candidates is only ambiguous if resolution
                    # actually failed. `doGet` calling `doPost` binds by file
                    # even though 2,740 classes define `doPost`.
                    self.edge_states[
                        self._edge_state(raw, name, rtype, internal, tgt)] += 1
                    if tgt:
                        self.callees[s.id].add(tgt)
                        self.callers[tgt].add(s.id)
                    elif internal:
                        # A name we DO define but could not bind: real graph loss,
                        # and the coverage certificate must say so. `ambiguous`
                        # (several plausible targets) is reported separately from
                        # `unresolved`, because forcing a binding on an ambiguous
                        # call site invents an edge that does not exist.
                        self.unresolved_edges += 1
                        if len(self.sym_by_name.get(name, ())) > 1:
                            self.ambiguous_edges += 1
                        if len(s.unresolved_calls) < 40:
                            s.unresolved_calls.append(raw)

        # ---- class-level guards propagate to methods of the same class/file prefix
        for g in self.guards:
            if not g.covers:
                continue
        self._propagate_container_guards()
        self._mark_agent_boundaries()
        self._build_return_summaries()
        self._apply_taint_terminators()
        self._build_boundaries()
        self._build_relations()

    # ------------------------------------------------------------------ #
    def _build_relations(self):
        """Turn the graph's implicit structure into explicit relationships.

        Facts attached to symbols cannot answer "which guard protects which
        operation" or "what does this conclusion depend on". Relationships can,
        and each carries the evidence for its own existence -- including how
        well PRISM knows it exists, which is what dependency-scoped confidence
        reads.
        """
        R = _REL.Relation
        st = self.relations

        # calls: one relation per call site, carrying its binding provenance
        for f in self.facts:
            for sym in f.symbols:
                types = sym.call_types or []
                for i, raw in enumerate(sym.calls):
                    rt = types[i] if i < len(types) else ""
                    ref = _CR.parse(raw)
                    tgt = self._resolve(raw, f, rt)
                    if tgt:
                        basis = ("type_directed" if rt or ref.named_class
                                 else "syntactic")
                        st.add(R("calls", sym.id, tgt, resolution="resolved",
                                 confidence_basis=basis, evidence=raw[:90],
                                 scope="method", provenance="graph.resolve",
                                 loc_file=f.file, loc_line=sym.loc.line))
                    elif not ref.parse_ok:
                        st.add(R("calls", sym.id, "<unparsed>",
                                 resolution="unresolved",
                                 confidence_basis="syntactic", evidence=raw[:90],
                                 uncertainty=ref.parse_error,
                                 provenance="graph.resolve",
                                 loc_file=f.file, loc_line=sym.loc.line))
                    elif ref.method and len(self.sym_by_name.get(ref.method, ())) > 1:
                        st.add(R("calls", sym.id, "<ambiguous>",
                                 resolution="ambiguous",
                                 confidence_basis="syntactic", evidence=raw[:90],
                                 uncertainty=f"{len(self.sym_by_name[ref.method])} "
                                             f"candidates named {ref.method!r}",
                                 provenance="graph.resolve",
                                 loc_file=f.file, loc_line=sym.loc.line))

        # introduces: boundary -> source
        for sid, b in self.source_boundary.items():
            st.add(R("introduces", f"boundary:{b.kind}", sid,
                     resolution=("observed" if b.resolution == "resolved"
                                 else "inferred" if b.resolution == "ambient"
                                 else "unresolved"),
                     confidence_basis=("syntactic" if b.resolution == "resolved"
                                       else "convention"),
                     evidence=b.evidence[:90], scope=b.kind,
                     provenance="graph.boundaries",
                     loc_file=b.file, loc_line=b.line))

        # flows_to and adjudicates
        for fl in self.flows:
            st.add(R("flows_to", fl.source_id, fl.sink_id,
                     resolution=("assumed" if getattr(fl, "assumed_propagation", False)
                                 else "inferred" if fl.interprocedural
                                 else "observed"),
                     confidence_basis=("summary" if fl.interprocedural
                                       else "dataflow"),
                     evidence=fl.id, contexts=[fl.sink_kind],
                     uncertainty=("propagation through an unresolved callee was "
                                  "assumed" if getattr(fl, "assumed_propagation",
                                                       False) else ""),
                     provenance="graph.flows",
                     loc_file=fl.loc.file if fl.loc else "",
                     loc_line=fl.loc.line if fl.loc else 0))
            for sname in fl.sanitizers:
                if sname.startswith("via:"):
                    continue
                st.add(R("sanitizes", f"sanitizer:{sname}", fl.id,
                         resolution="inferred", confidence_basis="dataflow",
                         evidence=sname, effect="encode",
                         contexts=[fl.sink_kind], provenance="graph.flows"))

        # guards: control -> the operations it protects
        for g in self.guards:
            for covered in (g.covers or []):
                st.add(R("guards", g.id, covered,
                         resolution=("observed" if g.resolution == "resolved"
                                     else "ambiguous" if g.resolution == "ambiguous"
                                     else "inferred"),
                         confidence_basis=("syntactic" if g.declarative
                                           else "dataflow"),
                         evidence=g.mechanism[:90],
                         scope=g.scope_kind, effect=g.effect,
                         contexts=list(getattr(g, "contexts", None) or []),
                         uncertainty=g.ineffective_reason or "",
                         provenance="graph.guards",
                         loc_file=g.loc.file if g.loc else "",
                         loc_line=g.loc.line if g.loc else 0))

        # state reads and writes
        for f in self.facts:
            for sym in f.symbols:
                for fname, sid, _sans in (sym.field_writes or []):
                    st.add(R("writes_state", sym.id, f"field:{fname}",
                             resolution="observed", confidence_basis="dataflow",
                             evidence=fname, scope="class",
                             provenance="graph.fields",
                             loc_file=f.file, loc_line=sym.loc.line))
                for fname, _sk, _kind, _sans in (sym.field_reads or []):
                    st.add(R("reads_state", sym.id, f"field:{fname}",
                             resolution="observed", confidence_basis="dataflow",
                             evidence=fname, scope="class",
                             provenance="graph.fields",
                             loc_file=f.file, loc_line=sym.loc.line))
        self._build_hierarchy()
        self._close_param_summaries()
        self._link_interprocedural_flows()

    # ------------------------------------------------------------------ #
    #: A summary may not grow past this many parameter->sink entries. A cap is
    #: needed because the closure is a fixpoint over call edges and a widely
    #: called utility can otherwise accumulate every sink in the repository.
    #: When it bites it is REPORTED (`summary_capped`), never silently applied:
    #: a truncated summary means real flows were dropped, and a scan that hides
    #: that reads as "nothing to find" when it means "stopped looking".
    MAX_SUMMARY_ENTRIES = 64
    MAX_SUMMARY_ROUNDS = 8

    def _build_hierarchy(self):
        """Merge per-file `class_bases` into one over-approximate hierarchy."""
        self.class_bases: Dict[str, List[str]] = {}
        for f in self.facts:
            for k, v in (getattr(f, "class_bases", None) or {}).items():
                cur = self.class_bases.setdefault(k, [])
                for b in v:
                    if b not in cur:
                        cur.append(b)
        self.methods_of: Dict[str, Set[str]] = {}
        for sym in self.symbols.values():
            c = _owning_class(sym.qualified)
            if c:
                self.methods_of.setdefault(c, set()).add(sym.name)
        self._anc_cache: Dict[str, Set[str]] = {}

    def _ancestors(self, cls: str) -> Set[str]:
        hit = self._anc_cache.get(cls)
        if hit is not None:
            return hit
        seen: Set[str] = set()
        stack = list(self.class_bases.get(cls, ()))
        while stack:
            b = stack.pop()
            if b in seen:
                continue
            seen.add(b)
            stack.extend(self.class_bases.get(b, ()))
        self._anc_cache[cls] = seen
        return seen

    def _is_override(self, sym) -> bool:
        """Does this symbol override a method declared by one of its ancestors?

        The test for a VIRTUAL call target. A call through an untyped receiver
        -- `self._davProvider.get_resource_inst(path, environ)`, where the
        attribute is an unannotated constructor argument -- binds at runtime to
        whichever implementation was configured, and no local reasoning can say
        which. Refusing to link at all was the safe choice while nothing
        recorded inheritance, and it silently discarded every flow that crosses
        a framework's own abstraction: in wsgidav the entire request path from
        PATH_INFO to the filesystem goes through exactly this call.

        Deliberately NOT a name match. A helper that merely shares a name with
        something else has no ancestor declaring it and is not linked -- which
        is what made same-file name matching cost 26 points of false-positive
        rate. An override, by contrast, is evidence from the class hierarchy
        that the call site's declared type can hold this implementation.

        Still an over-approximation: several implementations may qualify and at
        most one runs. Every flow built this way is marked
        `assumed_propagation`, which demotes it out of the blocking tier.
        """
        c = _owning_class(sym.qualified)
        if not c:
            return False
        for a in self._ancestors(c):
            if sym.name in self.methods_of.get(a, ()):
                return True
        return False

    def _close_param_summaries(self):
        """Propagate parameter->sink summaries along resolved call edges.

        A summary built only from a method's OWN body is one hop deep: it says
        "my parameter reaches a sink in me". Real code is layered --
        handler -> service -> helper -- so the sink is usually two or more hops
        from the parameter that reaches it, and the intermediate methods had
        empty summaries. The join then found nothing to join against.

        This is the closure: if argument `a` of my call to `f` is my parameter
        `p`, and `f`'s summary says its parameter at position `a` reaches a
        sink, then MY parameter `p` reaches that sink too. Iterated to a
        fixpoint so a chain of any depth is covered.

        Same conjunction as the join itself, and for the same reasons: a
        resolved call edge (not a name match), not the symbol itself, not an
        entrypoint callee (its parameters are already sources, so propagating
        through it would re-create the flow its own intra-procedural pass
        already produced, under a different id that bypasses suppression).
        Sanitizers accumulate along the chain -- a helper that encodes its
        argument protects everything downstream of it.
        """
        self.summary_rounds = 0
        self.transitive_summaries = 0
        self.summary_capped = 0
        by_name: Dict[str, List] = {}
        for sym in self.symbols.values():
            by_name.setdefault(sym.name, []).append(sym)
        callers = [s for s in self.symbols.values() if getattr(s, "param_calls", None)]
        if not callers:
            return
        for _round in range(self.MAX_SUMMARY_ROUNDS):
            self.summary_rounds = _round + 1
            added = 0
            for caller in callers:
                if len(caller.param_sinks) >= self.MAX_SUMMARY_ENTRIES:
                    continue
                # A summary carries its route in slot 5.  Dropping that slot
                # collapsed two wrappers with identical endpoints/controls
                # before the final Flow even existed, so the universe could
                # never materialize its promised per-path candidates.
                seen = {tuple(e) for e in caller.param_sinks}
                for pname, pidx, cname, aidx, sans in caller.param_calls:
                    for callee in by_name.get(cname, ()):
                        if callee.id == caller.id or callee.is_entrypoint:
                            continue
                        if callee.id not in self.callees.get(caller.id, set()):
                            continue
                        for entry2 in callee.param_sinks:
                            cpidx, skind, sk_id = entry2[1], entry2[2], entry2[3]
                            if cpidx != aidx:
                                continue
                            inner = entry2[4] if len(entry2) > 4 else ()
                            # The chain of symbols this summary travelled, so a
                            # finding can name the whole route rather than just
                            # its first hop.
                            via = (callee.id,) + tuple(
                                entry2[5] if len(entry2) > 5 else ())
                            # Enumerate simple SIR paths.  Recursive executions
                            # are unbounded, but revisiting a symbol adds no new
                            # static route and would grow summaries until the
                            # explicit bound solely because of a cycle.
                            if caller.id in via or len(via) != len(set(via)):
                                continue
                            new = (pname, pidx, skind, sk_id,
                                   tuple(sorted(set(sans) | set(inner))), via)
                            # Route and controls are both identity dimensions.
                            # Otherwise a safe path can hide an unsafe one, and
                            # two semantically distinct wrapper paths become a
                            # single candidate in violation of the class plan.
                            if new in seen:
                                continue
                            if len(caller.param_sinks) >= self.MAX_SUMMARY_ENTRIES:
                                self.summary_capped += 1
                                break
                            caller.param_sinks.append(new)
                            seen.add(new)
                            added += 1
                            self.transitive_summaries += 1
            if not added:
                break

    def _link_field_flows(self):
        """Join a tainted field WRITE to a field READ in the same class.

        State is a taint channel. A service that stores request data on `this`
        in one method and reads it in another had no flow at all, because taint
        lived only in local variables and died at the end of the method that
        created it. Scoped to the declaring class, and to fields of the same
        name, so unrelated classes cannot be linked by a common field name like
        `data`.
        """
        writes = {}
        reads = {}
        for f in self.facts:
            for sym in f.symbols:
                cls = _owning_class(sym.qualified)
                for fname, sid, sans in (sym.field_writes or []):
                    writes.setdefault((f.file, cls, fname), []).append(
                        (sym, sid, sans))
                for fname, sk_id, skind, sans in (sym.field_reads or []):
                    reads.setdefault((f.file, cls, fname), []).append(
                        (sym, sk_id, skind, sans))
        for key, ws in writes.items():
            for (wsym, sid, wsans) in ws:
                for (rsym, sk_id, skind, rsans) in reads.get(key, []):
                    fl = Flow("",
                              sid, sk_id, skind,
                              sorted(set(wsans) | set(rsans)), [],
                              rsym.loc, path=[wsym.id, rsym.id])
                    fl.interprocedural = wsym.id != rsym.id
                    fl.id = _generated_flow_id(fl, "field")
                    if any(x.source_id == fl.source_id and
                           x.sink_id == fl.sink_id and
                           _same_flow_obligation(x, fl)
                           for x in self.flows):
                        continue
                    self.flows.append(fl)
                    self.interprocedural_flows += 1

    def _link_interprocedural_flows(self):
        """Join tainted call arguments to the callee's parameter->sink summary.

        Taint tracking is intra-procedural, so a flow whose source is in `bad()`
        and whose sink is in `badSink(data)` did not exist at all -- not a weak
        flow, no flow. That is the single largest source of missed findings on
        any corpus whose test cases pass data between methods, and it is the
        difference between a per-file scanner and a whole-program one.

        Only RESOLVED call edges are used. An ambiguous callee could bind to a
        method that does not reach a sink, and inventing a flow there would be a
        false positive with a confident-looking trace.
        """
        self.interprocedural_flows = 0
        self.virtual_dispatch_flows = 0
        # Which conjunct of the join fails, counted rather than assumed. The
        # join needs ALL of: a tainted call argument, a callee summary under
        # that name, a resolved (or virtual) edge, a non-entrypoint callee, and
        # matching parameter indices.
        self.join_counters = {
            "tainted_call_args_seen": 0, "joined": 0, "no_callee_summary": 0,
            "callee_is_entrypoint": 0, "no_resolved_edge": 0,
            "param_index_mismatch": 0, "joined_via_hierarchy": 0,
            # `no_callee_summary` conflates two very different things. A callee
            # that is not a symbol in this repository at all -- a library or
            # runtime function -- can NEVER have a summary, and counting it as a
            # missing summary inflates the term with cases no amount of
            # analysis could fix. Only the second is a real gap.
            "callee_not_in_repo": 0, "callee_in_repo_no_summary": 0,
        }
        self._link_field_flows()
        by_name = {}
        all_names = set()
        for sym in self.symbols.values():
            all_names.add(sym.name)
            if sym.param_sinks:
                by_name.setdefault(sym.name, []).append(sym)
        if not by_name:
            return
        for f in self.facts:
            for caller in f.symbols:
                for entry in (caller.tainted_call_args or []):
                    name, idx, source_id, sans = entry
                    self.join_counters["tainted_call_args_seen"] += 1
                    _outcome = ""
                    if not by_name.get(name):
                        self.join_counters["no_callee_summary"] += 1
                        self.join_counters[
                            "callee_in_repo_no_summary" if name in all_names
                            else "callee_not_in_repo"] += 1
                    for callee in by_name.get(name, []):
                        if callee.id == caller.id:
                            continue
                        # An entrypoint's parameters are ALREADY modelled as
                        # sources, so its own intra-procedural analysis covers
                        # this. Linking into it duplicates the flow under a new
                        # id, which bypasses whatever suppression applied to the
                        # original -- `doGet` calling `doPost(request, response)`
                        # produced 141 duplicate XSS findings that way.
                        if callee.is_entrypoint:
                            _outcome = _outcome or "callee_is_entrypoint"
                            continue
                        # Require a resolved edge: same file, same package, or
                        # an actual call edge we bound.
                        # Only RESOLVED call edges. A same-file name match is
                        # not a call: it invented flows into every helper that
                        # happened to share a method name, and cost 26 points of
                        # false-positive rate on the development corpus.
                        #
                        # A VIRTUAL call is the one principled exception. When
                        # the receiver's type is unknown but the callee
                        # overrides a method declared by one of its own
                        # ancestors, the class hierarchy -- not a name -- is the
                        # evidence that this implementation can be the target.
                        _resolved = callee.id in self.callees.get(caller.id, set())
                        _virtual = (not _resolved) and self._is_override(callee)
                        if not _resolved and not _virtual:
                            _outcome = _outcome or "no_resolved_edge"
                            continue
                        for entry2 in callee.param_sinks:
                            pname, pidx, skind, sk_id = entry2[:4]
                            inner = entry2[4] if len(entry2) > 4 else ()
                            if pidx != idx:
                                _outcome = _outcome or "param_index_mismatch"
                                continue
                            # Report at the SINK, not at the callee's
                            # declaration. With one-hop summaries those were
                            # nearly the same place; once a summary can travel
                            # several hops the callee is only the ENTRANCE to
                            # the chain, and pointing there sends a reader --
                            # and any ground-truth location match -- to a
                            # function that contains no sink at all.
                            _snk = self.sinks.get(sk_id)
                            _sloc = (Loc(_snk.loc.file, _snk.loc.line,
                                         func=callee.qualified)
                                     if _snk is not None and _snk.loc is not None
                                     else Loc(self.file_of.get(callee.id, f.file),
                                              callee.loc.line,
                                              func=callee.qualified))
                            _via = list(entry2[5]) if len(entry2) > 5 else []
                            fl = Flow(
                                "",
                                source_id, sk_id, skind,
                                sorted(set(sans) | set(inner)), [],
                                _sloc,
                                path=[caller.id, callee.id] + _via)
                            fl.interprocedural = True
                            if _virtual:
                                # At most one implementation runs; we cannot say
                                # which. Record it as an assumption so this can
                                # never reach the blocking tier.
                                fl.assumed_propagation = True
                                self.virtual_dispatch_flows += 1
                            fl.id = _generated_flow_id(fl, "interprocedural")
                            if any(x.source_id == fl.source_id and
                                   x.sink_id == fl.sink_id and
                                   _same_flow_obligation(x, fl)
                                   for x in self.flows):
                                continue        # the intra-procedural pass has it
                            self.flows.append(fl)
                            self.interprocedural_flows += 1
                            _outcome = "joined"
                            self.join_counters["joined"] += 1
                            if _virtual:
                                self.join_counters["joined_via_hierarchy"] += 1
                    if _outcome and _outcome != "joined":
                        self.join_counters[_outcome] += 1

    # ------------------------------------------------------------------ #
    def _build_boundaries(self):
        """Attach a trust boundary to every untrusted source.

        The invariant this enforces: a detected untrusted source attaches to a
        known boundary, an ambient boundary, or an explicit unresolved-boundary
        diagnostic. Before this existed, a source whose entrypoint could not be
        named simply had no boundary, which downstream reads as unreachable --
        and unreachable findings get deprioritised. A missing boundary was a
        silent suppression.
        """
        # symbol spans per file, so a source can be attributed to its function
        spans: Dict[str, List] = {}
        for f in self.facts:
            spans[f.file] = sorted(
                ((sym.loc.line, sym.loc.end_line or sym.loc.line, sym.id)
                 for sym in f.symbols), key=lambda t: t[0])

        for f in self.facts:
            file_boundary = None
            for sym in f.symbols:
                b = _B.for_symbol(sym)
                if b is not None:
                    b.file = f.file
                    b.line = sym.loc.line
                    file_boundary = file_boundary or b
                    break
            ambient = _B.ambient_for_role(f.role)

            for src in f.sources:
                b = None
                # 1. the source kind itself names the boundary
                k = _B.MODEL_DERIVED_SOURCES.get(src.kind) or \
                    _B.INTRINSIC_SOURCE_BOUNDARY.get(src.kind)
                if k:
                    b = _B.Boundary(kind=k, resolution="resolved",
                                    framework="", file=f.file, line=src.loc.line,
                                    evidence=f"source kind {src.kind}",
                                    confidence=0.75)
                # 2. the enclosing symbol
                if b is None:
                    owner = None
                    for lo, hi, sid in spans.get(f.file, []):
                        if lo <= src.loc.line <= max(hi, lo):
                            owner = self.symbols.get(sid)
                    if owner is not None:
                        ob = _B.for_symbol(owner)
                        if ob is not None:
                            ob.file, ob.line = f.file, owner.loc.line
                            b = ob
                        elif owner.is_entrypoint:
                            b = _B.Boundary(
                                kind=_B.normalise_entry_kind(owner.entry_kind),
                                resolution="resolved", file=f.file,
                                line=owner.loc.line, symbol=owner.qualified,
                                evidence="symbol marked entrypoint")
                # 3. any boundary established elsewhere in the same file
                if b is None and file_boundary is not None:
                    b = _B.Boundary(**{**file_boundary.dict(),
                                       "line": src.loc.line,
                                       "confidence": 0.6,
                                       "evidence": file_boundary.evidence +
                                                   " (file-level)"})
                # 4. the file's role is itself a boundary
                if b is None and ambient:
                    b = _B.Boundary(kind=ambient[0], resolution="ambient",
                                    framework=ambient[1], file=f.file,
                                    line=src.loc.line,
                                    evidence=f"file role {f.role}",
                                    confidence=0.55)
                # 5. nothing named it. Say so, loudly.
                if b is None:
                    b = _B.Boundary(kind="unresolved", resolution="unresolved",
                                    file=f.file, line=src.loc.line,
                                    evidence=f"untrusted source {src.kind} with no "
                                             f"identifiable entrypoint",
                                    confidence=0.4)
                    _D.caught(
                        "graph", "unresolved_boundary",
                        RuntimeError(f"{f.file}:{src.loc.line} {src.kind}"),
                        severity="warning", impact="edges_unresolved",
                        path=f.file, line=src.loc.line, affects=[src.kind],
                        message=(f"Untrusted source of kind {src.kind!r} at "
                                 f"{f.file}:{src.loc.line} could not be attached "
                                 f"to a trust boundary. The flow is preserved and "
                                 f"NOT treated as dead code; its reachability is "
                                 f"unknown, not absent."),
                        remediation="Add an entrypoint pattern for this stack, or "
                                    "confirm the file is reached by a mechanism "
                                    "PRISM does not model.")
                self.source_boundary[src.id] = b

    def boundary_summary(self) -> Dict[str, int]:
        out: Dict[str, int] = defaultdict(int)
        for b in self.source_boundary.values():
            out[f"{b.resolution}:{b.kind}"] += 1
        return dict(out)

    def unresolved_boundary_count(self) -> int:
        return sum(1 for b in self.source_boundary.values()
                   if b.resolution == "unresolved")

    def _apply_taint_terminators(self):
        """Cancel flows whose taint passed through a callee that cannot forward it.

        This is where the interprocedural question recorded during extraction gets
        answered. Resolving it removes the largest single class of false positive:
        a helper that takes the request and returns a constant looks, to any
        analysis that stops at the call boundary, exactly like one that returns the
        parameter.
        """
        self.terminated_flows = 0
        self.assumed_propagation_flows = 0
        for fl in self.flows:
            vias = [x[4:] for x in fl.sanitizers if x.startswith("via:")]
            if not vias:
                continue
            verdicts = [self.call_propagates(v, fl.loc.file) for v in vias]
            if any(v is False for v in verdicts) and not any(v for v in verdicts):
                fl.sanitizers = sorted(set(fl.sanitizers) | {"taint_terminator"})
                self.terminated_flows += 1
            elif any(v is None for v in verdicts):
                # Propagation through this callee was ASSUMED, not determined:
                # the callee could not be resolved, so PRISM does not know
                # whether it forwards its argument. Conservative for detection
                # -- the flow is kept -- but it is an unresolved assumption, and
                # the blocking tier must not rest on one.
                fl.assumed_propagation = True
                self.assumed_propagation_flows += 1

    # ------------------------------------------------------------------ #
    def _build_return_summaries(self):
        """Decide, per symbol, whether its return value carries its arguments.

        Taint tracking that stops at the call boundary has to guess, and guessing
        "tainted" turns every helper into a false positive while guessing "clean"
        hides real flows. Neither is necessary: the callee is usually defined in
        the same repo, so the question is answerable. A method whose returns are
        all literals -- the `return "bar";` helper that the OWASP Benchmark uses
        precisely to catch scanners that assume propagation -- cannot carry taint,
        and a method that returns an expression built from its parameters must.

        Records `propagates` per symbol id. Unknown stays absent, and callers
        treat absent as propagating, so the conservative direction is preserved
        for anything we could not resolve.
        """
        self.returns_taint: Dict[str, bool] = {}
        for f in self.facts:
            for sym in f.symbols:
                verdict = sym.returns_taint
                if verdict is None:
                    continue
                self.returns_taint[sym.id] = verdict

    def call_propagates(self, callee_name: str, from_file: str = "") -> Optional[bool]:
        """Resolve a callee by name and report whether it forwards argument taint."""
        short = self._short(callee_name)
        if not short:
            return None
        cands = self.sym_by_name.get(short)
        if not cands:
            return None
        same = [c for c in cands if self.file_of.get(c) == from_file]
        pool = same or cands
        verdicts = {self.returns_taint[c] for c in pool if c in self.returns_taint}
        if not verdicts:
            return None
        # If any resolved candidate propagates, assume propagation.
        return True if True in verdicts else False

    # ------------------------------------------------------------------ #
    MODEL_DERIVED = {"llm_output", "tool_result", "retrieved_doc", "agent_memory"}

    def _mark_agent_boundaries(self):
        """In an agentic system the trust boundary is the model, not the socket.

        A function that ingests model-derived data (an LLM completion, a tool
        result, a retrieved document, agent memory) is receiving attacker-
        influenceable input just as surely as an HTTP handler is -- the attacker
        simply reaches it through a poisoned document or a prompt-injected ticket
        instead of a TCP connection. If we only treat network handlers as
        entrypoints, every agentic finding is scored as unreachable dead code and
        triage discards exactly the classes (66/70/71/77/79/82/84) that motivated
        this taxonomy.

        So: promote such symbols to entrypoints of kind 'agent'. Also promote
        symbols declared in files whose role is an agent definition (SKILL.md,
        MCP manifest, tool registry), which are invoked by a planner we cannot see.
        """
        src_syms: Dict[str, Set[str]] = defaultdict(set)
        for f in self.facts:
            # map each source to the symbol whose line range contains it
            spans = sorted(
                ((s.loc.line, s.loc.end_line or s.loc.line, s.id) for s in f.symbols),
                key=lambda t: t[0])
            for s in f.sources:
                if s.kind not in self.MODEL_DERIVED:
                    continue
                owner = None
                for start, end, sid in spans:
                    if start <= s.loc.line and (end == 0 or s.loc.line <= end):
                        owner = sid
                    elif start > s.loc.line:
                        break
                if owner is None:
                    owner = self._symbol_for_func(s.loc.func)
                if owner:
                    src_syms[owner].add(s.kind)

        for sid, kinds in src_syms.items():
            sym = self.symbols.get(sid)
            if sym is None or sym.is_entrypoint:
                continue
            sym.is_entrypoint = True
            sym.entry_kind = "agent"
            sym.route = f"<model-derived:{','.join(sorted(kinds))}>"
            self.entrypoints.append(sid)

        for f in self.facts:
            if f.role != "agent_def":
                continue
            for s in f.symbols:
                if not s.is_entrypoint:
                    s.is_entrypoint = True
                    s.entry_kind = "agent"
                    self.entrypoints.append(s.id)

    def _symbol_for_func(self, func: str) -> Optional[str]:
        for sid, sym in self.symbols.items():
            if sym.qualified == func:
                return sid
        return None

    @staticmethod
    def _short(raw: str) -> str:
        """Method name of a call site, via the real parser.

        Was `raw.split("(")[0].split(".")[-1]`, which returned "" for any
        receiver containing a parenthesis -- constructors, casts, chained calls.
        See prism/callref.py for what that cost.
        """
        ref = _CR.parse(raw)
        # A constructor's parsed method is `<init>`, but the SYMBOL a
        # constructor declaration produces is named after its class. Looking up
        # `<init>` finds nothing, so `new Bean(tainted)` resolved to no target,
        # built no call edge, and the join scored it `no_resolved_edge` -- even
        # though Bean's constructor carried a param->sink summary sitting right
        # there in the table. Construction is a call; its callee is the class.
        if ref.is_constructor and ref.named_class:
            return ref.named_class
        return ref.method

    #: Every call site lands in exactly one of these.
    EDGE_STATES = ("resolved", "ambiguous", "unresolved", "external",
                   "untyped_receiver", "dynamic_dispatch",
                   "framework_generated", "reflection", "budget_limited",
                   # A call whose text PRISM could not parse. Its own state, so
                   # it can never hide inside "external".
                   "parse_failed")

    _REFLECTIVE = re.compile(
        r"\b(getMethod|getDeclaredMethod|invoke|newInstance|Class\.forName|"
        r"getattr|__getattribute__|eval|reflect\.|Method\.invoke)\b")
    _DYNAMIC = re.compile(r"\[[^\]]+\]\s*\(|\.\s*call\(|\.\s*apply\(|"
                          r"\bdispatch\b|\bhandler\s*\(")

    def _edge_state(self, raw: str, name: str, recv_type: str,
                    internal: bool, target: Optional[str] = None) -> str:
        """Classify a call site into the graph-hole taxonomy."""
        if target:
            return "resolved"
        if not _CR.parse(raw).parse_ok:
            return "parse_failed"
        if self._REFLECTIVE.search(raw):
            return "reflection"
        if self._DYNAMIC.search(raw):
            return "dynamic_dispatch"
        if internal:
            if not name or name not in self.sym_by_name:
                return "unresolved"
            return "ambiguous" if len(self.sym_by_name[name]) > 1 else "unresolved"
        if recv_type and recv_type not in self.repo_classes:
            return "external"
        owner = _class_in_call(raw)
        if owner and owner not in self.repo_classes:
            return "external"
        if not name or name not in self.sym_by_name:
            # The method name is defined NOWHERE in this repository, so the call
            # cannot possibly land here whatever the receiver turns out to be.
            # That is positive evidence of an external call, not a typing hole:
            # `IO.logger.log(...)` was counted against graph completeness even
            # though no `log` exists in the repo to resolve to.
            return "external"
        head = raw.split("(")[0].strip()
        if "." in head or "::" in head:
            # Qualified through a receiver we could not type, AND the name IS
            # defined here. This is a genuine hole in type inference.
            return "untyped_receiver"
        return "external"

    def _is_internal_candidate(self, raw: str, name: str, recv_type: str) -> bool:
        """Does this call site plausibly target a symbol defined in this repo?

        Deciding this by short-name collision alone was wrong in a way that
        corrupted the headline metric, not just the graph: `cookie.getName()`,
        `System.getProperty()` and `cipher.init()` are library calls, but the
        repository happens to define *some* method with each of those names, so
        all 2,139 of them were counted as internal candidates PRISM had failed
        to bind. They inflated the denominator and the unresolved count at the
        same time.

        A call is internal only with positive evidence: the receiver's type is a
        class we define, the call text names a class we define, or the call is
        unqualified and the name is ours.
        """
        ref = _CR.parse(raw)
        if not ref.parse_ok:
            # A call we could not parse is UNKNOWN, not external. Booking it
            # external is what removed 8,291 call sites from the denominator of
            # the metric meant to detect exactly this.
            return False
        if not name or name not in self.sym_by_name:
            return False
        # Receiver type is known: decisive in both directions.
        if recv_type:
            return recv_type in self.repo_classes
        owner = _class_in_call(raw)
        if owner:
            return owner in self.repo_classes
        head = raw.split("(")[0].strip()
        if "." not in head and "::" not in head:
            return True         # unqualified call to a name we define
        # Qualified through a lowercase receiver we could not type. Treat the
        # package prefix as evidence when there is one.
        pkg = _package_in_call(raw)
        if pkg:
            return any(pkg in self.file_of.get(c, "").replace(os.sep, ".")
                       for c in self.sym_by_name.get(name, ()))
        return False

    def _resolve(self, raw: str, f: SecurityFacts,
                 recv_type: str = "") -> Optional[str]:
        """Bind a call site to a definition, most precise evidence first.

        Name-only resolution cannot separate `scr.getTheValue()` from any other
        `getTheValue` in the repository, so it fell back to same-file, then
        same-directory, then "give up". Two stronger signals were already in the
        IR and unused: the receiver's inferred type, and the package path that a
        fully-qualified call carries in its own text.
        """
        name = self._short(raw)
        if not name:
            return None
        cands = self.sym_by_name.get(name)
        if not cands:
            return None

        # 0. A constructor invocation binds to the class's own constructor,
        #    whose symbol carries the class name. Object creation is a call, and
        #    leaving it out of the graph hid every repository-defined
        #    constructor.
        ref = _CR.parse(raw)
        if ref.is_constructor and ref.named_class:
            hit = self.sym_by_class_method.get((ref.named_class, ref.named_class))
            if hit:
                return hit[0]
            if ref.named_class not in self.repo_classes:
                return None            # a library constructor: positively external

        # 1. Receiver type: `scr.getTheValue(...)` where scr : SeparateClassRequest.
        if recv_type:
            hit = self.sym_by_class_method.get((recv_type, name))
            if hit:
                return hit[0]
            if recv_type not in self.repo_classes:
                # Decisive NEGATIVE evidence: we know the receiver's type and it
                # is not ours, so this call cannot land in this repository. The
                # same-directory fallback below would otherwise bind
                # `cookie.getName()` to whatever getName happens to sit next to
                # it -- an edge that does not exist.
                return None

        # 2. The call text itself names the class: `a.b.Utils.getOSCommandString`.
        owner = _class_in_call(raw)
        if owner:
            hit = self.sym_by_class_method.get((owner, name))
            if hit:
                return hit[0]

        # 3. Fully-qualified package prefix must appear in the candidate's path.
        pkg = _package_in_call(raw)
        if pkg:
            byp = [c for c in cands
                   if pkg in self.file_of.get(c, "").replace(os.sep, ".")]
            if len(byp) == 1:
                return byp[0]
            if byp:
                cands = byp

        same_file = [c for c in cands if self.file_of.get(c) == f.file]
        if same_file:
            return same_file[0]

        # 4. An import naming the candidate's package.
        imports = [i for i in (f.imports or [])]
        if imports:
            byi = [c for c in cands
                   if any(imp.rsplit(".", 1)[0] and
                          imp.rsplit(".", 1)[0] in
                          self.file_of.get(c, "").replace(os.sep, ".")
                          for imp in imports)]
            if len(byi) == 1:
                return byi[0]

        d = os.path.dirname(f.file)
        same_pkg = [c for c in cands if os.path.dirname(self.file_of.get(c, "")) == d]
        if len(same_pkg) == 1:
            return same_pkg[0]
        if same_pkg:
            # Several same-named definitions in the same package and nothing to
            # choose between them. Picking the first is a FORCED binding: it
            # invents an edge to an arbitrary one, and every conclusion drawn
            # through it is confidently wrong. Report it as ambiguous instead.
            return None
        return cands[0] if len(cands) == 1 else None

    def _propagate_container_guards(self):
        """A guard declared on a controller class covers its methods. Approximated by
        file+enclosing-container prefix, which is right for Spring/Nest/Django CBVs."""
        by_container: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
        for sid, sym in self.symbols.items():
            cont = sym.qualified.split(":")[-1]
            cont = cont.rsplit(".", 1)[0] if "." in cont else ""
            by_container[(self.file_of[sid], cont)].add(sid)
        for g in list(self.guards):
            for c in list(g.covers):
                sym = self.symbols.get(c)
                if not sym:
                    continue
                cont = sym.qualified.split(":")[-1]
                cont = cont.rsplit(".", 1)[0] if "." in cont else ""
                if not cont:
                    continue
                for sib in by_container.get((self.file_of[c], cont), ()):
                    if g.declarative and sib != c and sym.name in ("<module>", "__init__"):
                        if g.protects:
                            self.guards_by_symbol[sib].add(g.kind)

    # ------------------------------------------------------------------ #
    def reachable_from(self, start: str, max_depth: int = MAX_DEPTH) -> Dict[str, int]:
        if start in self._reach_cache:
            return self._reach_cache[start]
        seen = {start: 0}
        q = deque([(start, 0)])
        while q:
            cur, d = q.popleft()
            if d >= max_depth:
                continue
            for nxt in self.callees.get(cur, ()):
                if nxt not in seen:
                    seen[nxt] = d + 1
                    q.append((nxt, d + 1))
        self._reach_cache[start] = seen
        return seen

    def entry_reachability(self) -> Dict[str, Tuple[str, int]]:
        """symbol id -> (nearest entrypoint id, depth)."""
        out: Dict[str, Tuple[str, int]] = {}
        for e in self.entrypoints:
            for sid, d in self.reachable_from(e).items():
                if sid not in out or d < out[sid][1]:
                    out[sid] = (e, d)
        return out

    def path_from_entry(self, entry: str, target: str) -> List[str]:
        if entry == target:
            return [entry]
        prev: Dict[str, str] = {}
        q = deque([entry])
        seen = {entry}
        while q:
            cur = q.popleft()
            for nxt in self.callees.get(cur, ()):
                if nxt in seen:
                    continue
                seen.add(nxt)
                prev[nxt] = cur
                if nxt == target:
                    p, node = [target], target
                    while node in prev:
                        node = prev[node]
                        p.append(node)
                    return list(reversed(p))
                q.append(nxt)
        return [target]

    def guards_on_path(self, path: Sequence[str]) -> Set[str]:
        out: Set[str] = set()
        for sid in path:
            out |= self.guards_by_symbol.get(sid, set())
        return out

    def authz_verdict_for(self, func_name: str) -> Tuple[str, str]:
        """(verdict, reason) for the authorisation checks inside one function.

        A guard's presence is not the question. Three methods on the diagnostic
        corpus contain the SAME authorisation expression and two of them are
        broken, because the value the expression tests is attacker-supplied in
        those two. So the answer here is about what the check decides upon:

            "protected"   every authorisation check decides on server-derived
                          values
            "defeated"    at least one decides on attacker-controlled data --
                          the attacker picks the answer, so it restricts nothing
            "unresolved"  provenance could not be established. NOT protected:
                          an unproven guard must never suppress a finding
            "none"        no inline authorisation check here at all
        """
        found = [g for g in self.guards
                 if g.kind == "authz" and not g.declarative
                 and (g.scope_value == func_name
                      or (g.loc.func or "").endswith(func_name))]
        if not found:
            return "none", ""
        if any(g.resolution == "ineffective" for g in found):
            g = next(x for x in found if x.resolution == "ineffective")
            return "defeated", g.ineffective_reason
        if any(g.resolution == "unresolved" for g in found):
            g = next(x for x in found if x.resolution == "unresolved")
            return "unresolved", g.ineffective_reason
        return "protected", (f"authorisation decides on server-derived values "
                             f"({found[0].subject})")

    # ------------------------------------------------------------------ #
    def exposed_flows(self) -> List[Tuple[Flow, Symbol, List[str], Set[str]]]:
        """Every flow whose containing symbol is reachable from an entrypoint.

        Returns (flow, containing symbol, entry->symbol path, guards on that path).
        This single method backs classes 1-9, 13, 15, 17, 34, 36, 47, 70, 79, 82.
        """
        er = self.entry_reachability()
        out = []
        for fl in self.flows:
            sid = fl.path[0] if fl.path else None
            if not sid or sid not in self.symbols:
                continue
            if sid in er:
                entry, _ = er[sid]
                p = self.path_from_entry(entry, sid)
            elif self.symbols[sid].is_entrypoint:
                entry, p = sid, [sid]
            else:
                # unreachable from a known entry: still report, lower priority
                entry, p = "", [sid]
            fl.interprocedural = len(p) > 1
            out.append((fl, self.symbols[sid], p, self.guards_on_path(p)))
        return out

    def weak_guards_on_path(self, path) -> Set:
        """Controls on the path that exist but do not protect."""
        out = set()
        for sid in path:
            out |= self.weak_guards_by_symbol.get(sid, set())
        return out

    def peer_sets(self, role: str) -> Dict[str, List[Symbol]]:
        """Cluster symbols for convention mining (Pass 3).

        Peers = same file role + same package directory + same framework family.
        Repo-calibrated, so precision does not degrade on unusual codebases.
        """
        groups: Dict[str, List[Symbol]] = defaultdict(list)
        for f in self.facts:
            if f.role != role:
                continue
            fw = f.frameworks[0] if f.frameworks else "none"
            key = f"{os.path.dirname(f.file)}|{fw}"
            for s in f.symbols:
                if s.name == "<module>":
                    continue
                groups[key].append(s)
        return {k: v for k, v in groups.items() if len(v) >= 3}

    def chains(self) -> List[Tuple[Flow, Flow, Symbol]]:
        """Class 58. A chain exists when the *output* of one dangerous operation
        becomes the *input* of another -- SSRF response into a deserialiser, LLM
        output into exec, retrieved document into a prompt that drives a tool call.

        Free here; structurally impossible in a per-class swarm, because no single
        agent ever holds both halves.
        """
        by_symbol: Dict[str, List[Flow]] = defaultdict(list)
        for fl in self.flows:
            if fl.path:
                by_symbol[fl.path[0]].append(fl)
        out = []
        for sid, fls in by_symbol.items():
            sym = self.symbols.get(sid)
            if not sym:
                continue
            first = [f for f in fls if f.sink_kind in
                     ("http_out", "prompt", "tool_invoke", "fs_path", "db_read")]
            second = [f for f in fls if f.sink_kind in
                      ("deserialize", "exec", "eval", "code_exec", "sql", "template",
                       "file_write", "memory_write")]
            for a in first:
                for b in second:
                    if a.id == b.id:
                        continue
                    src_b = self.sources.get(b.source_id)
                    if src_b and src_b.kind in DERIVED_SOURCES:
                        out.append((a, b, sym))
        return out

    def stats(self) -> Dict[str, object]:
        # Resolution is measured over calls to names this repo DEFINES. Counting
        # library calls as "unresolved" would make every healthy repo look broken
        # and would hide the failure mode that actually matters: dynamic dispatch
        # and DI proxies inside the codebase.
        denom = self.internal_candidates
        res = 1.0 - (self.unresolved_edges / denom) if denom else 1.0
        er = self.entry_reachability()
        return {
            "symbols": len(self.symbols),
            "entrypoints": len(self.entrypoints),
            "call_edges": self.total_edges,
            "internal_call_edges": self.internal_candidates,
            "external_call_edges": self.external_edges,
            "edge_resolution_rate": round(res, 3),
            "edge_states": dict(self.edge_states),
            "untyped_receiver_edges": self.edge_states.get("untyped_receiver", 0),
            # Resolution measured over every call site whose target could
            # plausibly be in this repository -- including the ones we could not
            # type. Excluding those is how a rate reaches 100% while the graph
            # gets no better.
            "edge_resolution_rate_strict": round(
                self.edge_states.get("resolved", 0) /
                max(1, self.edge_states.get("resolved", 0)
                    + self.edge_states.get("ambiguous", 0)
                    + self.edge_states.get("unresolved", 0)
                    + self.edge_states.get("untyped_receiver", 0)
                    + self.edge_states.get("dynamic_dispatch", 0)
                    + self.edge_states.get("reflection", 0)
                    + self.edge_states.get("parse_failed", 0)), 3),
            "parse_failed_edges": self.edge_states.get("parse_failed", 0),
            "boundaries": self.boundary_summary(),
            "relations": self.relations.summary(),
            "unresolved_boundaries": self.unresolved_boundary_count(),
            "unresolved_edges": self.unresolved_edges,
            "ambiguous_edges": self.ambiguous_edges,
            "reachable_symbols": len(er),
            "flows": len(self.flows),
            "guards": len(self.guards),
            "sinks": len(self.sinks),
            "sources": len(self.sources),
            "interprocedural_flows": self.interprocedural_flows,
            # Summary-closure cost and reach. Reported on every scan: a
            # fixpoint that silently truncates (`summary_capped` > 0) has
            # stopped looking, and that must be visible in the scan's own
            # numbers rather than inferred from a missing finding.
            "transitive_summaries": getattr(self, "transitive_summaries", 0),
            "summary_rounds": getattr(self, "summary_rounds", 0),
            "summary_capped": getattr(self, "summary_capped", 0),
            "virtual_dispatch_flows": getattr(self, "virtual_dispatch_flows", 0),
            "join_counters": dict(getattr(self, "join_counters", {}) or {}),
        }
