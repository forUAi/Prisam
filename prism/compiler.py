"""Ledger-backed repository compilation over the existing PRISM pipeline.

This is the first vertical integration seam.  It does not replace extraction,
the SPG, detectors, proof or reporting.  It declares the subject and class work
before `pipeline.scan`, observes every raw finding before report deduplication,
and projects the six-dimensional completeness snapshot back into `ScanResult`.

Current detectors do not expose their complete defended analysis universes.
Accordingly, enumerable applicable classes remain universe-incomplete here even
when a legacy detector returned normally.  That is intentional: persistence
must reveal the missing universe instrumentation before worker parallelism can
turn it into silent loss.
"""
from __future__ import annotations

import ast
import importlib.metadata
import copy
import hashlib
import json
import os
import platform
import uuid
from collections import defaultdict
from dataclasses import asdict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from . import (certificate as certificate_module, executor as executor_module,
               extract, fixedpoint as fixedpoint_module, graph,
               identity as identity_module,
               ledger as ledger_module, llm as llm_module, model, pipeline,
               protocol as protocol_module, prove, queries, relations,
               registry as registry_module, report as report_module, rules,
               runtime_command as runtime_command_module,
               taxonomy as taxonomy_module, universe as universe_module)
from .identity import (identify_analysis, identify_artifact,
                       canonical_json, module_bundle_digest, digest_value)
from .evidence import (CandidateEvidence, EvidenceArchive, EvidenceError,
                       EvidenceFact, EvidencePacketBuilder, ExpansionOption,
                       SourceSpan)
from .adjudication import DeterministicAdjudicator
from .ledger import (CandidateGenerationState, CandidateState,
                     FixedPointState, Ledger, UniverseState)
from .modelgate import ModelBudget, ModelGate
from .registry import (CLASS_SPECS, CompletenessKind, GeneratorStatus,
                       registry_payload)
from .runtime_orchestration import RuntimeOrchestrator
from .runtime_worker import RuntimeEvidenceArchive, RuntimeWorker
from .taxonomy import BY_ID, TAXONOMY
from .workers import ModelRoute, ModelWorker


SECURITY_MEMORY_REVIEW_SCHEMA = "prism-security-memory-review/1"
CALLABLE_SINK_ALIAS_PROPOSAL_SCHEMA = "prism-callable-sink-alias-proposal/1"
SECURITY_MEMORY_PROJECTION_SCHEMA = "prism-security-memory-projection/1"

# The first trusted learned-SIR projection is intentionally tiny.  The exact
# fully-qualified Python call avoids import-alias inference, and the AST check
# below accepts only a one-parameter pass-through wrapper.  Broader callable
# summaries remain review obligations until an equally deterministic projector
# exists for them.
_TRUSTED_PYTHON_XML_CALL = "lxml.etree.fromstring"


class ArtifactChangedDuringAnalysis(RuntimeError):
    """The second repository read no longer matches the identified subject."""


class RepositoryDiscoveryFailed(RuntimeError):
    """Repository traversal omitted scope and therefore cannot be complete."""


def _inside_root(root: str, path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    absolute = os.path.abspath(path)
    try:
        if os.path.commonpath([root, absolute]) != root:
            return None
    except ValueError:
        return None
    return os.path.relpath(absolute, root).replace(os.sep, "/")


def _model_policy(llm) -> Dict[str, Any]:
    return {
        "adapter": getattr(llm, "name", type(llm).__name__),
        "implementation": "%s.%s" % (
            type(llm).__module__, type(llm).__qualname__),
        "model": getattr(llm, "model", getattr(llm, "model_id", "")),
        "endpoint": getattr(llm, "url", ""),
    }


def _default_model_route(llm) -> Optional[ModelRoute]:
    """Adapt a legacy provider to one governed, single-attempt worker route."""
    if isinstance(llm, llm_module.NullLLM):
        return None
    provider = str(getattr(llm, "name", type(llm).__name__))
    model_name = str(getattr(
        llm, "model", getattr(llm, "model_id", provider)))
    model_version = str(
        getattr(llm, "model_version", "") or
        os.environ.get("PRISM_LLM_MODEL_VERSION") or model_name)
    price_in = float(os.environ.get("PRISM_LLM_USD_PER_1K_IN", "0.003"))
    price_out = float(os.environ.get("PRISM_LLM_USD_PER_1K_OUT", "0.015"))
    budget = ModelBudget(
        max_calls=int(os.environ.get("PRISM_LLM_MAX_CALLS", "200")),
        max_tokens=int(os.environ.get("PRISM_LLM_MAX_TOKENS", "2000000")),
        max_usd=float(os.environ.get("PRISM_LLM_MAX_USD", "25")),
        usd_per_1k_in=price_in, usd_per_1k_out=price_out)
    return ModelRoute(
        gate=ModelGate(
            llm, provider=provider, budget=budget, attempts=1,
            base_delay_sec=0),
        provider=provider, model=model_name, model_version=model_version,
        tier="efficient", escalated=False,
        input_usd_per_1k=price_in, output_usd_per_1k=price_out)


def _model_dispatch_policy(
        llm, routes: Sequence[ModelRoute],
        adjudicator: Optional[DeterministicAdjudicator]) -> Dict[str, Any]:
    """Canonical model authority payload used at identity and dispatch time."""
    return {
        "dispatch": "ledger-v3-deterministic-first-candidate-workers",
        "legacy_adapter": _model_policy(llm),
        "routes": [route.identity() for route in routes],
        "adjudication": (
            dict(adjudicator.identity) if adjudicator is not None else
            {"enabled": False}),
    }


def _executor_policy(executor) -> Dict[str, Any]:
    if executor is None:
        return {"protocol": protocol_module.PROTOCOL_VERSION,
                "available": False, "implementation": "none"}
    transport = getattr(executor, "_transport", None)
    retry = getattr(executor, "retry", None)
    policy = {
        "protocol": protocol_module.PROTOCOL_VERSION,
        "available": bool(getattr(executor, "available", False)),
        "implementation": "%s.%s" % (
            type(executor).__module__, type(executor).__qualname__),
        "endpoint": getattr(executor, "endpoint", ""),
        "transport": ("%s.%s" % (
            getattr(transport, "__module__", ""),
            getattr(transport, "__qualname__", ""))) if transport else "",
        "retry": asdict(retry) if hasattr(retry, "__dataclass_fields__") else {},
    }
    if (getattr(transport, "__module__", "") ==
            "prism.crucible_transport" and
            getattr(transport, "__qualname__", "") == "protocol_transport"):
        from . import crucible_transport
        source_root = os.path.realpath(crucible_transport.DEFAULT_CRUCIBLE)
        manifest = []
        package_root = os.path.join(source_root, "crucible")
        if os.path.isdir(package_root):
            for directory, _names, files in os.walk(package_root):
                for name in files:
                    if not name.endswith(".py"):
                        continue
                    path = os.path.join(directory, name)
                    try:
                        with open(path, "rb") as stream:
                            file_digest = hashlib.sha256(stream.read()).hexdigest()
                    except OSError:
                        continue
                    manifest.append((
                        os.path.relpath(path, source_root).replace(os.sep, "/"),
                        file_digest))
        policy["local_crucible"] = {
            "vm": crucible_transport.DEFAULT_VM,
            "source_root": source_root,
            "source_bundle_digest": (
                digest_value(sorted(manifest)) if manifest else "unavailable"),
            "source_file_count": len(manifest),
            "protocol_stage": os.path.realpath(os.environ.get(
                "PRISM_PROTOCOL_STAGE",
                os.path.join(source_root, ".prism-stage", "protocol"))),
        }
    return policy


def _analyzer_runtime_identity() -> Dict[str, Any]:
    """Versions of external code that can change extraction or proof output."""
    distributions = {}
    for name in ("prism-security", "tree-sitter-language-pack", "tree-sitter",
                 "sqlglot", "PyYAML"):
        try:
            distributions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            # Preflight decides whether absence is fatal.  Identity still has
            # to distinguish an explicitly degraded environment from one in
            # which the dependency exists.
            distributions[name] = "missing"
    return {
        "python_implementation": platform.python_implementation(),
        "python_version": platform.python_version(),
        "distributions": distributions,
    }


class CompilationObserver:
    """Translate pipeline boundaries into durable ledger observations."""

    def __init__(self, ledger: Ledger, analysis_id: str, artifact_id: str,
                 expected_files: Dict[str, str],
                 *, artifact=None, model_routes: Sequence[ModelRoute] = (),
                 adjudicator: Optional[DeterministicAdjudicator] = None,
                 model_policy_llm=None, model_policy_digest: str = "",
                 evidence_dir: str = "",
                 resume_model_work: bool = False,
                 runtime_executor=None, run_runtime_work: bool = False,
                 resume_runtime_work: bool = False,
                 runtime_limit: int = 0, runtime_evidence_dir: str = "",
                 runtime_executor_policy_digest: str = "",
                 only_classes: Optional[Set[int]] = None):
        self.ledger = ledger
        self.analysis_id = analysis_id
        self.artifact_id = artifact_id
        self.expected_files = dict(expected_files)
        self.only_classes = set(only_classes or ())
        self.artifact = artifact
        self.model_routes = tuple(model_routes)
        self.adjudicator = adjudicator
        self.model_policy_llm = model_policy_llm
        self.model_policy_digest = model_policy_digest
        self.evidence_dir = evidence_dir
        self.resume_model_work = bool(resume_model_work)
        self.runtime_executor = runtime_executor
        self.run_runtime_work = bool(run_runtime_work)
        self.resume_runtime_work = bool(resume_runtime_work)
        self.runtime_limit = int(runtime_limit)
        self.runtime_evidence_dir = runtime_evidence_dir
        self.runtime_executor_policy_digest = runtime_executor_policy_digest
        self.universes: Dict[int, str] = {}
        self.applicable: Dict[int, bool] = {}
        self.raw_candidates: List[Dict[str, str]] = []
        self._candidate_ids: Set[str] = set()
        self._raw_candidate_ids: Set[str] = set()
        self._inventory = None
        self._facts = []
        self._security_facts = []
        self._class_universes = {}
        self._memory_projection_results: Dict[int, Dict[str, Dict[str, Any]]] = {}
        self._flow_candidates: Dict[int, Dict[str, str]] = defaultdict(dict)
        self._location_candidates: Dict[int, Dict[tuple, List[str]]] = defaultdict(
            lambda: defaultdict(list))
        self._structural_lease_family = "structural-proof"
        self._structural_lease_owner = "%s:%s" % (
            self._structural_lease_family, uuid.uuid4().hex)
        self._dedup_lease_family = "presentation-dedup"
        self._dedup_lease_owner = "%s:%s" % (
            self._dedup_lease_family, uuid.uuid4().hex)
        self.model_outcomes: List[Dict[str, Any]] = []
        self.model_recovery: Dict[str, int] = {
            "expired_leases_reclaimed": 0,
            "resumable_candidates_attempted": 0,
        }
        self.runtime_orchestration: Dict[str, Any] = {
            "enabled": self.run_runtime_work,
            "resume_runtime_work": self.resume_runtime_work,
            "limit": self.runtime_limit,
            "eligible_total": 0,
            "outcomes": [],
            "unprocessed_candidate_ids": [],
        }
        self.fixed_point_outcomes: List[Dict[str, Any]] = []
        self._failed_classes: Set[int] = set()

    @staticmethod
    def _applicability(class_id: int, inv) -> tuple:
        if class_id == 3:
            ok = bool({"ldap", "xpath"} & set(inv.sink_kinds))
            return ok, "sink:ldap/xpath present=%s" % ok
        if class_id == 8:
            ok = "response_body" in inv.sink_kinds
            return ok, "response-body sink present=%s" % ok
        if class_id == 86:
            ok = "response_body" in inv.sink_kinds
            return ok, "response-body carrier present=%s; context classified per path" % ok
        evidence = []
        present = False
        for carrier in BY_ID[class_id].carriers:
            ok, why = inv.carrier_present(carrier)
            present = present or ok
            evidence.append("%s=%s (%s)" % (carrier, ok, why))
        return present, "; ".join(evidence)

    def after_extraction(self, inv, facts) -> None:
        self._inventory = inv
        self._facts = list(facts)
        if inv.discovery_errors:
            witness = "repository traversal changed/failed: " + digest_value(
                inv.discovery_errors)
            self.ledger.finish_repository_discovery(
                self.analysis_id, witness=witness, failed=True)
            raise RepositoryDiscoveryFailed(
                "repository traversal failed during extraction: " +
                "; ".join(inv.discovery_errors))
        facts_by_file = {fact.file: fact for fact in facts}
        actual_scope = set(inv.scope_files)
        expected_scope = set(self.expected_files)
        problems: Dict[str, str] = {}
        for rel in sorted(expected_scope - actual_scope):
            problems[rel] = "file disappeared from scope after artifact identity"
        for rel in sorted(actual_scope - expected_scope):
            fact = facts_by_file.get(rel)
            self.ledger.declare_repository_file(
                self.analysis_id, rel, getattr(fact, "sha256", ""))
            problems[rel] = "file entered scope after artifact identity"
        for rel, fact in facts_by_file.items():
            expected = self.expected_files.get(rel)
            if expected is not None and fact.sha256 != expected:
                problems[rel] = (
                    "content changed after artifact identity: expected %s got %s" %
                    (expected, fact.sha256))
        if problems:
            for rel, reason in problems.items():
                self.ledger.set_repository_file_state(
                    self.analysis_id, rel, "ERROR", reason=reason)
            witness = "artifact changed during analysis: " + digest_value(problems)
            self.ledger.finish_repository_discovery(
                self.analysis_id, witness=witness, failed=True)
            raise ArtifactChangedDuringAnalysis(
                "%d in-scope file identity change(s); refusing to bind results "
                "to bytes that were not scanned" % len(problems))
        for rel in inv.files:
            fact = facts_by_file.get(rel)
            if fact is None:
                self.ledger.set_repository_file_state(
                    self.analysis_id, rel, "ERROR",
                    reason="file was inventoried but produced no SecurityFacts")
            else:
                self.ledger.set_repository_file_state(
                    self.analysis_id, rel, "EXTRACTED",
                    facts_digest=digest_value(fact.to_json()))

        if self.artifact is None:
            raise RuntimeError("repository discovery lacks its artifact identity")
        self.ledger.finish_repository_discovery(
            self.analysis_id, witness=self.artifact.manifest_digest)

        sir_generation = digest_value([
            (fact.file, fact.sha256) for fact in sorted(facts, key=lambda f: f.file)])
        for spec in CLASS_SPECS.values():
            applicable, evidence = self._applicability(spec.class_id, inv)
            current = self.ledger.current_universe(
                self.analysis_id, spec.class_id)
            if current is None:
                definition = {
                    "registry": registry_payload()[spec.class_id - 1],
                    "sir_generation": sir_generation,
                    "legacy_detector": spec.detector,
                    "state": "awaiting-post-graph-universe-enumeration",
                }
                universe_id = self.ledger.declare_universe(
                    self.analysis_id, spec.class_id, 0, definition,
                    applicable=applicable, applicability_evidence=evidence)
                current = self.ledger.current_universe(
                    self.analysis_id, spec.class_id)
                assert current is not None and current["universe_id"] == universe_id
            self.universes[spec.class_id] = current["universe_id"]
            self.applicable[spec.class_id] = bool(current["applicable"])

    @staticmethod
    def _facts_with_graph_flows(facts, spg):
        """Project graph-generated flows back into immutable per-file SIR rows.

        ``SPG`` owns interprocedural flows without mutating the extraction
        cache.  The defended universe must nevertheless enumerate that exact
        post-graph flow set, so shallow copies replace only each file's flow
        list while all other extracted facts retain their original identity.
        """
        projected = []
        by_file = {}
        sink_owner = {}
        for fact in facts:
            clone = copy.copy(fact)
            clone.flows = []
            projected.append(clone)
            by_file[fact.file] = clone
            for sink in fact.sinks:
                sink_owner[sink.id] = fact.file
        for flow in spg.flows:
            owner = getattr(getattr(flow, "loc", None), "file", "")
            if owner not in by_file:
                owner = sink_owner.get(flow.sink_id, "")
            if owner not in by_file:
                raise RuntimeError(
                    "graph flow %s has no attributable repository file" % flow.id)
            by_file[owner].flows.append(flow)
        return projected

    def _security_memory_snapshot(
            self) -> fixedpoint_module.SecurityMemorySnapshot:
        """Read memory through the canonical ledger/fixed-point projection."""
        snapshot = self.ledger.fixed_point_frontier_snapshot(
            self.analysis_id, min(CLASS_SPECS))
        return fixedpoint_module.FixedPointEngine._frontier_from_ledger(
            snapshot)["security_memory"]

    def _index_candidate_identity(self, class_id: int, identity: Dict[str, Any],
                                  candidate_id: str) -> None:
        flow_id = str(identity.get("flow_id") or identity.get("flow") or "")
        if flow_id:
            existing = self._flow_candidates[class_id].get(flow_id)
            if existing and existing != candidate_id:
                raise RuntimeError(
                    "two universe candidates claim the same class/flow identity")
            self._flow_candidates[class_id][flow_id] = candidate_id
        location = identity.get("location") or {
            "file": identity.get("file") or identity.get("owner_file") or "",
            "line": identity.get("line") or 0,
        }
        if isinstance(location, dict):
            key = (str(location.get("file") or identity.get("owner_file") or ""),
                   int(location.get("line") or 0))
            if key[0]:
                rows = self._location_candidates[class_id][key]
                if candidate_id not in rows:
                    rows.append(candidate_id)

    def _index_member_candidate(self, class_id: int, member, candidate_id: str) -> None:
        self._index_candidate_identity(
            class_id, dict(member.identity), candidate_id)

    def _index_persisted_class_candidates(self, class_id: int) -> None:
        """Index the newest durable candidate for each semantic member key."""
        with self.ledger._lock:
            rows = self.ledger._db.execute(
                "SELECT c.candidate_id,m.member_key,m.payload_json,u.generation "
                "FROM candidates c JOIN universe_members m "
                "ON m.member_id=c.member_id JOIN universes u "
                "ON u.universe_id=c.universe_id WHERE c.analysis_id=? "
                "AND c.class_id=? ORDER BY u.generation DESC,c.created_at DESC",
                (self.analysis_id, class_id)).fetchall()
        seen = set()
        for row in rows:
            if row["member_key"] in seen:
                continue
            seen.add(row["member_key"])
            payload = json.loads(row["payload_json"])
            identity = (payload.get("identity", payload)
                        if isinstance(payload, dict) else {})
            if isinstance(identity, dict):
                self._index_candidate_identity(
                    class_id, identity, row["candidate_id"])

    def _materialize_finite_members(self, class_id: int, class_universe,
                                    universe_id: str, *, selected: bool,
                                    delta_only: bool = False) -> None:
        """Persist each defended member, then its raw candidate, before dedup."""
        for member in class_universe.members:
            member_id = None
            if delta_only:
                with self.ledger._lock:
                    current_member = self.ledger._one(
                        "SELECT m.member_id,m.evidence_digest,"
                        "m.expected_candidates,c.candidate_id FROM "
                        "universe_members m LEFT JOIN candidates c ON "
                        "c.member_id=m.member_id WHERE m.universe_id=? AND "
                        "m.member_key=? LIMIT 1",
                        (universe_id, member.member_key))
                    prior_candidate = self.ledger._one(
                        "SELECT c.candidate_id,m.evidence_digest,"
                        "m.expected_candidates FROM candidates c JOIN "
                        "universe_members m ON m.member_id=c.member_id JOIN "
                        "universes u ON u.universe_id=m.universe_id WHERE "
                        "u.analysis_id=? AND u.class_id=? AND m.member_key=? "
                        "ORDER BY u.generation DESC LIMIT 1",
                        (self.analysis_id, class_id, member.member_key))
                if current_member is not None:
                    if (current_member["evidence_digest"] !=
                            member.evidence_digest or
                            int(current_member["expected_candidates"]) !=
                            member.expected_candidates):
                        raise RuntimeError(
                            "finite-SIR member evidence changed during replay")
                    if current_member["candidate_id"] is not None:
                        self._candidate_ids.add(
                            str(current_member["candidate_id"]))
                        continue
                    member_id = str(current_member["member_id"])
                elif prior_candidate is not None:
                    if (prior_candidate["evidence_digest"] !=
                            member.evidence_digest or
                            int(prior_candidate["expected_candidates"]) !=
                            member.expected_candidates):
                        raise RuntimeError(
                            "finite-SIR member evidence changed across generations")
                    self._candidate_ids.add(
                        str(prior_candidate["candidate_id"]))
                    continue
            if member_id is None:
                member_id = self.ledger.add_universe_member(
                    universe_id, member.member_key, member.ledger_payload(),
                    evidence_digest=member.evidence_digest,
                    expected_candidates=member.expected_candidates)
            if not selected:
                continue
            candidate_id = self.ledger.declare_candidate(
                self.analysis_id, universe_id, member_id, class_id,
                generator="finite-sir-enumerator",
                generator_version=universe_module.UNIVERSE_SCHEMA,
                candidate_key=member.member_key,
                evidence_digest=member.evidence_digest)
            self._candidate_ids.add(candidate_id)
            self._index_member_candidate(class_id, member, candidate_id)
        if selected:
            self._index_persisted_class_candidates(class_id)

    def after_graph(self, inv, facts, spg) -> None:
        """Declare defended finite-SIR universes before detector execution."""
        graph_facts = self._facts_with_graph_flows(facts, spg)
        # Retain the exact post-graph canonical SIR in memory for bounded
        # fixed-point reprojection.  Extracted cache objects remain untouched;
        # every learned projection below works on shallow clones.
        self._security_facts = list(graph_facts)
        class_universes = universe_module.enumerate_all_class_universes(
            graph_facts)
        # On replay, a later engine-owned generation may include a previously
        # byte-verified learned SIR projection. Recompute it before attempting
        # idempotent terminal witnesses; reverting to the base extractor view
        # would try to rewrite the immutable finite-SIR certificate.
        memory = self._security_memory_snapshot()
        if memory.facts:
            for class_id in sorted(class_universes):
                projected, results = self._project_security_memory(
                    class_id, memory)
                self._memory_projection_results[class_id] = results
                class_universes[class_id] = \
                    universe_module.enumerate_class_universe(
                        class_id, projected)
        # Runtime authority is derived once from the immutable selected member
        # and analysis-bound artifact, before the finite certificate is
        # declared.  Unsupported command shapes retain an exact derivation
        # reason in member evidence; no generic probe is substituted later.
        if 2 in class_universes:
            if self.artifact is None:
                raise RuntimeError(
                    "class-2 runtime planning lacks artifact identity")
            class_universes[2] = \
                runtime_command_module.augment_command_class_universe(
                    class_universes[2], self.artifact)
        self._class_universes = class_universes
        for class_id, class_universe in list(class_universes.items()):
            current = self.ledger.current_universe(self.analysis_id, class_id)
            if current is None:
                raise RuntimeError("class universe disappeared during compilation")
            definition = {
                "registry": registry_payload()[class_id - 1],
                "finite_sir": class_universe.definition_payload(),
                "legacy_detector": CLASS_SPECS[class_id].detector,
            }
            definition_digest = digest_value(definition)
            raw_current_definition = json.loads(current["definition_json"])
            engine_owned = (
                isinstance(raw_current_definition, dict) and
                raw_current_definition.get("schema") ==
                fixedpoint_module.GENERATION_DEFINITION_SCHEMA)
            current_class_definition = \
                fixedpoint_module.unwrap_generation_definition(
                    raw_current_definition, analysis_id=self.analysis_id,
                    class_id=class_id)
            if (current["definition_digest"] == definition_digest or
                    current_class_definition == definition):
                universe_id = current["universe_id"]
            elif current["generation"] == 0:
                universe_id = self.ledger.declare_universe(
                    self.analysis_id, class_id, 1, definition,
                    applicable=class_universe.applicable_to_supplied_sir,
                    applicability_evidence=(
                        "finite post-graph SIR selected %d member(s); witness=%s" %
                        (len(class_universe.members),
                         class_universe.exhaustion_witness)),
                    supersedes=current["universe_id"],
                    supersession_reason=(
                        "post-graph finite-SIR universe is now available"))
            else:
                # A later generation can contain detector-emergent obligations
                # or fixed-point memory.  Replaying the compiler must not
                # oscillate back to an earlier, narrower universe.
                universe_id = current["universe_id"]
                if (not isinstance(current_class_definition, dict) or
                        "finite_sir" not in current_class_definition):
                    self._class_universes.pop(class_id, None)
                    continue
            self.universes[class_id] = universe_id
            self.applicable[class_id] = bool(
                class_universe.applicable_to_supplied_sir)
            selected = not self.only_classes or class_id in self.only_classes
            self._materialize_finite_members(
                class_id, class_universe, universe_id, selected=selected,
                delta_only=engine_owned)
            # A process may have stopped while preparing an engine-owned
            # generation after writing a member but before writing its candidate
            # (or before reaching the security-memory review members). Resume
            # that exact memory-bound generation before scan completion can
            # close its candidate-generation certificate. A later memory root is
            # handled only by a superseding generation in FixedPointEngine.
            if (selected and engine_owned and memory.facts and
                    raw_current_definition.get("security_memory_root") ==
                    memory.root and universe_id == current["universe_id"]):
                self.applicable[class_id] = True
                self._materialize_security_memory_reviews(
                    class_id, universe_id, memory)

    def _upgrade_applicability(self, class_id: int, reason: str) -> str:
        current = self.ledger.current_universe(self.analysis_id, class_id)
        if current is None:
            raise RuntimeError("cannot upgrade a missing class universe")
        old = current["universe_id"]
        definition = {
            "registry": registry_payload()[class_id - 1],
            "candidate_proved_applicability": reason,
            "supersedes": old,
        }
        new = self.ledger.declare_universe(
            self.analysis_id, class_id, int(current["generation"]) + 1,
            definition, applicable=True,
            applicability_evidence=reason, supersedes=old,
            supersession_reason=reason)
        self.universes[class_id] = new
        self.applicable[class_id] = True
        self._class_universes.pop(class_id, None)
        return new

    def _record_raw_candidate(self, candidate_id: str, class_id: int,
                              defect_key: str) -> None:
        if candidate_id in self._raw_candidate_ids:
            return
        self._raw_candidate_ids.add(candidate_id)
        self.raw_candidates.append({
            "candidate_id": candidate_id,
            "class_id": str(class_id),
            "defect_key": defect_key,
        })

    def _candidate_for_finding(self, finding) -> Optional[str]:
        if finding.flow:
            candidate = self._flow_candidates[finding.class_id].get(finding.flow)
            if candidate:
                return candidate
        key = (finding.loc.file, int(finding.loc.line or 0))
        candidates = self._location_candidates[finding.class_id].get(key, [])
        return candidates[0] if len(candidates) == 1 else None

    def _apply_structural_proof(self, candidate_id: str, finding) -> None:
        proof = finding.proof if isinstance(finding.proof, dict) else {}
        verdict = proof.get("verdict", "")
        state = {
            "structurally_injectable": CandidateState.RESOLVED_VULNERABLE,
            "structurally_protected": CandidateState.RESOLVED_DEFENDED,
        }.get(verdict)
        if state is None:
            return
        row = self.ledger.candidate(candidate_id)
        if row["state"] in {
                CandidateState.RESOLVED_VULNERABLE.value,
                CandidateState.RESOLVED_DEFENDED.value}:
            return
        if row["state"] == CandidateState.PLANNED.value:
            row = self.ledger.lease_candidate(
                candidate_id, self._structural_lease_owner,
                idempotency_key="proof-lease:%s:%s:%s" % (
                    self.analysis_id, candidate_id,
                    self._structural_lease_owner))
        elif not (row["state"] == CandidateState.LEASED.value and
                  row["lease_owner"] == self._structural_lease_owner):
            return
        self.ledger.transition_candidate(
            candidate_id, state, actor_kind="deterministic",
            actor_id="prism.prove.adjudicate", proof={
                "schema": "prism-structural-candidate-proof/1",
                "finding_id": finding.id,
                "finding_evidence": digest_value(asdict(finding)),
                "oracle_proof": proof,
            }, resolution_basis="deterministic",
            expected_lease_owner=self._structural_lease_owner,
            expected_attempt_count=int(row["attempt_count"]),
            idempotency_key="proof-result:%s:%s:%s" % (
                self.analysis_id, candidate_id, verdict))

    def _persist_candidate(self, finding) -> Optional[str]:
        if finding.class_id not in self.universes:
            raise RuntimeError("finding emitted before class universe declaration")
        if str(finding.title).startswith("[detector error]"):
            return None
        existing_candidate = self._candidate_for_finding(finding)
        if existing_candidate:
            self._record_raw_candidate(
                existing_candidate, finding.class_id,
                finding.fingerprint or finding.id)
            self._apply_structural_proof(existing_candidate, finding)
            return existing_candidate
        universe_id = self.universes[finding.class_id]
        if not self.applicable[finding.class_id]:
            universe_id = self._upgrade_applicability(
                finding.class_id,
                "detector emitted candidate %s despite false carrier expression" % finding.id)
        evidence = asdict(finding)
        evidence_digest = digest_value(evidence)
        path_identity = {
            "finding_id": finding.id,
            "flow": finding.flow or "",
            "trace": list(finding.trace),
            "class_id": finding.class_id,
            "file": finding.loc.file,
            "line": finding.loc.line,
            "function": finding.loc.func,
            "sink_id": finding.sink_id,
            "evidence": evidence_digest,
        }
        key = digest_value(path_identity)
        member_id = self.ledger.add_universe_member(
            universe_id, key, {
                "schema": "prism-detector-universe-member/1",
                "identity": path_identity,
                "evidence": evidence,
            }, evidence_digest=evidence_digest,
            expected_candidates=1)
        spec = CLASS_SPECS[finding.class_id]
        candidate_id = self.ledger.declare_candidate(
            self.analysis_id, universe_id, member_id, finding.class_id,
            generator=spec.detector or "aggregation/reclassification",
            generator_version=self.analysis_id[:16], candidate_key=key,
            evidence_digest=evidence_digest)
        self._candidate_ids.add(candidate_id)
        self._record_raw_candidate(
            candidate_id, finding.class_id, finding.fingerprint or finding.id)
        self._apply_structural_proof(candidate_id, finding)
        return candidate_id

    def before_dedup(self, findings) -> None:
        for finding in findings:
            self._persist_candidate(finding)

    @staticmethod
    def _universe_finish(kind: CompletenessKind) -> UniverseState:
        if kind == CompletenessKind.BOUNDED:
            return UniverseState.BOUNDED_EXHAUSTED
        if kind == CompletenessKind.HEURISTIC:
            return UniverseState.HEURISTIC_STOPPED
        if kind in {CompletenessKind.RUNTIME_DEPENDENT,
                    CompletenessKind.ENVIRONMENT_DEPENDENT}:
            return UniverseState.BOUNDED_EXHAUSTED
        return UniverseState.FAILED

    @staticmethod
    def _generation_finish(kind: CompletenessKind) -> CandidateGenerationState:
        if kind == CompletenessKind.BOUNDED:
            return CandidateGenerationState.BOUNDED_EXHAUSTED
        if kind == CompletenessKind.HEURISTIC:
            return CandidateGenerationState.HEURISTIC_STOPPED
        if kind in {CompletenessKind.RUNTIME_DEPENDENT,
                    CompletenessKind.ENVIRONMENT_DEPENDENT}:
            return CandidateGenerationState.BOUNDED_EXHAUSTED
        return CandidateGenerationState.EXHAUSTED

    def _declare_capability_obligation(self, class_id: int, reason: str) -> None:
        universe = self.universes[class_id]
        key = "capability:%d:%s" % (class_id, digest_value(reason)[:16])
        member = self.ledger.add_universe_member(
            universe, key, {"missing_capability": reason},
            evidence_digest=digest_value(reason), expected_candidates=1)
        cid = self.ledger.declare_candidate(
            self.analysis_id, universe, member, class_id,
            generator="capability-obligation", generator_version="1",
            candidate_key=key, evidence_digest=digest_value(reason))
        if cid not in self._candidate_ids:
            self._candidate_ids.add(cid)
            self.raw_candidates.append({
                "candidate_id": cid, "class_id": str(class_id),
                "defect_key": key})

    def _record_presentation_dedup(self) -> None:
        # ``pipeline.merge_duplicate_findings`` still groups equivalent report
        # presentations.  Candidate identities remain independent obligations:
        # a report-level grouping is not security proof and cannot transition or
        # remove either candidate from completeness accounting.
        return None

    def _candidate_payload(self, context: Dict[str, Any]) -> Any:
        payload = context["member_payload"]
        candidates = []
        if isinstance(payload, dict):
            if "evidence" in payload:
                candidates.append(payload["evidence"])
            if "missing_capability" in payload:
                candidates.append(payload["missing_capability"])
        candidates.append(payload)
        for candidate in candidates:
            if digest_value(candidate) == context["evidence_digest"]:
                return candidate
        raise EvidenceError(
            "persisted member does not retain reconstructable candidate evidence")

    def _source_spans(self, payload: Any) -> tuple:
        artifact_paths = {
            item.path for item in (self.artifact.files if self.artifact else ())}
        found: Dict[tuple, SourceSpan] = {}

        def visit(value: Any, inherited_file: str = "") -> None:
            if isinstance(value, dict):
                local_file = str(value.get("file") or
                                 value.get("owner_file") or inherited_file or "")
                line = value.get("line")
                if (local_file in artifact_paths and isinstance(line, int) and
                        not isinstance(line, bool) and line > 0):
                    function = str(value.get("func") or
                                   value.get("function") or "")
                    key = (local_file, line, function)
                    found.setdefault(key, SourceSpan(
                        local_file, line, line,
                        "candidate evidence location", function))
                for child in value.values():
                    visit(child, local_file)
            elif isinstance(value, (list, tuple)):
                for child in value:
                    visit(child, inherited_file)

        visit(payload)
        return tuple(found[key] for key in sorted(found)[:8])

    def _expansion_options(self, spans: Sequence[SourceSpan]) -> tuple:
        if not self.artifact:
            return ()
        options: Dict[str, ExpansionOption] = {}
        for span in spans[:4]:
            absolute = os.path.join(self.artifact.repository_root, span.path)
            try:
                with open(absolute, "rb") as stream:
                    line_count = len(stream.read().splitlines())
            except OSError:
                continue
            if line_count <= 0:
                continue
            expanded = SourceSpan(
                span.path, max(1, span.start_line - 20),
                min(line_count, span.end_line + 20),
                "system-issued local context expansion", span.function)
            handle = "local-context:" + digest_value(expanded.dict())[:24]
            options.setdefault(handle, ExpansionOption(
                handle, (expanded,),
                "inspect bounded local context around persisted evidence"))
        return tuple(options[key] for key in sorted(options))

    def _candidate_evidence(self, candidate_id: str) -> CandidateEvidence:
        if self.artifact is None:
            raise EvidenceError("model dispatch requires the identified artifact")
        context = self.ledger.candidate_context(candidate_id)
        payload = self._candidate_payload(context)
        spans = self._source_spans(payload)
        fact = EvidenceFact(
            evidence_id="sir:" + context["member_evidence_digest"],
            kind="candidate-universe-member",
            value=context["member_payload"],
            producer=context["generator"],
            source_digest=context["member_evidence_digest"],
            locations=spans)
        spec = CLASS_SPECS[context["class_id"]]
        return CandidateEvidence(
            analysis_id=self.analysis_id, artifact_id=self.artifact_id,
            candidate_id=candidate_id, class_id=context["class_id"],
            primitives=tuple(spec.primitives),
            universe_id=context["universe_id"],
            universe_generation=context["universe_generation"],
            member_id=context["member_id"],
            candidate_key=context["candidate_key"],
            candidate_evidence_digest=context["evidence_digest"],
            candidate_payload=payload, initial_spans=spans,
            facts=(fact,),
            questions=(
                "For %s, identify cited exploit preconditions, defenses, missing "
                "evidence, and whether a runtime experiment is required." %
                spec.name,),
            expansion_options=self._expansion_options(spans))

    def _model_failure(self, candidate_id: str, state: CandidateState,
                       reason: str, actor_id: str, lease_owner: str) -> None:
        row = self.ledger.candidate(candidate_id)
        if row["state"] == CandidateState.PLANNED.value:
            row = self.ledger.lease_candidate(
                candidate_id, lease_owner,
                idempotency_key="model-evidence-lease:%s:%s:%s" % (
                    candidate_id, lease_owner, row["attempt_count"] + 1))
        if not (row["state"] == CandidateState.LEASED.value and
                row["lease_owner"] == lease_owner):
            return
        self.ledger.transition_candidate(
            candidate_id, state, actor_kind="system", actor_id=actor_id,
            payload={"reason": reason},
            expected_lease_owner=lease_owner,
            expected_attempt_count=int(row["attempt_count"]),
            idempotency_key="model-dispatch-failure:%s:%s:%s" % (
                candidate_id, state.value, digest_value(reason)))

    def _dispatch_model_workers(
            self, candidate_ids: Optional[Set[str]] = None, *,
            recover_leases: bool = True) -> None:
        if not self.model_routes and self.adjudicator is None:
            return
        targets = set(candidate_ids) if candidate_ids is not None else None
        analysis = self.ledger._one(
            "SELECT identity_json FROM analyses WHERE analysis_id=?",
            (self.analysis_id,))
        if not analysis:
            raise RuntimeError("model dispatch analysis identity is missing")
        bound_digest = str(
            json.loads(analysis["identity_json"])["model_policy_digest"])
        try:
            current_digest = digest_value(_model_dispatch_policy(
                self.model_policy_llm, self.model_routes, self.adjudicator))
        except Exception as exc:
            raise RuntimeError(
                "model policy changed after analysis identity; model "
                "obligations remain undispatched") from exc
        if (not self.model_policy_digest or
                bound_digest != self.model_policy_digest or
                current_digest != bound_digest):
            raise RuntimeError(
                "model policy changed after analysis identity; model "
                "obligations remain undispatched")
        if not self.evidence_dir:
            raise RuntimeError(
                "deterministic/model workers require a durable evidence "
                "directory")
        builder = EvidencePacketBuilder(self.artifact, self.analysis_id)
        archive = EvidenceArchive(self.evidence_dir)
        owner = "compiler-model-worker:" + self.analysis_id[:16]
        worker = ModelWorker(
            self.ledger, builder, archive, self.model_routes, owner=owner,
            adjudicator=self.adjudicator)
        # A dead process must not strand a lease forever.  Reclaim only leases
        # whose persisted deadline has passed; a live worker's lease is never
        # stolen.  Other resumable states require the explicit retry option so
        # a normal scan cannot silently spend the same provider budget again.
        if recover_leases:
            self.model_recovery["expired_leases_reclaimed"] += len(
                self.ledger.reclaim_expired_lease_ids(
                    self.analysis_id, owner_family=owner))
        retryable = {
            CandidateState.ERROR.value,
            CandidateState.TIMED_OUT.value,
            CandidateState.MALFORMED_RESPONSE.value,
            CandidateState.BUDGET_EXHAUSTED.value,
            CandidateState.CANCELLED.value,
            # Historical presentation aliases are not verdicts.  Explicit
            # resume requeues them for independent adjudication.
            CandidateState.RESOLVED_DUPLICATE.value,
        }
        rows = self.ledger.unresolved_obligations(self.analysis_id)
        for row in rows:
            if targets is not None and row["candidate_id"] not in targets:
                continue
            # A normal compiler run dispatches each newly planned obligation
            # once. Explicit replacement/resume workers can requeue the
            # resumable states without causing every scan to spend again.
            if row["state"] != CandidateState.PLANNED.value:
                if not (self.resume_model_work and row["state"] in retryable):
                    continue
                self.model_recovery["resumable_candidates_attempted"] += 1
            if self.only_classes and row["class_id"] not in self.only_classes:
                continue
            try:
                evidence = self._candidate_evidence(row["candidate_id"])
                outcome = worker.process(evidence)
                self.model_outcomes.append(asdict(outcome))
            except EvidenceError as exc:
                self._model_failure(
                    row["candidate_id"], CandidateState.NEEDS_EVIDENCE,
                    str(exc), owner, worker.lease_owner)
                self.model_outcomes.append({
                    "candidate_id": row["candidate_id"],
                    "status": "outstanding",
                    "candidate_state": CandidateState.NEEDS_EVIDENCE.value,
                    "reason": str(exc),
                })
            except Exception as exc:
                self._model_failure(
                    row["candidate_id"], CandidateState.ERROR,
                    "%s: %s" % (type(exc).__name__, exc), owner,
                    worker.lease_owner)
                self.model_outcomes.append({
                    "candidate_id": row["candidate_id"],
                    "status": "outstanding",
                    "candidate_state": CandidateState.ERROR.value,
                    "reason": "%s: %s" % (type(exc).__name__, exc),
                })

    def _dispatch_runtime_workers(
            self, candidate_ids: Optional[Set[str]] = None) -> None:
        """Run only ledger-eligible, candidate-bound canonical plans."""
        if not self.run_runtime_work:
            return
        if self.runtime_executor is None:
            raise RuntimeError("runtime orchestration lacks an ExecutorClient")
        current_policy_digest = digest_value(
            _executor_policy(self.runtime_executor))
        if current_policy_digest != self.runtime_executor_policy_digest:
            raise RuntimeError(
                "CRUCIBLE executor policy changed after analysis identity; "
                "runtime obligations remain undispatched")
        archive = RuntimeEvidenceArchive(self.runtime_evidence_dir)
        owner = "compiler-runtime-worker:" + self.analysis_id[:16]
        worker = RuntimeWorker(
            self.ledger, self.runtime_executor, owner=owner, archive=archive)
        orchestrator = RuntimeOrchestrator(
            self.ledger, worker, owner=owner)
        if candidate_ids is not None:
            targets = set(candidate_ids)
            eligible = tuple(candidate_id for candidate_id in
                             orchestrator.eligible_candidate_ids(
                                 self.analysis_id,
                                 resume_runtime_work=self.resume_runtime_work)
                             if candidate_id in targets)
            prior_outcomes = list(self.runtime_orchestration.get("outcomes", []))
            remaining_limit = (
                max(0, self.runtime_limit - len(prior_outcomes))
                if self.runtime_limit else len(eligible))
            selected = eligible[:remaining_limit]
            unprocessed = set(
                self.runtime_orchestration.get("unprocessed_candidate_ids", []))
            unprocessed.update(eligible[len(selected):])
            for candidate_id in selected:
                prior_outcomes.append(asdict(
                    orchestrator.process_candidate(candidate_id)))
                unprocessed.discard(candidate_id)
            self.runtime_orchestration.update({
                "enabled": True,
                "resume_runtime_work": self.resume_runtime_work,
                "limit": self.runtime_limit,
                "eligible_total": max(
                    int(self.runtime_orchestration.get("eligible_total", 0)),
                    len(eligible)),
                "outcomes": tuple(prior_outcomes),
                "unprocessed_candidate_ids": tuple(sorted(unprocessed)),
            })
            return
        batch = orchestrator.run_pending(
            self.analysis_id, limit=self.runtime_limit,
            resume_runtime_work=self.resume_runtime_work)
        self.runtime_orchestration = {
            "enabled": True,
            "resume_runtime_work": self.resume_runtime_work,
            "limit": self.runtime_limit,
            **asdict(batch),
        }

    def _finish_generation(self, class_id: int, universe: str) -> None:
        """Finish enumeration/materialization, never fixed-point truth."""
        spec = CLASS_SPECS[class_id]
        selected = not self.only_classes or class_id in self.only_classes
        finite = self._class_universes.get(class_id)
        self.universes[class_id] = universe
        if finite is not None:
            universe_finish = (
                UniverseState.BOUNDED_EXHAUSTED if finite.unresolved_ir else
                UniverseState.EXHAUSTED)
            generation_finish = (
                CandidateGenerationState.BOUNDED_EXHAUSTED
                if finite.unresolved_ir else CandidateGenerationState.EXHAUSTED)
        else:
            universe_finish = self._universe_finish(spec.completeness_kind)
            generation_finish = self._generation_finish(spec.completeness_kind)
        if not self.applicable[class_id]:
            self.ledger.finish_universe(
                universe, universe_finish,
                witness=(finite.exhaustion_witness if finite else
                         "applicability expression false over extracted inventory"))
            self.ledger.finish_candidate_generation(
                universe, generation_finish,
                witness="no applicable universe members")
            return
        if not selected:
            # The planned universe remains outstanding and resumable.
            return
        if spec.generator_status in {GeneratorStatus.STUB,
                                     GeneratorStatus.RUNTIME_ONLY}:
            self._declare_capability_obligation(
                class_id, spec.limitation or spec.generator_status.value)
        if class_id in self._failed_classes:
            self.ledger.finish_universe(
                universe,
                (universe_finish if finite else UniverseState.FAILED),
                witness=(finite.exhaustion_witness if finite else
                         "detector_raised diagnostic"))
            self.ledger.finish_candidate_generation(
                universe, CandidateGenerationState.FAILED,
                witness="detector did not finish")
            return
        if (finite is None and
                spec.completeness_kind == CompletenessKind.ENUMERABLE):
            self.ledger.finish_universe(
                universe, UniverseState.FAILED,
                witness="enumerable class lacks its canonical finite-SIR v2 "
                        "certificate")
            self.ledger.finish_candidate_generation(
                universe, CandidateGenerationState.FAILED,
                witness="candidate generation cannot outlive failed enumeration")
            return
        self.ledger.finish_universe(
            universe, universe_finish,
            witness=(finite.exhaustion_witness if finite else
                     "legacy detector completed, but full defended universe "
                     "membership is not emitted"))
        self.ledger.finish_candidate_generation(
            universe, generation_finish,
            witness=(
                "all finite-SIR members materialized and every raw detector "
                "output persisted before dedup" if finite else
                "all raw detector outputs persisted before dedup"))

    @staticmethod
    def _python_ast_callee(node: ast.AST) -> str:
        """Return an exact dotted AST callee, or ``""`` for dynamic syntax."""
        names = []
        current = node
        while isinstance(current, ast.Attribute):
            names.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return ""
        names.append(current.id)
        return ".".join(reversed(names))

    def _model_proposal_linkage_error(
            self, fact: fixedpoint_module.SecurityMemoryFact) -> str:
        """Revalidate the durable model-call/packet chain for one proposal."""
        value = fact.value
        expected_keys = {
            "status", "candidate_id", "class_id", "primitive", "packet_id",
            "model_result_digest", "proposal", "supporting_evidence",
            "confidence", "confidence_semantics",
        }
        if not isinstance(value, Mapping) or set(value) != expected_keys:
            return "model proposal envelope is malformed"
        if value.get("status") != "untrusted-model-proposal":
            return "model proposal envelope has an unknown trust state"
        call_prefix = "model-proposal:"
        if not fact.producer.startswith(call_prefix):
            return "model proposal has no model-call producer"
        call_id = fact.producer[len(call_prefix):]
        if not call_id:
            return "model proposal producer has no call identity"
        with self.ledger._lock:
            call = self.ledger._one(
                "SELECT * FROM model_calls WHERE call_id=?", (call_id,))
            packet = self.ledger._one(
                "SELECT * FROM evidence_packets WHERE packet_id=?",
                (str(value.get("packet_id") or ""),))
        if call is None or packet is None:
            return "model proposal call or evidence packet is absent"
        expected = {
            "analysis_id": self.analysis_id,
            "candidate_id": value.get("candidate_id"),
            "class_id": value.get("class_id"),
            "primitive": value.get("primitive"),
            "evidence_packet_id": value.get("packet_id"),
        }
        if any(call[key] != item for key, item in expected.items()):
            return "model proposal call binding differs from its envelope"
        if (packet["analysis_id"] != self.analysis_id or
                packet["candidate_id"] != value.get("candidate_id") or
                packet["class_id"] != value.get("class_id") or
                packet["primitive"] != value.get("primitive")):
            return "model proposal packet binding differs from its envelope"
        result_digest = value.get("model_result_digest")
        if (call["status"] != "accepted" or
                call["response_digest"] != result_digest or
                call["deterministic_validation"] !=
                "contract-valid:%s;packet:%s" % (
                    result_digest, value.get("packet_id"))):
            return "model proposal lacks a contract-valid accepted response"
        citations = value.get("supporting_evidence")
        if (not isinstance(citations, list) or not citations or
                any(not isinstance(item, str) or not item for item in citations)):
            return "model proposal citations are malformed"
        expected_evidence = digest_value({
            "packet_id": value["packet_id"],
            "model_result_digest": result_digest,
            "kind": "callable_sink_alias",
            "value": value["proposal"],
            "supporting_evidence": sorted(set(citations)),
        })
        if expected_evidence != fact.evidence_digest:
            return "model proposal evidence identity cannot be reconstructed"
        return ""

    def _project_python_xml_callable_alias(
            self, fact: fixedpoint_module.SecurityMemoryFact
            ) -> Tuple[Optional[model.Sink], Dict[str, Any]]:
        """Validate one narrow learned wrapper against exact bytes and AST.

        This is not model adjudication.  The proposal only names nodes; the
        deterministic projector independently proves a top-level Python
        function consists of exactly ``return
        lxml.etree.fromstring(parameter)`` and cross-checks those
        nodes against the already extracted canonical SIR.
        """
        base = {
            "schema": SECURITY_MEMORY_PROJECTION_SCHEMA,
            "fact_id": fact.fact_id,
            "kind": "callable_sink_alias",
            "status": "rejected",
        }

        def rejected(reason: str) -> Tuple[None, Dict[str, Any]]:
            return None, {**base, "reason": reason}

        linkage_error = self._model_proposal_linkage_error(fact)
        if linkage_error:
            return rejected(linkage_error)
        raw = fact.value["proposal"]
        if not isinstance(raw, str):
            return rejected("callable alias proposal is not canonical JSON text")
        try:
            proposal = json.loads(raw)
        except (TypeError, ValueError):
            return rejected("callable alias proposal is not valid JSON")
        proposal_keys = {
            "schema", "file", "callable", "definition_line",
            "parameter_index", "known_sink_callee", "known_sink_line",
            "sink_kind",
        }
        if (not isinstance(proposal, Mapping) or set(proposal) != proposal_keys or
                canonical_json(proposal) != raw):
            return rejected("callable alias proposal shape is not canonical")
        if proposal.get("schema") != CALLABLE_SINK_ALIAS_PROPOSAL_SCHEMA:
            return rejected("callable alias proposal schema is unsupported")
        if (proposal.get("sink_kind") != "xml_parse" or
                proposal.get("known_sink_callee") != _TRUSTED_PYTHON_XML_CALL):
            return rejected("only the exact trusted Python XML call is supported")
        for key in ("definition_line", "parameter_index", "known_sink_line"):
            if (not isinstance(proposal.get(key), int) or
                    isinstance(proposal.get(key), bool)):
                return rejected("callable alias integer fields are malformed")
        if (proposal["definition_line"] <= 0 or
                proposal["known_sink_line"] <= 0 or
                proposal["parameter_index"] != 0):
            return rejected("callable alias line/index values are outside the bound")
        rel = proposal.get("file")
        callable_name = proposal.get("callable")
        if (not isinstance(rel, str) or rel not in self.expected_files or
                not isinstance(callable_name, str) or not callable_name.isidentifier()):
            return rejected("callable alias file or identifier is outside the artifact")
        absolute = os.path.realpath(os.path.join(
            self.artifact.repository_root, rel.replace("/", os.sep)))
        try:
            if os.path.commonpath(
                    [self.artifact.repository_root, absolute]) != \
                    self.artifact.repository_root:
                return rejected("callable alias path escapes the artifact")
            with open(absolute, "rb") as stream:
                body = stream.read()
        except (OSError, ValueError):
            return rejected("callable alias source bytes cannot be re-read")
        source_sha = hashlib.sha256(body).hexdigest()
        if source_sha != self.expected_files[rel]:
            return rejected("callable alias source bytes differ from the artifact")
        try:
            source = body.decode("utf-8")
            # ``type_comments=True`` is required for ``FunctionDef.type_comment``
            # to carry repository syntax into the validator.  With the parser
            # default, an executable/semantic annotation surface could be
            # present in the bytes while appearing absent from the AST check.
            tree = ast.parse(source, filename=rel, type_comments=True)
        except (UnicodeDecodeError, SyntaxError):
            return rejected("callable alias source is not canonical Python AST input")
        imports = [
            node for node in tree.body if isinstance(node, ast.Import)
            and len(node.names) == 1 and node.names[0].name == "lxml.etree"
            and node.names[0].asname is None]
        rebound = False
        for node in ast.walk(tree):
            if (isinstance(node, ast.Name) and node.id == "lxml" and
                    isinstance(node.ctx, (ast.Store, ast.Del))):
                rebound = True
            elif (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                   ast.ClassDef)) and node.name == "lxml"):
                rebound = True
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    bound = alias.asname or alias.name.split(".", 1)[0]
                    if bound == "lxml" and not (
                            alias.name == "lxml.etree" and alias.asname is None):
                        rebound = True
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if (alias.asname or alias.name) == "lxml":
                        rebound = True
        if (len(imports) != 1 or rebound or len(tree.body) != 2 or
                tree.body[0] is not imports[0]):
            return rejected(
                "trusted XML module import is absent, ambiguous, rebound, or "
                "surrounded by unverified module behavior")
        functions = [
            node for node in tree.body
            if isinstance(node, ast.FunctionDef) and
            node.name == callable_name and
            int(getattr(node, "lineno", 0)) == proposal["definition_line"]]
        if len(functions) != 1 or tree.body[1] is not functions[0]:
            return rejected("callable alias does not name one top-level function")
        function = functions[0]
        positional = list(function.args.posonlyargs) + list(function.args.args)
        if (len(positional) != 1 or function.args.vararg is not None or
                function.args.kwarg is not None or function.args.kwonlyargs or
                function.args.defaults or function.args.kw_defaults or
                function.decorator_list or
                len(function.body) != 1 or not isinstance(function.body[0], ast.Return)):
            return rejected("callable alias is not an exact one-parameter return wrapper")
        if (positional[0].arg == "lxml" or positional[0].annotation is not None or
                function.returns is not None or function.type_comment is not None):
            return rejected(
                "callable alias shadows the trusted module or has executable "
                "annotation/type-comment surface")
        if getattr(function, "type_params", ()):
            return rejected(
                "callable alias has an unverified generic type-parameter surface")
        returned = function.body[0].value
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        if (not isinstance(returned, ast.Call) or calls != [returned] or
                len(returned.args) != 1 or
                returned.keywords or
                self._python_ast_callee(returned.func) != _TRUSTED_PYTHON_XML_CALL or
                not isinstance(returned.args[0], ast.Name) or
                returned.args[0].id != positional[0].arg or
                int(getattr(returned, "lineno", 0)) != proposal["known_sink_line"]):
            return rejected("callable alias does not pass its parameter unchanged "
                            "to the exact trusted XML call")
        function_source = ast.get_source_segment(source, function)
        call_source = ast.get_source_segment(source, returned)
        if not function_source or not call_source:
            return rejected("callable alias AST source spans cannot be reconstructed")

        fact_rows = [row for row in self._security_facts
                     if row.file == rel and row.sha256 == source_sha]
        if len(fact_rows) != 1:
            return rejected("callable alias bytes do not bind one canonical SecurityFacts row")
        sir = fact_rows[0]
        symbols = [row for row in sir.symbols
                   if row.name == callable_name and
                   row.loc.line == proposal["definition_line"]]
        if len(symbols) != 1:
            return rejected("callable alias AST does not bind one canonical SIR symbol")
        symbol = symbols[0]
        known_sinks = [row for row in sir.sinks
                       if row.kind == "xml_parse" and
                       row.callee == _TRUSTED_PYTHON_XML_CALL and
                       row.loc.line == proposal["known_sink_line"] and
                       row.loc.func == symbol.qualified]
        if len(known_sinks) != 1:
            return rejected("callable alias AST call does not bind one canonical SIR sink")
        known_sink = known_sinks[0]
        projection_identity = {
            "schema": CALLABLE_SINK_ALIAS_PROPOSAL_SCHEMA,
            "file": rel,
            "source_sha256": source_sha,
            "callable": callable_name,
            "symbol_id": symbol.id,
            "definition_line": function.lineno,
            "function_ast": ast.dump(function, include_attributes=True),
            "function_source_digest": hashlib.sha256(
                function_source.encode("utf-8")).hexdigest(),
            "parameter_index": 0,
            "known_sink_id": known_sink.id,
            "known_sink_callee": known_sink.callee,
            "known_sink_line": returned.lineno,
            "call_ast": ast.dump(returned, include_attributes=True),
            "call_source_digest": hashlib.sha256(
                call_source.encode("utf-8")).hexdigest(),
            "sink_kind": "xml_parse",
        }
        synthetic = model.Sink(
            id="learned-sink:" + digest_value(projection_identity),
            kind="xml_parse", callee=callable_name,
            expr=function_source[:160],
            loc=model.Loc(rel, function.lineno,
                          int(getattr(function, "end_lineno", function.lineno)),
                          symbol.qualified),
            arg_index=0, confidence=1.0)
        applied = {
            **base,
            "status": "applied",
            "reason": "repository-byte/AST/SIR binding verified",
            "projection_identity": projection_identity,
            "projected_sink": asdict(synthetic),
            "projected_sink_digest": digest_value(asdict(synthetic)),
        }
        return synthetic, applied

    def _project_security_memory(
            self, class_id: int,
            memory: fixedpoint_module.SecurityMemorySnapshot
            ) -> Tuple[List[model.SecurityFacts], Dict[str, Dict[str, Any]]]:
        """Recompute canonical SIR from trusted projections; retain all reviews."""
        facts = list(self._security_facts)
        results: Dict[str, Dict[str, Any]] = {}
        if class_id != 5:
            for fact in memory.facts:
                results[fact.fact_id] = {
                    "schema": SECURITY_MEMORY_PROJECTION_SCHEMA,
                    "fact_id": fact.fact_id,
                    "kind": fact.predicate,
                    "status": "review-only",
                    "reason": "no trusted SIR projector for this class/fact",
                }
            return facts, results

        clones: Dict[str, model.SecurityFacts] = {}
        projected_ids = set()
        for fact in memory.facts:
            if fact.predicate != "model_proposal.callable_sink_alias":
                results[fact.fact_id] = {
                    "schema": SECURITY_MEMORY_PROJECTION_SCHEMA,
                    "fact_id": fact.fact_id,
                    "kind": fact.predicate,
                    "status": "review-only",
                    "reason": "fact kind has no trusted SIR projector",
                }
                continue
            sink, result = self._project_python_xml_callable_alias(fact)
            results[fact.fact_id] = result
            if sink is None or sink.id in projected_ids:
                continue
            projected_ids.add(sink.id)
            target = next(row for row in facts if row.file == sink.loc.file)
            clone = clones.get(target.file)
            if clone is None:
                clone = copy.copy(target)
                clone.sinks = list(target.sinks)
                clone.notes = list(target.notes)
                clones[target.file] = clone
                facts[facts.index(target)] = clone
            clone.sinks.append(sink)
            clone.notes.append(
                "deterministic security-memory projection %s" % sink.id)
        return facts, results

    def _security_memory_definition(
            self, class_id: int,
            memory: fixedpoint_module.SecurityMemorySnapshot,
            results: Mapping[str, Mapping[str, Any]]) -> Dict[str, Any]:
        rows = []
        for fact in memory.facts:
            origin = (fact.value.get("class_id")
                      if isinstance(fact.value, Mapping) else None)
            rows.append({
                "fact_id": fact.fact_id,
                "predicate": fact.predicate,
                "origin_class_id": origin if isinstance(origin, int) else None,
                "impact_class_id": class_id,
                "impact_basis": (
                    "trusted-byte-verified-projection" if
                    results[fact.fact_id].get("status") == "applied" else
                    "conservative-global-review-no-ledger-impact-relation"),
                "projection": dict(results[fact.fact_id]),
            })
        return {
            "schema": SECURITY_MEMORY_REVIEW_SCHEMA,
            "analysis_id": self.analysis_id,
            "class_id": class_id,
            "security_memory_root": memory.root,
            "facts": rows,
            "fact_root": digest_value(rows),
        }

    def _materialize_security_memory_reviews(
            self, class_id: int, universe_id: str,
            memory: fixedpoint_module.SecurityMemorySnapshot) -> None:
        """Persist every invalidating fact as a resumable class obligation."""
        results = self._memory_projection_results.get(class_id, {})
        for fact in memory.facts:
            projection = results.get(fact.fact_id, {
                "schema": SECURITY_MEMORY_PROJECTION_SCHEMA,
                "fact_id": fact.fact_id,
                "kind": fact.predicate,
                "status": "review-only",
                "reason": "projection result unavailable; fact remains outstanding",
            })
            origin = (fact.value.get("class_id")
                      if isinstance(fact.value, Mapping) else None)
            evidence = {
                "analysis_id": self.analysis_id,
                "class_id": class_id,
                "fact_id": fact.fact_id,
                "scope_key": fact.scope_key,
                "predicate": fact.predicate,
                "value": fact.value,
                "source_evidence_digest": fact.evidence_digest,
                "producer": fact.producer,
                "origin_class_id": origin if isinstance(origin, int) else None,
                "impact_basis": (
                    "trusted-byte-verified-projection" if
                    projection.get("status") == "applied" else
                    "conservative-global-review-no-ledger-impact-relation"),
                "projection": dict(projection),
            }
            evidence_digest = digest_value(evidence)
            member_key = "security-memory-review:" + digest_value({
                "schema": SECURITY_MEMORY_REVIEW_SCHEMA,
                "analysis_id": self.analysis_id,
                "class_id": class_id,
                "fact_id": fact.fact_id,
            })
            with self.ledger._lock:
                existing_candidate = self.ledger._one(
                    "SELECT c.candidate_id FROM candidates c JOIN "
                    "universe_members m ON m.member_id=c.member_id JOIN "
                    "universes u ON u.universe_id=m.universe_id WHERE "
                    "u.analysis_id=? AND u.class_id=? AND m.member_key=? "
                    "ORDER BY u.generation DESC LIMIT 1",
                    (self.analysis_id, class_id, member_key))
                current_member = self.ledger._one(
                    "SELECT member_id,evidence_digest FROM universe_members "
                    "WHERE universe_id=? AND member_key=?",
                    (universe_id, member_key))
            if existing_candidate is not None:
                candidate_id = str(existing_candidate["candidate_id"])
                self._candidate_ids.add(candidate_id)
                self._record_raw_candidate(candidate_id, class_id, member_key)
                continue
            if current_member is not None:
                if current_member["evidence_digest"] != evidence_digest:
                    raise RuntimeError(
                        "security-memory review evidence changed during replay")
                member_id = str(current_member["member_id"])
            else:
                member_id = self.ledger.add_universe_member(
                    universe_id, member_key, {
                        "schema": SECURITY_MEMORY_REVIEW_SCHEMA,
                        "identity": {
                            "analysis_id": self.analysis_id,
                            "class_id": class_id,
                            "fact_id": fact.fact_id,
                        },
                        "evidence": evidence,
                    }, evidence_digest=evidence_digest,
                    expected_candidates=1)
            candidate_id = self.ledger.declare_candidate(
                self.analysis_id, universe_id, member_id, class_id,
                generator="security-memory-review",
                generator_version=SECURITY_MEMORY_REVIEW_SCHEMA,
                candidate_key=member_key,
                evidence_digest=evidence_digest)
            self._candidate_ids.add(candidate_id)
            self._record_raw_candidate(candidate_id, class_id, member_key)

    def _fixedpoint_class_definition(self, class_id: int) -> Dict[str, Any]:
        finite = self._class_universes.get(class_id)
        if finite is not None:
            return {
                "registry": registry_payload()[class_id - 1],
                "finite_sir": finite.definition_payload(),
                "legacy_detector": CLASS_SPECS[class_id].detector,
            }
        current = self.ledger.current_universe(self.analysis_id, class_id)
        if current is None:
            raise RuntimeError("fixed-point planning lost the current universe")
        value = fixedpoint_module.unwrap_generation_definition(
            current["definition_json"], analysis_id=self.analysis_id,
            class_id=class_id)
        if not isinstance(value, dict):
            raise RuntimeError("class universe definition is not an object")
        return value

    def _reconcile_fixed_points(self) -> None:
        """Let the one canonical engine own convergence and invalidation."""
        for class_id in sorted(CLASS_SPECS):
            selected = not self.only_classes or class_id in self.only_classes
            if not selected:
                continue

            def plan(context, class_id=class_id):
                current = self.ledger.current_universe(
                    self.analysis_id, class_id)
                definition = copy.deepcopy(
                    self._fixedpoint_class_definition(class_id))
                applicable = bool(self.applicable[class_id])
                if context.security_memory.facts:
                    projected_facts, results = self._project_security_memory(
                        class_id, context.security_memory)
                    self._memory_projection_results[class_id] = results
                    if class_id in universe_module.CLASS_UNIVERSE_PLANS:
                        finite = universe_module.enumerate_class_universe(
                            class_id, projected_facts)
                        if class_id == 2:
                            if self.artifact is None:
                                raise RuntimeError(
                                    "class-2 fixed-point planning lacks artifact identity")
                            finite = runtime_command_module.\
                                augment_command_class_universe(
                                    finite, self.artifact)
                        self._class_universes[class_id] = finite
                        definition = {
                            "registry": registry_payload()[class_id - 1],
                            "finite_sir": finite.definition_payload(),
                            "legacy_detector": CLASS_SPECS[class_id].detector,
                        }
                    else:
                        definition.pop("security_memory_review", None)
                    definition["security_memory_review"] = \
                        self._security_memory_definition(
                            class_id, context.security_memory, results)
                    # A durable review is itself an applicable obligation even
                    # when the original carrier expression was false.
                    applicable = True
                return fixedpoint_module.GenerationPlan(
                    definition=definition,
                    applicable=applicable,
                    applicability_evidence=(
                        ("security-memory review/projection retained over exact "
                         "artifact bytes" if context.security_memory.facts else
                         current["applicability_evidence"] if current else
                         "compiler fixed-point generation")))

            def prepare(ledger, context, class_id=class_id):
                if ledger is not self.ledger:
                    raise RuntimeError("fixed-point preparer received another ledger")
                self.universes[class_id] = context.universe_id
                finite = self._class_universes.get(class_id)
                if finite is not None:
                    self.applicable[class_id] = bool(
                        finite.applicable_to_supplied_sir or
                        context.security_memory.facts)
                    self._materialize_finite_members(
                        class_id, finite, context.universe_id, selected=True,
                        delta_only=True)
                elif context.security_memory.facts:
                    self.applicable[class_id] = True
                self._materialize_security_memory_reviews(
                    class_id, context.universe_id, context.security_memory)
                self._finish_generation(class_id, context.universe_id)

            def advance(ledger, frontier, class_id=class_id):
                if (ledger is not self.ledger or
                        frontier.analysis_id != self.analysis_id or
                        frontier.class_id != class_id):
                    raise RuntimeError("fixed-point frontier binding changed")
                targets = set(frontier.unresolved_candidate_ids)
                if not targets:
                    return
                # The canonical ModelWorker runs its deterministic adjudicator
                # before any provider route.  Candidate filtering prevents this
                # class round from touching another outstanding obligation.
                self._dispatch_model_workers(
                    targets, recover_leases=False)
                # Model work may have produced NEEDS_RUNTIME.  Crucible planning
                # then sees only the same bounded frontier identities.
                self._dispatch_runtime_workers(targets)

            outcome = fixedpoint_module.FixedPointEngine(
                self.ledger, self.analysis_id, class_id,
                plan_generation=plan, prepare_generation=prepare,
                advance_frontier=advance,
                policy=fixedpoint_module.FixedPointPolicy(
                    max_rounds=2, max_new_generations=2,
                    stop_on_stall=True, resume_bounds=False),
                actor_id="prism.compiler.fixedpoint").run()
            self.fixed_point_outcomes.append({
                "class_id": class_id,
                "disposition": outcome.disposition.value,
                "universe_id": outcome.universe_id,
                "generation": outcome.generation,
                "rounds": outcome.rounds,
                "new_generations": outcome.new_generations,
                "unresolved_candidate_ids": list(
                    outcome.unresolved_candidate_ids),
                "reason": outcome.reason,
                "witness_digest": outcome.witness_digest,
            })

    def scan_completed(self, result) -> None:
        diagnostics = result.stats.get("diagnostics", [])
        failed_classes = set()
        for diagnostic in diagnostics:
            if diagnostic.get("kind") != "detector_raised":
                continue
            for affected in diagnostic.get("affects") or []:
                if str(affected).startswith("class:"):
                    failed_classes.add(int(str(affected).split(":", 1)[1]))

        self._failed_classes = failed_classes
        for class_id in CLASS_SPECS:
            self._finish_generation(class_id, self.universes[class_id])

        self._record_presentation_dedup()
        self._dispatch_model_workers()
        self._dispatch_runtime_workers()
        self._reconcile_fixed_points()
        snapshot = self.ledger.completeness_snapshot(self.analysis_id)
        result.stats["analysis_id"] = self.analysis_id
        result.stats["artifact_id"] = self.artifact_id
        result.stats["model_worker_outcomes"] = self.model_outcomes
        result.stats["model_recovery"] = dict(self.model_recovery)
        result.stats["runtime_orchestration"] = dict(
            self.runtime_orchestration)
        result.stats["fixed_point_outcomes"] = self.fixed_point_outcomes
        result.stats["coverage_ledger"] = snapshot


def compile_repository(root: str, *, ledger_path: str,
                       llm=None, cache_path: Optional[str] = None,
                       model_routes: Optional[Sequence[ModelRoute]] = None,
                       adjudicator: Optional[DeterministicAdjudicator] = None,
                       evidence_dir: Optional[str] = None,
                       only_classes: Optional[Set[int]] = None,
                       include: Optional[List[str]] = None,
                       prove_findings: bool = True,
                       harness_dir: Optional[str] = None,
                       drop_below: float = 0.12, verbose: bool = False,
                       executor=None,
                       resume_model_work: bool = False,
                       run_runtime_work: bool = False,
                       resume_runtime_work: bool = False,
                       runtime_limit: int = 0,
                       runtime_evidence_dir: Optional[str] = None,
                       exclude_paths: Optional[List[str]] = None):
    """Run the existing compiler pipeline with durable obligations.

    The returned value is the normal ``ScanResult``.  Its stats carry
    ``analysis_id``, ``artifact_id`` and a compact ledger projection.  The full
    resumable state remains in ``ledger_path``.
    """
    root = os.path.abspath(root)
    if llm is None:
        llm = llm_module.get_llm()
    if model_routes is None:
        default_route = _default_model_route(llm)
        routes = (default_route,) if default_route is not None else ()
    else:
        routes = tuple(model_routes)
    if adjudicator is not None and type(adjudicator) is not DeterministicAdjudicator:
        raise TypeError(
            "adjudicator must be the canonical DeterministicAdjudicator")
    if (not isinstance(runtime_limit, int) or isinstance(runtime_limit, bool) or
            runtime_limit < 0):
        raise ValueError("runtime_limit must be a non-negative integer")
    if resume_runtime_work and not run_runtime_work:
        raise ValueError("resume_runtime_work requires run_runtime_work")
    runtime_executor = executor
    if run_runtime_work:
        if runtime_executor is None:
            runtime_executor = executor_module.ExecutorClient(
                retry=executor_module.RetryPolicy(
                    attempts=1, base_delay_sec=0, max_delay_sec=0))
        if type(runtime_executor) is not executor_module.ExecutorClient:
            raise TypeError(
                "runtime orchestration requires the canonical ExecutorClient")
        if runtime_executor.retry.attempts != 1:
            raise ValueError(
                "runtime orchestration requires exactly one transport attempt")
        transport = getattr(runtime_executor, "_transport", None)
        if transport is not None:
            from .crucible_transport import protocol_transport
            if transport is not protocol_transport:
                raise TypeError(
                    "compiler runtime accepts only the canonical CRUCIBLE "
                    "protocol transport or a configured endpoint")
        if transport is not None and runtime_executor.endpoint:
            raise ValueError(
                "runtime executor cannot configure both endpoint and transport")
    effective_evidence_dir = (
        os.path.abspath(evidence_dir or (ledger_path + ".evidence"))
        if routes or adjudicator is not None else "")
    effective_runtime_evidence_dir = (
        os.path.abspath(runtime_evidence_dir or
                        (ledger_path + ".runtime-evidence"))
        if run_runtime_work else "")
    exclusions = list(exclude_paths or [])
    for tool_path in (ledger_path, cache_path, harness_dir,
                      effective_evidence_dir, effective_runtime_evidence_dir):
        rel = _inside_root(root, tool_path)
        if rel and rel != ".":
            exclusions.append(rel)
    exclusions = sorted(set(exclusions))
    initial = pipeline.pass0_map(root, include, exclusions)
    artifact = identify_artifact(root, initial.scope_files)
    # Bind the analysis to the complete shipped analyzer source bundle.  An
    # allow-list of imports is brittle: verdict-affecting helpers such as
    # diagnostics, negative controls, tiering, model governance or boundary
    # inference can change without appearing in that list.  Over-invalidating
    # for a package module that did not affect one particular run is safe;
    # reusing obligations after analyzer code changed is not.
    package_root = os.path.dirname(__file__)
    analyzer_digest = module_bundle_digest([
        os.path.join(package_root, name)
        for name in os.listdir(package_root)
        if name.endswith(".py")
    ])
    identity = identify_analysis(
        artifact,
        scope={"include": include or [], "exclude": exclusions,
               "paths": sorted(initial.scope_files),
               "skipped": sorted(initial.skipped_paths),
               "unsupported": {k: sorted(v) for k, v in
                               initial.unsupported_files.items()}},
        configuration={
            "only_classes": sorted(only_classes or ()),
            "prove_findings": prove_findings, "drop_below": drop_below,
            "harness_enabled": bool(harness_dir),
            "runtime_orchestration": {
                "enabled": bool(run_runtime_work),
            },
        },
        analyzer={"bundle_digest": analyzer_digest,
                  "ir_cache_version": pipeline.CACHE_VERSION,
                  "runtime": _analyzer_runtime_identity()},
        registry=registry_payload(),
        model_policy=_model_dispatch_policy(llm, routes, adjudicator),
        executor_policy=_executor_policy(runtime_executor))

    with Ledger(ledger_path) as ledger:
        ledger.create_analysis(identity, artifact)
        sha_by_path = {item.path: item.sha256 for item in artifact.files}
        for rel in sorted(initial.scope_files):
            ledger.declare_repository_file(
                identity.analysis_id, rel, sha_by_path.get(rel, ""))
        for paths in initial.unsupported_files.values():
            for rel in paths:
                ledger.set_repository_file_state(
                    identity.analysis_id, rel, "UNSUPPORTED",
                    reason="source language has no extractor")
        for rel in initial.skipped_paths:
            ledger.set_repository_file_state(
                identity.analysis_id, rel, "OVERSIZED",
                reason="file exceeds MAX_FILE_BYTES")
        for rel in initial.mobile_binaries:
            if rel in sha_by_path and rel not in initial.files:
                ledger.set_repository_file_state(
                    identity.analysis_id, rel, "UNSUPPORTED",
                    reason="binary mobile detector is a visible stub")
        if initial.discovery_errors:
            ledger.finish_repository_discovery(
                identity.analysis_id,
                witness="; ".join(initial.discovery_errors), failed=True)
            raise RepositoryDiscoveryFailed(
                "repository traversal failed: " + "; ".join(initial.discovery_errors))
        observer = CompilationObserver(
            ledger, identity.analysis_id, artifact.artifact_id,
            sha_by_path, artifact=artifact, model_routes=routes,
            adjudicator=adjudicator,
            model_policy_llm=llm,
            model_policy_digest=identity.model_policy_digest,
            evidence_dir=effective_evidence_dir,
            resume_model_work=resume_model_work,
            runtime_executor=runtime_executor,
            run_runtime_work=run_runtime_work,
            resume_runtime_work=resume_runtime_work,
            runtime_limit=runtime_limit,
            runtime_evidence_dir=effective_runtime_evidence_dir,
            runtime_executor_policy_digest=identity.executor_policy_digest,
            only_classes=only_classes)
        # Deterministic phases also use fenced leases.  A crash between lease
        # acquisition and proof/dedup commit must be recoverable, while a live
        # observer token is never adopted by a replacement process.
        ledger.reclaim_expired_lease_ids(
            identity.analysis_id,
            owner_family=observer._structural_lease_family)
        ledger.reclaim_expired_lease_ids(
            identity.analysis_id,
            owner_family=observer._dedup_lease_family)
        return pipeline.scan(
            # The ledger worker owns every model dispatch. The legacy pass-6
            # whole-flow call remains available to direct pipeline users but
            # cannot bypass durable candidate planning in compiler mode.
            root, llm=llm_module.NullLLM(), cache_path=cache_path,
            only_classes=only_classes, include=include,
            exclude_paths=exclusions,
            prove_findings=prove_findings, harness_dir=harness_dir,
            drop_below=drop_below, verbose=verbose,
            executor=runtime_executor,
            observer=observer)
