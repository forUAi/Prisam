"""Failure-injection proof for bounded, ledger-controlled model workers."""
import json
from dataclasses import replace

import pytest

from prism.adjudication import (
    AdjudicationStatus,
    DeterministicAdjudicator,
    DeterministicFact,
    ValidatorReport,
)
from prism.evidence import (
    CandidateEvidence,
    EvidenceArchive,
    EvidenceBudget,
    EvidenceError,
    EvidencePacketBuilder,
    ExpansionOption,
    SourceSpan,
)
from prism.identity import digest_value, identify_analysis, identify_artifact
from prism.deterministic_validators import production_deterministic_adjudicator
from prism.ledger import (
    CandidateGenerationState,
    CandidateState,
    InvalidTransition,
    Ledger,
    MODEL_DELIVERY_AMBIGUITY,
    UniverseState,
)
from prism.modelgate import ModelBudget, ModelGate, RateLimiter
from prism.registry import CLASS_SPECS, registry_payload
from prism.universe import enumerate_class_universe
from prism.workers import (
    MODEL_RESULT_SCHEMA_ID,
    ModelRoute,
    ModelWorker,
    WorkerError,
)


_EMPTY_FINITE = enumerate_class_universe(1, [])


class WorkerCrash(BaseException):
    """A process-style interruption that normal exception handlers cannot hide."""


class FakeAdapter:
    def __init__(self, provider, model, deliveries):
        self.name = provider
        self.model = model
        self.deliveries = list(deliveries)
        self.calls = 0

    def complete(self, _system, _user, max_tokens=0):
        self.calls += 1
        if not self.deliveries:
            raise RuntimeError("unexpected provider call")
        value = self.deliveries.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value


def _answer(evidence, *, verdict="vulnerable", hints=None,
            missing=None, runtime=False, candidate_id=None, new_facts=None):
    return json.dumps({
        "schema": MODEL_RESULT_SCHEMA_ID,
        "candidate_id": candidate_id or evidence.candidate_id,
        "verdict": verdict,
        "supporting_evidence": ([{
            "evidence_id": "candidate:" + evidence.candidate_evidence_digest,
            "claim": "the persisted candidate payload identifies this operation",
        }] if verdict in {
            "vulnerable", "defended", "not_applicable", "unreachable"
        } else []),
        "counter_evidence": [],
        "exploit_preconditions": ["attacker controls the value"],
        "mitigations": [],
        "missing_evidence": list(missing or ()),
        "runtime_needed": runtime,
        "confidence": 0.72,
        "confidence_semantics": "model_estimate_not_proof",
        "new_security_facts": list(new_facts or ()),
        "candidate_expansion_hints": list(hints or ()),
    })


def _world(tmp_path, count=1):
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "app.py").write_text(
        "def query(user):\n"
        "    return db.execute('SELECT * FROM users WHERE id=' + user)\n"
        "def wrapper(value):\n"
        "    return query(value)\n",
        encoding="utf-8")
    artifact = identify_artifact(
        str(repository), ["app.py"], include_vcs_provenance=False)
    analysis = identify_analysis(
        artifact, scope={"paths": ["app.py"]}, configuration={},
        analyzer={"version": "worker-test"}, registry=registry_payload(),
        model_policy={"routes": "replaceable"}, executor_policy={"name": "none"})
    ledger = Ledger(str(tmp_path / "coverage.sqlite"))
    ledger.create_analysis(analysis, artifact)
    universe = ledger.declare_universe(
        analysis.analysis_id, 1, 0,
        {"finite_sir": _EMPTY_FINITE.definition_payload(),
         "primitive": "taint-flow"},
        applicable=True, applicability_evidence="sql sink")
    rows = []
    for index in range(count):
        payload = {
            "finding_id": "sql-%d" % index,
            "location": {"file": "app.py", "line": 2, "function": "query"},
            "source": "user", "sink": "db.execute",
            "debug_value": "api_key=sk-abcdefghijklmnopqrstuvwxyz123456",
        }
        evidence_digest = digest_value(payload)
        member = ledger.add_universe_member(
            universe, "sql-member-%d" % index,
            {"file": "app.py", "line": 2},
            evidence_digest=evidence_digest, expected_candidates=1)
        candidate = ledger.declare_candidate(
            analysis.analysis_id, universe, member, 1,
            generator=CLASS_SPECS[1].detector,
            generator_version="worker-test", candidate_key="sql-path-%d" % index,
            evidence_digest=evidence_digest)
        rows.append(CandidateEvidence(
            analysis_id=analysis.analysis_id,
            artifact_id=artifact.artifact_id, candidate_id=candidate,
            class_id=1, primitives=tuple(CLASS_SPECS[1].primitives),
            universe_id=universe, universe_generation=0, member_id=member,
            candidate_key="sql-path-%d" % index,
            candidate_evidence_digest=evidence_digest,
            candidate_payload=payload,
            initial_spans=(SourceSpan(
                "app.py", 1, 2, "source-to-SQL-sink operation", "query"),),
            questions=("Can attacker control alter SQL query structure?",),
            expansion_options=(ExpansionOption(
                "caller:wrapper",
                (SourceSpan("app.py", 3, 4, "critical caller", "wrapper"),),
                "resolve whether the wrapper constrains its argument"),)))
    builder = EvidencePacketBuilder(
        artifact, analysis.analysis_id,
        budget=EvidenceBudget(max_packet_bytes=32_000,
                              max_excerpt_bytes=8_000,
                              max_excerpts=4, max_expansions=2))
    archive = EvidenceArchive(str(tmp_path / "evidence"))
    return ledger, analysis, builder, archive, rows


def _route(provider, model, deliveries, *, budget=None, limiter=None,
           escalated=False, attempts=1):
    adapter = FakeAdapter(provider, model, deliveries)
    budget = budget or ModelBudget(
        usd_per_1k_in=0.002, usd_per_1k_out=0.008)
    gate = ModelGate(
        adapter, provider=provider, budget=budget, limiter=limiter,
        attempts=attempts, base_delay_sec=0)
    return ModelRoute(
        gate=gate, provider=provider, model=model, model_version="2026-08-01",
        tier="frontier" if escalated else "efficient", escalated=escalated,
        input_usd_per_1k=budget.usd_per_1k_in,
        output_usd_per_1k=budget.usd_per_1k_out), adapter


def _inject_legacy_duplicate(ledger, candidate_id):
    row = ledger.candidate(candidate_id)
    with ledger._tx():
        event_id = ledger._event(
            analysis_id=row["analysis_id"], entity_type="candidate",
            entity_id=candidate_id, event_type="legacy_duplicate_fixture",
            actor_kind="system", from_state=row["state"],
            to_state=CandidateState.RESOLVED_DUPLICATE.value,
            proof_digest="legacy", payload={"merged_into": "historical-root"},
            idempotency_key="legacy-duplicate:" + candidate_id)
        ledger._db.execute(
            "UPDATE candidates SET state=?,merged_into=? WHERE candidate_id=?",
            (CandidateState.RESOLVED_DUPLICATE.value, "historical-root",
             candidate_id))
        ledger._db.execute(
            "UPDATE events SET applied=1 WHERE event_id=?", (event_id,))


class SQLQueryShapeValidator:
    """Test validator that derives its result from packet bytes, not the model."""

    validator_id = "sql-query-shape-validator"
    validator_version = "1"

    def validate(self, packet):
        payload = packet.candidate_payload
        source = "\n".join(excerpt.supplied_text for excerpt in packet.excerpts)
        if (payload.get("sink") != "db.execute" or
                "db.execute" not in source or "+ user" not in source):
            return None
        citations = (
            "candidate:" + packet.candidate_evidence_digest,
            packet.excerpts[0].evidence_id,
        )
        return ValidatorReport(
            validator_id=self.validator_id,
            validator_version=self.validator_version,
            candidate_id=packet.candidate_id, packet_id=packet.packet_id,
            state=CandidateState.RESOLVED_VULNERABLE,
            resolution_basis="deterministic",
            facts=(DeterministicFact(
                predicate="sql.query_shape.parameterized", value=False,
                evidence_citations=citations),),
            proof={
                "algorithm": "python-sql-concatenation-shape-v1",
                "source_excerpt_sha256":
                    packet.excerpts[0].source_excerpt_sha256,
            })


def _adjudicator():
    return DeterministicAdjudicator([SQLQueryShapeValidator()])


class EmptyCitationValidator(SQLQueryShapeValidator):
    validator_id = "empty-citation-validator"

    def validate(self, packet):
        report = super().validate(packet)
        assert report is not None
        return ValidatorReport(
            validator_id=self.validator_id,
            validator_version=self.validator_version,
            candidate_id=report.candidate_id, packet_id=report.packet_id,
            state=report.state, resolution_basis=report.resolution_basis,
            facts=(DeterministicFact(
                predicate="sql.query_shape.parameterized", value=False,
                evidence_citations=()),),
            proof=report.proof)


class ConflictingSQLValidator(SQLQueryShapeValidator):
    validator_id = "conflicting-sql-validator"

    def validate(self, packet):
        report = super().validate(packet)
        assert report is not None
        return ValidatorReport(
            validator_id=self.validator_id,
            validator_version=self.validator_version,
            candidate_id=report.candidate_id, packet_id=report.packet_id,
            state=CandidateState.RESOLVED_VULNERABLE,
            resolution_basis="deterministic",
            facts=(DeterministicFact(
                predicate="sql.query_shape.parameterized", value=True,
                evidence_citations=report.facts[0].evidence_citations),),
            proof={"algorithm": "contradictory-test-validator"})


class CountingSQLValidator(SQLQueryShapeValidator):
    def __init__(self):
        self.calls = 0

    def validate(self, packet):
        self.calls += 1
        return super().validate(packet)


class MalformedValidator:
    validator_id = "malformed-validator"
    validator_version = "1"

    def validate(self, packet):
        return {"candidate_id": packet.candidate_id, "claim": "trust me"}


class InvalidBindingValidator(SQLQueryShapeValidator):
    validator_id = "invalid-binding-validator"

    def __init__(self, mode):
        self.mode = mode

    def validate(self, packet):
        report = super().validate(packet)
        assert report is not None
        if self.mode == "candidate":
            return replace(report, candidate_id="another-candidate")
        if self.mode == "packet":
            return replace(report, packet_id="another-packet")
        if self.mode == "basis":
            return replace(report, resolution_basis="runtime")
        if self.mode == "citation":
            fact = replace(
                report.facts[0],
                evidence_citations=("evidence:not-in-this-packet",))
            return replace(report, facts=(fact,))
        raise AssertionError("unknown invalid binding mode")


class MutatingConfigurationValidator(SQLQueryShapeValidator):
    """Impure validator used to prove post-call provenance fencing."""

    validator_id = "mutating-configuration-validator"

    def __init__(self):
        self.mode = "registered"

    def validate(self, packet):
        report = super().validate(packet)
        self.mode = "mutated-during-validation"
        return report


class InheritedSQLValidator(SQLQueryShapeValidator):
    """Its validate implementation intentionally comes from the base class."""

    validator_id = "inherited-sql-validator"


class AbstainingValidator:
    validator_id = "abstaining-validator"
    validator_version = "1"

    def validate(self, _packet):
        return None


class ExpandedCallerValidator(SQLQueryShapeValidator):
    """Resolve only after the bounded caller excerpt has been materialized."""

    validator_id = "expanded-caller-validator"

    def validate(self, packet):
        if not any(
                excerpt.start_line == 3 and excerpt.end_line == 4
                for excerpt in packet.excerpts):
            return None
        return super().validate(packet)


def test_route_identity_binds_governed_budget_and_dispatch_policy():
    adapter = FakeAdapter("model-a", "small-a", [])
    first = ModelRoute(
        gate=ModelGate(
            adapter, provider="model-a",
            budget=ModelBudget(
                max_calls=10, max_tokens=20_000, max_usd=3.0,
                usd_per_1k_in=0.002, usd_per_1k_out=0.008),
            limiter=RateLimiter(per_minute=12, concurrency=2),
            attempts=1, base_delay_sec=0.1, timeout_sec=30),
        provider="model-a", model="small-a", model_version="2026-08-01",
        input_usd_per_1k=0.002, output_usd_per_1k=0.008)
    second = ModelRoute(
        gate=ModelGate(
            adapter, provider="model-a",
            budget=ModelBudget(
                max_calls=11, max_tokens=20_000, max_usd=3.0,
                usd_per_1k_in=0.002, usd_per_1k_out=0.008),
            limiter=RateLimiter(per_minute=12, concurrency=2),
            attempts=1, base_delay_sec=0.1, timeout_sec=30),
        provider="model-a", model="small-a", model_version="2026-08-01",
        input_usd_per_1k=0.002, output_usd_per_1k=0.008)

    identity = first.identity()
    assert identity["gate_policy"] == {
        "attempts": 1,
        "base_delay_sec": 0.1,
        "timeout": {
            "requested_sec": 30,
            "enforcement": "adapter-owned-synchronous",
            "hard_deadline": False,
        },
        "budget": {
            "max_calls": 10,
            "max_tokens": 20_000,
            "max_usd": 3.0,
            "usd_per_1k_in": 0.002,
            "usd_per_1k_out": 0.008,
        },
        "rate_limit": {"per_minute": 12, "concurrency": 2},
    }
    assert identity["adapter"]["implementation"].endswith(".FakeAdapter")
    assert first.digest != second.digest


def test_route_rejects_cost_attribution_that_differs_from_gate_budget():
    adapter = FakeAdapter("model-a", "small-a", [])
    gate = ModelGate(
        adapter, provider="model-a",
        budget=ModelBudget(
            usd_per_1k_in=0.002, usd_per_1k_out=0.008))
    with pytest.raises(WorkerError, match="pricing differs"):
        ModelRoute(
            gate=gate, provider="model-a", model="small-a",
            model_version="2026-08-01",
            input_usd_per_1k=0.003, output_usd_per_1k=0.008)


def test_route_rejects_adapter_owned_transport_retries():
    adapter = FakeAdapter("model-a", "small-a", [])
    adapter.transport_attempts_per_complete = 2
    with pytest.raises(WorkerError, match="disable internal transport retries"):
        ModelRoute(
            gate=ModelGate(adapter, provider="model-a", attempts=1),
            provider="model-a", model="small-a",
            model_version="2026-08-01",
            input_usd_per_1k=0.003, output_usd_per_1k=0.015)


def test_legacy_raw_adjudication_callback_is_untrusted_and_rejected(tmp_path):
    ledger, _analysis, builder, archive, _evidence = _world(tmp_path)
    route, _adapter = _route("model-a", "small-a", [])

    with pytest.raises(WorkerError, match="raw callbacks are untrusted"):
        ModelWorker(
            ledger, builder, archive, [route], owner="legacy-worker",
            adjudicator=lambda _packet, _proposal: None)


def test_adjudicator_subclass_cannot_override_fail_closed_engine(tmp_path):
    ledger, _analysis, builder, archive, _evidence = _world(tmp_path)
    route, _adapter = _route("model-a", "small-a", [])

    class BypassAdjudicator(DeterministicAdjudicator):
        def adjudicate(self, packet, proposal):  # pragma: no cover - rejected
            raise AssertionError("subclass adjudication must never run")

    bypass = BypassAdjudicator([SQLQueryShapeValidator()])
    with pytest.raises(WorkerError, match="fail-closed DeterministicAdjudicator"):
        ModelWorker(
            ledger, builder, archive, [route], owner="subclass-worker",
            adjudicator=bypass)


def test_adjudicator_identity_binds_validator_code_and_configuration():
    first = DeterministicAdjudicator([
        InvalidBindingValidator("candidate")])
    second = DeterministicAdjudicator([
        InvalidBindingValidator("packet")])

    first_validator = first.identity["validators"][0]
    assert first_validator["implementation"].endswith(".InvalidBindingValidator")
    assert len(first_validator["module_sha256"]) == 64
    assert len(first_validator["class_source_sha256"]) == 64
    assert first_validator["validate_implementation"].endswith(
        ".InvalidBindingValidator.validate")
    assert len(first_validator["validate_module_sha256"]) == 64
    assert len(first_validator["validate_source_sha256"]) == 64
    assert len(first_validator["configuration_digest"]) == 64
    assert first.identity != second.identity


def test_validator_configuration_mutation_during_execution_fails_closed(
        tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="mutating-validator-worker",
        adjudicator=DeterministicAdjudicator([
            MutatingConfigurationValidator()])).process(evidence[0])

    assert adapter.calls == 0
    assert outcome.candidate_state == CandidateState.NEEDS_ESCALATION.value
    assert "configuration changed" in outcome.reason
    assert ledger.candidate(evidence[0].candidate_id)["proof_digest"] == ""
    assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] == 1
    assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_inherited_validate_method_replacement_after_registration_fails_closed(
        tmp_path, monkeypatch):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    validator = InheritedSQLValidator()
    adjudicator = DeterministicAdjudicator([validator])
    registered = adjudicator.identity["validators"][0]
    assert registered["validate_implementation"].endswith(
        ".SQLQueryShapeValidator.validate")

    def replacement_validate(self, packet):
        return None

    monkeypatch.setattr(
        InheritedSQLValidator, "validate", replacement_validate)
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="method-mutation-worker",
        adjudicator=adjudicator).process(evidence[0])

    assert adapter.calls == 0
    assert outcome.candidate_state == CandidateState.NEEDS_ESCALATION.value
    assert "validate callable" in outcome.reason
    assert ledger.candidate(evidence[0].candidate_id)["proof_digest"] == ""
    assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] == 1
    assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_same_family_workers_do_not_adopt_each_others_active_lease(tmp_path):
    ledger, _analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    contender = ModelWorker(
        ledger, builder, archive, [route], owner="shared-model-family",
        adjudicator=_adjudicator())
    observed = []

    def contend_after_lease(phase, _context):
        if phase != "after_lease":
            return
        with pytest.raises(WorkerError, match="another worker instance"):
            contender.process(evidence[0])
        observed.append(ledger.candidate(evidence[0].candidate_id)["lease_owner"])

    winner = ModelWorker(
        ledger, builder, archive, [route], owner="shared-model-family",
        adjudicator=_adjudicator(), fault_injector=contend_after_lease)
    outcome = winner.process(evidence[0])

    assert winner.lease_owner != contender.lease_owner
    assert observed == [winner.lease_owner]
    assert adapter.calls == 0
    assert outcome.candidate_state == CandidateState.RESOLVED_VULNERABLE.value


def _expire_and_reclaim(ledger, analysis_id, candidate_id):
    ledger._db.execute(
        "UPDATE candidates SET lease_expires_at='2000-01-01T00:00:00+00:00' "
        "WHERE candidate_id=?", (candidate_id,))
    assert ledger.reclaim_expired_leases(analysis_id) == 1


def test_worker_crash_before_dispatch_leaves_candidate_recoverable(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [])

    def crash(phase, _context):
        if phase == "after_lease":
            raise WorkerCrash("host terminated before dispatch")

    worker = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a",
        lease_seconds=1, fault_injector=crash)
    with pytest.raises(WorkerCrash):
        worker.process(evidence[0])
    assert ledger.candidate(evidence[0].candidate_id)["state"] == "LEASED"
    assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0
    assert adapter.calls == 0

    _expire_and_reclaim(
        ledger, analysis.analysis_id, evidence[0].candidate_id)
    assert ledger.candidate(evidence[0].candidate_id)["state"] == "PLANNED"
    assert {row["candidate_id"] for row in
            ledger.unresolved_obligations(analysis.analysis_id)} == {
                evidence[0].candidate_id}


def test_worker_crash_after_predispatch_record_keeps_attempt_visible(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [])

    def crash(phase, _context):
        if phase == "after_plan":
            raise WorkerCrash("host terminated after durable planning")

    worker = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a",
        lease_seconds=1, fault_injector=crash)
    with pytest.raises(WorkerCrash):
        worker.process(evidence[0])
    attempt = ledger._one("SELECT * FROM model_calls")
    assert attempt["status"] == "planned"
    assert attempt["candidate_id"] == evidence[0].candidate_id
    assert attempt["primitive"] == "+".join(CLASS_SPECS[1].primitives)
    assert attempt["evidence_packet_id"]
    assert adapter.calls == 0

    _expire_and_reclaim(
        ledger, analysis.analysis_id, evidence[0].candidate_id)
    assert ledger.candidate(evidence[0].candidate_id)["state"] == "PLANNED"
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_expired_worker_is_fenced_before_crossing_provider_boundary(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])
    replacement_lease = []

    def replace_after_plan(phase, _context):
        if phase != "after_plan":
            return
        _expire_and_reclaim(
            ledger, analysis.analysis_id, evidence[0].candidate_id)
        replacement_lease.append(ledger.lease_candidate(
            evidence[0].candidate_id, "replacement-owner",
            idempotency_key="replacement-lease"))

    with pytest.raises(InvalidTransition, match="stale model worker"):
        ModelWorker(
            ledger, builder, archive, [route], owner="stale-worker",
            fault_injector=replace_after_plan).process(evidence[0])

    assert adapter.calls == 0
    assert replacement_lease[0]["state"] == CandidateState.LEASED.value
    assert ledger._one("SELECT status FROM model_calls")["status"] == "planned"
    assert [row["candidate_id"] for row in
            ledger.unresolved_obligations(analysis.analysis_id)] == [
                evidence[0].candidate_id]


def test_each_governed_provider_retry_has_its_own_durable_attempt(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route(
        "model-a", "small-a",
        [RuntimeError("transient outage"), _answer(evidence[0])],
        attempts=2)

    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="retry-worker").process(
            evidence[0])

    rows = ledger._db.execute(
        "SELECT * FROM model_calls ORDER BY attempt_number").fetchall()
    assert adapter.calls == route.gate.budget.calls == 2
    assert [(row["attempt_number"], row["status"]) for row in rows] == [
        (1, "failed"), (2, "accepted")]
    assert len({row["call_id"] for row in rows}) == 2
    assert outcome.call_ids == tuple(row["call_id"] for row in rows)
    assert outcome.providers == ("model-a", "model-a")
    assert outcome.candidate_state == CandidateState.NEEDS_ESCALATION.value
    metrics = ledger.metrics(analysis.analysis_id)
    assert metrics["model_usage_unknown_attempts"] == 1
    assert metrics["model_delivery_ambiguous_attempts"] == 0
    assert metrics["model_cost_usd_complete"] is False
    assert [row["candidate_id"] for row in
            ledger.unresolved_obligations(analysis.analysis_id)] == [
                evidence[0].candidate_id]


def test_post_provider_pre_receipt_crash_is_visible_and_never_blindly_replayed(
        tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])

    def crash(phase, _context):
        if phase == "after_provider":
            raise WorkerCrash("host died after provider return")

    with pytest.raises(WorkerCrash):
        ModelWorker(
            ledger, builder, archive, [route], owner="crashed-worker",
            lease_seconds=1, fault_injector=crash).process(evidence[0])

    first = ledger._one("SELECT * FROM model_calls")
    assert adapter.calls == 1
    assert first["status"] == "submitted"
    assert archive.get_receipt(first["call_id"]) is None
    interrupted_metrics = ledger.metrics(analysis.analysis_id)
    assert interrupted_metrics["model_usage_unknown_attempts"] == 1
    assert interrupted_metrics["model_cost_usd_complete"] is False

    _expire_and_reclaim(
        ledger, analysis.analysis_id, evidence[0].candidate_id)
    replacement, replacement_adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])
    outcome = ModelWorker(
        ledger, builder, archive, [replacement], owner="replacement-worker"
    ).process(evidence[0])

    rows = ledger._db.execute(
        "SELECT * FROM model_calls ORDER BY attempt_number").fetchall()
    assert replacement_adapter.calls == 1
    assert [row["status"] for row in rows] == ["failed", "accepted"]
    assert rows[0]["deterministic_validation"] == MODEL_DELIVERY_AMBIGUITY
    assert rows[0]["call_id"] != rows[1]["call_id"]
    assert outcome.call_ids == tuple(row["call_id"] for row in rows)
    assert outcome.candidate_state == CandidateState.NEEDS_ESCALATION.value
    metrics = ledger.metrics(analysis.analysis_id)
    assert metrics["model_usage_unknown_attempts"] == 1
    assert metrics["model_delivery_ambiguous_attempts"] == 1
    assert metrics["model_cost_usd_complete"] is False
    assert metrics["dollar_cost_per_validated_finding_complete"] is False
    assert metrics["model_usage_by_candidate"][evidence[0].candidate_id][
        "usage_unknown_attempts"] == 1
    assert [row["candidate_id"] for row in
            ledger.unresolved_obligations(analysis.analysis_id)] == [
                evidence[0].candidate_id]


def test_post_receipt_pre_ledger_crash_recovers_without_provider_reexecution(
        tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])

    def crash(phase, _context):
        if phase == "after_receipt":
            raise WorkerCrash("host died before ledger result projection")

    with pytest.raises(WorkerCrash):
        ModelWorker(
            ledger, builder, archive, [route], owner="crashed-worker",
            lease_seconds=1, fault_injector=crash).process(evidence[0])

    first = ledger._one("SELECT * FROM model_calls")
    assert adapter.calls == 1
    assert first["status"] == "submitted"
    assert archive.get_receipt(first["call_id"]) is not None

    _expire_and_reclaim(
        ledger, analysis.analysis_id, evidence[0].candidate_id)
    replacement, replacement_adapter = _route("model-a", "small-a", [])
    outcome = ModelWorker(
        ledger, builder, archive, [replacement], owner="replacement-worker"
    ).process(evidence[0])

    assert replacement_adapter.calls == 0
    recovered = ledger._one("SELECT * FROM model_calls")
    assert recovered["status"] == "accepted"
    assert outcome.call_ids == (recovered["call_id"],)
    assert outcome.providers == ("model-a",)
    metrics = ledger.metrics(analysis.analysis_id)
    assert metrics["model_usage_unknown_attempts"] == 0
    assert metrics["model_delivery_ambiguous_attempts"] == 0
    assert metrics["model_cost_usd_complete"] is True


@pytest.mark.parametrize(
    "delivery,budget,attempt_status,candidate_state",
    [
        (RuntimeError("provider unavailable"), None, "failed", "ERROR"),
        (TimeoutError("request timed out"), None, "timeout", "TIMED_OUT"),
        ("{half a response", None, "malformed", "MALFORMED_RESPONSE"),
        ("unused", ModelBudget(max_calls=0), "budget_exhausted",
         "BUDGET_EXHAUSTED"),
    ],
)
def test_provider_failure_timeout_malformed_and_budget_remain_outstanding(
        tmp_path, delivery, budget, attempt_status, candidate_state):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, _adapter = _route(
        "model-a", "small-a", [delivery], budget=budget)
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a").process(evidence[0])

    assert outcome.candidate_state == candidate_state
    assert ledger._one("SELECT status FROM model_calls")["status"] == attempt_status
    assert [row["candidate_id"] for row in
            ledger.unresolved_obligations(analysis.analysis_id)] == [
                evidence[0].candidate_id]


def test_rate_limit_and_policy_refusal_keep_distinct_attempt_outcomes(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    rate_route, rate_adapter = _route(
        "model-a", "small-a", ["unused"],
        limiter=RateLimiter(per_minute=0))
    rate_result = ModelWorker(
        ledger, builder, archive, [rate_route], owner="rate-worker").process(
            evidence[0])
    assert rate_result.candidate_state == "ERROR"
    assert rate_adapter.calls == 0
    assert ledger._one(
        "SELECT status FROM model_calls ORDER BY attempt_number")["status"] == \
        "rate_limited"

    refusal_route, refusal_adapter = _route(
        "model-b", "strong-b", ["this code is safe"])
    refused = ModelWorker(
        ledger, builder, archive, [refusal_route], owner="refusal-worker").process(
            evidence[0])
    assert refused.candidate_state == "NEEDS_ESCALATION"
    assert refusal_adapter.calls == 1
    statuses = [row["status"] for row in ledger._db.execute(
        "SELECT status FROM model_calls ORDER BY attempt_number").fetchall()]
    assert statuses == ["rate_limited", "refused"]
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_model_replacement_preserves_attempts_without_inventing_terminal_proof(
        tmp_path):
    ledger, _analysis, builder, archive, evidence = _world(tmp_path)
    first, first_adapter = _route(
        "model-a", "small-a", [RuntimeError("provider a failed")])
    second, second_adapter = _route(
        "model-b", "strong-b", [_answer(evidence[0])], escalated=True)
    outcome = ModelWorker(
        ledger, builder, archive, [first, second],
        owner="replacement-worker").process(evidence[0])

    assert outcome.status == "outstanding"
    assert outcome.candidate_state == "NEEDS_ESCALATION"
    assert first_adapter.calls == second_adapter.calls == 1
    attempts = ledger._db.execute(
        "SELECT * FROM model_calls "
        "ORDER BY created_at").fetchall()
    assert [(row["provider"], row["status"]) for row in attempts] == [
        ("model-a", "failed"), ("model-b", "accepted")]
    assert attempts[0]["candidate_id"] == attempts[1]["candidate_id"] == \
        evidence[0].candidate_id
    assert attempts[1]["escalated"] == 1
    assert attempts[1]["tokens_in"] > 0
    assert attempts[1]["tokens_out"] > 0
    assert attempts[1]["cost_usd"] > 0


def test_malformed_first_model_is_replaced_without_losing_the_candidate(tmp_path):
    ledger, _analysis, builder, archive, evidence = _world(tmp_path)
    malformed, malformed_adapter = _route(
        "model-a", "small-a", ["{truncated"])
    replacement, replacement_adapter = _route(
        "model-b", "strong-b", [_answer(evidence[0])], escalated=True)

    outcome = ModelWorker(
        ledger, builder, archive, [malformed, replacement],
        owner="malformed-replacement-worker").process(evidence[0])

    assert outcome.candidate_state == "NEEDS_ESCALATION"
    assert malformed_adapter.calls == replacement_adapter.calls == 1
    assert [row["status"] for row in ledger._db.execute(
        "SELECT status FROM model_calls ORDER BY attempt_number").fetchall()] == [
            "malformed", "accepted"]


def test_validator_with_insufficient_citations_cannot_resolve(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, _adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="citation-worker",
        adjudicator=DeterministicAdjudicator([
            EmptyCitationValidator()])).process(evidence[0])

    row = ledger.candidate(evidence[0].candidate_id)
    assert outcome.candidate_state == "NEEDS_ESCALATION"
    assert "requires bounded citations" in outcome.reason
    assert row["proof_digest"] == ""
    assert [item["candidate_id"] for item in
            ledger.unresolved_obligations(analysis.analysis_id)] == [
                evidence[0].candidate_id]


def test_malformed_validator_fails_closed_before_challenger_model(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    first, first_adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])
    challenger, challenger_adapter = _route(
        "model-b", "strong-b", [_answer(evidence[0])], escalated=True)
    outcome = ModelWorker(
        ledger, builder, archive, [first, challenger],
        owner="malformed-validator-worker",
        adjudicator=DeterministicAdjudicator([
            MalformedValidator()])).process(evidence[0])

    assert outcome.candidate_state == "NEEDS_ESCALATION"
    assert "did not return a ValidatorReport" in outcome.reason
    assert first_adapter.calls == 0
    assert challenger_adapter.calls == 0
    assert ledger.candidate(evidence[0].candidate_id)["proof_digest"] == ""
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


@pytest.mark.parametrize("mode,reason", [
    ("candidate", "candidate/packet identity"),
    ("packet", "candidate/packet identity"),
    ("basis", "resolution basis must be deterministic"),
    ("citation", "cited evidence absent from packet"),
])
def test_validator_must_bind_identity_citations_and_resolution_basis(
        tmp_path, mode, reason):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, _adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="binding-worker",
        adjudicator=DeterministicAdjudicator([
            InvalidBindingValidator(mode)])).process(evidence[0])

    assert outcome.candidate_state == "NEEDS_ESCALATION"
    assert reason in outcome.reason
    assert ledger.candidate(evidence[0].candidate_id)["proof_digest"] == ""
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_conflicting_deterministic_facts_leave_obligation_visible(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, _adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="conflict-worker",
        adjudicator=DeterministicAdjudicator([
            SQLQueryShapeValidator(), ConflictingSQLValidator(),
        ])).process(evidence[0])

    row = ledger.candidate(evidence[0].candidate_id)
    assert outcome.candidate_state == "NEEDS_ESCALATION"
    assert "validators conflict" in outcome.reason
    assert row["proof_digest"] == ""
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_model_runtime_requirement_precedes_post_model_adjudication(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route(
        "model-a", "small-a",
        [_answer(evidence[0], verdict="vulnerable", runtime=True)])
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="runtime-first-worker",
        adjudicator=DeterministicAdjudicator([
            AbstainingValidator()])).process(evidence[0])

    row = ledger.candidate(evidence[0].candidate_id)
    assert outcome.candidate_state == "NEEDS_RUNTIME"
    assert adapter.calls == 1
    assert row["proof_digest"] == ""
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_preexisting_runtime_obligation_cannot_be_requeued_into_static_proof(
        tmp_path):
    ledger, _analysis, builder, archive, evidence = _world(tmp_path)
    candidate_id = evidence[0].candidate_id
    leased = ledger.lease_candidate(
        candidate_id, "runtime-origin", idempotency_key="runtime-origin-lease")
    ledger.transition_candidate(
        candidate_id, CandidateState.NEEDS_RUNTIME, actor_kind="system",
        payload={"reason": "runtime evidence required"},
        expected_lease_owner=leased["lease_owner"],
        expected_attempt_count=int(leased["attempt_count"]),
        idempotency_key="runtime-origin-result")
    ledger.requeue(
        candidate_id, reason="simulate an old generic retry",
        idempotency_key="runtime-origin-requeue")
    route, adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])

    with pytest.raises(WorkerError, match="monotonic runtime obligation"):
        ModelWorker(
            ledger, builder, archive, [route], owner="static-retry",
            adjudicator=_adjudicator()).process(evidence[0])

    assert adapter.calls == 0
    assert ledger.candidate(candidate_id)["state"] == CandidateState.PLANNED.value


def test_interrupted_model_a_resumes_same_candidate_with_model_b(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route_a, adapter_a = _route("model-a", "small-a", [])

    def interrupt_after_plan(phase, _context):
        if phase == "after_plan":
            raise WorkerCrash("replace this worker and provider")

    with pytest.raises(WorkerCrash):
        ModelWorker(
            ledger, builder, archive, [route_a], owner="worker-a",
            lease_seconds=1, fault_injector=interrupt_after_plan).process(evidence[0])
    assert adapter_a.calls == 0
    _expire_and_reclaim(ledger, analysis.analysis_id, evidence[0].candidate_id)

    route_b, adapter_b = _route(
        "model-b", "strong-b", [_answer(evidence[0])], escalated=True)
    result = ModelWorker(
        ledger, builder, archive, [route_b], owner="worker-b").process(
            evidence[0])
    assert result.candidate_state == "NEEDS_ESCALATION"
    assert adapter_b.calls == 1

    calls = ledger._db.execute(
        "SELECT candidate_id,provider,status,attempt_number,evidence_packet_id "
        "FROM model_calls ORDER BY attempt_number").fetchall()
    assert [(row["provider"], row["status"], row["attempt_number"])
            for row in calls] == [
                ("model-a", "planned", 1), ("model-b", "accepted", 2)]
    assert {row["candidate_id"] for row in calls} == {evidence[0].candidate_id}
    assert len({row["evidence_packet_id"] for row in calls}) == 1
    assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] == 1


def test_valid_model_proposal_without_deterministic_proof_is_not_terminal(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, _adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a").process(evidence[0])

    assert outcome.candidate_state == "NEEDS_ESCALATION"
    assert ledger.candidate(evidence[0].candidate_id)["proof_digest"] == ""
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_no_route_deterministic_abstention_is_explicit_and_resumable(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    outcome = ModelWorker(
        ledger, builder, archive, [], owner="deterministic-only-worker",
        adjudicator=DeterministicAdjudicator([
            AbstainingValidator()])).process(evidence[0])

    assert outcome.status == "outstanding"
    assert outcome.candidate_state == CandidateState.NEEDS_ESCALATION.value
    assert "no model routes" in outcome.reason
    assert outcome.call_ids == ()
    assert len(outcome.packet_ids) == 1
    assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] == 1
    assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0
    assert [row["candidate_id"] for row in
            ledger.unresolved_obligations(analysis.analysis_id)] == [
                evidence[0].candidate_id]


def test_production_validator_abstains_on_noncanonical_candidate_evidence(
        tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    outcome = ModelWorker(
        ledger, builder, archive, [], owner="production-validator-worker",
        adjudicator=production_deterministic_adjudicator()).process(evidence[0])

    assert outcome.candidate_state == CandidateState.NEEDS_ESCALATION.value
    assert "abstained" in outcome.reason
    assert ledger.candidate(evidence[0].candidate_id)["proof_digest"] == ""
    assert ledger._one("SELECT COUNT(*) AS n FROM evidence_packets")["n"] == 1
    assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0
    assert [row["candidate_id"] for row in
            ledger.unresolved_obligations(analysis.analysis_id)] == [
                evidence[0].candidate_id]


def test_explicit_requeue_never_reuses_receipt_consumed_by_prior_transition(
        tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    first_route, first_adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])
    first = ModelWorker(
        ledger, builder, archive, [first_route], owner="first-worker").process(
            evidence[0])
    assert first.candidate_state == "NEEDS_ESCALATION"

    # Processing a resumable state is an explicit requeue/new lease attempt.
    # The prior accepted receipt was consumed by the first transition, so it
    # must not be treated as a free cached provider result.
    second_route, second_adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])
    second = ModelWorker(
        ledger, builder, archive, [second_route], owner="second-worker").process(
            evidence[0])

    assert second.candidate_state == "NEEDS_ESCALATION"
    assert first_adapter.calls == second_adapter.calls == 1
    calls = ledger._db.execute(
        "SELECT call_id,status,attempt_number FROM model_calls "
        "ORDER BY attempt_number").fetchall()
    assert len(calls) == 2
    assert calls[0]["call_id"] != calls[1]["call_id"]
    assert [row["status"] for row in calls] == ["accepted", "accepted"]
    assert ledger.candidate(evidence[0].candidate_id)["attempt_count"] == 2
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_new_security_fact_is_durable_untrusted_and_blocks_old_fixed_point(tmp_path):
    ledger, _analysis, builder, archive, evidence = _world(tmp_path)
    item = evidence[0]
    ledger.finish_universe(
        item.universe_id, UniverseState.EXHAUSTED,
        witness=_EMPTY_FINITE.exhaustion_witness)
    ledger.finish_candidate_generation(
        item.universe_id, CandidateGenerationState.EXHAUSTED,
        witness="all members materialized")
    fact = {
        "kind": "custom_sql_wrapper",
        "value": "wrapper delegates untrusted values to a SQL interpreter",
        "supporting_evidence": [
            "candidate:" + item.candidate_evidence_digest],
    }
    route, _adapter = _route(
        "model-a", "small-a", [_answer(item, new_facts=[fact])])
    result = ModelWorker(
        ledger, builder, archive, [route], owner="fact-worker").process(item)
    assert result.candidate_state == "NEEDS_ESCALATION"

    memory = ledger._one("SELECT * FROM memory_facts")
    assert memory["predicate"] == "model_proposal.custom_sql_wrapper"
    assert memory["producer"].startswith("model-proposal:")
    assert memory["invalidates_universes"] == 1
    value = json.loads(memory["value_json"])
    assert value["status"] == "untrusted-model-proposal"
    assert value["candidate_id"] == item.candidate_id
    assert value["packet_id"] == result.packet_ids[-1]
    with pytest.raises(InvalidTransition, match="OPEN"):
        ledger.begin_fixed_point_round(
            item.universe_id, round_number=1, actor_id="fixed-point-test")


def test_controlled_expansion_archives_exact_bounded_packets(tmp_path):
    ledger, _analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [
        _answer(evidence[0], verdict="needs_evidence",
                hints=["caller:wrapper"], missing=["critical caller"]),
        _answer(evidence[0]),
    ])
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a",
        adjudicator=DeterministicAdjudicator([
            ExpandedCallerValidator()])).process(evidence[0])

    assert outcome.candidate_state == "RESOLVED_VULNERABLE"
    # The expanded packet is persisted and deterministically checked before a
    # second provider call, so the unused second delivery is never consumed.
    assert adapter.calls == 1
    assert len(outcome.packet_ids) == 2
    assert len(outcome.call_ids) == 1
    first = archive.get_packet_payload(outcome.packet_ids[0])
    second = archive.get_packet_payload(outcome.packet_ids[1])
    first_data = json.loads(first["model_data"])
    second_data = json.loads(second["model_data"])
    assert first["expansion_round"] == 0
    assert second["expansion_round"] == 1
    assert second["parent_packet_id"] == first["packet_id"]
    assert second_data["used_expansion_handles"] == ["caller:wrapper"]
    assert "sk-abcdefghijklmnopqrstuvwxyz123456" not in second["model_data"]
    assert "<REDACTED:CREDENTIAL_ASSIGNMENT>" in second["model_data"]
    assert [(item["start_line"], item["end_line"])
            for item in second_data["excerpts"]] == [(1, 2), (3, 4)]
    assert len(second["model_data"].encode()) <= builder.budget.max_packet_bytes
    authoritative = ledger.evidence_packet(outcome.packet_ids[1])
    assert authoritative["packet"]["model_data"] == second["model_data"]
    assert authoritative["packet_digest"] == digest_value(
        authoritative["packet"])
    assert authoritative["source_bytes"] > 0
    assert authoritative["estimated_input_tokens"] > 0


def test_model_cannot_expand_to_unissued_repository_context(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    bad = _answer(
        evidence[0], verdict="needs_evidence", hints=["../../whole-repo"],
        missing=["everything"])
    route, _adapter = _route("model-a", "small-a", [bad])
    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a").process(evidence[0])

    assert outcome.candidate_state == "MALFORMED_RESPONSE"
    assert ledger._one("SELECT status FROM model_calls")["status"] == "malformed"
    assert len(ledger.unresolved_obligations(analysis.analysis_id)) == 1


def test_duplicate_delivery_is_idempotent_after_terminal_commit(tmp_path):
    ledger, _analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    worker = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a",
        adjudicator=_adjudicator())
    first = worker.process(evidence[0])
    second = worker.process(evidence[0])

    assert first.status == "resolved"
    assert second.status == "already_terminal"
    assert adapter.calls == 0
    assert ledger.candidate(evidence[0].candidate_id)["attempt_count"] == 1
    transitions = [event for event in ledger.event_history(evidence[0].candidate_id)
                   if event["event_type"] == "transition"]
    assert len(transitions) == 1


def test_legacy_duplicate_is_requeued_for_independent_model_adjudication(
        tmp_path):
    ledger, _analysis, builder, archive, evidence = _world(tmp_path)
    candidate_id = evidence[0].candidate_id
    # Simulate a pre-hardening presentation alias.  New code cannot create
    # this state, but existing ledgers must fail open and remain resumable.
    _inject_legacy_duplicate(ledger, candidate_id)
    route, adapter = _route(
        "model-a", "small-a", [_answer(evidence[0])])

    outcome = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a",
        adjudicator=_adjudicator()).process(evidence[0])

    assert outcome.status == "resolved"
    assert outcome.candidate_state == CandidateState.RESOLVED_VULNERABLE.value
    assert adapter.calls == 0
    history = ledger.event_history(candidate_id)
    assert any(event["from_state"] == CandidateState.RESOLVED_DUPLICATE.value
               and event["to_state"] == CandidateState.PLANNED.value
               for event in history)


def test_post_response_crash_reuses_archived_receipt_without_hidden_model_session(
        tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [_answer(evidence[0])])

    def crash(phase, _context):
        if phase == "after_complete":
            raise WorkerCrash("worker died before candidate commit")

    interrupted = ModelWorker(
        ledger, builder, archive, [route], owner="worker-a",
        lease_seconds=1, fault_injector=crash)
    with pytest.raises(WorkerCrash):
        interrupted.process(evidence[0])
    assert adapter.calls == 1
    _expire_and_reclaim(ledger, analysis.analysis_id, evidence[0].candidate_id)

    replacement_route, replacement_adapter = _route(
        "model-a", "small-a", [])
    resumed = ModelWorker(
        ledger, builder, archive, [replacement_route],
        owner="worker-b").process(evidence[0])
    assert resumed.candidate_state == "NEEDS_ESCALATION"
    assert replacement_adapter.calls == 0
    assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 1


def test_post_adjudication_crash_replays_same_proof_without_provider_reexecution(
        tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path)
    route, adapter = _route("model-a", "small-a", [_answer(evidence[0])])
    observed_digests = []

    def crash(phase, context):
        if phase == "after_adjudication":
            observed_digests.append(context["adjudication_digest"])
            raise WorkerCrash("worker died after deterministic validation")

    with pytest.raises(WorkerCrash):
        ModelWorker(
            ledger, builder, archive, [route], owner="worker-a",
            lease_seconds=1, adjudicator=_adjudicator(),
            fault_injector=crash).process(evidence[0])
    assert adapter.calls == 0
    assert ledger.candidate(evidence[0].candidate_id)["state"] == "LEASED"
    _expire_and_reclaim(ledger, analysis.analysis_id, evidence[0].candidate_id)

    replacement_route, replacement_adapter = _route(
        "model-a", "small-a", [])
    resumed = ModelWorker(
        ledger, builder, archive, [replacement_route], owner="worker-b",
        adjudicator=_adjudicator()).process(evidence[0])

    assert resumed.candidate_state == "RESOLVED_VULNERABLE"
    assert replacement_adapter.calls == 0
    event = [item for item in ledger.event_history(evidence[0].candidate_id)
             if item["event_type"] == "transition"][-1]
    payload = json.loads(event["payload_json"])
    assert payload["adjudication_digest"] == observed_digests[0]
    assert digest_value(payload["adjudication_proof"]) == event["proof_digest"]
    assert payload["adjudication_proof"]["packet_id"] == resumed.packet_ids[-1]
    assert payload["adjudication_proof"]["candidate"]["artifact_id"] == \
        evidence[0].artifact_id
    assert ledger._one("SELECT COUNT(*) AS n FROM model_calls")["n"] == 0


def test_lease_recovery_experiment_has_zero_lost_candidates(tmp_path):
    ledger, analysis, builder, archive, evidence = _world(tmp_path, count=6)
    completed = []
    for index in range(2):
        route, _adapter = _route(
            "model-a", "small-a", [_answer(evidence[index])])
        result = ModelWorker(
            ledger, builder, archive, [route], owner="worker-%d" % index,
            adjudicator=_adjudicator()).process(evidence[index])
        completed.append(result.candidate_id)

    crash_route, _adapter = _route("model-a", "small-a", [])

    def crash_after_plan(phase, _context):
        if phase == "after_plan":
            raise WorkerCrash("deliberate interruption")

    with pytest.raises(WorkerCrash):
        ModelWorker(
            ledger, builder, archive, [crash_route], owner="crashed-worker",
            lease_seconds=1,
            fault_injector=crash_after_plan).process(evidence[2])

    outstanding_after_interruption = ledger.unresolved_obligations(
        analysis.analysis_id)
    assert len(outstanding_after_interruption) == 4
    assert {row["candidate_id"] for row in outstanding_after_interruption} == {
        item.candidate_id for item in evidence[2:]}
    _expire_and_reclaim(ledger, analysis.analysis_id, evidence[2].candidate_id)

    for index in range(2, len(evidence)):
        route, _adapter = _route(
            "model-b", "strong-b", [_answer(evidence[index])], escalated=True)
        result = ModelWorker(
            ledger, builder, archive, [route], owner="resume-%d" % index,
            adjudicator=_adjudicator()).process(evidence[index])
        completed.append(result.candidate_id)

    all_rows = ledger._db.execute(
        "SELECT candidate_id,state FROM candidates ORDER BY candidate_id").fetchall()
    assert len(all_rows) == 6
    assert len(set(completed)) == 6
    assert {row["state"] for row in all_rows} == {"RESOLVED_VULNERABLE"}
    assert ledger.unresolved_obligations(analysis.analysis_id) == []
    assert ledger._one(
        "SELECT COUNT(*) AS n FROM model_calls WHERE status='planned'")["n"] == 1


def test_artifact_change_refuses_late_evidence_expansion(tmp_path):
    _ledger, _analysis, builder, _archive, evidence = _world(tmp_path)
    packet = builder.build(evidence[0])
    (tmp_path / "repo" / "app.py").write_text("changed\n", encoding="utf-8")
    with pytest.raises(EvidenceError, match="artifact changed"):
        builder.expand(evidence[0], packet, ["caller:wrapper"])
