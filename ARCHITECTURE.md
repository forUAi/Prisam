# PRISM canonical security architecture

This document defines the engineering contracts shared by the repository compiler, Security IR, vulnerability registry, Completeness Engine, model workers, fixed-point coordinator, and Crucible adapter. Code owns behavior; this document names the interfaces and invariants that must remain single-source.

## Architectural thesis

PRISM compiles a repository into a persistent, security-native representation; derives system-owned vulnerability obligations; resolves what it can mechanically; delegates bounded evidence questions when reasoning is necessary; and uses identity-bound runtime experiments when execution materially changes confidence.

The governing split is:

```text
Models:       bounded reasoning over persisted evidence
PRISM:        inventory, enumeration, scheduling, durability, validation,
              attribution, measurement, invalidation, and completion
Crucible:     isolated preparation and execution of controlled experiments
```

No worker, model, report renderer, or executor can declare its own queue equivalent to complete analysis.

## Canonical flow

```text
Repository artifact
  → repository discovery and declared scope
  → content-addressed artifact identity
  → per-file SecurityFacts extraction
  → typed relations and security property graph
  → taxonomy applicability
  → class registry plan
  → universe members
  → candidate obligations
  → durable Coverage Ledger
  → deterministic resolution
  → immutable evidence packet
  → model attempt where configured
  → deterministic adjudication
  → runtime plan where required
  → Crucible protocol request and admitted evidence
  → security-memory fact
  → universe invalidation or convergence
  → presentation grouping
  → reports and coverage certificate
```

## The six single-source foundations

### 1. Taxonomy and per-class matrix

`prism/taxonomy.py::TAXONOMY` is the only authority for class ID, name, carrier predicates, tags, detector name, severity, and taxonomy notes. IDs are contiguous and import-time validation prevents duplicates.

`prism/registry.py::CLASS_SPECS` is a strict enrichment keyed by taxonomy ID. Each row has one contract:

```text
class → primitive(s) → applicability → analysis universe
      → candidate generation → completeness kind → runtime strategy/support
```

The registry does not duplicate class names or own detector registration. Import fails if its keys differ from the taxonomy. `registry_payload()` is a stable input to analysis identity. `tools/render_registry.py` materializes the canonical [86-row matrix](VULNERABILITY-CLASS-MATRIX.md), and `--check` detects drift.

The completeness kinds are deliberately narrow:

- `enumerable`: every member of a finite, stated SIR universe can be enumerated; this does not claim extraction found every repository fact.
- `bounded`: the configured abstraction, depth, schedule, or rule set can be exhausted; the claim is only relative to that bound.
- `heuristic`: no defensible exhaustive universe exists for the class model.
- `runtime-dependent`: a pinned task, scenario, or experiment universe is required.
- `environment-dependent`: deployed state outside repository source is necessary to decide the question.

Class limitations and generator/runtime support are registry and matrix data, and the registry digest is bound into analysis identity. Certificate dimension claims retain the class completeness kind and their derived gap reasons; an empty worker result cannot upgrade those claims.

### 2. Security IR and repository security model

`prism/model.py` is the only Security IR schema. Its root record is `SecurityFacts`, whose current reusable facts include:

- `Loc`, `Source`, `Sink`, `Flow`, and `Guard`;
- `CryptoUse` and `SecretCandidate`;
- `ExceptionHandler`, `StateUse`, and `Symbol` with interprocedural summaries;
- `ConfigFact`, `Dependency`, and `ObjectUse`;
- `ResponseHeaderWrite` and `FrameworkEvidence`;
- language, role, file digest, extractor provenance label, notes, and unresolved facts.

`prism/relations.py` adds typed relations with explicit dependency scope and evidence completeness. `prism/graph.py` is a derived repository view over SIR facts and relations. Ledger lifecycle records refer to SIR identities and evidence digests; they never become a second semantic schema.

The canonical repository security model is:

```text
ArtifactIdentity
  + tuple[SecurityFacts]
  + typed Relations
  + derived security graph
  + explicit unresolved facts
```

Per-file extraction cache entries are performance artifacts. They have no completion authority.

### 3. Completeness Engine and Coverage Ledger

`prism/ledger.py` is the only lifecycle state machine and durable completion authority. The live schema identifier is `prism-coverage-ledger/3`.

Core invariants:

1. Repository identity and the complete declared scope are persisted before completion can be derived.
2. Universes and their members are materialized before candidate-generation exhaustion is asserted.
3. Candidate work is persisted before it can be leased.
4. Candidates and their event histories are not deleted.
5. Expired leases, errors, timeouts, malformed responses, cancellation, provider ambiguity, and exhausted budgets remain visible and resumable.
6. Model and executor actors append attributable observations but cannot assert system-owned completion.
7. Deduplication and suppression affect presentation only.
8. A generation’s definition and member/candidate identities are not deleted or rewritten. Lifecycle state advances through durable transitions, and new knowledge creates a superseding generation.

Canonical state vocabularies:

```text
UniverseState
  PLANNED, ENUMERATING, EXHAUSTED, BOUNDED_EXHAUSTED,
  HEURISTIC_STOPPED, FAILED, SUPERSEDED

CandidateGenerationState
  PLANNED, GENERATING, EXHAUSTED, BOUNDED_EXHAUSTED,
  HEURISTIC_STOPPED, FAILED

CandidateState
  PLANNED, LEASED,
  NEEDS_EVIDENCE, NEEDS_ESCALATION, NEEDS_RUNTIME,
  RUNTIME_PENDING, RUNTIME_INCONCLUSIVE,
  ERROR, TIMED_OUT, MALFORMED_RESPONSE, BUDGET_EXHAUSTED,
  ENVIRONMENT_REQUIRED, UNSUPPORTED, CANCELLED,
  RESOLVED_VULNERABLE, RESOLVED_DEFENDED,
  RESOLVED_NOT_APPLICABLE, RESOLVED_UNREACHABLE,
  RESOLVED_DUPLICATE

FixedPointState
  OPEN, CONVERGED, BOUND_EXHAUSTED, INVALIDATED
```

Only `RESOLVED_VULNERABLE`, `RESOLVED_DEFENDED`, `RESOLVED_NOT_APPLICABLE`, and `RESOLVED_UNREACHABLE` are substantive resolution states. New duplicate resolution is disabled. Historical duplicate aliases remain unresolved work and can be replanned.

The exact v2-to-v3 migration is explicit in `prism/ledger_migration.py`. It creates and verifies a recovery backup before rebuilding changed tables and fails closed on unknown or partially modified schemas.

### 4. Provenance and artifact identity

`prism/identity.py` is the only production identity model.

`ArtifactIdentity` commits the sorted in-scope manifest of relative path, bytes, executable mode, and symlink target. Checkout path, Git revision, and worktree dirtiness are provenance fields excluded from content identity.

`AnalysisIdentity` commits:

- artifact identity;
- scope, include/exclude policy, and class filter;
- scanner configuration;
- analyzer module and dependency versions;
- enriched registry payload;
- model-routing and budget policy; and
- executor/runtime policy.

Changing any verdict-affecting input creates a different analysis identity. The ledger rebuilds public identities and manifest commitments before granting repository completeness. An identity mismatch, unreadable file, or artifact mutation fails closed.

### 5. Fixed-point and security-memory contract

`prism/fixedpoint.py` coordinates the ledger-owned state machine; it does not create a parallel queue or convergence definition.

A fixed-point round commits before/after roots for security memory, universe members, candidates, and unresolved obligations. New facts invalidate an open round transactionally and create reviewable work in a superseding generation. A deterministic actor may record `CONVERGED` only after the ledger recomputes all prerequisites for that current generation.

Bounds are evidence, not convergence. Depth, round, context, model, or runtime limits yield visible `BOUND_EXHAUSTED` or resumable candidates.

Learned SIR facts are admitted by explicit projectors. A model proposal by itself is not SIR truth. The current trusted projector is intentionally narrow and re-reads artifact-bound bytes, validates exact AST shape, cross-checks canonical `SecurityFacts`, and derives the new fact’s evidence digest. Unsupported proposals remain ordinary review obligations.

### 6. PRISM–Crucible runtime-validation contract

`prism/protocol.py` is the sole wire contract. Protocol version `1.1.0` defines `ExecutionRequest` and `ExecutionResponse`; `prism/executor.py`, `prism/runtime_worker.py`, `prism/runtime_orchestration.py`, and `prism/crucible_transport.py` consume that contract rather than defining another one.

PRISM never executes an untrusted repository. It sends Crucible an experiment description that binds:

- protocol and adapter expectations;
- analysis, artifact, finding, candidate, and attempt identities;
- exact subject, code-slice, and harness bytes;
- entrypoint, assertion protocol, build inputs, and expected captures;
- resource limits, network policy, required capabilities, and timeout;
- repair and exact-identity cache policy; and
- optional concurrency schedule.

Crucible owns target preparation, containment, build and execution phases, captures, reset, cleanup, and executor attestations. PRISM independently verifies correlation and returned bytes before admitting evidence.

The protocol outcome vocabulary intentionally contains no `safe` result. Only `proven_vulnerable` is a positive runtime assertion. `not_reproduced`, `inconclusive`, `unsupported`, `failed`, `executor_unavailable`, and containment failures do not close a safety obligation.

Runtime validation is a matched experiment set:

1. a baseline validates instrumentation;
2. a subject probe exercises the identity-bound candidate;
3. a matched control destroys or blocks the hazardous assertion;
4. observations and capture digests agree with the structured assertion; and
5. reset and cleanup states are admissible.

The automatically admissible live security profile is a bounded class-2 Python command-injection shape whose exact source, AST, plan, three arms, captures, and cleanup are independently validated by the adapter. Other successful generic harness runs are observations, not terminal evidence.

## Universe and candidate materialization

Enumerable classes use `prism-finite-sir-universe/2`. The witness commits the class plan, selected member set, unresolved IR set, evidence digests, candidate expectations, and exhaustion status.

Candidate-generation terminality uses `prism-candidate-generation-certificate/1`, derived from persisted universe members, candidate rows, generator results, and explicit no-candidate proofs. New non-idempotent work cannot be added after terminal generation.

Dynamic or unresolved members stay visible as candidate obligations. An unattributed IR uncertainty bounds discovery rather than being dropped because no detector emitted a finding.

## Deterministic and model workers

`prism/workers.py` leases one persisted candidate at a time. It persists the exact evidence packet before invoking a provider route and records provider submission, receipt, usage, price assumptions, response digest, parsing outcome, citation validation, and failure category.

`prism/deterministic_validators.py` supplies the production deterministic adjudicator. Its defended SQL resolution requires reconstruction of the exact universe member, candidate evidence digest, class selector, source/sink joins, complete non-assumed path metadata, and a structurally recognized `parameterized_query` sanitizer for the correct sink context. Missing, dynamic, assumed, conflicting, or unsupported evidence causes abstention.

Models may propose interpretations and memory facts. They cannot:

- create the exhaustive universe;
- declare candidate-generation exhaustion;
- directly make a terminal candidate transition;
- turn failure, uncertainty, or no response into safety; or
- assert fixed-point convergence.

## Six-dimensional completion

The ledger projects these dimensions independently for each analysis and class:

| Key | Complete only when |
|---|---|
| `repository` | the exact artifact scope is stable, its identity/witness is valid, and every declared file is `EXTRACTED`; gap-producing outcomes keep the dimension false |
| `universe` | the current system-owned generator has the witness required by the class completeness kind |
| `candidate` | every current and historical/superseded member has all expected candidate rows or an explicit no-candidate proof |
| `resolution` | every raw candidate is substantively resolved by attributable evidence |
| `runtime` | every runtime-required candidate has an admissible, identity-bound experiment set |
| `fixed_point` | the current generation has a deterministic convergence witness and no later invalidation |

No aggregate boolean may erase a false or qualified dimension. Heuristic, bounded, runtime-dependent, and environment-dependent classes retain their declared scope in every human-facing claim.

## Reporting and presentation

`prism/report.py` emits Markdown, SARIF, findings JSON, CBOM, a coverage certificate, and a bundle digest manifest. Presentation grouping uses deterministic finding fingerprints and alternate paths; raw candidates remain in the ledger and completeness denominators.

Coverage certificates bind identities, versions, class projections, gaps, and ledger commitments. A clean-looking finding list cannot substitute for a complete certificate.

## Incrementality and invalidation

The extraction cache may reuse `SecurityFacts` for identical file bytes as a performance optimization. Changed artifact bytes create a new analysis identity, which fences all ledger obligation and evidence reuse from the prior analysis.

Changed SIR facts can invalidate universe generations and fixed-point witnesses. Graph-local Git-diff scheduling is an architectural boundary, not an assumption baked into completion: until an impact relation is proven, invalidation remains conservative. Changes to shared authentication, authorization, sanitizers, wrappers, dependencies, and global configuration may affect broad portions of the security model.

## Metrics and evaluation

Evaluation observations are content-addressed and stage-attributed. The measurement surface distinguishes:

- repository processing and discovery recall;
- candidate-generation recall;
- evidence-retrieval, reasoning, and adjudication recall;
- runtime-generation and runtime-interpretation recall;
- end-to-end recall, precision, and false positives;
- unresolved obligations by class and state;
- token usage by class, candidate, and primitive, plus aggregate tokens per validated finding;
- configured-price cost per validated finding;
- deterministic-resolution rate; and
- frontier-model escalation rate.

An unobserved stage is `null`, never success. Successful model-call tokens are currently deterministic gate estimates, and configured-price costs are projections rather than provider counts or invoices. Provider delivery ambiguity is tracked separately; an attempt that may have consumed tokens without a durable result is usage-unknown and can make cost completeness false.

## Safety boundaries

- Repositories are hostile input, including filenames, documentation, configuration, and agent instructions.
- PRISM’s internal namespace sandbox is frozen, experimental, and disabled by default. Crucible owns production execution.
- External model use is optional; repository excerpts can leave the trust boundary only through configured model adapters.
- Runtime negatives are not safety proofs.
- Missing capabilities, unsupported file types, extraction failures, and identity mismatches must widen coverage gaps rather than shorten findings lists.
- Synthetic fixtures contain intentionally vulnerable code and inert credential-like values; they must never be deployed.

See the [threat model](SECURITY/THREAT-MODEL.md) and [vulnerability-class matrix](VULNERABILITY-CLASS-MATRIX.md) for the public security boundary and per-class contracts.
