# PRISM

Security-native repository intelligence for systematic, evidence-driven vulnerability analysis.

PRISM compiles repository artifacts into a provenance-bound Security Intermediate Representation (SIR), derives durable security obligations from class-specific analysis contracts, uses models only for bounded candidate reasoning, and maintains completeness independently of model behavior.

> **LLMs reason. PRISM enumerates, schedules, remembers, measures, validates, and determines completion.**

## Why PRISM exists

Frontier models already know programming languages, frameworks, security concepts, exploit techniques, and common vulnerability patterns. What they do not inherently possess is durable knowledge of a particular repository.

A typical model-centric scan repeatedly asks a model to rediscover that knowledge:

```text
repository
    ↓
chunk, retrieve, and resend code
    ↓
model searches for vulnerabilities
    ↓
more agents and critics
    ↓
repeated context and uncertain stopping
```

That structure spends tokens on repeated architecture discovery, dilutes cross-file context, and makes search exhaustion depend on a fallible model response. A timeout, malformed answer, context limit, or confident “finished” can become an invisible false negative.

PRISM changes the unit of work. It builds a reusable security representation of the repository, derives explicit obligations, and gives models candidate-bound evidence packets instead of responsibility for searching the repository.

```text
Frontier-model security knowledge
              +
Persistent repository security knowledge
              +
Systematic vulnerability obligations
              +
Controlled runtime evidence
              =
PRISM
```

Repository-specific knowledge lives outside model weights. Calls, flows, guards, trust-relevant operations, configuration, dependencies, and unresolved facts can be reused across vulnerability classes and analysis attempts.

## End-to-end architecture

```mermaid
flowchart TD
    R[Repository artifacts] --> I[Inventory and extraction]
    I --> S[SecurityFacts SIR]
    S --> G[Security property graph and typed relations]
    G --> T[Canonical taxonomy and class registry]
    T --> U[Defended universe enumeration]
    U --> C[Raw candidate obligations]
    C --> L[(Coverage Ledger)]
    L --> D[Structural proof and deterministic validators]
    D -->|terminal proof| L
    D -->|unresolved| E[Bounded evidence packet]
    E --> M[Configured model route]
    M --> A[Deterministic validation and adjudication]
    A -->|resolved or resumable| L
    A -->|runtime needed| Q[Protocol 1.1 execution request]
    Q --> X[Crucible sandbox]
    X --> RE[Identity-bound runtime evidence]
    RE --> A
    A --> F[Security-memory facts]
    F --> N[Invalidate and supersede generation]
    N --> U
    L --> P[Fixed-point witness]
    P --> H[Presentation grouping]
    H --> O[Findings, evidence, and coverage certificate]
```

The compiler and ledger, rather than a model or worker queue, own the definition of outstanding work. The durable repository security memory is the canonical SIR plus typed relations, unresolved facts, ledger generations, and attributable security-memory facts.

## Security Intermediate Representation

The SIR is not an embedding index. [`prism/model.py`](prism/model.py) is the single schema for extracted security facts. Its entities include:

- locations, sources, sinks, flows, guards, and response contexts;
- symbols, call summaries, exception handlers, and shared-state uses;
- cryptographic uses and classified secret candidates;
- configuration facts, dependencies, and configured object lifecycles;
- response-header writes, framework evidence, and extraction provenance.

[`prism/relations.py`](prism/relations.py) defines reusable typed relations such as `calls`, `introduces`, `flows_to`, `transforms`, `sanitizes`, `guards`, `reads_state`, `writes_state`, `in_transaction`, `audits`, `conditioned_on`, and `adjudicates`. [`prism/graph.py`](prism/graph.py) derives a repository-wide security property graph over these facts.

Every important fact retains a path back to repository evidence. Lifecycle objects—universes, candidates, model attempts, runtime experiments, and certificates—reference SIR identities and evidence digests; they do not create a competing SIR schema.

The repository security model is therefore:

```text
ArtifactIdentity
    + tuple[SecurityFacts]
    + typed Relations
    + graph derivations
    + explicit unresolved facts
```

## One 86-class taxonomy, shared primitives

[`prism/taxonomy.py`](prism/taxonomy.py) is the authority for class identity, name, applicability carriers, detector binding, and severity. The current taxonomy has 86 contiguous class IDs. In the joined taxonomy/registry, 81 have the `vulnerability` role and five are explicitly typed as inventory, compliance, diagnostic, correctness, or flow observation.

[`prism/registry.py`](prism/registry.py) enriches every taxonomy entry with one canonical analysis contract:

```text
class
  → primitive(s)
  → applicability
  → analysis universe
  → candidate-generation rule
  → completeness kind
  → runtime strategy and support
```

Import-time checks reject taxonomy/registry drift. The generated [Vulnerability-Class Matrix](VULNERABILITY-CLASS-MATRIX.md) contains the complete 86-row mapping and its declared limitations.

PRISM does not implement those classes as 86 unrelated repository-sized prompts. Classes reuse primitive families including taint flow, dangerous-operation reachability, entrypoints and guards, authentication and authorization signals, network and filesystem semantics, query structure, cryptography, configuration, dependency reachability, state and concurrency, resource controls, agent/model boundaries, and runtime observations.

```text
86-class security taxonomy
          ↓
shared security primitives
          ↓
class-specific universes
          ↓
durable candidate obligations
```

## Defended analysis universes

For each class, PRISM asks a more precise question than “did the model find anything?”:

> What exactly must be accounted for before this class can be considered complete under its declared analysis model?

Representative contracts in the registry include:

| Class | Declared universe | Candidate unit | Completeness kind |
|---|---|---|---|
| SQL injection | source-to-SQL-sink paths in the SIR | source/path/sink/query shape | enumerable |
| Command injection | source-to-command-sink paths in the SIR | source/path/sink/argument position | enumerable |
| SSRF | source-to-outbound-request paths in the SIR | path and target-construction site | enumerable |
| Path traversal | source-to-filesystem path/write paths in the SIR | path and filesystem operation | enumerable |
| Insecure deserialization | source-to-deserializer paths in the SIR | path, serializer, and type constraint | enumerable |
| Missing authorization | entrypoints participating in mined authorization conventions | convention anomaly or repository baseline | bounded |
| Business field validation | HTTP-source flows matching a bounded sensitive-name abstraction | unguarded qualifying flow | heuristic |
| Model misinformation | declared tasks and a pinned evaluation suite | task/case/evaluator tuple | runtime-dependent |

`enumerable` means enumerable relative to the stated finite SIR universe. It does not prove that extraction discovered every relevant repository fact. `bounded`, `heuristic`, `runtime-dependent`, and `environment-dependent` classes retain those qualifications in certificates and must not be described as exhaustively covering all possible vulnerabilities.

## Durable obligations and model exhaustion

Models can stop, time out, exhaust context, return malformed data, become uncertain, hit budgets, or fail provider requests. None of those events means the security work is complete.

An illustrative run may look like this:

```text
184 candidate obligations
          ↓
persistent Coverage Ledger
          ↓
176 substantively resolved
8 still resumable
          ↓
resolution completeness remains false
```

> **No candidate silently disappears.**

The model never declares that the repository has been fully searched. Every obligation is persisted before a worker leases it. Lease expiry, retries, attempt histories, model receipts, token and cost attribution, runtime submissions, errors, and generation changes are durable ledger events.

## Coverage Ledger state machine

[`prism/ledger.py`](prism/ledger.py) is the only lifecycle and completion authority. Its canonical state vocabularies are:

```text
Universe
PLANNED · ENUMERATING · EXHAUSTED · BOUNDED_EXHAUSTED
HEURISTIC_STOPPED · FAILED · SUPERSEDED

Candidate generation
PLANNED · GENERATING · EXHAUSTED · BOUNDED_EXHAUSTED
HEURISTIC_STOPPED · FAILED

Candidate
PLANNED · LEASED · NEEDS_EVIDENCE · NEEDS_ESCALATION
NEEDS_RUNTIME · RUNTIME_PENDING · RUNTIME_INCONCLUSIVE
ERROR · TIMED_OUT · MALFORMED_RESPONSE · BUDGET_EXHAUSTED
ENVIRONMENT_REQUIRED · UNSUPPORTED · CANCELLED
RESOLVED_VULNERABLE · RESOLVED_DEFENDED
RESOLVED_NOT_APPLICABLE · RESOLVED_UNREACHABLE
RESOLVED_DUPLICATE

Fixed point
OPEN · CONVERGED · BOUND_EXHAUSTED · INVALIDATED
```

Only the four non-duplicate `RESOLVED_*` states are substantive resolution. New duplicate transitions are disabled: grouping is presentation-only. Historical `RESOLVED_DUPLICATE` aliases remain in denominators and are resumable rather than silently inheriting another candidate’s answer.

Model actors cannot make security-terminal transitions or assert universe exhaustion or fixed-point convergence. Those transitions require system-owned validation and attributable proof.

## Six independent completeness dimensions

Execution finishing is not the same as security analysis being complete. PRISM derives six separate dimensions:

| Dimension | Meaning |
|---|---|
| Repository completeness | Discovery has a valid, stable manifest and every declared file is `EXTRACTED`; any unreadable, unsupported, oversized, skipped, or failed row remains a visible gap and keeps this dimension false. |
| Universe/discovery completeness | The current class universe has the exhaustion witness appropriate to its declared completeness kind. |
| Candidate-generation completeness | Every current and historical/superseded member has all expected candidate rows or an explicit no-candidate proof. |
| Resolution completeness | Every raw candidate has a substantive, attributable terminal resolution. |
| Runtime completeness | Every runtime-required obligation has admissible, identity-bound experiment evidence; an unavailable or negative experiment is not automatically a safety proof. |
| Fixed-point completeness | The latest generation has a deterministic convergence witness and no later fact has invalidated it. |

A certificate can therefore distinguish “repository discovery failed” from “the universe was bounded,” “candidates remain unresolved,” or “runtime evidence is still required.” For heuristic business-logic classes, completion means the declared heuristic work was accounted for—not that all semantic vulnerabilities were exhaustively proven absent.

## Fixed-point analysis and finding-driven expansion

Security reasoning can discover facts that change what must be analyzed. PRISM records the fact, invalidates affected completion, and creates a superseding universe generation.

```mermaid
flowchart TD
    E[Enumerate] --> A[Analyze obligations]
    A --> K[Learn attributable security fact]
    K --> Q{Does the fact change the declared universe?}
    Q -->|yes| I[Invalidate current completeness]
    I --> R[Re-enumerate]
    R --> N[Persist new obligations]
    N --> A
    Q -->|no| W[Commit deterministic fixed-point witness]
```

Architecturally, a trusted projector that establishes previously unknown helper semantics can expand a universe, enumerate affected callers, and create additional obligations. A class converges only when new facts no longer create required work under its declared model. A round, depth, context, or budget limit produces `BOUND_EXHAUSTED`, never `CONVERGED`.

Learned facts are admitted narrowly. The shipped trusted projector recognizes one exact Python XML-wrapper shape; unsupported or ambiguous model proposals remain review obligations rather than becoming SIR truth. This preserves the expansion mechanism without allowing model prose to rewrite repository semantics.

## Deterministic first, models when needed

PRISM first applies structural proofs and deterministic validators. The production packet validator currently makes a narrow defended resolution for a fully reconstructed parameterized SQL-query path; other controls remain evidence unless an equally strong proof rule validates their context and preconditions.

```text
all obligations
      ↓
structural and deterministic analysis
      ↓
unresolved subset
      ↓
bounded model reasoning
      ↓
uncertain or runtime-relevant subset
      ↓
escalation, human review, or Crucible
```

This structure is designed to avoid repeatedly paying models to rediscover repository context. It does not assume a particular cost reduction or benchmark result.

## Bounded evidence packets and model independence

A model request is candidate-specific. Instead of “read this repository and find every SSRF,” a packet carries material such as:

```text
Candidate SSRF-00482

Source: request.body.callback_url
Path: Route → Controller → Service → HTTP wrapper
Known transformations: ...
Known controls: ...
Relevant bounded excerpts: ...

Question:
Can attacker-controlled data determine a security-sensitive network destination?
```

Packets and their digests are persisted before delivery. Responses must satisfy the requested schema and cite packet evidence. Provider failure or an invalid response leaves a visible, resumable obligation.

Provider adapters keep repository memory, primitive logic, and completion policy outside any one model:

```text
deterministic analysis
        ↓
configured model route
        ↓
stronger or independent route when policy requires it
        ↓
runtime proof when execution can resolve the question
```

The durable advantage belongs in PRISM’s representation, security primitives, completeness engine, and evidence machinery—not in whichever model is strongest at a particular moment.

## Crucible runtime validation

PRISM never executes an untrusted repository. It forms a candidate-bound experiment request; the separate Crucible system owns build and execution under Linux containment.

```text
PRISM candidate
      ↓
protocol 1.1 execution request
      ↓
Crucible target preparation
      ↓
baseline → subject probe → matched control
      ↓
observation and capture verification
      ↓
cleanup/reset attestation
      ↓
PRISM runtime admission
      ↓
ledger event and evidence archive
```

[`prism/protocol.py`](prism/protocol.py) is the sole wire contract. Requests bind the analysis, candidate, attempt, artifact, subject, harness, execution digest, assertion protocol, required capabilities, limits, network policy, and expected captures. PRISM rejects identity mismatch, malformed responses, missing captures, unsupported capabilities, ambiguous cache reuse, or incomplete cleanup.

The protocol deliberately has no `safe` outcome. `not_reproduced`, timeout, crash, refusal, executor loss, and inconclusive observations leave a safety question open. Runtime proof is useful when execution materially changes confidence about reachability, exploitability, sanitizer behavior, environment controls, or concurrency—but observation alone is not proof.

The live adapter’s automatically admissible security profile is intentionally narrow: a content-addressed class-2 Python command-injection shape with independently verified baseline, probe, matched control, identities, captures, and cleanup. Other runtime shapes remain unresolved unless they satisfy the same admission contract; generic successful execution is not treated as a security verdict.

Use `PRISM_CRUCIBLE_ENDPOINT` for a configured protocol endpoint. The local Lima bridge uses `PRISM_CRUCIBLE_VM` and `PRISM_CRUCIBLE_SRC`; Crucible itself is not bundled in this repository.

## Provenance and artifact identity

[`prism/identity.py`](prism/identity.py) content-addresses the exact in-scope manifest: relative path, bytes, executable mode, and symlink target. Checkout location and Git revision are provenance, not identity.

`AnalysisIdentity` additionally binds scope, configuration, analyzer and dependency versions, registry contents, model policy, and executor policy. A verdict-affecting change creates a different analysis identity instead of resuming incompatible obligations.

Runtime evidence adds subject, harness, assertion, plan, environment, network, schedule, executor, and adapter identity. Identity mismatch and time-of-check/time-of-use changes fail closed.

## Raw obligations versus presentation

Several vulnerable paths can share one presentation-level root cause. PRISM preserves every raw candidate for completeness accounting, then groups findings by deterministic fingerprints and alternate paths for readable output.

```text
raw candidate obligations  ── retained by the Coverage Ledger
              ↓
deterministic presentation grouping
              ↓
human-facing findings and alternate paths
```

Grouping, suppression, or deduplication never erases required work.

## Incremental security knowledge

Per-file extraction is content-hash cached, so identical file bytes can reuse their SIR facts as a performance optimization. Changed artifact bytes create a new `AnalysisIdentity`; ledger obligations and evidence from the old analysis cannot be treated as current.

```mermaid
flowchart LR
    C1[Artifact N analysis] --> B[Changed artifact bytes]
    B --> A[New artifact and analysis identity]
    A --> D[Discover and compile declared scope]
    D --> F[Reuse identical per-file facts]
    D --> X[Extract changed files]
    F --> R[Fresh analysis obligations]
    X --> R
```

General Git-diff-to-affected-subgraph scheduling is a design boundary rather than a blanket claim about the current cache. Central changes—authentication middleware, shared sanitizers and wrappers, dependencies, or global configuration—can invalidate a much larger region than a leaf edit.

## Architecture comparison

| Model- or agent-centric scanning | PRISM |
|---|---|
| Repeatedly sends repository context | Reuses a persistent security representation |
| Model searches for possible work | System-owned universes enumerate obligations |
| Model decides when to stop | Coverage Ledger exposes remaining work |
| Large or repeated context | Candidate-bound evidence packets |
| Generic critic loops | Primitive-specific resolution and selective escalation |
| Findings without durable coverage state | Raw obligations, provenance, and certificates |
| Static hypothesis only | Optional Crucible-backed runtime proof |
| Rescan-oriented | Content-addressed reuse and explicit invalidation |
| “No findings” as an answer | Six qualified completeness dimensions |

## Walkthrough: command injection

Consider a request path such as:

```text
POST /convert
    ↓
user-controlled filename
    ↓
ConversionService
    ↓
CommandBuilder
    ↓
process execution
```

PRISM:

1. extracts the input source, call structure, transformations, guards, and process-execution sink into the SIR;
2. enumerates the class-2 source-to-command-sink universe;
3. persists a durable candidate for the distinct source/path/sink/argument position;
4. attempts structural and deterministic resolution;
5. builds a bounded, content-addressed evidence packet if reasoning remains necessary;
6. records any model attempt and validates its citations without granting the model terminal authority;
7. creates an identity-bound runtime plan when execution can resolve the hypothesis;
8. admits only Crucible evidence that matches the request, assertion, controls, captures, and cleanup contract;
9. records admissible security-memory facts and keeps unsupported expansion proposals as visible review obligations; and
10. updates the six completeness dimensions and fixed-point state.

## Getting started

PRISM requires Python 3.10 or newer.

```bash
git clone https://github.com/forUAi/Prisam.git
cd Prisam

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Inspect a class and run a deterministic scan over the included synthetic polyrepo:

```bash
prism explain 2

prism scan fixtures/polyrepo \
  --llm null \
  --cache .prism-output/ir-cache.json \
  --ledger .prism-output/coverage.sqlite3 \
  -o .prism-output/report

prism cert verify .prism-output/report/prism-certificate.json
```

The report directory contains Markdown, SARIF, a coverage certificate, findings JSON, a CBOM, and a digest manifest. Add `--fail-on high` when a CI job should fail on blocking findings at or above a severity; investigative findings enter that failure gate only with `--fail-on-investigative`.

Run the public verification suite and canonical matrix check:

```bash
python -m pytest -q
python -m compileall -q prism tools tests
python tools/render_registry.py --check VULNERABILITY-CLASS-MATRIX.md
```

Runtime dispatch is opt-in. Check the executor boundary before requesting it:

```bash
prism executor
prism scan path/to/repository --run-runtime --resume-runtime-work
```

External corpora, provider credentials, and a Crucible VM are optional and their tests are gated when unavailable. Adversarial tests for the frozen internal sandbox are additionally disabled unless `PRISM_RUN_DESTRUCTIVE_SANDBOX_TESTS=1`; run them only on a disposable Linux host. The included test repositories are intentionally vulnerable and contain inert credential-like strings for detector regression; they are not deployment examples or live secrets.

## Repository map

```text
prism/model.py                     canonical Security IR
prism/identity.py                  artifact and analysis identity
prism/taxonomy.py                  class identity and detector binding
prism/registry.py                  per-class analysis contracts
prism/universe.py                  finite-SIR universe materialization
prism/compiler.py                  ledger-backed repository compiler
prism/ledger.py                    completeness state machine
prism/fixedpoint.py                fixed-point coordinator
prism/evidence.py                  bounded evidence packets and receipts
prism/workers.py                   deterministic and model worker
prism/deterministic_validators.py  production packet validator
prism/protocol.py                  PRISM–Crucible wire contract
prism/runtime_*.py                 runtime planning, admission, and resume
prism/crucible_transport.py        Crucible transport adapter
prism/report.py                    reports, certificates, and bundle
tests/                             regression and failure-injection suite
fixtures/polyrepo/                 planted multi-stack security fixture
demo_repo/                         additional synthetic application fixture
corpora/                           public corpus metadata and guard fixtures
tools/render_registry.py           registry-to-matrix renderer
ARCHITECTURE.md                    canonical engineering contracts
VULNERABILITY-CLASS-MATRIX.md      generated 86-class matrix
SECURITY/                          threat boundary and incident summary
```

## Measurement contract

PRISM’s evaluation artifacts and ledger projections distinguish discovery recall, candidate-generation recall, reasoning recall, end-to-end recall, precision and false positives, unresolved obligations, tokens by class/candidate/primitive, aggregate tokens per validated finding, configured-price cost per validated finding, deterministic-resolution rate, and frontier-model escalation rate.

Unknown or uninstrumented stages remain `null`; they are not converted to success. The current model path records deterministic gate estimates for successful-call token usage and configured-price cost projections, not provider billing counts or receipts. Delivery ambiguity is tracked separately and can make usage/cost completeness false.

## Documentation

- [Canonical architecture](ARCHITECTURE.md)
- [86-class vulnerability analysis matrix](VULNERABILITY-CLASS-MATRIX.md)
- [Threat model](SECURITY/THREAT-MODEL.md)
- [Curated holdout protocol](evidence/HOLDOUT-2-PROTOCOL.md)
