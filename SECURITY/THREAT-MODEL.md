# PRISM threat model

PRISM analyzes repositories that are assumed hostile. Source, comments, documentation, agent instructions, configuration, dependency metadata, file contents, filenames, symlink targets, and directory names are untrusted input to the analyzer itself.

## Trust boundaries

| Boundary | Untrusted side | Trusted responsibility |
|---|---|---|
| Repository ingestion | repository paths and bytes | fail-closed identity, discovery, parsing, and SIR construction |
| Model egress | bounded source excerpts and facts; model responses | explicit provider policy, redaction, immutable packets, schema/citation validation |
| Runtime execution | subject code, generated harnesses, build inputs | Crucible containment and PRISM protocol admission |
| Ledger persistence | interrupted or concurrent workers | transactions, leases, idempotency, event history, immutable generations |
| Report consumption | finding text and rendered repository data | escaping, identity binding, explicit coverage gaps and completeness dimensions |
| Operator environment | credentials, filesystem, network, configured providers | least privilege, explicit configuration, no credential inheritance into subjects |

## Core invariants

1. PRISM does not execute an untrusted repository. Runtime execution belongs to Crucible.
2. A model cannot enumerate the authoritative universe, make a security-terminal ledger transition, or declare convergence.
3. Missing capability, parser failure, unreadable input, provider failure, timeout, malformed response, and executor loss are visible gaps—not clean results.
4. Artifact and analysis identities bind every completion claim to exact bytes, scope, analyzer, registry, and policy.
5. Runtime evidence is admitted only when subject, harness, execution, assertion, captures, controls, and cleanup match the request.
6. Runtime non-reproduction is not proof of safety.
7. Deduplication and suppression never delete raw obligations.
8. Credentials are configuration, never repository content. Model adapters receive only explicitly selected evidence packets.

## Principal threats

| Threat | Defensive boundary |
|---|---|
| Analyzer code execution from malicious repository bytes or paths | parsing-only compiler path, path normalization, frozen internal sandbox, Crucible-owned execution |
| Prompt injection in repository text | candidate-bound packets, egress redaction, response schemas, citation checks, no model-owned completion |
| Source or credential exfiltration | optional providers, explicit adapter configuration, packet minimization, environment scrubbing at runtime boundaries |
| False-safe degradation | mandatory capability preflight, explicit coverage gaps, six-dimensional completion, non-safety failure states |
| Stale or substituted evidence | content-addressed artifacts, analysis identities, execution digests, fail-closed admission |
| Candidate loss after interruption | persist-before-lease, immutable events, lease recovery, resumable error states |
| Misleading deduplication | raw obligation preservation and presentation-only grouping |
| Runtime containment failure | separate Crucible boundary and no fallback to the experimental PRISM sandbox |

## Internal sandbox boundary

`prism/sandbox.py` is a frozen, non-production developer utility. It is disabled unless both an environment switch and an explicit API acknowledgement are supplied, and no normal scan path calls it. It is not a fallback when Crucible is unavailable.

This boundary follows a historical containment failure in the experimental namespace sandbox. The curated public record is [INCIDENT-0001](INCIDENT-0001-host-etc-write.md). The response hardened the known command construction defects but deliberately did not promote that component to production status.

## Model boundary

Repository text can contain instructions intended to manipulate a model. PRISM therefore treats model output as an untrusted observation:

- packets are bounded and persisted before delivery;
- provider credentials and provider-shaped values are redacted from egress;
- responses must match a requested schema and cite packet evidence;
- malformed, unsupported, or uncertain answers remain resumable;
- deterministic validation owns terminal decisions; and
- provider/model changes alter analysis identity when they can affect verdicts.

An operator analyzing proprietary code must decide whether any external provider is an acceptable trust boundary. `--llm null` keeps model reasoning disabled.

## Runtime boundary

Crucible is a separate system. PRISM sends an identity-bound protocol request and admits only responses that satisfy `prism/protocol.py`. Required capabilities, network policy, limits, expected captures, and cleanup are part of the experiment identity.

The absence of Crucible produces `executor_unavailable`; timeout, crash, unsupported execution, malformed captures, or identity mismatch remain non-safety outcomes.

## Reporting security issues

Do not include live credentials, proprietary repositories, raw runtime archives, or exploit artifacts in a public issue. Provide the smallest reproducible synthetic case and enough version/identity information to bind the report to the affected code. Coordinate sensitive disclosure with the repository maintainers through GitHub’s private vulnerability-reporting channel when available.
