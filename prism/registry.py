"""Canonical analysis contract for every PRISM vulnerability class.

``taxonomy.py`` is the sole authority for class identity, name, carrier and
detector binding.  This module enriches those classes with the information the
completeness engine needs to plan work.  It deliberately does not contain a
second name list: every row is joined to ``taxonomy.TAXONOMY`` by id and import
fails if either side drifts.

The important distinction is between *enumerating a finite IR universe* and
claiming that the repository has no vulnerability.  ``ENUMERABLE`` below means
only that every member of the stated Security IR universe can be assigned a
durable obligation.  Repository extraction, candidate generation, resolution,
runtime validation and fixed-point convergence are independent completeness
dimensions recorded by :mod:`prism.ledger`.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
from typing import Dict, Iterable, Tuple

from .taxonomy import BY_ID, TAXONOMY


class CompletenessKind(str, Enum):
    """The strongest defensible claim about a class's analysis universe."""

    ENUMERABLE = "enumerable"
    BOUNDED = "bounded"
    HEURISTIC = "heuristic"
    RUNTIME_DEPENDENT = "runtime-dependent"
    ENVIRONMENT_DEPENDENT = "environment-dependent"


class GeneratorStatus(str, Enum):
    IMPLEMENTED = "implemented"
    PARTIAL = "partial"
    STUB = "stub"
    RUNTIME_ONLY = "runtime-only"
    RECLASSIFIED = "reclassified"


class RuntimeStrategy(str, Enum):
    NONE = "none"
    OPTIONAL_CRUCIBLE = "optional-crucible"
    REQUIRED_CRUCIBLE = "required-crucible"
    SCHEDULED_CRUCIBLE = "scheduled-crucible"
    EXTERNAL_ENVIRONMENT = "external-environment"
    EXTERNAL_EVALUATION = "external-evaluation"


class RuntimeSupport(str, Enum):
    NOT_REQUIRED = "not-required"
    BOUNDED_IMPLEMENTED = "bounded-implemented"
    ADAPTER_GAP = "adapter-gap"
    NOT_IMPLEMENTED = "not-implemented"
    EXTERNAL_REQUIRED = "external-required"


class ClassRole(str, Enum):
    VULNERABILITY = "vulnerability"
    INVENTORY = "inventory"
    COMPLIANCE = "compliance"
    DIAGNOSTIC = "diagnostic"
    CORRECTNESS = "correctness"
    FLOW_OBSERVATION = "flow-observation"


@dataclass(frozen=True)
class ClassAnalysisSpec:
    class_id: int
    primitives: Tuple[str, ...]
    analysis_universe: str
    candidate_generation: str
    completeness_kind: CompletenessKind
    runtime_strategy: RuntimeStrategy = RuntimeStrategy.NONE
    runtime_profile: str = ""
    runtime_support: RuntimeSupport = RuntimeSupport.NOT_REQUIRED
    generator_status: GeneratorStatus = GeneratorStatus.IMPLEMENTED
    limitation: str = ""
    class_role: ClassRole = ClassRole.VULNERABILITY
    applicability: str = ""

    @property
    def name(self) -> str:
        return BY_ID[self.class_id].name

    @property
    def detector(self) -> str:
        return BY_ID[self.class_id].detector or ""


def _t(*items: str) -> Tuple[str, ...]:
    return tuple(items)


# class id -> (primitives, universe, candidate generator, completeness kind,
#              runtime strategy, profile, support, generator status, limitation)
#
# These rows describe what the current repository actually implements.  An
# adapter gap is not a promise that runtime validation happened; it is a durable
# reason an obligation remains open.
_ROWS = {
    1: (_t("taint-flow", "query-structure"), "source-to-SQL-sink paths in the SIR", "one candidate per distinct source/path/sink/query shape", CompletenessKind.ENUMERABLE, RuntimeStrategy.OPTIONAL_CRUCIBLE, "sqlite-structural-injectability", RuntimeSupport.NOT_IMPLEMENTED),
    2: (_t("taint-flow", "process-execution"), "source-to-command-sink paths in the SIR", "one candidate per distinct source/path/sink/argument position", CompletenessKind.ENUMERABLE, RuntimeStrategy.OPTIONAL_CRUCIBLE, "candidate-command-injection", RuntimeSupport.BOUNDED_IMPLEMENTED, GeneratorStatus.IMPLEMENTED, "admissible runtime proof is implemented only for a self-contained Python module with exact `import subprocess` plus one one-parameter function returning `subprocess.run(\"echo \" + parameter, shell=True, capture_output=True, text=True).stdout`; every other command candidate retains an explicit absent-plan obligation"),
    3: (_t("taint-flow", "expression-context"), "source-to-LDAP/XPath/expression-sink paths in the SIR", "one candidate obligation per selected source/path/sink; sink kind and extracted controls are retained as evidence", CompletenessKind.ENUMERABLE, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "XPath is accepted by the detector but omitted from taxonomy carriers and is dispatched to the LDAP proof family; no separate LDAP/XPath sub-dialect or escaping-context universe is normalized"),
    4: (_t("taint-flow", "template-sink"), "exposed source-to-template sink paths in the SIR", "one candidate per distinct exposed path reaching a template sink", CompletenessKind.ENUMERABLE, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "engine and template sub-contexts are not enumerated"),
    5: (_t("object-lifecycle", "configuration", "taint-sink"), "XML parser objects and parse sinks in the SIR", "one candidate obligation per recognized XML parser object and standalone xml_parse sink; commit and hardening facts are retained for resolution", CompletenessKind.ENUMERABLE),
    6: (_t("taint-flow", "response-context"), "source-to-response-header paths in the SIR", "one candidate per path and header write", CompletenessKind.ENUMERABLE),
    7: (_t("taint-flow", "message-context"), "source-to-mail-header paths in the SIR", "one candidate per path and header write", CompletenessKind.ENUMERABLE),
    8: (_t("taint-flow", "response-context"), "exposed source-to-response_body paths in the SIR", "one candidate per exposed response_body path; non-markup context values reclassify to class 86 while missing context basis remains dynamic", CompletenessKind.ENUMERABLE, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "template carriers are declared but q_taint_xss currently queries only response_body sinks; Tier-A reclassification keys on response_context without requiring context_basis, so missing basis prevents a fully resolved context claim"),
    9: (_t("request-binding", "input-multiplicity"), "HTTP handlers and multivalue-parameter API source matches", "one candidate per matched multivalue parameter access", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "security relevance of duplicate-value semantics is not established"),
    10: (_t("entrypoint", "guard-convention", "repository-absence"), "entrypoints participating in mined authorization conventions", "peer-convention anomalies plus at most one repository-wide missing-authorization baseline candidate", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "does not emit one independently defended obligation per sensitive operation"),
    11: (_t("entrypoint", "identifier-shape", "ownership-guard"), "ID-shaped entrypoints in the SIR", "one candidate per ID-shaped entrypoint lacking ownership/tenant evidence; resource access only adjusts confidence", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "resource-access pairing is not required by the current detector"),
    12: (_t("taint-flow", "privilege-keyword", "authorization"), "exposed HTTP flows whose source/sink text contains role or permission terms", "one candidate per qualifying flow lacking validation and authorization guards", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "no normalized privilege state transition or controlling principal is constructed"),
    13: (_t("taint-flow", "network-target"), "source-to-outbound-request paths in the SIR", "one candidate per path and target-construction site", CompletenessKind.ENUMERABLE, RuntimeStrategy.OPTIONAL_CRUCIBLE, "candidate-loopback-ssrf", RuntimeSupport.NOT_IMPLEMENTED),
    14: (_t("entrypoint", "authorization", "ownership-guard"), "entrypoint symbols carrying an authz guard", "one heuristic candidate per such entrypoint lacking ownership and tenant_scope guards", CompletenessKind.HEURISTIC, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "business-policy-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "business effects, resources, state transitions, and policy invariants are not modeled"),
    15: (_t("taint-flow", "redirect-context"), "source-to-redirect paths in the SIR", "one candidate obligation per distinct source/path/redirect sink; allowlist evidence is retained for defended resolution", CompletenessKind.ENUMERABLE),
    16: (_t("request-binding", "call-pattern"), "extracted symbols whose calls or annotations match bind-all patterns", "one candidate per matching symbol lacking an input_validation guard", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "the current detector does not enumerate handler-to-privileged-field intersections"),
    17: (_t("taint-flow", "filesystem-boundary"), "source-to-filesystem path/write paths in the SIR", "one candidate per path and filesystem operation", CompletenessKind.ENUMERABLE, RuntimeStrategy.OPTIONAL_CRUCIBLE, "candidate-path-traversal", RuntimeSupport.ADAPTER_GAP),
    18: (_t("entrypoint", "state-change", "absence"), "mutating HTTP routes plus repository-wide CSRF/SameSite signals", "one repository-level candidate when mutating routes exist and no global CSRF/SameSite signal is present", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "JWT signals only lower confidence; the detector does not establish per-route non-cookie authentication"),
    19: (_t("framework-fingerprint", "configuration", "absence"), "GraphQL framework and repository configuration facts", "repository-level missing depth/complexity and enabled-introspection candidates", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "operations, fields, resolvers and resolver authorization are not enumerated"),
    20: (_t("response-header", "entrypoint", "absence"), "repositories with controller/template files or HTTP/GraphQL entrypoints, plus extracted frame-control header writes", "one candidate per ineffective X-Frame-Options write; otherwise at most one aggregate missing-global/default frame-control candidate", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "upstream-response-header-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "route response surfaces are not enumerated individually; route-only writes are aggregated and effective upstream headers require external observation"),
    21: (_t("crypto-use", "bounded-rule"), "CryptoUse facts matching weak algorithm, mode, key-size or RNG rules", "one candidate per matching weak-use rule", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "not every cryptographic operation or misuse is enumerated"),
    22: (_t("literal", "key-material", "configuration"), "secret-like literals and configuration values extracted into the SIR", "one candidate per secret-like value with a deterministic key-material classification", CompletenessKind.ENUMERABLE),
    23: (_t("symbol", "upload-api-pattern", "validation-guard"), "symbols containing recognized upload call shapes", "one candidate per matching symbol lacking configured validation guards", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "downstream storage and execution paths are not required by the detector"),
    24: (_t("vcs-history", "key-material"), "commits and reachable blobs in the declared Git history scope", "one candidate per secret-like value in each reachable historical blob", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.STUB, "q_git_secrets currently returns no candidates; history coverage must remain unsupported"),
    25: (_t("crypto-use", "aggregation"), "extracted CryptoUse facts grouped by algorithm, mode, key bits and PQC risk", "up to 60 aggregate inventory candidates, emitted only for broken or quantum-vulnerable groups", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "not a complete CBOM: keys, dependencies and non-risk groups are not fully emitted"),
    26: (_t("crypto-use", "literal-key-source"), "CryptoUse facts whose key_source is literal", "one candidate per literal-key CryptoUse fact", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "general key provenance, HSM state and hardware boundaries are not resolved"),
    27: (_t("configuration", "wildcard-rule", "fail-open-exception"), "security configuration facts and auth-shaped exception handlers", "wildcard configuration and fail-open auth exception candidates", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "authentication boundaries are not enumerated per entrypoint"),
    28: (_t("session-state", "cookie-configuration", "object-lifecycle"), "recognized Cookie/HttpCookie ObjectUse facts, session_write taint paths, and repository session/cookie configuration signals", "object candidates for committed cookies missing required methods, taint candidates for untrusted session_write paths, and aggregate config candidates for missing HttpOnly/Secure/SameSite or disabled rotation", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "config absence is repository-aggregate and session creation/regeneration/mutation lifecycles are not fully enumerated"),
    29: (_t("file-pattern", "call-pattern", "configuration"), "per-file sink, guard, import and call text related to JWT", "file-level candidates for recognized weak algorithm/key/claim patterns", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "normalized token operations and complete claim constraints are not enumerated"),
    30: (_t("repository-pattern", "redirect", "configuration"), "one repository-wide OAuth/OIDC configuration and sink text aggregate", "repository-level missing state/PKCE and weak-flow candidates", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "protocol transitions are not individually enumerated"),
    31: (_t("configuration", "protocol-version"), "repository proxy/framing configuration facts", "one candidate for the implemented HTTP/1.0 proxy downgrade pattern", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "deployed-proxy-chain-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "no adjacent-parser, CL/TE, or differential framing model exists"),
    32: (_t("file-pattern", "origin-guard", "authentication"), "files carrying a WebSocket fingerprint", "one candidate per WebSocket-shaped file only when neither origin nor authentication evidence is present", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "either control suppresses the current finding; message limits are not analyzed"),
    33: (_t("sink-expression", "sensitive-name-pattern", "response-context"), "response sink expressions in the SIR", "one candidate per response expression matching the bounded sensitive-name pattern", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "does not follow labelled sensitive values or taint paths"),
    34: (_t("sink-expression", "sensitive-name-pattern", "log-sink"), "log sink expressions in the SIR", "one candidate per log expression matching the bounded sensitive-name pattern", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "does not follow labelled sensitive values or taint paths"),
    35: (_t("entrypoint", "log-reachability", "absence"), "authn/authz-guarded entrypoints and their bounded local log reachability", "one heuristic candidate per such entrypoint with neither a reachable log flow nor a same-function log sink", CompletenessKind.HEURISTIC, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "centralized-logging-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "other security events and centralized/upstream logging are not enumerated"),
    36: (_t("taint-flow", "log-sink"), "source-to-log paths in the SIR", "one candidate obligation per selected source/path/log sink", CompletenessKind.ENUMERABLE, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "structured versus unstructured log context and log-specific neutralization are not normalized"),
    37: (_t("sink-expression", "sensitive-name-pattern", "keyword-absence"), "files with at least three sensitive-name matches in sink expressions", "one repository-level absence candidate when retention/consent/erasure keywords are absent", CompletenessKind.HEURISTIC, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "data-governance-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "personal-data flows, stores, transfers and deletion obligations are not enumerated"),
    38: (_t("configuration", "rule"), "security-relevant configuration facts and code constants in the SIR", "one candidate per matched insecure configuration rule", CompletenessKind.BOUNDED),
    39: (_t("response-header", "origin-policy"), "configuration values and response_header sink expressions containing CORS-shaped text", "one candidate per matched wildcard, reflected, or null-origin text item; credential text affects severity", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "effective-cors-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "response scopes, actual cross-origin capability, and effective deployed origin policy are not modeled"),
    40: (_t("response-header", "entrypoint", "absence"), "repositories with controller/template files or HTTP/GraphQL entrypoints, plus extracted CSP writes and helmet-shaped sinks", "one candidate for the first matched weak CSP write; otherwise at most one aggregate route-only or missing-default CSP candidate", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "effective-csp-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "markup response contexts and route scopes are not enumerated individually; effective upstream CSP requires external observation"),
    41: (_t("configuration", "request-header-pattern"), "cache configuration facts in the SIR", "candidates for the bounded request-header strings recognized by q_cache_poisoning", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "deployed-cache-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "cacheable responses, attacker influence and actual cache-key composition are not modeled"),
    42: (_t("configuration", "cname-pattern", "external-resolution"), "cloud CNAME-like aliases in repository IaC/config", "one possible-takeover candidate per recognized alias pending authoritative external resolution", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "dns-control-plane-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "static evidence does not establish that a binding is dangling"),
    43: (_t("dependency", "advisory"), "declared dependencies in the SIR and the selected advisory feed", "one candidate per dependency/advisory match", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "the PRISM_ADVISORIES or demo feed content is not yet pinned into analysis identity"),
    44: (_t("ci-step", "taint-flow", "process-execution"), "CI workflows, triggers, interpolations and shell steps in the SIR", "one candidate per untrusted trigger value reaching a privileged CI sink", CompletenessKind.BOUNDED),
    45: (_t("configuration", "license-string-rule"), "configuration facts whose keys contain licence terms", "one candidate per value matching the hard-coded LICENCE_RISK table", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "no pinned policy snapshot or per-dependency missing-metadata analysis exists"),
    46: (_t("symbol", "call-graph", "dependency"), "symbols plus direct dependency/import evidence in the SIR", "aggregate unreachable-symbol finding above the threshold plus aggregate unused-dependency findings", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "the current detector does not emit one obligation per symbol"),
    47: (_t("taint-flow", "deserialization"), "source-to-deserializer paths in the SIR", "one candidate per path, serializer and type constraint", CompletenessKind.ENUMERABLE, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "serializer/type constraints and the runtime gadget space are not represented in the finite SIR; Tier-A therefore remains explicitly unsupported"),
    48: (_t("entrypoint", "sensitive-name-pattern", "rate-limit-guard-absence"), "name-heuristic sensitive entrypoints in the SIR", "one candidate per matching entrypoint lacking a local rate-limit guard", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "gateway-rate-limit-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "abuse keys and effective upstream rate limits are not modeled"),
    49: (_t("taint-flow", "sensitive-name-pattern", "validation-guard"), "SIR flows from HTTP sources whose source expression matches the bounded money/quantity-name pattern", "one heuristic candidate per such flow lacking an input_validation guard on its path", CompletenessKind.HEURISTIC, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "no domain-field write, value constraint, or business invariant is normalized; selection is source-name heuristic and sink-independent"),
    50: (_t("entrypoint", "write-flow-count", "idempotency-guard"), "entrypoints with at least two extracted write flows", "one candidate per qualifying entrypoint lacking an idempotency guard", CompletenessKind.HEURISTIC, RuntimeStrategy.SCHEDULED_CRUCIBLE, "candidate-idempotency-schedule", RuntimeSupport.ADAPTER_GAP, GeneratorStatus.PARTIAL, "state-transition relations and runtime schedules are not constructed"),
    51: (_t("static-mutable-state", "synchronization-flag"), "StateUse facts classified static_mutable", "one candidate per unsynchronized static_mutable fact", CompletenessKind.BOUNDED, RuntimeStrategy.SCHEDULED_CRUCIBLE, "candidate-shared-state-schedule", RuntimeSupport.ADAPTER_GAP, GeneratorStatus.PARTIAL, "no access-pair, happens-before, trace, or schedule construction is implemented"),
    52: (_t("guard-expression", "sink-expression", "bounded-rule"), "guard and sink expressions covered by two correctness rules", "candidates for secret-like equality with == and Optional.get() sink text", CompletenessKind.HEURISTIC, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "no cross-component contract or assumption model is implemented"),
    53: (_t("regex", "input-bound"), "regex evaluations reachable from external inputs in the SIR", "one candidate per regex/input pair and complexity shape", CompletenessKind.BOUNDED, RuntimeStrategy.OPTIONAL_CRUCIBLE, "candidate-regex-complexity", RuntimeSupport.NOT_IMPLEMENTED, GeneratorStatus.PARTIAL, "the current regex call-pattern loop is incomplete and falls back to literal inspection"),
    54: (_t("file-pattern", "sink-expression", "import-pattern"), "JavaScript/TypeScript sink and import text", "file-level prototype/deep-merge pattern candidates without a validation guard", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "no taint-flow or prototype-reachable object-write path is constructed"),
    55: (_t("security-event", "audit-relation", "state-transition"), "entrypoints with bounded-reachable SQL/NoSQL writes and associated sink-expression text", "heuristic candidates for money-shaped mutations lacking audit keywords and for UPDATE/DELETE text targeting audit-shaped storage", CompletenessKind.HEURISTIC, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "security events, audit relations, authentication, and append-only storage are not normalized"),
    56: (_t("business-invariant", "transaction", "state-transition"), "entrypoints with bounded-reachable symbol/sink text and SQL/NoSQL write flows", "heuristic debit/credit-imbalance and multiwrite-without-transaction regex candidates", CompletenessKind.HEURISTIC, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "related writes, state transitions, path invariants, and compensation are not explicitly modeled"),
    57: (_t("exception-handler", "fail-open"), "extracted ExceptionHandler facts in the SIR", "one durable obligation per extracted exception handler; the current detector emits only fail_open and empty-body cases", CompletenessKind.ENUMERABLE, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "general swallowed exceptions, error-return propagation, and security-relevant unhandled paths are not enumerated"),
    58: (_t("attack-graph", "two-stage-composition"), "two-stage pairs returned by SPG.chains()", "one candidate per returned local two-stage pair", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "non-dominated path bounds, durable frontier and convergence witness are not implemented"),
    59: (_t("container-resource", "configuration", "absence"), "Dockerfile/Containerfile ConfigFacts and Kubernetes-shaped YAML configuration", "one candidate per matched Docker rule, file-level missing USER/HEALTHCHECK, or workload-file missing hardening key", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "container stages and Kubernetes workload resources are not normalized; several absence checks use file-wide key presence"),
    60: (_t("configuration", "bounded-rule"), "ConfigFact rows from role:iac files evaluated by the hard-coded IaC rule table", "one candidate per configuration value matching the first applicable insecure key/value rule", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "resources and properties are not normalized, and missing required controls are not enumerated"),
    61: (_t("configuration", "plaintext-credential-pattern"), "IaC/config/container environment values in the SIR", "one candidate per value matching the bounded plaintext credential syntax", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "cloud-control-plane-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "general cloud resources, identities and effective properties are not enumerated"),
    62: (_t("kubernetes-configuration", "absence", "rbac-pattern"), "repository Kubernetes configuration facts", "global missing-NetworkPolicy and wildcard-RBAC candidates", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "deployed-posture-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "no deployed inventory, drift comparison, or general exposure model is consumed"),
    63: (_t("buildpack-file", "configuration-key-pattern"), "Hydra-shaped files in repository scope", "candidates for four recognized generic key substrings", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "q_hydra documents itself as a stub and does not model a complete Hydra resource schema"),
    64: (_t("mobile-manifest", "source-pattern", "bounded-rule"), "recognized mobile manifest and source text", "candidates from the bounded manifest/source regex suite", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "general mobile taint flows and platform API uses are not enumerated"),
    65: (_t("mobile-binary", "binary-metadata"), "APK/IPA artifacts explicitly included in repository scope", "one candidate per binary metadata, signature, entitlement and embedded-secret rule", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.STUB, "q_mobile_binary currently returns no candidates; binary coverage must remain unsupported"),
    66: (_t("taint-flow", "prompt-boundary"), "external-data-to-model-input paths in the SIR", "one candidate per path and instruction/data boundary", CompletenessKind.BOUNDED),
    67: (_t("prompt-sink-expression", "sensitive-name-pattern", "redaction-pattern"), "prompt sink expressions in the SIR", "one candidate per sensitive-keyword prompt expression lacking redaction terms", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "model outputs, external consumers and labelled model paths are not analyzed"),
    68: (_t("model-reference", "configuration", "import-pattern"), "model reference, configuration and import text", "unpinned model/revision and trust_remote_code=True candidates", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "datasets, plugins, agent dependencies and tool registries are not enumerated"),
    69: (_t("taint-flow", "memory-write", "schema-validation"), "http_body/http_param/file_read/retrieved_doc flows to memory_write", "one candidate per qualifying flow lacking schema validation or neutralization", CompletenessKind.HEURISTIC, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "dataset-and-index-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "training, fine-tuning, feedback and general model poisoning universes are not enumerated"),
    70: (_t("model-flow", "taint-flow", "dangerous-sink"), "llm_output/tool_result/retrieved_doc/agent_memory/unknown paths to exec, sql, eval, code_exec, response_body, or file_write sinks", "one obligation per selected SIR path and sink kind; extracted controls are retained for resolution", CompletenessKind.ENUMERABLE, RuntimeStrategy.OPTIONAL_CRUCIBLE, "candidate-llm-output-sink", RuntimeSupport.NOT_IMPLEMENTED, GeneratorStatus.PARTIAL, "tool_invoke and other output consumers are outside the current sink set; unknown-source members remain unresolved and are not emitted by the legacy detector"),
    71: (_t("file-pattern", "dangerous-tool-pattern", "permission-pattern"), "LLM/agent-shaped files containing tool and permission text", "file-level dangerous-tool and wildcard-permission candidates", CompletenessKind.HEURISTIC, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "capabilities and invocations are not normalized per call"),
    72: (_t("prompt-asset", "secret-pattern", "authorization-language"), "prompt and agent-definition file content", "file-level candidates for secret or authorization language embedded in prompt assets", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "no model-output or exposure path is established"),
    73: (_t("file-pattern", "retrieval-call", "filter-keyword-absence"), "files containing retrieval-call text", "one file-level candidate when filter/namespace/tenant keywords are absent", CompletenessKind.HEURISTIC, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "ingestion, embedding stores, namespace semantics and cross-trust paths are not enumerated"),
    74: (_t("model-output", "factual-evaluation", "runtime-observation"), "declared model tasks and a pinned evaluation suite", "one runtime obligation per task/case/evaluator tuple", CompletenessKind.RUNTIME_DEPENDENT, RuntimeStrategy.EXTERNAL_EVALUATION, "pinned-factuality-evaluation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.RUNTIME_ONLY, "PRISM has no deterministic detector; completeness is only relative to a pinned evaluation suite"),
    75: (_t("prompt-sink-expression", "resource-bound", "rate-limit"), "files in an established LLM/agent/MCP repository containing one or more prompt sinks", "at most one file-level candidate listing missing token-cap, timeout, and rate-limit signals", CompletenessKind.BOUNDED, RuntimeStrategy.OPTIONAL_CRUCIBLE, "candidate-resource-bound", RuntimeSupport.NOT_IMPLEMENTED, GeneratorStatus.PARTIAL, "model calls and loops are not individually enumerated; recursion and spend bounds are not checked and controls are file-scoped text signals"),
    76: (_t("taint-flow", "prompt-boundary", "schema-validation"), "retrieved_doc/tool_result/agent_memory/llm_output/file_read flows to prompt", "one candidate per qualifying flow lacking schema validation", CompletenessKind.HEURISTIC, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "no explicit goal or goal-state transition primitive is modeled"),
    77: (_t("tool-invocation", "taint-flow", "validation-guard"), "SIR taint paths reaching tool_invoke sinks", "one candidate per such path lacking an allowlist or schema_validate guard", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "tool capabilities, per-tool authorization, and human-approval boundaries are not normalized or evaluated"),
    78: (_t("file-pattern", "credential-keyword", "delegation-keyword-absence"), "agent-shaped files containing credential terms", "one file-level candidate when delegation/per-user terms are absent", CompletenessKind.HEURISTIC, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "deployed-agent-identity-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "principals, delegated credentials and privileged operations are not enumerated"),
    79: (_t("model-flow", "taint-flow", "code-execution"), "model/tool-result-to-code-execution paths in the SIR", "one candidate per path and execution boundary", CompletenessKind.ENUMERABLE, RuntimeStrategy.OPTIONAL_CRUCIBLE, "candidate-agent-code-execution", RuntimeSupport.NOT_IMPLEMENTED),
    80: (_t("file-pattern", "message-pattern", "integrity-keyword-absence"), "files in established agent/MCP repositories whose sink/import text matches the bounded agent/MCP send/publish/dispatch/forward/handoff pattern", "one file-level candidate when signature/HMAC/mTLS/JWT/verification keywords are absent", CompletenessKind.HEURISTIC, RuntimeStrategy.EXTERNAL_ENVIRONMENT, "deployed-agent-channel-observation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.PARTIAL, "channels, peers, authentication state, integrity constraints, and deployed topology are not normalized"),
    81: (_t("agent-definition", "external-url-pattern", "runtime-install-pattern"), "agent definitions containing MCP/tool/plugin URLs or runtime package installs", "one file-level candidate per recognized external URL or runtime-install pattern", CompletenessKind.ENVIRONMENT_DEPENDENT, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "general dependencies, provenance and over-privilege are not determined"),
    82: (_t("taint-flow", "memory-write", "schema-validation"), "exposed source-to-memory_write paths in the SIR", "one candidate per path lacking schema validation", CompletenessKind.BOUNDED, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "provenance, namespace and expiry constraints are not evaluated"),
    83: (_t("agent-dependency-graph", "failure-injection", "runtime-observation"), "a pinned deployed-agent topology and failure scenario suite", "one runtime obligation per component/failure/scenario tuple", CompletenessKind.RUNTIME_DEPENDENT, RuntimeStrategy.EXTERNAL_EVALUATION, "agent-cascade-fault-injection", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.RUNTIME_ONLY, "PRISM has no deterministic detector; a declared topology and scenario suite are required"),
    84: (_t("high-impact-sink", "human-approval-count", "auto-approve-configuration"), "repository high-impact sinks, approval guards and agent configuration", "one repository-level no-approval candidate plus explicit auto-approval configuration candidates", CompletenessKind.HEURISTIC, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.PARTIAL, "one approval anywhere suppresses the global absence finding; per-action approval is not enumerated"),
    85: (_t("agent-identity", "behavioral-evaluation", "runtime-observation"), "a pinned deployed-agent roster, policy and behavioral scenario suite", "one runtime obligation per principal/policy/scenario tuple", CompletenessKind.RUNTIME_DEPENDENT, RuntimeStrategy.EXTERNAL_EVALUATION, "rogue-agent-behavior-evaluation", RuntimeSupport.EXTERNAL_REQUIRED, GeneratorStatus.RUNTIME_ONLY, "PRISM has no deterministic detector; source alone cannot exhaust rogue behavior"),
    86: (_t("taint-flow", "response-context", "classification"), "class-8 source-to-response_body SIR paths whose response_context value is json, header, redirect, or file", "one reclassified obligation per such preserved path; a missing context_basis remains a visible dynamic obligation", CompletenessKind.ENUMERABLE, RuntimeStrategy.NONE, "", RuntimeSupport.NOT_REQUIRED, GeneratorStatus.RECLASSIFIED, "Tier-A reclassification currently keys on response_context without requiring context_basis, so missing basis prevents a fully resolved context claim"),
}


_ROLE_OVERRIDES = {
    25: ClassRole.INVENTORY,
    45: ClassRole.COMPLIANCE,
    46: ClassRole.DIAGNOSTIC,
    52: ClassRole.CORRECTNESS,
    86: ClassRole.FLOW_OBSERVATION,
}

# Applicability is a boolean expression, not the current Pass-7 "any carrier"
# shortcut.  Most rows retain ANY(taxonomy carriers); exceptions are explicit.
_APPLICABILITY_OVERRIDES = {
    3: "sink:ldap OR sink:xpath",
    8: "sink:response_body",
    86: "class-8 path AND non-markup response_context value",
}


def _build() -> Dict[int, ClassAnalysisSpec]:
    expected = {c.id for c in TAXONOMY}
    actual = set(_ROWS)
    if actual != expected:
        raise AssertionError(
            "analysis registry must cover taxonomy exactly; "
            "missing=%r extra=%r" % (sorted(expected - actual),
                                      sorted(actual - expected)))
    out: Dict[int, ClassAnalysisSpec] = {}
    for class_id in sorted(_ROWS):
        row = _ROWS[class_id]
        spec = ClassAnalysisSpec(class_id, *row)
        applicability = _APPLICABILITY_OVERRIDES.get(
            class_id, "ANY(%s)" % ", ".join(BY_ID[class_id].carriers))
        out[class_id] = replace(
            spec,
            class_role=_ROLE_OVERRIDES.get(
                class_id, ClassRole.VULNERABILITY),
            applicability=applicability)
    return out


CLASS_SPECS: Dict[int, ClassAnalysisSpec] = _build()


def all_specs() -> Iterable[ClassAnalysisSpec]:
    return (CLASS_SPECS[c.id] for c in TAXONOMY)


def registry_payload() -> Tuple[dict, ...]:
    """Stable, serialisable input for analysis identity and certificates."""
    return tuple({
        "class_id": s.class_id,
        "class_role": s.class_role.value,
        "applicability": s.applicability,
        "primitives": s.primitives,
        "analysis_universe": s.analysis_universe,
        "candidate_generation": s.candidate_generation,
        "completeness_kind": s.completeness_kind.value,
        "runtime_strategy": s.runtime_strategy.value,
        "runtime_profile": s.runtime_profile,
        "runtime_support": s.runtime_support.value,
        "generator_status": s.generator_status.value,
        "limitation": s.limitation,
    } for s in all_specs())
