"""The 86-class taxonomy, encoded as data rather than prose.

Each class declares:
  carriers   -- what must exist in the repo for the class to be *possible*.
                Pass 0 evaluates these and produces N/A-with-evidence for free.
  tags       -- absence / always / runtime / chain / logic, from the source taxonomy.
  detector   -- name of the query in queries.py, or None if handled elsewhere.

`carriers` values are checked against the Pass 0 inventory:
  lang:<name>      a file of that language exists
  role:<name>      a file with that role exists
  glob:<pattern>   a path matching this glob exists
  fw:<name>        framework fingerprint present
  sink:<kind>      any file declares a sink of this kind
  dep:any          a dependency manifest exists
  git              .git directory present
  binary:mobile    an .apk/.ipa is in scope
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

SRC_LANGS = ["lang:python", "lang:java", "lang:go", "lang:javascript",
             "lang:typescript", "lang:kotlin", "lang:swift", "lang:ruby", "lang:php"]


@dataclass
class VulnClass:
    id: int
    name: str
    owasp: str
    carriers: List[str]
    tags: List[str]
    detector: Optional[str] = None
    severity: str = "medium"
    note: str = ""

    @property
    def always(self) -> bool:
        return "always" in self.tags

    @property
    def absence(self) -> bool:
        return "absence" in self.tags

    @property
    def runtime(self) -> bool:
        return "runtime" in self.tags

    @property
    def diagnostic(self) -> bool:
        """Does this class describe PRISM's own analysis rather than the code?

        Class 46 reported "671 of 909 symbols are not reachable from any
        entrypoint" as an application finding on a Spring Boot application,
        where most symbols are invoked by the framework. That is a measurement
        of PRISM's entrypoint model. Its own detail conceded it -- "Includes
        framework-invoked code; treat as a review queue, not a delete list" --
        and the numbers moved with scan scope (671/909, 992/1279, 1523/1868),
        which is not how a fact about an application behaves.

        PRISM already defines the right channel: `coverage_gap`, documented as
        "what was NOT analysed... never a safe conclusion". Emitting a
        diagnostic as a finding contradicts that contract, and the contradiction
        was visible inside the finding itself.

        The tag routes the class to the coverage channel instead of deleting it:
        the information is exactly as visible, and it stops inflating a
        vulnerability count.
        """
        return "diagnostic" in self.tags


def _c(*x): return list(x)


TAXONOMY: List[VulnClass] = [
    # ---------------------------------------------------------------- A05 injection
    VulnClass(1, "SQL Injection", "A05", _c("sink:sql"), [], "q_taint_sql", "critical"),
    VulnClass(2, "Command Injection", "A05", _c("sink:exec"), [], "q_taint_exec", "critical"),
    VulnClass(3, "LDAP/Expression Injection", "A05", _c("sink:ldap"), [], "q_taint_ldap", "high"),
    VulnClass(4, "SSTI", "A05", _c("sink:template"), [], "q_taint_ssti", "critical"),
    VulnClass(5, "XXE", "A05", _c("sink:xml_parse"), [], "q_xxe", "high"),
    VulnClass(6, "HTTP Header Injection", "A05", _c("sink:response_header"), [], "q_taint_header", "medium"),
    VulnClass(7, "Email Header Injection", "A05", _c("sink:mail_header"), [], "q_taint_mail", "medium"),
    VulnClass(8, "XSS", "A05", _c("sink:response_body", "sink:template", "role:template"), [], "q_taint_xss", "high"),
    VulnClass(9, "HTTP Parameter Pollution", "A05", _c("role:controller"), [], "q_hpp", "low"),

    # ---------------------------------------------------------------- A01 access control
    VulnClass(10, "Missing Authorization", "A01", _c("role:controller"), ["absence", "always"], "q_missing_authz", "critical"),
    VulnClass(11, "IDOR", "A01", _c("role:controller"), ["always"], "q_idor", "high"),
    VulnClass(12, "Privilege Escalation", "A01", _c("role:controller"), [], "q_privesc", "critical"),
    VulnClass(13, "SSRF", "A01", _c("sink:http_out"), [], "q_ssrf", "high"),
    VulnClass(14, "Business-Level Authorization", "A01", _c("role:controller"), ["logic"], "q_biz_authz", "high"),
    VulnClass(15, "Open Redirect", "A01", _c("sink:redirect"), [], "q_open_redirect", "medium"),
    VulnClass(16, "API Security / Mass Assignment", "A01", _c("role:controller", "role:model"), [], "q_mass_assignment", "high"),
    VulnClass(17, "Path Traversal", "A01", _c("sink:fs_path", "sink:file_write"), [], "q_path_traversal", "high"),
    VulnClass(18, "CSRF", "A01", _c("role:controller"), ["absence"], "q_csrf", "medium"),
    VulnClass(19, "GraphQL", "A01", _c("glob:**/*.graphql", "fw:graphql"), [], "q_graphql", "medium"),
    VulnClass(20, "Clickjacking", "A01", _c("role:controller", "role:config"), ["absence"], "q_clickjacking", "low"),

    # ---------------------------------------------------------------- A04 crypto
    VulnClass(21, "Cryptographic Failures", "A04", _c(*SRC_LANGS), [], "q_weak_crypto", "high"),
    VulnClass(22, "Secrets in Code", "A04", _c(*SRC_LANGS, "role:config", "role:ci"), ["always"], "q_secrets", "critical"),
    VulnClass(23, "File Upload", "A04", _c("role:controller"), [], "q_file_upload", "high"),
    VulnClass(24, "Git History Secrets", "A04", _c("git"), [], "q_git_secrets", "high"),
    VulnClass(25, "CBOM + PQC", "A04", _c(*SRC_LANGS), ["always"], "q_cbom", "info"),
    VulnClass(26, "HSM/KMS key handling", "A04", _c(*SRC_LANGS), [], "q_key_handling", "medium"),

    # ---------------------------------------------------------------- A07 authn
    VulnClass(27, "Authentication Bypass", "A07", _c("role:controller", "role:config"), ["absence"], "q_authn_bypass", "critical"),
    VulnClass(28, "Session Management", "A07", _c("role:controller", "role:config"), [], "q_session", "high"),
    VulnClass(29, "JWT", "A07", _c("fw:jwt"), [], "q_jwt", "high"),
    VulnClass(30, "OAuth/OIDC", "A07", _c("fw:oauth"), [], "q_oauth", "high"),
    VulnClass(31, "HTTP Request Smuggling", "A07", _c("role:config", "role:controller"), [], "q_smuggling", "medium"),
    VulnClass(32, "WebSocket Security", "A07", _c("fw:websocket"), ["absence"], "q_websocket", "medium"),

    # ---------------------------------------------------------------- A09 logging/privacy
    VulnClass(33, "Sensitive Data Exposure", "A09", _c("sink:response_body"), [], "q_sensitive_exposure", "high"),
    VulnClass(34, "Sensitive Data in Logs", "A09", _c("sink:log"), [], "q_sensitive_logs", "high"),
    VulnClass(35, "Insufficient Logging", "A09", _c("role:controller"), ["absence"], "q_insufficient_logging", "low"),
    VulnClass(36, "Log Injection", "A09", _c("sink:log"), [], "q_log_injection", "medium"),
    VulnClass(37, "Privacy/Data Protection", "A09", _c(*SRC_LANGS), [], "q_privacy", "medium"),

    # ---------------------------------------------------------------- A02 misconfig
    VulnClass(38, "Security Misconfiguration", "A02", _c("role:config", *SRC_LANGS), ["always"], "q_misconfig", "high"),
    VulnClass(39, "CORS Misconfiguration", "A02", _c("role:controller", "role:config"), [], "q_cors", "high"),
    VulnClass(40, "CSP Misconfiguration", "A02", _c("role:controller", "role:config"), ["absence"], "q_csp", "medium"),
    VulnClass(41, "Web Cache Poisoning", "A02", _c("role:config"), [], "q_cache_poisoning", "medium"),
    VulnClass(42, "Subdomain Takeover", "A02", _c("role:iac", "role:config"), [], "q_subdomain", "medium"),

    # ---------------------------------------------------------------- A03 supply chain
    VulnClass(43, "Vulnerable Dependencies", "A03", _c("dep:any"), ["always"], "q_sca", "high"),
    VulnClass(44, "CI/CD Pipeline Injection", "A03", _c("role:ci"), [], "q_cicd", "high"),
    VulnClass(45, "License Compliance", "A03", _c("dep:any"), [], "q_licence", "low"),
    VulnClass(46, "Analysis Coverage: Unreachable Symbols", "A03",
              _c("dep:any", *SRC_LANGS), ["always", "diagnostic"], "q_deadcode", "info",
              note="Scanner diagnostic. Reachability is a property of PRISM's "
                   "call graph and entrypoint model, not of the application, so "
                   "this reports through the coverage channel and never counts "
                   "as a vulnerability."),

    # ---------------------------------------------------------------- A06/A08/A10
    VulnClass(47, "Insecure Deserialization", "A08", _c("sink:deserialize"), [], "q_deserialization", "critical"),
    VulnClass(48, "Missing Rate Limiting", "A06", _c("role:controller"), ["absence"], "q_rate_limit", "medium"),
    VulnClass(49, "Business Field Validation", "A06", _c("role:controller"), ["always", "logic"], "q_field_validation", "high"),
    VulnClass(50, "Race/Idempotency", "A06", _c(*SRC_LANGS), ["always", "logic"], "q_race", "high"),
    VulnClass(51, "Concurrency on Shared State", "A06", _c("lang:java", "lang:go", "lang:kotlin"), [], "q_concurrency", "medium"),
    VulnClass(52, "Cross-Component Correctness", "A06", _c(*SRC_LANGS), [], "q_correctness", "medium"),
    VulnClass(53, "ReDoS", "A06", _c(*SRC_LANGS), [], "q_redos", "medium"),
    VulnClass(54, "Prototype Pollution", "A06", _c("lang:javascript", "lang:typescript"), [], "q_proto_pollution", "high"),
    VulnClass(55, "Audit Integrity", "A08", _c(*SRC_LANGS), ["always", "logic"], "q_audit_integrity", "high"),
    VulnClass(56, "Data Consistency", "A08", _c(*SRC_LANGS), ["always", "logic"], "q_data_consistency", "high"),
    VulnClass(57, "Mishandling Exceptional Conditions", "A10", _c(*SRC_LANGS), ["always"], "q_exceptions", "high"),
    VulnClass(58, "Chained Attack Surfaces", "chain", _c(*SRC_LANGS), ["chain"], "q_chains", "critical",
              note="No matchers; composed in aggregation over the property graph."),

    # ---------------------------------------------------------------- platform
    VulnClass(59, "Container/Dockerfile Security", "A02", _c("role:container"), ["absence"], "q_container", "high"),
    VulnClass(60, "IaC Security", "A02", _c("role:iac"), ["absence"], "q_iac", "high"),
    VulnClass(61, "Cloud Configuration", "A02", _c("role:iac", "role:config"), [], "q_cloud_config", "high"),
    VulnClass(62, "CSPM", "A02", _c("role:iac", "role:container"), ["absence"], "q_cspm", "high"),
    VulnClass(63, "Hydra Buildpack Security", "A02", _c("glob:**/hydra*.y*ml", "glob:**/.hydra/**"), [], "q_hydra", "medium",
              note="Org-specific; carriers (h)(i) of class 59."),

    VulnClass(64, "Mobile Application Security", "A02",
              _c("glob:**/AndroidManifest.xml", "glob:**/*.plist", "glob:**/*.entitlements",
                 "glob:**/Podfile", "lang:kotlin", "lang:swift"), [], "q_mobile", "high"),
    VulnClass(65, "Binary-Level Mobile", "A02", _c("binary:mobile"), [], "q_mobile_binary", "medium"),

    # ---------------------------------------------------------------- LLM top 10
    VulnClass(66, "LLM01 Prompt Injection", "LLM", _c("sink:prompt", "role:agent_def", "role:prompt"), [], "q_llm_prompt_injection", "high"),
    VulnClass(67, "LLM02 Sensitive Info Disclosure", "LLM", _c("sink:prompt"), [], "q_llm_sensitive", "high"),
    VulnClass(68, "LLM03 Supply Chain", "LLM", _c("fw:llm"), [], "q_llm_supply_chain", "medium"),
    VulnClass(69, "LLM04 Data & Model Poisoning", "LLM", _c("fw:llm"), [], "q_llm_poisoning", "medium"),
    VulnClass(70, "LLM05 Improper Output Handling", "LLM", _c("fw:llm"), [], "q_llm_output_handling", "critical"),
    VulnClass(71, "LLM06 Excessive Agency", "LLM", _c("role:agent_def", "sink:tool_invoke"), [], "q_llm_excessive_agency", "high"),
    VulnClass(72, "LLM07 System Prompt Leakage", "LLM", _c("sink:prompt", "role:prompt"), [], "q_llm_prompt_leak", "medium"),
    VulnClass(73, "LLM08 Vector & Embedding Weaknesses", "LLM", _c("fw:vectordb"), [], "q_llm_vector", "high"),
    VulnClass(74, "LLM09 Misinformation", "LLM", _c("fw:llm"), ["runtime"], None, "low"),
    VulnClass(75, "LLM10 Unbounded Consumption", "LLM", _c("fw:llm"), [], "q_llm_unbounded", "medium"),

    # ---------------------------------------------------------------- Agentic top 10
    VulnClass(76, "ASI01 Agent Goal Hijack", "ASI", _c("role:agent_def", "fw:agent"), [], "q_asi_goal_hijack", "high"),
    VulnClass(77, "ASI02 Tool Misuse", "ASI", _c("sink:tool_invoke", "role:agent_def"), [], "q_asi_tool_misuse", "high"),
    VulnClass(78, "ASI03 Identity & Privilege Abuse", "ASI", _c("fw:agent"), [], "q_asi_identity", "high"),
    VulnClass(79, "ASI04 Unexpected Code Execution", "ASI", _c("fw:agent", "sink:code_exec"), [], "q_asi_code_exec", "critical"),
    VulnClass(80, "ASI05 Insecure Inter-Agent Comms", "ASI", _c("fw:agent", "fw:mcp"), [], "q_asi_a2a", "medium"),
    VulnClass(81, "ASI06 Agentic Supply Chain", "ASI", _c("fw:mcp", "role:agent_def"), [], "q_asi_supply_chain", "high"),
    VulnClass(82, "ASI07 Memory & Context Poisoning", "ASI", _c("sink:memory_write", "fw:agent"), [], "q_asi_memory", "high"),
    VulnClass(83, "ASI08 Cascading Failures", "ASI", _c("fw:agent"), ["runtime"], None, "medium"),
    VulnClass(84, "ASI09 Human-Agent Trust Exploitation", "ASI", _c("fw:agent", "role:agent_def"), ["absence"], "q_asi_human_gate", "high"),
    VulnClass(85, "ASI10 Rogue Agents", "ASI", _c("fw:agent"), ["runtime"], None, "high"),

    # ------------------------------------------------- context-determined classes
    # A vulnerability class is a claim about a CONSEQUENCE, and the consequence
    # depends on the context the value lands in -- not on the sink family alone.
    # `http_param -> response_body` is XSS only where something parses the body
    # as markup. On an @RestController returning a Jackson-serialised object it
    # is not XSS, and 93 of 98 such findings on the diagnostic corpus already
    # carried the proof note saying so while still being titled "XSS".
    #
    # The flow is real and stays visible. Only the CLAIM changes, to one that is
    # true. This class deliberately carries no OWASP XSS mapping, because
    # asserting A05 here would re-make the error the class exists to fix.
    VulnClass(86, "Untrusted data in non-markup response", "A04",
              _c("sink:response_body"), [], None, "low",
              "Attacker-controlled data reaches a response body whose context "
              "is established to be non-markup (JSON, byte stream, header, "
              "redirect). Not XSS: no HTML parser is involved. Reported because "
              "the flow is real and can matter for injection into a client that "
              "later renders it, for data exposure, or for a context that "
              "changes later."),
]

BY_ID = {c.id: c for c in TAXONOMY}
assert len(TAXONOMY) == 86, f"taxonomy must contain 86 classes, found {len(TAXONOMY)}"

SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.75, "medium": 0.45, "low": 0.2, "info": 0.05}
