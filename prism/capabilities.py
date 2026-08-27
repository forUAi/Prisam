"""What a repository actually uses, and what merely looks like it.

Three findings on OWASP VulnerableApp -- a Java Spring application with no AI
anywhere -- read:

    No human-in-the-loop gate anywhere, with 33 high-impact agent actions
    Agent exposes high-impact tools without an approval gate: delete
    Agent operates with a single static credential

and three more were justified as "expected for agent/django/jwt". The provenance
recorded at tagging time says where each tag came from:

    agent   <- 'Tool('  at benchmark/model/BenchmarkResult.java:62   public String getTool()
    django  <- 'path('  at sessionManagement/SessionManagementService.java:263
                                        ResponseCookie.from(...).path(COOKIE_PATH)

The string "django" does not occur anywhere in that repository. Not once.

The mechanism is a design defect, not two unlucky regexes. `rules.ENTRYPOINTS`
is a 3-tuple `(pattern, entry_kind, framework)`, and `extract` wrote the third
element straight into `facts.frameworks`. So a rule whose job is "is this
function a request handler?" also got to answer "what framework is this project
built on?" -- two different questions with different evidence requirements. A
code shape is decent evidence for the first and almost none for the second.

Tightening `Tool\\(` and `path\\(` would fix these two and leave the mechanism in
place, so the next `.get(`-shaped pattern reintroduces it. Instead:

  * A framework is ESTABLISHED only by a declaration -- an import fingerprint, a
    dependency coordinate, or a manifest file. Those are things a project says
    about itself.
  * A code shape can CORROBORATE an established framework, never establish one.
  * A framework whose language is absent from the repository is rejected outright.
    `django` in a tree with zero Python files is not a weak signal; it is a
    contradiction.
  * Rejections are recorded with their reason rather than dropped, so "why is
    this not detected?" is answerable.

Capability gating for agent/LLM detectors is stricter again, because those
classes are the ones that fire hardest on false evidence: they require an
agent-or-LLM SDK declaration or an agent manifest. No amount of method-name
coincidence can produce one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

#: Mechanisms that count as a project DECLARING something about itself: an
#: import statement, a dependency coordinate in a manifest, an agent manifest
#: file. These are things the project says, not things its bytes contain.
DECLARATIVE = frozenset({"import", "dependency", "manifest"})
#: Mechanisms that are inferred rather than declared. `text` is a match anywhere
#: in a file body, which on webgoat produced `llm` from the word "transformers"
#: inside jquery-ui-1.10.4.js and `express` from "EXPRESS OR IMPLIED" in an
#: Apache licence header. Those corroborate; they do not establish.
CIRCUMSTANTIAL = frozenset({"entrypoint", "text"})


@dataclass(frozen=True)
class FrameworkRule:
    """Evidence requirements for one framework."""
    name: str
    #: Languages in which this framework can exist at all. Empty = any.
    languages: Tuple[str, ...] = ()
    #: Patterns that ESTABLISH the framework when found in source or manifests.
    declares: Tuple[str, ...] = ()
    #: When True, a code-shape match alone is enough. Reserved for frameworks
    #: whose idiom is unambiguous and which have no import to key on.
    shape_is_sufficient: bool = False

    def language_ok(self, languages: Sequence[str]) -> bool:
        return not self.languages or any(l in self.languages for l in languages)


#: Ordered for readability only; matching is by name.
FRAMEWORK_RULES: Dict[str, FrameworkRule] = {r.name: r for r in (
    FrameworkRule("spring", ("java", "kotlin"),
                  (r"org\.springframework", r"spring-boot", r"spring-core",
                   r"spring-web", r"springframework")),
    FrameworkRule("servlet", ("java", "kotlin"),
                  (r"javax\.servlet", r"jakarta\.servlet", r"javax-servlet-api",
                   r"jakarta\.servlet-api")),
    FrameworkRule("vertx", ("java", "kotlin"), (r"io\.vertx", r"vertx-core")),
    FrameworkRule("jaxrs", ("java", "kotlin"),
                  (r"javax\.ws\.rs", r"jakarta\.ws\.rs", r"jersey", r"resteasy")),
    FrameworkRule("django", ("python",),
                  (r"\bdjango\b", r"from\s+django", r"import\s+django",
                   r"DJANGO_SETTINGS_MODULE")),
    FrameworkRule("flask", ("python",), (r"\bflask\b", r"from\s+flask")),
    FrameworkRule("fastapi", ("python",), (r"\bfastapi\b", r"from\s+fastapi")),
    # Corroboration is searched against the IMPORT LIST and dependency
    # coordinates, where a module appears bare (`express`), not against raw
    # source where it appears quoted. Quote-anchored patterns matched nothing
    # there, so a genuine `require('express')` could not corroborate itself.
    FrameworkRule("express", ("javascript", "typescript"),
                  (r"(?:^|[\s\"'/])express(?:[\s\"'/@]|$)", r"\bexpress\b")),
    FrameworkRule("nest", ("javascript", "typescript"), (r"@nestjs",)),
    FrameworkRule("go_http", ("go",),
                  (r"net/http", r"gin-gonic", r"labstack/echo", r"gorilla/mux")),
    FrameworkRule("android", ("java", "kotlin"), (r"androidx", r"android\.")),
    FrameworkRule("ios", ("swift", "objc"), (r"UIKit", r"SwiftUI", r"Foundation")),
    FrameworkRule("jwt", (),
                  (r"jsonwebtoken", r"io\.jsonwebtoken", r"pyjwt", r"nimbus-jose",
                   r"com\.nimbusds", r"golang-jwt", r"\bjose\b")),
    FrameworkRule("oauth", (), (r"\boauth2?\b", r"\bopenid\b", r"authlib",
                                r"spring-security-oauth2")),
    FrameworkRule("graphql", (), (r"\bgraphql\b", r"\bgraphene\b", r"\bapollo\b")),
    FrameworkRule("websocket", (), (r"websocket", r"socket\.io", r"gorilla/websocket")),
    FrameworkRule("llm", (),
                  (r"langchain", r"langgraph", r"llamaindex", r"openai",
                   r"anthropic", r"bedrock", r"vertexai", r"litellm",
                   r"semantic_kernel", r"transformers")),
    FrameworkRule("agent", (),
                  (r"langgraph", r"crewai", r"autogen", r"agentkit",
                   r"langchain\.agents", r"langchain_core\.tools",
                   r"@modelcontextprotocol", r"\bswarm\b")),
    FrameworkRule("mcp", (), (r"modelcontextprotocol", r"@mcp\.tool", r"McpServer")),
    FrameworkRule("vectordb", (), (r"pgvector", r"pinecone", r"weaviate", r"qdrant",
                                   r"chromadb", r"faiss", r"milvus")),
    FrameworkRule("cloud", (), (r"boto3", r"aws-sdk", r"azure", r"google-cloud")),
)}

_COMPILED: Dict[str, Tuple[re.Pattern, ...]] = {
    name: tuple(re.compile(p, re.I) for p in rule.declares)
    for name, rule in FRAMEWORK_RULES.items()}

#: Frameworks whose detectors make claims a repository cannot survive being
#: wrong about. Gated harder: a declaration is mandatory, never inferred.
HIGH_STAKES = frozenset({"agent", "llm", "mcp"})


@dataclass
class CapabilityVerdict:
    framework: str
    accepted: bool
    reason: str
    mechanism: str = ""
    evidence: str = ""

    def describe(self) -> str:
        return f"{self.framework}: {'accepted' if self.accepted else 'rejected'} -- {self.reason}"


def _strongest(evidence: Sequence) -> Optional[object]:
    """Prefer a declaration over a code shape, then the earliest in file order."""
    declarative = [e for e in evidence if getattr(e, "mechanism", "") in DECLARATIVE]
    return (declarative or list(evidence) or [None])[0]


def adjudicate(framework: str, evidence: Sequence, languages: Sequence[str],
               corroborating_text: str = "") -> CapabilityVerdict:
    """Decide whether `framework` is really present.

    `evidence`   FrameworkEvidence records collected for this framework.
    `languages`  languages actually present in the repository.
    `corroborating_text`  imports and dependency coordinates, searched for a
                 declaration when the only evidence so far is a code shape.
    """
    rule = FRAMEWORK_RULES.get(framework)
    ev = list(evidence)
    best = _strongest(ev)
    mech = getattr(best, "mechanism", "") if best else ""
    matched = getattr(best, "matched", "") if best else ""

    if rule is None:
        # Unknown to the table: accept a declaration, refuse a code shape. A
        # framework nobody has characterised is exactly the case where a bare
        # pattern match should not be trusted.
        if mech in DECLARATIVE:
            return CapabilityVerdict(framework, True,
                                     f"declared via {mech} ({matched!r}); no evidence "
                                     f"rule characterises this framework",
                                     mech, matched)
        return CapabilityVerdict(framework, False,
                                 f"only circumstantial evidence ({mech or 'none'}) "
                                 f"and no evidence rule to corroborate it")

    if not rule.language_ok(languages):
        return CapabilityVerdict(
            framework, False,
            f"requires {'/'.join(rule.languages)} and the repository contains "
            f"none ({', '.join(sorted(set(languages))) or 'no languages detected'}). "
            f"This is a contradiction, not a weak signal.")

    if mech in DECLARATIVE:
        return CapabilityVerdict(framework, True,
                                 f"declared via {mech}: {matched!r}", mech, matched)

    # Only circumstantial evidence so far. Look for a declaration elsewhere.
    for rx in _COMPILED.get(framework, ()):
        m = rx.search(corroborating_text or "")
        if m:
            return CapabilityVerdict(
                framework, True,
                f"code shape {matched!r} corroborated by a declaration "
                f"matching {rx.pattern!r} ({m.group(0)!r})",
                "corroborated", m.group(0))

    if framework in HIGH_STAKES:
        return CapabilityVerdict(
            framework, False,
            f"no {framework} SDK, manifest or import is declared anywhere. The "
            f"only evidence is the code shape {matched!r}, which is not enough "
            f"for a capability whose detectors assert the repository contains an "
            f"agent or a model call.")

    if rule.shape_is_sufficient:
        return CapabilityVerdict(framework, True,
                                 f"code shape {matched!r} is unambiguous for "
                                 f"{framework}", mech, matched)

    return CapabilityVerdict(
        framework, False,
        f"only a code shape ({matched!r}) and no declaration. A pattern match "
        f"tells you a function may be an entrypoint; it does not tell you what "
        f"framework the project is built on.")


def gate(evidence_by_framework: Dict[str, Sequence], languages: Sequence[str],
         corroborating_text: str = "") -> Tuple[Set[str], List[CapabilityVerdict]]:
    """Return (accepted frameworks, every verdict including rejections)."""
    verdicts = [adjudicate(fw, ev, languages, corroborating_text)
                for fw, ev in sorted(evidence_by_framework.items())]
    return ({v.framework for v in verdicts if v.accepted}, verdicts)


# --------------------------------------------------------------------------- #
# Agent tool entrypoints
# --------------------------------------------------------------------------- #
#: A symbol is an agent tool only with an explicit declaration. `getTool()` is
#: not one, and neither is any other accessor whose name happens to contain the
#: word. Decorators, registration calls and MCP annotations are declarations.
AGENT_TOOL_DECLARATIONS = re.compile(
    r"@tool\b|@mcp\.tool|@function_tool|@agent\.tool|"
    r"\bStructuredTool\b|\bFunctionTool\b|\bBaseTool\b|"
    r"\bregister_tool\s*\(|\badd_tool\s*\(|\btool_schema\b|"
    r"\bToolSpec\b|@Tool\b|@ai\.tool\b")


def is_agent_tool_declaration(blob: str) -> bool:
    """Does this text DECLARE a tool, as opposed to mentioning one?

    The old rule included the alternative `Tool\\(`, which matches `getTool()`,
    `setTool()`, `newTool()` and any other call whose name ends in Tool. On the
    diagnostic corpus it matched eleven times, every one of them an accessor for
    a string field naming the scanner under test.
    """
    return bool(AGENT_TOOL_DECLARATIONS.search(blob or ""))
