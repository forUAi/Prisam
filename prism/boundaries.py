"""Systematic trust-boundary model.

The previous design was a flat list of framework regexes bolted onto symbol
detection. Every new stack meant another patch, and -- worse -- a file whose
untrusted source PRISM could see but whose entrypoint it could not name simply
ended with no boundary at all. Downstream that reads as unreachable code, and
unreachable code gets its findings deprioritised or dropped. A missing boundary
became a silent suppression.

This module makes the boundary a first-class fact with an explicit resolution
state, so "we do not know how this is reached" is representable and reportable
rather than indistinguishable from "nothing reaches this".

The governing invariant, enforced by tests/test_boundary_invariant.py:

    Every detected untrusted source attaches to a known boundary, an ambient
    boundary, or an explicit unresolved-boundary diagnostic.

There is no fourth option, and in particular there is no silent one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Sequence, Tuple

# --------------------------------------------------------------------------- #
# Boundary taxonomy. Kinds are stable identifiers used by queries and the
# certificate; frameworks are attribution only.
# --------------------------------------------------------------------------- #
BOUNDARY_KINDS = (
    "http",             # HTTP request handlers
    "graphql",          # GraphQL resolvers
    "servlet",          # servlet lifecycle methods (doGet/doPost/service/...)
    "rpc",              # gRPC / Thrift / JSON-RPC / SOAP
    "message_consumer", # queue and stream consumers
    "event_handler",    # cloud/event-bus/webhook handlers
    "scheduled_job",    # cron and timers
    "cli",              # command-line entry
    "mobile_intent",    # Android intents, deep links, iOS URL handlers
    "cicd_trigger",     # CI/CD pipeline triggers
    "ambient_config",   # infrastructure and configuration read at deploy time
    "llm_output",       # model completions
    "retrieved_doc",    # RAG / retrieved content
    "tool_result",      # tool/function-call results
    "agent_memory",     # agent memory and vector stores
    "mcp_tool",         # MCP tool surface
    "agent_manifest",   # SKILL.md, agent/tool manifests
    "unresolved",       # a source exists; how it is reached is unknown
)

#: How the boundary was established. `unresolved` must never be treated as
#: "unreachable": it means the analysis could not name the entrypoint.
RESOLUTIONS = ("resolved", "ambient", "unresolved")


@dataclass
class Boundary:
    kind: str
    resolution: str
    framework: str = ""
    symbol: str = ""
    file: str = ""
    line: int = 0
    evidence: str = ""
    confidence: float = 0.7

    def dict(self) -> Dict:
        return asdict(self)


# --------------------------------------------------------------------------- #
# Rules. Grouped by boundary kind rather than sprayed across a framework list,
# so adding a stack extends one table instead of patching detection.
# (pattern, kind, framework)
# --------------------------------------------------------------------------- #
_R: List[Tuple[str, str, str]] = [
    # ---- servlet & HTTP -------------------------------------------------- #
    (r"\b(doGet|doPost|doPut|doDelete|doHead|doOptions|doTrace|service)\s*\(",
     "servlet", "servlet"),
    (r"HttpServletRequest|HttpServletResponse|extends\s+HttpServlet|"
     r"javax\.servlet|jakarta\.servlet", "servlet", "servlet"),
    (r"@WebServlet|@WebFilter|@ServletComponentScan", "servlet", "servlet"),
    (r"@(Get|Post|Put|Delete|Patch|Request)Mapping|@RestController|@Controller",
     "http", "spring"),
    (r"@Path\b|@GET|@POST|@PUT|@DELETE|javax\.ws\.rs", "http", "jaxrs"),
    (r"router\.(get|post|put|delete|route)|Router\.router|vertx\.createHttpServer|"
     r"\.handler\(|\.blockingHandler", "http", "vertx"),
    (r"@app\.route|@bp\.route|Flask\(", "http", "flask"),
    (r"@router\.(get|post|put|delete|patch)|FastAPI\(|APIRouter\(", "http", "fastapi"),
    (r"urlpatterns|re_path\(|django", "http", "django"),
    (r"app\.(get|post|put|delete|use)\(|express\(\)|fastify|@Controller\(|@Get\(|@Post\(",
     "http", "express_nest"),
    (r"http\.ResponseWriter|http\.HandleFunc|mux\.HandleFunc|\.HandleFunc|"
     r"r\.(GET|POST|PUT|DELETE)\(|gin\.Context|echo\.Context", "http", "go_http"),
    (r"lambda_handler|def handler\(|func Handler\(|exports\.handler", "http", "serverless"),
    (r"ActionResult|IActionResult|\[HttpGet\]|\[HttpPost\]|\[ApiController\]",
     "http", "aspnet"),
    (r"Rails\.application\.routes|ActionController", "http", "rails"),

    # ---- GraphQL --------------------------------------------------------- #
    (r"@Query\b.*Resolver|@Mutation|@Resolver|buildSchema|graphql|"
     r"GraphQLObjectType|ApolloServer", "graphql", "graphql"),

    # ---- RPC ------------------------------------------------------------- #
    # gRPC generates `<Service>Grpc.<Service>ImplBase`, so the base-class name is
    # service-specific; matching the literal `ServiceImplBase` matched nothing.
    (r"\bgrpc\.|\wGrpc\b|ServerBuilder|@GrpcService|UnaryServerInterceptor|"
     r"\w*ImplBase\b|jsonrpc|@WebService|@SOAPBinding|TServer|\bThrift",
     "rpc", "rpc"),

    # ---- message consumers ----------------------------------------------- #
    (r"@KafkaListener|@RabbitListener|@SqsListener|@JmsListener|@StreamListener|"
     r"consumer\.subscribe|KafkaConsumer|\.basicConsume|receiveMessage|"
     r"sqs\.receive|pubsub.*subscribe|@EventListener",
     "message_consumer", "messaging"),

    # ---- event handlers -------------------------------------------------- #
    (r"CloudEvent|@FunctionName|azure\.functions|functions\.https|"
     r"on\(['\"]message|addEventListener\(|webhook|WebhookHandler",
     "event_handler", "events"),

    # ---- scheduled jobs -------------------------------------------------- #
    (r"@Scheduled|cron\.schedule|CronTrigger|@Cron|celery\.task|@periodic_task|"
     r"schedule\.every|setInterval\(|time\.Tick", "scheduled_job", "scheduler"),

    # ---- CLI ------------------------------------------------------------- #
    (r"argparse|ArgumentParser|sys\.argv|os\.Args|flag\.Parse|@click\.command|"
     r"click\.option|commander|yargs|CommandLineRunner|picocli|cobra\.Command|"
     r"def main\(argv", "cli", "cli"),

    # ---- mobile ---------------------------------------------------------- #
    (r"class .*Activity|BroadcastReceiver|ContentProvider|onCreate\(Bundle|"
     r"getIntent\(\)|intent\.getStringExtra|onNewIntent",
     "mobile_intent", "android"),
    (r"^\s*@main\b|UIApplicationDelegate|SceneDelegate|func application\(|"
     r"openURL|onOpenURL|NSUserActivity", "mobile_intent", "ios"),

    # ---- agentic --------------------------------------------------------- #
    (r"@tool\b|Tool\(|StructuredTool|tool_schema|def .*_tool\(|register_tool",
     "tool_result", "agent"),
    (r"@mcp\.tool|mcp\.server|ClientSession|list_tools|call_tool|McpServer",
     "mcp_tool", "mcp"),
    (r"retriever|vectorstore|similarity_search|\.query\(.*top_k|RAG|"
     r"from_documents", "retrieved_doc", "rag"),
    (r"memory\.(save|add|write)|ConversationBufferMemory|VectorStoreRetrieverMemory|"
     r"agent_memory|save_context", "agent_memory", "agent"),
    (r"chat\.completions|messages\.create|generate_content|invoke_model|"
     r"llm\.(invoke|predict|generate)|ChatOpenAI|ChatAnthropic",
     "llm_output", "llm"),
]

COMPILED: List[Tuple[re.Pattern, str, str]] = [
    (re.compile(p, re.M), k, fw) for p, k, fw in _R]

#: File roles that are themselves a boundary: nothing "calls" them, they are
#: evaluated by infrastructure. A source in one of these is ambient, not
#: unreachable -- which is how IaC and agent manifests used to disappear.
AMBIENT_ROLES: Dict[str, Tuple[str, str]] = {
    "iac": ("ambient_config", "infrastructure"),
    "container": ("ambient_config", "container"),
    "ci": ("cicd_trigger", "ci"),
    "manifest": ("ambient_config", "manifest"),
    "config": ("ambient_config", "config"),
    "mobile_manifest": ("mobile_intent", "mobile"),
    "agent_def": ("agent_manifest", "agent"),
    "prompt": ("agent_manifest", "agent"),
}

#: Source kinds that are model-derived: in an agentic system the trust boundary
#: is the model, not the socket.
MODEL_DERIVED_SOURCES = {
    "llm_output": "llm_output",
    "tool_result": "tool_result",
    "retrieved_doc": "retrieved_doc",
    "agent_memory": "agent_memory",
}

#: Source kinds that carry their own boundary regardless of the enclosing symbol.
INTRINSIC_SOURCE_BOUNDARY = {
    "cli_arg": "cli",
    "intent_extra": "mobile_intent",
    "deeplink": "mobile_intent",
    "queue_msg": "message_consumer",
    "rpc_arg": "rpc",
    "websocket_msg": "event_handler",
    "ipc": "mobile_intent",
}


def classify_text(text: str) -> Optional[Tuple[str, str, str]]:
    """(kind, framework, matched-evidence) for the first rule that matches."""
    for rx, kind, fw in COMPILED:
        m = rx.search(text)
        if m:
            return kind, fw, m.group(0)[:60]
    return None


#: Handler SIGNATURES. A function taking (req, res) is an HTTP handler whatever
#: registered it -- and in Express, Koa and Fastify the registration is usually
#: a bare reference in another file, so nothing at the definition site says
#: "route". Matching on the signature is the same principle that recognises
#: doPost(HttpServletRequest, HttpServletResponse) for servlets, and it is the
#: only thing that works for an anonymous handler.
#:
#: Measured: 61 of 73 sources in OWASP NodeGoat had no boundary at all without
#: this, because every handler is an arrow function assigned to a property.
SIGNATURE_BOUNDARIES: List[Tuple[Tuple[str, ...], str, str]] = [
    (("req", "res"), "http", "express"),
    (("req", "res", "next"), "http", "express"),
    (("request", "response"), "http", "express"),
    (("request", "reply"), "http", "fastify"),
    (("ctx", "next"), "http", "koa"),
    (("event", "context"), "event_handler", "serverless"),
    (("event", "context", "callback"), "event_handler", "serverless"),
    (("w", "r"), "http", "go_http"),
    (("message", "channel"), "message_consumer", "messaging"),
    (("msg", "ack"), "message_consumer", "messaging"),
]

_PARAM_NAME = re.compile(r"([A-Za-z_$][\w$]*)\s*(?::|=|$)")


def _param_names(params: Sequence[str], first: bool = False) -> Tuple[str, ...]:
    """Parameter names. Declaration order differs by language.

    Java writes `Type name`, Go writes `name *Type`. Taking the last token
    always is right for one and wrong for the other, so callers try both.
    """
    out = []
    for p in params:
        p = p.strip().lstrip("*&").split("=")[0].strip()
        if not p:
            continue
        tok = p.replace("{", " ").replace("}", " ").split()
        if not tok:
            out.append(p)
        else:
            out.append(tok[0] if first else tok[-1])
    return tuple(out)


def for_signature(params: Sequence[str]) -> Optional[Tuple[str, str, str]]:
    """(kind, framework, evidence) when a parameter list names a handler."""
    for first in (False, True):
        names = tuple(n.lower().lstrip("*&") for n in _param_names(params, first))
        if not names:
            continue
        for want, kind, fw in SIGNATURE_BOUNDARIES:
            if names[:len(want)] == want:
                return kind, fw, f"handler signature ({', '.join(want)})"
    return None


def for_symbol(sym, file_text: str = "") -> Optional[Boundary]:
    """Boundary established by a symbol's own signature/annotations."""
    hay = " ".join([getattr(sym, "name", ""), getattr(sym, "qualified", ""),
                    " ".join(getattr(sym, "annotations", []) or []),
                    " ".join(getattr(sym, "params", []) or []),
                    getattr(sym, "route", "") or ""])
    hit = classify_text(hay)
    if not hit:
        # Fall back to the parameter signature. A handler registered by
        # reference has nothing at its definition site naming the framework.
        hit = for_signature(getattr(sym, "params", []) or [])
        if not hit:
            return None
    kind, fw, ev = hit
    return Boundary(kind=kind, resolution="resolved", framework=fw,
                    symbol=getattr(sym, "qualified", "") or getattr(sym, "name", ""),
                    evidence=ev, confidence=0.8)


def ambient_for_role(role: str) -> Optional[Tuple[str, str]]:
    return AMBIENT_ROLES.get(role)


#: The pre-existing `Symbol.entry_kind` vocabulary, mapped onto the boundary
#: kinds above so one vocabulary reaches the report.
LEGACY_ENTRY_KIND = {
    "http": "http",
    "queue": "message_consumer",
    "cron": "scheduled_job",
    "graphql": "graphql",
    "mobile": "mobile_intent",
    "agent_tool": "tool_result",
    "agent": "agent_manifest",
    "cli": "cli",
    "rpc": "rpc",
}


def normalise_entry_kind(kind: str) -> str:
    return LEGACY_ENTRY_KIND.get(kind or "", kind or "http")
