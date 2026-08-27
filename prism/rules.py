"""Declarative rule packs.

Everything language- and framework-specific lives here as data. The extraction
engine (extract.py) is generic. To add a stack you add a dict entry -- you do not
touch the engine, the graph, or any detector.

Pattern semantics
-----------------
Each entry is (regex, payload). The regex is matched against a normalised callee
string: for `jdbcTemplate.query(...)` the engine offers both `jdbcTemplate.query`
and `.query`, so `\\.query$` and `jdbcTemplate\\.query` both work.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

Rule = Tuple[str, str]          # (regex, kind)
RuleI = Tuple[str, str, int]    # (regex, kind, tainted_arg_index)  -1 == any arg

# --------------------------------------------------------------------------- #
# SINKS
# --------------------------------------------------------------------------- #

COMMON_SINKS: List[RuleI] = [
    # ---- LLM, first: a vendor-qualified call is unambiguous, and rules break on
    # first match, so leaving it below the filesystem family let `open` inside
    # `openai.` shadow it.
    (r"ChatCompletion|chat\.completions|\banthropic\.|\bopenai\.|"
     r"\bclient\.messages\.create\(|\bllm\.(?:invoke|generate|predict|stream)\(|"
     r"\bmodel\.(?:generate|invoke|predict|generate_content)\(", "prompt", -1),    # ---- SQL / NoSQL
    (r"\.(execute|executeQuery|executeUpdate|executemany|rawQuery|execSQL)$", "sql", -1),
    (r"\.(query|queryForObject|queryForList|update|batchUpdate)$", "sql", 0),
    (r"createNativeQuery|createQuery|createStatement|prepareCall", "sql", 0),
    (r"knex\.raw|sequelize\.query|\.raw$|db\.Raw|gorm.*\.Raw|\.Exec$|(?<!URL)(?<!url)\.QueryRow$|(?<!URL\.)(?<!url\.)(?<!URL)\.Query$", "sql", 0),
    (r"\$where|\.find\(.*\$where|mapReduce", "nosql", -1),
    # ---- command execution
    (r"Runtime\.getRuntime\(\)\.exec|ProcessBuilder|\.start\(\)$", "exec", -1),
    (r"subprocess\.(run|call|Popen|check_output|check_call)|os\.(system|popen|execv?p?)", "exec", 0),
    (r"child_process\.(exec|execSync|spawn|spawnSync|fork)|^(exec|execSync|spawn|spawnSync)$|shell_exec|passthru|proc_open", "exec", 0),
    (r"exec\.Command|syscall\.Exec", "exec", -1),
    # ---- filesystem
    # `open` was a bare alternative, so it matched any identifier CONTAINING it:
    # `openai.ChatCompletion.create` was classified fs_path and never reached the
    # prompt rule, and `openConnection`, `reopen` and `openssl` match too. Sink
    # rules break on first match, so a loose early rule silently shadows every
    # later one.
    # Two mistakes to avoid here, and the first version of this fix made the
    # second one. `open` as a bare alternative matched any identifier CONTAINING
    # it -- `openai.ChatCompletion.create` became an fs_path sink, and since
    # sink rules break on first match it shadowed the prompt rule entirely.
    # Anchoring it to `\bPath\(` then LOST `destinationDir.toPath().resolve(...)`
    # in webgoat's path-traversal lesson, because `\b` fails between `o` and `P`.
    # Java's path constructors are named explicitly instead of approximated.
    (r"(?<![\w.])open\s*\(|\bio\.open\(|\bcodecs\.open\(|"
     r"\.toPath\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(|(?<![\w.])Path\s*\(|"
     r"FileInputStream|FileReader|Files\.(read|newInputStream|copy|move|write|"
     r"newOutputStream)", "fs_path", 0),
    (r"fs\.(readFile|readFileSync|createReadStream)|os\.(Open|ReadFile)|ioutil\.ReadFile", "fs_path", 0),
    (r"fs\.(writeFile|writeFileSync|appendFile)|FileOutputStream|FileWriter|os\.(Create|WriteFile)", "file_write", 0),
    (r"ZipFile|ZipInputStream|tarfile\.|extractall|\.extract$", "fs_path", -1),
    # ---- outbound HTTP (SSRF)
    (r"requests\.(get|post|put|delete|head|patch|request)|urllib.*urlopen|httpx\.", "http_out", 0),
    (r"RestTemplate|WebClient|OkHttpClient|HttpClient|HttpRequest\.newBuilder|WebTarget", "http_out", -1),
    # Vert.x WebClient is normally held in a lower-cased variable (`webClient`,
    # `client`), so the type-name rule above never matches the call site. The
    # *Abs methods are the distinctive part: they take a full absolute URL, which
    # is exactly the shape that turns a request parameter into SSRF.
    (r"\.(getAbs|postAbs|putAbs|deleteAbs|patchAbs|headAbs|requestAbs)\b",
     "http_out", 0),
    (r"\bfetch\(|axios\.(get|post|put|delete|request)|got\(|superagent|http\.request", "http_out", 0),
    (r"http\.(Get|Post|Head|PostForm)|client\.Do|http\.NewRequest", "http_out", -1),
    (r"URLSession|\.dataTask|Alamofire\.(request|AF)", "http_out", -1),
    # ---- templates / HTML
    (r"render_template_string|Template\(|jinja2\.|from_string|Environment\(", "template", 0),
    (r"freemarker|velocity|Thymeleaf|\.process\(|mergeTemplate|Handlebars\.compile|_\.template", "template", 0),
    (r"\.innerHTML|outerHTML|document\.write|insertAdjacentHTML|dangerouslySetInnerHTML", "response_body", -1),
    (r"\$\(.*\)\.(html|append|prepend)\(", "response_body", -1),
    # ---- deserialization
    (r"pickle\.(load|loads)|cPickle|yaml\.load\b|yaml\.unsafe_load|marshal\.loads|dill\.load", "deserialize", 0),
    (r"ObjectInputStream|readObject|XMLDecoder|XStream|SnakeYAML|new Yaml\(\)|readValue", "deserialize", 0),
    (r"unserialize|node-serialize|funcster|JSON\.parse\(.*reviver", "deserialize", 0),
    (r"gob\.NewDecoder|encoding/gob|NSKeyedUnarchiver|NSCoding", "deserialize", -1),
    # ---- xml
    (r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|XMLReader|etree\.(parse|fromstring)|minidom|lxml", "xml_parse", -1),
    # ---- eval / dynamic code
    (r"^eval$|\.eval$|^exec$|^Function$|new Function|^compile$|vm\.runIn|execScript", "eval", 0),
    (r"ScriptEngine|Nashorn|GroovyShell|MethodHandles|Class\.forName", "eval", 0),
    # ---- expression / ldap / xpath
    (r"SpelExpressionParser|parseExpression|Ognl\.|MVEL\.|ExpressionFactory", "ldap", 0),
    (r"InitialDirContext|\.search\(|LdapQuery|ldap3\.|ldapsearch", "ldap", 0),
    (r"XPathFactory|\.evaluate$|xpath\.", "xpath", 0),
    # ---- logging
    (r"log(ger)?\.(info|debug|warn|warning|error|trace|fatal|critical)|console\.(log|error|warn)", "log", -1),
    (r"System\.out\.print|printStackTrace|fmt\.Print|print\(|NSLog|os_log", "log", -1),
    # ---- response
    (r"setHeader|addHeader|putHeader|Header\(\)\.Set|res\.set\(|response\.headers|\\.set_header|writeHead", "response_header", -1),
    (r"sendRedirect|^redirect$|\.redirect$|http\.Redirect|^Location$", "redirect", 0),
    (r"res\.(send|json|write|end)|ResponseEntity|jsonify|make_response|w\.Write", "response_body", -1),
    # Java servlet output surface. `getWriter().println` is the canonical XSS sink
    # in every JSP/servlet codebase and was entirely unrecognised, which zeroed
    # class 8 on any servlet application.
    (r"getWriter\(\)\.(println|print|write|append)|getOutputStream\(\)\.(write|print)|"
     r"\bout\.(println|print|write)\b|PrintWriter", "response_body", -1),
    # java.io.File* constructors: path traversal reaches the filesystem through a
    # constructor, not a method call, so callee-name matching alone never sees it.
    (r"new\s+(java\.io\.)?(File|FileWriter|FileReader|FileInputStream|"
     r"FileOutputStream|RandomAccessFile)\b|Files\.(new\w+|copy|move|delete|write|"
     r"readAllBytes|newBufferedReader|newBufferedWriter)|getResourceAsStream", "fs_path", -1),
    # JNDI/LDAP directory search
    (r"InitialDirContext|InitialContext|DirContext|\.search\s*\(|NamingEnumeration",
     "ldap", -1),
    (r"response\.addCookie|new\s+Cookie\(|setSecure|setHttpOnly", "cookie", -1),
    # ---- mail
    (r"MimeMessage|setSubject|setRecipients|smtplib|sendmail|nodemailer|mail\.Send", "mail_header", -1),
    # ---- crypto
    (r"Cipher\.getInstance|MessageDigest|Mac\.getInstance|hashlib\.|crypto\.create", "crypto_op", 0),
    # ---- session
    (r"session\[|setAttribute|req\.session|session\.set", "session_write", -1),
    # ---- LLM / agent
    # `\.generate\(`, `\.create\(` and `\.invoke\(` were alternatives here. They
    # are three of the most common method names in any language, and on the
    # diagnostic corpus `randomStringGenerator.generate(length)` -- Apache
    # Commons Text RandomStringGenerator -- became a `prompt` sink and produced
    # "Model invocation without token cap, timeout, rate limit". PRISM computes
    # receiver types (see C_TYPE_SINKS, whose own comment explains that
    # `pb.start()` is exec and `thread.start()` is not); this rule was not
    # consulting them. Only vendor-qualified shapes stay unconditional.

    (r"ChatPromptTemplate|PromptTemplate|SystemMessage|HumanMessage|from_template", "prompt", -1),
    (r"BedrockRuntime|invoke_model|GenerativeModel|generate_content|predict\(", "prompt", -1),
    (r"\.run_tool|tool_call|invoke_tool|execute_tool|dispatch_tool|call_tool", "tool_invoke", -1),
    (r"add_message|save_context|memory\.(save|add|put)|upsert\(|add_texts|vectorstore\.add", "memory_write", -1),
]

LANG_SINKS: Dict[str, List[RuleI]] = {
    "python": [
        (r"cursor\.execute|\.execute\(|text\(|session\.execute", "sql", 0),
        (r"send_file|send_from_directory", "fs_path", 0),
        # Path CONSTRUCTION, not just path use. Go has had `filepath.Join` as an
        # fs_path sink since the Go rules were written; the Python equivalent was
        # never added, so `os.path.abspath(os.path.join(root, *parts))` -- the
        # canonical traversal shape -- produced no sink at all. Measured on the
        # wsgidav fixture: 41 symbols and 7 sinks extracted from the
        # ground-truth file, every one of them `log`, and zero fs_path.
        #
        # Joining is the sink because that is where an attacker-controlled
        # segment becomes a path. Whether a containment check follows is what
        # the guard model is for, and it cannot judge a sink that was never
        # recorded.
        (r"os\.path\.(join|abspath|realpath|normpath)\s*\(", "fs_path", -1),
        (r"(?<![\w.])Path\s*\([^)]*\)\s*/|\.joinpath\s*\(", "fs_path", -1),
        (r"flask\.render_template_string|make_response", "template", 0),
    ],
    "java": [
        (r"@Query|entityManager\.|jdbcTemplate|namedParameterJdbcTemplate", "sql", 0),
        (r"vertx.*executeWithFullFetch|\.preparedQuery|\.rxQuery", "sql", 0),
        (r"response\.end|routingContext\.response\(\)", "response_body", -1),
    ],
    "kotlin": [
        (r"startActivity|sendBroadcast|startService", "ipc", -1),
        (r"WebView.*loadUrl|\.loadUrl|evaluateJavascript|addJavascriptInterface|loadDataWithBaseURL", "eval", 0),
        (r"getSharedPreferences|openFileOutput|MODE_WORLD", "file_write", -1),
    ],
    "swift": [
        (r"UserDefaults|NSUserDefaults", "file_write", -1),
        (r"WKWebView|loadHTMLString|evaluateJavaScript|\.load\(", "eval", 0),
        (r"SecItemAdd|Keychain", "crypto_op", -1),
    ],
    "go": [
        (r"template\.(HTML|JS|URL)|text/template", "template", 0),
        (r"filepath\.Join|os\.OpenFile", "fs_path", -1),
    ],
}

# --------------------------------------------------------------------------- #
# SOURCES
# --------------------------------------------------------------------------- #

COMMON_SOURCES: List[Rule] = [
    (r"request\.(args|form|values|json|data|files|GET|POST|body|query|params)", "http_body"),
    (r"req\.(body|query|params|files)", "http_body"),
    (r"\.getParameter|\.getParameterValues|@RequestParam|@RequestBody|@PathVariable|@ModelAttribute", "http_param"),
    (r"routingContext\.(request|body)|ctx\.request\(\)|\.getBodyAsJson|\.pathParam|\.queryParam", "http_param"),
    (r"r\.(FormValue|URL\.Query|PostFormValue|Body)|mux\.Vars|c\.(Param|Query|PostForm|ShouldBind)", "http_param"),
    (r"request\.headers|\.getHeader|req\.headers|r\.Header\.Get|@RequestHeader", "http_header"),
    (r"request\.cookies|\.getCookies|req\.cookies|r\.Cookie", "http_cookie"),
    (r"@PathVariable|request\.path|req\.path|r\.URL\.Path|\.pathParams", "http_path"),
    # WSGI. `environ` IS the request -- PEP 3333 puts the path, query string and
    # every header in it -- but the only rule matching the word was `os.environ`
    # -> "env", which is process configuration and a different trust class
    # entirely. Measured on the wsgidav fixture: environ["PATH_INFO"] appears 26
    # times in that repository and PRISM detected ZERO sources in it.
    #
    # Keyed on the CGI variable names PEP 3333 defines, so it cannot swallow
    # os.environ or an unrelated local called environ, and placed above the
    # os.environ rule because that one would otherwise claim these first.
    (r"environ\s*(?:\[\s*|\.get\s*\(\s*)[\"']PATH_INFO[\"']", "http_path"),
    (r"environ\s*(?:\[\s*|\.get\s*\(\s*)[\"']"
     r"(?:QUERY_STRING|REQUEST_URI|SCRIPT_NAME|CONTENT_TYPE|CONTENT_LENGTH)[\"']",
     "http_param"),
    (r"environ\s*(?:\[\s*|\.get\s*\(\s*)[\"']HTTP_[A-Z_]+[\"']", "http_header"),
    (r"environ\s*(?:\[\s*|\.get\s*\(\s*)[\"']wsgi\.input[\"']", "http_body"),
    (r"os\.environ|System\.getenv|process\.env|os\.Getenv|Environment\.get", "env"),
    (r"sys\.argv|args\[|os\.Args|CommandLine", "cli_arg"),
    (r"\.recv\(|consume|onMessage|@KafkaListener|@RabbitListener|@SqsListener|handler\(event", "queue_msg"),
    (r"websocket|\.on\(['\"]message|WebSocketSession", "websocket_msg"),
    (r"getIntent\(\)|intent\.get\w*Extra|getStringExtra|Bundle\.get", "intent_extra"),
    (r"openURL|application\(.*open url|UIApplicationDelegate.*url|NSUserActivity", "deeplink"),
    (r"ContentResolver|ContentProvider|BroadcastReceiver.*onReceive", "ipc"),
    # LLM / agent sources -- the ones classic SAST has no concept of
    (r"\.content\[|response\.content|completion\.choices|message\.content|\.text\b.*response", "llm_output"),
    (r"tool_result|function_response|observation|tool_output", "tool_result"),
    (r"retriever\.(get_relevant|invoke)|similarity_search|vectorstore\.search|\.retrieve\(", "retrieved_doc"),
    (r"memory\.(load|get|read)|chat_history|conversation_buffer", "agent_memory"),
    (r"\.read\(\)|readFile|ioutil\.ReadAll|Files\.readAllBytes", "file_read"),

    # --- Non-HTTP untrusted input ------------------------------------------ #
    # The rules above are almost entirely HTTP/servlet-shaped. Attacker-
    # influenceable data reaches a program many other ways, and every one of
    # these was invisible: a socket read, a file, a properties entry, a console
    # line, a database row. The IR schema already declared file_read, db_read
    # and queue_msg; nothing produced them.
    #
    # Measured consequence: on the Juliet holdout, whose sources are sockets,
    # environment variables, files and console input rather than request
    # parameters, PRISM extracted ZERO sources for a SQL-injection case whose
    # sink it found correctly.
    # A READ is a source. Opening a file is not: `new FileInputStream(path)` is
    # a filesystem SINK -- the path is the tainted thing -- and treating the
    # constructor as a source made the same expression both, which put 40 safe
    # XPath cases into the wrong column.
    (r"\.readLine\s*\(|\.readAllLines\s*\(|\.readUTF\s*\(|"
     r"Files\.(?:readString|readAllLines|newBufferedReader)\s*\(|"
     r"fs\.readFile", "file_read"),
    (r"\bnew\s+Scanner\s*\(|\.nextLine\s*\(\s*\)|\bSystem\.in\b|"
     r"readline\s*\(\s*\)", "cli_arg"),
    # Standard JVM properties are set by the runtime, not by an attacker.
    # `new File(System.getProperty("user.dir"))` is not untrusted input, and
    # treating it as one made the working directory a taint source for every
    # process-execution flow that mentioned it.
    (r"\.getProperty\s*\(\s*[\'\"](?!user\.|os\.|java\.|line\.|file\.|"
     r"path\.|sun\.|awt\.)|System\.getProperties\s*\(|dotenv", "env"),
    # A READ from a result set, not a mention of the type: the constant
    # reference `ResultSet.TYPE_FORWARD_ONLY` appears inside prepareStatement
    # calls and was matching the bare type name.
    (r"\b(?:rs|resultSet|results)\.get\w+\s*\(|\.fetchone\s*\(|"
     r"\.fetchall\s*\(|cursor\.fetch", "db_read"),
    (r"\.getInputStream\s*\(\s*\)|\bDatagramPacket\b|\.recvfrom\s*\(",
     "unknown_external"),
]

# --------------------------------------------------------------------------- #
# GUARDS  (presence => a control exists; absence engine consumes these)
# --------------------------------------------------------------------------- #

COMMON_GUARDS: List[Rule] = [
    (r"@PreAuthorize|@PostAuthorize|@Secured|@RolesAllowed|@DenyAll|@PermitAll", "authz"),
    (r"@Authorize|\[Authorize\]|@permission_required|@login_required|@requires_auth", "authz"),
    (r"hasRole|hasAuthority|hasPermission|is_authorized|can\(|ability\.|checkPermission", "authz"),
    (r"requireAuth|ensureAuth|authGuard|canActivate|isAuthenticated|authenticate_user", "authn"),
    (r"before_action\s*:authenticate|passport\.authenticate|@auth\.", "authn"),
    (r"owner_id\s*==|user_id\s*==|\.owner\s*==|belongsTo|assertOwner|checkOwnership", "ownership"),
    (r"tenant_id\s*==|tenantId|org_id\s*==|filter\(.*tenant|scope\(.*tenant", "tenant_scope"),
    (r"csrf|CSRF|XSRF|authenticity_token|SameSite", "csrf"),
    (r"@RateLimiter|rate_limit|RateLimit|throttle|Bucket4j|limiter\.", "rate_limit"),
    (r"@Valid|@Validated|validate\(|schema\.(parse|validate)|joi\.|zod\.|pydantic|BaseModel", "input_validation"),
    (r"escape\(|sanitize|htmlspecialchars|bleach\.|DOMPurify|Encode\.forHtml", "output_encoding"),
    (r"ALLOWED_|allowlist|whitelist|in\s+ALLOWED|allowed_hosts|permitted", "allowlist"),
    (r"require_approval|human_in_the_loop|confirm\(|await_approval|approval_required", "human_approval"),
    (r"MAX_SIZE|max_length|maxLength|contentLength|size\s*>|len\(.*\)\s*>", "size_limit"),
    (r"Origin|checkOrigin|allowedOrigins|cors", "origin_check"),
    (r"idempotency|Idempotency-Key|dedupe_key|request_id.*exists", "idempotency"),
]

# --------------------------------------------------------------------------- #
# SANITIZERS -- what actually neutralises a flow, per sink family
# --------------------------------------------------------------------------- #

COMMON_SANITIZERS: List[Rule] = [
    (r"\?|:\w+|%s|\$\d|setString|setInt|setLong|bindParam|PreparedStatement|"
     r"named_parameters|params=|\.bind\(", "parameterized_query"),
    (r"escape\(|html\.escape|htmlspecialchars|Encode\.forHtml|DOMPurify|bleach\.clean|"
     r"sanitizeHtml|template\.HTMLEscape|"
     # ESAPI and Commons Lang are the standard Java encoders and were absent, so
     # every correctly-encoded output still counted as an XSS finding.
     r"ESAPI\.encoder\(\)\.encodeFor|encodeForHTML|encodeForJavaScript|"
     r"encodeForCSS|encodeForURL|encodeForXML|encodeForHTMLAttribute|"
     r"StringEscapeUtils\.escape|HtmlUtils\.htmlEscape", "html_escape"),
    (r"encodeURIComponent|urllib\.parse\.quote|URLEncoder\.encode|url\.QueryEscape", "url_encode"),
    (r"shlex\.quote|shell_quote|escapeshellarg|pipes\.quote", "shell_quote"),
    (r"os\.path\.(realpath|abspath)|Paths\.get\(.*normalize|filepath\.Clean|canonicalPath|"
     r"resolve\(\)\.normalize", "path_canonicalize"),
    (r"int\(|Integer\.parse|parseInt|strconv\.Atoi|Number\(|toInt\(", "integer_cast"),
    (r"in\s+ALLOWED|allowlist|allowedHosts\.contains|startswith\(ALLOWED", "allowlist_check"),
    (r"escapeLDAP|LdapEncoder|Filter\.encodeValue", "ldap_escape"),
    (r"replace\(['\"]\\[rn]|strip\(\)|removeAll\(.*\\\\r|CRLF", "crlf_strip"),
    (r"pydantic|zod\.|joi\.|jsonschema|@Valid|schema\.validate|marshmallow", "schema_validate"),
]

# --------------------------------------------------------------------------- #
# ENTRYPOINTS
# --------------------------------------------------------------------------- #

ENTRYPOINTS: List[Tuple[str, str, str]] = [  # (regex, entry_kind, framework)
    # Servlets: the oldest and still most widespread Java web surface. The method
    # name carries no annotation, so the signature is the only signal -- and
    # missing it means every servlet handler looks like unreachable dead code and
    # its taint flows are scored as though nothing can reach them.
    (r"HttpServletRequest|HttpServletResponse|extends\s+HttpServlet|"
     r"javax\.servlet|jakarta\.servlet", "http", "servlet"),
    (r"@WebServlet|@WebFilter|@ServletComponentScan", "http", "servlet"),
    (r"@(Get|Post|Put|Delete|Patch|Request)Mapping|@RestController|@Controller", "http", "spring"),
    (r"@Path\b|@GET|@POST|@PUT|@DELETE|javax\.ws\.rs", "http", "jaxrs"),
    (r"router\.(get|post|put|delete|route)|Router\.router|vertx\.createHttpServer|"
     r"\.handler\(|\.blockingHandler", "http", "vertx"),
    # WSGI and ASGI: the callable EVERY Python web application and middleware
    # exposes, and the one PRISM did not model. Flask's decorators were
    # recognised while the PEP 3333 callable underneath them was not, so on a
    # plain WSGI application PRISM found no HTTP entrypoint at all -- on wsgidav
    # it named four TEST functions and a setter, and marked 98% of the code that
    # a real request provably executes as unreachable from any entrypoint.
    #
    # Matched on the SIGNATURE, not the name. PEP 3333 defines a WSGI
    # application as a callable of (environ, start_response) and ASGI defines
    # (scope, receive, send); a callable with that signature IS one, by
    # contract. This is the same distinction the `Tool(` removal above turned
    # on -- a declaration rather than a name that happens to look like one.
    (r"def\s+\w+\s*\([^)]*\benviron\b[^)]*\bstart_response\b", "http", "wsgi"),
    (r"def\s+\w+\s*\([^)]*\bscope\b[^)]*\breceive\b[^)]*\bsend\b", "http", "asgi"),
    (r"@app\.route|@bp\.route|Flask\(", "http", "flask"),
    (r"@router\.(get|post|put|delete|patch)|FastAPI\(|APIRouter\(", "http", "fastapi"),
    # `path\(` matched Spring's ResponseCookie.from(...).path(...) builder and
    # tagged a Java application as Django. Django's URL configuration is
    # `urlpatterns = [...]` with `path(...)` INSIDE it; the bare call is not a
    # Django signal in any language. The framework is established by
    # capabilities.FRAMEWORK_RULES from a real declaration regardless.
    (r"urlpatterns\s*=|re_path\(|django\.urls|from\s+django", "http", "django"),
    (r"app\.(get|post|put|delete|use)\(|express\(\)|fastify|@Controller\(|@Get\(|@Post\(", "http", "express_nest"),
    (r"http\.ResponseWriter|http\.HandleFunc|mux\.HandleFunc|\.HandleFunc|r\.(GET|POST|PUT|DELETE)\(|gin\.Context|echo\.Context", "http", "go_http"),
    (r"@KafkaListener|@RabbitListener|@SqsListener|@JmsListener|consumer\.subscribe", "queue", "messaging"),
    (r"@Scheduled|cron\.schedule|CronTrigger|@Cron", "cron", "scheduler"),
    (r"lambda_handler|def handler\(|func Handler\(|exports\.handler", "http", "serverless"),
    (r"@Query\b.*Resolver|@Mutation|@Resolver|buildSchema|graphql", "graphql", "graphql"),
    (r"class .*Activity|class .*Service\s*:|BroadcastReceiver|ContentProvider", "mobile", "android"),
    (r"^\s*@main\b|UIApplicationDelegate|SceneDelegate|func application\(", "mobile", "ios"),
    # `Tool\(` used to be an alternative here. It matches `getTool()`,
    # `setTool()` and every other accessor ending in Tool -- eleven matches on
    # the diagnostic corpus, all of them a string field naming a scanner. A tool
    # entrypoint is now recognised only from an explicit DECLARATION; see
    # capabilities.AGENT_TOOL_DECLARATIONS, which is the single source of truth.
    (r"@tool\b|@mcp\.tool|@function_tool|StructuredTool|FunctionTool|BaseTool|"
     r"tool_schema|def .*_tool\(|register_tool\s*\(|add_tool\s*\(", "agent_tool", "agent"),
]

# --------------------------------------------------------------------------- #
# FRAMEWORK FINGERPRINTS (import string -> framework tag)
# --------------------------------------------------------------------------- #

FRAMEWORKS: List[Rule] = [
    (r"org\.springframework|spring-boot", "spring"),
    (r"io\.vertx", "vertx"),
    (r"\bflask\b|\bFlask\b", "flask"), (r"\bfastapi\b|FastAPI", "fastapi"),
    (r"\bdjango\b", "django"), (r"\bexpress\b", "express"), (r"@nestjs", "nest"),
    (r"gin-gonic|labstack/echo|gorilla/mux|net/http", "go_http"),
    (r"react-native|expo-", "react_native_strict"),
    (r"react-native|\bexpo\b|@expo/", "react_native"),
    (r"androidx|android\.", "android"), (r"UIKit|SwiftUI|Foundation", "ios"),
    (r"jsonwebtoken|io\.jsonwebtoken|pyjwt|jose|golang-jwt", "jwt"),
    (r"\boauth\b|\bopenid\b|authlib|spring-security-oauth2", "oauth"),
    (r"\bgraphql\b|\bgraphene\b|\bapollo\b", "graphql"),
    (r"websocket|socket\.io|gorilla/websocket", "websocket"),
    (r"langchain|langgraph|llamaindex|openai|anthropic|bedrock|vertexai|"
     r"transformers|litellm|semantic_kernel|autogen|crewai", "llm"),
    (r"langgraph|crewai|autogen|agentkit|swarm|langchain\.agents", "agent"),
    (r"\bmcp\b|modelcontextprotocol", "mcp"),
    (r"pgvector|pinecone|weaviate|qdrant|chromadb|faiss|milvus|opensearch.*vector", "vectordb"),
    (r"boto3|aws-sdk|azure|google-cloud", "cloud"),
]

# --------------------------------------------------------------------------- #
# CRYPTO
# --------------------------------------------------------------------------- #

WEAK_ALGOS = {
    "md5": "broken", "sha1": "broken", "des": "broken", "3des": "broken",
    "desede": "broken", "rc4": "broken", "rc2": "broken", "md4": "broken",
    "blowfish": "weak", "arcfour": "broken",
}
QUANTUM_VULNERABLE = {"rsa", "dsa", "ecdsa", "dh", "ecdh", "ed25519", "x25519", "secp256"}
PQC_READY = {"kyber", "ml-kem", "dilithium", "ml-dsa", "falcon", "sphincs", "slh-dsa", "xmss", "lms"}

CRYPTO_PATTERNS: List[Rule] = [
    (r"MessageDigest\.getInstance\(|hashlib\.(md5|sha1|sha256|sha512)|crypto\.createHash", "hash"),
    (r"Cipher\.getInstance\(|AES\.new|crypto\.createCipher|NewCipher", "cipher"),
    (r"KeyPairGenerator|generateKeyPair|RSA\.generate|rsa\.GenerateKey|EC\.generate", "keygen"),
    (r"SecureRandom|secrets\.|crypto\.randomBytes|rand\.Read", "secure_random"),
    # Predictable randomness is a property of CONSTRUCTION, not of the type name
    # appearing on a line. `void f(java.util.Random generator)` says nothing
    # about the instance -- SecureRandom IS-A Random, and the caller decides --
    # yet matching the bare type flagged 52 safe OWASP Benchmark cases whose
    # callers pass a SecureRandom.
    (r"new\s+(?:java\.util\.)?Random\s*\(|\bMath\.random\s*\(|"
     r"\brandom\.random\s*\(|\brandom\.randint\s*\(|\brand\.Intn\s*\(|"
     r"\barc4random\b|\bThreadLocalRandom\.current\s*\(|"
     r"\bnew\s+Random\b|\bRandom\(\)", "insecure_random"),
    (r"SSLContext|TLSv1(\.0|\.1)?\b|SSLv[23]|trustAllCerts|InsecureSkipVerify|"
     r"verify\s*=\s*False|NODE_TLS_REJECT", "tls"),
]

INSECURE_MODES = {"ecb"}

# --------------------------------------------------------------------------- #
# SECRETS
# --------------------------------------------------------------------------- #

SECRET_PATTERNS: List[Tuple[str, str]] = [
    (r"AKIA[0-9A-Z]{16}", "aws_access_key"),
    (r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})", "aws_secret"),
    (r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "private_key"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "jwt"),
    (r"(?i)(bearer|authorization)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.=]{20,}", "bearer"),
    (r"(?i)(jdbc|mongodb(\+srv)?|postgres(ql)?|mysql|redis|amqp)://[^\s'\"]*:[^\s'\"@]+@", "conn_string"),
    (r"gh[pousr]_[A-Za-z0-9]{36}", "github_token"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "slack_token"),
    # Keep the optional provider marker non-capturing.  The extractor treats a
    # pattern with no capture groups as a whole-match credential; a capturing
    # ``(ant-)?`` made ordinary ``sk-live-*`` keys yield an empty value and get
    # rejected by key-material classification as zero-length.
    (r"sk-(?:ant-)?[A-Za-z0-9_\-]{20,}", "llm_api_key"),
    # `\b` will not match inside DB_PASSWORD, because `_` is itself a word
    # character -- so the leading boundary silently excluded the most common real
    # naming convention (DB_PASSWORD, STRIPE_API_KEY, ADMIN_TOKEN). An optional
    # identifier prefix restores those without loosening the value requirements.
    (r"(?i)(?:[A-Za-z0-9]+[_-])?(api[_-]?key|apikey|secret|passwd|password|token|"
     r"client[_-]?secret|private[_-]?key)\b\s*[=:]\s*['\"]([^'\"\s]{8,})['\"]", "generic"),
]

SECRET_ALLOWLIST = re.compile(
    r"(?i)(example|sample|dummy|changeme|placeholder|your[_-]?(key|token|secret)|"
     r"xxx+|\*{4,}|<[^>]+>|\$\{|process\.env|os\.environ|System\.getenv|"
     r"redacted|fake|test[_-]?key|foo|bar|password123|\.\.\.)")

# --------------------------------------------------------------------------- #
# FILE ROLE CLASSIFICATION
# --------------------------------------------------------------------------- #

ROLE_PATH_RULES: List[Tuple[str, str]] = [
    (r"(^|/)(test|tests|spec|__tests__)/|_test\.|\.test\.|\.spec\.|Test\.java$|_spec\.rb$", "test"),
    (r"(^|/)(node_modules|vendor|dist|build|target|\.venv|site-packages)/", "generated"),
    (r"\.pb\.go$|_pb2\.py$|\.generated\.|\.g\.dart$|Generated", "generated"),
    (r"(^|/)(migrations?|db/migrate)/", "migration"),
    (r"Dockerfile|Containerfile|docker-compose|compose\.ya?ml|\.dockerignore", "container"),
    (r"(^|/)(k8s|kubernetes|manifests|deploy|charts?)/|Chart\.ya?ml|kustomization\.ya?ml|values.*\.ya?ml", "container"),
    (r"\.tf$|\.tfvars$|\.bicep$|cloudformation|template\.ya?ml$|serverless\.ya?ml$", "iac"),
    (r"\.github/workflows/|Jenkinsfile|\.gitlab-ci|\.circleci/|azure-pipelines|buildspec\.ya?ml", "ci"),
    (r"pom\.xml$|build\.gradle|package(-lock)?\.json$|requirements.*\.txt$|go\.(mod|sum)$|"
     r"Gemfile|\.csproj$|Cargo\.toml|Pipfile|poetry\.lock|pnpm-lock", "build"),
    (r"AndroidManifest\.xml$|\.plist$|\.entitlements$|Podfile", "mobile_manifest"),
    (r"SKILL\.md$|\.cursorrules$|\.clinerules|AGENTS?\.md$|\.mcp\.json$|mcp[_-]?config|"
     r"tools?\.ya?ml$|agent.*\.ya?ml$", "agent_def"),
    (r"\.prompt$|prompts?/|\.jinja2?$|system_prompt", "prompt"),
    (r"\.(html|htm|jsp|jsx|tsx|vue|hbs|ejs|pug|mustache|twig|erb|blade\.php)$", "template"),
    (r"(^|/)(config|conf|settings|properties)/|application.*\.(ya?ml|properties)$|"
     r"\.env|appsettings.*\.json$|web\.config$|nginx\.conf|\.ini$", "config"),
    (r"[Cc]ontrollers?/|[Rr]esources?/|[Hh]andlers?/|[Rr]outes?/|[Aa]pi/|[Ee]ndpoints?/|"
     r"Controller\.\w+$|Handler\.\w+$|Resource\.\w+$|Verticle\.\w+$", "controller"),
    (r"[Rr]epositor(y|ies)/|[Dd]ao/|Repository\.\w+$|Dao\.\w+$|[Ss]tore/", "repository"),
    (r"[Ss]ervices?/|[Uu]se[_-]?cases?/|[Dd]omain/|Service\.\w+$", "service"),
    (r"[Mm]odels?/|[Ee]ntit(y|ies)/|[Ss]chemas?/|[Dd]tos?/|Entity\.\w+$|Dto\.\w+$", "model"),
]

LANG_BY_EXT = {
    ".py": "python", ".pyi": "python",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".scala": "java",
    ".go": "go", ".rb": "ruby", ".php": "php",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".swift": "swift", ".m": "swift", ".mm": "swift",
}

#: SCOPE, and it is narrower than the name of any of these suggests: these
#: operations drop PAYLOAD taint and PRESERVE INFLUENCE.
#:
#: `u.length()` cannot carry a string payload, so dropping taint is correct for
#: every sink family that CONSUMES a payload -- command injection, SQL, path
#: traversal, XSS. But the attacker still controls the NUMBER, and for a
#: quantity-sensitive sink that is the entire vulnerability:
#:
#:     new byte[u.length()]          attacker-controlled allocation
#:     buffer.resize(u.size())       same
#:     for (i = 0; i < u.length())   same
#:     Thread.sleep(u.length())      same
#:
#: Those are CWE-400 and CWE-789, and CWE-409 is the family the urllib3 fixture
#: failed on (G15). PRISM has NONE of those classes today, which is exactly why
#: this table is harmless right now -- and it becomes a FALSE NEGATIVE the day
#: one is added, because the model would then hide the very flows the new class
#: exists to find.
#:
#: SO: a quantity-sensitive sink family MUST NOT consult this table. Making that
#: safe needs taint to carry a payload/influence label rather than being a
#: single boolean, so the strip can apply to payload-consuming sinks only. That
#: is an architectural change and it is not made here; this comment is the
#: marker for whoever adds the first allocation or resource-exhaustion class.
#:
#: Operations whose RETURN VALUE cannot carry the character data of their
#: receiver or argument, because of what the operation MEANS -- a predicate
#: returns a boolean, a measurement or a position returns a number. Neither can
#: transport an attacker's payload into a string sink.
#:
#: Taint propagation is textual: a variable is tainted if a tainted name appears
#: anywhere in its right-hand side. So `String.valueOf(u.equals("x"))` -- a
#: boolean -- reported Command Injection, as did `u.length()`, `u.hashCode()`,
#: `u.indexOf("a")` and `u.compareTo("a")`. Seven of eight such probes produced
#: a false positive.
#:
#: Written from the languages' own semantics as CATEGORIES -- predicates and
#: measurements -- rather than from the callee names a corpus happens to
#: contain. A name list derived from a corpus would fit that corpus; a category
#: is a statement about the language.
#:
#: Deliberately conservative. Anything whose return value could carry content --
#: substring, trim, replace, format, decode, digest -- is NOT here, even where
#: it is arguably safe, because the cost of dropping real taint is a missed
#: vulnerability and the cost of keeping it is a false positive.
PAYLOAD_FREE_METHODS = (
    # predicates -> boolean
    "equals", "equalsIgnoreCase", "isEmpty", "isBlank", "isPresent",
    "contains", "containsKey", "containsValue", "containsAll",
    "startsWith", "endsWith", "matches", "isEqual", "includes", "exists",
    # measurements and positions -> number
    "length", "size", "hashCode", "indexOf", "lastIndexOf",
    "compareTo", "compareToIgnoreCase", "count", "ordinal",
)

#: The same idea in call form, for languages that measure with a free function:
#: `len(x)`, `size(x)`.
PAYLOAD_FREE_FUNCTIONS = ("len", "size", "count", "cmp", "strlen", "sizeof")

#: Source extensions PRISM has NO extractor for. Recorded, not silently
#: dropped. A Rust crate previously scanned as its Cargo.toml and README --
#: 42 LOC, zero findings, no diagnostic -- which is indistinguishable in the
#: output from a clean repository. Silent partial coverage over a polyglot
#: monorepo is the repository-scope version of a harness reporting
#: `not_reproduced` without executing: a negative that describes the tool
#: rather than the code. The boundary already existed; this makes it speak.
UNSUPPORTED_SRC_EXT = {
    ".rs": "rust",
    ".ex": "elixir", ".exs": "elixir",
    ".erl": "erlang", ".hrl": "erlang",
    ".dart": "dart",
    ".c": "c", ".h": "c",
    ".cc": "c++", ".cpp": "c++", ".cxx": "c++", ".hpp": "c++", ".hh": "c++",
    ".cs": "c#", ".fs": "f#", ".fsx": "f#", ".vb": "visual basic",
    ".hs": "haskell", ".ml": "ocaml", ".mli": "ocaml",
    ".lua": "lua", ".pl": "perl", ".pm": "perl",
    ".r": "r", ".jl": "julia", ".zig": "zig", ".nim": "nim",
    ".clj": "clojure", ".cljs": "clojure", ".cljc": "clojure", ".ex_": "elixir",
    ".groovy": "groovy", ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".ps1": "powershell", ".sql": "sql", ".cbl": "cobol", ".cob": "cobol",
    ".vue": "vue", ".svelte": "svelte", ".elm": "elm", ".cr": "crystal",
}

CONFIG_EXTS = {".yml", ".yaml", ".json", ".xml", ".toml", ".ini", ".properties",
               ".tf", ".tfvars", ".conf", ".env", ".plist", ".gradle", ".bicep", ".md"}

# Files whose entire purpose is to carry key material. None of these were in
# CONFIG_EXTS or LANG_BY_EXT, so they were never opened -- which is why PRISM
# reported a PEM *delimiter constant* as a hardcoded private key while the
# repository's actual RSA key, a .pem file sitting in src/main/resources, went
# unreported. Adding the extensions is only half of it; see
# extract.extract_key_material for what happens once the bytes are read.
KEY_MATERIAL_EXTS = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore",
                     ".der", ".asc", ".gpg", ".ppk", ".crt", ".cer", ".pub"}

SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "target", ".venv",
             "venv", "__pycache__", ".gradle", ".idea", "site-packages", ".next",
             "Pods", "DerivedData", ".terraform", "coverage", ".mypy_cache"}

MAX_FILE_BYTES = 2_000_000


def compile_rules(rules):
    out = []
    for r in rules:
        try:
            out.append((re.compile(r[0]),) + tuple(r[1:]))
        except re.error:  # pragma: no cover
            continue
    return out


C_SINKS = {lang: compile_rules(COMMON_SINKS + LANG_SINKS.get(lang, []))
           for lang in set(LANG_BY_EXT.values())}
C_SOURCES = compile_rules(COMMON_SOURCES)
C_GUARDS = compile_rules(COMMON_GUARDS)
C_SANITIZERS = compile_rules(COMMON_SANITIZERS)
C_ENTRYPOINTS = compile_rules(ENTRYPOINTS)
C_FRAMEWORKS = compile_rules(FRAMEWORKS)
C_CRYPTO = compile_rules(CRYPTO_PATTERNS)
C_SECRETS = compile_rules(SECRET_PATTERNS)
C_ROLES = compile_rules(ROLE_PATH_RULES)


# --------------------------------------------------------------------------- #
# Receiver-type-driven sinks.
#
# `pb.start()` is a command-execution sink; `thread.start()` and `timer.start()`
# are not. Matching the method name alone cannot separate them, so the previous
# rule (`\.start\(\)$`) matched neither -- a callee reads as `pb.start`, never
# `pb.start()` -- and command injection scored 0% as a result. Keying on the
# receiver's inferred type makes the distinction decidable instead of guessed.
# --------------------------------------------------------------------------- #
C_TYPE_SINKS = [
    (re.compile(r"^ProcessBuilder$"),
     re.compile(r"\.(start|command)$"), "exec"),
    (re.compile(r"^Runtime$"),
     re.compile(r"\.exec$"), "exec"),
    (re.compile(r"^(Statement|PreparedStatement|CallableStatement)$"),
     re.compile(r"\.(execute|executeQuery|executeUpdate|addBatch)$"), "sql"),
    (re.compile(r"^(File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)$"),
     re.compile(r"\.(read|write|delete|createNewFile|renameTo)$"), "fs_path"),
    # Cookie attribute writes are NOT session-state writes. Classing them as
    # `session_write` fed them to the trust-boundary family, which then reported
    # every `cookie.setPath(request.getRequestURI())` as untrusted data crossing
    # into server-side state (measured: securecookie FPR 0% -> 100%).
    (re.compile(r"^(Cookie|HttpCookie)$"),
     re.compile(r"\.(setValue|setPath|setDomain)$"), "cookie"),
    (re.compile(r"^(HttpServletResponse|ServletResponse)$"),
     re.compile(r"\.(addCookie|sendRedirect|setHeader|addHeader)$"), "response_header"),
    # Spring's own idiom. `new HttpHeaders().add("X-Frame-Options", "DENY")` is
    # how a Spring application sets a response header, and it was not modelled at
    # all -- so a repository that sets the header five times reported it absent.
    (re.compile(r"^(HttpHeaders|MultiValueMap|HttpServletResponseWrapper)$"),
     re.compile(r"\.(add|set|addAll|setAll|put)$"), "response_header"),
    (re.compile(r"^(PrintWriter|Writer|ServletOutputStream|OutputStream)$"),
     re.compile(r"\.(print|println|printf|format|write|append)$"), "response_body"),
]

# --------------------------------------------------------------------------- #
# RESPONSE CONTEXT
#
# What a response body is interpreted AS. An injection oracle is only meaningful
# against a context: the HTML oracle asks whether a value can escape its text
# node, which is not a question about a JSON document.
# --------------------------------------------------------------------------- #
#: Declarations that make a handler's body a serialised object rather than markup.
JSON_RESPONSE = re.compile(
    r"@RestController\b|@ResponseBody\b|produces\s*=\s*[^)]*application/json|"
    r"\bres\.json\s*\(|\bjsonify\s*\(|\bJsonResponse\s*\(|"
    r"\bc\.JSON\s*\(|json\.NewEncoder\s*\(")
#: Declarations that make it markup.
# `htmlTemplate =` was here. It is not a framework mechanism -- it was a guess
# from an attribute name in one corpus, and it was wrong there: those handlers
# are annotated with a composed @RestController and return a JSON bean, while
# `htmlTemplate` names a separate static page that CALLS the endpoint. A rule
# that keys on an arbitrary attribute name cannot be right in general, and this
# one was not even right in the case that suggested it.
HTML_RESPONSE = re.compile(
    r"produces\s*=\s*[^)]*text/html|\bModelAndView\b|\bThymeleaf\b|"
    r"\brender_template\s*\(|\bres\.render\s*\(|\bres\.send\s*\(|"
    r"\.jsp\b|\btemplate\.HTML\b|"
    # An explicit content-type declaration is the strongest evidence there is,
    # and it was missing. BenchmarkJava's servlets all call
    # `response.setContentType("text/html;charset=UTF-8")` -- 2740 files -- so
    # the context is stated in the code and the first version of this rule could
    # not read it. Those sinks fell to `unknown`, the HTML oracle correctly
    # declined to run, and four XSS cases lost blocking status. `unknown` must
    # not default to html; the answer is to READ the declaration, not to guess.
    r"setContentType\s*\(\s*[\"'][^\"']*text/html|"
    r"Content-Type[\"']?\s*[,:]\s*[\"'][^\"']*text/html|"
    r"\bw\.Header\(\)\.Set\([\"']Content-Type[\"'],\s*[\"'][^\"']*text/html")
#: A raw byte/stream body: a download, not a document.
FILE_RESPONSE = re.compile(
    r"ResponseEntity\s*<\s*byte\s*\[\s*\]\s*>|\bStreamingResponseBody\b|"
    r"Content-Disposition|\bsend_file\s*\(|\bres\.download\s*\(")

# --------------------------------------------------------------------------- #
# COMPOSED (META-)ANNOTATIONS
#
# Spring lets an application declare its own annotation that is itself annotated
# with a framework one:
#
#     @Retention(RUNTIME) @Target(METHOD) @RequestMapping
#     public @interface VulnerableAppRequestMapping { ... }
#
# Uses of @VulnerableAppRequestMapping are then request mappings. This is not an
# exotic idiom -- @GetMapping is itself composed from @RequestMapping, and
# enterprise codebases define their own constantly. PRISM matched only the
# literal built-in names, anchored at `@`, so `@VulnerableAppRequestMapping`
# missed `@RequestMapping` by eighteen characters and every method it annotated
# was invisible as an entrypoint. On the diagnostic corpus that is the entire
# annotated vulnerability surface.
#
# Java/Kotlin declaration of an annotation type, and the annotations applied to
# it. Resolved transitively in pass 1.
# --------------------------------------------------------------------------- #
ANNOTATION_DECL = re.compile(
    r"((?:@\w+(?:\([^)]*\))?\s*)+)(?:public\s+|abstract\s+)*@interface\s+(\w+)",
    re.S)
ANNOTATION_USE = re.compile(r"@(\w+)")

#: Framework annotations worth resolving through composition for any purpose,
#: not only entrypoints. @RestController reached transitively means the class
#: serialises its return values, whatever the composed annotation is called.
COMPOSITION_ROOTS = {
    "RestController", "ResponseBody", "Controller", "RequestMapping",
    "GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
}

#: Annotations that make a method an HTTP entrypoint when reached transitively.
COMPOSABLE_ENTRYPOINTS = {
    "RequestMapping": "http", "GetMapping": "http", "PostMapping": "http",
    "PutMapping": "http", "DeleteMapping": "http", "PatchMapping": "http",
    "RestController": "http", "Controller": "http",
    "MessageMapping": "queue", "KafkaListener": "queue", "RabbitListener": "queue",
    "JmsListener": "queue", "SqsListener": "queue", "Scheduled": "cron",
    "GET": "http", "POST": "http", "PUT": "http", "DELETE": "http", "Path": "http",
}

# --------------------------------------------------------------------------- #
# RESPONSE HEADER WRITES
#
# Matched on the CALL EXPRESSION, because the interesting forms are builder
# chains where the receiver type is not a variable:
#
#     headers.add("X-Frame-Options", "DENY")            HttpHeaders
#     ResponseEntity.ok().header("X-Foo", "bar")        BodyBuilder
#     response.setHeader("X-Foo", "bar")                servlet
#     res.set('X-Foo', 'bar') / res.setHeader(...)      express
#     w.Header().Set("X-Foo", "bar")                    net/http
#     resp.headers["X-Foo"] = "bar"                     django/flask
#
# Group 1 is the header name, group 2 the value when the grammar supplies one.
# --------------------------------------------------------------------------- #
# `\(+` rather than `\(`: the extractor normalises an argument list to
# `callee((a, b))`, so a single-paren pattern matched none of the five
# X-Frame-Options writes in the corpus that motivated this.
RESPONSE_HEADER_WRITES = [
    (re.compile(r"""\.(?:add|set|setHeader|addHeader|header)\s*\(+\s*["']([A-Za-z0-9\-]+)["']\s*,\s*(.*)$"""), "call"),
    (re.compile(r"""\.Header\(\)\.(?:Set|Add)\s*\(+\s*["']([A-Za-z0-9\-]+)["']\s*,\s*(.*)$"""), "go"),
    (re.compile(r"""headers?\s*\[\s*["']([A-Za-z0-9\-]+)["']\s*\]\s*=\s*(.*)$"""), "subscript"),
]

#: Writes that apply to every response, not to one route. A filter, a Spring
#: Security header config, or middleware. The distinction is the difference
#: between "no CSP anywhere" and "no CSP on this route", and PRISM was making
#: the first claim from the second kind of evidence.
GLOBAL_HEADER_CONTEXT = re.compile(
    r"(?i)\b(Filter|OncePerRequestFilter|HandlerInterceptor|WebMvcConfigurer|"
    r"SecurityFilterChain|HttpSecurity|WebSecurityConfigurerAdapter|middleware|"
    r"app\.use|helmet)\b")

#: Security-relevant header names. Presence of one of these is a control claim,
#: so a detector must consult these facts rather than grep file text.
SECURITY_HEADERS = {
    "x-frame-options", "content-security-policy",
    "content-security-policy-report-only", "strict-transport-security",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "cross-origin-opener-policy", "cross-origin-resource-policy",
    "cross-origin-embedder-policy", "x-xss-protection", "cache-control",
}

# --------------------------------------------------------------------------- #
# Taint propagation into a receiver.
#
# Taint used to die at `argList.add("echo " + param)`: the mutation is not an
# assignment, so `argList` never became tainted and the ProcessBuilder that
# consumed it was clean by the time it reached the sink. These two tables are
# the general fix -- a curated method set, not "any call with a tainted
# argument", which would taint every logger the value is passed to.
# --------------------------------------------------------------------------- #

#: Adding to a container taints the container.
C_CONTAINER_MUTATORS = re.compile(
    r"\.(add|addAll|append|push|unshift|put|putAll|putIfAbsent|set|setAt|offer|"
    r"insert|addFirst|addLast|addElement|addArgument|write|writeBytes|concat|"
    r"extend|update|"
    # Removals must reach the model too: without them the position map goes
    # stale, and `list.remove(0); list.get(1)` reads the slot that used to be
    # at index 1 instead of the one that is there now.
    r"remove|removeAt|removeFirst|removeLast|delete|pop|poll|shift|splice|clear)$")

#: Configuring a builder/request object with a tainted value taints the object,
#: because the object is what later reaches the sink.
C_BUILDER_CONFIG = re.compile(
    r"\.(command|directory|environment|redirectOutput|redirectError|args|"
    r"withArguments|setEntity|setBody|body|setHeader|addHeader|header|url|uri|"
    r"setValue|setPath|setDomain|setAttribute|setContent|data|form|query|"
    r"setParameter|bind)$")


# --------------------------------------------------------------------------- #
# Constructor sinks. `new java.io.File(userInput)` is a filesystem sink, and no
# method-name rule can see it.
# --------------------------------------------------------------------------- #
C_CONSTRUCTOR_SINKS = [
    (re.compile(r"\bnew\s+(?:[\w.]*\.)?(File|RandomAccessFile|FileReader|"
                r"FileWriter|FileInputStream|FileOutputStream|PrintWriter|"
                r"FileSystemResource|Path)\b"), "fs_path"),
    (re.compile(r"\bnew\s+(?:[\w.]*\.)?(ProcessBuilder)\b"), "exec"),
    (re.compile(r"\bnew\s+(?:[\w.]*\.)?(URL|URI|HttpGet|HttpPost|Request)\b"),
     "http_out"),
    (re.compile(r"\bnew\s+(?:[\w.]*\.)?(ObjectInputStream|XMLDecoder|"
                r"XStream|ObjectMapper)\b"), "deserialize"),
    (re.compile(r"\bnew\s+(?:[\w.]*\.)?(InitialDirContext|InitialLdapContext)\b"),
     "ldap"),
    (re.compile(r"\bnew\s+(?:[\w.]*\.)?(Cookie|HttpCookie)\b"), "cookie"),
]


# --------------------------------------------------------------------------- #
# Framework return types.
#
# `response.getWriter().print(bar)` is an XSS sink, but its receiver is an
# expression rather than a variable, so no declared type exists for it. Without
# knowing that HttpServletResponse.getWriter() yields a PrintWriter, the whole
# chain is untypable and the sink is invisible -- 90 of 246 vulnerable XSS cases
# in the OWASP Benchmark reach their sink exactly this way.
#
# Deliberately small: only framework methods whose return type is fixed by the
# API contract. This is not a type checker.
# --------------------------------------------------------------------------- #
C_RETURN_TYPES = {
    ("HttpServletResponse", "getWriter"): "PrintWriter",
    ("HttpServletResponse", "getOutputStream"): "ServletOutputStream",
    ("ServletResponse", "getWriter"): "PrintWriter",
    ("ServletResponse", "getOutputStream"): "ServletOutputStream",
    ("HttpServletRequest", "getSession"): "HttpSession",
    ("HttpServletRequest", "getRequestDispatcher"): "RequestDispatcher",
    ("HttpServletRequest", "getCookies"): "Cookie",
    ("ServletRequest", "getRequestDispatcher"): "RequestDispatcher",
    ("Connection", "createStatement"): "Statement",
    ("Connection", "prepareStatement"): "PreparedStatement",
    ("Connection", "prepareCall"): "CallableStatement",
    ("DataSource", "getConnection"): "Connection",
    ("Runtime", "getRuntime"): "Runtime",
    ("ProcessBuilder", "command"): "ProcessBuilder",
    ("ProcessBuilder", "directory"): "ProcessBuilder",
    ("File", "toPath"): "Path",
    ("Paths", "get"): "Path",
    ("StringBuilder", "append"): "StringBuilder",
    ("StringBuffer", "append"): "StringBuffer",
}
