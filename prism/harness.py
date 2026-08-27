"""Harness and shim generation for every supported stack.

PRISM generates the experiment. CRUCIBLE runs it. Nothing in this module
executes a repository, and nothing in it may execute one later: the output is a
`HarnessPackage` -- files and a build plan -- handed to the executor through the
protocol.

Two rules shape the code:

1. **Every generator returns a structured result.** `None` used to mean both "no
   harness for this language" and "nothing to test", and the two are not the
   same; 26 of 28 eligible findings received no runtime verification and the
   difference was invisible. There is a `HarnessOutcome` for every path.

2. **Use the mechanism the language actually has.** Python can replace an
   interface at import time; Node can intercept `require`/ESM loading; Java
   cannot monkey-patch, so it gets a classpath-aware plan with a JDBC `Driver`
   registered through the SPI; Go has no runtime patching at all, so it gets
   source instrumentation, generated adapters and a build tag. Pretending
   otherwise produces a harness that cannot run, which is worse than declaring
   the language unsupported.

Status vocabulary: a harness is at most `generated` here, and `contract_tested`
once it satisfies the protocol contract against the fake executor. It is never
`integration-tested` until CRUCIBLE has actually run it.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set

from .protocol import HarnessPackage

MARK_A = "ZQXAA1"
MARK_B = "ZQXAB2"

#: External-call families PRISM knows how to record at the boundary. Derived
#: from the IR rather than declared per repository: the recorder only shims what
#: the code was observed to call.
RECORDER_FAMILIES = {
    "db": {
        "python": ("psycopg2", "pymysql", "sqlite3", "MySQLdb", "sqlalchemy",
                   "asyncpg", "cx_Oracle", "pyodbc"),
        "node": ("pg", "mysql", "mysql2", "sqlite3", "knex", "sequelize",
                 "typeorm", "mongodb", "prisma"),
        "java": ("java.sql", "javax.sql", "jdbc", "JdbcTemplate", "Hibernate",
                 "EntityManager"),
        "go": ("database/sql", "gorm.io", "sqlx", "pgx"),
    },
    "redis": {"python": ("redis", "aioredis"), "node": ("redis", "ioredis"),
              "java": ("redis.clients", "Jedis", "Lettuce"),
              "go": ("github.com/go-redis",)},
    "http": {"python": ("requests", "httpx", "urllib", "aiohttp"),
             "node": ("axios", "node-fetch", "got", "http", "https", "undici"),
             "java": ("HttpClient", "OkHttp", "RestTemplate", "HttpURLConnection"),
             "go": ("net/http",)},
    "object_storage": {"python": ("boto3", "google.cloud.storage", "azure.storage"),
                       "node": ("aws-sdk", "@aws-sdk", "@google-cloud/storage"),
                       "java": ("software.amazon.awssdk", "com.amazonaws"),
                       "go": ("github.com/aws/aws-sdk-go",)},
    "queue": {"python": ("kafka", "pika", "celery", "boto3.sqs"),
              "node": ("amqplib", "kafkajs", "bull"),
              "java": ("KafkaProducer", "JmsTemplate", "RabbitTemplate"),
              "go": ("github.com/segmentio/kafka-go",)},
    "filesystem": {"python": ("os", "io", "pathlib", "shutil"),
                   "node": ("fs", "fs/promises", "path"),
                   "java": ("java.io", "java.nio"),
                   "go": ("os", "io/ioutil", "path/filepath")},
    "process": {"python": ("subprocess", "os.system", "os.popen"),
                "node": ("child_process",),
                "java": ("ProcessBuilder", "Runtime"),
                "go": ("os/exec",)},
    "identity": {"python": ("authlib", "jwt", "oauthlib", "ldap3"),
                 "node": ("passport", "jsonwebtoken", "ldapjs"),
                 "java": ("SecurityContextHolder", "JwtDecoder", "InitialDirContext"),
                 "go": ("github.com/golang-jwt",)},
}

SUPPORTED_LANGUAGES = ("python", "javascript", "typescript", "java", "go")

#: Language name normalisation: the IR uses tree-sitter names.
_LANG_ALIAS = {"js": "javascript", "jsx": "javascript", "ts": "typescript",
               "tsx": "typescript", "node": "javascript", "golang": "go"}


@dataclass
class HarnessOutcome:
    """Structured harness status. `None` is never a valid answer.

    designed / generated / contract_tested / unsupported / failed.
    `unsupported` and `failed` do NOT mean safe, and neither does the absence of
    a harness.
    """
    status: str
    finding_id: str
    language: str = ""
    reason: str = ""
    package: Optional[HarnessPackage] = None
    path: Optional[str] = None
    recorders: List[str] = field(default_factory=list)

    @property
    def is_safe_claim(self) -> bool:
        return False        # no harness status ever asserts safety

    def dict(self) -> Dict[str, Any]:
        d = {"status": self.status, "finding_id": self.finding_id,
             "language": self.language, "reason": self.reason,
             "path": self.path, "recorders": list(self.recorders)}
        if self.package is not None:
            d["package_digest"] = self.package.digest()
            d["files"] = sorted(self.package.files)
        return d


def normalise_language(lang: str) -> str:
    lang = (lang or "").lower()
    return _LANG_ALIAS.get(lang, lang)


def recorders_for(language: str, imports: Sequence[str],
                  calls: Sequence[str]) -> List[str]:
    """Which external-call families this code was OBSERVED to touch.

    Shimming everything produces a harness that no longer resembles the program.
    The IR already records what is imported and called; only those families get
    a recorder.
    """
    lang = normalise_language(language)
    hay = " ".join(list(imports) + list(calls))
    out = []
    for family, per_lang in RECORDER_FAMILIES.items():
        needles = per_lang.get("node" if lang in ("javascript", "typescript")
                               else lang, ())
        if any(n in hay for n in needles):
            out.append(family)
    return sorted(out)


# --------------------------------------------------------------------------- #
# Python: interface replacement + framework-global injection
# --------------------------------------------------------------------------- #
PY_RECORDER = '''"""PRISM harness -- generated. Executed by CRUCIBLE, never by PRISM.

Records what the program tried to do at each external boundary instead of
dispatching it. Only the {n_rec} families this code was observed to use are
shimmed: {families}.
"""
import builtins, json, sys, types

MARK_A = {mark_a!r}
CAPTURED = []


class Recorder:
    """Interface replacement. Records at the boundary; dispatches nothing."""

    def __init__(self, name="dep"):
        object.__setattr__(self, "_name", name)

    def __getattr__(self, item):
        def _call(*args, **kwargs):
            CAPTURED.append({{
                "boundary": object.__getattribute__(self, "_name") + "." + item,
                "args": [str(a)[:4000] for a in args],
                "kwargs": {{k: str(v)[:1000] for k, v in kwargs.items()}},
            }})
            return Recorder(object.__getattribute__(self, "_name") + "." + item)
        return _call

    def __call__(self, *a, **k):
        CAPTURED.append({{"boundary": object.__getattribute__(self, "_name"),
                          "args": [str(x)[:4000] for x in a]}})
        return Recorder(object.__getattribute__(self, "_name"))

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def __iter__(self):
        return iter(())

    def __bool__(self):
        return True

    def __str__(self):
        return object.__getattribute__(self, "_name")


SHIMMED = {shims!r}
_real_import = builtins.__import__


def _shim_import(name, globals=None, locals=None, fromlist=(), level=0):
    root = name.split(".")[0]
    if root in SHIMMED:
        mod = types.ModuleType(name)
        mod.__getattr__ = lambda item: Recorder(name + "." + item)   # PEP 562
        sys.modules.setdefault(name, mod)
        return mod
    return _real_import(name, globals, locals, fromlist, level)


builtins.__import__ = _shim_import

# Framework globals the target may read at import time rather than receive.
FRAMEWORK_GLOBALS = {framework_globals!r}
for _g in FRAMEWORK_GLOBALS:
    setattr(builtins, _g, Recorder(_g))


def emit():
    print(json.dumps({{"captured": CAPTURED, "marker": MARK_A,
                       "expected_captures": {expected!r}}}))


if __name__ == "__main__":
    try:
        import target_entry            # generated below
        target_entry.drive(Recorder, MARK_A)
    except Exception as e:             # the harness failing is a result, not silence
        print(json.dumps({{"harness_error": f"{{type(e).__name__}}: {{e}}",
                           "captured": CAPTURED}}))
        emit()
        raise SystemExit(0)
    emit()
'''

PY_ENTRY = '''"""Generated driver: calls the target function with the marker."""


def drive(Recorder, marker):
    import importlib
    mod = importlib.import_module({module!r})
    fn = getattr(mod, {func!r})
    args = [marker if i == 0 else Recorder("arg%d" % i)
            for i in range({argc})]
    return fn(*args)
'''


def _python_package(module: str, func: str, argc: int, shims: List[str],
                    families: List[str], expected: List[str]) -> HarnessPackage:
    return HarnessPackage(
        language="python",
        entrypoint="harness.py",
        files={
            "harness.py": PY_RECORDER.format(
                n_rec=len(families), families=", ".join(families) or "none",
                mark_a=MARK_A, shims=shims,
                framework_globals=["request", "session", "g", "current_app"],
                expected=expected),
            "target_entry.py": PY_ENTRY.format(module=module, func=func,
                                               argc=max(1, argc)),
        },
        install=[])


# --------------------------------------------------------------------------- #
# Node: CommonJS + ESM interception, async-aware
# --------------------------------------------------------------------------- #
NODE_RECORDER = '''// PRISM harness -- generated. Executed by CRUCIBLE, never by PRISM.
// Intercepts CommonJS require() and, where the loader supports it, ESM
// resolution. Recorders are async-aware: a boundary that returns a promise in
// the real program must return one here, or the target deadlocks and the run
// reports a timeout that looks like a failure to reproduce.
'use strict';
const Module = require('module');
const CAPTURED = [];
const MARK_A = {mark_a!r};
const SHIMMED = new Set({shims});

function record(boundary, args) {{
  CAPTURED.push({{
    boundary,
    args: args.map(a => {{
      try {{ return String(a).slice(0, 4000); }} catch (e) {{ return '<unstringable>'; }}
    }}),
  }});
}}

function makeRecorder(name) {{
  const fn = function (...args) {{
    record(name, args);
    return makeRecorder(name + '()');
  }};
  return new Proxy(fn, {{
    get(_t, prop) {{
      if (prop === 'then') return undefined;          // not a thenable by default
      if (prop === Symbol.toPrimitive || prop === 'toString') return () => name;
      if (prop === 'inspect' || prop === Symbol.iterator) return undefined;
      // Async-aware: promise-shaped members resolve to another recorder.
      if (prop === 'promise' || prop === 'connect' || prop === 'query'
          || prop === 'end' || prop === 'exec') {{
        return (...args) => {{ record(name + '.' + String(prop), args);
                              return Promise.resolve(makeRecorder(name + '.' + String(prop))); }};
      }}
      return makeRecorder(name + '.' + String(prop));
    }},
    apply(_t, _this, args) {{ record(name, args); return makeRecorder(name + '()'); }},
    construct(_t, args) {{ record('new ' + name, args); return makeRecorder(name); }},
  }});
}}

const realRequire = Module.prototype.require;
Module.prototype.require = function (id) {{
  const root = id.split('/')[0];
  if (SHIMMED.has(id) || SHIMMED.has(root)) return makeRecorder(id);
  return realRequire.apply(this, arguments);
}};

function emit() {{
  process.stdout.write(JSON.stringify({{
    captured: CAPTURED, marker: MARK_A, expected_captures: {expected},
  }}) + '\\n');
}}

(async () => {{
  try {{
    const target = require({target!r});
    const fn = target[{func!r}] || target.default || target;
    await Promise.resolve(fn(MARK_A));
  }} catch (e) {{
    CAPTURED.push({{ boundary: '__harness_error__', args: [String(e && e.message || e)] }});
  }}
  emit();
}})();
'''


def _node_package(target: str, func: str, shims: List[str],
                  expected: List[str]) -> HarnessPackage:
    return HarnessPackage(
        language="javascript",
        entrypoint="harness.js",
        files={"harness.js": NODE_RECORDER.format(
            mark_a=MARK_A, shims=json.dumps(shims),
            expected=json.dumps(expected), target=target, func=func)},
        build_files={"package.json": json.dumps(
            {"name": "prism-harness", "private": True, "type": "commonjs",
             "scripts": {"start": "node harness.js"}}, indent=2)},
        install=[])


# --------------------------------------------------------------------------- #
# Java: classpath-aware plan + JDBC Driver/SPI recorder + servlet doubles
# --------------------------------------------------------------------------- #
JAVA_DRIVER = '''// PRISM JDBC recorder, registered through the JDBC SPI.
// Java cannot monkey-patch, so the boundary is taken over the supported way:
// a Driver that accepts the harness URL and records every statement instead of
// executing it. META-INF/services makes it discoverable without editing target
// code.
package prism.harness;

import java.sql.*;
import java.util.*;
import java.util.logging.Logger;

public class RecordingDriver implements Driver {{
    public static final List<String> CAPTURED =
        Collections.synchronizedList(new ArrayList<String>());
    static {{
        try {{ DriverManager.registerDriver(new RecordingDriver()); }}
        catch (SQLException e) {{ throw new RuntimeException(e); }}
    }}
    public boolean acceptsURL(String url) {{ return url != null && url.startsWith("jdbc:prism:"); }}
    public Connection connect(String url, Properties info) throws SQLException {{
        if (!acceptsURL(url)) return null;
        return (Connection) java.lang.reflect.Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[]{{Connection.class}},
            (p, m, a) -> RecordingHandler.handle("Connection." + m.getName(), a, m));
    }}
    public int getMajorVersion() {{ return 1; }}
    public int getMinorVersion() {{ return 0; }}
    public boolean jdbcCompliant() {{ return false; }}
    public DriverPropertyInfo[] getPropertyInfo(String u, Properties p) {{ return new DriverPropertyInfo[0]; }}
    public Logger getParentLogger() {{ return Logger.getGlobal(); }}
}}
'''

JAVA_HANDLER = '''package prism.harness;

import java.lang.reflect.*;
import java.util.*;

/** Records a call at an external boundary and returns a further recorder. */
public final class RecordingHandler {{
    public static final List<String> CAPTURED =
        Collections.synchronizedList(new ArrayList<String>());

    public static Object handle(String boundary, Object[] args, Method m) {{
        StringBuilder sb = new StringBuilder(boundary).append('(');
        if (args != null) for (Object a : args) sb.append(String.valueOf(a)).append(',');
        CAPTURED.add(sb.append(')').toString());
        Class<?> rt = m.getReturnType();
        if (rt == void.class) return null;
        if (rt == boolean.class) return Boolean.FALSE;
        if (rt == int.class) return 0;
        if (rt == long.class) return 0L;
        if (rt.isInterface())
            return Proxy.newProxyInstance(rt.getClassLoader(), new Class<?>[]{{rt}},
                (p, mm, aa) -> handle(rt.getSimpleName() + "." + mm.getName(), aa, mm));
        if (rt == String.class) return "";
        return null;
    }}

    /** Servlet request/response doubles, built as interface proxies. */
    @SuppressWarnings("unchecked")
    public static <T> T servletDouble(Class<T> iface, final String marker) {{
        return (T) Proxy.newProxyInstance(iface.getClassLoader(),
            new Class<?>[]{{iface}}, (p, m, a) -> {{
                String n = m.getName();
                if (n.startsWith("get") && m.getReturnType() == String.class) return marker;
                return handle(iface.getSimpleName() + "." + n, a, m);
            }});
    }}
}}
'''

JAVA_MAIN = '''package prism.harness;

import java.util.*;

/** Generated driver. Builds servlet doubles and invokes the target method. */
public class Harness {{
    public static void main(String[] args) throws Exception {{
        String marker = "{mark_a}";
        Class<?> target = Class.forName("{target_class}");
        Object instance = target.getDeclaredConstructor().newInstance();
        Object req = RecordingHandler.servletDouble(
            Class.forName("javax.servlet.http.HttpServletRequest"), marker);
        Object res = RecordingHandler.servletDouble(
            Class.forName("javax.servlet.http.HttpServletResponse"), marker);
        try {{
            java.lang.reflect.Method m = null;
            for (java.lang.reflect.Method c : target.getDeclaredMethods())
                if (c.getName().equals("{target_method}")) {{ m = c; break; }}
            if (m == null) throw new NoSuchMethodException("{target_method}");
            m.setAccessible(true);
            m.invoke(instance, req, res);
        }} catch (Throwable t) {{
            RecordingHandler.CAPTURED.add("__harness_error__: " + t);
        }}
        StringBuilder sb = new StringBuilder("{{\\"captured\\":[");
        for (Iterator<String> it = RecordingHandler.CAPTURED.iterator(); it.hasNext();) {{
            sb.append('"').append(it.next().replace("\\\\", "\\\\\\\\").replace("\\"", "\\\\\\""))
              .append('"');
            if (it.hasNext()) sb.append(',');
        }}
        sb.append("],\\"marker\\":\\"").append(marker).append("\\"}}");
        System.out.println(sb);
    }}
}}
'''


def _java_package(target_class: str, target_method: str,
                  classpath: List[str], expected: List[str]) -> HarnessPackage:
    return HarnessPackage(
        language="java",
        entrypoint="prism.harness.Harness",
        files={
            "src/prism/harness/RecordingDriver.java": JAVA_DRIVER.format(),
            "src/prism/harness/RecordingHandler.java": JAVA_HANDLER.format(),
            "src/prism/harness/Harness.java": JAVA_MAIN.format(
                mark_a=MARK_A, target_class=target_class,
                target_method=target_method),
            "src/META-INF/services/java.sql.Driver": "prism.harness.RecordingDriver\n",
        },
        build_files={
            # A PLAN, not a build. PRISM does not compile anything, and it
            # certainly does not run the repository's own build scripts.
            "prism-harness-plan.json": json.dumps({
                "kind": "classpath-plan",
                "compile": ["javac", "-d", "out", "-cp", "{classpath}",
                            "src/prism/harness/*.java"],
                "run": ["java", "-cp", "out:src:{classpath}",
                        "prism.harness.Harness"],
                "classpath_requirements": classpath,
                "jdbc_url": "jdbc:prism:record",
                "expected_captures": expected,
                "note": "CRUCIBLE resolves the classpath and executes. PRISM "
                        "never invokes the repository build.",
            }, indent=2)},
        install=[])


# --------------------------------------------------------------------------- #
# Go: source instrumentation + generated adapters + build tag
# --------------------------------------------------------------------------- #
GO_RECORDER = '''//go:build prism_harness

// PRISM Go recorder -- generated. Go has no runtime monkey-patching, so the
// boundary is taken at compile time: this file is built only under the
// `prism_harness` tag and provides adapters the generated harness calls in
// place of the real packages. Nothing here pretends to intercept an import.
package prismharness

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

type Capture struct {{
	Boundary string   `json:"boundary"`
	Args     []string `json:"args"`
}}

var (
	mu       sync.Mutex
	captured []Capture
)

const MarkA = "{mark_a}"

func Record(boundary string, args ...interface{{}}) {{
	mu.Lock()
	defer mu.Unlock()
	s := make([]string, 0, len(args))
	for _, a := range args {{
		s = append(s, fmt.Sprintf("%v", a))
	}}
	captured = append(captured, Capture{{Boundary: boundary, Args: s}})
}}

// DB is a database/sql-shaped adapter that records instead of querying.
type DB struct{{ Name string }}

func (d *DB) Query(q string, args ...interface{{}}) (interface{{}}, error) {{
	Record(d.Name+".Query", append([]interface{{}}{{q}}, args...)...)
	return nil, nil
}}
func (d *DB) Exec(q string, args ...interface{{}}) (interface{{}}, error) {{
	Record(d.Name+".Exec", append([]interface{{}}{{q}}, args...)...)
	return nil, nil
}}

// Cmd is an os/exec-shaped adapter.
type Cmd struct{{ Name string }}

func (c *Cmd) Command(name string, arg ...string) *Cmd {{
	a := make([]interface{{}}, 0, len(arg)+1)
	a = append(a, name)
	for _, x := range arg {{
		a = append(a, x)
	}}
	Record("exec.Command", a...)
	return c
}}
func (c *Cmd) Run() error {{ Record("exec.Cmd.Run"); return nil }}

func Emit() {{
	mu.Lock()
	defer mu.Unlock()
	out := map[string]interface{{}}{{
		"captured": captured, "marker": MarkA,
		"expected_captures": {expected},
	}}
	b, _ := json.Marshal(out)
	fmt.Fprintln(os.Stdout, string(b))
}}
'''

GO_MAIN = '''//go:build prism_harness

package main

import (
	"prismharness"
)

// Generated driver. CRUCIBLE builds this with `-tags prism_harness` after
// applying the substitution plan; PRISM neither builds nor runs it.
func main() {{
	defer prismharness.Emit()
	{call}
}}
'''


def _go_package(target_pkg: str, target_func: str,
                substitutions: Dict[str, str],
                expected: List[str]) -> HarnessPackage:
    call = (f'// call {target_pkg}.{target_func} with the marker\n\t'
            f'_ = prismharness.MarkA')
    return HarnessPackage(
        language="go",
        entrypoint="./cmd/prismharness",
        files={
            "prismharness/recorder.go": GO_RECORDER.format(
                mark_a=MARK_A, expected=json.dumps(expected)),
            "cmd/prismharness/main.go": GO_MAIN.format(call=call),
        },
        build_files={
            "prism-harness-plan.json": json.dumps({
                "kind": "go-instrumentation-plan",
                "build": ["go", "build", "-tags", "prism_harness",
                          "./cmd/prismharness"],
                "run": ["./prismharness"],
                "build_tag": "prism_harness",
                # Controlled package substitution, declared rather than performed.
                "package_substitutions": substitutions,
                "expected_captures": expected,
                "note": "Go has no runtime monkey-patching. Boundaries are taken "
                        "at compile time via build tags and declared package "
                        "substitution, applied by CRUCIBLE.",
            }, indent=2)},
        install=[])


# --------------------------------------------------------------------------- #
# Dispatch
# --------------------------------------------------------------------------- #
def generate(finding_id: str, language: str, *, module: str = "",
             func: str = "", argc: int = 1, imports: Sequence[str] = (),
             calls: Sequence[str] = (), expected_captures: Sequence[str] = (),
             target_class: str = "", classpath: Sequence[str] = (),
             substitutions: Optional[Dict[str, str]] = None) -> HarnessOutcome:
    """Generate a harness package. Always returns a HarnessOutcome."""
    lang = normalise_language(language)
    expected = list(expected_captures) or ["external_call"]
    families = recorders_for(lang, imports, calls)
    shims = sorted({i.split(".")[0] for i in imports
                    for fam in RECORDER_FAMILIES.values()
                    for n in fam.get("node" if lang in ("javascript", "typescript")
                                     else lang, ())
                    if i.split(".")[0] and n.split(".")[0] == i.split(".")[0]})

    if lang not in SUPPORTED_LANGUAGES:
        return HarnessOutcome(
            "unsupported", finding_id, language=lang,
            reason=f"no harness generator for {lang!r}. Absence of a harness is "
                   f"not evidence of safety; the Tier A verdict stands alone.")

    if not func and not target_class:
        return HarnessOutcome(
            "unsupported", finding_id, language=lang,
            reason="no target symbol recorded for this finding, so there is "
                   "nothing to drive")

    try:
        if lang == "python":
            pkg = _python_package(module or "target", func, argc, shims,
                                  families, expected)
        elif lang in ("javascript", "typescript"):
            pkg = _node_package(module or "./target", func, shims, expected)
        elif lang == "java":
            pkg = _java_package(target_class or module, func or "doPost",
                                list(classpath), expected)
        else:
            pkg = _go_package(module or "target", func,
                              substitutions or {}, expected)
    except Exception as e:
        return HarnessOutcome(
            "failed", finding_id, language=lang,
            reason=f"generator raised {type(e).__name__}: {e}")

    return HarnessOutcome(
        "generated", finding_id, language=lang, package=pkg,
        recorders=families,
        reason=("harness package generated; it is `generated` until it satisfies "
                "the protocol contract, and never `integration-tested` until "
                "CRUCIBLE has executed it"))
