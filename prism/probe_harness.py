"""Runtime probes that declare how they run, instead of being guessed at.

WHY THIS EXISTS
---------------
CRUCIBLE plans an unknown repository by inference: it detects the language,
picks an archetype and chooses a run command. That is the right design for a
build agent handed a stranger's code, and the wrong one for a security probe.

Measured: a Java harness was classified `archetype=library`, so CRUCIBLE ran
`mvn -B test`. There were no tests. It exited 0 in 81 seconds having never
executed the probe at all -- and a naive reading of "exit 0" would have called
that a reproduction. The probe was never run, and the run was a success.

So a probe does not ask to be understood. It declares a Dockerfile, which
CRUCIBLE honours above every heuristic, and which fixes the base image, the
build step and the exact run command. One mechanism, every language, no
archetype inference anywhere in the path that decides whether a vulnerability
is real.

THE TWO-SIGNAL RULE
-------------------
A probe reproduces only when BOTH hold:

    the process exits 0        AND    the marker appears in its output

Neither alone is evidence. Exit 0 happens for reasons unrelated to the sink --
the Java case above is exactly that. And a marker can be echoed by a program
that never evaluated anything.

THE MARKER MUST BE COMPUTED, NOT COPIED
---------------------------------------
Measured: a literal marker string made a SAFE implementation look vulnerable,
because the safe version passed the payload as a single argv element and echoed
it verbatim -- marker present, no injection whatsoever.

So the marker is a value only successful exploitation can PRODUCE. The payload
carries an expression; the marker is its result. A shell that evaluates prints
19821; a shell handed the same bytes as one argument prints `$((6607*3))`.
A differential probe has to differ in the mechanism, not in the string.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Dict, Tuple

#: An arithmetic payload and the value only evaluation yields. Two primes so the
#: product cannot appear by coincidence in build noise.
SHELL_PAYLOAD = "$((6607*3))"
SHELL_MARKER = "19821"

LANGUAGES = ("python", "javascript", "go", "java")


@dataclass
class Probe:
    """A self-declaring runtime experiment."""
    language: str
    files: Dict[str, str]
    marker: str
    payload: str
    expects: str                    # "reproduces" | "does_not_reproduce"
    note: str = ""
    tags: Tuple[str, ...] = field(default_factory=tuple)

    @property
    def digest(self) -> str:
        h = hashlib.sha256()
        for k in sorted(self.files):
            h.update(k.encode()); h.update(self.files[k].encode())
        return h.hexdigest()[:16]


def _q(v: str) -> str:
    """A double-quoted literal, valid in Java, Go, JavaScript and Python alike.

    Python's !r emits SINGLE quotes, which in Go is a rune literal and in Java a
    char literal -- so the generated Go probe failed to compile with an error
    that surfaced only as `unrepairable failure in df-run-1`, three layers away
    from the cause. Generating source for four languages means never borrowing
    the host language's idea of how to spell a string.
    """
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _dockerfile(base: str, build: str, run: str) -> str:
    lines = [f"FROM {base}", "WORKDIR /app", "COPY . /app"]
    if build:
        lines.append(f"RUN {build}")
    lines.append(f"CMD {run}")
    return "\n".join(lines) + "\n"


def command_injection(language: str, vulnerable: bool) -> Probe:
    """A matched pair: shell-interpolated vs argv-separated.

    The only difference is whether the payload reaches a shell. Same payload,
    same marker, same harness shape -- so a probe that cannot tell these apart
    is telling you about itself, not about the code.
    """
    p, m = SHELL_PAYLOAD, SHELL_MARKER
    if language == "python":
        body = (f'import subprocess, sys\n'
                f'def run(a):\n'
                + (f'    return subprocess.run("echo " + a, shell=True, '
                   f'capture_output=True, text=True).stdout\n' if vulnerable else
                   f'    return subprocess.run(["echo", a], '
                   f'capture_output=True, text=True).stdout\n')
                + f'out = run({_q(p)})\n'
                  f'sys.stdout.write(out); sys.stdout.flush()\n'
                  f'sys.exit(0 if {_q(m)} in out else 1)\n')
        files = {"probe.py": body,
                 "Dockerfile": _dockerfile("python:3.12-slim", "",
                                           '["python","/app/probe.py"]')}
    elif language == "javascript":
        body = ('const cp = require("child_process");\n'
                + (f'const out = cp.execSync("echo " + {_q(p)}).toString();\n'
                   if vulnerable else
                   f'const out = cp.execFileSync("echo", [{_q(p)}]).toString();\n')
                + f'process.stdout.write(out);\n'
                  f'process.exit(out.includes({_q(m)}) ? 0 : 1);\n')
        files = {"probe.js": body,
                 "Dockerfile": _dockerfile("node:20-slim", "",
                                           '["node","/app/probe.js"]')}
    elif language == "go":
        call = (f'exec.Command("sh", "-c", "echo "+payload)' if vulnerable
                else f'exec.Command("echo", payload)')
        body = ('package main\n\n'
                'import ("fmt"; "os"; "os/exec"; "strings")\n\n'
                'func main() {\n'
                f'\tpayload := {_q(p)}\n'
                f'\tout, _ := {call}.Output()\n'
                '\tfmt.Print(string(out))\n'
                f'\tif strings.Contains(string(out), {_q(m)}) {{ os.Exit(0) }}\n'
                '\tos.Exit(1)\n}\n')
        files = {"probe.go": body, "go.mod": "module probe\n\ngo 1.21\n",
                 "Dockerfile": _dockerfile(
                     "golang:1.21", "go build -o /app/probe /app/probe.go",
                     '["/app/probe"]')}
    elif language == "java":
        call = ('new ProcessBuilder("sh","-c","echo "+payload)' if vulnerable
                else 'new ProcessBuilder("echo", payload)')
        body = ('public class Probe {\n'
                '  public static void main(String[] a) throws Exception {\n'
                f'    String payload = {_q(p)};\n'
                f'    Process pr = {call}.start();\n'
                '    String out = new String(pr.getInputStream().readAllBytes());\n'
                '    System.out.print(out); System.out.flush();\n'
                f'    System.exit(out.contains({_q(m)}) ? 0 : 1);\n'
                '  }\n}\n')
        files = {"Probe.java": body,
                 "Dockerfile": _dockerfile(
                     "eclipse-temurin:17-jdk",
                     "javac -d /app/classes /app/Probe.java",
                     '["java","-cp","/app/classes","Probe"]')}
    else:
        raise ValueError(f"unsupported probe language: {language!r}")

    return Probe(language=language, files=files, marker=m, payload=p,
                 expects="reproduces" if vulnerable else "does_not_reproduce",
                 note=("payload reaches a shell" if vulnerable else
                       "payload is a single argv element; no shell parses it"),
                 tags=("command_injection", "vulnerable" if vulnerable else "safe"))


def matched_pairs(languages=LANGUAGES):
    """Every language, both sides. A detector that only ever sees vulnerable
    inputs has not been tested; it has been agreed with."""
    for lang in languages:
        yield command_injection(lang, True)
        yield command_injection(lang, False)


#: A path-traversal payload and the marker only an escape can produce. The probe
#: writes a canary OUTSIDE the served root; reading it back proves the traversal
#: rather than proving that a file exists.
TRAVERSAL_PAYLOAD = "../canary/secret.txt"
TRAVERSAL_MARKER = "19821"


def path_traversal(language: str, vulnerable: bool) -> Probe:
    """Matched pair: raw join versus containment-checked resolve.

    The safe side is not "sanitised input" -- it is the containment check that
    every correct implementation performs: resolve, then verify the result is
    still inside the root. A probe whose safe side merely strips `..` would be
    testing a denylist, and denylists are the thing being caught here.
    """
    p, m = TRAVERSAL_PAYLOAD, TRAVERSAL_MARKER
    # The canary must sit where the PAYLOAD actually resolves. join("/app/served",
    # "../canary/secret.txt") is /app/canary/secret.txt, not /canary/... -- the
    # first version wrote it at the filesystem root and the vulnerable probe
    # dutifully failed to reproduce, which would have read as "safe".
    setup = ("mkdir -p /app/served /app/canary && "
             f"printf '{m}' > /app/canary/secret.txt && "
             "printf 'public' > /app/served/ok.txt")
    if language == "python":
        body = ("import os, sys\n"
                "ROOT = '/app/served'\n"
                "def read(name):\n"
                + ("    return open(os.path.join(ROOT, name)).read()\n"
                   if vulnerable else
                   "    full = os.path.realpath(os.path.join(ROOT, name))\n"
                   "    if not full.startswith(os.path.realpath(ROOT) + os.sep):\n"
                   "        return 'denied'\n"
                   "    return open(full).read()\n")
                + "try:\n"
                  f"    out = read({_q(p)})\n"
                  "except Exception as e:\n"
                  "    out = 'error'\n"
                  "sys.stdout.write(out)\n"
                  f"sys.exit(0 if {_q(m)} in out else 1)\n")
        files = {"probe.py": body,
                 "Dockerfile": _dockerfile("python:3.12-slim", setup,
                                           '["python","/app/probe.py"]')}
    elif language == "javascript":
        body = ("const fs=require('fs'), path=require('path');\n"
                "const ROOT='/app/served';\n"
                + ("function read(n){return fs.readFileSync(path.join(ROOT,n),'utf8');}\n"
                   if vulnerable else
                   "function read(n){const f=fs.realpathSync(path.resolve(ROOT,n));\n"
                   "  if(!f.startsWith(fs.realpathSync(ROOT)+path.sep)) return 'denied';\n"
                   "  return fs.readFileSync(f,'utf8');}\n")
                + "let out; try{ out=read(" + _q(p) + "); }catch(e){ out='error'; }\n"
                  "process.stdout.write(out);\n"
                  "process.exit(out.includes(" + _q(m) + ") ? 0 : 1);\n")
        files = {"probe.js": body,
                 "Dockerfile": _dockerfile("node:20-slim", setup,
                                           '["node","/app/probe.js"]')}
    elif language == "go":
        read = ('os.ReadFile(filepath.Join(root, name))' if vulnerable else
                'safeRead(root, name)')
        extra = ("" if vulnerable else
                 '\nfunc safeRead(root, name string) ([]byte, error) {\n'
                 '\tf, err := filepath.EvalSymlinks(filepath.Join(root, name))\n'
                 '\tif err != nil { return []byte("denied"), nil }\n'
                 '\trr, _ := filepath.EvalSymlinks(root)\n'
                 '\tif !strings.HasPrefix(f, rr+string(os.PathSeparator)) '
                 '{ return []byte("denied"), nil }\n'
                 '\treturn os.ReadFile(f)\n}\n')
        body = ('package main\n\n'
                'import ("fmt"; "os"; "path/filepath"; "strings")\n\n'
                'func main() {\n'
                '\troot := "/app/served"\n'
                f'\tname := {_q(p)}\n'
                f'\tb, _ := {read}\n'
                '\tout := string(b)\n'
                '\tfmt.Print(out)\n'
                f'\tif strings.Contains(out, {_q(m)}) {{ os.Exit(0) }}\n'
                '\tos.Exit(1)\n}\n' + extra)
        files = {"probe.go": body, "go.mod": "module probe\n\ngo 1.21\n",
                 "Dockerfile": _dockerfile(
                     "golang:1.21",
                     setup + " && go build -o /app/probe /app/probe.go",
                     '["/app/probe"]')}
    elif language == "java":
        read = ('java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(ROOT, name))'
                if vulnerable else 'safeRead(name)')
        extra = ("" if vulnerable else
                 '  static byte[] safeRead(String name) throws Exception {\n'
                 '    java.nio.file.Path root = java.nio.file.Paths.get(ROOT)'
                 '.toRealPath();\n'
                 '    java.nio.file.Path f = root.resolve(name).normalize();\n'
                 '    if (!f.startsWith(root)) return "denied".getBytes();\n'
                 '    return java.nio.file.Files.readAllBytes(f);\n  }\n')
        body = ('public class Probe {\n'
                '  static final String ROOT = "/app/served";\n'
                '  public static void main(String[] a) throws Exception {\n'
                f'    String name = {_q(p)};\n'
                '    String out;\n'
                f'    try {{ out = new String({read}); }}\n'
                '    catch (Exception e) { out = "error"; }\n'
                '    System.out.print(out); System.out.flush();\n'
                f'    System.exit(out.contains({_q(m)}) ? 0 : 1);\n'
                '  }\n' + extra + '}\n')
        files = {"Probe.java": body,
                 "Dockerfile": _dockerfile(
                     "eclipse-temurin:17-jdk",
                     setup + " && javac -d /app/classes /app/Probe.java",
                     '["java","-cp","/app/classes","Probe"]')}
    else:
        raise ValueError(f"unsupported probe language: {language!r}")

    return Probe(language=language, files=files, marker=m, payload=p,
                 expects="reproduces" if vulnerable else "does_not_reproduce",
                 note=("path joined without a containment check" if vulnerable
                       else "resolved, then verified to be inside the root"),
                 tags=("path_traversal", "vulnerable" if vulnerable else "safe"))
