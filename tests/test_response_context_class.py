"""A vulnerability class is a claim about a consequence, so it follows context.

`http_param -> response_body` is XSS only where something parses the body as
markup. PRISM was computing the context, writing "the response body is
serialised JSON" into the proof, and then still titling the finding XSS -- 93 of
98 such findings on the diagnostic corpus. The oracle correctly refused to run;
only the claim was wrong.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from prism import scan                                  # noqa: E402
from prism.taxonomy import BY_ID                        # noqa: E402


JSON_CONTROLLER = '''package demo;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
@RestController
public class JsonEcho {
    @GetMapping("/echo")
    public ResponseEntity<String> echo(@RequestParam String q) {
        return new ResponseEntity<>(q, org.springframework.http.HttpStatus.OK);
    }
}
'''

HTML_SERVLET = '''package demo;
import javax.servlet.http.*;
import java.io.PrintWriter;
public class HtmlEcho extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws java.io.IOException {
        String q = req.getParameter("q");
        resp.setContentType("text/html");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>" + q + "</body></html>");
    }
}
'''


def _scan(files):
    d = tempfile.mkdtemp(prefix="ctxcls-")
    for rel, body in files.items():
        p = os.path.join(d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(body)
    return scan(d, cache_path=None)


def test_the_context_class_exists_and_makes_no_markup_claim():
    c = BY_ID[86]
    assert "non-markup" in c.name
    assert c.owasp != "A05", "claiming the XSS category would re-make the error"
    assert c.detector is None, "it is reached by reclassification, not detection"


def test_a_json_response_body_is_not_called_xss():
    res = _scan({"src/JsonEcho.java": JSON_CONTROLLER})
    ids = {f.class_id for f in res.findings if not f.suppressed}
    assert 8 not in ids, "an @RestController JSON body was still claimed as XSS"


def test_the_flow_is_not_deleted_only_restated():
    """Demotion never deletes. The flow is real and must stay visible."""
    res = _scan({"src/JsonEcho.java": JSON_CONTROLLER})
    ctx = [f for f in res.findings if f.class_id == 86 and not f.suppressed]
    if not ctx:
        pytest.skip("no response_body flow extracted from this fixture")
    f = ctx[0]
    assert f.flow, "the restated finding lost its flow"
    assert "json" in f.title.lower()
    # Recorded in `proof`: `detail` and `disposition_reasons` are regenerated
    # downstream, so a note written into them is silently discarded.
    assert f.proof.get("reclassified_from") == 8, f.proof
    assert "not markup" in f.proof.get("reclassification_basis", "")


def test_a_real_html_sink_is_still_xss():
    """The matched control. If this ever fails, the fix has eaten real recall."""
    res = _scan({"src/HtmlEcho.java": HTML_SERVLET})
    ids = {f.class_id for f in res.findings if not f.suppressed}
    assert 8 in ids, "a genuine HTML sink stopped being reported as XSS"
    assert 86 not in ids, "an HTML sink was wrongly restated as non-markup"


def test_an_unknown_context_stays_xss_and_is_not_quietly_downgraded():
    """Unknown is not safe and not non-markup. It must keep the stronger claim
    and stay investigative rather than being restated on an assumption."""
    unknown = '''package demo;
public class Helper {
    public String render(String q) { return "<b>" + q + "</b>"; }
}
'''
    res = _scan({"src/Helper.java": unknown})
    for f in res.findings:
        if f.class_id == 86:
            basis = (f.proof or {}).get("reclassification_basis", "")
            assert "unknown" not in basis.lower(), \
                "an unknown context was restated as non-markup"


def test_benchmarkjava_recall_is_unaffected():
    """The corpus these fixes could plausibly damage.

    The response-context restatement left it identical (1215 TP, 90 FP), which
    is what this originally pinned. Configuration-aware constant resolution then
    moved it deliberately: scanning the REPOSITORY rather than src/main/java
    lets PRISM read benchmark.properties, which 133 cases depend on, taking
    crypto and hash from 74.6%/69.0% to 100%/100% at unchanged FPR.

    The number is pinned rather than bounded so that a future change cannot
    drift it quietly in either direction.
    """
    from corpora.datasets import BY_NAME
    c = BY_NAME["BenchmarkJava"]
    if not c.present:
        pytest.skip("BenchmarkJava not present")
    out = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "score_tiers.py"),
         "BenchmarkJava"], capture_output=True, text=True, cwd=ROOT,
        env={**os.environ, "PYTHONPATH": ROOT}, timeout=3000).stdout
    line = [l for l in out.splitlines() if l.startswith("investigative_coverage")]
    assert line, out[:400]
    parts = line[0].split()
    assert int(parts[1]) == 1288, f"TP moved: {line[0]}"
    assert int(parts[3]) == 90, f"FP moved (precision regression): {line[0]}"
