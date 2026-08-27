"""The IR cache must not change what a scan reports.

`prism scan --cache` is advertised as "incremental runs cost ~nothing". That is
only true if a cache hit rebuilds the same IR the extractor produced. It did
not: `_rehydrate` restored 22 of the 23 SecurityFacts fields and dropped
`objects`, the sole carrier for absence-at-object-granularity. The measurable
consequence on VulnerableApp (`--include 'src/main/java/**'`) was:

    cold cache  ->  92 active findings, class 28 = 4
    warm cache  ->  88 active findings, class 28 = 0

Class 28 is a BLOCKING class, so a warm cache silently stopped gating a build on
cookie security attributes. Nothing failed; the findings just were not there.

Two tests, deliberately at different altitudes:

  * a structural one that fails for ANY field a future edit forgets, so this
    class of bug cannot recur field by field;
  * a behavioural one that asserts cold and warm scans of the same tree agree,
    which is the property users actually depend on.
"""
from __future__ import annotations

import dataclasses
import json
import os
import tempfile

from prism import extract
from prism.model import Loc, ObjectUse, SecurityFacts
from prism.pipeline import IRCache, _rehydrate, scan


def _populated_facts() -> SecurityFacts:
    """SecurityFacts with every list field non-empty, built through the real
    extractor so the shapes are the ones the cache actually stores."""
    src = b"""
package demo;
import org.springframework.web.bind.annotation.*;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;
import java.security.MessageDigest;

@RestController
public class Demo {
    private static final String KEY = "AKIAIOSFODNN7EXAMPLE";

    @PostMapping("/x")
    public String x(@RequestParam String q, HttpServletResponse response) throws Exception {
        Cookie c = new Cookie("sid", q);
        c.setPath("/");
        response.addCookie(c);
        MessageDigest.getInstance("MD5");
        try { Runtime.getRuntime().exec("ls " + q); } catch (Exception e) { throw e; }
        return q;
    }
}
"""
    f = extract.extract_source("demo/Demo.java", src)
    assert f is not None
    return f


def _every_field_populated() -> SecurityFacts:
    """SecurityFacts with EVERY list field non-empty.

    The first version of this guard used only what the extractor happened to
    produce, and compared fields with `if before.get(n) and not after.get(n)`.
    That silently exempts any field the fixture leaves empty -- so when
    `response_headers` was added and not rehydrated, this test passed. A guard
    that only checks the fields you remembered to exercise is the same class of
    mistake as the bug it is guarding against.

    Every field is now filled explicitly, so the guard is total.
    """
    import dataclasses
    from prism import model as M
    f = _populated_facts()
    defaults = {
        "symbols": M.Symbol(id="s", name="n", qualified="q", loc=Loc("f", 1)),
        "sources": M.Source(id="s", kind="http_param", expr="e", loc=Loc("f", 1)),
        "sinks": M.Sink(id="s", kind="sql", callee="c", expr="e", loc=Loc("f", 1)),
        "flows": M.Flow(id="s", source_id="a", sink_id="b", sink_kind="sql",
                        loc=Loc("f", 1)),
        "guards": M.Guard(id="s", kind="authz", mechanism="m", loc=Loc("f", 1)),
        "crypto": M.CryptoUse(id="s", algorithm="aes", loc=Loc("f", 1)),
        "secrets": M.SecretCandidate(id="s", name="n", value_preview="***",
                                     entropy=1.0, loc=Loc("f", 1)),
        "exceptions": M.ExceptionHandler(id="s", loc=Loc("f", 1)),
        "state": M.StateUse(id="s", loc=Loc("f", 1), kind="field"),
        "config": M.ConfigFact(id="s", file="f", key="k", value="v"),
        "deps": M.Dependency(name="d", version="1", ecosystem="maven",
                             file="pom.xml"),
        "objects": M.ObjectUse(id="s", var="v", type="Cookie", loc=Loc("f", 1),
                               commit_loc=Loc("f", 2)),
        "framework_evidence": M.FrameworkEvidence(
            framework="spring", file="f", mechanism="import"),
        "response_headers": M.ResponseHeaderWrite(
            id="s", name="x-frame-options", value="DENY", loc=Loc("f", 1)),
        "data_labels": "PII", "imports": "org.springframework",
        "frameworks": "spring", "unresolved": "x", "notes": "n",
    }
    for fld in dataclasses.fields(SecurityFacts):
        if fld.name in defaults and not getattr(f, fld.name):
            setattr(f, fld.name, [defaults[fld.name]])
        elif fld.name in defaults:
            getattr(f, fld.name).append(defaults[fld.name])
    return f


def test_rehydrate_restores_every_securityfacts_field():
    """Structural guard: no field of SecurityFacts may be dropped by the cache.

    This is the test that would have caught the `objects` omission -- and, once
    strengthened to populate every field, the `response_headers` omission too.
    """
    f = _every_field_populated()
    before = f.to_json()
    after = _rehydrate(json.loads(json.dumps(before))).to_json()

    names = [fld.name for fld in dataclasses.fields(SecurityFacts)]
    unexercised = [n for n in names
                   if isinstance(getattr(f, n, None), list) and not before.get(n)]
    assert not unexercised, (
        f"fields {unexercised} are empty in the fixture, so this guard would "
        f"not notice them being dropped. Populate them in _every_field_populated().")
    dropped = [n for n in names if before.get(n) and not after.get(n)]
    assert not dropped, (
        f"IR cache drops {dropped} on rehydrate. A cache hit would produce "
        f"different findings from a cold run. Add them to _rehydrate()."
    )
    for n in names:
        assert before.get(n) == after.get(n), f"field {n!r} changed across the cache round trip"


def test_objects_survive_the_cache_specifically():
    """Named regression for the field that was actually lost.

    ObjectUse carries `loc` and an optional `commit_loc`; both must come back as
    Loc objects, not dicts, or `missing()` and the class-28 detector break in
    ways the structural test above would not notice.
    """
    f = _populated_facts()
    assert f.objects, "fixture must produce at least one ObjectUse for this test to mean anything"
    back = _rehydrate(json.loads(json.dumps(f.to_json())))
    assert len(back.objects) == len(f.objects)
    for o in back.objects:
        assert isinstance(o, ObjectUse)
        assert isinstance(o.loc, Loc)
        assert o.commit_loc is None or isinstance(o.commit_loc, Loc)
    assert [o.methods for o in back.objects] == [o.methods for o in f.objects]
    assert [o.method_args for o in back.objects] == [o.method_args for o in f.objects]


def test_cold_and_warm_scans_agree():
    """Behavioural guard: the property a user depends on.

    Scans the same tree twice with the same cache file and asserts the visible
    findings are identical. Before the fix this failed with 4 class-28 findings
    present cold and absent warm.
    """
    with tempfile.TemporaryDirectory() as d:
        repo = os.path.join(d, "repo")
        os.makedirs(repo)
        with open(os.path.join(repo, "Demo.java"), "wb") as fh:
            fh.write(b"""
package demo;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;
import org.springframework.web.bind.annotation.*;

@RestController
public class Demo {
    @PostMapping("/x")
    public String x(@RequestParam String q, HttpServletResponse response) {
        Cookie c = new Cookie("sid", q);
        c.setPath("/");
        response.addCookie(c);
        return "ok";
    }
}
""")
        cache = os.path.join(d, "ir.json")

        cold = scan(repo, cache_path=cache, prove_findings=False)
        assert cold.stats["cache_hits"] == 0, "first run must be cold"

        warm = scan(repo, cache_path=cache, prove_findings=False)
        assert warm.stats["cache_hits"] > 0, "second run must actually hit the cache"

        def visible(res):
            return sorted((f.class_id, f.title, f.loc.file, f.loc.line)
                          for f in res.findings if not f.suppressed)

        assert visible(cold) == visible(warm), (
            "a warm cache changed the findings: "
            f"cold={len(visible(cold))} warm={len(visible(warm))}"
        )
