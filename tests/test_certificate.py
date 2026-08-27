"""Coverage certificates: pinned, verifiable, diffable.

The certificate -- not the findings list -- is the product artifact. A findings
list answers "what did you find"; a certificate answers "what did you look at,
with what evidence, and what did you not look at", which is the only thing that
makes an empty result meaningful.
"""
import json
import os

import pytest

from prism import certificate as C
from prism import report, scan
from prism.taxonomy import TAXONOMY

#: >= 16 bytes: finalise() refuses a short key, because a short key
#: makes the signature decorative and a reader treats it as provenance.
KEY = b"test-key-with-enough-entropy"


@pytest.fixture(scope="module")
def cert():
    r = scan("fixtures/polyrepo", cache_path=None)
    return C.finalise(report.certificate(r), r, key=KEY)


# --------------------------------------------------------------------------- #
# Completeness: exactly one state per class, for all 86
# --------------------------------------------------------------------------- #
def test_every_class_appears_exactly_once(cert):
    ids = [c["id"] for c in cert["classes"]]
    assert len(ids) == len(TAXONOMY) == 86
    assert len(set(ids)) == len(ids)
    assert set(ids) == {v.id for v in TAXONOMY}


def test_every_class_has_a_declared_state(cert):
    for c in cert["classes"]:
        assert c["status"] in C.CLASS_STATES, (c["id"], c["status"])


def test_analysed_means_analysed_with_no_finding(cert):
    """`analysed` was overloaded to also mean 'found something', which left the
    certificate unable to express the four required states."""
    for c in cert["classes"]:
        if c["status"] == "analysed":
            assert c["findings"] == 0, c
        if c["findings"] > 0:
            assert c["status"] == "findings", c


def test_every_class_states_a_reason_or_has_findings(cert):
    for c in cert["classes"]:
        assert c["reason"] or c["findings"] > 0, c


def test_partial_and_runtime_classes_carry_uncertainty(cert):
    for c in cert["classes"]:
        if c["status"] == "runtime-required":
            assert c["uncertainty"], c
            assert any("executor_unavailable" in u for u in c["uncertainty"])


# --------------------------------------------------------------------------- #
# Version pinning
# --------------------------------------------------------------------------- #
def test_certificate_pins_every_version_that_could_change_a_verdict(cert):
    v = cert["versions"]
    for k in ("prism", "rule_set", "ir_schema", "extractor", "taxonomy",
              "query_engine", "oracles", "protocol", "executor", "model",
              "benchmark"):
        assert k in v, f"certificate does not pin {k}"


def test_executor_state_is_recorded_as_unavailable(cert):
    assert cert["versions"]["executor"]["status"] == "executor_unavailable"


def test_model_state_is_contract_tested_with_zero_real_calls(cert):
    m = cert["versions"]["model"]
    assert m["real_calls"] == 0
    assert m["provider_state"] == "contract_tested"


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #
def test_certificate_verifies(cert):
    assert C.verify(cert, KEY) == []


def test_verification_recomputes_rather_than_trusting_the_stored_digest(cert):
    t = json.loads(json.dumps(cert))
    t["classes"][0]["status"] = "not-applicable"
    problems = C.verify(t, KEY)
    assert any("altered" in p for p in problems)


def test_a_self_consistent_forgery_still_fails_the_signature(cert):
    t = json.loads(json.dumps(cert))
    t["classes"][0]["findings"] = 999
    t["classes"][0]["status"] = "findings"
    body = {k: v for k, v in t.items() if k not in ("digest", "signature")}
    t["digest"] = C.digest(body)          # recompute so the digest matches
    problems = C.verify(t, KEY)
    assert any("signature" in p for p in problems), problems


def test_missing_signature_with_a_key_is_a_problem(cert):
    t = json.loads(json.dumps(cert))
    t.pop("signature")
    t["digest"] = C.digest({k: v for k, v in t.items() if k != "digest"})
    assert any("unsigned" in p for p in C.verify(t, KEY))


def test_unsigned_certificate_is_still_hash_verifiable():
    r = scan("fixtures/polyrepo", cache_path=None)
    c = C.finalise(report.certificate(r), r)
    # An unsigned certificate now carries an explicit signature block saying the
    # signature proves nothing, rather than omitting the field and leaving a
    # reader to guess whether signing was attempted.
    assert c["signature"]["alg"] == "none"
    assert C.verify(c) == []


def test_duplicate_class_is_rejected(cert):
    t = json.loads(json.dumps(cert))
    t["classes"].append(dict(t["classes"][0]))
    t["digest"] = C.digest({k: v for k, v in t.items() if k not in ("digest", "signature")})
    assert any("twice" in p for p in C.verify(t))


def test_missing_class_is_rejected(cert):
    t = json.loads(json.dumps(cert))
    t["classes"] = t["classes"][:-1]
    t["digest"] = C.digest({k: v for k, v in t.items() if k not in ("digest", "signature")})
    assert any("absent from the certificate" in p for p in C.verify(t))


# --------------------------------------------------------------------------- #
# Evidence summary
# --------------------------------------------------------------------------- #
def test_evidence_summary_distinguishes_tiers(cert):
    e = cert["evidence_summary"]
    assert e["by_evidence_tier"], "no evidence tiers recorded"
    assert e["deterministic_only"] is True
    assert e["runtime_evidence_present"] is False
    assert set(e["by_state"]) <= set(C.CLASS_STATES)


def test_declared_evidence_tiers_are_the_ones_used(cert):
    for t in cert["evidence_summary"]["by_evidence_tier"]:
        assert t in C.EVIDENCE_TIERS, t


# --------------------------------------------------------------------------- #
# Diff
# --------------------------------------------------------------------------- #
def test_identical_certificates_diff_to_nothing(cert):
    d = C.diff(cert, cert)
    assert d["class_deltas"] == []
    assert d["comparable"] is True
    assert d["regressions"] == []


def test_state_change_is_reported_as_a_delta(cert):
    a = json.loads(json.dumps(cert))
    b = json.loads(json.dumps(cert))
    idx = next(i for i, c in enumerate(b["classes"]) if c["status"] != "partial")
    b["classes"][idx]["status"] = "partial"
    d = C.diff(a, b)
    assert len(d["class_deltas"]) == 1
    assert d["class_deltas"][0]["was"] != d["class_deltas"][0]["now"]


def test_weaker_coverage_is_a_regression(cert):
    a = json.loads(json.dumps(cert))
    b = json.loads(json.dumps(cert))
    idx = next(i for i, c in enumerate(b["classes"]) if c["status"] == "analysed")
    b["classes"][idx]["status"] = "partial"
    d = C.diff(a, b)
    assert d["regressions"], "analysed -> partial must be a regression"


def test_new_findings_are_a_regression(cert):
    a = json.loads(json.dumps(cert))
    b = json.loads(json.dumps(cert))
    idx = next(i for i, c in enumerate(b["classes"]) if c["status"] == "analysed")
    b["classes"][idx]["status"] = "findings"
    b["classes"][idx]["findings"] = 3
    assert C.diff(a, b)["regressions"]


def test_version_change_makes_certificates_not_comparable(cert):
    a = json.loads(json.dumps(cert))
    b = json.loads(json.dumps(cert))
    b["versions"]["rule_set"] = "different"
    d = C.diff(a, b)
    assert d["comparable"] is False
    assert "rule_set" in d["version_changes"]
    assert "not directly comparable" in d["note"]


def test_diff_renders_markdown(cert):
    a = json.loads(json.dumps(cert))
    b = json.loads(json.dumps(cert))
    idx = next(i for i, c in enumerate(b["classes"]) if c["status"] != "partial")
    b["classes"][idx]["status"] = "partial"
    md = C.render_diff(C.diff(a, b))
    assert "Coverage certificate diff" in md
    assert "old digest" in md


# --------------------------------------------------------------------------- #
# End to end through write_all and the CLI
# --------------------------------------------------------------------------- #
def test_written_certificate_verifies(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISM_CERT_KEY", "e2e-key-with-enough-entropy")
    r = scan("fixtures/polyrepo", cache_path=None)
    paths = report.write_all(r, str(tmp_path))
    # Match on the basename: pytest's tmp_path is named after the test, so
    # "certificate" appears in the DIRECTORY too and matched prism-report.md.
    p = next(p for p in paths
             if os.path.basename(p) == "prism-certificate.json")
    c = json.load(open(p))
    assert C.verify(c, b"e2e-key-with-enough-entropy") == []
    assert c["format"] == C.CERTIFICATE_FORMAT
    assert report.verify_bundle(str(tmp_path)) == []
    with open(tmp_path / "prism-findings.json", "a") as fh:
        fh.write("tampered")
    assert any("prism-findings.json" in problem
               for problem in report.verify_bundle(str(tmp_path)))


def test_cli_verify_accepts_a_good_certificate_and_rejects_a_bad_one(
        tmp_path, monkeypatch, capsys):
    from prism import cli
    import argparse
    monkeypatch.delenv("PRISM_CERT_KEY", raising=False)
    r = scan("fixtures/polyrepo", cache_path=None)
    good = tmp_path / "good.json"
    good.write_text(json.dumps(C.finalise(report.certificate(r), r)))
    assert cli.cmd_cert(argparse.Namespace(
        action="verify", path=str(good), other=None)) == 0
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"classes": []}))
    assert cli.cmd_cert(argparse.Namespace(
        action="verify", path=str(bad), other=None)) == 1


# --------------------------------------------------------------------------- #
# What the integrity claims actually mean (Objective 6 audit)
# --------------------------------------------------------------------------- #
def test_signature_states_what_it_proves_and_what_it_does_not(cert):
    sig = cert["signature"]
    assert sig["alg"] == "HMAC-SHA256"
    assert "not been altered" in sig["proves"]
    assert "symmetric" in sig["does_not_prove"]
    assert "provenance" in sig["does_not_prove"]


def test_unsigned_certificate_says_the_signature_proves_nothing():
    r = scan("fixtures/polyrepo", cache_path=None)
    c = C.finalise(report.certificate(r), r)
    assert c["signature"]["alg"] == "none"
    assert "nothing" in c["signature"]["proves"]


def test_a_short_key_is_refused_rather_than_decorative():
    r = scan("fixtures/polyrepo", cache_path=None)
    with pytest.raises(ValueError):
        C.finalise(report.certificate(r), r, key=b"short")


def test_an_unchecked_signature_is_reported_not_assumed(cert):
    """Presence of a signature field is not proof it was verified."""
    problems = C.verify(cert)          # no key supplied
    assert any("has not been checked" in p for p in problems)


def test_skipped_stage_blocks_a_completeness_claim():
    r = scan("fixtures/polyrepo", cache_path=None, prove_findings=False)
    c = C.finalise(report.certificate(r), r)
    assert "tier_a_oracles" in c["stages_skipped"]
    assert c["completeness"]["complete_analysis"] is False
    assert any("tier_a_oracles" in x
               for x in c["completeness"]["reasons_incomplete"])


def test_class_filter_is_recorded_as_a_skipped_stage():
    r = scan("fixtures/polyrepo", cache_path=None, only_classes={1, 2})
    c = C.finalise(report.certificate(r), r)
    assert "class_filter" in c["stages_skipped"]


def test_completeness_is_recomputed_not_trusted(cert):
    t = json.loads(json.dumps(cert))
    t["completeness"]["complete_analysis"] = True     # forge the claim
    t["digest"] = C.digest({k: v for k, v in t.items()
                            if k not in ("digest", "signature")})
    problems = C.verify(t)
    assert any("completeness claim does not match" in p for p in problems)


@pytest.mark.parametrize("blocker", [
    "initialization_incomplete", "parser_unavailable", "sql_oracle_unavailable",
    "detector_raised", "budget_exhausted", "stage_skipped",
])
def test_every_declared_blocker_is_honoured(blocker):
    assert blocker in C.COMPLETENESS_BLOCKERS
