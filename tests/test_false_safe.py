"""False-safe elimination: every adjudication path, in every direction.

A false-safe verdict is worse than a miss, because `adjudicate()` *suppresses*
the finding: the vulnerability leaves the report with a proof attached. These
tests pin all four directions for every sink family, and each
`test_regression_*` case is a hole that was open before this suite existed.

The design rule these tests enforce: an oracle may only claim protection with an
enumerated strong-evidence basis. "I probed and nothing happened" is
`inconclusive`, never protected.
"""
import pytest

from prism import verdicts as V
from prism.model import Finding, Loc
from prism.prove import (ORACLES, prove_finding, prove_html, prove_path,
                         prove_shell, prove_sql, Proof)


def _finding(class_id: int) -> Finding:
    return Finding(id="t", class_id=class_id, class_name="t", owasp="A03",
                   title="t", loc=Loc(file="t.py", line=1))


# --------------------------------------------------------------------------- #
# The vocabulary itself
# --------------------------------------------------------------------------- #
def test_there_is_no_safe_verdict():
    """'safe' must be unrepresentable; safety needs a named basis."""
    assert "safe" not in V.ALL_VERDICTS
    with pytest.raises(V.VerdictError):
        Proof("safe", "sql-ast")


def test_protection_requires_a_basis():
    with pytest.raises(V.VerdictError):
        Proof("structurally_protected", "sql-ast")


def test_protection_requires_a_RECOGNISED_basis():
    with pytest.raises(V.VerdictError):
        Proof("structurally_protected", "sql-ast", basis="looks-fine-to-me")


def test_literal_leaf_basis_must_name_its_probe_set():
    """A completeness claim is only auditable if the probe set is versioned."""
    with pytest.raises(V.VerdictError):
        Proof("structurally_protected", "sql-ast", basis="value_is_literal_leaf")
    Proof("structurally_protected", "sql-ast", basis="value_is_literal_leaf",
          probe_set="SQL_ESCAPE_PROBES/v1")


def test_non_protection_verdicts_may_not_carry_a_basis():
    with pytest.raises(V.VerdictError):
        Proof("inconclusive", "sql-ast", basis="binding_api")


def test_only_protection_is_a_safety_claim():
    for v in V.NON_SAFETY_VERDICTS:
        assert not V.is_safety_claim(v), v
    assert V.is_safety_claim("structurally_protected")


def test_only_protection_can_suppress():
    assert V.SUPPRESSING_VERDICTS == {"structurally_protected"}


# --------------------------------------------------------------------------- #
# Four directions per oracle
# --------------------------------------------------------------------------- #
FOUR_WAY = {
    "sql": (
        prove_sql,
        "cur.execute(\"SELECT * FROM t WHERE n = '\" + name + \"'\")",   # injectable
        'cur.execute("SELECT * FROM t WHERE n = ?", (n,))',              # protected
        'cur.execute(build_statement(n))',                               # inconclusive
    ),
    "exec": (
        prove_shell,
        'os.system(("ping " + host))',
        'subprocess.run((["ping", "-c", "1", host]))',
        'run((cmdline), shell=True)',
    ),
    "fs_path": (
        prove_path,
        'open(("/srv/app/data/" + fn))',
        'open(("/srv/app/data/report.csv"))',
        'open((build_path(fn)))',
    ),
    "response_body": (
        prove_html,
        "res.send(('<div>' + name + '</div>'))",
        'res.send((escape(name)))',
        'res.send((render(name)))',
    ),
}


@pytest.mark.parametrize("family", sorted(FOUR_WAY))
def test_oracle_can_produce_structurally_injectable(family):
    fn, expr, _, _ = FOUR_WAY[family]
    p = fn(expr)
    assert p.verdict == "structurally_injectable", f"{family}: {p.verdict} {p.notes}"
    assert p.notes, "an injectability proof must say what escaped"


@pytest.mark.parametrize("family", sorted(FOUR_WAY))
def test_oracle_can_produce_structurally_protected(family):
    fn, _, expr, _ = FOUR_WAY[family]
    p = fn(expr)
    assert p.verdict == "structurally_protected", f"{family}: {p.verdict} {p.notes}"
    assert p.basis in V.PROTECTION_BASES, p.basis


@pytest.mark.parametrize("family", sorted(FOUR_WAY))
def test_oracle_can_produce_inconclusive(family):
    fn, _, _, expr = FOUR_WAY[family]
    p = fn(expr)
    assert p.verdict == "inconclusive", f"{family}: {p.verdict} {p.notes}"
    assert not p.basis


@pytest.mark.parametrize("family", sorted(V.KNOWN_UNSUPPORTED_FAMILIES))
def test_unsupported_families_are_never_adjudicated(family):
    """An oracle may not judge a sink family it does not understand."""
    assert family not in ORACLES, (
        f"{family} is declared unsupported but has an oracle wired to it")
    assert V.oracle_for(family) is None
    assert V.unsupported_reason(family)


def test_template_is_not_adjudicated_by_the_html_oracle():
    """Template grammars are not HTML grammar; routing them there was wrong."""
    assert "template" not in ORACLES
    p = prove_finding(_finding(4), "render_template_string('<h1>' + name + '</h1>')")
    assert p.verdict == "unsupported"
    assert p.sink_family == "template"


def test_serialization_still_reports_unsupported():
    """Deserialization safety depends on the runtime gadget space, which is not
    a syntactic property; there is deliberately no oracle."""
    p = prove_finding(_finding(5), "new ObjectInputStream(sock.getInputStream())")
    assert p.verdict == "unsupported"
    assert p.sink_family == "deserialize"


def test_class_47_deserialization_is_never_sent_to_the_sql_oracle():
    """Both deserialization classes share the named runtime-gadget gap.

    Treating class 47 as SQL produced an ``sql-ast`` result over expressions
    such as ``pickle.loads(request.data)``.  Even an inconclusive answer from
    the wrong grammar is not attributable security evidence.
    """
    p = prove_finding(_finding(47), "pickle.loads(request.data)")
    assert p.verdict == "unsupported"
    assert p.oracle == "none"
    assert p.sink_family == "deserialize"


def test_ldap_is_now_adjudicated():
    """LDAP was unsupported, which was correct while no oracle existed -- but an
    unadjudicated finding can never reach the blocking tier however certain it
    is. RFC 4515 has a small, well-defined grammar."""
    p = prove_finding(_finding(3), "ctx.search(('(uid=' + user + ')'))")
    assert p.verdict == "structurally_injectable", p.notes
    assert p.sink_family == "ldap"


def test_unmapped_class_returns_unsupported_not_none():
    """Returning None made 'no oracle' indistinguishable from 'not attempted'."""
    p = prove_finding(_finding(9999), "whatever(x)")
    assert p is not None
    assert p.verdict == "unsupported"


def test_html_script_context_is_unsupported_not_guessed():
    p = prove_html("res.send(('<script>var x = \"' + name + '\";</script>'))")
    assert p.verdict == "unsupported", p.notes
    assert "script" in p.notes.lower()


# --------------------------------------------------------------------------- #
# Regression pins: each of these returned "safe" before this suite existed.
# --------------------------------------------------------------------------- #
def test_regression_encoder_must_cover_the_tainted_operand():
    """`escape(a) + userInput` matched the encoder NAME and cleared as safe."""
    p = prove_html("res.send(('<div>' + escape(a) + '</div>' + userInput))")
    assert p.verdict != "structurally_protected", p.notes
    assert not V.is_safety_claim(p.verdict)


def test_regression_shell_quoter_must_cover_every_operand():
    """One quoted argument used to clear the whole command line."""
    p = prove_shell('check_output(("ping " + h + " -c " + shlex.quote(n)), shell=True)')
    assert not V.is_safety_claim(p.verdict), p.notes


def test_regression_argv_vector_invoking_a_shell_is_not_protection():
    """["sh","-c", "ping "+host] is a vector AND a live command injection."""
    p = prove_shell('exec.Command(("sh", "-c", "ping " + host))')
    assert p.verdict == "structurally_injectable", f"{p.verdict}: {p.notes}"


def test_regression_static_mode_is_not_trusted_over_concatenation():
    """Reconstruction failing to find a slot is not proof there is none."""
    p = prove_shell('check_output(("report --for " + name, shell=True))')
    assert not V.is_safety_claim(p.verdict), p.notes


def test_regression_placeholder_plus_concatenation_is_not_a_bind():
    """A bind does not protect text concatenated around it."""
    p = prove_sql('cur.execute("SELECT * FROM t WHERE a = ? AND b = \'" + b + "\'")')
    assert not V.is_safety_claim(p.verdict), p.notes


def test_regression_attribute_context_breakout_is_detected():
    """`<b>x</b>` creates no element inside an attribute value; a quote does."""
    p = prove_html("res.send(('<img src=\"' + url + '\" alt=x>'))")
    assert p.verdict == "structurally_injectable", f"{p.verdict}: {p.notes}"


def test_regression_absolute_path_replaces_the_root():
    """Only `../../etc/x` was probed; an absolute value discards the root."""
    from prism.prove import PATH_ESCAPE_PROBES
    assert any("/etc/passwd" in p for p, _ in PATH_ESCAPE_PROBES)
    p = prove_path('open(("/srv/app/data/" + fn))')
    assert p.verdict == "structurally_injectable"


def test_regression_path_canonicaliser_must_cover_the_operand():
    p = prove_path('open((os.path.realpath(base) + "/" + fn), "r") if fn.startswith(base) else None')
    assert not V.is_safety_claim(p.verdict), p.notes


def test_regression_missing_sqlglot_is_inconclusive_not_safe(monkeypatch):
    """A missing dependency is a coverage gap, never a safety property."""
    import prism.prove as pv
    monkeypatch.setattr(pv, "_SQLGLOT", False)
    p = pv.prove_sql("cur.execute(\"SELECT * FROM t WHERE n = '\" + n + \"'\")")
    assert p.verdict == "inconclusive"
    assert "dependency" in p.notes or "unavailable" in p.notes


def test_oracle_exception_is_inconclusive_not_silence(monkeypatch):
    import prism.prove as pv
    def boom(expr, *a, **k):
        raise RuntimeError("oracle exploded")
    monkeypatch.setitem(pv.ORACLES, "sql", boom)
    p = pv.prove_finding(_finding(1), "anything")
    assert p.verdict == "inconclusive"
    assert "RuntimeError" in p.notes


# --------------------------------------------------------------------------- #
# Adjudication: only a basis-backed protection may retire a finding.
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("verdict", sorted(V.NON_SAFETY_VERDICTS))
def test_no_non_safety_verdict_suppresses_a_finding(verdict):
    assert verdict not in V.SUPPRESSING_VERDICTS


def test_regression_bare_variable_to_bash_dash_c_is_injectable():
    """`["/bin/bash","-c", cmd]` has no concatenation, but cmd IS a command line."""
    p = prove_shell('subprocess.run((["/bin/bash", "-c", cmd]))')
    assert p.verdict == "structurally_injectable", f"{p.verdict}: {p.notes}"


def test_constant_shell_command_line_is_protected():
    """The matched negative control for the case above."""
    p = prove_shell('subprocess.run((["sh", "-c", "ls -la"]))')
    assert p.verdict == "structurally_protected"
    assert p.basis == "value_is_literal_leaf"


def test_dash_c_as_an_ordinary_flag_is_not_a_shell_invocation():
    """`ping -c 1` must not be misread as `sh -c`."""
    p = prove_shell('subprocess.run((["ping", "-c", "1", host]))')
    assert p.verdict == "structurally_protected"
    assert p.basis == "binding_api"


def test_cli_exit_codes_never_report_unknown_as_clean():
    """Exit 0 must mean 'protected with a basis', nothing weaker."""
    from prism import cli
    import argparse
    for expr, oracle, expected in [
            ("cur.execute(\"SELECT * FROM t WHERE n = ?\", (n,))", "sql", 0),
            ("cur.execute(\"SELECT * FROM t WHERE n = '\" + n + \"'\")", "sql", 1),
            ("cur.execute(build(n))", "sql", 2)]:
        rc = cli.cmd_prove(argparse.Namespace(expression=expr, oracle=oracle))
        assert rc == expected, (expr, rc, expected)
