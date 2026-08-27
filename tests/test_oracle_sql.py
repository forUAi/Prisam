"""Tier A SQL oracle: structural differential must separate binds from injection.

The oracle can *suppress* findings, which makes a false "safe" verdict the most
expensive bug in the system -- worse than having no oracle, because a real
vulnerability is silently retired with a proof attached. These cases pin both
directions: every interpolation idiom must be proven injectable, and every
genuine bind must be cleared.
"""
import pytest
from prism.prove import prove_sql

INJECTABLE = [
    ("percent-format quoted literal",
     "cur.execute(\"SELECT * FROM reports WHERE name = '%s'\" % name)"),
    ("java concatenation",
     "jdbcTemplate.query(\"SELECT * FROM t WHERE id = '\" + id + \"'\")"),
    ("vertx LIKE wildcard concat",
     "client.query(\"SELECT * FROM users WHERE name LIKE '%\" + q + \"%'\")"),
    ("go fmt.Sprintf",
     "db.Query(fmt.Sprintf(\"SELECT * FROM t WHERE n='%s'\", q))"),
    ("java String.format",
     "jdbcTemplate.query(String.format(\"SELECT * FROM t WHERE id='%s'\", id))"),
    ("python f-string",
     "cur.execute(f\"SELECT * FROM t WHERE n = '{n}'\")"),
    ("str.format",
     "cur.execute(\"SELECT * FROM t WHERE n = {}\".format(n))"),
    ("js template literal",
     "db.query(`SELECT * FROM t WHERE n = '${req.query.n}'`)"),
]

SAFE = [
    ("dbapi %s with params tuple",
     "cur.execute(\"SELECT * FROM t WHERE n = %s\", (name,))"),
    ("dbapi named placeholder",
     "cur.execute(\"SELECT * FROM t WHERE n = :n\", {\"n\": n})"),
    ("jdbc ? varargs",
     "jdbcTemplate.query(\"SELECT * FROM t WHERE id = ?\", id)"),
    ("postgres $1",
     "db.Query(\"SELECT * FROM t WHERE n = $1\", q)"),
    ("node ? with array",
     "db.query(\"SELECT * FROM t WHERE n = ?\", [req.query.n])"),
    ("fully static statement",
     "cur.execute(\"SELECT count(*) FROM t\")"),
]


@pytest.mark.parametrize("label,expr", INJECTABLE, ids=[c[0] for c in INJECTABLE])
def test_interpolation_is_proven_injectable(label, expr):
    p = prove_sql(expr)
    assert p.verdict == "structurally_injectable", f"{label}: got {p.verdict} -- {p.notes}"


@pytest.mark.parametrize("label,expr", SAFE, ids=[c[0] for c in SAFE])
def test_bound_parameters_are_cleared(label, expr):
    p = prove_sql(expr)
    assert p.verdict == "structurally_protected", f"{label}: got {p.verdict} -- {p.notes}"
    assert p.basis, "a protection claim must name its strong-evidence basis"


def test_escape_probe_carries_the_delimiter():
    """A whitespace-only differential cannot escape a quoted slot; regression pin."""
    p = prove_sql("cur.execute(\"SELECT * FROM t WHERE n = '%s'\" % n)")
    assert p.verdict == "structurally_injectable"
    assert "'" in p.notes or p.ast_delta > 0
