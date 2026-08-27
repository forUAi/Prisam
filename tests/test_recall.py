"""Measured recall against the planted ground truth.

Reports a number instead of an impression. The threshold is deliberately set at
the level currently achieved rather than at an aspirational one: its job is to
fail when a change *regresses* detection, not to encode a target nobody has met.
Raise it when recall improves, so the ratchet only turns one way.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from ground_truth import PLANTED, by_file_class  # noqa: E402

from prism import scan  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "fixtures", "polyrepo")

# Recall floor. Update upward as detection improves; never downward without a
# recorded reason, because that is how a scanner quietly rots.
MIN_RECALL = 0.95


@pytest.fixture(scope="module")
def detected():
    res = scan(FIXTURE, cache_path=None)
    out = {}
    for f in res.findings:
        if f.suppressed:
            continue
        out.setdefault(f.loc.file, set()).add(f.class_id)
    return out


def _score(detected):
    want = by_file_class()
    hits, misses = [], []
    for path, classes in want.items():
        got = detected.get(path, set())
        for c in sorted(classes):
            (hits if c in got else misses).append((path, c))
    return hits, misses


def test_recall_meets_floor(detected):
    hits, misses = _score(detected)
    recall = len(hits) / max(1, len(hits) + len(misses))
    report = "\n".join(f"    MISS {p}  class {c}" for p, c in misses)
    assert recall >= MIN_RECALL, (
        f"recall {recall:.1%} below floor {MIN_RECALL:.0%} "
        f"({len(hits)}/{len(hits) + len(misses)})\n{report}")


@pytest.mark.parametrize("stack,path", [
    ("python/flask", "pysvc/app/routes.py"),
    ("python/agent", "pysvc/app/agent.py"),
    ("java/spring", "src/main/java/com/acme/controller/TransferController.java"),
    ("java/vertx", "src/main/java/com/acme/controller/AdminVerticle.java"),
    ("go", "gosvc/handlers.go"),
    ("node/express", "nodesvc/routes/api.js"),
    ("kotlin/android",
     "mobile/android/app/src/main/java/com/acme/LoginActivity.kt"),
    ("swift/ios", "mobile/ios/App/SessionManager.swift"),
    ("docker", "Dockerfile"),
    ("k8s", "k8s/deployment.yaml"),
    ("terraform", "infra/main.tf"),
    ("github-actions", ".github/workflows/build.yml"),
    ("agent-manifest", "agent/SKILL.md"),
])
def test_every_stack_produces_findings(detected, stack, path):
    """A stack going silent is the failure mode a total-count check cannot see."""
    assert detected.get(path), f"{stack}: no findings on {path}"


def test_injection_family_is_fully_recalled(detected):
    """Classes 1 and 2 are the highest-severity planted set; no misses tolerated."""
    want = [(p.file, p.class_id) for p in PLANTED if p.class_id in (1, 2)]
    missing = [(f, c) for f, c in want if c not in detected.get(f, set())]
    assert not missing, f"injection misses: {missing}"
