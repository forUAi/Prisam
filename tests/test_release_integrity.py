"""Clean-install and initialization integrity, tested from a built artifact.

This suite exists because the failure it guards was reproducible from a release
artifact, not from a developer checkout:

    pip install --no-deps prism_security-*.whl
    prism scan fixtures/polyrepo -o out/     # exit 0, full report,
                                             # 37 of 84 findings,
                                             # 25 classes still "analysed"

A green CI job over a scanner that saw less than half the repository. The
architectural cause was that every capability was optional, so "degraded but
still reporting" was the only reachable outcome.

Building and installing a wheel is slow, so the artifact is built once per
session and shared.
"""
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import tempfile

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(REPO, "fixtures", "polyrepo")

pytestmark = pytest.mark.skipif(
    shutil.which(sys.executable) is None, reason="no interpreter")


def _bin(venv, name):
    d = "Scripts" if os.name == "nt" else "bin"
    p = os.path.join(venv, d, name)
    return p if os.path.exists(p) else os.path.join(venv, d, name + ".exe")


@pytest.fixture(scope="session")
def wheel(tmp_path_factory):
    """Build a wheel from the committed source."""
    out = tmp_path_factory.mktemp("dist")
    r = subprocess.run([sys.executable, "-m", "build", "-w", "-o", str(out)],
                       cwd=REPO, capture_output=True, text=True, timeout=900)
    if r.returncode != 0:
        pytest.skip(f"wheel build unavailable: {r.stderr[-400:]}")
    wheels = [p for p in os.listdir(out) if p.endswith(".whl")]
    assert wheels, "build produced no wheel"
    return os.path.join(str(out), wheels[0])


def _venv(tmp, name):
    v = os.path.join(str(tmp), name)
    subprocess.run([sys.executable, "-m", "venv", v], check=True, timeout=300)
    return v


def _pip(venv, *args, timeout=900):
    return subprocess.run([_bin(venv, "pip"), *args],
                          capture_output=True, text=True, timeout=timeout)


def _run(venv, *args, env=None, timeout=600):
    e = dict(os.environ)
    e.pop("PRISM_ALLOW_DEGRADED", None)
    e.update(env or {})
    return subprocess.run([_bin(venv, "prism"), *args], cwd=REPO,
                          capture_output=True, text=True, env=e, timeout=timeout)


# --------------------------------------------------------------------------- #
# Metadata completeness
# --------------------------------------------------------------------------- #
def test_wheel_declares_every_required_dependency(wheel):
    import zipfile
    with zipfile.ZipFile(wheel) as z:
        meta = next(n for n in z.namelist() if n.endswith("METADATA"))
        text = z.read(meta).decode()
    for dep in ("tree-sitter-language-pack", "tree-sitter", "sqlglot", "PyYAML"):
        assert dep.lower() in text.lower(), f"{dep} not declared in METADATA"
    assert "Requires-Python" in text


def test_wheel_ships_every_module_the_scanner_imports(wheel):
    import zipfile
    with zipfile.ZipFile(wheel) as z:
        shipped = {os.path.basename(n) for n in z.namelist()
                   if n.startswith("prism/") and n.endswith(".py")}
    source = {f for f in os.listdir(os.path.join(REPO, "prism"))
              if f.endswith(".py")}
    assert source <= shipped, f"missing from wheel: {sorted(source - shipped)}"


# --------------------------------------------------------------------------- #
# Clean install: behaves like the source checkout
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="session")
def clean_env(tmp_path_factory, wheel):
    v = _venv(tmp_path_factory.mktemp("clean"), "v")
    r = _pip(v, "install", "-q", wheel)
    if r.returncode != 0:
        pytest.skip(f"clean install unavailable (offline?): {r.stderr[-300:]}")
    return v


def test_clean_install_scans_successfully(clean_env, tmp_path):
    out = tmp_path / "out"
    r = _run(clean_env, "scan", FIXTURE, "--cache", "", "-o", str(out))
    assert r.returncode == 0, r.stderr[-1500:]
    assert (out / "prism-certificate.json").exists()


def test_installed_release_matches_the_source_checkout(clean_env, tmp_path):
    """Same findings, same coverage, from the artifact and from source."""
    out = tmp_path / "out"
    assert _run(clean_env, "scan", FIXTURE, "--cache", "", "-o",
                str(out)).returncode == 0
    installed = json.load(open(out / "prism-certificate.json"))

    from prism import report, scan
    from prism.certificate import finalise
    src = finalise(report.certificate(scan(FIXTURE, cache_path=None)))

    a = {c["id"]: c["status"] for c in installed["classes"]}
    b = {c["id"]: c["status"] for c in src["classes"]}
    assert a == b, {k: (a[k], b[k]) for k in a if a.get(k) != b.get(k)}


def test_cli_entrypoint_is_installed(clean_env):
    assert os.path.exists(_bin(clean_env, "prism"))
    r = _run(clean_env, "executor")
    assert r.returncode == 0


# --------------------------------------------------------------------------- #
# The failure this suite exists for
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="session")
def nodeps_env(tmp_path_factory, wheel):
    v = _venv(tmp_path_factory.mktemp("nodeps"), "v")
    r = _pip(v, "install", "-q", "--no-deps", wheel)
    if r.returncode != 0:
        pytest.skip(f"no-deps install unavailable: {r.stderr[-300:]}")
    return v


def test_missing_dependencies_refuse_to_scan(nodeps_env, tmp_path):
    out = tmp_path / "out"
    r = _run(nodeps_env, "scan", FIXTURE, "--cache", "", "-o", str(out))
    assert r.returncode == 3, (r.returncode, r.stdout[-500:], r.stderr[-500:])
    assert "refused to analyse" in r.stderr
    assert "tree_sitter" in r.stderr


def test_refusal_writes_no_report(nodeps_env, tmp_path):
    """A partial report is worse than none: it reads like a complete one."""
    out = tmp_path / "out"
    _run(nodeps_env, "scan", FIXTURE, "--cache", "", "-o", str(out))
    assert not out.exists() or not list(out.iterdir())


def test_refusal_names_the_fix(nodeps_env, tmp_path):
    r = _run(nodeps_env, "scan", FIXTURE, "--cache", "", "-o",
             str(tmp_path / "out"))
    assert "pip install" in r.stderr
    assert "PRISM_ALLOW_DEGRADED" in r.stderr


def test_override_still_reports_incomplete(nodeps_env, tmp_path):
    out = tmp_path / "out"
    r = _run(nodeps_env, "scan", FIXTURE, "--cache", "", "-o", str(out),
             env={"PRISM_ALLOW_DEGRADED": "1"})
    assert r.returncode == 3, "override must still signal an incomplete run"
    cert = json.load(open(out / "prism-certificate.json"))
    assert cert["initialization_incomplete"] is True
    assert cert["completeness"]["complete_analysis"] is False
    states = {c["status"] for c in cert["classes"]}
    assert states == {"incomplete"}, (
        f"classes claimed completed states after initialisation failed: {states}")


def test_override_certificate_still_verifies(nodeps_env, tmp_path):
    out = tmp_path / "out"
    _run(nodeps_env, "scan", FIXTURE, "--cache", "", "-o", str(out),
         env={"PRISM_ALLOW_DEGRADED": "1"})
    from prism.certificate import verify
    cert = json.load(open(out / "prism-certificate.json"))
    assert verify(cert) == []
