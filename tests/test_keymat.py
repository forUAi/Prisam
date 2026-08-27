"""Key material versus everything that merely looks like it.

The failure being fixed was symmetric, which is what makes it worth a whole
module rather than a tightened regex. On OWASP VulnerableApp, PRISM reported

    public static final String BEGIN_PRIVATE_KEY_TOKEN = "-----BEGIN PRIVATE KEY-----";

as a `blocking`, `severity=critical`, `confidence=0.95` hardcoded private key --
the delimiter `parseDERFromPEM` splits on, containing no key material and
printing `entropy=0.0` in its own detail -- while the repository's actual RSA
key, `src/main/resources/static/templates/JWTVulnerability/keys/private_key.pem`,
produced nothing at all, because no `.pem` file was ever opened.

`entropy > 0` would have fixed the first case and nothing else. Entropy is a
property of a string, not of its role: a 40-character AWS secret and a
40-character base64 thumbnail have identical entropy, `"AES/ECB/PKCS5Padding"`
has more entropy than `"aaaa"`, and `"hunter2"` has very little and is still a
password. The tests below are therefore organised by ROLE, one per category the
classifier has to separate, with a matched positive beside each negative.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile

import pytest

from prism import keymat
from prism.keymat import classify, is_algorithm_identifier, looks_like_key_file

# Syntactically base64-shaped payload, deliberately not a valid private key.
SYNTHETIC_PEM_BODY = ("A" * 64 + "\n" + "B" * 64 + "\n")
# Construct detector input at runtime so the public source tree does not carry
# a provider-shaped credential literal that GitHub push protection must flag.
SYNTHETIC_STRIPE_KEY = "sk_" + "live_" + "9Qa4Zx7BnT2LmVpR8dWcYfJh"


# --------------------------------------------------------------------------- #
# 1. PEM delimiter constants -- the false positive
# --------------------------------------------------------------------------- #
def test_pem_delimiter_constant_is_not_key_material():
    """The exact literal that produced a critical blocking false positive."""
    v = classify(
        "-----BEGIN PRIVATE KEY-----",
        name="BEGIN_PRIVATE_KEY_TOKEN",
        context='public static final String BEGIN_PRIVATE_KEY_TOKEN = '
                '"-----BEGIN PRIVATE KEY-----";',
        path="org/sasanlabs/service/vulnerability/jwt/bean/JWTUtils.java")
    assert v.kind == "pem_boundary_marker"
    assert v.is_secret is False
    assert "no base64 body" in v.reason


def test_end_delimiter_is_also_not_key_material():
    v = classify('-----END PRIVATE KEY-----', name="END_PRIVATE_KEY_TOKEN")
    assert v.is_secret is False


def test_delimiter_rejection_does_not_depend_on_the_identifier_name():
    """Decided on the VALUE, not on a name ending in _TOKEN.

    A name-based rule would suppress `MY_TOKEN = "<a real secret>"`, which is
    the opposite mistake.
    """
    v = classify("-----BEGIN PRIVATE KEY-----", name="k")
    assert v.kind == "pem_boundary_marker" and not v.is_secret


# --------------------------------------------------------------------------- #
# 2. Actual embedded private-key material -- the false negative
# --------------------------------------------------------------------------- #
def test_pem_block_with_a_body_is_key_material():
    v = classify("-----BEGIN PRIVATE KEY-----",
                 following=SYNTHETIC_PEM_BODY + "-----END PRIVATE KEY-----")
    assert v.kind == "private_key_payload"
    assert v.is_secret is True
    assert v.evidence["payload_chars"] >= 64


@pytest.mark.parametrize("label", [
    "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY", "PRIVATE KEY",
])
def test_every_private_key_label_with_a_body_is_key_material(label):
    """An encrypted private key is still a private key -- the passphrase is
    usually in the same repository."""
    v = classify(f"-----BEGIN {label}-----",
                 following=SYNTHETIC_PEM_BODY + f"-----END {label}-----")
    assert v.is_secret is True, label


def test_single_line_embedded_key_is_key_material():
    """Keys pasted into source as one escaped line must not slip through the
    line-oriented PEM walker."""
    one_line = "-----BEGIN PRIVATE KEY-----" + SYNTHETIC_PEM_BODY.replace("\n", "") \
               + "-----END PRIVATE KEY-----"
    v = classify(one_line)
    assert v.is_secret is True and v.kind == "private_key_payload"


def test_raw_hex_key_blob_is_key_material():
    v = classify("a3f1" * 20)
    assert v.kind == "private_key_payload" and v.is_secret


# --------------------------------------------------------------------------- #
# 3. Public keys -- publishable by construction
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("label", [
    "PUBLIC KEY", "RSA PUBLIC KEY", "CERTIFICATE", "CERTIFICATE REQUEST"])
def test_public_material_is_never_a_secret(label):
    v = classify(f"-----BEGIN {label}-----",
                 following=SYNTHETIC_PEM_BODY + f"-----END {label}-----")
    assert v.kind == "public_key"
    assert v.is_secret is False, f"{label} reported as secret"


# --------------------------------------------------------------------------- #
# 4. Algorithm identifiers
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("algo", [
    "AES/ECB/PKCS5Padding", "DES/ECB/NoPadding", "AES/GCM/NoPadding",
    "RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "PBKDF2WithHmacSHA256",
    "HmacSHA512", "ChaCha20-Poly1305", "HS256", "RS512", "AES_256/CBC/PKCS5Padding",
])
def test_algorithm_names_are_not_secrets(algo):
    assert is_algorithm_identifier(algo), algo
    assert classify(algo).is_secret is False, algo


@pytest.mark.parametrize("nearly", [
    "AES/ECB/hunter2xyz", "MyCustomCipher", SYNTHETIC_STRIPE_KEY])
def test_the_algorithm_rule_does_not_swallow_real_values(nearly):
    """Matched negative control: the vocabulary must not be a wildcard."""
    assert not is_algorithm_identifier(nearly), nearly


# --------------------------------------------------------------------------- #
# 5. Configuration labels
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("label", ["Authorization", "Bearer", "alg", "kid", "typ"])
def test_protocol_vocabulary_is_not_a_secret(label):
    assert classify(label).is_secret is False, label


# --------------------------------------------------------------------------- #
# 6. External key references
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("ref", [
    "static/templates/JWTVulnerability/keys/",
    "sasanlabs.p12", "/etc/ssl/private/server.key",
    "classpath://keys/app.pem", "s3://bucket/prod/id_rsa",
])
def test_a_pointer_to_a_key_is_not_the_key(ref):
    v = classify(ref)
    assert v.kind == "external_key_reference"
    assert v.is_secret is False
    assert "where" in v.reason.lower()


# --------------------------------------------------------------------------- #
# 7. Short / low-entropy secrets, and test fixtures
# --------------------------------------------------------------------------- #
def test_a_short_low_entropy_value_is_not_promoted_by_structure():
    assert classify("hunter2").is_secret is False


def test_a_long_high_entropy_opaque_value_is_a_secret():
    v = classify(SYNTHETIC_STRIPE_KEY)
    assert v.kind == "opaque_secret" and v.is_secret


def test_published_test_vectors_are_not_leaks():
    assert classify("AKIAIOSFODNN7EXAMPLE").kind == "published_test_vector"


def test_a_secret_under_a_test_path_is_a_fixture_not_a_production_leak():
    v = classify(SYNTHETIC_STRIPE_KEY,
                 path="src/test/java/org/x/DemoTest.java")
    assert v.kind == "test_fixture" and not v.is_secret


def test_the_same_secret_outside_a_test_path_is_still_a_secret():
    """Matched control for the fixture rule."""
    v = classify(SYNTHETIC_STRIPE_KEY,
                 path="src/main/java/org/x/Config.java")
    assert v.is_secret is True


# --------------------------------------------------------------------------- #
# Key files must actually be read
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", [
    "private_key.pem", "server.key", "keystore.p12", "id_rsa", "x.jks"])
def test_key_file_extensions_are_recognised(name):
    assert looks_like_key_file(name), name


def test_a_pem_file_in_a_scanned_tree_is_reported():
    """End to end: the false negative.

    Before this change no .pem file was in the extension set, so the file was
    never opened and no amount of detector work could have found it.
    """
    from prism.pipeline import scan
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "app.java"), "w") as fh:
            fh.write("public class A {}\n")
        with open(os.path.join(d, "private_key.pem"), "w") as fh:
            fh.write("-----BEGIN PRIVATE KEY-----\n" + SYNTHETIC_PEM_BODY
                     + "-----END PRIVATE KEY-----\n")
        with open(os.path.join(d, "public_crt.pem"), "w") as fh:
            fh.write("-----BEGIN CERTIFICATE-----\n" + SYNTHETIC_PEM_BODY
                     + "-----END CERTIFICATE-----\n")
        res = scan(d, prove_findings=False)
        files = [f.loc.file for f in res.findings
                 if f.class_id == 22 and not f.suppressed]
        assert any("private_key.pem" in x for x in files), files
        assert not any("public_crt.pem" in x for x in files), (
            "a certificate was reported as a hardcoded private key")


def test_a_binary_keystore_is_identified_by_magic_not_by_extension():
    from prism import extract
    jks = extract.extract_key_material("a.jks", b"\xfe\xed\xfe\xed" + b"\x00" * 64)
    assert jks.secrets and jks.secrets[0].kind == "private_key_payload"
    # Same extension, no magic: no claim.
    notjks = extract.extract_key_material("b.jks", b"hello world\n")
    assert not notjks.secrets


def test_jwtutils_delimiter_produces_no_finding_end_to_end():
    """The frozen E5 row 8, reproduced as a fixture and asserted absent."""
    from prism.pipeline import scan
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "JWTUtils.java"), "w") as fh:
            fh.write('''
package demo;
public class JWTUtils {
    public static final String BEGIN_PRIVATE_KEY_TOKEN = "-----BEGIN PRIVATE KEY-----";
    public static final String END_PRIVATE_KEY_TOKEN = "-----END PRIVATE KEY-----";
    public static final String BEGIN_PUBLIC_KEY_TOKEN = "-----BEGIN PUBLIC KEY-----";
    public static final String KEYS_LOCATION = "static/templates/JWTVulnerability/keys/";
}
''')
        res = scan(d, prove_findings=False)
        c22 = [f for f in res.findings if f.class_id == 22 and not f.suppressed]
        assert not c22, [f"{f.title} @ {f.loc.file}:{f.loc.line}" for f in c22]


# --------------------------------------------------------------------------- #
# Demotion, not deletion
# --------------------------------------------------------------------------- #
def test_a_test_path_credential_is_demoted_not_dropped():
    """PRISM's stated invariant is that uncertainty demotes and never deletes.

    Reclassifying a real-looking credential as "test fixture" and dropping it
    would be deletion wearing a classification's clothes. It stays, at reduced
    severity, with the reason attached.
    """
    v = classify(SYNTHETIC_STRIPE_KEY,
                 path="src/test/java/org/x/DemoTest.java")
    assert v.kind == "test_fixture"
    assert v.is_secret is False          # it is not production key material
    assert v.reportable is True          # but a finding must still exist
    assert v.severity == "low"


def test_a_category_error_produces_no_finding_at_all():
    """The opposite case: a PEM delimiter is not a weak secret, it is not one.

    Demoting it would still be a false statement, just a quieter one.
    """
    for value in ("-----BEGIN PRIVATE KEY-----", "AES/ECB/PKCS5Padding",
                  "Authorization", "keys/app.pem"):
        v = classify(value)
        assert v.reportable is False, f"{value!r} -> {v.kind}"
        assert v.severity == "info"


def test_published_test_vectors_are_distinguished_from_test_paths():
    """A documented example key has nothing to rotate; a pasted one does."""
    published = classify("AKIAIOSFODNN7EXAMPLE")
    assert published.kind == "published_test_vector"
    assert published.reportable is False

    pasted = classify("AKIA1234567890ABCDEF", path="src/test/java/X.java")
    assert pasted.kind == "test_fixture"
    assert pasted.reportable is True


def test_demoted_findings_survive_a_real_scan_with_their_type_intact():
    """End to end, and specifically that the title still says what it is.

    Folding the demotion into `kind` would render the finding as "Hardcoded test
    fixture", hiding the credential type from the line a triager reads.
    """
    from prism.pipeline import scan
    with tempfile.TemporaryDirectory() as d:
        t = os.path.join(d, "src", "test", "java")
        os.makedirs(t)
        with open(os.path.join(t, "DemoTest.java"), "w") as fh:
            fh.write(
                'class DemoTest { String apiKey = '
                f'"{SYNTHETIC_STRIPE_KEY}"; }}\n'
            )
        res = scan(d, prove_findings=False)
        c22 = [f for f in res.findings if f.class_id == 22 and not f.suppressed]
        assert c22, "a credential under a test path was deleted rather than demoted"
        assert c22[0].severity == "low", c22[0].severity
        assert "test fixture" not in c22[0].title.lower(), c22[0].title
