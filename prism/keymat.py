"""What is, and what is not, cryptographic key material.

A `blocking`, `severity=critical`, `confidence=0.95` finding was raised on this
line of OWASP VulnerableApp:

    public static final String BEGIN_PRIVATE_KEY_TOKEN = "-----BEGIN PRIVATE KEY-----";

It is the delimiter `parseDERFromPEM` splits on. It contains no key material and
never could: a PEM header is a fixed, publicly documented string. Meanwhile the
repository's actual RSA private key, `static/templates/JWTVulnerability/keys/
private_key.pem`, produced no finding at all. One rule was wrong in both
directions at once.

The old rule was `-----BEGIN (RSA |EC )?PRIVATE KEY-----` with no further test.
The finding even printed `entropy=0.0` in its own detail and did not act on it.

Entropy alone is not the fix, and shipping `entropy > 0` would have been a patch
on one example rather than an understanding. Entropy is a property of a string,
not of its role: a 40-character AWS secret and a 40-character base64 thumbnail
have the same entropy, `"AES/ECB/PKCS5Padding"` has more entropy than `"aaaa"`
but is an algorithm name, and a genuinely short secret ("hunter2") has low
entropy and is still a secret.

What actually separates the cases is STRUCTURE and ROLE:

    private_key_payload      a PEM/PKCS container WITH a base64 body, or a raw
                             key blob. The body is the secret; the header is not.
    public_key               a PEM public key or certificate. Publishable by
                             construction -- that is what public means.
    pem_boundary_marker      a BEGIN/END line with no body. A constant equal to a
                             published delimiter carries zero bits.
    algorithm_identifier     "AES/ECB/PKCS5Padding", "HmacSHA256", "RS256", "PBKDF2WithHmacSHA256".
    config_label             a header name, prefix, or JSON key -- "Authorization",
                             "Bearer ", "alg", "kid".
    external_key_reference   a path or URL WHERE a key lives, not the key.
                             "static/templates/.../keys/", "sasanlabs.p12".
    test_fixture             a documented test vector or a value in a test path.
    opaque_secret            structure says nothing; entropy and length decide.
    not_secret               positively excluded.

Only `private_key_payload` and `opaque_secret` are secrets. Everything else is a
fact about cryptography rather than a leak of one.

The module is deliberately independent of the regex table that finds candidates:
finding a candidate and deciding what it is are different jobs, and merging them
is how "matches a PEM header" came to mean "is a private key".
"""
from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# Structure
# --------------------------------------------------------------------------- #
PEM_BEGIN = re.compile(
    r"-----BEGIN\s+(?P<label>[A-Z0-9 ]*?)\s*-----")
PEM_END = re.compile(r"-----END\s+([A-Z0-9 ]*?)\s*-----")

#: PEM labels that denote a private key. "ENCRYPTED PRIVATE KEY" is still a
#: private key: the passphrase is usually alongside it in the same repository.
PRIVATE_LABELS = re.compile(
    r"(?:^|\s)(?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY$")
PUBLIC_LABELS = re.compile(
    r"(?:^|\s)(?:RSA |EC |DSA |OPENSSH |PGP )?PUBLIC KEY$|CERTIFICATE(?: REQUEST)?$")

#: A base64 body line. PEM wraps at 64; accept 32+ so a compact or trailing line
#: still counts, but not so short that an identifier looks like a payload.
B64_LINE = re.compile(r"^[A-Za-z0-9+/=]{32,}$")
HEX_BLOB = re.compile(r"^(?:0x)?[0-9a-fA-F]{64,}$")

#: Minimum decoded bytes before a body is treated as key material. The smallest
#: real private key in common use is a 256-bit EC key: 32 bytes of scalar, ~48
#: base64 characters once DER-wrapped. 64 characters is comfortably below any
#: real key and comfortably above any identifier.
MIN_PAYLOAD_CHARS = 64

# --------------------------------------------------------------------------- #
# Role
# --------------------------------------------------------------------------- #
#: Algorithm and mode vocabulary. A value built only from these tokens names a
#: primitive; it does not contain one.
_ALGO_TOKENS = (
    "aes", "des", "desede", "tripledes", "3des", "rc2", "rc4", "arcfour",
    "blowfish", "chacha20", "poly1305", "camellia", "seed", "idea", "rsa",
    "dsa", "ec", "ecdsa", "eddsa", "ed25519", "x25519", "dh", "ecdh",
    "ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "ccm", "siv", "xts",
    "pkcs1", "pkcs5", "pkcs7", "pkcs8", "pkcs12", "oaep", "pss", "padding",
    "nopadding", "iso10126", "iso7816", "x931", "zeropadding",
    "md2", "md4", "md5", "sha", "sha1", "sha224", "sha256", "sha384", "sha512",
    "sha3", "shake", "blake2b", "blake2s", "ripemd", "ripemd160", "whirlpool",
    "hmac", "hmacsha1", "hmacsha256", "hmacsha384", "hmacsha512", "cmac", "gmac",
    "pbkdf2", "pbkdf2withhmacsha1", "pbkdf2withhmacsha256", "scrypt", "argon2",
    "argon2i", "argon2d", "argon2id", "bcrypt", "hkdf",
    "hs256", "hs384", "hs512", "rs256", "rs384", "rs512", "es256", "es384",
    "es512", "ps256", "ps384", "ps512", "none", "with", "and", "kyber",
    "dilithium", "falcon", "sphincs", "mlkem", "mldsa",
    # Mask-generation and AEAD vocabulary. Java spells the full transformation
    # as one token -- RSA/ECB/OAEPWithSHA-256AndMGF1Padding -- so every part has
    # to be in here or the whole transformation reads as an opaque secret.
    "mgf", "mgf1", "aead", "eax", "ocb", "cts", "kw", "kwp",
    "salsa20", "xsalsa20", "xchacha20", "keccak", "gost", "sm3", "sm4",
)
_ALGO_SPLIT = re.compile(r"[/_\-\s.]+")

#: Values that name WHERE a key is, not what it is.
KEY_PATH_HINT = re.compile(
    r"(?i)(?:^|[/\\])keys?(?:[/\\]|$)|\.(?:pem|key|p12|pfx|jks|keystore|der|crt|cer|pub)$|"
    r"^(?:file|classpath|https?|s3|gs|vault|aws|azure|gcp)://|"
    r"^[A-Za-z]:[\\/]|^/[\w./-]+$")

#: Values that are protocol or header vocabulary.
CONFIG_LABEL = re.compile(
    r"(?i)^(?:authorization|www-authenticate|proxy-authorization|x-api-key|"
    r"x-auth-token|bearer|basic|digest|negotiate|alg|kid|typ|jwk|jku|enc|zip|"
    r"cty|crit|iss|sub|aud|exp|nbf|iat|jti|content-type|accept)[\s:]*$")

#: Path shapes that mark a value as fixture rather than production credential.
TEST_PATH = re.compile(
    r"(?i)(?:^|/)(?:tests?|spec|specs|__tests__|testdata|fixtures?|examples?|"
    r"samples?|mocks?|e2e|integration-tests?)(?:/|$)|"
    r"(?:Test|Tests|Spec|_test|\.test|\.spec)\.[A-Za-z]+$")

#: Published test vectors. These strings appear verbatim in specifications, so
#: they are public by definition. Kept short and exact rather than fuzzy: a
#: fuzzy list would start suppressing real secrets that merely look canonical.
KNOWN_TEST_VECTORS = frozenset({
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "0123456789abcdef", "deadbeef", "cafebabe",
})

SECRET_KINDS = frozenset({"private_key_payload", "opaque_secret"})


#: Kinds that are real secret material.
SECRET_KINDS_SET = frozenset({"private_key_payload", "opaque_secret"})
#: Kinds that are NOT secret material but still deserve a finding, at reduced
#: severity. Keeping these separate is what preserves PRISM's stated invariant
#: that uncertainty DEMOTES a finding and never deletes it: a real-looking
#: credential in a test file is a hygiene item, not a category error, and
#: silently dropping it would be deletion by reclassification.
DEMOTED_KINDS = frozenset({"test_fixture"})
#: Kinds where a finding would be a false statement, so no finding is correct.
#: A PEM delimiter is not a weak secret; it is not a secret.
CATEGORY_ERROR_KINDS = frozenset({
    "pem_boundary_marker", "algorithm_identifier", "config_label",
    "external_key_reference", "public_key", "published_test_vector",
    "not_secret"})


@dataclass
class KeyMaterialVerdict:
    kind: str
    is_secret: bool
    reason: str
    evidence: Dict[str, object] = field(default_factory=dict)

    @property
    def reportable(self) -> bool:
        """Should a finding exist at all?

        True for real secrets AND for demoted kinds. False only where the
        finding itself would be a false statement about the code.
        """
        return self.is_secret or self.kind in DEMOTED_KINDS

    @property
    def severity(self) -> str:
        if self.kind == "private_key_payload":
            return "critical"
        if self.kind == "opaque_secret":
            return "high"
        if self.kind in DEMOTED_KINDS:
            return "low"
        return "info"

    def dict(self) -> Dict[str, object]:
        return {"kind": self.kind, "is_secret": self.is_secret,
                "reportable": self.reportable, "severity": self.severity,
                "reason": self.reason, "evidence": dict(self.evidence)}


# --------------------------------------------------------------------------- #
def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n)
                for c in (s.count(ch) for ch in set(s)))


def find_pem_payload(text: str, start: int = 0) -> Tuple[str, int]:
    """Return (payload, line_count) for the PEM block beginning at/after `start`.

    A PEM header without a body is not a key. This walks forward and collects
    base64 body lines until END or a non-body line, which is what distinguishes
    a real key file from a constant that happens to equal the header.
    """
    lines = text[start:].splitlines()
    body: List[str] = []
    seen_begin = False
    for ln in lines:
        s = ln.strip()
        if not seen_begin:
            if PEM_BEGIN.search(s):
                seen_begin = True
            continue
        if PEM_END.search(s):
            break
        if not s or s.startswith("#") or ":" in s[:24]:
            # PEM allows RFC 1421 header lines ("Proc-Type:", "Bag Attributes")
            # before the body; skip them without ending the block.
            continue
        if B64_LINE.match(s):
            body.append(s)
        elif body:
            break
    return "".join(body), len(body)


_ALGO_BY_LEN = sorted(_ALGO_TOKENS, key=len, reverse=True)


def _segments_into_algo_tokens(part: str) -> bool:
    """Can `part` be consumed entirely by algorithm vocabulary?

    Java crams the vocabulary together -- "PKCS5Padding", "OAEPWithSHA-256AndMGF1Padding",
    "PBKDF2WithHmacSHA256" -- so splitting on separators and testing membership
    fails on the single most common spelling. Greedy longest-token consumption
    handles the concatenated forms without loosening the vocabulary itself.
    """
    if not part:
        return False
    i, n = 0, len(part)
    while i < n:
        if part[i].isdigit():
            i += 1
            continue
        for tok in _ALGO_BY_LEN:
            if part.startswith(tok, i):
                i += len(tok)
                break
        else:
            return False
    return True


def is_algorithm_identifier(value: str) -> bool:
    """True when the whole value is cryptographic vocabulary.

    Deliberately strict: every part must be consumable. "AES/ECB/PKCS5Padding"
    qualifies; "AES/ECB/hunter2" does not, because `hunter2` is not vocabulary.
    """
    v = value.strip().strip('"\'')
    if not v or len(v) > 64:
        return False
    parts = [p for p in _ALGO_SPLIT.split(v.lower()) if p]
    if not parts:
        return False
    return all(_segments_into_algo_tokens(p) for p in parts)


def is_external_key_reference(value: str) -> bool:
    v = value.strip().strip('"\'')
    if not v or len(v) > 512:
        return False
    if "\n" in v or " " in v.strip():
        return False
    return bool(KEY_PATH_HINT.search(v))


# --------------------------------------------------------------------------- #
def classify(value: str, *, name: str = "", context: str = "", path: str = "",
             following: str = "", min_entropy: float = 3.0,
             min_length: int = 8) -> KeyMaterialVerdict:
    """Decide what a candidate secret actually is.

    `value`     the matched literal.
    `name`      the identifier it was bound to, when known.
    `context`   the source line, for PEM-on-one-line detection.
    `path`      the containing file, for test-fixture and key-file detection.
    `following` text after the match, so a PEM header can be checked for a body.
    """
    raw = (value or "").strip()
    v = raw.strip('"\'')
    ev: Dict[str, object] = {"length": len(v), "entropy": round(shannon(v), 2)}

    # -- PEM, decided by whether a body exists ------------------------------ #
    # The BEGIN line is usually the matched value itself, with the body in
    # `following`. Joining only context+following left find_pem_payload with no
    # BEGIN to anchor on, so a REAL key file read as pem_boundary_marker -- the
    # exact false negative this module exists to fix.
    hay = "\n".join(x for x in (raw, context, following) if x)
    # An END marker is a delimiter too. It never has a body after it by
    # construction, so it must be recognised explicitly rather than falling
    # through to the entropy path -- where a 25-character banner scores 3.04 and
    # reads as an opaque secret.
    end_only = PEM_END.search(v)
    if end_only and not PEM_BEGIN.search(v):
        ev["pem_label"] = (end_only.group(1) or "").strip()
        return KeyMaterialVerdict(
            "pem_boundary_marker", False,
            f"PEM END delimiter for label {ev['pem_label']!r}. A closing "
            f"delimiter is a fixed, published string and cannot carry key "
            f"material.", ev)

    begin = PEM_BEGIN.search(v) or PEM_BEGIN.search(context or "")
    if begin:
        label = (begin.group("label") or "").strip()
        ev["pem_label"] = label
        if PUBLIC_LABELS.search(label):
            return KeyMaterialVerdict(
                "public_key", False,
                f"PEM label {label!r} denotes a public key or certificate, which "
                f"is published by construction.", ev)
        payload, nlines = find_pem_payload(hay or v)
        # A single-line literal may embed the whole key with \n escapes.
        if not payload:
            inline = re.findall(r"[A-Za-z0-9+/=]{%d,}" % MIN_PAYLOAD_CHARS, v)
            payload = max(inline, key=len) if inline else ""
            nlines = 1 if payload else 0
        ev["payload_chars"] = len(payload)
        ev["payload_lines"] = nlines
        if len(payload) >= MIN_PAYLOAD_CHARS and PRIVATE_LABELS.search(label):
            ev["payload_entropy"] = round(shannon(payload), 2)
            return KeyMaterialVerdict(
                "private_key_payload", True,
                f"PEM {label!r} block with a {len(payload)}-character base64 body "
                f"across {nlines} line(s). The body is key material.", ev)
        if PRIVATE_LABELS.search(label):
            return KeyMaterialVerdict(
                "pem_boundary_marker", False,
                f"PEM {label!r} delimiter with no base64 body "
                f"({len(payload)} payload characters, {MIN_PAYLOAD_CHARS} required). "
                f"The delimiter is a fixed, published string and carries no key "
                f"material; it is used to locate a key, not to hold one.", ev)
        return KeyMaterialVerdict(
            "pem_boundary_marker", False,
            f"PEM delimiter for label {label!r}, no private-key body.", ev)

    # -- raw key blobs ------------------------------------------------------ #
    if HEX_BLOB.match(v) and v.lower() not in KNOWN_TEST_VECTORS:
        ev["shape"] = "hex_blob"
        return KeyMaterialVerdict(
            "private_key_payload", True,
            f"{len(v)}-character hex blob; too long to be an identifier or "
            f"algorithm name.", ev)

    # -- role-based exclusions ---------------------------------------------- #
    if is_algorithm_identifier(v):
        return KeyMaterialVerdict(
            "algorithm_identifier", False,
            f"{v!r} is composed entirely of cryptographic algorithm, mode and "
            f"padding vocabulary. It names a primitive; it does not contain one.",
            ev)

    if CONFIG_LABEL.match(v):
        return KeyMaterialVerdict(
            "config_label", False,
            f"{v!r} is protocol or header vocabulary, not a credential.", ev)

    if is_external_key_reference(v):
        return KeyMaterialVerdict(
            "external_key_reference", False,
            f"{v!r} is a path or URL indicating WHERE key material lives. The "
            f"reference is not the key -- follow it and scan the target instead.",
            ev)

    if v in KNOWN_TEST_VECTORS:
        # Published in a specification. Not a leak, and not a hygiene item
        # either -- there is nothing to rotate.
        return KeyMaterialVerdict(
            "published_test_vector", False,
            f"{v!r} appears verbatim in published documentation and is public "
            f"by definition.", ev)

    if path and TEST_PATH.search(path):
        ev["path"] = path
        return KeyMaterialVerdict(
            "test_fixture", False,
            f"value lives under a test or fixture path ({path}). Still "
            f"reported, at reduced severity: a credential pasted into a test is "
            f"a hygiene item, not a category error, and dropping it would be "
            f"deletion disguised as classification.", ev)

    # -- nothing structural to go on: length and entropy decide -------------- #
    if len(v) < min_length:
        return KeyMaterialVerdict(
            "not_secret", False,
            f"{len(v)} characters, below the {min_length}-character floor.", ev)
    if shannon(v) < min_entropy:
        return KeyMaterialVerdict(
            "not_secret", False,
            f"entropy {shannon(v):.2f} below the {min_entropy} floor and no "
            f"structural evidence of key material.", ev)
    return KeyMaterialVerdict(
        "opaque_secret", True,
        f"{len(v)} characters at entropy {shannon(v):.2f}, with no structure "
        f"identifying it as an algorithm name, path, label or delimiter.", ev)


def looks_like_key_file(path: str) -> bool:
    """Files whose whole purpose is to hold key material."""
    return bool(re.search(
        r"(?i)\.(?:pem|key|p12|pfx|jks|keystore|der|asc|gpg|ppk)$|"
        r"(?:^|/)id_(?:rsa|dsa|ecdsa|ed25519)$", path or ""))
