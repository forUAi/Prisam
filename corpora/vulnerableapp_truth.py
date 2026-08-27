"""Ground truth for OWASP VulnerableApp, read from the corpus's own annotations.

WHY THIS IS ITS OWN MODULE
--------------------------
Two tools were each deriving it with a fixed-size look-back window, and both
were wrong in the same way. The annotation order in this corpus is

    @AttackVector(...)              <- the marker that says "vulnerable"
    @ChallengeCard(...)             <- often 800+ characters of hints
    @VulnerableAppRequestMapping(   <- what the parser splits on
            value = LevelConstants.LEVEL_1, ...)
    public ResponseEntity<...> getCarInformationLevel1(...)

A `[-900:]` window before the mapping therefore falls SHORT of @AttackVector
whenever the challenge card is verbose, and the level is silently scored as
corrected. `getCarInformationLevel1` -- `"select * from cars where id=" + id`,
raw concatenation, no sanitiser -- was being counted as a CORRECTED control that
PRISM must not flag.

That mislabels in the direction that flatters nothing: real vulnerabilities move
into the negative class, so detecting them counts as a false positive and
missing them counts as a true negative. Every FPR computed that way is inflated
and every recall denominator is wrong.

The fix is to stop guessing the extent of the annotation block. A Java
annotation block runs from the end of the previous member to the declaration it
decorates, so walk back to the previous `}` or `;` at brace depth zero and read
the whole thing.
"""
from __future__ import annotations

import os
import re
from typing import Dict, Tuple

_MAPPING = re.compile(r"@VulnerableAppRequestMapping\b")
_ATTACK = re.compile(r"@AttackVector\b")
_SECURE = re.compile(r"variant\s*=\s*Variant\.SECURE")
_METHOD = re.compile(r"public\s+[\w<>,\s\[\]]+?\s+(\w+)\s*\(")
#: The vulnerability family the corpus itself names, so a scorer can exclude
#: families PRISM does not claim instead of counting them as misses.
_VTYPE = re.compile(r"vulnerabilityExposed\s*=\s*VulnerabilityType\.(\w+)")


def _annotation_block(src: str, at: int) -> str:
    """The full annotation block ending at `at`, however long it is.

    Walks back to the end of the previous member -- `}` or `;` outside any
    bracket -- rather than assuming a character budget.
    """
    depth = 0
    i = at - 1
    while i >= 0:
        ch = src[i]
        if ch in ")}]":
            depth += 1
        elif ch in "({[":
            depth -= 1
            if depth < 0:            # ran out of the enclosing class body
                return src[i + 1:at]
        elif ch == ";" and depth == 0:
            return src[i + 1:at]
        elif ch == "}" and depth == 1:
            pass
        i -= 1
    return src[:at]


#: Three states, not two. A level with no @AttackVector is not a CORRECTED
#: control -- the corpus simply says nothing about it. UrlParamBasedRFI is the
#: clear case: two levels named ...Unsecure and ...UnsecureLevel2, doing
#: `new URL(userInput)` straight into restTemplate.getForObject, and the file
#: never imports @AttackVector at all. Folding those into the negative class
#: turns two genuine SSRF detections into false positives and inflates FPR from
#: 0% to 22%. Unlabelled is its own answer.
VULNERABLE, CORRECTED, UNLABELLED = "vulnerable", "corrected", "unlabelled"


def levels3(corpus_path: str) -> Dict[Tuple[str, str], str]:
    """(file, method) -> vulnerable | corrected | unlabelled."""
    out: Dict[Tuple[str, str], str] = {}
    root = os.path.join(corpus_path, "src", "main", "java")
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d != ".git"]
        for fn in sorted(fns):
            if not fn.endswith(".java"):
                continue
            src = open(os.path.join(dp, fn), encoding="utf-8",
                       errors="replace").read()
            for m in _MAPPING.finditer(src):
                block = _annotation_block(src, m.start())
                after = src[m.start():m.start() + 600]
                meth = _METHOD.search(src[m.start():m.start() + 1200])
                if not meth:
                    continue
                if not _ATTACK.search(block):
                    st = UNLABELLED
                elif _SECURE.search(after):
                    st = CORRECTED
                else:
                    st = VULNERABLE
                out[(fn, meth.group(1))] = st
    return out


def levels4(corpus_path: str):
    """(file, method, vulnerable, vulnerability_type) for labelled levels only.

    The type comes from the corpus's own `vulnerabilityExposed`, read from the
    same annotation block, so a scorer can exclude families PRISM does not claim
    rather than silently counting them as misses.
    """
    states = levels3(corpus_path)
    types: Dict[Tuple[str, str], str] = {}
    root = os.path.join(corpus_path, "src", "main", "java")
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d != ".git"]
        for fn in sorted(fns):
            if not fn.endswith(".java"):
                continue
            src = open(os.path.join(dp, fn), encoding="utf-8",
                       errors="replace").read()
            for m in _MAPPING.finditer(src):
                block = _annotation_block(src, m.start())
                meth = _METHOD.search(src[m.start():m.start() + 1200])
                if not meth:
                    continue
                t = _VTYPE.search(block)
                types[(fn, meth.group(1))] = t.group(1) if t else ""
    out = []
    for (fn, meth), st in sorted(states.items()):
        if st == UNLABELLED:
            continue
        out.append((fn, meth, st == VULNERABLE, types.get((fn, meth), "")))
    return out


def levels(corpus_path: str) -> Dict[Tuple[str, str], bool]:
    """(file, method) -> vulnerable, from @AttackVector and Variant.SECURE.

    A level is vulnerable when its annotation block carries @AttackVector and
    does NOT declare itself the secure variant. `variant = Variant.SECURE` is
    the corpus's own word for the corrected sibling of a matched pair, and 35
    levels declare it while also carrying an @AttackVector that merely DESCRIBES
    the vulnerability being corrected (IDOR_LEVEL_5_SECURE_RBAC, for instance).
    """
    out: Dict[Tuple[str, str], bool] = {}
    root = os.path.join(corpus_path, "src", "main", "java")
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d != ".git"]
        for fn in sorted(fns):
            if not fn.endswith(".java"):
                continue
            src = open(os.path.join(dp, fn), encoding="utf-8",
                       errors="replace").read()
            for m in _MAPPING.finditer(src):
                block = _annotation_block(src, m.start())
                after = src[m.start():m.start() + 600]
                meth = _METHOD.search(src[m.start():m.start() + 1200])
                if not meth:
                    continue
                vulnerable = bool(_ATTACK.search(block)) and \
                    not _SECURE.search(after)
                out[(fn, meth.group(1))] = vulnerable
    return out
