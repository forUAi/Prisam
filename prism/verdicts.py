"""Verdict algebra for every adjudication path in PRISM.

A false-safe verdict is more dangerous than a missed finding: `adjudicate()`
*suppresses* a finding when an oracle says it is protected, so a wrong "safe"
silently deletes a real vulnerability from the report.

The defence is structural rather than procedural. "Protected" is not a string an
oracle can return; it is a claim that must be accompanied by one of four
enumerated bases, each of which is a form of *strong* evidence. `Verdict.protected()`
is the only constructor that can produce it and it refuses to build without a
basis. An oracle that merely failed to find a way in cannot express safety at
all -- the vocabulary does not contain the word.

Correspondingly, no oracle may adjudicate a sink family it does not understand.
`oracle_for()` returns `None` for unknown families and the caller emits
`unsupported`, which is a coverage statement, not a safety statement.
"""
from __future__ import annotations

from typing import Dict, Optional, Set

# --------------------------------------------------------------------------- #
# Closed verdict vocabulary
# --------------------------------------------------------------------------- #

#: Structural (Tier A) adjudication outcomes.
STRUCTURAL_VERDICTS: Set[str] = {
    "structurally_injectable",   # proof the value can leave its slot
    "structurally_protected",    # strong evidence of code/data separation; needs a basis
    "inconclusive",              # oracle understands the family, cannot decide
    "unsupported",               # oracle does not understand this sink family
}

#: Runtime (Tier B/C) outcomes. Owned by the executor protocol; listed here so
#: that one vocabulary governs every path that can end in a report.
RUNTIME_VERDICTS: Set[str] = {
    "proven_vulnerable",
    "not_reproduced",
    "inconclusive",
    "unsupported",
    "failed",
    "executor_unavailable",
    "contained_violation",
}

ALL_VERDICTS: Set[str] = STRUCTURAL_VERDICTS | RUNTIME_VERDICTS

#: The only verdicts that may cause a finding to be suppressed.
SUPPRESSING_VERDICTS: Set[str] = {"structurally_protected"}

#: Verdicts that must never be rendered, summarised, or exit-coded as "safe".
#: Every one of these means "we do not know", and the report must say so.
NON_SAFETY_VERDICTS: Set[str] = {
    "inconclusive", "unsupported", "not_reproduced", "failed",
    "executor_unavailable", "contained_violation",
}


# --------------------------------------------------------------------------- #
# Strong-evidence bases. This enumeration is the whole point of the module.
# --------------------------------------------------------------------------- #
PROTECTION_BASES: Dict[str, str] = {
    "binding_api":
        "A binding API with guaranteed code/data separation: the value travels "
        "to the interpreter out-of-band and never becomes statement text.",
    "context_exact_encoding":
        "A proven escaping or encoding transformation for the exact sink "
        "context, applied to the tainted slot itself.",
    "value_is_literal_leaf":
        "Complete path coverage with the value remaining a parameter or literal "
        "leaf under every escape probe in the declared probe set.",
    "formal_invariant":
        "An applicable formal invariant excludes the value from the sink.",
}


class VerdictError(ValueError):
    """Raised when an adjudication path tries to express safety it cannot support."""


# --------------------------------------------------------------------------- #
# Sink-family -> oracle registry. Unknown family => `unsupported`, never a guess.
# --------------------------------------------------------------------------- #

#: Sink families PRISM has an oracle for, mapped to the oracle name that
#: understands them. Anything absent is `unsupported` by construction.
ORACLE_FOR_FAMILY: Dict[str, str] = {
    "sql": "sql-ast",
    "ldap": "ldap-filter",
    "xpath": "xpath-ast",
    "nosql": "sql-ast",
    "exec": "argv-tokens",
    "fs_path": "path-containment",
    "file_write": "path-containment",
    "response_body": "html-ast",
}

#: Sink families that are explicitly known-but-unhandled. Listing them separately
#: from "never heard of it" lets the coverage certificate distinguish a gap we
#: have named from one we have not.
KNOWN_UNSUPPORTED_FAMILIES: Dict[str, str] = {
    "template": "Template-engine semantics (Jinja2/Thymeleaf/ERB) are not HTML "
                "semantics; adjudicating them with the HTML oracle would be an "
                "oracle judging a family it does not understand.",
    "deserialize": "Deserialization safety depends on the gadget space of the "
                   "runtime classpath, which is not a syntactic property.",
    "code_exec": "Arbitrary code evaluation has no protected form to prove.",
    "eval": "Arbitrary code evaluation has no protected form to prove.",
    "prompt": "Prompt-injection has no decidable syntactic separation.",
    "tool_invoke": "Tool invocation safety is a policy property, not a syntactic one.",
    "redirect": "No URL-grammar oracle.",
    "http_out": "No URL-grammar oracle.",
    "mail_header": "No RFC 5322 header oracle.",
    "log": "No log-injection oracle.",
    "xml_parse": "No XML/DTD oracle.",
}


def oracle_for(family: str) -> Optional[str]:
    """Name of the oracle that understands `family`, or None."""
    return ORACLE_FOR_FAMILY.get(family)


def unsupported_reason(family: str) -> str:
    """Why a family is unsupported. Named gaps read differently from unknown ones."""
    if family in KNOWN_UNSUPPORTED_FAMILIES:
        return KNOWN_UNSUPPORTED_FAMILIES[family]
    return (f"No oracle understands sink family {family!r}; PRISM will not "
            f"adjudicate it.")


# --------------------------------------------------------------------------- #
# Validation used by Proof.__post_init__
# --------------------------------------------------------------------------- #
def validate(verdict: str, basis: str = "", probe_set: str = "") -> None:
    """Reject any verdict that claims more than its evidence supports."""
    if verdict not in ALL_VERDICTS:
        raise VerdictError(
            f"{verdict!r} is not in the closed verdict vocabulary. "
            f"Structural: {sorted(STRUCTURAL_VERDICTS)}; "
            f"runtime: {sorted(RUNTIME_VERDICTS)}. "
            "In particular there is no 'safe': safety must be expressed as "
            "'structurally_protected' plus a basis from PROTECTION_BASES.")
    if verdict == "structurally_protected":
        if not basis:
            raise VerdictError(
                "structurally_protected requires an explicit basis. Failing to "
                "find a way in is not evidence of protection -- return "
                "'inconclusive' instead.")
        if basis not in PROTECTION_BASES:
            raise VerdictError(
                f"{basis!r} is not a recognised protection basis. "
                f"Permitted: {sorted(PROTECTION_BASES)}.")
        if basis == "value_is_literal_leaf" and not probe_set:
            raise VerdictError(
                "basis 'value_is_literal_leaf' asserts completeness under a "
                "probe set, so the probe set must be named and versioned; "
                "otherwise the claim is not auditable.")
    elif basis:
        raise VerdictError(
            f"verdict {verdict!r} must not carry a protection basis "
            f"({basis!r}): only structurally_protected may.")


def is_safety_claim(verdict: str) -> bool:
    """True only for verdicts that assert the sink is defended."""
    return verdict == "structurally_protected"
