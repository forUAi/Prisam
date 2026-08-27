"""PRISM -- compile, don't crawl.

Read the codebase once into a security-semantic IR, then evaluate all 86 taxonomy
classes as queries over that IR. Cost collapses from O(classes x LOC) to
O(LOC) + O(classes x IR).
"""
from .pipeline import scan, Inventory          # noqa: F401
from .compiler import compile_repository       # noqa: F401
from .deterministic_validators import (        # noqa: F401
    production_deterministic_adjudicator,
)
from .model import Finding, ScanResult, SecurityFacts  # noqa: F401
from .taxonomy import TAXONOMY, BY_ID          # noqa: F401

__version__ = "0.3.0-alpha"
__all__ = ["scan", "compile_repository", "Finding", "ScanResult",
           "SecurityFacts", "TAXONOMY", "BY_ID",
           "production_deterministic_adjudicator"]
