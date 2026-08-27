#!/usr/bin/env python3
"""Render the canonical vulnerability-class matrix from prism.registry."""
from __future__ import annotations

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from prism.registry import all_specs  # noqa: E402


def _cell(value) -> str:
    return str(value or "—").replace("|", "\\|").replace("\n", " ")


def render() -> str:
    lines = [
        "# PRISM vulnerability-class analysis matrix",
        "",
        "Generated from `prism/registry.py`; do not edit rows by hand. "
        "`prism/taxonomy.py` remains the sole authority for class identity and name.",
        "",
        "`enumerable` means enumerable relative to the stated Security IR universe, "
        "not exhaustive repository security coverage. Bounded, heuristic, runtime- "
        "and environment-dependent rows retain those qualifications in every certificate.",
        "",
        "| class | role | primitive(s) | applicability | analysis universe | candidate generation | completeness kind | runtime strategy / current support | generator |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for spec in all_specs():
        runtime = spec.runtime_strategy.value
        if spec.runtime_profile:
            runtime += ": " + spec.runtime_profile
        runtime += " / " + spec.runtime_support.value
        generator = spec.generator_status.value
        if spec.limitation:
            generator += ": " + spec.limitation
        lines.append("| %d %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            spec.class_id, _cell(spec.name), _cell(spec.class_role.value),
            _cell(", ".join(spec.primitives)), _cell(spec.applicability),
            _cell(spec.analysis_universe), _cell(spec.candidate_generation),
            _cell(spec.completeness_kind.value), _cell(runtime), _cell(generator)))
    lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", metavar="PATH")
    parser.add_argument("--write", metavar="PATH")
    args = parser.parse_args(argv)
    body = render()
    if args.check:
        try:
            with open(args.check, encoding="utf-8") as fh:
                current = fh.read()
        except OSError:
            return 1
        return 0 if current == body else 1
    if args.write:
        with open(args.write, "w", encoding="utf-8") as fh:
            fh.write(body)
        return 0
    sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
