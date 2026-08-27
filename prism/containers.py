"""Value-set analysis for collections: which slot of a container is tainted.

Treating a collection as a single tainted blob is what a scanner does when it
has no model of the container at all. It is wrong in both directions:

    map.put("a", param); x = map.get("b");        // x is NOT tainted
    list.add("safe"); list.add(param);
    list.remove(0);    bar = list.get(1);          // bar is NOT tainted
    argList.add("echo " + param); pb.command(argList);   // argList IS tainted

The first two are the OWASP Benchmark's collection traps and the third is the
shape of a real command injection, so a model that gets one right by giving up
on the other is not usable. This module tracks taint per literal key and per
list position, and falls back to whole-container taint only when the key or
index is not a literal -- which is the honest answer, and the conservative one.

Deliberately bounded: positions are tracked only while every mutation is
understood. One unmodelled mutation collapses the container to "some element is
tainted", because a stale position map is worse than no position map.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Dict, List, Optional

_INT = re.compile(r"^[+-]?\d+$")
_STR = re.compile(r"""^(["'])(.*)\1$""", re.S)

#: Appending to the end.
APPEND = re.compile(r"\.(add|append|push|addLast|offer|addElement|extend)$")
#: Keyed write: first argument is the key.
KEYED_PUT = re.compile(r"\.(put|putIfAbsent|set|setAt|setProperty|setAttribute)$")
#: Positional removal.
REMOVE = re.compile(r"\.(remove|removeAt|delete|pop|splice)$")
#: Reads.
KEYED_GET = re.compile(r"\.(get|getOrDefault|opt|getString|getValue|getProperty|"
                       r"getAttribute|item|at|fetch|elementAt)$")


def literal_key(src: str) -> Optional[str]:
    m = _STR.match(src.strip())
    return m.group(2) if m else None


def literal_index(src: str) -> Optional[int]:
    s = src.strip()
    return int(s) if _INT.match(s) else None


class ContainerModel:
    """Per-scope taint state for containers. `sid` is a source id; None = clean."""

    def __init__(self) -> None:
        self.keys: Dict[str, Dict[str, Optional[str]]] = defaultdict(dict)
        self.seq: Dict[str, List[Optional[str]]] = defaultdict(list)
        #: Containers whose internal structure we stopped tracking.
        self.opaque: Dict[str, Optional[str]] = {}
        self.known: set = set()

    # ---------------------------------------------------------------- writes
    def mutate(self, container: str, method: str, parts: List[str],
               sid: Optional[str]) -> None:
        """Record a mutation. `sid` is the taint of the value being stored."""
        self.known.add(container)
        if KEYED_PUT.search(method) and len(parts) >= 2:
            k = literal_key(parts[0])
            if k is not None:
                self.keys[container][k] = sid
                return
            i = literal_index(parts[0])
            if i is not None and 0 <= i < len(self.seq[container]):
                self.seq[container][i] = sid
                return
            self._collapse(container, sid)
            return
        if APPEND.search(method):
            self.seq[container].append(sid)
            return
        if REMOVE.search(method) and parts:
            i = literal_index(parts[0])
            if i is not None and 0 <= i < len(self.seq[container]):
                self.seq[container].pop(i)
                return
            k = literal_key(parts[0])
            if k is not None:
                self.keys[container].pop(k, None)
                return
            self._collapse(container, sid)
            return
        # Any other mutation: we no longer know the layout.
        self._collapse(container, sid)

    def _collapse(self, container: str, sid: Optional[str]) -> None:
        """Stop tracking positions. A stale layout is worse than none."""
        cur = self.opaque.get(container)
        self.opaque[container] = cur or sid or self.container_taint(container)
        self.seq.pop(container, None)
        self.keys.pop(container, None)

    # ---------------------------------------------------------------- reads
    def read(self, container: str, method: str, parts: List[str]):
        """Taint of the value read out.

        Returns (known, sid). `known=False` means this model cannot answer and
        the caller must fall back to whole-container taint.
        """
        if container not in self.known:
            return False, None
        if container in self.opaque:
            return True, self.opaque[container]
        if not KEYED_GET.search(method):
            return False, None
        if not parts:
            return True, self.container_taint(container)
        k = literal_key(parts[0])
        if k is not None and container in self.keys:
            return True, self.keys[container].get(k)
        i = literal_index(parts[0])
        if i is not None and container in self.seq:
            seq = self.seq[container]
            return True, (seq[i] if 0 <= i < len(seq) else None)
        # Non-literal key or index: any tainted element could come out.
        return True, self.container_taint(container)

    def container_taint(self, container: str) -> Optional[str]:
        """Taint of the container as a whole -- what a sink consuming it sees."""
        if container in self.opaque and self.opaque[container]:
            return self.opaque[container]
        for sid in self.seq.get(container, []):
            if sid:
                return sid
        for sid in self.keys.get(container, {}).values():
            if sid:
                return sid
        return None
