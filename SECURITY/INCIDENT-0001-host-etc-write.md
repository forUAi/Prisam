# INCIDENT-0001 — experimental namespace sandbox host write

| Field | Value |
|---|---|
| Component | `prism/sandbox.py` experimental namespace sandbox |
| Class | containment failure: guest write reached the host filesystem |
| Severity | high |
| Disposition | component frozen, disabled by default, and excluded from production scanning |

## Summary

During adversarial development testing, code executed through PRISM’s experimental Linux `unshare` sandbox wrote the test path `/etc/prism_escape_test` on its ephemeral host environment. This was a real containment failure, not a hypothetical finding.

The public repository retains this curated technical record because it defines an important architectural boundary. Raw host inventories, local shell history, temporary runtime captures, and machine-specific audit material are intentionally not published.

## Root cause

The original design combined:

```text
unshare --user --map-root-user --mount
```

`--map-root-user` made the caller UID 0 inside the user namespace. A new mount namespace copied the host mount table but did not copy filesystem bytes or make inherited mounts read-only. The guest therefore saw the same writable host mounts with namespace-root permissions.

The underlying incorrect assumption was that a mount namespace contains filesystem writes by itself. It only isolates the mount table. Containment requires independently enforced read-only mounts, a private root/overlay, or a dedicated sandbox boundary.

The audit also found two defects in the attempted read-only seal:

1. mount failures were discarded and execution continued, making the seal fail open; and
2. a caller-controlled repository path was interpolated into a shell command without quoting.

## Response

- The internal sandbox is marked experimental and non-production.
- It is disabled by default and requires two independent opt-in signals.
- No normal repository scan path calls it.
- Seal construction fails closed and surfaces mount errors.
- Mount targets, including repository paths, are shell-quoted.
- An unavailable production executor returns `executor_unavailable`, never a safety verdict.
- Production execution responsibility belongs to Crucible; PRISM does not provide an automatic fallback.

The enforcing tests are in `tests/test_sandbox_frozen.py` and `tests/test_sandbox_escape.py`.

## Architectural lesson

Containment claims require adversarial evidence before they can protect a security conclusion. Plausible mechanism descriptions are not proof. This incident is why PRISM’s runtime contract separates hypothesis generation from execution and requires identity, controls, capture integrity, and cleanup before admitting runtime evidence.
