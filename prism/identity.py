"""Content-addressed repository, artifact and analysis identity.

An absolute checkout path is provenance, not identity.  The same bytes checked
out elsewhere are the same subject; different bytes at the same path are not.
PRISM therefore binds every durable obligation to two immutable identities:

``ArtifactIdentity``
    The exact in-scope path/bytes/mode/symlink manifest that was analysed.

``AnalysisIdentity``
    The artifact plus scope, configuration, analyzer/registry, model policy and
    executor policy.  A change to any verdict-affecting input starts a distinct
    analysis and cannot resume obligations from the old one.

The implementation uses fail-closed, content-addressed tree hashing. It never
searches for a substitute checkout and never accepts an unreadable in-scope
file.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, Optional, Sequence, Tuple


IDENTITY_SCHEMA = "prism-artifact-identity/1"
ANALYSIS_IDENTITY_SCHEMA = "prism-analysis-identity/1"


class IdentityError(RuntimeError):
    """The subject cannot be identified exactly enough to analyse safely."""


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


def digest_value(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _normal_relpath(root: str, path: str) -> str:
    absolute = path if os.path.isabs(path) else os.path.join(root, path)
    rel = os.path.relpath(os.path.abspath(absolute), root)
    if rel == os.pardir or rel.startswith(os.pardir + os.sep):
        raise IdentityError("in-scope path escapes repository root: %r" % path)
    return rel.replace(os.sep, "/")


@dataclass(frozen=True)
class FileIdentity:
    path: str
    kind: str                  # file | symlink
    sha256: str
    size: int
    executable: bool
    symlink_target: str = ""


@dataclass(frozen=True)
class ArtifactIdentity:
    schema: str
    artifact_id: str
    manifest_digest: str
    file_count: int
    total_bytes: int
    files: Tuple[FileIdentity, ...]
    vcs_revision: str = ""
    vcs_dirty: Optional[bool] = None
    repository_root: str = ""  # provenance only; excluded from artifact_id

    def identity_payload(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "manifest_digest": self.manifest_digest,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
        }

    def dict(self) -> Dict[str, Any]:
        return asdict(self)


def _git_provenance(root: str) -> Tuple[str, Optional[bool]]:
    try:
        revision = subprocess.run(
            ["git", "-C", root, "rev-parse", "HEAD"], check=False,
            capture_output=True, text=True, timeout=10).stdout.strip()
        if not revision:
            return "", None
        status = subprocess.run(
            ["git", "-C", root, "status", "--porcelain=v1", "--untracked-files=all"],
            check=False, capture_output=True, text=True, timeout=20)
        return revision, bool(status.stdout) if status.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return "", None


def identify_artifact(root: str, paths: Iterable[str], *,
                      include_vcs_provenance: bool = True) -> ArtifactIdentity:
    """Identify the exact declared file scope.

    ``paths`` must be the files the scanner plans to read.  Directories are not
    expanded here: expansion belongs to repository discovery and its result is
    itself part of the scope identity.  Symlinks are identified by link target
    *and* by the bytes that opening the path would give the scanner.
    """
    root = os.path.realpath(os.path.abspath(root))
    if not os.path.isdir(root):
        raise IdentityError("repository root does not exist: %r" % root)

    relpaths = sorted(set(_normal_relpath(root, p) for p in paths))
    files = []
    for rel in relpaths:
        path = os.path.join(root, rel.replace("/", os.sep))
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise IdentityError("cannot stat in-scope file %s: %s" %
                                (rel, exc)) from exc
        if stat.S_ISDIR(st.st_mode):
            raise IdentityError("identity scope contains a directory, not a file: %s" % rel)
        is_link = stat.S_ISLNK(st.st_mode)
        target = os.readlink(path) if is_link else ""
        try:
            with open(path, "rb") as fh:
                content = fh.read()
        except OSError as exc:
            raise IdentityError("cannot read in-scope file %s: %s" %
                                (rel, exc)) from exc
        files.append(FileIdentity(
            path=rel, kind="symlink" if is_link else "file",
            sha256=hashlib.sha256(content).hexdigest(), size=len(content),
            executable=bool(st.st_mode & 0o111), symlink_target=target))

    manifest_payload = [asdict(f) for f in files]
    manifest_digest = digest_value(manifest_payload)
    payload = {
        "schema": IDENTITY_SCHEMA,
        "manifest_digest": manifest_digest,
        "file_count": len(files),
        "total_bytes": sum(f.size for f in files),
    }
    artifact_id = digest_value(payload)
    revision, dirty = _git_provenance(root) if include_vcs_provenance else ("", None)
    return ArtifactIdentity(
        schema=IDENTITY_SCHEMA, artifact_id=artifact_id,
        manifest_digest=manifest_digest, file_count=len(files),
        total_bytes=payload["total_bytes"], files=tuple(files),
        vcs_revision=revision, vcs_dirty=dirty, repository_root=root)


@dataclass(frozen=True)
class AnalysisIdentity:
    schema: str
    analysis_id: str
    artifact_id: str
    scope_digest: str
    configuration_digest: str
    analyzer_digest: str
    registry_digest: str
    model_policy_digest: str
    executor_policy_digest: str

    def identity_payload(self) -> Dict[str, str]:
        return {
            "schema": self.schema,
            "artifact_id": self.artifact_id,
            "scope_digest": self.scope_digest,
            "configuration_digest": self.configuration_digest,
            "analyzer_digest": self.analyzer_digest,
            "registry_digest": self.registry_digest,
            "model_policy_digest": self.model_policy_digest,
            "executor_policy_digest": self.executor_policy_digest,
        }

    def dict(self) -> Dict[str, str]:
        return asdict(self)


def identify_analysis(artifact: ArtifactIdentity, *, scope: Any,
                      configuration: Any, analyzer: Any,
                      registry: Any, model_policy: Any = None,
                      executor_policy: Any = None) -> AnalysisIdentity:
    parts = {
        "schema": ANALYSIS_IDENTITY_SCHEMA,
        "artifact_id": artifact.artifact_id,
        "scope_digest": digest_value(scope),
        "configuration_digest": digest_value(configuration),
        "analyzer_digest": digest_value(analyzer),
        "registry_digest": digest_value(registry),
        "model_policy_digest": digest_value(model_policy or {}),
        "executor_policy_digest": digest_value(executor_policy or {}),
    }
    return AnalysisIdentity(
        analysis_id=digest_value(parts), **parts)


def module_bundle_digest(paths: Sequence[str]) -> str:
    """Digest verdict-affecting module bytes without importing those modules."""
    manifest = []
    for path in sorted(set(os.path.abspath(p) for p in paths)):
        try:
            with open(path, "rb") as fh:
                body = fh.read()
        except OSError as exc:
            raise IdentityError("cannot read analyzer module %s: %s" %
                                (path, exc)) from exc
        manifest.append((os.path.basename(path), hashlib.sha256(body).hexdigest()))
    return digest_value(manifest)
