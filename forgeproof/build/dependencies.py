"""Offline verified dependency resolution without executing package scripts."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from forgeproof.storage.blobs import BlobStore

_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class DependencyDigestMismatchError(ValueError):
    """Raised when staged or stored dependency bytes fail digest verification."""


class MissingPlatformInputError(ValueError):
    """Raised when a required dependency lacks an approved archive for the target platform."""


class AmbiguousDependencyError(ValueError):
    """Raised when more than one approved spec matches a dependency name for the target platform."""


class UndeclaredDependencyError(ValueError):
    """Raised when resolution requests a dependency not declared in the approved manifest."""


@dataclass(frozen=True)
class DependencySpec:
    name: str
    version: str
    sha256: str
    supported_platforms: frozenset[str]

    def __post_init__(self) -> None:
        if type(self.name) is not str or not self.name.strip():
            raise ValueError("dependency name must be a non-empty string")
        if type(self.version) is not str or not self.version.strip():
            raise ValueError("dependency version must be a non-empty string")
        if type(self.sha256) is not str or not _SHA256_RE.fullmatch(self.sha256):
            raise ValueError("dependency sha256 must be a 64-char lowercase hex string")
        if not isinstance(self.supported_platforms, frozenset) or not self.supported_platforms:
            raise ValueError("supported_platforms must be a non-empty frozenset")


@dataclass(frozen=True)
class DependencyManifest:
    manifest_id: str
    target_platform: str
    approved_by: str
    required_names: frozenset[str]
    specs: tuple[DependencySpec, ...]


@dataclass(frozen=True)
class ResolvedDependencyGraph:
    manifest_id: str
    target_platform: str
    resolved_digests: dict[str, str]
    scripts_executed: bool = False


class OfflineDependencyResolver:
    """Resolve approved dependencies strictly from local verified blobs without running install scripts."""

    def __init__(self, blob_store: BlobStore) -> None:
        if not isinstance(blob_store, BlobStore):
            raise ValueError("blob_store must be a BlobStore")
        self._blobs = blob_store

    def stage_verified_archive(self, archive_bytes: bytes, *, expected_sha256: str) -> str:
        if type(archive_bytes) is not bytes:
            raise DependencyDigestMismatchError("archive_bytes must be bytes")
        if type(expected_sha256) is not str or not _SHA256_RE.fullmatch(expected_sha256):
            raise DependencyDigestMismatchError("expected_sha256 must be a 64-char lowercase hex string")
        actual = hashlib.sha256(archive_bytes).hexdigest()
        if actual != expected_sha256:
            raise DependencyDigestMismatchError(
                f"archive digest mismatch: expected {expected_sha256}, got {actual}"
            )
        sealed = self._blobs.seal(self._blobs.stage(archive_bytes))
        if sealed != expected_sha256:
            raise DependencyDigestMismatchError("sealed archive digest mismatch")
        return sealed

    def resolve_offline(
        self,
        manifest: DependencyManifest,
        *,
        requested_names: frozenset[str] | None = None,
    ) -> ResolvedDependencyGraph:
        if not isinstance(manifest, DependencyManifest):
            raise ValueError("manifest must be a DependencyManifest")
        declared_by_name: dict[str, list[DependencySpec]] = {}
        for spec in manifest.specs:
            declared_by_name.setdefault(spec.name, []).append(spec)

        targets = set(manifest.required_names)
        if requested_names is not None:
            for name in requested_names:
                if name not in declared_by_name:
                    raise UndeclaredDependencyError(f"undeclared dependency requested: {name}")
                targets.add(name)

        resolved: dict[str, str] = {}
        for name in sorted(targets):
            candidates = declared_by_name.get(name)
            if not candidates:
                raise UndeclaredDependencyError(f"required dependency not declared in specs: {name}")
            matches = [spec for spec in candidates if manifest.target_platform in spec.supported_platforms]
            if not matches:
                raise MissingPlatformInputError(
                    f"dependency {name} has no input for platform {manifest.target_platform}"
                )
            if len(matches) > 1:
                # A frozen graph must not depend on spec ordering to pick a version or archive.
                raise AmbiguousDependencyError(
                    f"dependency {name} has {len(matches)} approved specs for platform {manifest.target_platform}"
                )
            platform_match = matches[0]
            try:
                raw = self._blobs.read(platform_match.sha256)
            except Exception as exc:
                raise DependencyDigestMismatchError(
                    f"verified archive missing for {name}=={platform_match.version}"
                ) from exc
            if hashlib.sha256(raw).hexdigest() != platform_match.sha256:
                raise DependencyDigestMismatchError(
                    f"stored archive corrupted for {name}=={platform_match.version}"
                )
            resolved[f"{platform_match.name}=={platform_match.version}"] = platform_match.sha256

        return ResolvedDependencyGraph(
            manifest_id=manifest.manifest_id,
            target_platform=manifest.target_platform,
            resolved_digests=resolved,
            scripts_executed=False,
        )
