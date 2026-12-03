"""Fetch-only immutable dependency resolution and platform marker validation (T098: AT-F08)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from forgeproof.core.canonical import canonical_json
from forgeproof.storage.blobs import BlobStore

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class DependencyResolutionError(RuntimeError):
    """Approved dependency manifest failed offline digest, platform, or declaration validation."""


class MissingPlatformInputError(DependencyResolutionError):
    """Required dependency bytes for the target platform are absent."""


class DependencyDigestMismatchError(DependencyResolutionError):
    """Fetched or stored immutable dependency bytes do not match manifest SHA-256."""


class UndeclaredDependencyError(DependencyResolutionError):
    """Attempted to fetch or bind a dependency absent from the approved manifest."""


@dataclass(frozen=True)
class DependencySpec:
    name: str
    version: str
    sha256: str
    platforms: frozenset[str]
    immutable_archive: bool = True

    def __post_init__(self) -> None:
        if not self.name or not self.version:
            raise ValueError("dependency name and version are required")
        if type(self.sha256) is not str or _HEX64.fullmatch(self.sha256) is None:
            raise ValueError("dependency sha256 must be 64 lowercase hex chars")
        if not self.platforms:
            raise ValueError("dependency platforms must be non-empty")
        if not self.immutable_archive:
            raise ValueError("only fetch-only immutable dependency archives are permitted")


@dataclass(frozen=True)
class DependencyManifest:
    manifest_id: str
    target_platform: str
    specs: tuple[DependencySpec, ...]
    approved_by: str
    required_names: frozenset[str] = frozenset()

    def canonical_digest(self) -> str:
        body = {
            "manifest_id": self.manifest_id,
            "target_platform": self.target_platform,
            "approved_by": self.approved_by,
            "required_names": sorted(self.required_names),
            "specs": [
                {
                    "name": s.name,
                    "version": s.version,
                    "sha256": s.sha256,
                    "platforms": sorted(s.platforms),
                }
                for s in sorted(self.specs, key=lambda x: (x.name, x.version, x.sha256))
            ],
        }
        return hashlib.sha256(b"forgeproof.dep-manifest.v1\x00" + canonical_json(body)).hexdigest()


@dataclass(frozen=True)
class FrozenDependencyGraph:
    manifest_id: str
    manifest_digest: str
    target_platform: str
    resolved_digests: dict[str, str]
    graph_digest: str
    scripts_executed: bool = False


class OfflineDependencyResolver:
    """Resolves approved immutable dependency bytes offline by exact digest without running project scripts."""

    def __init__(self, blob_store: BlobStore, *, allow_network_fetch: bool = False):
        if allow_network_fetch:
            raise DependencyResolutionError("online project-script dependency fetch is prohibited")
        self.blob_store = blob_store
        self.allow_network_fetch = False

    def stage_verified_archive(self, archive_bytes: bytes, *, expected_sha256: str) -> str:
        """Fetch-only byte staging: hashes raw immutable bytes and seals into BlobStore without executing code."""
        if type(archive_bytes) is not bytes:
            raise ValueError("archive_bytes must be bytes")
        actual = hashlib.sha256(archive_bytes).hexdigest()
        if actual != expected_sha256:
            raise DependencyDigestMismatchError(
                f"staged archive digest mismatch: expected={expected_sha256} actual={actual}"
            )
        return self.blob_store.seal(self.blob_store.stage(archive_bytes))

    def resolve_offline(
        self,
        manifest: DependencyManifest,
        *,
        requested_names: frozenset[str] | None = None,
    ) -> FrozenDependencyGraph:
        """Validate platform markers, verify offline bytes by exact digest, and deny undeclared fetches."""
        if not manifest.approved_by:
            raise DependencyResolutionError("manifest lacks approval authority")
        if not manifest.target_platform:
            raise MissingPlatformInputError("target_platform must be specified")

        declared_names = {s.name for s in manifest.specs}
        if requested_names is not None:
            undeclared = sorted(requested_names - declared_names)
            if undeclared:
                raise UndeclaredDependencyError(f"undeclared dependency fetch blocked: {undeclared}")

        applicable: dict[str, DependencySpec] = {}
        for spec in manifest.specs:
            if manifest.target_platform in spec.platforms:
                if spec.name in applicable:
                    raise DependencyResolutionError(
                        f"duplicate dependency '{spec.name}' for platform '{manifest.target_platform}'"
                    )
                applicable[spec.name] = spec

        required = set(manifest.required_names)
        if requested_names is not None:
            required.update(requested_names)
        missing_for_platform = sorted(required - set(applicable.keys()))
        if missing_for_platform:
            raise MissingPlatformInputError(
                f"missing platform inputs for '{manifest.target_platform}': {missing_for_platform}"
            )

        if not applicable:
            raise MissingPlatformInputError(
                f"no dependencies match target platform '{manifest.target_platform}'"
            )

        resolved: dict[str, str] = {}
        for name in sorted(applicable):
            spec = applicable[name]
            try:
                raw = self.blob_store.read(spec.sha256)
            except FileNotFoundError as exc:
                raise MissingPlatformInputError(
                    f"offline bytes missing for '{spec.name}=={spec.version}' ({manifest.target_platform})"
                ) from exc
            except Exception as exc:
                raise DependencyDigestMismatchError(
                    f"offline digest integrity error for '{spec.name}': {exc}"
                ) from exc
            actual = hashlib.sha256(raw).hexdigest()
            if actual != spec.sha256:
                raise DependencyDigestMismatchError(
                    f"digest mismatch for '{spec.name}': expected={spec.sha256} actual={actual}"
                )
            resolved[f"{spec.name}=={spec.version}"] = actual

        manifest_digest = manifest.canonical_digest()
        graph_body = {
            "manifest_id": manifest.manifest_id,
            "manifest_digest": manifest_digest,
            "target_platform": manifest.target_platform,
            "resolved": resolved,
        }
        graph_digest = hashlib.sha256(
            b"forgeproof.dep-graph.v1\x00" + canonical_json(graph_body)
        ).hexdigest()
        return FrozenDependencyGraph(
            manifest_id=manifest.manifest_id,
            manifest_digest=manifest_digest,
            target_platform=manifest.target_platform,
            resolved_digests=resolved,
            graph_digest=graph_digest,
            scripts_executed=False,
        )
