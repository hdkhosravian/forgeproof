"""Multi-subject type identity binding and evidence applicability (T100)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from forgeproof.core.canonical import canonical_json

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)

SUBJECT_TYPES = frozenset(
    {
        "native_executable",
        "interpreted_bundle",
        "oci_platform_image",
        "service_bundle",
    }
)


class SubjectIdentityError(ValueError):
    """Subject descriptor is incomplete, unresolved (e.g. raw OCI index), or invalid."""


def _require_sha256(value: str, field: str) -> str:
    if type(value) is not str or _HEX64.fullmatch(value) is None:
        raise SubjectIdentityError(f"{field} must be a 64-char lowercase sha256 hex digest")
    return value


@dataclass(frozen=True)
class NamedSubject:
    subject_type: str
    name: str
    platform: str
    identity_digest: str
    canonical_spec: dict


def build_native_executable_subject(
    *,
    name: str,
    platform: str,
    binary_digest: str,
    toolchain_digest: str,
) -> NamedSubject:
    if not name or not platform:
        raise SubjectIdentityError("name and platform required")
    spec = {
        "subject_type": "native_executable",
        "name": name,
        "platform": platform,
        "binary_digest": _require_sha256(binary_digest, "binary_digest"),
        "toolchain_digest": _require_sha256(toolchain_digest, "toolchain_digest"),
    }
    digest = hashlib.sha256(b"forgeproof.subject.v1\x00" + canonical_json(spec)).hexdigest()
    return NamedSubject("native_executable", name, platform, digest, spec)


def build_interpreted_bundle_subject(
    *,
    name: str,
    platform: str,
    source_tree_digest: str,
    interpreter_digest: str,
    dependency_graph_digest: str,
) -> NamedSubject:
    """Bind source tree, exact interpreter digest, and dependency closure into subject identity."""
    if not name or not platform:
        raise SubjectIdentityError("name and platform required")
    spec = {
        "subject_type": "interpreted_bundle",
        "name": name,
        "platform": platform,
        "source_tree_digest": _require_sha256(source_tree_digest, "source_tree_digest"),
        "interpreter_digest": _require_sha256(interpreter_digest, "interpreter_digest"),
        "dependency_graph_digest": _require_sha256(dependency_graph_digest, "dependency_graph_digest"),
    }
    digest = hashlib.sha256(b"forgeproof.subject.v1\x00" + canonical_json(spec)).hexdigest()
    return NamedSubject("interpreted_bundle", name, platform, digest, spec)


def build_oci_platform_image_subject(
    *,
    name: str,
    platform: str,
    platform_manifest_digest: str,
    layer_digests: tuple[str, ...],
    runtime_closure_digest: str,
    is_unresolved_index: bool = False,
) -> NamedSubject:
    """Bind a resolved platform-specific OCI image manifest + ordered layers; rejects raw multi-arch indexes."""
    if is_unresolved_index:
        raise SubjectIdentityError("raw unresolved OCI index rejected; resolve concrete platform manifest first")
    if not name or not platform:
        raise SubjectIdentityError("name and platform required")
    if not layer_digests:
        raise SubjectIdentityError("oci_platform_image requires at least one layer digest")
    layers = [_require_sha256(d, "layer_digest") for d in layer_digests]
    spec = {
        "subject_type": "oci_platform_image",
        "name": name,
        "platform": platform,
        "platform_manifest_digest": _require_sha256(platform_manifest_digest, "platform_manifest_digest"),
        "layer_digests": layers,  # Order is preserved strictly!
        "runtime_closure_digest": _require_sha256(runtime_closure_digest, "runtime_closure_digest"),
    }
    digest = hashlib.sha256(b"forgeproof.subject.v1\x00" + canonical_json(spec)).hexdigest()
    return NamedSubject("oci_platform_image", name, platform, digest, spec)


def build_service_bundle_subject(
    *,
    name: str,
    platform: str,
    service_artifact_digest: str,
    migration_digests: tuple[str, ...],
    config_schema_digest: str,
) -> NamedSubject:
    """Bind service artifact, ordered database migration sequence, and config schema into subject identity."""
    if not name or not platform:
        raise SubjectIdentityError("name and platform required")
    migrations = [_require_sha256(m, "migration_digest") for m in migration_digests]
    spec = {
        "subject_type": "service_bundle",
        "name": name,
        "platform": platform,
        "service_artifact_digest": _require_sha256(service_artifact_digest, "service_artifact_digest"),
        "migration_digests": migrations,  # Order-sensitive: reordering migrations changes identity!
        "config_schema_digest": _require_sha256(config_schema_digest, "config_schema_digest"),
    }
    digest = hashlib.sha256(b"forgeproof.subject.v1\x00" + canonical_json(spec)).hexdigest()
    return NamedSubject("service_bundle", name, platform, digest, spec)


@dataclass(frozen=True)
class SubjectEvidenceBinding:
    receipt_id: str
    subject_identity_digest: str
    criterion: str
    outcome: str


class SubjectEvidenceRegistry:
    """Tracks verification evidence by exact subject identity; any change invalidates prior evidence."""

    def __init__(self) -> None:
        self._bindings: list[SubjectEvidenceBinding] = []

    def record(self, binding: SubjectEvidenceBinding) -> None:
        self._bindings.append(binding)

    def has_applicable_pass(self, subject: NamedSubject, *, required_criteria: frozenset[str]) -> tuple[bool, tuple[str, ...]]:
        passed = {
            b.criterion
            for b in self._bindings
            if b.subject_identity_digest == subject.identity_digest and b.outcome == "PASS"
        }
        missing = tuple(sorted(required_criteria - passed))
        return (len(missing) == 0, missing)
