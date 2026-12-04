"""Multi-subject canonical identities and trust-verified evidence bindings (T100)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

from forgeproof.authority.trust import TrustCustodian, TrustCustodyError, WitnessedReceipt
from forgeproof.core.canonical import canonical_json

_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class SubjectIdentityError(ValueError):
    """Raised when a subject identity or evidence binding is malformed or unverified."""


def _require_sha256(value: str, field: str) -> str:
    if type(value) is not str or not _SHA256_RE.fullmatch(value):
        raise SubjectIdentityError(f"{field} must be a 64-char lowercase hex sha256")
    return value


def _require_nonempty_str(value: str, field: str) -> str:
    if type(value) is not str or not value.strip():
        raise SubjectIdentityError(f"{field} must be a non-empty string")
    return value


def _verify_bytes(declared: str, data: bytes | None, field: str) -> None:
    """Optional check that supplied bytes really hash to the declared digest (T100); None skips it."""
    if data is not None and (type(data) is not bytes or hashlib.sha256(data).hexdigest() != declared):
        raise SubjectIdentityError(f"{field} bytes do not hash to the declared digest")


@dataclass(frozen=True)
class SubjectIdentity:
    kind: str
    name: str
    platform: str
    components: dict[str, Any]
    identity_digest: str


@dataclass(frozen=True)
class SubjectEvidenceBinding:
    receipt_id: str
    subject_digest: str
    criterion: str
    outcome: str
    signer_key_id: str | None = None
    receipt: WitnessedReceipt | None = None


def _make_subject(kind: str, name: str, platform: str, components: dict[str, Any]) -> SubjectIdentity:
    _require_nonempty_str(name, "name")
    _require_nonempty_str(platform, "platform")
    canonical_payload = {
        "kind": kind,
        "name": name,
        "platform": platform,
        "components": components,
    }
    digest = hashlib.sha256(
        b"forgeproof.subject-identity.v1\0" + canonical_json(canonical_payload)
    ).hexdigest()
    return SubjectIdentity(
        kind=kind,
        name=name,
        platform=platform,
        components=components,
        identity_digest=digest,
    )


def build_native_executable_subject(
    *,
    name: str,
    platform: str,
    binary_digest: str,
    toolchain_digest: str,
    binary_bytes: bytes | None = None,
) -> SubjectIdentity:
    _verify_bytes(_require_sha256(binary_digest, "binary_digest"), binary_bytes, "binary")
    return _make_subject(
        "native_executable",
        name,
        platform,
        {
            "binary_digest": _require_sha256(binary_digest, "binary_digest"),
            "toolchain_digest": _require_sha256(toolchain_digest, "toolchain_digest"),
        },
    )


def build_oci_platform_image_subject(
    *,
    name: str,
    platform: str,
    platform_manifest_digest: str,
    layer_digests: tuple[str, ...] | list[str],
    runtime_closure_digest: str,
    is_unresolved_index: bool = False,
    manifest_bytes: bytes | None = None,
    layer_blobs: tuple[bytes, ...] | list[bytes] | None = None,
) -> SubjectIdentity:
    if is_unresolved_index:
        raise SubjectIdentityError("unresolved multi-arch OCI index cannot be a verification subject")
    if not isinstance(layer_digests, (tuple, list)) or not layer_digests:
        raise SubjectIdentityError("layer_digests must be a non-empty ordered sequence")
    checked_layers = [_require_sha256(d, "layer_digest") for d in layer_digests]
    _verify_bytes(_require_sha256(platform_manifest_digest, "platform_manifest_digest"), manifest_bytes, "OCI manifest")
    if layer_blobs is not None:
        if len(layer_blobs) != len(checked_layers):
            raise SubjectIdentityError("layer_blobs must match layer_digests one-to-one")
        for digest, blob in zip(checked_layers, layer_blobs):
            _verify_bytes(digest, blob, "OCI layer")
    return _make_subject(
        "oci_platform_image",
        name,
        platform,
        {
            "platform_manifest_digest": _require_sha256(platform_manifest_digest, "platform_manifest_digest"),
            "layer_digests": checked_layers,
            "runtime_closure_digest": _require_sha256(runtime_closure_digest, "runtime_closure_digest"),
        },
    )


def build_interpreted_bundle_subject(
    *,
    name: str,
    platform: str,
    source_tree_digest: str,
    interpreter_digest: str,
    dependency_graph_digest: str,
) -> SubjectIdentity:
    return _make_subject(
        "interpreted_bundle",
        name,
        platform,
        {
            "source_tree_digest": _require_sha256(source_tree_digest, "source_tree_digest"),
            "interpreter_digest": _require_sha256(interpreter_digest, "interpreter_digest"),
            "dependency_graph_digest": _require_sha256(dependency_graph_digest, "dependency_graph_digest"),
        },
    )


def build_service_bundle_subject(
    *,
    name: str,
    platform: str,
    service_artifact_digest: str,
    migration_digests: tuple[str, ...] | list[str],
    config_schema_digest: str,
    service_artifact_bytes: bytes | None = None,
    migration_blobs: tuple[bytes, ...] | list[bytes] | None = None,
) -> SubjectIdentity:
    if not isinstance(migration_digests, (tuple, list)):
        raise SubjectIdentityError("migration_digests must be an ordered sequence")
    checked_migrations = [_require_sha256(d, "migration_digest") for d in migration_digests]
    _verify_bytes(_require_sha256(service_artifact_digest, "service_artifact_digest"), service_artifact_bytes, "service artifact")
    if migration_blobs is not None:
        if len(migration_blobs) != len(checked_migrations):
            raise SubjectIdentityError("migration_blobs must match migration_digests one-to-one")
        for digest, blob in zip(checked_migrations, migration_blobs):
            _verify_bytes(digest, blob, "migration")
    return _make_subject(
        "service_bundle",
        name,
        platform,
        {
            "service_artifact_digest": _require_sha256(service_artifact_digest, "service_artifact_digest"),
            "migration_digests": checked_migrations,
            "config_schema_digest": _require_sha256(config_schema_digest, "config_schema_digest"),
        },
    )


class SubjectEvidenceRegistry:
    """Bind verification receipts strictly to exact subject identity digests."""

    def __init__(self, *, trust_custodian: TrustCustodian | None = None) -> None:
        self._trust_custodian = trust_custodian
        self._bindings: list[SubjectEvidenceBinding] = []

    def record(self, binding: SubjectEvidenceBinding) -> None:
        if not isinstance(binding, SubjectEvidenceBinding):
            raise SubjectIdentityError("binding must be a SubjectEvidenceBinding")
        _require_nonempty_str(binding.receipt_id, "receipt_id")
        _require_sha256(binding.subject_digest, "subject_digest")
        _require_nonempty_str(binding.criterion, "criterion")
        if binding.outcome not in ("PASS", "FAIL", "INFRASTRUCTURE_FAILURE"):
            raise SubjectIdentityError(f"invalid outcome: {binding.outcome!r}")

        if self._trust_custodian is not None:
            if binding.receipt is None or not binding.signer_key_id:
                raise SubjectIdentityError("trust-enforced registry requires a signed WitnessedReceipt")
            if binding.receipt.signer_key_id != binding.signer_key_id:
                raise SubjectIdentityError("binding signer_key_id does not match receipt signer_key_id")
            if binding.receipt.receipt_id != binding.receipt_id:
                raise SubjectIdentityError("binding receipt_id does not match receipt")
            try:
                key_rec = self._trust_custodian.verify_receipt(binding.receipt)
            except TrustCustodyError as exc:
                raise SubjectIdentityError(f"receipt signature verification failed: {exc}") from exc
            if key_rec.role != "verifier":
                raise SubjectIdentityError("subject evidence receipt must be signed by a verifier key")
            body = binding.receipt.body
            if (
                body.get("subject_digest") != binding.subject_digest
                or body.get("criterion") != binding.criterion
                or body.get("outcome") != binding.outcome
            ):
                raise SubjectIdentityError("receipt body does not match subject evidence binding")

        self._bindings.append(binding)

    def has_applicable_pass(
        self,
        subject: SubjectIdentity,
        *,
        required_criteria: frozenset[str],
    ) -> tuple[bool, tuple[str, ...]]:
        if not isinstance(subject, SubjectIdentity):
            raise SubjectIdentityError("subject must be a SubjectIdentity")
        passed = {
            b.criterion
            for b in self._bindings
            if b.subject_digest == subject.identity_digest and b.outcome == "PASS"
        }
        missing = tuple(sorted(c for c in required_criteria if c not in passed))
        return (len(missing) == 0, missing)
