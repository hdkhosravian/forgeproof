"""Independent clean-tree reconstruction and Ed25519-signed fixture build records."""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from forgeproof.authority.crypto import ed25519_verify
from forgeproof.authority.policy import signing_bytes
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.core.records import canonical_record
from forgeproof.storage.blobs import BlobStore
from .fixture import BuildFailure, FixtureEnvironment
from .patch import CheckedPatch, PatchRejected, capture_checked_tree
from .supervised import (
    FixtureBuildObservation,
    FixtureBuildSession,
    _read_verified_artifact,
    _validate_path_collection,
    capture_fixture_build,
)

_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_SHA1_RE = re.compile(r"[0-9a-f]{40}\Z", re.ASCII)


@dataclass(frozen=True)
class BoundFixtureBuild:
    observation: FixtureBuildObservation
    reconstruction: CheckedPatch


@dataclass(frozen=True)
class SignedFixtureBuildRecord:
    canonical: bytes
    digest: str
    signer: str
    signature: bytes


def _validate_builder_trust(
    signer: str,
    trusted_builders: dict[str, bytes],
    excluded_keys: Iterable[bytes],
) -> bytes:
    if type(signer) is not str or not signer:
        raise ValueError("invalid builder signer")
    if type(trusted_builders) is not dict or signer not in trusted_builders:
        raise ValueError("untrusted builder signer")
    pub = trusted_builders[signer]
    if type(pub) is not bytes or len(pub) != 32:
        raise ValueError("invalid builder public key")
    excluded = tuple(excluded_keys)
    if any(type(k) is not bytes or len(k) != 32 for k in excluded):
        raise ValueError("invalid excluded builder key")
    if pub in excluded:
        raise ValueError("builder key is excluded")
    return pub


def reconstruct_fixture_build(
    session: FixtureBuildSession,
    store: BlobStore,
    *,
    repository: str | Path,
    commit: str,
    patch: bytes,
    allowed_paths: Iterable[str],
    protected_paths: Iterable[str] = (),
    expected_environment: FixtureEnvironment,
    case_sensitive: bool = True,
) -> BoundFixtureBuild:
    """Independently reconstruct the patched tree and bind it to the stopped build output."""
    allowed = _validate_path_collection(allowed_paths, "allowed_paths")
    protected = _validate_path_collection(protected_paths, "protected_paths")
    if not isinstance(session, FixtureBuildSession) or not isinstance(store, BlobStore):
        raise ValueError("invalid session or blob store")
    if type(patch) is not bytes or not patch:
        raise ValueError("patch must be non-empty bytes")
    if type(expected_environment) is not FixtureEnvironment:
        raise ValueError("expected_environment must be a FixtureEnvironment")

    if session.is_running():
        raise BuildFailure("fixture build worker is still running")

    current_job_digest = hashlib.sha256(canonical_json(session.job)).hexdigest()
    if current_job_digest != session._committed_job_digest:
        raise BuildFailure("fixture build job was mutated after launch")

    expected_patch_b64 = base64.b64encode(patch).decode("ascii")
    if (
        session.job.get("commit") != commit
        or session.job.get("patch") != expected_patch_b64
        or session.job.get("allowed_paths") != allowed
        or session.job.get("protected_paths") != protected
        or bool(session.job.get("case_sensitive")) != bool(case_sensitive)
    ):
        raise BuildFailure("fixture build session job does not match reconstruction inputs")

    result = session.result()
    if result.environment != expected_environment:
        raise BuildFailure("fixture build environment does not match expected environment")

    try:
        checked, contents = capture_checked_tree(
            repository,
            commit,
            patch,
            allowed_paths=allowed,
            protected_paths=protected,
            case_sensitive=case_sensitive,
        )
    except PatchRejected as exc:
        raise BuildFailure(f"independent patch reconstruction failed: {exc}") from exc

    if result.tree != checked.final_tree or result.patch_digest != checked.patch_digest:
        raise BuildFailure("observed fixture build tree or patch does not match independent reconstruction")

    if "next_integer.py" not in contents:
        raise BuildFailure("reconstructed tree missing next_integer.py")
    expected_mode, expected_bytes = contents["next_integer.py"]
    if expected_mode != "100644":
        raise BuildFailure("reconstructed artifact mode is not 100644")

    # Verify the on-disk artifact BEFORE sealing anything into BlobStore.
    observed_bytes = _read_verified_artifact(result)
    if observed_bytes != expected_bytes:
        raise BuildFailure("observed artifact bytes do not match independent clean reconstruction")

    observation = capture_fixture_build(session, store)
    if (
        observation.product_tree != checked.final_tree
        or observation.patch_digest != checked.patch_digest
        or observation.sealed_blob != hashlib.sha256(expected_bytes).hexdigest()
    ):
        raise BuildFailure("sealed fixture observation does not match independent reconstruction")

    return BoundFixtureBuild(observation=observation, reconstruction=checked)


def verify_fixture_build_signature(
    record: SignedFixtureBuildRecord,
    *,
    trusted_builders: dict[str, bytes],
    excluded_keys: Iterable[bytes] = (),
) -> dict:
    """Verify the Ed25519 signature, canonical digest, and internal consistency of a BuildRecord."""
    if type(record) is not SignedFixtureBuildRecord:
        raise ValueError("invalid build record")
    if type(record.canonical) is not bytes or type(record.digest) is not str or type(record.signature) is not bytes:
        raise ValueError("invalid build record fields")
    if len(record.signature) != 64:
        raise ValueError("invalid signature length")

    pub = _validate_builder_trust(record.signer, trusted_builders, excluded_keys)
    canonical, digest = canonical_record(record.canonical)
    if canonical != record.canonical or digest != record.digest:
        raise ValueError("build record digest mismatch")

    envelope = parse_json(canonical)
    if envelope.get("type") != "BuildRecord" or envelope.get("version") != 1:
        raise ValueError("record is not a v1 BuildRecord")

    try:
        ed25519_verify(pub, record.signature, signing_bytes("build_record", envelope))
    except (ValueError, TypeError) as exc:
        raise ValueError("invalid build record signature") from exc

    body = envelope["body"]
    if (
        not _SHA1_RE.fullmatch(body["base"])
        or not _SHA256_RE.fullmatch(body["patch"])
        or not _SHA1_RE.fullmatch(body["tree"])
    ):
        raise ValueError("invalid build record git or patch digest")

    recipe = body["recipe"]
    if (
        type(recipe) is not dict
        or type(recipe.get("id")) is not str
        or not recipe["id"]
        or type(recipe.get("write_scope")) is not list
        or not recipe["write_scope"]
        or any(type(p) is not str or not p for p in recipe["write_scope"])
    ):
        raise ValueError("invalid build record recipe")

    obs = body["observation"]
    if (
        type(obs) is not dict
        or type(obs.get("environment_digest")) is not str
        or not _SHA256_RE.fullmatch(obs["environment_digest"])
    ):
        raise ValueError("invalid build record observation")

    products = body["products"]
    if type(products) is not list or not products:
        raise ValueError("build record must contain at least one product")
    for product in products:
        if (
            type(product) is not dict
            or set(product) != {"path", "mode", "length", "sha256", "sealed_blob"}
            or type(product["path"]) is not str
            or not product["path"]
            or type(product["mode"]) is not str
            or product["mode"] not in ("100644", "100755")
            or type(product["length"]) is not int
            or product["length"] < 0
            or type(product["sha256"]) is not str
            or not _SHA256_RE.fullmatch(product["sha256"])
            or type(product["sealed_blob"]) is not str
            or not _SHA256_RE.fullmatch(product["sealed_blob"])
            or product["sha256"] != product["sealed_blob"]
        ):
            raise ValueError("inconsistent build record product")

    return envelope


def sign_fixture_build(
    session: FixtureBuildSession,
    store: BlobStore,
    *,
    repository: str | Path,
    commit: str,
    patch: bytes,
    allowed_paths: Iterable[str],
    protected_paths: Iterable[str] = (),
    expected_environment: FixtureEnvironment,
    signer: str,
    sign: Callable[[bytes], bytes],
    trusted_builders: dict[str, bytes],
    excluded_keys: Iterable[bytes] = (),
    case_sensitive: bool = True,
) -> SignedFixtureBuildRecord:
    """Reconstruct, bind, and sign a canonical v1 BuildRecord with a trusted builder key."""
    if not callable(sign):
        raise ValueError("sign must be callable")
    _validate_builder_trust(signer, trusted_builders, excluded_keys)
    write_scope = _validate_path_collection(allowed_paths, "allowed_paths")
    protected = _validate_path_collection(protected_paths, "protected_paths")

    bound = reconstruct_fixture_build(
        session,
        store,
        repository=repository,
        commit=commit,
        patch=patch,
        allowed_paths=write_scope,
        protected_paths=protected,
        expected_environment=expected_environment,
        case_sensitive=case_sensitive,
    )
    obs = bound.observation
    platform_id = f"{obs.environment.system.lower()}-{obs.environment.machine}"
    envelope = {
        "type": "BuildRecord",
        "version": 1,
        "body": {
            "base": obs.base,
            "patch": obs.patch_digest,
            "tree": obs.product_tree,
            "materials": [
                {"kind": "materials_digest", "sha256": obs.materials_digest},
                {"kind": "job_digest", "sha256": obs.job_digest},
            ],
            "recipe": {
                "id": obs.recipe,
                "write_scope": write_scope,
                "protected_paths": protected,
                "case_sensitive": bool(case_sensitive),
            },
            "toolchain": obs.environment.interpreter_sha256,
            "build_platform": platform_id,
            "target_platform": platform_id,
            "observation": {
                "environment_digest": obs.environment_digest,
                "job_digest": obs.job_digest,
                "materials_digest": obs.materials_digest,
                "code_digests": [[k, v] for k, v in obs.code_digests],
            },
            "products": [
                {
                    "path": obs.artifact_path,
                    "mode": obs.artifact_mode,
                    "length": obs.artifact_length,
                    "sha256": obs.artifact_sha256,
                    "sealed_blob": obs.sealed_blob,
                }
            ],
        },
    }
    canonical, digest = canonical_record(canonical_json(envelope))
    signature = sign(signing_bytes("build_record", envelope))
    record = SignedFixtureBuildRecord(
        canonical=canonical,
        digest=digest,
        signer=signer,
        signature=signature,
    )
    verify_fixture_build_signature(
        record,
        trusted_builders=trusted_builders,
        excluded_keys=excluded_keys,
    )
    return record
