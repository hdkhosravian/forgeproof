"""Independent clean-tree reconstruction and signed fixture BuildRecord binding (T026)."""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import asdict, dataclass
from pathlib import Path

from forgeproof.authority.crypto import CryptoError, ed25519_verify
from forgeproof.authority.policy import signing_bytes
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.core.records import canonical_record
from forgeproof.storage.blobs import BlobStore

from .fixture import BASE, BuildFailure, FixtureEnvironment
from .patch import AppliedPatch, capture_checked_tree
from .supervised import FixtureBuildObservation, FixtureBuildSession, capture_fixture_build

_HEX_RE = re.compile(r"[0-9a-f]+\Z", re.ASCII)
_PY_VER_RE = re.compile(r"3\.(?:11|12|13)\.[0-9]+\Z", re.ASCII)


@dataclass(frozen=True)
class FixtureBuildBinding:
    observation: FixtureBuildObservation
    reconstruction: AppliedPatch


@dataclass(frozen=True)
class SignedFixtureBuildRecord:
    canonical: bytes
    digest: str
    signer: str
    signature: bytes


def _validate_paths(paths) -> list[str]:
    if isinstance(paths, (str, bytes)) or not isinstance(paths, (set, frozenset, list, tuple)):
        raise ValueError("invalid build scope")
    out: list[str] = []
    for p in paths:
        if type(p) is not str or not p:
            raise ValueError("invalid build scope")
        out.append(p)
    return sorted(set(out))


def reconstruct_fixture_build(
    session: FixtureBuildSession,
    store: BlobStore,
    *,
    repository: str | Path,
    commit: str,
    patch: bytes,
    allowed_paths,
    expected_environment: FixtureEnvironment,
    protected_paths=(),
) -> FixtureBuildBinding:
    """Independently reconstruct the patched tree and verify the observed worker output matches before sealing."""
    allowed_sorted = _validate_paths(allowed_paths)
    protected_sorted = _validate_paths(protected_paths)
    if not isinstance(session, FixtureBuildSession) or not isinstance(store, BlobStore):
        raise ValueError("invalid reconstruction inputs")
    if not isinstance(expected_environment, FixtureEnvironment):
        raise ValueError("invalid expected_environment")
    if type(patch) is not bytes or not patch:
        raise ValueError("patch bytes required")

    # Verify the session is finished before checking job/tree.
    result = session.result()

    # Independently reconstruct from caller-supplied trusted inputs FIRST.
    checked, contents = capture_checked_tree(
        repository,
        commit,
        patch,
        allowed_paths=set(allowed_sorted),
        protected_paths=set(protected_sorted),
    )

    # Verify session job was not tampered with and matches caller-supplied inputs.
    expected_job = {
        "repository": str(Path(repository).resolve()),
        "commit": commit,
        "patch": base64.b64encode(patch).decode("ascii"),
        "allowed_paths": allowed_sorted,
        "protected_paths": protected_sorted,
        "expected_environment": asdict(expected_environment),
        "output_parent": session.job.get("output_parent"),
        "recipe": "fixture-copy-v1",
        "hold": session.job.get("hold"),
    }
    if (
        session.job.get("repository") != expected_job["repository"]
        or session.job.get("commit") != commit
        or session.job.get("patch") != expected_job["patch"]
        or session.job.get("allowed_paths") != allowed_sorted
        or session.job.get("protected_paths") != protected_sorted
        or session.job.get("expected_environment") != asdict(expected_environment)
        or session.job.get("recipe") != "fixture-copy-v1"
        or session.job.get("hold") not in (True, False)
        or result.environment != expected_environment
        or result.tree != checked.final_tree
        or result.patch_digest != checked.patch_digest
    ):
        raise BuildFailure("observed worker job does not match independent reconstruction")

    # Also verify job digest matches what the worker actually ran if hold/fields mutated after start.
    # If caller mutated session.job["hold"] after start_fixture_build(hold=False), detect via session._barrier_reached.
    if session.job.get("hold") and not session._barrier_reached:
        raise BuildFailure("mutated session job detected")

    if set(contents) != {"next_integer.py"}:
        raise BuildFailure("unexpected reconstructed tree inventory")
    _, expected_bytes = contents["next_integer.py"]
    expected_sha = hashlib.sha256(expected_bytes).hexdigest()
    if result.artifact_sha256 != expected_sha:
        raise BuildFailure("observed artifact digest differs from independent reconstruction")

    observation = capture_fixture_build(session, store)
    if (
        observation.base != commit
        or observation.base_tree != checked.base_tree
        or observation.product_tree != checked.final_tree
        or observation.patch_digest != checked.patch_digest
        or observation.source_sha256 != expected_sha
        or observation.artifact_sha256 != expected_sha
        or observation.sealed_blob != expected_sha
        or observation.environment != expected_environment
    ):
        raise BuildFailure("captured build observation differs from independent reconstruction")

    return FixtureBuildBinding(observation=observation, reconstruction=checked)


def _builder_key(signer: str, trusted_builders, excluded_keys) -> bytes:
    if (
        type(signer) is not str
        or not signer
        or type(trusted_builders) is not dict
        or not isinstance(excluded_keys, (tuple, list, set, frozenset))
    ):
        raise ValueError("invalid builder trust configuration")
    if any(type(k) is not bytes or len(k) != 32 for k in excluded_keys):
        raise ValueError("invalid excluded key material")
    key = trusted_builders.get(signer)
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("untrusted builder signer")
    if key in set(excluded_keys):
        raise ValueError("builder key aliases excluded role key")
    return key


def sign_fixture_build(
    session: FixtureBuildSession,
    store: BlobStore,
    *,
    repository: str | Path,
    commit: str,
    patch: bytes,
    allowed_paths,
    expected_environment: FixtureEnvironment,
    signer: str,
    sign,
    trusted_builders,
    excluded_keys,
    protected_paths=(),
) -> SignedFixtureBuildRecord:
    """Independently reconstruct then sign an offline fixture BuildRecord."""
    allowed_sorted = _validate_paths(allowed_paths)
    protected_sorted = _validate_paths(protected_paths)
    if not callable(sign):
        raise ValueError("missing builder signer")
    pub_key = _builder_key(signer, trusted_builders, excluded_keys)

    bound = reconstruct_fixture_build(
        session,
        store,
        repository=repository,
        commit=commit,
        patch=patch,
        allowed_paths=allowed_sorted,
        protected_paths=protected_sorted,
        expected_environment=expected_environment,
    )
    obs = bound.observation
    env_dict = asdict(obs.environment)

    body = {
        "base": obs.base,
        "patch": obs.patch_digest,
        "tree": obs.product_tree,
        "materials": [
            {"kind": "git-commit", "digest": obs.base},
            {"kind": "git-tree", "digest": obs.base_tree},
            {"kind": "patch-sha256", "digest": obs.patch_digest},
            {"kind": "source-sha256", "digest": obs.source_sha256},
            {
                "kind": "builder-code",
                "files": [[name, digest] for name, digest in obs.code_digests],
            },
        ],
        "recipe": {
            "name": obs.recipe,
            "invocation": list(obs.invocation),
            "write_scope": allowed_sorted,
            "protected_paths": protected_sorted,
        },
        "toolchain": f"python-{obs.environment.python_version}/{obs.environment.git_version}",
        "build_platform": f"{obs.environment.system}/{obs.environment.machine}/{obs.environment.kernel}",
        "target_platform": "linux-x86_64",
        "observation": {
            "signer": signer,
            "environment": env_dict,
            "environment_digest": obs.environment_digest,
            "job_digest": obs.job_digest,
            "materials_digest": obs.materials_digest,
            "writer_exited": True,
            "qualification": "offline-fixture",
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
    }
    envelope = {"type": "BuildRecord", "version": 1, "body": body}
    canonical, digest = canonical_record(canonical_json(envelope))
    sig = sign(signing_bytes("build_record", envelope))
    if type(sig) is not bytes or len(sig) != 64:
        raise ValueError("invalid fixture builder signature")
    try:
        ed25519_verify(pub_key, sig, signing_bytes("build_record", envelope))
    except CryptoError as exc:
        raise ValueError("invalid fixture builder signature") from exc

    record = SignedFixtureBuildRecord(canonical=canonical, digest=digest, signer=signer, signature=sig)
    verify_fixture_build_signature(record, trusted_builders=trusted_builders, excluded_keys=excluded_keys)
    return record


def _validate_fixture_record(envelope: dict, signer: str) -> None:
    """Check this fixed synthetic record's internal claims, not live qualification."""
    def sha(value, length: int = 64) -> bool:
        return type(value) is str and len(value) == length and _HEX_RE.fullmatch(value) is not None

    if (
        type(envelope) is not dict
        or set(envelope) != {"type", "version", "body"}
        or envelope["type"] != "BuildRecord"
        or envelope["version"] != 1
        or type(envelope["body"]) is not dict
    ):
        raise ValueError("invalid fixture record structure")

    body = envelope["body"]
    required_body = {
        "base",
        "patch",
        "tree",
        "materials",
        "recipe",
        "toolchain",
        "build_platform",
        "target_platform",
        "observation",
        "products",
    }
    if set(body) != required_body:
        raise ValueError("invalid fixture record structure")

    if not sha(body["base"], 40) or not sha(body["tree"], 40) or not sha(body["patch"], 64):
        raise ValueError("invalid fixture record structure")

    materials = body["materials"]
    if type(materials) is not list or len(materials) != 5:
        raise ValueError("invalid material list")
    expected_kinds = ("git-commit", "git-tree", "patch-sha256", "source-sha256", "builder-code")
    if tuple(m.get("kind") if type(m) is dict else None for m in materials) != expected_kinds:
        raise ValueError("invalid material list")
    for m in materials[:4]:
        if set(m) != {"kind", "digest"}:
            raise ValueError("invalid material list")
    if set(materials[4]) != {"kind", "files"} or type(materials[4]["files"]) is not list or not materials[4]["files"]:
        raise ValueError("invalid builder materials")
    for item in materials[4]["files"]:
        if type(item) is not list or len(item) != 2 or type(item[0]) is not str or not sha(item[1], 64):
            raise ValueError("invalid builder materials")

    products = body["products"]
    if type(products) is not list or len(products) != 1 or type(products[0]) is not dict:
        raise ValueError("invalid fixture product")
    prod = products[0]
    if (
        set(prod) != {"path", "mode", "length", "sha256", "sealed_blob"}
        or prod["path"] != "next_integer.py"
        or prod["mode"] != "100644"
        or type(prod["length"]) is not int
        or not (0 <= prod["length"] <= 16 * 1024 * 1024)
        or not sha(prod["sha256"], 64)
        or prod["sealed_blob"] != prod["sha256"]
    ):
        raise ValueError("invalid fixture product")

    if (
        materials[0]["digest"] != body["base"]
        or not sha(materials[1]["digest"], 40)
        or materials[2]["digest"] != body["patch"]
        or materials[3]["digest"] != prod["sha256"]
    ):
        raise ValueError("inconsistent material identity")

    obs = body["observation"]
    if (
        type(obs) is not dict
        or set(obs)
        != {
            "signer",
            "environment",
            "environment_digest",
            "job_digest",
            "materials_digest",
            "writer_exited",
            "qualification",
        }
        or obs["signer"] != signer
        or obs["writer_exited"] is not True
        or obs["qualification"] != "offline-fixture"
        or not sha(obs["job_digest"], 64)
        or not sha(obs["environment_digest"], 64)
        or not sha(obs["materials_digest"], 64)
    ):
        raise ValueError("invalid fixture environment")

    env = obs["environment"]
    if (
        type(env) is not dict
        or set(env) != {"python_version", "interpreter_sha256", "system", "machine", "kernel", "git_version"}
        or type(env["python_version"]) is not str
        or not _PY_VER_RE.fullmatch(env["python_version"])
        or env["system"] != "Linux"
        or env["machine"] != "x86_64"
        or not sha(env["interpreter_sha256"], 64)
        or type(env["kernel"]) is not str
        or not env["kernel"]
        or type(env["git_version"]) is not str
        or not env["git_version"]
        or body["toolchain"] != f"python-{env['python_version']}/{env['git_version']}"
        or body["build_platform"] != f"{env['system']}/{env['machine']}/{env['kernel']}"
        or body["target_platform"] != "linux-x86_64"
    ):
        raise ValueError("invalid fixture environment")

    if hashlib.sha256(canonical_json(env)).hexdigest() != obs["environment_digest"]:
        raise ValueError("environment digest mismatch")

    materials_obj = {
        "base": body["base"],
        "base_tree": materials[1]["digest"],
        "tree": body["tree"],
        "patch": body["patch"],
        "source": materials[3]["digest"],
        "builder_code": materials[4]["files"],
    }
    if hashlib.sha256(canonical_json(materials_obj)).hexdigest() != obs["materials_digest"]:
        raise ValueError("materials digest mismatch")

    recipe = body["recipe"]
    if (
        type(recipe) is not dict
        or set(recipe) != {"name", "invocation", "write_scope", "protected_paths"}
        or recipe["name"] != "fixture-copy-v1"
        or type(recipe["invocation"]) is not list
        or len(recipe["invocation"]) != 6
        or tuple(recipe["invocation"][1:4]) != ("-I", "-S", "-c")
        or type(recipe["write_scope"]) is not list
        or not recipe["write_scope"]
        or type(recipe["protected_paths"]) is not list
    ):
        raise ValueError("invalid fixture recipe")


def verify_fixture_build_signature(
    record: SignedFixtureBuildRecord,
    *,
    trusted_builders,
    excluded_keys,
) -> dict:
    """Verify canonical fixture BuildRecord claims and Ed25519 signature against trusted builder keys."""
    if (
        not isinstance(record, SignedFixtureBuildRecord)
        or type(record.canonical) is not bytes
        or type(record.digest) is not str
        or type(record.signature) is not bytes
        or len(record.signature) != 64
    ):
        raise ValueError("invalid signed build record")
    pub_key = _builder_key(record.signer, trusted_builders, excluded_keys)
    canonical, digest = canonical_record(record.canonical)
    if canonical != record.canonical or digest != record.digest:
        raise ValueError("noncanonical or tampered build record digest")
    envelope = parse_json(canonical)
    _validate_fixture_record(envelope, record.signer)
    try:
        ed25519_verify(pub_key, record.signature, signing_bytes("build_record", envelope))
    except CryptoError as exc:
        raise ValueError("invalid fixture builder signature") from exc
    return envelope
