"""Independent fixture reconstruction before any builder signature."""
import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path

from .fixture import BASE, BuildFailure, FixtureEnvironment
from .patch import AppliedPatch, capture_checked_tree
from .supervised import FixtureBuildObservation, FixtureBuildSession, capture_fixture_build
from forgeproof.storage.blobs import BlobStore


@dataclass(frozen=True)
class FixtureBuildBinding:
    observation: FixtureBuildObservation
    reconstruction: AppliedPatch


def reconstruct_fixture_build(session, store, *, repository, commit, patch, allowed_paths,
                              expected_environment, protected_paths=()):
    """Reapply independently supplied inputs and bind the actual sealed output."""
    if (not isinstance(session, FixtureBuildSession) or not isinstance(store, BlobStore) or
            type(patch) is not bytes or type(expected_environment) is not FixtureEnvironment or
            isinstance(allowed_paths, (str, bytes)) or isinstance(protected_paths, (str, bytes))):
        raise ValueError("invalid build binding inputs")
    if session.process.poll() is None:
        raise BuildFailure("builder writer is still running")
    try:
        allowed = sorted(allowed_paths)
        protected = sorted(protected_paths)
        recorded_patch = base64.b64decode(session.job["patch"], validate=True)
    except (TypeError, ValueError, KeyError) as exc:
        raise BuildFailure("invalid independently supplied build scope") from exc
    if (session.job["repository"] != str(Path(repository).resolve()) or session.job["commit"] != commit or
            recorded_patch != patch or session.job["allowed_paths"] != allowed or
            session.job["protected_paths"] != protected or session.environment != expected_environment):
        raise BuildFailure("delivered inputs do not match observed build")
    independent, contents = capture_checked_tree(repository, commit, patch, allowed_paths=allowed,
                                                  protected_paths=protected)
    observed = capture_fixture_build(session, store)
    if (independent.base_tree != observed.base_tree or independent.final_tree != observed.product_tree or
            independent.patch_digest != observed.patch_digest or observed.base != commit or
            set(contents) != {"next_integer.py"} or contents["next_integer.py"][0] != observed.artifact_mode or
            hashlib.sha256(contents["next_integer.py"][1]).hexdigest() != observed.source_sha256 or
            store.read(observed.sealed_blob) != contents["next_integer.py"][1] or
            observed.artifact_sha256 != observed.sealed_blob):
        raise BuildFailure("independent tree or subject does not match observed build")
    return FixtureBuildBinding(observed, independent)


@dataclass(frozen=True)
class SignedFixtureBuildRecord:
    canonical: bytes
    digest: str
    signer: str
    signature: bytes


def _builder_key(signer, trusted_builders, excluded_keys):
    if (type(signer) is not str or not signer or type(trusted_builders) is not dict or
            signer not in trusted_builders or type(trusted_builders[signer]) is not bytes or
            len(trusted_builders[signer]) != 32):
        raise ValueError("untrusted fixture builder")
    if (not isinstance(excluded_keys, (tuple, list, set, frozenset)) or
            any(type(value) is not bytes or len(value) != 32 for value in excluded_keys)):
        raise ValueError("invalid excluded-key set")
    if trusted_builders[signer] in excluded_keys:
        raise ValueError("builder key overlaps excluded authority")
    return trusted_builders[signer]


def sign_fixture_build(session, store, *, repository, commit, patch, allowed_paths,
                       expected_environment, signer, sign, trusted_builders, excluded_keys,
                       protected_paths=()):
    """Independently reconstruct then sign an offline fixture BuildRecord."""
    from dataclasses import asdict
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from forgeproof.authority.policy import signing_bytes
    from forgeproof.core.canonical import canonical_json, parse_json
    from forgeproof.core.records import canonical_record

    key = _builder_key(signer, trusted_builders, excluded_keys)
    if isinstance(allowed_paths, (str, bytes)) or isinstance(protected_paths, (str, bytes)):
        raise ValueError("invalid build scope")
    try:
        allowed_paths, protected_paths = tuple(sorted(allowed_paths)), tuple(sorted(protected_paths))
    except TypeError as exc:
        raise ValueError("invalid build scope") from exc
    if not callable(sign):
        raise ValueError("missing builder signer")
    binding = reconstruct_fixture_build(session, store, repository=repository, commit=commit, patch=patch,
                                        allowed_paths=allowed_paths, protected_paths=protected_paths,
                                        expected_environment=expected_environment)
    observed = binding.observation
    materials = [{"kind": "git-commit", "digest": observed.base},
                 {"kind": "git-tree", "digest": observed.base_tree},
                 {"kind": "patch-sha256", "digest": observed.patch_digest},
                 {"kind": "source-sha256", "digest": observed.source_sha256},
                 {"kind": "builder-code", "files": [list(item) for item in observed.code_digests]}]
    body = {"base": observed.base, "patch": observed.patch_digest, "tree": observed.product_tree,
            "materials": materials,
            "recipe": {"name": observed.recipe, "invocation": list(observed.invocation),
                       "write_scope": sorted(allowed_paths), "protected_paths": sorted(protected_paths)},
            "toolchain": observed.environment.interpreter_sha256,
            "build_platform": "/".join((observed.environment.system, observed.environment.machine, observed.environment.kernel)),
            "target_platform": "linux-x86_64",
            "observation": {"signer": signer, "environment": asdict(observed.environment),
                            "environment_digest": observed.environment_digest, "job_digest": observed.job_digest,
                            "materials_digest": observed.materials_digest, "writer_exited": True,
                            "qualification": "offline-fixture"},
            "products": [{"path": observed.artifact_path, "mode": observed.artifact_mode,
                          "length": observed.artifact_length, "sha256": observed.artifact_sha256,
                          "sealed_blob": observed.sealed_blob}]}
    envelope = {"type": "BuildRecord", "version": 1, "body": body}
    canonical, digest = canonical_record(canonical_json(envelope))
    _validate_fixture_record(parse_json(canonical), signer)
    signature = sign(signing_bytes("build_record", parse_json(canonical)))
    if type(signature) is not bytes or len(signature) != 64:
        raise ValueError("invalid fixture builder signature")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, signing_bytes("build_record", parse_json(canonical)))
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise ValueError("invalid fixture builder signature") from exc
    return SignedFixtureBuildRecord(canonical, digest, signer, signature)


def verify_fixture_build_signature(record, *, trusted_builders, excluded_keys):
    """Verify fixture identity and signer against independently supplied trust."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from forgeproof.authority.policy import signing_bytes
    from forgeproof.core.canonical import parse_json
    from forgeproof.core.records import canonical_record

    if not isinstance(record, SignedFixtureBuildRecord):
        raise ValueError("invalid fixture build record")
    key = _builder_key(record.signer, trusted_builders, excluded_keys)
    canonical, digest = canonical_record(record.canonical)
    envelope = parse_json(canonical)
    if (canonical != record.canonical or digest != record.digest or envelope["type"] != "BuildRecord" or
            type(record.signature) is not bytes or len(record.signature) != 64):
        raise ValueError("invalid fixture build record identity")
    _validate_fixture_record(envelope, record.signer)
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(record.signature, signing_bytes("build_record", envelope))
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise ValueError("invalid fixture builder signature") from exc
    return envelope


def _validate_fixture_record(envelope, signer):
    """Check this fixed synthetic record's internal claims, not live qualification."""
    import re
    from forgeproof.core.canonical import canonical_json

    def sha(value, length=64):
        return type(value) is str and re.fullmatch(r"[0-9a-f]{" + str(length) + "}", value, re.ASCII) is not None

    try:
        body = envelope["body"]
        obs = body["observation"]
        env = obs["environment"]
        recipe = body["recipe"]
        materials = body["materials"]
        products = body["products"]
        if (envelope["type"] != "BuildRecord" or type(obs) is not dict or type(env) is not dict or
                type(recipe) is not dict or type(materials) is not list or len(materials) != 5 or
                type(products) is not list or len(products) != 1):
            raise ValueError("invalid fixture record structure")
        if ([item["kind"] for item in materials] != ["git-commit", "git-tree", "patch-sha256", "source-sha256", "builder-code"] or
                any(set(item) != {"kind", "digest"} for item in materials[:4]) or
                set(materials[4]) != {"kind", "files"}):
            raise ValueError("invalid material list")
        files = materials[4]["files"]
        if (type(files) is not list or not files or any(type(item) is not list or len(item) != 2 or
                type(item[0]) is not str or not item[0] or not sha(item[1]) for item in files) or
                len({item[0] for item in files}) != len(files)):
            raise ValueError("invalid builder materials")
        product = products[0]
        if (type(product) is not dict or set(product) != {"path", "mode", "length", "sha256", "sealed_blob"} or
                product["path"] != "next_integer.py" or product["mode"] != "100644" or
                type(product["length"]) is not int or not 0 < product["length"] <= 16 * 1024 * 1024 or
                not sha(product["sha256"]) or product["sealed_blob"] != product["sha256"]):
            raise ValueError("invalid fixture product")
        if (body["base"] != BASE or not sha(body["tree"], 40) or not sha(body["patch"]) or
                materials[0]["digest"] != body["base"] or not sha(materials[1]["digest"], 40) or
                materials[2]["digest"] != body["patch"] or materials[3]["digest"] != product["sha256"]):
            raise ValueError("inconsistent material identity")
        if (obs.get("signer") != signer or obs.get("writer_exited") is not True or
                obs.get("qualification") != "offline-fixture" or not sha(obs.get("job_digest")) or
                not sha(obs.get("environment_digest")) or not sha(obs.get("materials_digest")) or
                set(env) != {"python_version", "interpreter_sha256", "system", "machine", "kernel", "git_version"} or
                any(type(value) is not str or not value for value in env.values()) or
                not env["python_version"].startswith("3.12.") or env["system"] != "Linux" or env["machine"] != "x86_64" or
                not sha(env["interpreter_sha256"]) or body["toolchain"] != env["interpreter_sha256"] or
                body["build_platform"] != "/".join((env["system"], env["machine"], env["kernel"])) or
                body["target_platform"] != "linux-x86_64"):
            raise ValueError("invalid fixture environment")
        if hashlib.sha256(canonical_json(env)).hexdigest() != obs["environment_digest"]:
            raise ValueError("environment digest mismatch")
        material_identity = {"base": body["base"], "base_tree": materials[1]["digest"], "tree": body["tree"],
                             "patch": body["patch"], "source": materials[3]["digest"], "builder_code": files}
        if hashlib.sha256(canonical_json(material_identity)).hexdigest() != obs["materials_digest"]:
            raise ValueError("materials digest mismatch")
        if (set(recipe) != {"name", "invocation", "write_scope", "protected_paths"} or
                recipe["name"] != "fixture-copy-v1" or type(recipe["invocation"]) is not list or
                len(recipe["invocation"]) != 6 or recipe["invocation"][1:4] != ["-I", "-S", "-c"] or
                any(type(value) is not str or not value for value in recipe["invocation"]) or
                type(recipe["write_scope"]) is not list or "next_integer.py" not in recipe["write_scope"] or
                any(type(path) is not str or not path for path in recipe["write_scope"]) or
                len(set(recipe["write_scope"])) != len(recipe["write_scope"]) or
                type(recipe["protected_paths"]) is not list or "next_integer.py" in recipe["protected_paths"] or
                any(type(path) is not str or not path for path in recipe["protected_paths"]) or
                len(set(recipe["protected_paths"])) != len(recipe["protected_paths"])):
            raise ValueError("invalid fixture recipe")
    except (KeyError, TypeError, IndexError) as exc:
        raise ValueError("invalid fixture record structure") from exc
