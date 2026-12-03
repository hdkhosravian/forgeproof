"""Supervised isolated build execution with empty output root, sealed capture, and independent tree binding (T054)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from forgeproof.core.canonical import canonical_json
from forgeproof.runtime.sandbox import GuestSandbox, ResourceQuotas
from forgeproof.runtime.supervisor import JobEvent, JobSupervisor
from forgeproof.storage.blobs import BlobStore


class IsolatedBuildError(RuntimeError):
    """Build failed empty-root, writer-stop, reconstruction, or signer-isolation checks."""


@dataclass(frozen=True)
class ProductEntry:
    path: str
    sha256: str
    length: int
    mode: str


@dataclass(frozen=True)
class SignedIsolatedBuild:
    base_digest: str
    patch_digest: str
    tree_digest: str
    environment_digest: str
    products: tuple[ProductEntry, ...]
    manifest_digest: str
    signer_id: str
    signature: bytes
    guest_had_signer_access: bool = False


def _validate_tree_paths(tree: dict[str, bytes], *, target_case_sensitive: bool) -> None:
    seen_folded: dict[str, str] = {}
    for rel in tree:
        if not rel or "\x00" in rel or rel.startswith("/") or "\\" in rel:
            raise IsolatedBuildError(f"invalid or unsafe tree path: '{rel}'")
        parts = rel.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise IsolatedBuildError(f"path traversal rejected: '{rel}'")
        if not target_case_sensitive:
            folded = rel.casefold()
            prior = seen_folded.get(folded)
            if prior is not None and prior != rel:
                raise IsolatedBuildError(
                    f"case-insensitive target filesystem collision: '{prior}' vs '{rel}'"
                )
            seen_folded[folded] = rel


def _tree_digest(tree: dict[str, bytes]) -> str:
    entries = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(tree.items())}
    return hashlib.sha256(b"forgeproof.tree.v1\x00" + canonical_json(entries)).hexdigest()


def run_isolated_build(
    *,
    supervisor: JobSupervisor,
    blob_store: BlobStore,
    lease_id: str,
    incarnation: int,
    base_files: dict[str, bytes],
    patch_bytes: bytes,
    apply_patch_fn: Callable[[dict[str, bytes], bytes], dict[str, bytes]],
    recipe_fn: Callable[[GuestSandbox, dict[str, bytes]], dict[str, bytes]],
    declared_outputs: tuple[str, ...],
    environment_digest: str,
    signer_id: str,
    sign_fn: Callable[[bytes], bytes],
    quotas: ResourceQuotas | None = None,
    target_case_sensitive: bool = True,
) -> SignedIsolatedBuild:
    """Execute controlled recipe in an isolated guest, seal outputs, and independently reconstruct tree before signing."""
    if not declared_outputs:
        raise IsolatedBuildError("declared_outputs required")
    _validate_tree_paths(base_files, target_case_sensitive=target_case_sensitive)
    _validate_tree_paths({p: b"" for p in declared_outputs}, target_case_sensitive=target_case_sensitive)

    # Independent clean reconstruction #1 (guest input) and #2 (verifier-side recheck).
    reconstructed_a = apply_patch_fn(dict(base_files), patch_bytes)
    _validate_tree_paths(reconstructed_a, target_case_sensitive=target_case_sensitive)
    tree_a_digest = _tree_digest(reconstructed_a)
    base_digest = _tree_digest(base_files)
    patch_digest = hashlib.sha256(patch_bytes).hexdigest()

    captured_outputs: dict[str, bytes] = {}
    guest_had_signer_access = False

    def worker(guest_id: str, heartbeat: Callable[[], bool]) -> list[JobEvent]:
        nonlocal guest_had_signer_access
        guest_scratch = supervisor.host._guests[guest_id].scratch_root
        out_root = guest_scratch / "out"
        out_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Empty output root guarantee: fail if stale files exist.
        if any(out_root.iterdir()):
            raise IsolatedBuildError("output root was not empty")
        sandbox = GuestSandbox(
            immutable_inputs=dict(reconstructed_a),
            scratch_root=out_root,
            allowed_tools=frozenset({"build.recipe"}),
            quotas=quotas or ResourceQuotas(60, 512, 16, 10_000_000, 120),
            forbidden_paths=frozenset({"/etc/forgeproof/builder.key", "builder.key"}),
            forbidden_env_keys=frozenset({"FORGEPROOF_BUILDER_KEY"}),
        )
        # Execute controlled recipe without passing sign_fn or signer key to guest; pass a defensive copy.
        outputs = recipe_fn(sandbox, dict(reconstructed_a))
        if not heartbeat():
            return []
        for rel, content in outputs.items():
            sandbox.write_scratch(rel, content)
            captured_outputs[rel] = content
        # Fail closed if guest was EVER allowed to read a signer key/credential.
        guest_had_signer_access = any(
            ev.category in ("credential", "mount_read") and "key" in ev.target and ev.allowed
            for ev in sandbox.audit_log
        )
        if guest_had_signer_access:
            raise IsolatedBuildError("guest unexpectedly obtained signer key access")
        snap = supervisor.snapshot_digest(captured_outputs)
        return [
            JobEvent(1, "snapshot_committed", guest_id, {"snapshot_digest": snap}),
            JobEvent(2, "parent_terminal", guest_id, {"exit_code": 0}),
        ]

    job = supervisor.run_job(
        job_id=f"build-{patch_digest[:12]}",
        lease_id=lease_id,
        incarnation=incarnation,
        signed_input_digest=tree_a_digest,
        worker_fn=worker,
    )
    if job.status != "COMPLETED":
        raise IsolatedBuildError(f"supervised build incomplete: {job.status} ({job.reason})")
    if guest_had_signer_access:
        raise IsolatedBuildError("guest unexpectedly obtained signer key access")

    # Verify exact declared outputs (no missing, no extra unexpected executables/files).
    if set(captured_outputs.keys()) != set(declared_outputs):
        raise IsolatedBuildError(
            f"output mismatch: observed={sorted(captured_outputs)} expected={sorted(declared_outputs)}"
        )

    # Independent second clean reconstruction BEFORE builder signs BuildRecord!
    reconstructed_b = apply_patch_fn(dict(base_files), patch_bytes)
    tree_b_digest = _tree_digest(reconstructed_b)
    if tree_a_digest != tree_b_digest:
        raise IsolatedBuildError("independent clean tree reconstruction diverged")

    products: list[ProductEntry] = []
    for path in sorted(declared_outputs):
        raw = captured_outputs[path]
        sealed = blob_store.seal(blob_store.stage(raw))
        verified = blob_store.read(sealed)
        if verified != raw:
            raise IsolatedBuildError(f"sealed output verification failed for {path}")
        products.append(ProductEntry(path=path, sha256=sealed, length=len(raw), mode="0644"))

    manifest_body = {
        "base": base_digest,
        "patch": patch_digest,
        "tree": tree_b_digest,
        "environment": environment_digest,
        "products": [
            {"path": p.path, "sha256": p.sha256, "length": p.length, "mode": p.mode}
            for p in products
        ],
    }
    manifest_bytes = canonical_json(manifest_body)
    manifest_digest = hashlib.sha256(b"forgeproof.build.v1\x00" + manifest_bytes).hexdigest()
    signature = sign_fn(b"forgeproof.signature.v1\x00build_record\x00" + manifest_bytes)
    return SignedIsolatedBuild(
        base_digest=base_digest,
        patch_digest=patch_digest,
        tree_digest=tree_b_digest,
        environment_digest=environment_digest,
        products=tuple(products),
        manifest_digest=manifest_digest,
        signer_id=signer_id,
        signature=signature,
        guest_had_signer_access=guest_had_signer_access,
    )
