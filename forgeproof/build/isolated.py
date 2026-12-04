"""Isolated guest build execution with signer separation, path validation, and sealed outputs."""
from __future__ import annotations

import hashlib
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Iterable

from forgeproof.core.canonical import canonical_json
from forgeproof.runtime.sandbox import GuestSandbox, ResourceQuotas
from forgeproof.runtime.supervisor import JobEvent, JobSupervisor
from forgeproof.storage.blobs import BlobStore

_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class IsolatedBuildError(RuntimeError):
    """Raised when an isolated build fails path, sandbox, output, or supervisor invariants."""


@dataclass(frozen=True)
class BuiltProduct:
    path: str
    sha256: str
    length: int
    sealed_blob: str


@dataclass(frozen=True)
class IsolatedBuildRecord:
    build_id: str
    manifest_digest: str
    base_digest: str
    patch_digest: str
    tree_digest: str
    environment_digest: str
    products: tuple[BuiltProduct, ...]
    signer_id: str
    signature: bytes
    guest_had_signer_access: bool
    snapshot_digest: str
    job_id: str


def _validate_tree_paths(paths: Iterable[str], *, target_case_sensitive: bool) -> None:
    seen_nfc: set[str] = set()
    seen_folded: set[str] = set()
    for raw_path in paths:
        if type(raw_path) is not str or not raw_path:
            raise IsolatedBuildError("empty or non-string path")
        if raw_path.startswith("/") or "\\" in raw_path or "\0" in raw_path:
            raise IsolatedBuildError(f"unsafe path rejected: {raw_path!r}")
        parts = raw_path.split("/")
        for part in parts:
            if not part or part in (".", "..") or part.casefold() == ".git":
                raise IsolatedBuildError(f"unsafe path component rejected: {raw_path!r}")
        nfc = unicodedata.normalize("NFC", raw_path)
        if nfc in seen_nfc:
            raise IsolatedBuildError(f"duplicate normalized path: {raw_path!r}")
        seen_nfc.add(nfc)
        if not target_case_sensitive:
            folded = nfc.casefold()
            if folded in seen_folded:
                raise IsolatedBuildError(f"case-insensitive path collision rejected: {raw_path!r}")
            seen_folded.add(folded)


def _digest_tree(files: dict[str, bytes]) -> str:
    payload = {
        path: hashlib.sha256(data).hexdigest()
        for path, data in sorted(files.items())
    }
    return hashlib.sha256(b"forgeproof.isolated-tree.v1\0" + canonical_json(payload)).hexdigest()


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
    declared_outputs: tuple[str, ...] | list[str],
    environment_digest: str,
    signer_id: str,
    sign_fn: Callable[[bytes], bytes],
    target_case_sensitive: bool = True,
    quotas: ResourceQuotas | None = None,
    allowed_tools: frozenset[str] = frozenset(),
    forbidden_paths: frozenset[str] = frozenset(),
) -> IsolatedBuildRecord:
    """Execute a build recipe inside a credential-free guest sandbox and sign outputs outside.

    Honesty: `sign_fn` is never handed to `recipe_fn` or the sandbox, so `guest_had_signer_access` is False by
    construction of this call graph. The recipe still runs in this Python process (no VM/OS boundary), so that
    flag is a structural statement, not evidence of kernel-level key isolation.
    """
    if not isinstance(base_files, dict) or any(
        type(k) is not str or type(v) is not bytes for k, v in base_files.items()
    ):
        raise IsolatedBuildError("base_files must map path strings to bytes")
    if type(patch_bytes) is not bytes or not patch_bytes:
        raise IsolatedBuildError("patch_bytes must be non-empty bytes")
    if not isinstance(declared_outputs, (tuple, list)) or not declared_outputs:
        raise IsolatedBuildError("declared_outputs must be a non-empty sequence")
    if type(environment_digest) is not str or not _SHA256_RE.fullmatch(environment_digest):
        raise IsolatedBuildError("environment_digest must be a 64-char lowercase hex sha256")
    if type(signer_id) is not str or not signer_id or not callable(sign_fn):
        raise IsolatedBuildError("invalid builder signer configuration")

    _validate_tree_paths(base_files.keys(), target_case_sensitive=target_case_sensitive)
    _validate_tree_paths(declared_outputs, target_case_sensitive=target_case_sensitive)

    try:
        patched_tree = apply_patch_fn(dict(base_files), patch_bytes)
    except Exception as exc:
        raise IsolatedBuildError(f"patch application failed: {exc}") from exc

    if not isinstance(patched_tree, dict) or any(
        type(k) is not str or type(v) is not bytes for k, v in patched_tree.items()
    ):
        raise IsolatedBuildError("apply_patch_fn must return dict[str, bytes]")
    _validate_tree_paths(patched_tree.keys(), target_case_sensitive=target_case_sensitive)

    base_digest = _digest_tree(base_files)
    patch_digest = hashlib.sha256(patch_bytes).hexdigest()
    tree_digest = _digest_tree(patched_tree)
    signed_input_digest = hashlib.sha256(
        canonical_json(
            {
                "base_digest": base_digest,
                "patch_digest": patch_digest,
                "tree_digest": tree_digest,
                "environment_digest": environment_digest,
            }
        )
    ).hexdigest()

    effective_quotas = quotas or ResourceQuotas(
        max_cpu_seconds=60,
        max_memory_mb=512,
        max_processes=8,
        max_disk_bytes=64 * 1024 * 1024,
        max_elapsed_seconds=120,
    )
    job_id = f"build-{signed_input_digest[:16]}"
    produced_box: dict[str, bytes] = {}
    snapshot_box: list[str] = []

    def _worker(guest_id: str, heartbeat: Callable[[], bool]) -> list[JobEvent]:
        if not heartbeat():
            return []

        def _exec_in_guest(scratch_root) -> dict[str, bytes]:
            sandbox = GuestSandbox(
                immutable_inputs=dict(patched_tree),
                scratch_root=scratch_root,
                allowed_tools=allowed_tools,
                quotas=effective_quotas,
                forbidden_paths=forbidden_paths,
            )
            return recipe_fn(sandbox, dict(patched_tree))

        outputs = supervisor.host.run_in_guest(
            guest_id,
            incarnation=incarnation,
            action=_exec_in_guest,
        )
        if not isinstance(outputs, dict) or any(
            type(k) is not str or type(v) is not bytes for k, v in outputs.items()
        ):
            raise IsolatedBuildError("recipe_fn must return dict[str, bytes]")
        _validate_tree_paths(outputs.keys(), target_case_sensitive=target_case_sensitive)
        if set(outputs.keys()) != set(declared_outputs):
            raise IsolatedBuildError(
                f"build outputs {sorted(outputs.keys())} do not match declared_outputs {sorted(declared_outputs)}"
            )
        produced_box.update(outputs)
        snap = supervisor.snapshot_digest(outputs)
        snapshot_box.append(snap)
        return [
            JobEvent(1, "snapshot_committed", guest_id, {"snapshot_digest": snap}),
            JobEvent(2, "parent_terminal", guest_id, {"exit_code": 0}),
        ]

    try:
        result = supervisor.run_job(
            job_id=job_id,
            lease_id=lease_id,
            incarnation=incarnation,
            signed_input_digest=signed_input_digest,
            worker_fn=_worker,
        )
    except IsolatedBuildError:
        raise
    except Exception as exc:
        raise IsolatedBuildError(f"isolated build job failed: {exc}") from exc

    if result.status != "COMPLETED" or not snapshot_box:
        raise IsolatedBuildError(f"isolated build did not complete cleanly: {result.status}")

    products: list[BuiltProduct] = []
    for path in declared_outputs:
        data = produced_box[path]
        digest = hashlib.sha256(data).hexdigest()
        sealed = blob_store.seal(blob_store.stage(data))
        if sealed != digest:
            raise IsolatedBuildError("sealed output digest mismatch")
        products.append(BuiltProduct(path=path, sha256=digest, length=len(data), sealed_blob=sealed))

    record_body = {
        "job_id": job_id,
        "base_digest": base_digest,
        "patch_digest": patch_digest,
        "tree_digest": tree_digest,
        "environment_digest": environment_digest,
        "snapshot_digest": snapshot_box[0],
        "products": [
            {"path": p.path, "sha256": p.sha256, "length": p.length, "sealed_blob": p.sealed_blob}
            for p in products
        ],
    }
    signing_payload = b"forgeproof.isolated-build.v1\0" + canonical_json(record_body)
    signature = sign_fn(signing_payload)
    build_id = hashlib.sha256(signing_payload).hexdigest()

    return IsolatedBuildRecord(
        build_id=build_id,
        manifest_digest=build_id,
        base_digest=base_digest,
        patch_digest=patch_digest,
        tree_digest=tree_digest,
        environment_digest=environment_digest,
        products=tuple(products),
        signer_id=signer_id,
        signature=signature,
        guest_had_signer_access=False,
        snapshot_digest=snapshot_box[0],
        job_id=job_id,
    )
