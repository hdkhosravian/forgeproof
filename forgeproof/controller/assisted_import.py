"""Owner-submitted assisted patch import with provenance binding and review-only gate (T061, T062)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from forgeproof.authority.assisted_gate import AssistedGateDecision
from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.signoffs import GateSignoffError, GateSignoffLedger
from forgeproof.core.canonical import canonical_json
from forgeproof.core.data_scope import DataScopeViolationError, ImportScope, check_owner_import
from forgeproof.storage.blobs import BlobStore

_HEX40 = re.compile(r"[0-9a-f]{40}\Z", re.ASCII)


class AssistedImportError(ValueError):
    """Owner patch import failed task, base, gate, provenance, or review-only checks."""


@dataclass(frozen=True)
class AssistedPatchImport:
    import_id: str
    task: str
    base_oid: str
    patch_digest: str
    execution_mode: str  # always "assisted_import"
    observed_model: str
    profile_id: str
    usage_disposition: str  # "UNKNOWN" when opaque
    provider_dispatches: int  # strictly 0 in assisted lane


class AssistedImportController:
    """Imports owner-observed patches into the normal verification pipeline with zero provider dispatches."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        blob_store: BlobStore,
        signoffs: GateSignoffLedger | None = None,
    ):
        self.signoffs = signoffs  # without a ledger no gate decision can be verified, so every import is refused
        self.journal = journal
        self.projection = projection
        self.blob_store = blob_store
        self.provider_dispatch_count = 0
        self._imports: dict[tuple[str, str], AssistedPatchImport] = {}  # (task, import_key) -> import
        self._replay_from_journal()

    def _replay_from_journal(self) -> None:
        self.journal.verify_continuity()
        for entry in self.journal.read_entries():
            if entry.event_type != "ASSISTED_PATCH_IMPORTED":
                continue
            op_key = entry.operation_key
            if op_key.startswith("assist:"):
                op_key = op_key[len("assist:") :]
            p = entry.body
            self._imports[(entry.entity, op_key)] = AssistedPatchImport(
                import_id=str(p.get("import_id", "")),
                task=entry.entity,
                base_oid=str(p.get("base_oid", "")),
                patch_digest=str(p.get("patch_digest", "")),
                execution_mode=str(p.get("execution_mode", "assisted_import")),
                observed_model=str(p.get("observed_model", "")),
                profile_id=str(p.get("profile_id", "")),
                usage_disposition=str(p.get("usage_disposition", "UNKNOWN")),
                provider_dispatches=0,
            )

    def import_patch(
        self,
        *,
        gate: AssistedGateDecision,
        task: str,
        expected_task: str,
        base_oid: str,
        expected_base_oid: str,
        patch_bytes: bytes,
        observed_model: str,
        profile_id: str,
        operation_key: str,
        opaque_usage: bool = True,
        requested_action: str = "review_packet",
        requested_roles: tuple[str, ...] = ("solver",),
        search_enabled: bool = False,
        scope: ImportScope | None = None,
    ) -> AssistedPatchImport:
        """Bind owner patch to exact task/base/profile; idempotent on exact replay; enforces review-only gate."""
        if gate.status != "ADMITTED_ASSISTED":
            raise AssistedImportError(f"assisted gate held: {gate.blocking_reasons}")
        # The decision is a plain dataclass anyone can construct: re-derive it from the journaled reviewer sign-off.
        if self.signoffs is None:
            raise AssistedImportError("assisted import requires a gate sign-off ledger to verify the decision")
        try:
            self.signoffs.verify_t060_decision(gate)
        except GateSignoffError as exc:
            raise AssistedImportError(f"assisted gate decision is not backed by a valid sign-off: {exc}") from exc
        if requested_action != "review_packet":
            raise AssistedImportError("review-only pilot denies production merge or deploy")
        if tuple(requested_roles) != ("solver",):
            raise AssistedImportError("assisted pilot denies non-solver roles")
        if search_enabled:
            raise AssistedImportError("assisted pilot denies search mode")
        if task != expected_task:
            raise AssistedImportError("import task mismatch")
        if base_oid != expected_base_oid or _HEX40.fullmatch(base_oid) is None:
            raise AssistedImportError("import base OID mismatch")
        if type(patch_bytes) is not bytes or not patch_bytes:
            raise AssistedImportError("patch bytes required")
        if not observed_model or not profile_id:
            raise AssistedImportError("observed model and profile required")
        if gate.observed_model and gate.observed_model != observed_model:
            raise AssistedImportError("imported observation differs from the model admitted by the gate")
        if self.projection.get_contract(task) is None or self.projection.is_revoked("task", task):
            raise AssistedImportError("import task is not an admitted, unrevoked task")
        if scope is not None:
            try:
                check_owner_import(scope)
            except DataScopeViolationError as exc:
                raise AssistedImportError(f"owner import violates data scope: {exc}") from exc

        patch_digest = self.blob_store.seal(self.blob_store.stage(patch_bytes))
        usage_disp = "UNKNOWN" if opaque_usage else "OWNER_REPORTED"

        key = (task, operation_key)
        existing = self._imports.get(key)
        if existing is not None:
            if (
                existing.base_oid != base_oid
                or existing.patch_digest != patch_digest
                or existing.observed_model != observed_model
                or existing.profile_id != profile_id
                or existing.usage_disposition != usage_disp
            ):
                raise JournalConflictError("assisted import operation_key reused with changed payload")
            return existing

        import_id = hashlib.sha256(
            b"forgeproof.assisted-import.v1\x00"
            + canonical_json(
                {
                    "task": task,
                    "base_oid": base_oid,
                    "patch_digest": patch_digest,
                    "observed_model": observed_model,
                    "profile_id": profile_id,
                    "operation_key": operation_key,
                }
            )
        ).hexdigest()[:24]

        self.journal.append(
            "ASSISTED_PATCH_IMPORTED",
            task,
            f"assist:{operation_key}",
            {
                "import_id": import_id,
                "base_oid": base_oid,
                "patch_digest": patch_digest,
                "execution_mode": "assisted_import",
                "observed_model": observed_model,
                "profile_id": profile_id,
                "usage_disposition": usage_disp,
            },
            payload_digests=(patch_digest,),
        )
        self.projection.replay()

        record = AssistedPatchImport(
            import_id=import_id,
            task=task,
            base_oid=base_oid,
            patch_digest=patch_digest,
            execution_mode="assisted_import",
            observed_model=observed_model,
            profile_id=profile_id,
            usage_disposition=usage_disp,
            provider_dispatches=0,
        )
        self._imports[key] = record
        return record
