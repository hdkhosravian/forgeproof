"""Operational outage, old-controller fencing, signer interval revoke, and alias-drift drills (T096: AT-C01, AT-N03).

These run in-process on a fresh temporary journal with synthetic keys. They do not restore a live deployment, so
``live_restore_exercised`` stays False; live restore evidence needs a separate qualified drill.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError
from forgeproof.authority.trust import TrustCustodian, TrustCustodyError, WitnessedReceipt, sign_revocation_request
from forgeproof.core.canonical import canonical_json
import json
from forgeproof.gateway.profiles import ProfileBroker, RouteAuthorizationError, RouteProfile
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.gc import ErasedDataError, PinAndErasureManager
from forgeproof.storage.inventory import StorageInventory


@dataclass(frozen=True)
class OperationalDrillReport:
    journal_blob_continuity_ok: bool
    old_controller_fenced: bool
    pre_compromise_witnessed_valid: bool
    compromised_unwitnessed_blocked: bool
    alias_drift_blocked: bool
    # Sensitivity controls and extra negatives (ADR 0013): each is False unless actually observed.
    post_compromise_claim_blocked: bool = False
    forged_witness_blocked: bool = False
    erased_restored_blob_unavailable: bool = False
    alias_control_allowed: bool = False
    live_restore_exercised: bool = False


def run_operational_drills(work_dir: str | Path) -> OperationalDrillReport:
    """Execute T096 operational drills: restore continuity, old-controller fence, interval revoke, alias drift."""
    root = Path(work_dir)
    root.mkdir(parents=True, exist_ok=True)
    blobs = BlobStore(root / "blobs")
    now = [1000.0]
    journal = AuthorityJournal(
        root / "j" / "auth.log",
        root / "w" / "hw.json",
        blobs,
        domain_id="ops-drill",
        clock=lambda: now[0],
    )
    proj = AuthorityProjection(root / "proj.sqlite", journal)
    custodian = TrustCustodian(journal, proj)
    journal.mint_incarnation("inc-1", reason="start")
    payload_blob = blobs.seal(blobs.stage(b'{"audit":"ok"}'))
    journal.append("AUDIT_ANCHOR", "sys", "anchor-1", {"ok": True}, payload_digests=(payload_blob,), incarnation=1)

    v_priv, v_pub = ed25519_generate_keypair()
    c_priv, c_pub = ed25519_generate_keypair()
    custodian.install_manifest(json.dumps({"schema": "forgeproof.trust-manifest.v1", "keys": [
        {"key_id": "cust-1", "role": "custodian", "public_key_hex": c_pub.hex()},
        {"key_id": "ver-1", "role": "verifier", "public_key_hex": v_pub.hex()}]}).encode())
    receipt_body = {"task": "t-ops", "outcome": "PASS"}
    receipt_sig = ed25519_sign(v_priv, b"forgeproof.receipt.v1\x00" + canonical_json(receipt_body))
    witnessed_rcpt = custodian.witness_receipt(
        WitnessedReceipt("rcpt-pre", "ver-1", receipt_body, receipt_sig),
        operation_key="wit-rcpt-pre",
    )
    if witnessed_rcpt.witnessed_seq is None:
        raise RuntimeError("drill receipt was not witnessed")
    compromised_at_seq = witnessed_rcpt.witnessed_seq + 4

    # Outage + new controller takes over (incarnation 2) + verifier key compromised later at witnessed_seq+4.
    journal.mint_incarnation("inc-2", reason="outage-failover")
    custodian.revoke_key(
        custodian_id="cust-1",
        key_id="ver-1",
        compromised_at_seq=compromised_at_seq,
        reason="compromised post-outage",
        operation_key="rev-v1",
        custodian_signature=sign_revocation_request(
            c_priv, custodian_id="cust-1", key_id="ver-1", compromised_at_seq=compromised_at_seq,
            reason="compromised post-outage"),
    )

    inv = StorageInventory(journal, blobs)
    rep = inv.verify_replay_roots()
    continuity_ok = (payload_blob in rep.verified_roots) and (not rep.missing_roots)

    old_fenced = False
    try:
        proj.validate_fence(incarnation=1)
    except FenceViolationError:
        old_fenced = True

    pre_valid = False
    try:
        custodian.verify_receipt(witnessed_rcpt)
        pre_valid = True
    except TrustCustodyError:
        pre_valid = False

    unwitnessed_blocked = False
    try:
        custodian.verify_receipt(WitnessedReceipt("rcpt-unw", "ver-1", receipt_body, receipt_sig, witnessed_seq=None))
    except TrustCustodyError:
        unwitnessed_blocked = True

    def _blocked(receipt: WitnessedReceipt) -> bool:
        try:
            custodian.verify_receipt(receipt)
        except TrustCustodyError:
            return True
        return False

    # A claimed witness at/after the compromise point, or a claimed witness with no journal entry, must both fail.
    late_blocked = _blocked(WitnessedReceipt("rcpt-late", "ver-1", receipt_body, receipt_sig, witnessed_seq=compromised_at_seq))
    forged_blocked = _blocked(
        WitnessedReceipt("rcpt-forged", "ver-1", receipt_body, receipt_sig, witnessed_seq=witnessed_rcpt.witnessed_seq)
    )

    # Restored backup bytes of an erased object must stay unavailable once tombstones replay.
    gc = PinAndErasureManager(journal, blobs)
    erased_digest = blobs.seal(blobs.stage(b"revoked-object"))
    gc.erase(erased_digest, reason="drill-erasure", operation_key="drill-erase-1")
    (blobs.blobs / erased_digest).write_bytes(b"revoked-object")  # simulate restoring an old backup copy
    gc.replay_erasure_tombstones()
    erased_unavailable = False
    try:
        gc.read_with_erasure_check(erased_digest)
    except ErasedDataError:
        erased_unavailable = True

    broker = ProfileBroker(allowlisted_profiles={"haiku-prod"}, clock=lambda: now[0])
    broker.register_profile(
        RouteProfile("haiku-prod", "v1", "https://api", "r1", "broker_api_key", "haiku", "claude-haiku-4-5", 2000, 200000, frozenset({"text", "tool"}), True, True, "usd", 100, frozenset({"A"}), frozenset({"solver"}), "f" * 64),
        broker_credential_ref="vault:h",
    )
    alias_blocked = False
    try:
        broker.authorize_route(
            requested_profile_id="haiku-prod",
            role="solver",
            required_compartments=frozenset({"A"}),
            requested_operation="tool",
            observed_runtime_model="claude-haiku-drifted-9",
        )
    except RouteAuthorizationError:
        alias_blocked = True

    alias_control = False
    try:
        broker.authorize_route(
            requested_profile_id="haiku-prod",
            role="solver",
            required_compartments=frozenset({"A"}),
            requested_operation="tool",
            observed_runtime_model="claude-haiku-4-5",
        )
        alias_control = True
    except RouteAuthorizationError:
        pass

    proj.close()
    return OperationalDrillReport(
        journal_blob_continuity_ok=continuity_ok,
        old_controller_fenced=old_fenced,
        pre_compromise_witnessed_valid=pre_valid,
        compromised_unwitnessed_blocked=unwitnessed_blocked,
        alias_drift_blocked=alias_blocked,
        post_compromise_claim_blocked=late_blocked,
        forged_witness_blocked=forged_blocked,
        erased_restored_blob_unavailable=erased_unavailable,
        alias_control_allowed=alias_control,
    )
