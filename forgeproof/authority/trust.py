"""Trust custodian key enrollment, disjoint role custody, and interval revocation (T049)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from forgeproof.core.canonical import canonical_json, parse_json
from .crypto import VerifyFn, ed25519_sign, ed25519_verify
from .journal import AuthorityJournal
from .projection import AuthorityProjection

TRUST_ROLES = frozenset({"owner", "controller", "workload", "builder", "verifier", "custodian"})


def sign_enrollment_request(
    custodian_private_key: bytes,
    *,
    custodian_id: str,
    key_id: str,
    role: str,
    public_key: bytes,
) -> bytes:
    """Create an Ed25519 custodian authorization signature over a key enrollment request."""
    payload = {
        "custodian_id": custodian_id,
        "key_id": key_id,
        "role": role,
        "public_key_hex": public_key.hex(),
    }
    return ed25519_sign(custodian_private_key, b"forgeproof.enroll.v1\x00" + canonical_json(payload))


def sign_revocation_request(
    custodian_private_key: bytes,
    *,
    custodian_id: str,
    key_id: str,
    compromised_at_seq: int,
    reason: str,
) -> bytes:
    """Create an Ed25519 custodian authorization signature over a key revocation."""
    payload = {
        "custodian_id": custodian_id,
        "key_id": key_id,
        "compromised_at_seq": compromised_at_seq,
        "reason": reason,
    }
    return ed25519_sign(custodian_private_key, b"forgeproof.revoke.v1\x00" + canonical_json(payload))


class TrustCustodyError(PermissionError):
    """Key enrollment, role separation, witness interval, or signature check failed."""


@dataclass(frozen=True)
class EnrolledKey:
    key_id: str
    role: str
    public_key: bytes
    enrolled_seq: int
    revoked_seq: int | None
    compromised_at_seq: int | None


@dataclass(frozen=True)
class WitnessedReceipt:
    receipt_id: str
    signer_key_id: str
    body: dict
    signature: bytes
    witnessed_seq: int | None = None
    supplied_trust_root: bytes | None = None


class TrustCustodian:
    """Manages independently installed, role-separated keys and interval revocation policy."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        *,
        verify_fn: VerifyFn = ed25519_verify,
        require_authenticated_custodian: bool = True,
    ):
        """Enroll/revoke demand a signed, enrolled custodian by default.

        The first custodian comes from an independently installed trust manifest (``install_manifest``) or the
        explicit one-time ``bootstrap_root_custodian`` enrollment. Pass ``False`` only for fixtures that exercise
        other behavior with unauthenticated enrollment.
        """
        self.journal = journal
        self.projection = projection
        self.verify_fn = verify_fn
        self.require_authenticated_custodian = require_authenticated_custodian

    def enroll_key(
        self,
        *,
        custodian_id: str,
        key_id: str,
        role: str,
        public_key: bytes,
        operation_key: str,
        custodian_signature: bytes | None = None,
        require_authenticated_custodian: bool | None = None,
        bootstrap_root_custodian: bool = False,
    ) -> EnrolledKey:
        """Enroll a key under an explicit role, enforcing pairwise disjointness across roles."""
        if (
            type(custodian_id) is not str
            or not custodian_id
            or type(key_id) is not str
            or not key_id
            or role not in TRUST_ROLES
            or type(public_key) is not bytes
            or len(public_key) != 32
        ):
            raise ValueError("invalid key enrollment parameters")
        if require_authenticated_custodian is None:
            require_authenticated_custodian = self.require_authenticated_custodian

        with self.journal.sequenced():
            self.projection.replay()
            pub_hex = public_key.hex()
            existing = self.projection.conn.execute(
                "SELECT key_id, role, public_key_hex FROM auth_trust_keys WHERE public_key_hex=? OR key_id=?",
                (pub_hex, key_id),
            ).fetchone()
            if existing is not None:
                if existing[0] == key_id and existing[1] == role and existing[2] == pub_hex:
                    row = self.projection.conn.execute(
                        "SELECT enrolled_seq, revoked_seq, compromised_at_seq FROM auth_trust_keys WHERE key_id=?",
                        (key_id,),
                    ).fetchone()
                    return EnrolledKey(key_id, role, public_key, row[0], row[1], row[2])
                raise TrustCustodyError(
                    f"key material or key_id '{key_id}' conflicts with existing role '{existing[1]}'"
                )

            # Prevent self-enrollment of a verifier/builder claiming custodian authority.
            if custodian_id == key_id and role != "custodian":
                raise TrustCustodyError("self-approval of non-custodian key denied")

            if require_authenticated_custodian:
                if bootstrap_root_custodian:
                    existing_custodians = self.projection.conn.execute(
                        "SELECT COUNT(*) FROM auth_trust_keys WHERE role='custodian' AND revoked_seq IS NULL"
                    ).fetchone()[0]
                    if int(existing_custodians) > 0:
                        raise TrustCustodyError(
                            "root custodian already enrolled; subsequent keys require signed custodian authorization"
                        )
                    if role != "custodian":
                        raise TrustCustodyError("bootstrap enrollment may only install a custodian key")
                else:
                    if type(custodian_signature) is not bytes or not custodian_signature:
                        raise TrustCustodyError("authenticated custodian signature required for key enrollment")
                    cust_key = self.get_key(custodian_id)
                    if cust_key is None or cust_key.role != "custodian" or cust_key.revoked_seq is not None:
                        raise TrustCustodyError(
                            f"custodian '{custodian_id}' is not an active enrolled custodian"
                        )
                    msg = b"forgeproof.enroll.v1\x00" + canonical_json(
                        {
                            "custodian_id": custodian_id,
                            "key_id": key_id,
                            "role": role,
                            "public_key_hex": pub_hex,
                        }
                    )
                    try:
                        self.verify_fn(cust_key.public_key, custodian_signature, msg)
                    except Exception as exc:
                        raise TrustCustodyError(f"custodian enrollment signature invalid: {exc}") from exc

            entry = self.journal.append(
                "TRUST_KEY_ENROLLED",
                key_id,
                operation_key,
                {
                    "custodian_id": custodian_id,
                    "key_id": key_id,
                    "role": role,
                    "public_key_hex": pub_hex,
                },
            )
            self.projection.replay()
            return EnrolledKey(key_id, role, public_key, entry.sequence, None, None)

    def install_manifest(self, manifest_bytes: bytes) -> list[EnrolledKey]:
        """Install an independently supplied trust manifest (spec: signer roles and public keys come from it).

        The manifest is JSON ``{"schema": "forgeproof.trust-manifest.v1", "keys": [{"key_id", "role",
        "public_key_hex"}, ...]}`` with at least one ``custodian`` key. It may only be installed on an empty trust
        table or as a replay of the same manifest (identified by the digest journaled with its first key); any other
        manifest, including a superset, is rejected. Later changes need signed custodian requests.
        """
        if type(manifest_bytes) is not bytes or not 0 < len(manifest_bytes) <= 1024 * 1024:
            raise ValueError("invalid trust manifest")
        document = parse_json(manifest_bytes)
        if (type(document) is not dict or set(document) != {"schema", "keys"}
                or document["schema"] != "forgeproof.trust-manifest.v1"
                or type(document["keys"]) is not list or not document["keys"]):
            raise TrustCustodyError("unsupported trust manifest shape")
        entries, seen_ids, seen_pubs = [], set(), set()
        for item in document["keys"]:
            if type(item) is not dict or set(item) != {"key_id", "role", "public_key_hex"}:
                raise TrustCustodyError("invalid trust manifest key entry")
            key_id, role, pub_hex = item["key_id"], item["role"], item["public_key_hex"]
            if (type(key_id) is not str or not key_id or role not in TRUST_ROLES or type(pub_hex) is not str
                    or len(pub_hex) != 64 or pub_hex != pub_hex.lower()):
                raise TrustCustodyError("invalid trust manifest key entry")
            try:
                public_key = bytes.fromhex(pub_hex)
            except ValueError as exc:
                raise TrustCustodyError("invalid trust manifest public key") from exc
            if key_id in seen_ids or pub_hex in seen_pubs:
                raise TrustCustodyError("duplicate key in trust manifest")
            seen_ids.add(key_id)
            seen_pubs.add(pub_hex)
            entries.append((key_id, role, public_key))
        if not any(role == "custodian" for _, role, _ in entries):
            raise TrustCustodyError("trust manifest needs a custodian key")
        digest = hashlib.sha256(canonical_json(document)).hexdigest()
        wanted = {key_id: (role, public_key.hex()) for key_id, role, public_key in entries}
        # Check and enroll under one sequencer hold (reentrant) so no key can be enrolled between them.
        with self.journal.sequenced():
            self.projection.replay()
            installed = {row[0]: (row[1], row[2]) for row in self.projection.conn.execute(
                "SELECT key_id, role, public_key_hex FROM auth_trust_keys")}
            if installed:
                # A non-empty table accepts only a replay of this exact manifest (same digest recorded by its first
                # key's enrollment); a different or larger manifest must go through signed custodian enrollment.
                first_key = entries[0][0]
                if (any(wanted.get(key_id) != value for key_id, value in installed.items())
                        or self.journal.find_by_operation_key(f"manifest:{digest}:{first_key}") is None):
                    raise TrustCustodyError("trust manifest conflicts with already enrolled keys")
            return [
                self.enroll_key(custodian_id=f"manifest:{digest[:16]}", key_id=key_id, role=role,
                                public_key=public_key, operation_key=f"manifest:{digest}:{key_id}",
                                require_authenticated_custodian=False)
                for key_id, role, public_key in entries
            ]

    def revoke_key(
        self,
        *,
        custodian_id: str,
        key_id: str,
        compromised_at_seq: int,
        reason: str,
        operation_key: str,
        custodian_signature: bytes | None = None,
        require_authenticated_custodian: bool | None = None,
    ) -> int:
        """Record interval-scoped key revocation in the authority journal.

        When authenticated custody is required, ``custodian_id`` must be an active enrolled custodian key and
        ``custodian_signature`` must be its signature from :func:`sign_revocation_request`.
        """
        if (
            type(custodian_id) is not str
            or not custodian_id
            or type(key_id) is not str
            or not key_id
            or type(compromised_at_seq) is not int
            or compromised_at_seq < 0
            or type(reason) is not str
            or not reason
        ):
            raise ValueError("invalid key revocation parameters")
        if require_authenticated_custodian is None:
            require_authenticated_custodian = self.require_authenticated_custodian
        with self.journal.sequenced():
            return self._revoke_locked(
                custodian_id, key_id, compromised_at_seq, reason, operation_key,
                custodian_signature, require_authenticated_custodian,
            )

    def _revoke_locked(self, custodian_id, key_id, compromised_at_seq, reason, operation_key,
                       custodian_signature, require_authenticated_custodian) -> int:
        self.projection.replay()
        row = self.projection.conn.execute(
            "SELECT role FROM auth_trust_keys WHERE key_id=?", (key_id,)
        ).fetchone()
        if row is None:
            raise LookupError(f"unknown key '{key_id}'")
        if require_authenticated_custodian:
            cust_key = self.get_key(custodian_id)
            if cust_key is None or cust_key.role != "custodian" or cust_key.revoked_seq is not None:
                raise TrustCustodyError(f"custodian '{custodian_id}' is not an active enrolled custodian")
            if type(custodian_signature) is not bytes or not custodian_signature:
                raise TrustCustodyError("authenticated custodian signature required for key revocation")
            msg = b"forgeproof.revoke.v1\x00" + canonical_json({
                "custodian_id": custodian_id, "key_id": key_id,
                "compromised_at_seq": compromised_at_seq, "reason": reason,
            })
            try:
                self.verify_fn(cust_key.public_key, custodian_signature, msg)
            except Exception as exc:
                raise TrustCustodyError(f"custodian revocation signature invalid: {exc}") from exc
        entry = self.journal.append(
            "TRUST_KEY_REVOKED",
            key_id,
            operation_key,
            {
                "custodian_id": custodian_id,
                "key_id": key_id,
                "compromised_at_seq": compromised_at_seq,
                "reason": reason,
            },
        )
        self.projection.replay()
        return entry.sequence

    def get_key(self, key_id: str) -> EnrolledKey | None:
        self.projection.replay()
        row = self.projection.conn.execute(
            """SELECT key_id, role, public_key_hex, enrolled_seq, revoked_seq, compromised_at_seq
               FROM auth_trust_keys WHERE key_id=?""",
            (key_id,),
        ).fetchone()
        if row is None:
            return None
        return EnrolledKey(
            key_id=row[0],
            role=row[1],
            public_key=bytes.fromhex(row[2]),
            enrolled_seq=int(row[3]),
            revoked_seq=int(row[4]) if row[4] is not None else None,
            compromised_at_seq=int(row[5]) if row[5] is not None else None,
        )

    def witness_receipt(
        self,
        receipt: WitnessedReceipt,
        *,
        operation_key: str,
        expected_role: str = "verifier",
    ) -> WitnessedReceipt:
        """Verify an active receipt and durably anchor its witness sequence in the authority journal."""
        if not operation_key or type(operation_key) is not str:
            raise ValueError("operation_key required")
        self.verify_receipt(
            receipt,
            expected_role=expected_role,
            require_current_unrevoked=True,
        )
        body_digest = hashlib.sha256(canonical_json(receipt.body)).hexdigest()
        entry = self.journal.append(
            "RECEIPT_WITNESSED",
            receipt.receipt_id,
            operation_key,
            {
                "receipt_id": receipt.receipt_id,
                "signer_key_id": receipt.signer_key_id,
                "body_digest": body_digest,
                "signature_hex": receipt.signature.hex(),
            },
        )
        self.projection.replay()
        return WitnessedReceipt(
            receipt_id=receipt.receipt_id,
            signer_key_id=receipt.signer_key_id,
            body=receipt.body,
            signature=receipt.signature,
            witnessed_seq=entry.sequence,
            supplied_trust_root=None,
        )

    def _has_journal_witness(self, receipt: WitnessedReceipt, expected_seq: int) -> bool:
        body_digest = hashlib.sha256(canonical_json(receipt.body)).hexdigest()
        sig_hex = receipt.signature.hex()
        self.journal.verify_continuity()
        for entry in self.journal.read_entries():
            if entry.sequence != expected_seq:
                continue
            b = entry.body
            if entry.event_type == "RECEIPT_WITNESSED":
                return (
                    b.get("receipt_id") == receipt.receipt_id
                    and b.get("signer_key_id") == receipt.signer_key_id
                    and b.get("body_digest") == body_digest
                    and b.get("signature_hex") == sig_hex
                )
            if entry.event_type == "GATE_SIGNOFF_RECORDED":
                entry_body = b.get("body")
                if not isinstance(entry_body, dict):
                    return False
                return (
                    b.get("signer_key_id") == receipt.signer_key_id
                    and hashlib.sha256(canonical_json(entry_body)).hexdigest() == body_digest
                    and b.get("signature_hex") == sig_hex
                )
            return False
        return False

    def verify_receipt(
        self,
        receipt: WitnessedReceipt,
        *,
        expected_role: str = "verifier",
        require_current_unrevoked: bool = False,
        reject_self_approval_of: str | None = None,
        require_witnessed: bool = False,
    ) -> EnrolledKey:
        """Verify receipt signature, role scope, and witnessed interval policy (AT-C01).

        ``require_witnessed`` additionally demands an independently journaled issuance witness for the exact
        receipt (T049); a currently valid key alone never proves the receipt existed when it was issued.
        """
        if receipt.supplied_trust_root is not None:
            raise TrustCustodyError("packet-supplied trust root rejected")
        if expected_role not in TRUST_ROLES:
            raise ValueError("invalid expected_role")
        if reject_self_approval_of is not None and receipt.signer_key_id == reject_self_approval_of:
            raise TrustCustodyError("self-approval rejected")

        key = self.get_key(receipt.signer_key_id)
        if key is None or key.role != expected_role:
            raise TrustCustodyError(f"signer '{receipt.signer_key_id}' not enrolled for role '{expected_role}'")

        message = b"forgeproof.receipt.v1\x00" + canonical_json(receipt.body)
        try:
            self.verify_fn(key.public_key, receipt.signature, message)
        except Exception as exc:
            raise TrustCustodyError(f"signature verification failed: {exc}") from exc

        if require_current_unrevoked and key.revoked_seq is not None:
            raise TrustCustodyError(f"key '{key.key_id}' is currently revoked")

        if require_witnessed:
            if type(receipt.witnessed_seq) is not int or receipt.witnessed_seq < key.enrolled_seq:
                raise TrustCustodyError("independently witnessed issuance required")
            if not self._has_journal_witness(receipt, receipt.witnessed_seq):
                raise TrustCustodyError(
                    f"sequence {receipt.witnessed_seq} has no matching journal witness for this receipt"
                )

        if key.revoked_seq is not None:
            # Interval policy: a compromised key may only validate genuinely witnessed
            # records committed strictly BEFORE compromised_at_seq and AFTER enrollment.
            if type(receipt.witnessed_seq) is not int:
                raise TrustCustodyError("unwitnessed backdated receipt rejected under revoked key")
            if receipt.witnessed_seq < key.enrolled_seq:
                raise TrustCustodyError("receipt witnessed before key enrollment")
            # Nothing witnessed at or after the revocation entry itself can be trusted, whatever compromise seq was claimed.
            cutoff = min(key.compromised_at_seq, key.revoked_seq) if key.compromised_at_seq is not None else key.revoked_seq
            if receipt.witnessed_seq >= cutoff:
                raise TrustCustodyError(
                    f"receipt witnessed at seq {receipt.witnessed_seq} >= compromise seq {cutoff}"
                )
            if not self._has_journal_witness(receipt, receipt.witnessed_seq):
                raise TrustCustodyError(
                    f"forged or unwitnessed sequence {receipt.witnessed_seq} has no matching journal witness"
                )
        return key
