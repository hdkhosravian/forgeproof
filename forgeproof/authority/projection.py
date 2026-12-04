"""Journal-driven SQLite projection for epochs, fences, revocations, and contracts (T042)."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from forgeproof.core.canonical import canonical_json, parse_json
from .journal import AuthorityFrozenError, AuthorityJournal, JournalEntry


TERMINAL_DISPOSITIONS = frozenset(
    {
        "DUPLICATE_CLOSED",
        "IRRELEVANT_CLOSED",
        "CONTRADICTION_CONFIRMED",
        "CONTRADICTION_REJECTED",
        "NEW_REQUIREMENT_APPROVED",
    }
)


class FenceViolationError(PermissionError):
    """Presented incarnation, epoch, or generation is stale at the resource boundary."""


class RevokedAuthorityError(PermissionError):
    """Presented release, key, principal, route, or task has been revoked."""


class AuthorityProjection:
    """Rebuildable SQLite projection deterministically replayed from AuthorityJournal."""

    def __init__(self, db_path: str | Path, journal: AuthorityJournal):
        self.db_path = Path(db_path)
        self.journal = journal
        self.conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA synchronous = FULL")
        self.conn.execute("PRAGMA busy_timeout = 5000")
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        ddl = (
            """CREATE TABLE IF NOT EXISTS auth_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS auth_epochs (
                epoch_id TEXT PRIMARY KEY,
                task TEXT NOT NULL,
                incarnation INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                deadline INTEGER NOT NULL,
                status TEXT NOT NULL,
                release TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS auth_contracts (
                task TEXT PRIMARY KEY,
                repository TEXT NOT NULL,
                principal TEXT NOT NULL,
                release TEXT NOT NULL,
                contract_version INTEGER NOT NULL,
                plan_version INTEGER NOT NULL,
                scope_json BLOB NOT NULL,
                criteria_json BLOB NOT NULL,
                status TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS auth_revocations (
                scope_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                revoked_at_seq INTEGER NOT NULL,
                effective_from_seq INTEGER NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY (scope_type, target_id)
            )""",
            """CREATE TABLE IF NOT EXISTS auth_leases (
                lease_id TEXT PRIMARY KEY,
                epoch_id TEXT NOT NULL,
                task TEXT NOT NULL,
                workload TEXT NOT NULL,
                incarnation INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                issued_wall_s INTEGER NOT NULL,
                effective_deadline_wall_s INTEGER NOT NULL,
                monotonic_deadline_s REAL NOT NULL,
                boottime_deadline_s REAL NOT NULL,
                clock_uncertainty_s REAL NOT NULL,
                status TEXT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS auth_evidence_state (
                task TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                triaged_through INTEGER NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS auth_diagnostics (
                task TEXT NOT NULL,
                diagnostic_id TEXT NOT NULL,
                subject TEXT NOT NULL,
                criterion TEXT NOT NULL,
                kind TEXT NOT NULL,
                payload_digest TEXT NOT NULL,
                signer TEXT NOT NULL,
                intake_rev INTEGER NOT NULL,
                disposition TEXT NOT NULL,
                reason TEXT NOT NULL,
                PRIMARY KEY (task, diagnostic_id)
            )""",
            """CREATE TABLE IF NOT EXISTS auth_mailbox_packets (
                task TEXT PRIMARY KEY,
                packet_id TEXT NOT NULL UNIQUE,
                recipient TEXT NOT NULL,
                manifest_blob TEXT NOT NULL,
                subject TEXT NOT NULL,
                published_seq INTEGER NOT NULL,
                access_until_s INTEGER NOT NULL,
                notification_key TEXT NOT NULL UNIQUE,
                withdrawn INTEGER NOT NULL DEFAULT 0,
                withdrawal_reason TEXT NOT NULL DEFAULT ''
            )""",
            """CREATE TABLE IF NOT EXISTS auth_reservations (
                operation_key TEXT PRIMARY KEY,
                task TEXT NOT NULL,
                epoch_id TEXT NOT NULL,
                incarnation INTEGER NOT NULL,
                budget_pool TEXT NOT NULL,
                amount INTEGER NOT NULL,
                fingerprint TEXT NOT NULL,
                dependency_class TEXT NOT NULL,
                state TEXT NOT NULL,
                provider_id TEXT NOT NULL DEFAULT '',
                settlement TEXT NOT NULL DEFAULT '',
                prepared_seq INTEGER NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS auth_packet_signers (
                task TEXT NOT NULL,
                key_id TEXT NOT NULL,
                PRIMARY KEY (task, key_id)
            )""",
            """CREATE TABLE IF NOT EXISTS auth_pool_limits (
                budget_pool TEXT PRIMARY KEY,
                limit_amount INTEGER NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS auth_trust_keys (
                key_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                public_key_hex TEXT NOT NULL UNIQUE,
                enrolled_seq INTEGER NOT NULL,
                revoked_seq INTEGER,
                compromised_at_seq INTEGER
            )""",
            """CREATE TABLE IF NOT EXISTS auth_read_dispatches (
                dispatch_id TEXT PRIMARY KEY,
                task TEXT NOT NULL,
                packet_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                dispatched_seq INTEGER NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0
            )""",
            """CREATE TABLE IF NOT EXISTS auth_withdrawal_notices (
                notice_id TEXT PRIMARY KEY,
                task TEXT NOT NULL,
                packet_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                reason TEXT NOT NULL,
                recorded_seq INTEGER NOT NULL,
                UNIQUE(packet_id, recipient)
            )""",
        )
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            for stmt in ddl:
                self.conn.execute(stmt)
            self.conn.execute(
                "INSERT OR IGNORE INTO auth_meta(key, value) VALUES ('applied_seq', '0')"
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO auth_meta(key, value) VALUES ('incarnation', '0')"
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO auth_meta(key, value) VALUES ('applied_digest', '')"
            )
            self.conn.execute(
                "INSERT OR IGNORE INTO auth_meta(key, value) VALUES ('trust_revision', '0')"
            )
            self.conn.execute("COMMIT")
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise

    def _meta(self, key: str) -> str:
        row = self.conn.execute("SELECT value FROM auth_meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else ""

    def applied_sequence(self) -> int:
        row = self.conn.execute("SELECT value FROM auth_meta WHERE key='applied_seq'").fetchone()
        return int(row[0]) if row else 0

    def active_incarnation(self) -> int:
        row = self.conn.execute("SELECT value FROM auth_meta WHERE key='incarnation'").fetchone()
        return int(row[0]) if row else 0

    def trust_revision(self) -> int:
        row = self.conn.execute("SELECT value FROM auth_meta WHERE key='trust_revision'").fetchone()
        return int(row[0]) if row else 0

    def replay(self, *, verify_payloads: bool = False) -> int:
        """Deterministically catch up SQLite projection to authoritative journal head."""
        with self.journal.sequenced():
            checkpoint = self.journal.verify_continuity(verify_payloads=verify_payloads)
            applied = self.applied_sequence()
            if applied > checkpoint.sequence:
                raise AuthorityFrozenError(
                    f"projection ahead of journal (projection={applied}, journal={checkpoint.sequence})"
                )
            entries = self.journal.read_entries(after_sequence=max(applied - 1, 0), verify_payloads=verify_payloads)
            applied_digest = self._meta("applied_digest")
            if applied > 0 and applied_digest and (not entries or entries[0].entry_digest != applied_digest):
                # A restored database from a different journal lineage must never be trusted.
                raise AuthorityFrozenError(f"projection lineage does not match journal at seq {applied}")
            entries = [e for e in entries if e.sequence > applied]
            if not entries:
                return applied
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                for entry in entries:
                    self._apply_entry_locked(entry)
                    self.conn.execute(
                        "UPDATE auth_meta SET value=? WHERE key='applied_seq'",
                        (str(entry.sequence),),
                    )
                    self.conn.execute(
                        "UPDATE auth_meta SET value=? WHERE key='applied_digest'",
                        (entry.entry_digest,),
                    )
                self.conn.execute("COMMIT")
                return entries[-1].sequence
            except BaseException:
                if self.conn.in_transaction:
                    self.conn.execute("ROLLBACK")
                raise

    def _apply_entry_locked(self, entry: JournalEntry) -> None:
        et = entry.event_type
        b = entry.body
        if et == "INCARNATION_MINTED":
            inc = int(b["incarnation"])
            self.conn.execute("UPDATE auth_meta SET value=? WHERE key='incarnation'", (str(inc),))
            # Fence all epochs & leases from prior incarnations.
            self.conn.execute(
                "UPDATE auth_epochs SET status='fenced' WHERE incarnation < ? AND status='active'",
                (inc,),
            )
            self.conn.execute(
                "UPDATE auth_leases SET status='fenced' WHERE incarnation < ? AND status='active'",
                (inc,),
            )
        elif et == "CONTRACT_ADMITTED":
            self.conn.execute(
                """INSERT OR IGNORE INTO auth_contracts
                (task, repository, principal, release, contract_version, plan_version, scope_json, criteria_json, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active')""",
                (
                    entry.entity,
                    b["repository"],
                    b["principal"],
                    b["release"],
                    int(b.get("contract_version", 1)),
                    int(b.get("plan_version", 1)),
                    canonical_json(b["scope"]),
                    canonical_json(b["criteria"]),
                ),
            )
            self.conn.execute(
                """INSERT OR IGNORE INTO auth_epochs
                (epoch_id, task, incarnation, generation, deadline, status, release)
                VALUES (?, ?, ?, ?, ?, 'active', ?)""",
                (
                    b["epoch_id"],
                    entry.entity,
                    entry.incarnation,
                    int(b.get("generation", 1)),
                    int(b["deadline"]),
                    b["release"],
                ),
            )
        elif et == "CONTRACT_AMENDED":
            row = self.conn.execute(
                "SELECT contract_version, plan_version, scope_json, criteria_json FROM auth_contracts WHERE task=?",
                (entry.entity,),
            ).fetchone()
            if row is not None:
                c_ver = int(b.get("contract_version", row[0]))
                p_ver = int(b.get("plan_version", row[1]))
                scope = canonical_json(b["scope"]) if "scope" in b else row[2]
                criteria = canonical_json(b["criteria"]) if "criteria" in b else row[3]
                self.conn.execute(
                    """UPDATE auth_contracts
                    SET contract_version=?, plan_version=?, scope_json=?, criteria_json=?
                    WHERE task=?""",
                    (c_ver, p_ver, scope, criteria, entry.entity),
                )
        elif et == "EPOCH_CONTINUED":
            self.conn.execute(
                "UPDATE auth_epochs SET status='fenced' WHERE task=? AND status='active'",
                (entry.entity,),
            )
            self.conn.execute(
                """INSERT OR IGNORE INTO auth_epochs
                (epoch_id, task, incarnation, generation, deadline, status, release)
                VALUES (?, ?, ?, ?, ?, 'active', ?)""",
                (
                    b["epoch_id"],
                    entry.entity,
                    entry.incarnation,
                    int(b["generation"]),
                    int(b["deadline"]),
                    b["release"],
                ),
            )
        elif et in ("EPOCH_CANCELED", "EPOCH_PAUSED", "EPOCH_EXPIRED"):
            new_status = {"EPOCH_CANCELED": "canceled", "EPOCH_PAUSED": "paused", "EPOCH_EXPIRED": "expired"}[et]
            self.conn.execute(
                "UPDATE auth_epochs SET status=? WHERE epoch_id=?",
                (new_status, b["epoch_id"]),
            )
            self.conn.execute(
                "UPDATE auth_leases SET status=? WHERE epoch_id=? AND status='active'",
                (new_status, b["epoch_id"]),
            )
        elif et == "AUTHORITY_REVOKED":
            self.conn.execute(
                """INSERT OR IGNORE INTO auth_revocations
                (scope_type, target_id, revoked_at_seq, effective_from_seq, reason)
                VALUES (?, ?, ?, ?, ?)""",
                (
                    b["scope_type"],
                    b["target_id"],
                    entry.sequence,
                    int(b.get("effective_from_seq", entry.sequence)),
                    b["reason"],
                ),
            )
            self._bump_trust_revision_locked()
            if b["scope_type"] == "release":
                self.conn.execute(
                    "UPDATE auth_epochs SET status='fenced' WHERE release=? AND status='active'",
                    (b["target_id"],),
                )
        elif et == "LEASE_ISSUED":
            self.conn.execute(
                """INSERT OR IGNORE INTO auth_leases
                (lease_id, epoch_id, task, workload, incarnation, generation,
                 issued_wall_s, effective_deadline_wall_s, monotonic_deadline_s,
                 boottime_deadline_s, clock_uncertainty_s, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active')""",
                (
                    b["lease_id"],
                    b["epoch_id"],
                    entry.entity,
                    b["workload"],
                    int(b["incarnation"]),
                    int(b["generation"]),
                    int(b["issued_wall_s"]),
                    int(b["effective_deadline_wall_s"]),
                    float(b["monotonic_deadline_ms"]) / 1000.0,
                    float(b["boottime_deadline_ms"]) / 1000.0,
                    float(b["clock_uncertainty_ms"]) / 1000.0,
                ),
            )
        elif et == "LEASE_CLOSED":
            self.conn.execute(
                "UPDATE auth_leases SET status=? WHERE lease_id=? AND task=?",
                (b["status"], b["lease_id"], entry.entity),
            )
        elif et == "EVIDENCE_INTAKE":
            if self.conn.execute(
                "SELECT 1 FROM auth_diagnostics WHERE task=? AND diagnostic_id=?",
                (entry.entity, b["diagnostic_id"]),
            ).fetchone():
                return  # duplicate diagnostic id can neither reopen nor move an existing diagnostic
            row = self.conn.execute(
                "SELECT revision, triaged_through FROM auth_evidence_state WHERE task=?",
                (entry.entity,),
            ).fetchone()
            rev = (row[0] if row else 0) + 1
            triaged = row[1] if row else 0
            self.conn.execute(
                """INSERT OR REPLACE INTO auth_evidence_state(task, revision, triaged_through)
                VALUES (?, ?, ?)""",
                (entry.entity, rev, triaged),
            )
            self.conn.execute(
                """INSERT INTO auth_diagnostics
                (task, diagnostic_id, subject, criterion, kind, payload_digest, signer, intake_rev, disposition, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING_TRIAGE', '')""",
                (
                    entry.entity,
                    b["diagnostic_id"],
                    b["subject"],
                    b["criterion"],
                    b["kind"],
                    b["payload_digest"],
                    b["signer"],
                    rev,
                ),
            )
        elif et == "EVIDENCE_TRIAGED":
            prior = self.conn.execute(
                "SELECT disposition FROM auth_diagnostics WHERE task=? AND diagnostic_id=?",
                (entry.entity, b["diagnostic_id"]),
            ).fetchone()
            if prior is None or prior[0] in TERMINAL_DISPOSITIONS:
                return  # a closed or confirmed diagnostic is never re-dispositioned
            self.conn.execute(
                "UPDATE auth_diagnostics SET disposition=?, reason=? WHERE task=? AND diagnostic_id=?",
                (b["disposition"], b["reason"], entry.entity, b["diagnostic_id"]),
            )
            cur = self.conn.execute(
                "SELECT revision FROM auth_evidence_state WHERE task=?",
                (entry.entity,),
            ).fetchone()
            if cur is not None:
                min_pending = self.conn.execute(
                    "SELECT MIN(intake_rev) FROM auth_diagnostics WHERE task=? AND disposition='PENDING_TRIAGE'",
                    (entry.entity,),
                ).fetchone()[0]
                contiguous = (int(min_pending) - 1) if min_pending is not None else int(cur[0])
                self.conn.execute(
                    "UPDATE auth_evidence_state SET triaged_through=? WHERE task=?",
                    (contiguous, entry.entity),
                )
            amended = b.get("amended_plan")
            if b["disposition"] == "NEW_REQUIREMENT_APPROVED" and isinstance(amended, dict):
                c_row = self.conn.execute(
                    "SELECT contract_version, plan_version, scope_json, criteria_json FROM auth_contracts WHERE task=?",
                    (entry.entity,),
                ).fetchone()
                if c_row is not None:
                    c_ver = int(amended.get("contract_version", c_row[0]))
                    p_ver = int(amended.get("plan_version", c_row[1]))
                    scope = canonical_json(amended["scope"]) if "scope" in amended else c_row[2]
                    criteria = canonical_json(amended["criteria"]) if "criteria" in amended else c_row[3]
                    self.conn.execute(
                        """UPDATE auth_contracts
                        SET contract_version=?, plan_version=?, scope_json=?, criteria_json=?
                        WHERE task=?""",
                        (c_ver, p_ver, scope, criteria, entry.entity),
                    )
        elif et == "MAILBOX_PUBLISHED":
            self.conn.execute(
                """INSERT OR REPLACE INTO auth_mailbox_packets
                (task, packet_id, recipient, manifest_blob, subject, published_seq,
                 access_until_s, notification_key, withdrawn, withdrawal_reason)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '')""",
                (
                    entry.entity,
                    b["packet_id"],
                    b["recipient"],
                    b["manifest_blob"],
                    b["subject"],
                    entry.sequence,
                    int(b["access_until_s"]),
                    b["notification_key"],
                ),
            )
            self.conn.execute("DELETE FROM auth_packet_signers WHERE task=?", (entry.entity,))
            for key_id in b.get("receipt_signers", ()):
                self.conn.execute(
                    "INSERT OR IGNORE INTO auth_packet_signers(task, key_id) VALUES (?, ?)",
                    (entry.entity, key_id),
                )
        elif et == "RESERVATION_POOL_CONFIGURED":
            # A pool's limit is fixed by its first journaled configuration; a restart cannot loosen it.
            self.conn.execute(
                "INSERT OR IGNORE INTO auth_pool_limits(budget_pool, limit_amount) VALUES (?, ?)",
                (b["budget_pool"], int(b["limit"])),
            )
        elif et == "MAILBOX_WITHDRAWN":
            self.conn.execute(
                "UPDATE auth_mailbox_packets SET withdrawn=1, withdrawal_reason=? WHERE task=? AND packet_id=?",
                (b["reason"], entry.entity, b["packet_id"]),
            )
        elif et == "EFFECT_PREPARED":
            self.conn.execute(
                """INSERT OR IGNORE INTO auth_reservations
                (operation_key, task, epoch_id, incarnation, budget_pool, amount,
                 fingerprint, dependency_class, state, provider_id, settlement, prepared_seq)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PREPARED', '', '', ?)""",
                (
                    b["effect_key"],
                    entry.entity,
                    b["epoch_id"],
                    entry.incarnation,
                    b["budget_pool"],
                    int(b["amount"]),
                    b["fingerprint"],
                    b["dependency_class"],
                    entry.sequence,
                ),
            )
        elif et == "EFFECT_CLAIMED":
            self.conn.execute(
                "UPDATE auth_reservations SET state='CLAIMED' WHERE operation_key=? AND task=? AND state='PREPARED'",
                (b["effect_key"], entry.entity),
            )
        elif et == "EFFECT_SETTLED":
            self.conn.execute(
                "UPDATE auth_reservations SET state=?, provider_id=?, settlement=? "
                "WHERE operation_key=? AND task=? AND state NOT IN ('APPLIED', 'ABSENT')",
                (b["settlement"], b.get("provider_id", ""), b["settlement"], b["effect_key"], entry.entity),
            )
        elif et == "TRUST_KEY_ENROLLED":
            if self.conn.execute(
                "SELECT 1 FROM auth_trust_keys WHERE key_id=? OR public_key_hex=?",
                (b["key_id"], b["public_key_hex"]),
            ).fetchone():
                return  # key ids and key material are enrolled once; a role is never rebound
            self.conn.execute(
                """INSERT INTO auth_trust_keys
                (key_id, role, public_key_hex, enrolled_seq, revoked_seq, compromised_at_seq)
                VALUES (?, ?, ?, ?, NULL, NULL)""",
                (b["key_id"], b["role"], b["public_key_hex"], entry.sequence),
            )
            self._bump_trust_revision_locked()
        elif et == "TRUST_KEY_REVOKED":
            self.conn.execute(
                """UPDATE auth_trust_keys
                   SET revoked_seq=COALESCE(revoked_seq, ?),
                       compromised_at_seq=MIN(COALESCE(compromised_at_seq, ?), ?)
                   WHERE key_id=?""",
                (entry.sequence, int(b["compromised_at_seq"]), int(b["compromised_at_seq"]), b["key_id"]),
            )
            self._bump_trust_revision_locked()
        elif et == "READ_DISPATCHED":
            self.conn.execute(
                """INSERT OR IGNORE INTO auth_read_dispatches
                (dispatch_id, task, packet_id, recipient, dispatched_seq, completed)
                VALUES (?, ?, ?, ?, ?, 0)""",
                (b["dispatch_id"], entry.entity, b["packet_id"], b["recipient"], entry.sequence),
            )
        elif et == "READ_COMPLETED":
            self.conn.execute(
                "UPDATE auth_read_dispatches SET completed=1 WHERE dispatch_id=?",
                (b["dispatch_id"],),
            )
        elif et == "WITHDRAWAL_NOTICE":
            self.conn.execute(
                """INSERT OR IGNORE INTO auth_withdrawal_notices
                (notice_id, task, packet_id, recipient, reason, recorded_seq)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (b["notice_id"], entry.entity, b["packet_id"], b["recipient"], b["reason"], entry.sequence),
            )

    def _bump_trust_revision_locked(self) -> None:
        cur = self.trust_revision()
        self.conn.execute(
            "UPDATE auth_meta SET value=? WHERE key='trust_revision'", (str(cur + 1),)
        )

    def is_revoked(self, scope_type: str, target_id: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM auth_revocations WHERE scope_type=? AND target_id=?",
            (scope_type, target_id),
        ).fetchone()
        return row is not None

    def blocking_diagnostics(self, task: str, subject: str, *, include_requirements: bool = True) -> tuple[str, ...]:
        """Diagnostic ids that hold `subject`: untriaged, pending or confirmed contradictions, and (task-wide) pending requirements."""
        rows = self.conn.execute(
            """SELECT diagnostic_id FROM auth_diagnostics
               WHERE task=? AND ((subject=? AND disposition IN ('PENDING_TRIAGE', 'CONTRADICTION_PENDING', 'CONTRADICTION_CONFIRMED'))
                                 OR (?=1 AND disposition='NEW_REQUIREMENT_PENDING'))
               ORDER BY intake_rev""",
            (task, subject, 1 if include_requirements else 0),
        ).fetchall()
        return tuple(r[0] for r in rows)

    def packet_signers(self, task: str) -> tuple[str, ...]:
        return tuple(r[0] for r in self.conn.execute(
            "SELECT key_id FROM auth_packet_signers WHERE task=? ORDER BY key_id", (task,)))

    def pool_limit(self, budget_pool: str) -> int | None:
        row = self.conn.execute("SELECT limit_amount FROM auth_pool_limits WHERE budget_pool=?", (budget_pool,)).fetchone()
        return int(row[0]) if row else None

    def get_contract(self, task: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            """SELECT task, repository, principal, release, contract_version, plan_version,
                      scope_json, criteria_json, status
               FROM auth_contracts WHERE task=?""",
            (task,),
        ).fetchone()
        if row is None:
            return None
        return {
            "task": row[0],
            "repository": row[1],
            "principal": row[2],
            "release": row[3],
            "contract_version": row[4],
            "plan_version": row[5],
            "scope": parse_json(row[6]),
            "criteria": parse_json(row[7]),
            "status": row[8],
        }

    def get_epoch(self, epoch_id: str) -> dict[str, Any] | None:
        row = self.conn.execute(
            "SELECT epoch_id, task, incarnation, generation, deadline, status, release FROM auth_epochs WHERE epoch_id=?",
            (epoch_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "epoch_id": row[0],
            "task": row[1],
            "incarnation": row[2],
            "generation": row[3],
            "deadline": row[4],
            "status": row[5],
            "release": row[6],
        }

    def validate_fence(
        self,
        *,
        incarnation: int,
        epoch_id: str | None = None,
        generation: int | None = None,
        release: str | None = None,
        principal: str | None = None,
        task: str | None = None,
    ) -> None:
        """Validate live incarnation, epoch fence, and non-revocation at a resource boundary."""
        self.replay()
        live_incarnation = self.active_incarnation()
        if type(incarnation) is not int or incarnation != live_incarnation or live_incarnation <= 0:
            raise FenceViolationError(
                f"stale incarnation {incarnation} != live {live_incarnation}"
            )
        if release is not None and self.is_revoked("release", release):
            raise RevokedAuthorityError(f"release '{release}' is revoked")
        if principal is not None and self.is_revoked("principal", principal):
            raise RevokedAuthorityError(f"principal '{principal}' is revoked")
        if task is not None and self.is_revoked("task", task):
            raise RevokedAuthorityError(f"task '{task}' is revoked")
        if epoch_id is not None:
            epoch = self.get_epoch(epoch_id)
            if epoch is None:
                raise FenceViolationError(f"unknown epoch '{epoch_id}'")
            if epoch["status"] != "active":
                raise FenceViolationError(f"epoch '{epoch_id}' is {epoch['status']}")
            if epoch["incarnation"] != live_incarnation:
                raise FenceViolationError(f"epoch '{epoch_id}' belongs to fenced incarnation")
            if generation is not None and epoch["generation"] != generation:
                raise FenceViolationError(f"stale generation {generation} != {epoch['generation']}")
            if task is not None and epoch["task"] != task:
                raise FenceViolationError(
                    f"epoch '{epoch_id}' belongs to task '{epoch['task']}', not '{task}'"
                )
            if self.is_revoked("release", epoch["release"]):
                raise RevokedAuthorityError(f"epoch release '{epoch['release']}' is revoked")
            if self.is_revoked("task", epoch["task"]):
                raise RevokedAuthorityError(f"epoch task '{epoch['task']}' is revoked")
