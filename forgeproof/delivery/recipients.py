"""Recipient dispatch tracking before byte release and withdrawal enumeration (T058)."""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection


@dataclass(frozen=True)
class WithdrawalNotice:
    notice_id: str
    task: str
    packet_id: str
    recipient: str
    reason: str
    recorded_seq: int


class RecipientTracker:
    """Enumerates all possible recipients (including interrupted transfers) and records one notice per recipient."""

    def __init__(self, journal: AuthorityJournal, projection: AuthorityProjection, mailbox: JournaledMailbox):
        self.journal = journal
        self.projection = projection
        self.mailbox = mailbox

    def possible_recipients(self, *, task: str, packet_id: str) -> tuple[str, ...]:
        """Return every distinct recipient with a persisted READ_DISPATCHED (completed or interrupted)."""
        self.projection.replay()
        rows = self.projection.conn.execute(
            """SELECT DISTINCT recipient FROM auth_read_dispatches
               WHERE task=? AND packet_id=? ORDER BY recipient""",
            (task, packet_id),
        ).fetchall()
        return tuple(row[0] for row in rows)

    def revoke_and_notify(
        self,
        *,
        task: str,
        packet_id: str,
        reason: str,
        operation_key: str,
    ) -> list[WithdrawalNotice]:
        """Withdraw packet first (blocking new grants), then persist one notice record per possible recipient."""
        self.mailbox.withdraw(
            task=task,
            packet_id=packet_id,
            reason=reason,
            operation_key=f"withdraw:{operation_key}",
        )
        with self.journal.sequenced():  # check-then-append must be atomic to keep one notice per recipient
            return self._record_notices(task, packet_id, reason)

    def _record_notices(self, task: str, packet_id: str, reason: str) -> list[WithdrawalNotice]:
        recipients = self.possible_recipients(task=task, packet_id=packet_id)
        notices: list[WithdrawalNotice] = []
        for recipient in recipients:
            existing = self.projection.conn.execute(
                """SELECT notice_id, recorded_seq FROM auth_withdrawal_notices
                   WHERE packet_id=? AND recipient=?""",
                (packet_id, recipient),
            ).fetchone()
            if existing is not None:
                notices.append(
                    WithdrawalNotice(existing[0], task, packet_id, recipient, reason, int(existing[1]))
                )
                continue
            notice_id = f"notice-{uuid.uuid4().hex[:12]}"
            entry = self.journal.append(
                "WITHDRAWAL_NOTICE",
                task,
                f"notice:{packet_id}:{recipient}",
                {
                    "notice_id": notice_id,
                    "packet_id": packet_id,
                    "recipient": recipient,
                    "reason": reason,
                },
            )
            self.projection.replay()
            notices.append(
                WithdrawalNotice(notice_id, task, packet_id, recipient, reason, entry.sequence)
            )
        return notices
