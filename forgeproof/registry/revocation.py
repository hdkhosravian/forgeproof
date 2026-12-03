"""Scoped release revocation propagating across runtime workers, queues, and mailbox (T092: AT-R08, AT-H5)."""
from __future__ import annotations

from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.delivery.recipients import RecipientTracker


@dataclass(frozen=True)
class RevocationPropagationReport:
    revoked_release_id: str
    fenced_active_tasks: tuple[str, ...]
    blocked_queued_tasks: tuple[str, ...]
    withdrawn_packets: tuple[str, ...]
    notices_recorded: int


class ScopedRevocationCoordinator:
    """Propagates scoped release revocation to authority journal, active/queued runtime, and issued packets."""

    def __init__(
        self,
        journal: AuthorityJournal,
        projection: AuthorityProjection,
        mailbox: JournaledMailbox,
        recipient_tracker: RecipientTracker,
    ):
        self.journal = journal
        self.projection = projection
        self.mailbox = mailbox
        self.recipient_tracker = recipient_tracker

    def revoke_release_scope(
        self,
        *,
        release_id: str,
        reason: str,
        active_tasks_by_release: dict[str, list[str]] | None = None,
        queued_tasks_by_release: dict[str, list[str]] | None = None,
        issued_packets_by_release: dict[str, list[tuple[str, str]]] | None = None,  # release -> [(task, packet_id)]
        operation_key: str,
    ) -> RevocationPropagationReport:
        """Revoke only ``release_id``, deriving affected tasks and issued packets authoritatively from the journal."""
        with self.journal.sequenced():
            self.journal.append(
                "AUTHORITY_REVOKED",
                release_id,
                f"revoke-rel:{operation_key}",
                {"scope_type": "release", "target_id": release_id, "reason": reason},
            )
            self.projection.replay()

            # Derive authoritative tasks bound to the revoked release.
            epoch_tasks = [
                row[0]
                for row in self.projection.conn.execute(
                    "SELECT DISTINCT task FROM auth_epochs WHERE release=? ORDER BY task",
                    (release_id,),
                ).fetchall()
            ]
            contract_tasks = [
                row[0]
                for row in self.projection.conn.execute(
                    "SELECT DISTINCT task FROM auth_contracts WHERE release=? ORDER BY task",
                    (release_id,),
                ).fetchall()
            ]
            fenced_active_list: list[str] = []
            for t in (
                *(active_tasks_by_release.get(release_id, ()) if active_tasks_by_release else ()),
                *epoch_tasks,
                *contract_tasks,
            ):
                if t not in fenced_active_list:
                    fenced_active_list.append(t)

            blocked_queued = tuple(
                queued_tasks_by_release.get(release_id, ()) if queued_tasks_by_release else ()
            )

            # Derive authoritative issued packets for the revoked release (never omitting packets missing from caller hints).
            auth_packets = [
                (row[0], row[1])
                for row in self.projection.conn.execute(
                    """SELECT p.task, p.packet_id
                       FROM auth_mailbox_packets p
                       JOIN auth_contracts c ON c.task = p.task
                       WHERE c.release = ?
                       ORDER BY p.published_seq""",
                    (release_id,),
                ).fetchall()
            ]
            packet_pairs: list[tuple[str, str]] = []
            seen_pairs: set[tuple[str, str]] = set()
            for pair in (
                *auth_packets,
                *(issued_packets_by_release.get(release_id, ()) if issued_packets_by_release else ()),
            ):
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    packet_pairs.append(pair)

            withdrawn_pkts: list[str] = []
            total_notices = 0
            for task, packet_id in packet_pairs:
                notices = self.recipient_tracker.revoke_and_notify(
                    task=task,
                    packet_id=packet_id,
                    reason=f"release {release_id} revoked: {reason}",
                    operation_key=f"{operation_key}:{packet_id}",
                )
                withdrawn_pkts.append(packet_id)
                total_notices += len(notices)

            return RevocationPropagationReport(
                revoked_release_id=release_id,
                fenced_active_tasks=tuple(fenced_active_list),
                blocked_queued_tasks=blocked_queued,
                withdrawn_packets=tuple(withdrawn_pkts),
                notices_recorded=total_notices,
            )
