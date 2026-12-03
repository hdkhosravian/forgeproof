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
        active_tasks_by_release: dict[str, list[str]],
        queued_tasks_by_release: dict[str, list[str]],
        issued_packets_by_release: dict[str, list[tuple[str, str]]],  # release -> [(task, packet_id)]
        operation_key: str,
    ) -> RevocationPropagationReport:
        """Revoke only ``release_id``, leaving unaffected releases/routes fully operational."""
        self.journal.append(
            "AUTHORITY_REVOKED",
            release_id,
            f"revoke-rel:{operation_key}",
            {"scope_type": "release", "target_id": release_id, "reason": reason},
        )
        self.projection.replay()

        fenced_active = tuple(active_tasks_by_release.get(release_id, ()))
        blocked_queued = tuple(queued_tasks_by_release.get(release_id, ()))
        withdrawn_pkts: list[str] = []
        total_notices = 0

        for task, packet_id in issued_packets_by_release.get(release_id, ()):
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
            fenced_active_tasks=fenced_active,
            blocked_queued_tasks=blocked_queued,
            withdrawn_packets=tuple(withdrawn_pkts),
            notices_recorded=total_notices,
        )
