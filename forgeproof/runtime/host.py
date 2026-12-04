"""Linux worker host qualification, image digest pinning, and disposable guest teardown (T051).

Honesty note: this module models a qualified worker host. A guest is a per-lease scratch directory plus
(optionally) an OS subprocess; NO KVM/QEMU guest is launched, so `teardown_guest` proves scratch wipe and
lease-bound cleanup only, not VM teardown. `profile` fields are declared by the operator and are not
observed from the machine. Real VM isolation requires a separately qualified KVM/QEMU supervisor.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from forgeproof.authority.leases import LeaseExpiredError, LeaseManager

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)


class HostQualificationError(PermissionError):
    """Worker host, image digest, or service identity is unqualified."""


@dataclass(frozen=True)
class HostProfile:
    host_id: str
    os_name: str
    arch: str
    service_identity: str
    image_digest: str
    isolation_backend: str  # e.g. "kvm-qemu" or "synthetic-isolated-fixture"
    boot_path: str


@dataclass(frozen=True)
class GuestInstance:
    guest_id: str
    host_id: str
    image_digest: str
    service_identity: str
    lease_id: str
    scratch_root: Path
    active: bool


class QualifiedWorkerHost:
    """Manages qualified guest lifecycle with strict expiry-driven teardown and fresh state."""

    def __init__(
        self,
        profile: HostProfile,
        *,
        approved_image_digests: frozenset[str],
        expected_service_identity: str,
        lease_manager: LeaseManager,
        work_root: str | Path,
    ):
        if (
            profile.os_name != "linux"
            or not _HEX64.fullmatch(profile.image_digest)
            or profile.image_digest not in approved_image_digests
            or profile.service_identity != expected_service_identity
            or type(profile.isolation_backend) is not str
            or not profile.isolation_backend
            or not profile.boot_path
        ):
            raise HostQualificationError("worker host profile failed qualification")
        self.profile = profile
        self.lease_manager = lease_manager
        self.work_root = Path(work_root)
        self.work_root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._guests: dict[str, GuestInstance] = {}
        self.teardown_log: list[str] = []
        self.teardown_failures: list[str] = []

    @property
    def provides_vm_isolation(self) -> bool:
        """Always False: no hypervisor launcher exists in this repo; guests are scratch-dir/process fixtures."""
        return False

    def launch_guest(self, *, lease_id: str, incarnation: int, connected: bool = True) -> GuestInstance:
        """Launch a fresh disposable guest bound to a valid live lease."""
        self.lease_manager.validate_lease(lease_id, incarnation=incarnation, connected=connected)
        guest_id = f"guest-{uuid.uuid4().hex[:12]}"
        scratch = Path(tempfile.mkdtemp(prefix=f"{guest_id}-", dir=self.work_root))
        guest = GuestInstance(
            guest_id=guest_id,
            host_id=self.profile.host_id,
            image_digest=self.profile.image_digest,
            service_identity=self.profile.service_identity,
            lease_id=lease_id,
            scratch_root=scratch,
            active=True,
        )
        self._guests[guest_id] = guest
        return guest

    def run_in_guest(
        self,
        guest_id: str,
        *,
        incarnation: int,
        action: Callable[[Path], object],
        connected: bool = True,
    ) -> object:
        """Execute a benign action inside a live guest, enforcing teardown on lease expiry."""
        guest = self._guests.get(guest_id)
        if guest is None or not guest.active:
            raise HostQualificationError("guest is not active")
        try:
            self.lease_manager.validate_lease(guest.lease_id, incarnation=incarnation, connected=connected)
        except Exception as exc:
            # Expired, fenced, revoked or stale-incarnation leases all end the guest.
            self.teardown_guest(guest_id, reason="lease_expired" if isinstance(exc, LeaseExpiredError) else "lease_invalid")
            raise
        return action(guest.scratch_root)

    def enforce_expiry(self, guest_id: str, *, incarnation: int, connected: bool = True) -> bool:
        """Check lease validity; tears down guest and wipes scratch if expired. Returns True if torn down."""
        guest = self._guests.get(guest_id)
        if guest is None or not guest.active:
            return True
        try:
            self.lease_manager.validate_lease(guest.lease_id, incarnation=incarnation, connected=connected)
            return False
        except Exception:
            self.teardown_guest(guest_id, reason="expiry_watchdog")
            return True

    def teardown_guest(self, guest_id: str, *, reason: str = "completed") -> bool:
        """Wipe guest scratch once. Returns True only if the scratch tree is observed gone."""
        guest = self._guests.get(guest_id)
        if guest is None:
            return True
        if not guest.active:
            return not guest.scratch_root.exists()
        if guest.scratch_root.exists():
            shutil.rmtree(guest.scratch_root, ignore_errors=True)
        wiped = not guest.scratch_root.exists()
        self._guests[guest_id] = GuestInstance(
            guest_id=guest.guest_id,
            host_id=guest.host_id,
            image_digest=guest.image_digest,
            service_identity=guest.service_identity,
            lease_id=guest.lease_id,
            scratch_root=guest.scratch_root,
            active=False,
        )
        self.teardown_log.append(f"{guest_id}:{reason}")
        if not wiped:
            self.teardown_failures.append(guest_id)
        return wiped

    def guest_torn_down(self, guest_id: str) -> bool:
        """Observed (not assumed) teardown: guest inactive and its scratch tree gone."""
        guest = self._guests.get(guest_id)
        return guest is not None and not guest.active and not guest.scratch_root.exists()

    def active_guest_count(self) -> int:
        return sum(1 for g in self._guests.values() if g.active)

    @staticmethod
    def image_digest_for_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()
