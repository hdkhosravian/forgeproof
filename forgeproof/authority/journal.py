"""Monotonic hash-chained authority journal with independent high-water witness (T041)."""
from __future__ import annotations

import fcntl
import hashlib
import os
import re
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator

from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.storage.blobs import BlobIntegrityError, BlobStore

_HEX64 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_GENESIS_DIGEST = "0" * 64


class AuthorityFrozenError(RuntimeError):
    """Raised when witness/journal continuity or payload integrity fails."""


class JournalConflictError(ValueError):
    """Raised when an operation_key is replayed with a mutated intent."""


class JournalIntegrityError(ValueError):
    """Raised when journal or witness bytes fail canonical or hash-chain checks."""


@dataclass(frozen=True)
class WitnessCheckpoint:
    domain_id: str
    sequence: int
    entry_digest: str
    incarnation: int


@dataclass(frozen=True)
class JournalEntry:
    sequence: int
    prev_digest: str
    domain_id: str
    incarnation: int
    event_type: str
    entity: str
    operation_key: str
    intent_fingerprint: str
    fence: str
    payload_digests: tuple[str, ...]
    body: dict[str, Any]
    timestamp_utc: str
    entry_digest: str


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _utc_now(clock: Callable[[], float]) -> str:
    value = clock()
    if type(value) not in (int, float) or value < 0:
        raise ValueError("invalid clock reading")
    return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _compute_entry_digest(unsigned_record: dict[str, Any]) -> str:
    return hashlib.sha256(
        b"forgeproof.journal.entry.v1\x00" + canonical_json(unsigned_record)
    ).hexdigest()


def _compute_intent_fingerprint(
    event_type: str,
    entity: str,
    payload_digests: tuple[str, ...],
    body: dict[str, Any],
) -> str:
    material = {
        "event_type": event_type,
        "entity": entity,
        "payload_digests": list(payload_digests),
        "body": body,
    }
    return hashlib.sha256(
        b"forgeproof.journal.intent.v1\x00" + canonical_json(material)
    ).hexdigest()


class HighWaterWitness:
    """Independent atomic checkpoint store in a separate restore domain."""

    def __init__(self, path: str | Path, domain_id: str = "default"):
        if type(domain_id) is not str or not domain_id:
            raise ValueError("invalid domain_id")
        self.path = Path(path)
        self.domain_id = domain_id
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _sync_dir(self.path.parent)

    def read(self) -> WitnessCheckpoint:
        if not self.path.exists():
            return WitnessCheckpoint(self.domain_id, 0, _GENESIS_DIGEST, 0)
        raw = self.path.read_bytes()
        data = parse_json(raw)
        if (
            type(data) is not dict
            or set(data) != {"domain_id", "sequence", "entry_digest", "incarnation"}
            or data["domain_id"] != self.domain_id
            or type(data["sequence"]) is not int
            or data["sequence"] < 0
            or type(data["incarnation"]) is not int
            or data["incarnation"] < 0
            or type(data["entry_digest"]) is not str
            or not _HEX64.fullmatch(data["entry_digest"])
        ):
            raise JournalIntegrityError("corrupt witness checkpoint")
        return WitnessCheckpoint(
            domain_id=data["domain_id"],
            sequence=data["sequence"],
            entry_digest=data["entry_digest"],
            incarnation=data["incarnation"],
        )

    def advance(self, checkpoint: WitnessCheckpoint) -> None:
        if checkpoint.domain_id != self.domain_id:
            raise ValueError("witness domain mismatch")
        current = self.read()
        if checkpoint.sequence < current.sequence:
            raise JournalIntegrityError("witness rollback refused")
        if checkpoint.incarnation < current.incarnation:
            raise JournalIntegrityError("witness incarnation rollback refused")
        if (
            checkpoint.sequence == current.sequence
            and checkpoint.entry_digest != current.entry_digest
        ):
            raise JournalIntegrityError("witness digest conflict at sequence")
        payload = canonical_json(
            {
                "domain_id": checkpoint.domain_id,
                "sequence": checkpoint.sequence,
                "entry_digest": checkpoint.entry_digest,
                "incarnation": checkpoint.incarnation,
            }
        )
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(payload)
                handle.flush()
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        _sync_dir(self.path.parent)


class AuthorityJournal:
    """Single-writer monotonic authority journal paired with an independent witness."""

    def __init__(
        self,
        journal_path: str | Path,
        witness_path: str | Path,
        blob_store: BlobStore,
        *,
        domain_id: str = "default",
        clock: Callable[[], float] | None = None,
        require_distinct_witness_domain: bool = False,
    ):
        if type(domain_id) is not str or not domain_id:
            raise ValueError("invalid domain_id")
        if not isinstance(blob_store, BlobStore):
            raise ValueError("blob_store required")
        self.journal_path = Path(journal_path)
        self.journal_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.witness = HighWaterWitness(witness_path, domain_id=domain_id)
        if require_distinct_witness_domain and not self.has_distinct_witness_domain:
            raise ValueError(
                "witness_path must reside in an independently recoverable directory distinct from journal_path"
            )
        self.blob_store = blob_store
        self.domain_id = domain_id
        self.clock = clock or (lambda: datetime.now(timezone.utc).timestamp())
        self._lock = threading.RLock()
        self._lock_path = self.journal_path.with_name(f".{self.journal_path.name}.lock")
        self._flock_fd: int | None = None
        self._flock_depth = 0
        self._frozen_reason: str | None = None

    @property
    def has_distinct_witness_domain(self) -> bool:
        """True when journal and witness reside in distinct directory/storage domains."""
        return self.journal_path.parent.resolve() != self.witness.path.parent.resolve()

    @contextmanager
    def sequenced(self) -> Iterator[None]:
        """Acquire both in-process and cross-process exclusive single-writer sequencer lock."""
        with self._lock:
            acquired_here = False
            if self._flock_depth == 0:
                self.journal_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                fd = os.open(self._lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                except BaseException:
                    os.close(fd)
                    raise
                self._flock_fd = fd
                acquired_here = True
            self._flock_depth += 1
            try:
                yield
            finally:
                self._flock_depth -= 1
                if acquired_here and self._flock_fd is not None:
                    fd = self._flock_fd
                    self._flock_fd = None
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    finally:
                        os.close(fd)

    @property
    def frozen(self) -> bool:
        return self._frozen_reason is not None

    @property
    def frozen_reason(self) -> str | None:
        return self._frozen_reason

    def _freeze(self, reason: str) -> None:
        self._frozen_reason = reason
        raise AuthorityFrozenError(f"authority domain '{self.domain_id}' frozen: {reason}")

    def _load_entries_locked(self, *, allow_unwitnessed_partial_tail: bool = False) -> tuple[list[JournalEntry], int]:
        """Parse and hash-chain-verify all journal lines; returns (entries, valid_byte_len)."""
        if not self.journal_path.exists():
            return [], 0
        raw = self.journal_path.read_bytes()
        if not raw:
            return [], 0
        lines = raw.splitlines(keepends=True)
        entries: list[JournalEntry] = []
        prev_digest = _GENESIS_DIGEST
        prev_incarnation = 0
        valid_bytes = 0
        for idx, line in enumerate(lines, start=1):
            is_last = idx == len(lines)
            if not line.endswith(b"\n"):
                if is_last and allow_unwitnessed_partial_tail:
                    break
                raise JournalIntegrityError(f"unterminated journal record at line {idx}")
            try:
                obj = parse_json(line[:-1])
            except ValueError as exc:
                if is_last and allow_unwitnessed_partial_tail:
                    break
                raise JournalIntegrityError(f"corrupt journal JSON at line {idx}") from exc
            if type(obj) is not dict:
                raise JournalIntegrityError("journal entry must be object")
            expected_keys = {
                "sequence",
                "prev_digest",
                "domain_id",
                "incarnation",
                "event_type",
                "entity",
                "operation_key",
                "intent_fingerprint",
                "fence",
                "payload_digests",
                "body",
                "timestamp_utc",
                "entry_digest",
            }
            if set(obj) != expected_keys:
                raise JournalIntegrityError(f"invalid journal entry schema at seq {idx}")
            if type(obj["incarnation"]) is int and obj["incarnation"] < prev_incarnation:
                raise JournalIntegrityError(f"incarnation regressed at seq {idx}")
            if (
                obj["sequence"] != idx
                or obj["prev_digest"] != prev_digest
                or obj["domain_id"] != self.domain_id
                or type(obj["incarnation"]) is not int
                or obj["incarnation"] < 0
                or type(obj["event_type"]) is not str
                or not obj["event_type"]
                or type(obj["entity"]) is not str
                or not obj["entity"]
                or type(obj["operation_key"]) is not str
                or not obj["operation_key"]
                or type(obj["intent_fingerprint"]) is not str
                or not _HEX64.fullmatch(obj["intent_fingerprint"])
                or type(obj["fence"]) is not str
                or type(obj["payload_digests"]) is not list
                or any(type(d) is not str or not _HEX64.fullmatch(d) for d in obj["payload_digests"])
                or type(obj["body"]) is not dict
                or type(obj["timestamp_utc"]) is not str
                or type(obj["entry_digest"]) is not str
                or not _HEX64.fullmatch(obj["entry_digest"])
            ):
                raise JournalIntegrityError(f"invalid journal entry fields at seq {idx}")
            unsigned = {k: v for k, v in obj.items() if k != "entry_digest"}
            expected_digest = _compute_entry_digest(unsigned)
            if obj["entry_digest"] != expected_digest:
                raise JournalIntegrityError(f"entry digest mismatch at seq {idx}")
            entry = JournalEntry(
                sequence=obj["sequence"],
                prev_digest=obj["prev_digest"],
                domain_id=obj["domain_id"],
                incarnation=obj["incarnation"],
                event_type=obj["event_type"],
                entity=obj["entity"],
                operation_key=obj["operation_key"],
                intent_fingerprint=obj["intent_fingerprint"],
                fence=obj["fence"],
                payload_digests=tuple(obj["payload_digests"]),
                body=obj["body"],
                timestamp_utc=obj["timestamp_utc"],
                entry_digest=obj["entry_digest"],
            )
            entries.append(entry)
            prev_digest = entry.entry_digest
            prev_incarnation = entry.incarnation
            valid_bytes += len(line)
        return entries, valid_bytes

    def verify_continuity(
        self,
        *,
        verify_payloads: bool = False,
        reconcile_torn_tail: bool = False,
    ) -> WitnessCheckpoint:
        """Verify journal hash-chain continuity against the independent witness."""
        with self.sequenced():
            if self._frozen_reason is not None:
                raise AuthorityFrozenError(
                    f"authority domain '{self.domain_id}' frozen: {self._frozen_reason}"
                )
            try:
                checkpoint = self.witness.read()
            except (JournalIntegrityError, ValueError, OSError) as exc:
                self._freeze(f"witness unreadable: {exc}")
            try:
                entries, valid_bytes = self._load_entries_locked(
                    allow_unwitnessed_partial_tail=reconcile_torn_tail
                )
            except (JournalIntegrityError, ValueError, OSError) as exc:
                self._freeze(f"journal integrity failure: {exc}")

            head_seq = len(entries)
            if checkpoint.sequence > head_seq:
                self._freeze(
                    f"missing acknowledged journal tail (witness={checkpoint.sequence}, journal={head_seq})"
                )
            if checkpoint.sequence == 0:
                if checkpoint.entry_digest != _GENESIS_DIGEST:
                    self._freeze("witness genesis digest mismatch")
            else:
                anchored = entries[checkpoint.sequence - 1]
                if anchored.entry_digest != checkpoint.entry_digest:
                    self._freeze(
                        f"witness digest mismatch at seq {checkpoint.sequence}"
                    )

            if head_seq > checkpoint.sequence:
                gap = head_seq - checkpoint.sequence
                if not reconcile_torn_tail or gap > 1:
                    self._freeze(
                        f"unacknowledged journal tail ahead of witness by {gap} entries"
                    )
                # Reconcile a single unwitnessed tail: quarantine its bytes, then truncate back to the witness.
                raw = self.journal_path.read_bytes()
                keep = sum(len(l) for l in raw.splitlines(keepends=True)[: checkpoint.sequence])
                self._truncate_with_quarantine_locked(keep, f"seq{checkpoint.sequence + 1}")
                entries = entries[: checkpoint.sequence]
            elif reconcile_torn_tail and self.journal_path.exists():
                if self.journal_path.stat().st_size > valid_bytes:
                    self._truncate_with_quarantine_locked(valid_bytes, "partial")

            if verify_payloads:
                for entry in entries:
                    for digest in entry.payload_digests:
                        try:
                            self.blob_store.read(digest)
                        except (FileNotFoundError, BlobIntegrityError, ValueError, OSError) as exc:
                            self._freeze(
                                f"missing or corrupt payload blob {digest} at seq {entry.sequence}: {exc}"
                            )
            return checkpoint

    def _truncate_with_quarantine_locked(self, keep_bytes: int, label: str) -> None:
        """Durably save the unwitnessed tail beside the journal, then truncate to the last witnessed byte."""
        raw = self.journal_path.read_bytes()
        tail = raw[keep_bytes:]
        if tail:
            digest = hashlib.sha256(tail).hexdigest()[:16]
            qpath = self.journal_path.with_name(f"{self.journal_path.name}.quarantine.{label}.{digest}")
            fd = os.open(qpath, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, tail)
                os.fsync(fd)
            finally:
                os.close(fd)
            _sync_dir(self.journal_path.parent)
        with open(self.journal_path, "r+b") as handle:
            handle.truncate(keep_bytes)
            handle.flush()
            os.fsync(handle.fileno())

    def find_by_operation_key(self, operation_key: str) -> JournalEntry | None:
        """Return the witnessed entry recorded under operation_key, if any."""
        with self.sequenced():
            self.verify_continuity()
            entries, _ = self._load_entries_locked()
            return next((e for e in entries if e.operation_key == operation_key), None)

    def current_incarnation(self) -> int:
        with self.sequenced():
            checkpoint = self.verify_continuity()
            return checkpoint.incarnation

    def read_entries(self, after_sequence: int = 0, *, verify_payloads: bool = False) -> list[JournalEntry]:
        if type(after_sequence) is not int or after_sequence < 0:
            raise ValueError("invalid after_sequence")
        with self.sequenced():
            self.verify_continuity(verify_payloads=verify_payloads)
            entries, _ = self._load_entries_locked()
            return [entry for entry in entries if entry.sequence > after_sequence]

    def append(
        self,
        event_type: str,
        entity: str,
        operation_key: str,
        body: dict[str, Any],
        *,
        fence: str = "",
        payload_digests: tuple[str, ...] | list[str] = (),
        incarnation: int | None = None,
        before_witness_hook: Callable[[JournalEntry], None] | None = None,
    ) -> JournalEntry:
        """Append a monotonic entry after blob verification and witness acknowledgement."""
        if (
            type(event_type) is not str
            or not event_type
            or type(entity) is not str
            or not entity
            or type(operation_key) is not str
            or not operation_key
            or type(body) is not dict
            or type(fence) is not str
        ):
            raise ValueError("invalid journal append arguments")
        snapshot_body = parse_json(canonical_json(body))
        digests = tuple(payload_digests)
        if any(type(d) is not str or not _HEX64.fullmatch(d) for d in digests):
            raise ValueError("invalid payload digest")

        with self.sequenced():
            checkpoint = self.verify_continuity()
            entries, _ = self._load_entries_locked()
            fingerprint = _compute_intent_fingerprint(event_type, entity, digests, snapshot_body)
            for existing in entries:
                if existing.operation_key == operation_key:
                    if (
                        existing.event_type != event_type
                        or existing.entity != entity
                        or existing.intent_fingerprint != fingerprint
                    ):
                        raise JournalConflictError(
                            f"operation_key '{operation_key}' reused with different intent"
                        )
                    return existing

            # All referenced blobs must be durably sealed and verified prior to append.
            for digest in digests:
                try:
                    self.blob_store.read(digest)
                except (FileNotFoundError, BlobIntegrityError, ValueError, OSError) as exc:
                    raise ValueError(f"payload blob unavailable or corrupt: {digest}") from exc

            target_incarnation = checkpoint.incarnation if incarnation is None else incarnation
            if type(target_incarnation) is not int or target_incarnation < checkpoint.incarnation:
                raise ValueError("stale or invalid incarnation")

            next_seq = len(entries) + 1
            prev_digest = entries[-1].entry_digest if entries else _GENESIS_DIGEST
            ts = _utc_now(self.clock)
            unsigned = {
                "sequence": next_seq,
                "prev_digest": prev_digest,
                "domain_id": self.domain_id,
                "incarnation": target_incarnation,
                "event_type": event_type,
                "entity": entity,
                "operation_key": operation_key,
                "intent_fingerprint": fingerprint,
                "fence": fence,
                "payload_digests": list(digests),
                "body": snapshot_body,
                "timestamp_utc": ts,
            }
            entry_digest = _compute_entry_digest(unsigned)
            full_record = {**unsigned, "entry_digest": entry_digest}
            encoded_line = canonical_json(full_record) + b"\n"

            fd = os.open(
                self.journal_path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
                0o600,
            )
            try:
                view = memoryview(encoded_line)
                total = 0
                while total < len(view):
                    written = os.write(fd, view[total:])
                    if written <= 0:
                        raise OSError("short write to authority journal")
                    total += written
                os.fsync(fd)
            finally:
                os.close(fd)
            _sync_dir(self.journal_path.parent)

            entry = JournalEntry(
                sequence=next_seq,
                prev_digest=prev_digest,
                domain_id=self.domain_id,
                incarnation=target_incarnation,
                event_type=event_type,
                entity=entity,
                operation_key=operation_key,
                intent_fingerprint=fingerprint,
                fence=fence,
                payload_digests=digests,
                body=snapshot_body,
                timestamp_utc=ts,
                entry_digest=entry_digest,
            )
            if before_witness_hook is not None:
                before_witness_hook(entry)

            self.witness.advance(
                WitnessCheckpoint(
                    domain_id=self.domain_id,
                    sequence=next_seq,
                    entry_digest=entry_digest,
                    incarnation=target_incarnation,
                )
            )
            return entry

    def mint_incarnation(self, operation_key: str, *, reason: str = "recovery") -> JournalEntry:
        """Mint a strictly higher authoritative incarnation to fence pre-restore executors."""
        if type(reason) is not str or not reason:
            raise ValueError("invalid incarnation reason")
        with self.sequenced():
            checkpoint = self.verify_continuity(reconcile_torn_tail=True)
            entries, _ = self._load_entries_locked()
            for existing in entries:
                if existing.operation_key == operation_key:
                    if existing.event_type != "INCARNATION_MINTED" or existing.body.get("reason") != reason:
                        raise JournalConflictError("incarnation operation_key conflict")
                    return existing
            new_incarnation = checkpoint.incarnation + 1
            return self.append(
                "INCARNATION_MINTED",
                self.domain_id,
                operation_key,
                {"incarnation": new_incarnation, "reason": reason},
                fence=f"inc:{new_incarnation}",
                incarnation=new_incarnation,
            )
