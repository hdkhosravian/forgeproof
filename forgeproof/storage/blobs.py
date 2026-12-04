"""Local content-addressed staging and sealed, verified reads."""
import hashlib
import os
import re
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path

_HEX = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_TOKEN = re.compile(r"[0-9a-f]{32}\Z", re.ASCII)


class BlobIntegrityError(ValueError):
    """Blob bytes, length or filesystem type do not match their identity."""


@dataclass(frozen=True)
class StagedBlob:
    token: str
    digest: str
    length: int


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_regular(path):
    # O_NONBLOCK keeps a planted FIFO from hanging the open; it is a no-op for regular files.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BlobIntegrityError("blob is not a regular file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read()
    finally:
        os.close(fd)


class BlobStore:
    """A fixture store on one trusted local filesystem, with no automatic GC."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, exist_ok=True)
        if self.root.is_symlink() or not self.root.is_dir():
            raise ValueError("unsafe blob root")
        self.staging = self.root / "staging"
        self.blobs = self.root / "blobs"
        for path in (self.staging, self.blobs):
            path.mkdir(mode=0o700, exist_ok=True)
            if path.is_symlink() or not path.is_dir():
                raise ValueError("unsafe blob directory")
        _sync_dir(self.root)
        _sync_dir(self.root.parent)

    def stage(self, data):
        if type(data) is not bytes:
            raise ValueError("blob data must be bytes")
        token = uuid.uuid4().hex
        path = self.staging / token
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
            os.fchmod(fd, 0o400)
            os.fsync(fd)
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        finally:
            os.close(fd)
        _sync_dir(self.staging)
        return StagedBlob(token, hashlib.sha256(data).hexdigest(), len(data))

    def seal(self, staged):
        if (not isinstance(staged, StagedBlob) or type(staged.token) is not str or
                not _TOKEN.fullmatch(staged.token) or type(staged.digest) is not str or
                not _HEX.fullmatch(staged.digest) or type(staged.length) is not int or staged.length < 0):
            raise ValueError("invalid staged blob")
        source = self.staging / staged.token
        try:
            data = _read_regular(source)
        except FileNotFoundError:
            verified = self.read(staged.digest)
            if len(verified) != staged.length:
                raise BlobIntegrityError("sealed blob length mismatch")
            _sync_dir(self.blobs)
            return staged.digest
        if len(data) != staged.length or hashlib.sha256(data).hexdigest() != staged.digest:
            raise BlobIntegrityError("staged blob changed")
        target = self.blobs / staged.digest
        try:
            os.link(source, target, follow_symlinks=False)
        except FileExistsError:
            pass
        verified = self.read(staged.digest)
        if len(verified) != staged.length:
            raise BlobIntegrityError("sealed blob length mismatch")
        _sync_dir(self.blobs)
        source.unlink(missing_ok=True)
        _sync_dir(self.staging)
        return staged.digest

    def read(self, digest):
        if type(digest) is not str or not _HEX.fullmatch(digest):
            raise ValueError("invalid blob digest")
        data = _read_regular(self.blobs / digest)
        if hashlib.sha256(data).hexdigest() != digest:
            raise BlobIntegrityError("sealed blob digest mismatch")
        return data
