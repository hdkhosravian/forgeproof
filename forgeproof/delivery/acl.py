"""Scoped object ACL enforcement across direct, nested, cached, indexed, and range reads (T056: AT-F03)."""
from __future__ import annotations

from dataclasses import dataclass

from forgeproof.authority.projection import AuthorityProjection
from forgeproof.storage.blobs import BlobStore


class SourceAccessDeniedError(PermissionError):
    """Caller lacks live transitive source ACL for the requested object or nested attachment."""


@dataclass(frozen=True)
class ScopedObjectMetadata:
    digest: str
    classification: str
    required_views: frozenset[str]
    nested_digests: tuple[str, ...] = ()


class ScopedObjectStore:
    """Enforces current view and transitive ACLs on every object read, export, and byte-range access."""

    def __init__(self, blob_store: BlobStore, projection: AuthorityProjection):
        self.blob_store = blob_store
        self.projection = projection
        self._objects: dict[str, ScopedObjectMetadata] = {}
        self._principal_views: dict[str, set[str]] = {}  # principal -> current live view IDs
        self._principal_classification: dict[str, str] = {}

    _CLASS_RANK = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}

    def set_principal_access(self, principal: str, *, classification: str, views: set[str] | frozenset[str]) -> None:
        if classification not in self._CLASS_RANK:
            raise ValueError(f"unknown classification '{classification}'")
        if isinstance(views, (str, bytes)):
            raise ValueError("views must be a collection of view ids, not a string")
        self._principal_classification[principal] = classification
        self._principal_views[principal] = set(views)

    def revoke_view(self, principal: str, view_id: str) -> None:
        self._principal_views.setdefault(principal, set()).discard(view_id)

    def register_object(
        self,
        data: bytes,
        *,
        classification: str,
        required_views: set[str] | frozenset[str],
        nested_digests: tuple[str, ...] = (),
    ) -> str:
        if classification not in self._CLASS_RANK:
            raise ValueError(f"unknown classification '{classification}'")
        if isinstance(required_views, (str, bytes)) or not required_views:
            raise ValueError("object must declare non-empty required_views as a collection of view ids")
        digest = self.blob_store.seal(self.blob_store.stage(data))
        for child in nested_digests:
            if child not in self._objects:
                raise ValueError(f"unknown nested object digest {child}")
        new_meta = ScopedObjectMetadata(
            digest=digest,
            classification=classification,
            required_views=frozenset(required_views),
            nested_digests=tuple(nested_digests),
        )
        existing = self._objects.get(digest)
        if existing is not None and existing != new_meta:
            raise ValueError(
                f"conflicting ACL re-registration for digest '{digest}' is forbidden"
            )
        self._objects[digest] = new_meta
        return digest

    def _transitive_views_and_rank(self, digest: str, seen: set[str] | None = None) -> tuple[frozenset[str], int]:
        seen = seen or set()
        if digest in seen:
            return frozenset(), 0
        seen.add(digest)
        meta = self._objects.get(digest)
        if meta is None:
            raise SourceAccessDeniedError("unknown object scope")
        if meta.classification not in self._CLASS_RANK:
            raise SourceAccessDeniedError(f"unknown classification '{meta.classification}'")
        views = set(meta.required_views)
        max_rank = self._CLASS_RANK[meta.classification]
        for child in meta.nested_digests:
            c_views, c_rank = self._transitive_views_and_rank(child, seen)
            views.update(c_views)
            if c_rank > max_rank:
                max_rank = c_rank
        return frozenset(views), max_rank

    def authorize_read(self, principal: str, digest: str) -> ScopedObjectMetadata:
        self.projection.replay()
        if self.projection.is_revoked("principal", principal):
            raise SourceAccessDeniedError(f"principal '{principal}' is revoked")
        meta = self._objects.get(digest)
        if meta is None:
            raise SourceAccessDeniedError("object unavailable")
        # A digest confers identity ONLY, never authorization. Denials below are uniform so a caller who
        # merely knows a digest cannot distinguish "unknown" from "not in your view" or learn view ids.
        principal_cls = self._principal_classification.get(principal)
        if principal_cls not in self._CLASS_RANK:
            raise SourceAccessDeniedError("object unavailable")
        live_views = self._principal_views.get(principal, set())
        required, required_rank = self._transitive_views_and_rank(digest)
        if self._CLASS_RANK[principal_cls] < required_rank:
            raise SourceAccessDeniedError("object unavailable")
        if not required.issubset(live_views):
            raise SourceAccessDeniedError("object unavailable")
        return meta

    def acl_check_for(self, object_digests: tuple[str, ...] | list[str]):
        """Build a `FencedMailboxReader.acl_check(recipient, task)` that re-evaluates live transitive ACLs."""
        digests = tuple(object_digests)
        if not digests:
            raise ValueError("acl_check_for requires at least one object digest")

        def _check(recipient: str, _task: str) -> bool:
            try:
                for digest in digests:
                    self.authorize_read(recipient, digest)
            except SourceAccessDeniedError:
                return False
            return True

        return _check

    def read_object(self, principal: str, digest: str, *, byte_range: tuple[int, int] | None = None) -> bytes:
        """Read full bytes or a byte range only after verifying current transitive source ACLs."""
        self.authorize_read(principal, digest)
        raw = self.blob_store.read(digest)
        if byte_range is not None:
            start, end = byte_range
            if type(start) is not int or type(end) is not int or start < 0 or end < start or end > len(raw):
                raise ValueError("invalid byte range")
            return raw[start:end]
        return raw

    def read_with_nested(self, principal: str, digest: str) -> dict[str, bytes]:
        """Authorize and return the object and all transitive nested attachments."""
        meta = self.authorize_read(principal, digest)
        result = {digest: self.blob_store.read(digest)}
        for child in meta.nested_digests:
            result.update(self.read_with_nested(principal, child))
        return result
