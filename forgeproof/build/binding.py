"""Independent fixture reconstruction before any builder signature."""
import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path

from .fixture import BuildFailure, FixtureEnvironment
from .patch import AppliedPatch, capture_checked_tree
from .supervised import FixtureBuildObservation, FixtureBuildSession, capture_fixture_build
from forgeproof.storage.blobs import BlobStore


@dataclass(frozen=True)
class FixtureBuildBinding:
    observation: FixtureBuildObservation
    reconstruction: AppliedPatch


def reconstruct_fixture_build(session, store, *, repository, commit, patch, allowed_paths,
                              expected_environment, protected_paths=()):
    """Reapply independently supplied inputs and bind the actual sealed output."""
    if (not isinstance(session, FixtureBuildSession) or not isinstance(store, BlobStore) or
            type(patch) is not bytes or type(expected_environment) is not FixtureEnvironment):
        raise ValueError("invalid build binding inputs")
    if session.process.poll() is None:
        raise BuildFailure("builder writer is still running")
    try:
        allowed = sorted(allowed_paths)
        protected = sorted(protected_paths)
        recorded_patch = base64.b64decode(session.job["patch"], validate=True)
    except (TypeError, ValueError, KeyError) as exc:
        raise BuildFailure("invalid independently supplied build scope") from exc
    if (session.job["repository"] != str(Path(repository).resolve()) or session.job["commit"] != commit or
            recorded_patch != patch or session.job["allowed_paths"] != allowed or
            session.job["protected_paths"] != protected or session.environment != expected_environment):
        raise BuildFailure("delivered inputs do not match observed build")
    independent, contents = capture_checked_tree(repository, commit, patch, allowed_paths=allowed,
                                                  protected_paths=protected)
    observed = capture_fixture_build(session, store)
    if (independent.base_tree != observed.base_tree or independent.final_tree != observed.product_tree or
            independent.patch_digest != observed.patch_digest or observed.base != commit or
            set(contents) != {"next_integer.py"} or contents["next_integer.py"][0] != observed.artifact_mode or
            hashlib.sha256(contents["next_integer.py"][1]).hexdigest() != observed.source_sha256 or
            store.read(observed.sealed_blob) != contents["next_integer.py"][1] or
            observed.artifact_sha256 != observed.sealed_blob):
        raise BuildFailure("independent tree or subject does not match observed build")
    return FixtureBuildBinding(observed, independent)
