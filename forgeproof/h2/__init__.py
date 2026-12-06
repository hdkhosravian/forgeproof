"""Harness² integration (ADR 0017): the pinned upstream code runs unchanged; this package only supplies the model
channel, the benchmark adapter and the bridge to Forgeproof's signed pipeline."""
from __future__ import annotations

import os
import sys
from pathlib import Path

REVISION = "6868817518876de8fd170c6a8354daca273b6191"
_DEFAULT = Path(__file__).resolve().parents[2] / ".local" / "harness2" / "src" / f"harness2-{REVISION}"


class UpstreamMissing(RuntimeError):
    pass


def upstream_root() -> Path:
    """The directory holding the pinned upstream `harness2` package. FORGEPROOF_HARNESS2 overrides the default
    `.local/harness2/src/harness2-<revision>` (see docs/reproductions/harness2.md for the archive and its hash)."""
    root = Path(os.environ.get("FORGEPROOF_HARNESS2") or _DEFAULT)
    if not (root / "harness2" / "core" / "schedule.py").is_file():
        raise UpstreamMissing(f"pinned Harness² source not found at {root}; extract the archive described in "
                              "docs/reproductions/harness2.md there or set FORGEPROOF_HARNESS2")
    return root


def load_upstream() -> Path:
    """Put the pinned upstream on sys.path once and refuse a different `harness2` that is already imported."""
    root = upstream_root()
    loaded = sys.modules.get("harness2")
    if loaded is not None:
        where = Path(getattr(loaded, "__file__", "") or "").resolve()
        if root.resolve() not in where.parents:
            raise UpstreamMissing(f"a different harness2 is already imported from {where}")
        return root
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import harness2  # noqa: F401  (import check)
    return root
