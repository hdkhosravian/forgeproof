"""Approved Harness² releases (ADR 0017). A harness adopted by the lab or a live run is only pending; it reaches
Forgeproof runs after an owner-signed approval. New or changed scripts and plugins need an explicit code approval.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from pathlib import Path

from ..local.common import LocalError, canonical_json, sign, verify
from ..local.workspace import Workspace
from . import load_upstream

load_upstream()

from harness2.core import tree as _tree  # noqa: E402
from harness2.substrate.opencode import OPENCODE_SURFACE  # noqa: E402

PURPOSE = "h2_release"


def _is_code(rel: str) -> bool:
    """Anything that is not Markdown can run (scripts, plugins, skill helper files), so it needs code approval."""
    return not rel.endswith(".md")


def _digest(files: dict[str, str]) -> dict[str, str]:
    return {rel: hashlib.sha256(text.encode()).hexdigest() for rel, text in sorted(files.items())}


def _read(source: Path) -> dict[str, str]:
    rejected: list[str] = []
    files = _tree.read_tree(OPENCODE_SURFACE, source, rejected=rejected)
    if rejected:
        raise LocalError(f"files outside the harness surface: {', '.join(rejected[:5])}", "H2_RELEASE")
    if not files.get("systemprompt.md", "").strip():
        raise LocalError(f"{source} is not a harness tree (no systemprompt.md)", "H2_RELEASE")
    try:
        _tree.validate(OPENCODE_SURFACE, files)
    except ValueError as exc:
        raise LocalError(f"harness invalid: {exc}", "H2_RELEASE") from exc
    return files


def _dir(ws: Workspace) -> Path:
    return ws.root / "h2" / "release"


def current(ws: Workspace) -> Path | None:
    """The approved release tree, after checking the owner signature and every file hash. None if there is none."""
    folder = _dir(ws)
    meta = folder / "release.json"
    if not meta.is_file():
        return None
    entry = json.loads(meta.read_text())
    body = entry["body"]
    try:
        verify(ws.trust()["owner"], PURPOSE, body, entry["signature"])
    except Exception as exc:  # noqa: BLE001
        raise LocalError("approved harness signature does not verify", "H2_RELEASE") from exc
    rejected: list[str] = []
    files = _tree.read_tree(OPENCODE_SURFACE, folder / "tree", rejected=rejected)
    if rejected or _digest(files) != body["files"]:
        raise LocalError("approved harness files changed since approval", "H2_RELEASE")
    # Render from a fresh copy of exactly the verified files, never from the folder on disk.
    fresh = Path(tempfile.mkdtemp(prefix="fp-h2-release-")) / "tree"
    _tree.write_tree(OPENCODE_SURFACE, files, fresh, stubs=False)
    return fresh


def approve(ws: Workspace, source: Path, reviewer: str, *, allow_code: bool = False) -> dict:
    """Sign `source` (a harness tree, e.g. a library entry's harness/) as the new release."""
    reviewer = (reviewer or "").strip()
    if not reviewer:
        raise LocalError("reviewer must be named", "SELF_APPROVAL")
    files = _read(Path(source))
    digests = _digest(files)
    old = current(ws)
    before = _digest(_tree.read_tree(OPENCODE_SURFACE, old)) if old else {}
    if old:
        shutil.rmtree(old.parent, ignore_errors=True)
    code = sorted(rel for rel in digests if _is_code(rel) and before.get(rel) != digests[rel])
    if code and not allow_code:
        raise LocalError("new or changed scripts/plugins need code approval (--allow-code): " + ", ".join(code),
                         "H2_CODE_APPROVAL")
    body = {"files": digests, "reviewer": reviewer, "code_approved": code,
            "previous": hashlib.sha256(canonical_json(before)).hexdigest() if before else ""}
    signature = sign(ws.private("owner"), PURPOSE, body)
    folder = _dir(ws)
    staging = folder.with_name("release.staging")
    shutil.rmtree(staging, ignore_errors=True)
    _tree.write_tree(OPENCODE_SURFACE, files, staging / "tree", stubs=False)
    (staging / "release.json").write_text(json.dumps({"body": body, "signature": signature}, indent=2, sort_keys=True))
    if folder.exists():
        shutil.rmtree(folder)
    staging.rename(folder)
    return {"approved": sorted(digests), "code_approved": code, "reviewer": reviewer}


def revoke(ws: Workspace) -> bool:
    folder = _dir(ws)
    if not folder.exists():
        return False
    shutil.rmtree(folder)
    return True
