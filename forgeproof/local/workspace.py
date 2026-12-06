"""The forgeproof state directory (inside .git) of a repository: config, role keys, trust file, journal and objects."""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from forgeproof.authority.crypto import ed25519_public_key_from_private
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.storage.blobs import BlobStore

from .common import LocalError, git

ROLES = ("owner", "controller", "builder", "verifier")
# The repository root on the import path: run as a file, a test under fp_diag/ could not import the package itself.
DEFAULT_DIAGNOSTIC_COMMAND = "env PYTHONPATH=. python3 {test}"

DEFAULT_CONFIG = {
    "schema": "forgeproof.local.v1",
    "commands": [],
    "scope": [],
    "protected": [],
    "require_baseline_failure": False,
    "diagnostic_command": DEFAULT_DIAGNOSTIC_COMMAND,  # {test} = fp_diag/<file>, {name} = that file name without extension, non-word characters as _
    "diagnostic_style": None,  # how model-written tests look (None = Python scripts); see docs/local-setup.md
    "diagnostic_timeout_s": 60,
    "proposer": {"kind": "opencode", "agent": "forgeproof-worker", "model": None, "timeout_s": 900},
}


@dataclass
class Workspace:
    repo: Path
    root: Path = field(init=False)

    def __post_init__(self):
        # Inside the git directory: never part of the working tree, so it cannot be tracked or shipped with a clone.
        self.root = Path(git("rev-parse", "--absolute-git-dir", cwd=self.repo).decode().strip()) / "forgeproof"

    # --- layout -------------------------------------------------------------------------------------------------
    @property
    def config_path(self) -> Path:
        return self.root / "config.json"

    @property
    def trust_path(self) -> Path:
        return self.root / "trust.json"

    @property
    def packets(self) -> Path:
        return self.root / "packets"

    def initialized(self) -> bool:
        return self.config_path.is_file() and self.trust_path.is_file()

    def require(self) -> None:
        if not self.initialized():
            raise LocalError("not initialized: run `forgeproof init` in the repository", "NOT_INITIALIZED")

    # --- setup --------------------------------------------------------------------------------------------------
    def init(self, *, commands: list[str], scope: list[str], protected: list[str], force: bool = False,
             diagnostics: dict | None = None) -> None:
        if self.initialized() and not force:
            raise LocalError("already initialized (use --force to rewrite config, keys are kept)", "EXISTS")
        for sub in ("keys", "packets", "objects", "witness", "work"):
            (self.root / sub).mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        for role in ROLES:
            key = self.root / "keys" / f"{role}.key"
            if not key.exists():
                fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as handle:
                    handle.write(secrets.token_bytes(32).hex())
        trust = {"schema": "forgeproof.local.trust.v1",
                 "keys": {r: ed25519_public_key_from_private(self.private(r)).hex() for r in ROLES}}
        self.trust_path.write_text(json.dumps(trust, indent=2) + "\n")
        config = dict(DEFAULT_CONFIG)
        config.update(commands=[{"id": f"check-{i + 1}", "run": c, "timeout_s": 600} for i, c in enumerate(commands)],
                      scope=scope, protected=protected)
        config.update({k: v for k, v in (diagnostics or {}).items() if v is not None})
        self.config_path.write_text(json.dumps(config, indent=2) + "\n")

    # --- accessors ----------------------------------------------------------------------------------------------
    def config(self) -> dict:
        self.require()
        config = json.loads(self.config_path.read_text())
        if config.get("schema") != "forgeproof.local.v1":
            raise LocalError("unsupported config schema", "CONFIG")
        return config

    def private(self, role: str) -> bytes:
        raw = bytes.fromhex((self.root / "keys" / f"{role}.key").read_text().strip())
        if len(raw) != 32:
            raise LocalError(f"bad {role} key", "KEY")
        return raw

    def trust(self) -> dict[str, bytes]:
        """Public keys by role. Roles must be distinct keys, or no signature can show separation."""
        keys = {r: bytes.fromhex(k) for r, k in json.loads(self.trust_path.read_text())["keys"].items()}
        if set(keys) != set(ROLES) or len(set(keys.values())) != len(ROLES):
            raise LocalError("trust file must hold four distinct role keys", "TRUST")
        return keys

    def store(self) -> BlobStore:
        return BlobStore(self.root / "objects")

    def journal(self) -> AuthorityJournal:
        return AuthorityJournal(self.root / "journal.jsonl", self.root / "witness" / "high-water.json", self.store(),
                                domain_id="local")
