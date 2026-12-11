"""ForgeproofChannel: the upstream Harness² `Proposer` with Forgeproof's transport.

Upstream reaches its improver through Vertex, either with the `claude` CLI or with a pinned OpenCode checkout run
from source by bun. Forgeproof keeps everything else upstream does (cache, retries, harvest of the edited harness,
audit trail) and replaces only the transport: the installed `opencode` binary with the `forgeproof-h2-editor` agent,
a Claude Agent model, and the lean home (no inherited API keys, no personal plugins or MCP servers).
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path

from . import load_upstream

load_upstream()

from harness2.core import proposer as _up  # noqa: E402
from harness2.core.spec import ChannelSpec  # noqa: E402

from ..local.common import run_model  # noqa: E402
from ..local.proposer import scrubbed_env  # noqa: E402

EDITOR_AGENT = "forgeproof-h2-editor"
DEFAULT_MODEL = "claude-agent/haiku"
# Same instruction upstream's OpenCode channel gives (proposer.py, `_opencode`).
_PROMPT = ("Read MISSION.md first. Do what it asks. Reply with the requested output as your final message AND save it "
           "verbatim to output/answer.md.")


def channel_spec(model: str = DEFAULT_MODEL, *, timeout: int = 1800) -> ChannelSpec:
    """An upstream ChannelSpec for the OpenCode channel. `effort` is empty: Claude Agent variants are chosen with the
    `provider/model#variant` model id instead of a separate flag."""
    return ChannelSpec("opencode", model, effort="", timeout=timeout)


class ForgeproofChannel(_up.Proposer):
    """Upstream Proposer; only `env` and the OpenCode transport differ."""

    binary: str = ""

    def __post_init__(self) -> None:
        super().__post_init__()
        self.binary = shutil.which("opencode") or str(Path.home() / ".opencode/bin/opencode")

    def env(self) -> dict[str, str]:
        return scrubbed_env()

    def _opencode(self, cwd: Path, mission: str, system: str, wall: int) -> tuple[str, float, str]:
        (cwd / "MISSION.md").write_text((f"{system}\n\n---\n\n" if system else "") + mission, encoding="utf-8")
        (cwd / "output").mkdir(exist_ok=True)
        env = self.env()
        env["OPENCODE_PERMISSION"] = json.dumps(
            {"external_directory": {"*": "deny", str(cwd): "allow", f"{cwd}/**": "allow"}})
        command = [self.binary, "run", "--standalone", "--archived", "--agent", EDITOR_AGENT, "--format", "json",
                   "--model", self.spec.model, _PROMPT]
        done = run_model(command, cwd=cwd, env=env, timeout_s=wall, role="h2-improver", model=self.spec.model,
                         retries=1)
        stdout = done.stdout.decode("utf-8", "replace")
        cost = _up._opencode_cost(stdout)
        text, err = _up._opencode_stdout(stdout)
        if err:
            return "", cost, err
        answer = cwd / "output" / "answer.md"
        if answer.is_file() and answer.read_text(errors="replace").strip():
            return answer.read_text(errors="replace"), cost, ""
        if text.strip():
            return text, cost, ""
        tail = _up._strip_oc_banner(done.stderr.decode("utf-8", "replace")).strip()[-300:]
        return "", cost, f"rc={done.returncode}: {err or tail or 'empty reply'}"


def make_channel(model: str = DEFAULT_MODEL, *, audit_dir: Path | None = None, timeout: int = 1800) -> ForgeproofChannel:
    return ForgeproofChannel(spec=channel_spec(model, timeout=timeout), audit_dir=audit_dir)
