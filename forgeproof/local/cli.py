"""`forgeproof` command: init, run, status, verify, apply."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .common import LocalError, repo_root
from .engine import apply_packet, run_task, verify_packet
from .proposer import OpenCodeProposer, StaticProposer
from .workspace import Workspace


def _workspace() -> Workspace:
    return Workspace(repo_root(Path.cwd()))


def _print(value) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="forgeproof", description=__doc__)
    sub = parser.add_subparsers(dest="op", required=True)
    init = sub.add_parser("init", help="create forgeproof state (keys, config) inside this repository's .git directory")
    init.add_argument("--command", action="append", default=[], help="a verification command (repeatable)")
    init.add_argument("--scope", action="append", default=[], help="default allowed path/dir//glob (repeatable)")
    init.add_argument("--protect", action="append", default=[], help="paths a patch may never touch")
    init.add_argument("--force", action="store_true")
    run = sub.add_parser("run", help="propose, build, verify and decide one task")
    run.add_argument("--task", required=True, help="what to change")
    run.add_argument("--scope", action="append", default=[], help="override the allowed paths for this task")
    run.add_argument("--patch", help="use this patch file instead of a model proposer")
    run.add_argument("--intent", help="repeat the same intent to resume or replay")
    status = sub.add_parser("status", help="list tasks and decisions")
    verify = sub.add_parser("verify", help="verify a packet directory")
    verify.add_argument("packet")
    verify.add_argument("--rerun", action="store_true", help="also rerun the checks")
    apply = sub.add_parser("apply", help="apply a verified, published packet to the working tree")
    apply.add_argument("packet")
    args = parser.parse_args(argv)
    try:
        ws = _workspace()
        if args.op == "init":
            ws.init(commands=args.command, scope=args.scope, protected=args.protect, force=args.force)
            _print({"initialized": str(ws.root), "next": "forgeproof run --task '...'"})
        elif args.op == "run":
            config = ws.config()
            if args.patch:
                proposer = StaticProposer(Path(args.patch).read_bytes())
            else:
                p = config["proposer"]
                proposer = OpenCodeProposer(p["agent"], p["model"], p["timeout_s"])
            result = run_task(ws, text=args.task, scope=args.scope or None, proposer=proposer, intent=args.intent)
            _print(result)
            return 0 if result["status"] == "PUBLISHED" else 3
        elif args.op == "status":
            ws.require()
            rows = []
            for packet in sorted(ws.packets.glob("*/decision.json")):
                d = json.loads(packet.read_text())["body"]
                rows.append({"task": d["task"], "status": d["status"], "reason": d["reason"], "packet": str(packet.parent)})
            _print(rows)
        elif args.op == "verify":
            _print(verify_packet(ws, Path(args.packet).resolve(), rerun=args.rerun))
        elif args.op == "apply":
            _print(apply_packet(ws, Path(args.packet).resolve()))
        return 0
    except LocalError as error:
        _print({"ok": False, "code": error.code, "error": str(error)})
        return 2


if __name__ == "__main__":
    sys.exit(main())
