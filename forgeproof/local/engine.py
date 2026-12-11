"""Recoverable local pipeline: submit -> propose -> build -> verify -> decide, journaled and role-signed."""
from __future__ import annotations

import json
import secrets
import tempfile
from pathlib import Path
from typing import Any

from forgeproof.core.canonical import canonical_json

from .common import (LocalError, apply_patch, changed_paths, export, git, head, in_scope, is_clean, patch_paths,
                     run_command, sha256, sign, snapshot, tree_digest, verify)
from .workspace import Workspace

PUBLISHED = "PUBLISHED"


def task_id(intent: str) -> str:
    return sha256(b"forgeproof.local.task\0" + intent.encode())[:32]


def _digest(body: dict) -> str:
    return sha256(canonical_json(body))


def _signed(ws: Workspace, role: str, purpose: str, body: dict) -> dict:
    return {"body": body, "signer": role, "signature": sign(ws.private(role), purpose, body)}


def _events(journal, task: str) -> dict[str, Any]:
    return {e.operation_key.split(":")[0]: e for e in journal.read_entries() if e.entity == task}


def _append(journal, task: str, stage: str, body: dict, payloads: tuple[str, ...] = ()):
    return journal.append(stage.upper(), task, f"{stage}:{task}", body, payload_digests=payloads)


def _check_all(ws: Workspace, base: str, patch: bytes | None, commands: list[dict]) -> tuple[str, dict]:
    """Run every command in a fresh export of `base` (+ patch). Returns the tree digest and the results."""
    with tempfile.TemporaryDirectory(prefix="forgeproof-") as raw:
        scratch = Path(raw)
        tree, home = scratch / "tree", scratch / "home"
        tree.mkdir()
        home.mkdir()
        export(ws.repo, base, tree)
        if patch is not None:
            apply_patch(patch, tree)
        digest = tree_digest(tree)
        results = [{"id": c["id"], **run_command(c["run"], tree, int(c["timeout_s"]), home)} for c in commands]
    return digest, {"passed": all(r["exit_code"] == 0 for r in results), "results": results}


def _check_scope(contract: dict, paths: list[str]) -> None:
    for path in paths:
        if not in_scope(path, contract["scope"]):
            raise LocalError(f"{path} is outside the allowed scope", "SCOPE", "HOLD_SCOPE")
        if in_scope(path, contract["protected"]):
            raise LocalError(f"{path} is protected", "PROTECTED", "HOLD_SCOPE")


def _build(ws: Workspace, contract: dict, patch: bytes) -> dict:
    named = patch_paths(patch)
    _check_scope(contract, named)  # before anything is applied
    with tempfile.TemporaryDirectory(prefix="forgeproof-") as raw:
        tree = Path(raw) / "tree"
        tree.mkdir()
        export(ws.repo, contract["base"], tree)
        before = snapshot(tree)
        apply_patch(patch, tree)
        after = snapshot(tree)
        digest = tree_digest(tree)
    # Scope is also judged on what the patch actually changed, not only on what its headers say.
    touches = sorted(set(named) | set(changed_paths(before, after)))
    _check_scope(contract, touches)
    return {"task": contract["task"], "contract_digest": _digest(contract), "base": contract["base"],
            "patch_sha256": sha256(patch), "tree_digest": digest, "touches": touches}


def run_task(ws: Workspace, *, text: str, scope: list[str] | None, proposer, intent: str | None = None,
             commands: list[str] | None = None) -> dict:
    ws.require()
    config, journal, store = ws.config(), ws.journal(), ws.store()
    intent = intent or secrets.token_hex(8)
    task = task_id(intent)
    events = _events(journal, task)

    # 1. submit: the owner signs the contract (what to do, where, how it is checked).
    if "submit" in events:
        signed = events["submit"].body["contract"]
        old = signed["body"]
        if old["text"] != text or (commands and [c["run"] for c in old["commands"]] != list(commands)):
            raise LocalError("this intent already exists with a different request or checks", "CONFLICT")
    else:
        scope = scope or config["scope"]
        if not scope:
            raise LocalError("no scope: pass --scope or set one in <git-dir>/forgeproof/config.json", "SCOPE")
        if commands:
            checks = [{"id": f"check-{i + 1}", "run": c, "timeout_s": 600} for i, c in enumerate(commands)]
        else:
            checks = config["commands"]
        if not checks:
            raise LocalError("no verification commands: run `forgeproof init --command ...`", "NO_CHECKS")
        body = {"task": task, "base": head(ws.repo), "text": text, "scope": list(scope),
                "protected": list(config["protected"]), "commands": checks,
                "checks_source": "override" if commands else "configured",
                "require_baseline_failure": bool(config["require_baseline_failure"])}
        signed = _signed(ws, "owner", "contract", body)
        _append(journal, task, "submit", {"contract": signed})
    contract = signed["body"]
    events = _events(journal, task)

    def decide(status: str, reason: str) -> dict:
        body = {"task": task, "status": status, "reason": reason, "contract_digest": _digest(contract),
                "receipt_digest": _digest(events["verify"].body["receipt"]["body"]) if "verify" in events else None}
        if "decide" not in events:
            _append(journal, task, "decide", {"decision": _signed(ws, "controller", "decision", body)})
        return finish()

    def finish() -> dict:
        nonlocal events
        events = _events(journal, task)
        packet = _write_packet(ws, store, task, events)
        decision = events["decide"].body["decision"]["body"]
        effect = events["verify"].body["receipt"]["body"]["effect"] if "verify" in events else None
        return {"task": task, "status": decision["status"], "reason": decision["reason"], "effect": effect,
                "packet": str(packet)}

    if "decide" in events:
        return finish()
    try:
        # 2. propose (no authority: the result is only bytes to be built and checked)
        if "propose" not in events:
            with tempfile.TemporaryDirectory(prefix="forgeproof-") as raw:
                copy = Path(raw) / "copy"
                copy.mkdir()
                export(ws.repo, contract["base"], copy)
                patch = proposer.propose(workdir=copy, task=task, text=text, scope=contract["scope"],
                                         protected=contract["protected"])
            if not patch.strip():
                raise LocalError("proposer produced no change", "EMPTY", "HOLD_EMPTY")
            digest = store.seal(store.stage(patch))
            _append(journal, task, "propose", {"patch": digest, "proposer": proposer.kind}, (digest,))
            events = _events(journal, task)
        patch = store.read(events["propose"].body["patch"])

        # 3. build: apply the patch to a fresh export, bind the exact resulting tree
        if "build" not in events:
            _append(journal, task, "build", {"build": _signed(ws, "builder", "build", _build(ws, contract, patch))})
            events = _events(journal, task)
        build = events["build"].body["build"]["body"]

        # 4. verify: independent re-application, then the owner's checks on base and on the patched tree
        if "verify" not in events:
            base_digest, baseline = _check_all(ws, contract["base"], None, contract["commands"])
            tree, after = _check_all(ws, contract["base"], patch, contract["commands"])
            if tree != build["tree_digest"]:
                raise LocalError("independent rebuild produced a different tree", "SUBJECT", "HOLD_SUBJECT")
            effect = ("FIXED" if after["passed"] and not baseline["passed"]
                      else "NO_REGRESSION" if after["passed"] else "FAILED")
            receipt = {"task": task, "contract_digest": _digest(contract), "build_digest": _digest(build),
                       "base_tree_digest": base_digest, "tree_digest": tree, "baseline": baseline, "after": after,
                       "effect": effect}
            _append(journal, task, "verify", {"receipt": _signed(ws, "verifier", "receipt", receipt)})
            events = _events(journal, task)
        receipt = events["verify"].body["receipt"]["body"]
        if not receipt["after"]["passed"]:
            before = {r["id"]: r.get("output_sha256") for r in receipt["baseline"]["results"]}
            failed = [r for r in receipt["after"]["results"] if r["exit_code"] != 0 or r["timed_out"]]
            if failed and all(before.get(r["id"]) == r.get("output_sha256") for r in failed):
                return decide("HOLD_VERIFY", "the owner's checks failed on the patched tree with the same output as "
                                             "before the patch: the check command or its environment may be broken")
            return decide("HOLD_VERIFY", "the owner's checks failed on the patched tree")
        if contract["require_baseline_failure"] and receipt["baseline"]["passed"]:
            return decide("HOLD_NO_SIGNAL", "the checks already passed before the patch, so they cannot show a fix")
        return decide(PUBLISHED, f"checks pass on the exact built tree ({receipt['effect']})")
    except LocalError as error:
        if error.hold is None:
            raise
        return decide(error.hold, str(error))


def _write_packet(ws: Workspace, store, task: str, events: dict) -> Path:
    packet = ws.packets / task
    packet.mkdir(mode=0o700, parents=True, exist_ok=True)

    def put(name: str, value: Any) -> None:
        (packet / name).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

    put("contract.json", events["submit"].body["contract"])
    if "propose" in events:
        (packet / "patch.diff").write_bytes(store.read(events["propose"].body["patch"]))
    if "build" in events:
        put("build.json", events["build"].body["build"])
    if "verify" in events:
        put("receipt.json", events["verify"].body["receipt"])
    decision = events["decide"].body["decision"]
    put("decision.json", decision)
    d = decision["body"]
    contract = events["submit"].body["contract"]["body"]
    lines = [f"# Forgeproof packet {task}", "", f"- Status: {d['status']}", f"- Reason: {d['reason']}",
             f"- Request: {contract['text']}", f"- Base commit: {contract['base']}",
             f"- Scope: {', '.join(contract['scope'])}",
             f"- Checks ({contract.get('checks_source', 'configured')}): "
             + "; ".join(c["run"] for c in contract["commands"])]
    if "verify" in events:
        r = events["verify"].body["receipt"]["body"]
        lines += [f"- Effect: {r['effect']}", f"- Built tree: {r['tree_digest']}"]
        lines += [f"- Check {c['id']}: exit {c['exit_code']}" for c in r["after"]["results"]]
    lines += ["", "Review the patch, then: `forgeproof verify <this directory>` and `forgeproof apply <this directory>`.", ""]
    (packet / "SUMMARY.md").write_text("\n".join(lines))
    return packet


def verify_packet(ws: Workspace, packet: Path, *, rerun: bool = False) -> dict:
    """Check a packet from its files alone: signatures, linkage, the patch and the rebuilt tree."""
    ws.require()
    keys = ws.trust()
    return {k: v for k, v in _verify_packet(ws, packet, keys, rerun).items() if not k.startswith("_")}


def _verify_packet(ws: Workspace, packet: Path, keys: dict, rerun: bool) -> dict:
    load = lambda name: json.loads((packet / name).read_text())  # noqa: E731
    try:
        contract, decision = load("contract.json"), load("decision.json")
        verify(keys["owner"], "contract", contract["body"], contract["signature"])
        verify(keys["controller"], "decision", decision["body"], decision["signature"])
        if contract["signer"] != "owner" or decision["signer"] != "controller":
            raise LocalError("wrong signer role", "SIGNATURE")
        if decision["body"]["contract_digest"] != _digest(contract["body"]):
            raise LocalError("decision is bound to a different contract", "LINKAGE")
        out = {"ok": True, "status": decision["body"]["status"], "effect": None}
        needs_receipt = decision["body"]["status"] == PUBLISHED or decision["body"]["receipt_digest"] is not None
        if not needs_receipt:
            return out
        if not all((packet / n).is_file() for n in ("build.json", "receipt.json", "patch.diff")):
            raise LocalError("packet is missing its build, receipt or patch", "PACKET")
        build, receipt = load("build.json"), load("receipt.json")
        verify(keys["builder"], "build", build["body"], build["signature"])
        verify(keys["verifier"], "receipt", receipt["body"], receipt["signature"])
        if (build["body"]["contract_digest"] != _digest(contract["body"])
                or receipt["body"]["build_digest"] != _digest(build["body"])
                or receipt["body"]["tree_digest"] != build["body"]["tree_digest"]
                or decision["body"]["receipt_digest"] != _digest(receipt["body"])):
            raise LocalError("packet records do not link to each other", "LINKAGE")
        patch = (packet / "patch.diff").read_bytes()
        if sha256(patch) != build["body"]["patch_sha256"]:
            raise LocalError("patch does not match the signed build", "SUBJECT")
        rebuilt = _build(ws, contract["body"], patch)
        if rebuilt["tree_digest"] != build["body"]["tree_digest"]:
            raise LocalError("rebuilding the patch gives a different tree", "SUBJECT")
        out["effect"] = receipt["body"]["effect"]
        out["_patch"], out["_base"] = patch, contract["body"]["base"]
        if decision["body"]["status"] == PUBLISHED and not receipt["body"]["after"]["passed"]:
            raise LocalError("published decision without passing receipt", "LINKAGE")
        if rerun:
            _, again = _check_all(ws, contract["body"]["base"], patch, contract["body"]["commands"])
            out["rerun_passed"] = again["passed"]
        return out
    except (OSError, KeyError, ValueError, json.JSONDecodeError) as error:
        raise LocalError(f"packet unreadable or malformed: {error}", "PACKET") from error


def apply_packet(ws: Workspace, packet: Path) -> dict:
    """Apply a verified, published patch to the working tree. Never commits. Refuses a stale or dirty tree."""
    ws.require()
    checked = _verify_packet(ws, packet, ws.trust(), False)
    if checked["status"] != PUBLISHED or checked["effect"] is None:
        raise LocalError(f"packet is {checked['status']}, not {PUBLISHED}", "NOT_PUBLISHED")
    patch, base = checked["_patch"], checked["_base"]  # the exact bytes that were verified
    if head(ws.repo) != base:
        raise LocalError("the repository moved since this task started; run it again", "STALE")
    if not is_clean(ws.repo):
        raise LocalError("working tree has uncommitted changes; commit or stash first", "DIRTY")
    files = patch_paths(patch)
    git("apply", "--check", "-", cwd=ws.repo, input=patch)
    git("apply", "-", cwd=ws.repo, input=patch)
    return {"applied": True, "files": files}
