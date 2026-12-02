"""Exercise guarded restart using the pinned upstream scheduler."""
import json
import tempfile
from pathlib import Path

from harness2.demo import DemoProposer
from harness2.core.schedule import Namespace
from forgeproof.lab.offline_adapter import OfflineAdapter
from forgeproof.lab.restart import guarded_domain


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    lab, library, identities = root / "lab", root / "libraries", root / "identities"
    def run(inputs=None):
        adapter = OfflineAdapter(lab, fixture_inputs=inputs)
        proposer = DemoProposer(adapter.spec.channels["proposer"])
        result = guarded_domain(adapter, proposer, library, identities)
        assert result["failed"] == 0, result
        return adapter, result
    first, result = run()
    assert first.execution_count == 28 and result["done"] == 2
    restarted, result = run()
    assert restarted.execution_count == 0 and [r["status"] for r in result["tasks"]] == ["skipped", "skipped"]
    for mode in ("agg", "seq"):
        manifest = json.loads((identities / "ledger-1.json").read_text())
        artifact = Path(manifest["artifacts"][mode]["run"]) / "answer.txt"
        artifact.unlink()
        rerun, result = run()
        assert rerun.execution_count > 0 and result["tasks"][0]["status"] == "ok", result
    manifest = json.loads((identities / "ledger-1.json").read_text())
    artifact = Path(manifest["artifacts"]["agg"]["run"]) / "answer.txt"
    artifact.write_text("Total: 0.00\n", encoding="ascii")
    rerun, result = run()
    assert rerun.execution_count > 0 and result["tasks"][0]["status"] == "ok", result
    namespace = Namespace(rerun.spec.name, rerun.substrate.name, "agg", 2)
    summary_path = namespace.task_dir(rerun.spec.runs_root, "ledger-1") / "summary.json"
    summary = json.loads(summary_path.read_text())
    label = summary["selections"]["agg"]["chosen_label"]
    harness = namespace.task_dir(rerun.spec.runs_root, "ledger-1") / "harnesses" / label / "scripts" / "summarize.py"
    harness.write_text("changed", encoding="utf-8")
    rerun, result = run()
    assert rerun.execution_count > 0 and result["tasks"][0]["status"] == "ok", result
    (identities / "ledger-1.json").unlink()
    rerun, result = run()
    assert rerun.execution_count > 0 and result["tasks"][0]["status"] == "ok", result
    defaults = {task: (rerun.mapping.task_files(task) / "ledger.csv").read_bytes() for task in rerun.tasks()}
    defaults["ledger-1"] = b"amount\n1.00\n"
    changed, result = run(defaults)
    assert changed.execution_count > 0 and [r["status"] for r in result["tasks"]] == ["ok", "ok"], result
    print("valid restart reused; missing artifacts in both modes, substitution, harness change, missing identity and input change reran affected task")
