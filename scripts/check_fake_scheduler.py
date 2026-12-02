"""Exercise the pinned Harness² scheduler with Forgeproof's offline adapter."""
import tempfile
from pathlib import Path

from harness2.core.schedule import run_domain
from harness2.demo import DemoProposer
from forgeproof.lab.offline_adapter import OfflineAdapter


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    secret = "PRIVATE_ORACLE_SENTINEL"
    (root / "private-oracle").write_text(secret, encoding="ascii")
    adapter = OfflineAdapter(root / "lab")
    proposer = DemoProposer(adapter.spec.channels["proposer"])
    result = run_domain("accounting", adapter.tasks(), 2, adapter=adapter, prop=proposer,
                        runs_root=adapter.spec.runs_root, library_root=root / "libraries",
                        modes=("agg", "seq"))
    assert result["done"] == 2 and result["failed"] == 0, result
    assert result["tasks"][1]["library_entries_before"] == {"agg": 1, "seq": 1}, result
    exports = []
    for answer in (root / "lab" / "executions").rglob("answer.txt"):
        exports.extend(adapter.deliverable_files(answer.parent).values())
        exports.append(adapter.trajectory(answer.parent, obs_trunc=1000))
    assert exports and all(secret not in value for value in exports)
    print(f"two tasks, both modes; {adapter.execution_count} fake executions; {len(proposer._calls)} editor calls; no oracle in exports")
