import tempfile
from pathlib import Path
from forgeproof.lab.offline_adapter import OfflineAdapter
with tempfile.TemporaryDirectory() as temp:
    adapter = OfflineAdapter(Path(temp))
    run = adapter.execute("ledger-1", None, "suite/ledger-1/run")
    assert adapter.delivered(run)
    assert list(adapter.deliverable_files(run)) == ["answer.txt"]
    (run / "answer.txt").write_text("ORACLE_SECRET", encoding="ascii")
    assert not adapter.delivered(run)
    try:
        adapter.deliverable_text(run)
    except ValueError:
        pass
    else:
        raise AssertionError("tampered artifact accepted")
    try:
        adapter.execute("ledger-1", None, "../escape")
    except ValueError:
        pass
    else:
        raise AssertionError("unsafe ID accepted")
    print("fake artifact, redacted callbacks and negative controls passed")
