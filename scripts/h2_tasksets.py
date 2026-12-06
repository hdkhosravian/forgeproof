"""Build Harness² task sets (forgeproof/h2/adapter.py format) from the benchmarks/ sets: one git repository per set,
train tasks first, the hidden tests sealed. Usage: python scripts/h2_tasksets.py OUT_DIR [SET ...]"""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from bench_local import request  # noqa: E402  (same task text as the local benchmark)


def build(name: str, out: Path) -> Path:
    bench = ROOT / "benchmarks" / name
    spec = json.loads((bench / "tasks.json").read_text())
    repo = out / name / "repo"
    if not repo.exists():
        shutil.copytree(bench / "repo", repo)
        for cmd in (["git", "init", "-q", "-b", "main"], ["git", "add", "-A"],
                    ["git", "-c", "user.name=bench", "-c", "user.email=bench@localhost", "commit", "-qm", "base"]):
            subprocess.run(cmd, cwd=repo, check=True)
    order = sorted(spec["tasks"], key=lambda t: t.get("phase") != "train")
    tasks = []
    for t in order:
        hidden = bench / "hidden" / f"test_{t['id']}.py"
        tasks.append({
            "id": t["id"].replace("_", "-"), "domain": f"python-{name}", "repo": "repo",
            "text": request(spec["kind"], t), "scope": ["src/"], "protected": ["tests/"],
            "checks": [f"{sys.executable} tests/test_{t['id']}.py"], "check_timeout": 300,
            "sealed": {"files": {f"sealed/test_{t['id']}.py": str(hidden)},
                       "command": f"env SRC=src {sys.executable} sealed/test_{t['id']}.py", "timeout": 300,
                       "expected": len(re.findall(r"^\s+def test_", hidden.read_text(), re.M))}})
    path = out / name / "tasks.json"
    path.write_text(json.dumps({"name": f"python-{name}", "tasks": tasks}, indent=1))
    return path


if __name__ == "__main__":
    out = Path(sys.argv[1]).resolve()
    for name in sys.argv[2:] or ["hard", "expert"]:
        print(build(name, out))
