"""Export only the synthetic solver's approved source and public contract."""
import argparse
import subprocess
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
BASE = "82f1f82aa01f327051c621e6bbb4ac0d36a72791"


def export(destination):
    destination = Path(destination)
    with tempfile.TemporaryDirectory() as temp:
        checkout = Path(temp) / "base"
        subprocess.run(["git", "clone", "-q", "-b", "main", str(HERE / "base.bundle"), str(checkout)], check=True)
        commit = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
        if commit != BASE:
            raise ValueError("unexpected fixture base")
        source = (checkout / "next_integer.py").read_bytes()
        contract = (HERE / "README.md").read_bytes()
        destination.mkdir()
        (destination / "next_integer.py").write_bytes(source)
        (destination / "README.md").write_bytes(contract)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    export(parser.parse_args().destination)


if __name__ == "__main__":
    main()
