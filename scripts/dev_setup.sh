#!/bin/sh
# Idempotent local setup: Python 3.12 venv, Linux test image, and the pinned OpenCode Linux binary (hash-verified).
set -eu
cd "$(dirname "$0")/.."

PY="${PYTHON312:-$(command -v python3.12 || true)}"
[ -n "$PY" ] || { echo "python3.12 not found (set PYTHON312=/path/to/python3.12)" >&2; exit 1; }
[ -d .venv ] || "$PY" -m venv .venv
.venv/bin/python -m pip install -q --upgrade pip
.venv/bin/python -m pip install -q -e .

command -v docker >/dev/null || { echo "docker not found: Linux fixtures cannot run" >&2; exit 1; }
docker build -q --platform linux/amd64 -t forgeproof-linux docker/linux-test >/dev/null

DEST=.local/opencode-1.19.6-linux-x64
if [ ! -x "$DEST/bin/opencode" ]; then
  command -v gh >/dev/null || { echo "gh CLI needed to download the pinned OpenCode release" >&2; exit 1; }
  mkdir -p "$DEST/dl" "$DEST/bin"
  gh release download v1.19.6 -R anomalyco/opencode -p opencode-linux-x64.tar.gz -D "$DEST/dl" --clobber
  .venv/bin/python - "$DEST" <<'PY'
import hashlib, json, sys, tarfile
dest = sys.argv[1]
pin = json.load(open("plugin/forgeproof/opencode-pin.json"))
archive = f"{dest}/dl/opencode-linux-x64.tar.gz"
if hashlib.sha256(open(archive, "rb").read()).hexdigest() != pin["linux_x64_archive_sha256"]:
    raise SystemExit("archive checksum does not match plugin/forgeproof/opencode-pin.json")
with tarfile.open(archive) as tar:
    member = tar.getmember("opencode")
    if not member.isfile():
        raise SystemExit("unexpected archive layout")
    member.name = "opencode"
    tar.extract(member, f"{dest}/bin", filter="data")
binary = f"{dest}/bin/opencode"
if hashlib.sha256(open(binary, "rb").read()).hexdigest() != pin["linux_x64_binary_sha256"]:
    raise SystemExit("binary checksum does not match plugin/forgeproof/opencode-pin.json")
PY
  chmod 755 "$DEST/bin/opencode"
fi
echo "ready: .venv, image forgeproof-linux, $DEST/bin/opencode (hashes match the pin)"
