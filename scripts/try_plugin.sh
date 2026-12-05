#!/bin/sh
# Try the Forgeproof OpenCode fixture plugin interactively, inside the linux/amd64 container.
#   scripts/try_plugin.sh [project_dir]     project_dir is shown read-only to OpenCode (default: current directory)
# Needs scripts/dev_setup.sh to have run. Uses a throwaway HOME and config: your real OpenCode config is untouched.
set -eu
cd "$(dirname "$0")/.."
BIN=.local/opencode-1.19.6-linux-x64/bin/opencode
[ -x "$BIN" ] || { echo "run scripts/dev_setup.sh first" >&2; exit 1; }
PROJECT=$(cd "${1:-$OLDPWD}" && pwd)
exec docker run --rm -it --platform linux/amd64 -v "$PWD":/work -v "$PROJECT":/project:ro \
  -e PYTHONPATH=/work forgeproof-linux sh /work/scripts/try_plugin_inner.sh
