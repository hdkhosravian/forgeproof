#!/bin/sh
# Run tests in the linux/amd64 image (the fixtures are Linux x86_64 only).
#   scripts/run_linux_tests.sh                      full suite, live OpenCode PTY tests included when the binary exists
#   scripts/run_linux_tests.sh -p test_submit.py    pass extra unittest discover arguments
set -eu
cd "$(dirname "$0")/.."
BIN=.local/opencode-1.19.6-linux-x64/bin/opencode
ENVARG=""
[ -x "$BIN" ] && ENVARG="-e FORGEPROOF_OPENCODE_BINARY=/work/$BIN"
# shellcheck disable=SC2086
exec docker run --rm --platform linux/amd64 -v "$PWD":/work $ENVARG forgeproof-linux \
  python -m unittest discover -s tests "$@"
