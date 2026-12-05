#!/bin/sh
# Runs inside the container (called by try_plugin.sh): fixture server in the background, pinned OpenCode in front.
set -eu
R=$(mktemp -d); chmod 700 "$R"
mkdir -p "$R/config" "$R/state" "$R/sock"; chmod 700 "$R/state" "$R/sock"
cp /work/plugin/forgeproof/tui.tsx "$R/config/forgeproof.tsx"
for m in intent controller flows; do cp "/work/plugin/forgeproof/$m.mjs" "$R/config/$m.mjs"; done
python - "$R" <<'PY'
import json, sys
from forgeproof.authority.crypto import ed25519_public_key_from_private as pub
r = sys.argv[1]
key = {n: pub(bytes([i]) * 32).hex() for i, n in enumerate(('owner', 'controller', 'verifier', 'builder'), 1)}
options = {'socket': f'{r}/sock/controller.sock', 'stateDir': f'{r}/state', 'python': sys.executable,
           'pythonpath': '/work', 'recipient': 'fixture-owner', 'builderId': 'builder', 'builderKey': key['builder'],
           'excludedKeys': [key[n] for n in ('owner', 'controller', 'verifier')]}
json.dump({'plugin': [[f'{r}/config/forgeproof.tsx', options]]}, open(f'{r}/config/tui.json', 'w'))
PY
python -m forgeproof.transport.fixture_server --socket "$R/sock/controller.sock" --db "$R/controller.db" \
  --fake-attempt --fixture-store "$R/store" --pipeline >"$R/server.log" 2>&1 &
i=0; while [ ! -S "$R/sock/controller.sock" ] && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done
[ -S "$R/sock/controller.sock" ] || { cat "$R/server.log"; exit 1; }
export HOME="$R" XDG_CONFIG_HOME="$R/xdg-config" XDG_DATA_HOME="$R/xdg-data" XDG_STATE_HOME="$R/xdg-state" \
  XDG_CACHE_HOME="$R/xdg-cache" OPENCODE_CONFIG_DIR="$R/config" TERM=xterm-256color LANG=C.UTF-8
exec /work/.local/opencode-1.19.6-linux-x64/bin/opencode /project
