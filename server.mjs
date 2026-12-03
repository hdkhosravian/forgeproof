import http from "node:http";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const PORT = Number(process.env.PORT) || 3000;
const HOST = "0.0.0.0";
const ROOT = process.cwd();

const ALLOWED_SUITES = {
  s1: {
    label: "Section 1: Submission & Mailbox",
    args: ["-m", "unittest", "tests/test_audit_s1_submission_and_mailbox.py"],
  },
  s2: {
    label: "Section 2: Authority & Custody",
    args: ["-m", "unittest", "tests/test_audit_s2_authority_and_custody.py"],
  },
  s3: {
    label: "Section 3: Providers & Ops",
    args: ["-m", "unittest", "tests/test_audit_s3_providers_and_ops.py"],
  },
  s4: {
    label: "Section 4: Search & Bundles",
    args: ["-m", "unittest", "tests/test_audit_s4_search_and_bundles.py"],
  },
  s5: {
    label: "Section 5: Evaluation & Learning",
    args: ["-m", "unittest", "tests/test_audit_s5_eval_and_learning.py"],
  },
  s6: {
    label: "Section 6: Extensions & Release",
    args: ["-m", "unittest", "tests/test_audit_s6_extensions_and_release.py"],
  },
  all: {
    label: "Full Test Suite (all tests/)",
    args: ["-m", "unittest", "discover", "-s", "tests"],
  },
};

function runPython(args, timeoutMs = 120000) {
  return new Promise((resolve) => {
    const start = Date.now();
    const child = spawn("python3", args, {
      cwd: ROOT,
      env: { ...process.env, PYTHONPATH: "tests" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;

    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, timeoutMs);

    child.stdout.on("data", (chunk) => {
      if (stdout.length < 200000) stdout += chunk.toString("utf-8");
    });
    child.stderr.on("data", (chunk) => {
      if (stderr.length < 200000) stderr += chunk.toString("utf-8");
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({
        ok: !timedOut && code === 0,
        code: timedOut ? -1 : code,
        durationMs: Date.now() - start,
        stdout,
        stderr,
      });
    });
  });
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk.toString("utf-8");
      if (raw.length > 65536) {
        reject(new Error("request body too large"));
      }
    });
    req.on("end", () => {
      if (!raw.trim()) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("invalid JSON"));
      }
    });
    req.on("error", reject);
  });
}

const INDEX_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Forgeproof — Verification &amp; Audit Console</title>
  <style>
    :root {
      color-scheme: light;
      --bg: #f7f7f5;
      --surface: #ffffff;
      --ink: #141413;
      --muted: #5c5c58;
      --border: #e2e2dd;
      --accent: #183a2c;
      --accent-hover: #21513e;
      --ok: #1b6b3a;
      --err: #a4262c;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--ink);
      line-height: 1.5;
    }
    header {
      border-bottom: 1px solid var(--border);
      background: var(--surface);
      padding: 20px 32px;
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      flex-wrap: wrap;
      gap: 12px;
    }
    header h1 {
      margin: 0;
      font-size: 20px;
      font-weight: 600;
      letter-spacing: -0.02em;
    }
    header .sub {
      color: var(--muted);
      font-size: 13px;
    }
    main {
      max-width: 1080px;
      margin: 0 auto;
      padding: 28px 32px 48px;
      display: grid;
      gap: 20px;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 12px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 16px 18px;
    }
    .card h2 {
      margin: 0 0 8px;
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      font-weight: 600;
    }
    .stat {
      font-family: var(--mono);
      font-size: 15px;
      font-weight: 600;
    }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
    }
    button {
      font-family: var(--sans);
      font-size: 13px;
      font-weight: 500;
      padding: 8px 14px;
      border-radius: 4px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--ink);
      cursor: pointer;
    }
    button:hover:not(:disabled) {
      border-color: var(--ink);
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }
    button.primary:hover:not(:disabled) {
      background: var(--accent-hover);
    }
    button:disabled {
      opacity: 0.55;
      cursor: wait;
    }
    .output-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 10px;
      font-size: 13px;
    }
    .status-ok { color: var(--ok); font-weight: 600; }
    .status-err { color: var(--err); font-weight: 600; }
    pre {
      margin: 0;
      padding: 16px;
      background: #141413;
      color: #e8e8e3;
      border-radius: 5px;
      font-family: var(--mono);
      font-size: 12.5px;
      overflow-x: auto;
      min-height: 220px;
      max-height: 520px;
      white-space: pre-wrap;
      word-break: break-word;
    }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Forgeproof</h1>
      <div class="sub">Offline Python verification engine &amp; acceptance suite runner</div>
    </div>
    <div class="sub" id="env-meta">Checking local Python runtime...</div>
  </header>

  <main>
    <div class="grid">
      <div class="card">
        <h2>Python Runtime</h2>
        <div class="stat" id="py-ver">—</div>
      </div>
      <div class="card">
        <h2>Ed25519 Backend</h2>
        <div class="stat" id="crypto-backend">—</div>
      </div>
      <div class="card">
        <h2>Modules</h2>
        <div class="stat" id="module-count">—</div>
      </div>
      <div class="card">
        <h2>Hosted Merge Gate</h2>
        <div class="stat" id="merge-gate">—</div>
      </div>
    </div>

    <div class="card">
      <h2>Verification Runners</h2>
      <div class="actions">
        <button class="primary" onclick="runAction('/api/verify/docs', {}, 'Documentation Check')">Run check_docs.py</button>
        <button class="primary" onclick="runAction('/api/verify/tests', { suite: 'all' }, 'Full Test Suite')">Run All Tests</button>
        <button onclick="runAction('/api/verify/tests', { suite: 's1' }, 'Audit Section 1')">Section 1</button>
        <button onclick="runAction('/api/verify/tests', { suite: 's2' }, 'Audit Section 2')">Section 2</button>
        <button onclick="runAction('/api/verify/tests', { suite: 's3' }, 'Audit Section 3')">Section 3</button>
        <button onclick="runAction('/api/verify/tests', { suite: 's4' }, 'Audit Section 4')">Section 4</button>
        <button onclick="runAction('/api/verify/tests', { suite: 's5' }, 'Audit Section 5')">Section 5</button>
        <button onclick="runAction('/api/verify/tests', { suite: 's6' }, 'Audit Section 6')">Section 6</button>
      </div>
    </div>

    <div class="card">
      <div class="output-header">
        <strong id="run-label">Command Output</strong>
        <span id="run-status">Idle</span>
      </div>
      <pre id="output">Select a verification command above to execute directly against the local Forgeproof codebase.</pre>
    </div>
  </main>

  <script>
    async function loadHealth() {
      try {
        const res = await fetch('/api/health');
        const data = await res.json();
        document.getElementById('py-ver').textContent = data.pythonVersion || 'unknown';
        document.getElementById('crypto-backend').textContent = data.ed25519Backend || 'unknown';
        document.getElementById('module-count').textContent = data.pythonModules + ' .py files';
        document.getElementById('merge-gate').textContent = data.hostedMergeGate || 'unknown';
        document.getElementById('env-meta').textContent = 'Port ' + data.port + ' · Local workspace';
      } catch (err) {
        document.getElementById('env-meta').textContent = 'Health check failed';
      }
    }

    async function runAction(url, body, label) {
      const buttons = document.querySelectorAll('button');
      buttons.forEach(b => b.disabled = true);
      document.getElementById('run-label').textContent = label;
      const statusEl = document.getElementById('run-status');
      statusEl.className = '';
      statusEl.textContent = 'Running...';
      document.getElementById('output').textContent = 'Executing ' + label + '...';
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        const data = await res.json();
        const combined = [data.stdout, data.stderr].filter(Boolean).join('\\n');
        document.getElementById('output').textContent = combined || '(no output)';
        statusEl.className = data.ok ? 'status-ok' : 'status-err';
        statusEl.textContent = (data.ok ? 'PASS' : 'FAIL') + ' · exit ' + data.code + ' · ' + data.durationMs + 'ms';
      } catch (err) {
        statusEl.className = 'status-err';
        statusEl.textContent = 'ERROR';
        document.getElementById('output').textContent = String(err);
      } finally {
        buttons.forEach(b => b.disabled = false);
      }
    }

    loadHealth();
  </script>
</body>
</html>`;

function countPyFiles(dir) {
  let count = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "__pycache__") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) count += countPyFiles(full);
    else if (entry.name.endsWith(".py")) count += 1;
  }
  return count;
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

  if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Length": Buffer.byteLength(INDEX_HTML),
    });
    res.end(INDEX_HTML);
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/health") {
    const info = await runPython([
      "-c",
      "import json, sys; from forgeproof.authority.crypto import ed25519_backend_name; " +
        "from forgeproof.delivery.conditional_merge import HOSTED_CONDITIONAL_MERGE_QUALIFICATION; " +
        "print(json.dumps({'pythonVersion': sys.version.split()[0], 'ed25519Backend': ed25519_backend_name(), 'hostedMergeGate': HOSTED_CONDITIONAL_MERGE_QUALIFICATION}))",
    ]);
    let parsed = {};
    try {
      parsed = JSON.parse(info.stdout.trim());
    } catch {
      parsed = { error: info.stderr };
    }
    sendJson(res, 200, {
      ok: info.ok,
      port: PORT,
      pythonModules: countPyFiles(path.join(ROOT, "forgeproof")),
      ...parsed,
    });
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/verify/docs") {
    const result = await runPython(["scripts/check_docs.py"], 30000);
    sendJson(res, 200, result);
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/verify/tests") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, 400, { ok: false, error: err.message });
      return;
    }
    const suiteKey = typeof body.suite === "string" ? body.suite : "all";
    const suite = ALLOWED_SUITES[suiteKey];
    if (!suite) {
      sendJson(res, 400, { ok: false, error: `Unknown test suite: ${suiteKey}` });
      return;
    }
    const result = await runPython(suite.args, 120000);
    sendJson(res, 200, { suite: suiteKey, label: suite.label, ...result });
    return;
  }

  sendJson(res, 404, { ok: false, error: "Not found" });
});

server.listen(PORT, HOST, () => {
  console.log(`Forgeproof preview server listening on http://${HOST}:${PORT}`);
});

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    server.close(() => process.exit(0));
  });
}
