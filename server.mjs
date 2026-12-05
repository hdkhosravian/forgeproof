import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { AgentConversationEngine } from "./lib/agent-engine.mjs";

const WEIRD_PORT = Number(process.env.WEIRD_PORT) || 47319;
const PREVIEW_PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || "127.0.0.1";
const ROOT = process.cwd();
const PUBLIC_DIR = path.join(ROOT, "public");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

const engine = new AgentConversationEngine();
const boundPorts = new Set();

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
        reject(new Error("Request body too large"));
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
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function serveStaticFile(res, reqPathname) {
  const cleanPath = reqPathname === "/" ? "/index.html" : reqPathname;
  const resolved = path.resolve(PUBLIC_DIR, `.${cleanPath}`);
  if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== PUBLIC_DIR) {
    sendJson(res, 403, { ok: false, error: "Forbidden" });
    return true;
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    return false;
  }
  const ext = path.extname(resolved).toLowerCase();
  const contentType = MIME_TYPES[ext] || "application/octet-stream";
  const content = fs.readFileSync(resolved);
  res.writeHead(200, {
    "Content-Type": contentType,
    "Content-Length": content.length,
    "Cache-Control": "no-store",
  });
  res.end(content);
  return true;
}

function withRuntimeMeta(req, snapshot) {
  return {
    ok: true,
    runtime: {
      weirdPort: WEIRD_PORT,
      previewPort: PREVIEW_PORT,
      requestPort: req.socket.localPort || WEIRD_PORT,
      listeningPorts: Array.from(boundPorts).sort((a, b) => a - b),
    },
    ...snapshot,
  };
}

async function handleRequest(req, res) {
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

  if (req.method === "GET" && url.pathname === "/api/health") {
    sendJson(res, 200, {
      ok: true,
      service: "forgeproof-agent-console",
      weirdPort: WEIRD_PORT,
      previewPort: PREVIEW_PORT,
      requestPort: req.socket.localPort || WEIRD_PORT,
      listeningPorts: Array.from(boundPorts).sort((a, b) => a - b),
    });
    return;
  }

  if (req.method === "GET" && url.pathname === "/api/state") {
    sendJson(res, 200, withRuntimeMeta(req, engine.getSnapshot()));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/step") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, 400, { ok: false, error: err.message });
      return;
    }
    const action = typeof body.action === "string" ? body.action : "next";
    let snapshot;
    if (action === "next") snapshot = engine.stepNext();
    else if (action === "prev") snapshot = engine.stepPrev();
    else if (action === "reset") snapshot = engine.reset();
    else if (action === "all") snapshot = engine.revealAll();
    else {
      sendJson(res, 400, { ok: false, error: `Unknown step action: ${action}` });
      return;
    }
    sendJson(res, 200, withRuntimeMeta(req, snapshot));
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/scenario") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, 400, { ok: false, error: err.message });
      return;
    }
    const scenarioId = typeof body.scenarioId === "string" ? body.scenarioId : "";
    const initialCount = Number.isInteger(body.initialCount) ? body.initialCount : 4;
    try {
      const snapshot = engine.selectScenario(scenarioId, initialCount);
      sendJson(res, 200, withRuntimeMeta(req, snapshot));
    } catch (err) {
      sendJson(res, 400, { ok: false, error: err.message });
    }
    return;
  }

  if (req.method === "POST" && url.pathname === "/api/tasks") {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      sendJson(res, 400, { ok: false, error: err.message });
      return;
    }
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const goal = typeof body.goal === "string" ? body.goal.trim() : "";
    if (!title) {
      sendJson(res, 400, { ok: false, error: "Task title is required" });
      return;
    }
    const snapshot = engine.dispatchCustomTask(title, goal);
    sendJson(res, 201, withRuntimeMeta(req, snapshot));
    return;
  }

  if (req.method === "GET") {
    if (serveStaticFile(res, url.pathname)) {
      return;
    }
  }

  sendJson(res, 404, { ok: false, error: "Not found" });
}

const servers = [];
const portsToBind = WEIRD_PORT === PREVIEW_PORT ? [WEIRD_PORT] : [WEIRD_PORT, PREVIEW_PORT];

for (const port of portsToBind) {
  const srv = http.createServer((req, res) => {
    handleRequest(req, res).catch((err) => {
      sendJson(res, 500, { ok: false, error: err.message || "Internal server error" });
    });
  });

  srv.on("error", (err) => {
    console.error(`Failed to bind port ${port}: ${err.message}`);
  });

  srv.listen(port, HOST, () => {
    boundPorts.add(port);
    const label = port === WEIRD_PORT ? "weird port" : "preview port";
    console.log(`Forgeproof Agent Operations Console (${label}) listening on http://${HOST}:${port}`);
  });

  servers.push(srv);
}

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    let remaining = servers.length;
    if (remaining === 0) process.exit(0);
    for (const srv of servers) {
      srv.close(() => {
        remaining -= 1;
        if (remaining === 0) process.exit(0);
      });
    }
  });
}
