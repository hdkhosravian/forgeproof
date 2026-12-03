const SVG_NS = "http://www.w3.org/2000/svg";

const ui = {
  state: null,
  selectedAgentId: "all",
  selectedCategory: "all",
  searchQuery: "",
  selectedMessageId: null,
  isPlaying: false,
  playTimer: null,
};

const els = {
  portReadout: document.getElementById("port-readout"),
  scenarioSelect: document.getElementById("scenario-select"),
  btnPlay: document.getElementById("btn-play"),
  btnPlayLabel: document.getElementById("btn-play-label"),
  btnStep: document.getElementById("btn-step"),
  btnPrev: document.getElementById("btn-prev"),
  btnReset: document.getElementById("btn-reset"),
  btnRevealAll: document.getElementById("btn-reveal-all"),
  btnAllAgents: document.getElementById("btn-all-agents"),
  rosterSummary: document.getElementById("roster-summary"),
  agentRoster: document.getElementById("agent-roster"),
  scenarioTaskId: document.getElementById("scenario-task-id"),
  topologyHeading: document.getElementById("topology-heading"),
  scenarioSummary: document.getElementById("scenario-summary"),
  stepCounter: document.getElementById("step-counter"),
  agentGraph: document.getElementById("agent-graph"),
  liveRoute: document.getElementById("live-route"),
  liveChannel: document.getElementById("live-channel"),
  liveUtterance: document.getElementById("live-utterance"),
  feedFilterCaption: document.getElementById("feed-filter-caption"),
  feedCount: document.getElementById("feed-count"),
  categoryTabs: document.getElementById("category-tabs"),
  messageSearch: document.getElementById("message-search"),
  messageFeed: document.getElementById("message-feed"),
  inspectorSub: document.getElementById("inspector-sub"),
  inspectorBody: document.getElementById("inspector-body"),
  btnOpenDispatch: document.getElementById("btn-open-dispatch"),
  dispatchModal: document.getElementById("dispatch-modal"),
  btnCloseDispatch: document.getElementById("btn-close-dispatch"),
  btnCancelDispatch: document.getElementById("btn-cancel-dispatch"),
  dispatchForm: document.getElementById("dispatch-form"),
  taskTitleInput: document.getElementById("task-title-input"),
  taskGoalInput: document.getElementById("task-goal-input"),
  dispatchError: document.getElementById("dispatch-error"),
};

function agentName(agentId) {
  const found = ui.state?.agents?.find((a) => a.id === agentId);
  return found ? found.name : agentId;
}

function getFilteredMessages() {
  if (!ui.state) return [];
  const q = ui.searchQuery.trim().toLowerCase();
  return ui.state.messages.filter((msg) => {
    if (ui.selectedAgentId !== "all" && msg.from !== ui.selectedAgentId && msg.to !== ui.selectedAgentId) {
      return false;
    }
    if (ui.selectedCategory !== "all" && msg.category !== ui.selectedCategory) {
      return false;
    }
    if (q) {
      const hay = [
        msg.utterance,
        msg.channel,
        msg.why,
        msg.boundary,
        msg.digest,
        agentName(msg.from),
        agentName(msg.to),
      ]
        .join(" ")
        .toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function getSelectedMessage() {
  if (!ui.state || ui.state.messages.length === 0) return null;
  const byId = ui.state.messages.find((m) => m.id === ui.selectedMessageId);
  if (byId) return byId;
  return ui.state.messages[ui.state.messages.length - 1];
}

function stopPlayback() {
  ui.isPlaying = false;
  if (ui.playTimer) {
    clearInterval(ui.playTimer);
    ui.playTimer = null;
  }
  els.btnPlay.classList.remove("btn-active-stream");
  els.btnPlay.setAttribute("aria-pressed", "false");
  els.btnPlayLabel.textContent = "Stream Live";
}

function startPlayback() {
  if (ui.isPlaying) return;
  ui.isPlaying = true;
  els.btnPlay.classList.add("btn-active-stream");
  els.btnPlay.setAttribute("aria-pressed", "true");
  els.btnPlayLabel.textContent = "Pause Stream";

  ui.playTimer = setInterval(async () => {
    if (!ui.state || ui.state.activeScenario.isComplete) {
      stopPlayback();
      return;
    }
    await postStep("next", true);
  }, 1900);
}

async function fetchJson(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function applyServerState(data, selectLatest = false) {
  const prevScenarioId = ui.state?.activeScenario?.id;
  ui.state = data;

  if (selectLatest || prevScenarioId !== data.activeScenario.id || !ui.selectedMessageId) {
    ui.selectedMessageId = data.latestMessageId;
  } else if (!data.messages.some((m) => m.id === ui.selectedMessageId)) {
    ui.selectedMessageId = data.latestMessageId;
  }

  if (data.activeScenario.isComplete && ui.isPlaying) {
    stopPlayback();
  }

  renderAll();
}

async function loadState() {
  const data = await fetchJson("/api/state");
  applyServerState(data, true);
}

async function postStep(action, selectLatest = true) {
  const data = await fetchJson("/api/step", {
    method: "POST",
    body: JSON.stringify({ action }),
  });
  applyServerState(data, selectLatest);
}

async function selectScenario(scenarioId) {
  stopPlayback();
  ui.selectedAgentId = "all";
  ui.selectedCategory = "all";
  ui.searchQuery = "";
  els.messageSearch.value = "";
  updateCategoryTabs();
  const data = await fetchJson("/api/scenario", {
    method: "POST",
    body: JSON.stringify({ scenarioId, initialCount: 4 }),
  });
  applyServerState(data, true);
}

function renderTopbar() {
  const { runtime, scenarios, activeScenario } = ui.state;
  const weirdPort = runtime?.weirdPort || 47319;
  els.portReadout.textContent = `Port ${weirdPort}`;

  const currentValues = Array.from(els.scenarioSelect.options).map((o) => o.value).join(",");
  const nextValues = scenarios.map((s) => s.id).join(",");
  if (currentValues !== nextValues) {
    els.scenarioSelect.replaceChildren();
    for (const sc of scenarios) {
      const opt = document.createElement("option");
      opt.value = sc.id;
      opt.textContent = `${sc.taskId} · ${sc.title}`;
      els.scenarioSelect.appendChild(opt);
    }
  }
  els.scenarioSelect.value = activeScenario.id;

  els.btnStep.disabled = activeScenario.isComplete;
  els.btnPrev.disabled = activeScenario.visibleCount <= 1;
  els.btnRevealAll.disabled = activeScenario.isComplete;
}

function renderRoster() {
  const { agents, activeScenario } = ui.state;
  const activeCount = agents.filter((a) => a.status !== "idle").length;
  els.rosterSummary.textContent = `${agents.length} agents · ${activeCount} active · Epoch ${activeScenario.currentEpoch}`;
  els.btnAllAgents.hidden = ui.selectedAgentId === "all";

  els.agentRoster.replaceChildren();
  for (const agent of agents) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "agent-row" + (ui.selectedAgentId === agent.id ? " selected" : "");
    btn.dataset.agentId = agent.id;
    btn.setAttribute("aria-pressed", String(ui.selectedAgentId === agent.id));

    const top = document.createElement("div");
    top.className = "agent-row-top";

    const nameEl = document.createElement("span");
    nameEl.className = "agent-row-name";
    nameEl.textContent = agent.name;

    const statusEl = document.createElement("span");
    statusEl.className = `agent-status status-${agent.status}`;
    const dot = document.createElement("span");
    dot.className = "status-dot";
    dot.setAttribute("aria-hidden", "true");
    statusEl.appendChild(dot);
    statusEl.appendChild(document.createTextNode(agent.status));

    top.appendChild(nameEl);
    top.appendChild(statusEl);

    const roleEl = document.createElement("div");
    roleEl.className = "agent-row-role";
    roleEl.textContent = `${agent.role} · ${agent.sentCount}↑ ${agent.receivedCount}↓`;

    const actEl = document.createElement("div");
    actEl.className = "agent-row-activity";
    actEl.textContent = agent.currentActivity;

    btn.appendChild(top);
    btn.appendChild(roleEl);
    btn.appendChild(actEl);

    btn.addEventListener("click", () => {
      ui.selectedAgentId = ui.selectedAgentId === agent.id ? "all" : agent.id;
      renderAll();
    });

    els.agentRoster.appendChild(btn);
  }
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    node.setAttribute(k, String(v));
  }
  return node;
}

const NODE_W = 192;
const NODE_H = 52;
const HALF_W = NODE_W / 2;
const HALF_H = NODE_H / 2;

function rectAnchor(fromX, fromY, toX, toY, pad = 4) {
  const dx = toX - fromX;
  const dy = toY - fromY;
  if (dx === 0 && dy === 0) return { x: fromX, y: fromY };
  const tx = dx !== 0 ? (HALF_W + pad) / Math.abs(dx) : Infinity;
  const ty = dy !== 0 ? (HALF_H + pad) / Math.abs(dy) : Infinity;
  const t = Math.min(tx, ty);
  return { x: fromX + dx * t, y: fromY + dy * t };
}

function computeEdgeGeometry(fromAgent, toAgent) {
  const start = rectAnchor(fromAgent.x, fromAgent.y, toAgent.x, toAgent.y, 3);
  const end = rectAnchor(toAgent.x, toAgent.y, fromAgent.x, fromAgent.y, 5);

  const dx = end.x - start.x;
  const dy = end.y - start.y;
  const dist = Math.hypot(dx, dy) || 1;
  const ux = dx / dist;
  const uy = dy / dist;

  // Curve gently perpendicular to direction so bidirectional channels separate cleanly
  const curveOffset = Math.min(24, Math.max(14, dist * 0.08));
  const midX = (start.x + end.x) / 2;
  const midY = (start.y + end.y) / 2;
  const ctrlX = midX - uy * curveOffset;
  const ctrlY = midY + ux * curveOffset;

  // Quadratic Bezier midpoint at t=0.5 for label placement
  const labelX = 0.25 * start.x + 0.5 * ctrlX + 0.25 * end.x;
  const labelY = 0.25 * start.y + 0.5 * ctrlY + 0.25 * end.y;

  return {
    d: `M ${start.x.toFixed(1)} ${start.y.toFixed(1)} Q ${ctrlX.toFixed(1)} ${ctrlY.toFixed(1)} ${end.x.toFixed(1)} ${end.y.toFixed(1)}`,
    labelX,
    labelY,
  };
}

function renderTopology() {
  const { activeScenario, agents, trustZones, edges } = ui.state;
  const selectedMsg = getSelectedMessage();
  const agentById = Object.fromEntries(agents.map((a) => [a.id, a]));

  els.scenarioTaskId.textContent = activeScenario.taskId;
  els.topologyHeading.textContent = activeScenario.title;
  els.scenarioSummary.textContent = activeScenario.summary;
  els.stepCounter.textContent = `Step ${activeScenario.visibleCount} / ${activeScenario.totalSteps}`;

  const svg = els.agentGraph;
  svg.replaceChildren();

  // Arrowhead markers
  const defs = svgEl("defs");
  const markerSpecs = [
    { id: "arrow-muted", color: "#cbd5e1" },
    { id: "arrow-active", color: "#1d4ed8" },
    { id: "arrow-verified", color: "#15803d" },
    { id: "arrow-blocked", color: "#b91c1c" },
  ];
  for (const m of markerSpecs) {
    const marker = svgEl("marker", {
      id: m.id,
      viewBox: "0 0 10 10",
      refX: "8.5",
      refY: "5",
      markerWidth: "6",
      markerHeight: "6",
      orient: "auto-start-reverse",
    });
    marker.appendChild(svgEl("path", { d: "M 0 1.5 L 10 5 L 0 8.5 z", fill: m.color }));
    defs.appendChild(marker);
  }
  svg.appendChild(defs);

  // Trust zones spanning full 1040 width
  for (const z of trustZones) {
    svg.appendChild(
      svgEl("rect", {
        x: 12,
        y: z.y,
        width: 1016,
        height: z.height,
        rx: 6,
        class: "graph-zone-rect",
      })
    );
    const label = svgEl("text", { x: 24, y: z.y + 16, class: "graph-zone-label" });
    label.textContent = z.label;
    svg.appendChild(label);
  }

  // Edges (render inactive edges first, active edge last so it sits cleanly on top)
  const activeRouteKey = selectedMsg ? `${selectedMsg.from}->${selectedMsg.to}` : null;
  const sortedEdges = [...edges].sort((a, b) => Number(a.id === activeRouteKey) - Number(b.id === activeRouteKey));
  let activeLabelSpec = null;

  for (const edge of sortedEdges) {
    const fromA = agentById[edge.from];
    const toA = agentById[edge.to];
    if (!fromA || !toA) continue;

    const isSelectedEdge = edge.id === activeRouteKey;
    const touchesSelectedAgent =
      ui.selectedAgentId === "all" ||
      edge.from === ui.selectedAgentId ||
      edge.to === ui.selectedAgentId;

    let edgeClass = "graph-edge";
    let markerId = "arrow-muted";
    if (!touchesSelectedAgent && !isSelectedEdge) {
      edgeClass += " dimmed";
    }
    if (isSelectedEdge) {
      if (selectedMsg?.outcome === "blocked") {
        edgeClass += " blocked";
        markerId = "arrow-blocked";
      } else if (selectedMsg?.outcome === "verified") {
        edgeClass += " verified";
        markerId = "arrow-verified";
      } else {
        edgeClass += " active";
        markerId = "arrow-active";
      }
    }

    const geom = computeEdgeGeometry(fromA, toA);
    const pathId = `wire-${edge.from}-${edge.to}`;
    const pathEl = svgEl("path", {
      id: pathId,
      d: geom.d,
      class: edgeClass,
      "marker-end": `url(#${markerId})`,
    });
    svg.appendChild(pathEl);

    if (isSelectedEdge && selectedMsg) {
      const dotColor =
        selectedMsg.outcome === "blocked"
          ? "#b91c1c"
          : selectedMsg.outcome === "verified"
            ? "#15803d"
            : "#1d4ed8";
      const packet = svgEl("circle", { r: 4.2, fill: dotColor });
      const anim = svgEl("animateMotion", { dur: "1.6s", repeatCount: "indefinite" });
      const mpath = svgEl("mpath");
      mpath.setAttributeNS("http://www.w3.org/1999/xlink", "href", `#${pathId}`);
      mpath.setAttribute("href", `#${pathId}`);
      anim.appendChild(mpath);
      packet.appendChild(anim);
      svg.appendChild(packet);

      activeLabelSpec = {
        x: geom.labelX,
        y: geom.labelY,
        text: selectedMsg.channel,
        color: dotColor,
      };
    }
  }

  // Nodes
  for (const agent of agents) {
    const g = svgEl("g", {
      class:
        "graph-node" +
        (ui.selectedAgentId === agent.id ? " selected" : "") +
        (agent.status === "talking" ? " talking" : "") +
        (agent.status === "blocked" ? " blocked" : ""),
      transform: `translate(${agent.x - HALF_W}, ${agent.y - HALF_H})`,
      role: "button",
      tabindex: "0",
      "aria-label": `${agent.name}: ${agent.status}. ${agent.currentActivity}`,
    });

    g.appendChild(
      svgEl("rect", {
        width: NODE_W,
        height: NODE_H,
        rx: 5,
        class: "graph-node-box",
      })
    );

    const statusColorMap = {
      talking: "#1d4ed8",
      active: "#15803d",
      waiting: "#b45309",
      blocked: "#b91c1c",
      idle: "#94a3b8",
    };

    g.appendChild(
      svgEl("circle", {
        cx: 15,
        cy: 19,
        r: 4,
        fill: statusColorMap[agent.status] || "#94a3b8",
      })
    );

    const title = svgEl("text", { x: 26, y: 23, class: "graph-node-title" });
    title.textContent = agent.shortName;
    g.appendChild(title);

    const count = svgEl("text", { x: NODE_W - 12, y: 22, "text-anchor": "end", class: "graph-node-count" });
    count.textContent = `${agent.sentCount + agent.receivedCount} msg`;
    g.appendChild(count);

    const sub = svgEl("text", { x: 14, y: 40, class: "graph-node-sub" });
    sub.textContent = agent.authority;
    g.appendChild(sub);

    const toggleAgent = () => {
      ui.selectedAgentId = ui.selectedAgentId === agent.id ? "all" : agent.id;
      renderAll();
    };

    g.addEventListener("click", toggleAgent);
    g.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggleAgent();
      }
    });

    svg.appendChild(g);
  }

  // Render crisp inline active-wire channel callout on top of wires & nodes
  if (activeLabelSpec) {
    const textWidth = Math.max(76, activeLabelSpec.text.length * 7.2 + 16);
    const boxH = 20;
    const lx = Math.max(textWidth / 2 + 16, Math.min(1024 - textWidth / 2, activeLabelSpec.x));
    const ly = Math.max(24, Math.min(308, activeLabelSpec.y));

    svg.appendChild(
      svgEl("rect", {
        x: (lx - textWidth / 2).toFixed(1),
        y: (ly - boxH / 2).toFixed(1),
        width: textWidth.toFixed(1),
        height: boxH,
        rx: 3,
        class: "graph-wire-label-bg",
        stroke: activeLabelSpec.color,
      })
    );
    const lbl = svgEl("text", {
      x: lx.toFixed(1),
      y: (ly + 3.5).toFixed(1),
      "text-anchor": "middle",
      fill: activeLabelSpec.color,
      class: "graph-wire-label-text",
    });
    lbl.textContent = activeLabelSpec.text;
    svg.appendChild(lbl);
  }

  // Current exchange bar
  if (selectedMsg) {
    els.liveRoute.textContent = `${agentName(selectedMsg.from)} → ${agentName(selectedMsg.to)}`;
    els.liveChannel.textContent = `${selectedMsg.channel} · Epoch ${selectedMsg.epoch}`;
    els.liveUtterance.textContent = selectedMsg.utterance;
  } else {
    els.liveRoute.textContent = "—";
    els.liveChannel.textContent = "—";
    els.liveUtterance.textContent = "No exchanges yet.";
  }
}

function updateCategoryTabs() {
  const buttons = els.categoryTabs.querySelectorAll(".tab-btn");
  for (const btn of buttons) {
    const active = btn.dataset.category === ui.selectedCategory;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  }
}

function renderFeed() {
  const filtered = getFilteredMessages();
  const selectedMsg = getSelectedMessage();

  const filterBits = [];
  if (ui.selectedAgentId !== "all") filterBits.push(`Agent: ${agentName(ui.selectedAgentId)}`);
  if (ui.selectedCategory !== "all") filterBits.push(`Category: ${ui.selectedCategory}`);
  if (ui.searchQuery.trim()) filterBits.push(`Search: "${ui.searchQuery.trim()}"`);

  els.feedFilterCaption.textContent =
    filterBits.length > 0 ? filterBits.join(" · ") : "Showing all visible agent exchanges";
  els.feedCount.textContent = `${filtered.length} ${filtered.length === 1 ? "message" : "messages"}`;

  els.messageFeed.replaceChildren();

  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    const p = document.createElement("p");
    p.textContent = "No agent exchanges match the current agent, category, or search filter.";
    const resetBtn = document.createElement("button");
    resetBtn.type = "button";
    resetBtn.className = "btn btn-sm";
    resetBtn.textContent = "Reset Filters";
    resetBtn.addEventListener("click", () => {
      ui.selectedAgentId = "all";
      ui.selectedCategory = "all";
      ui.searchQuery = "";
      els.messageSearch.value = "";
      updateCategoryTabs();
      renderAll();
    });
    empty.appendChild(p);
    empty.appendChild(resetBtn);
    els.messageFeed.appendChild(empty);
    return;
  }

  // Show newest exchange first so live conversation reads immediately at top
  const ordered = [...filtered].reverse();
  for (const msg of ordered) {
    const row = document.createElement("button");
    row.type = "button";
    row.role = "listitem";
    row.className = "message-row" + (selectedMsg && selectedMsg.id === msg.id ? " selected" : "");
    row.dataset.messageId = msg.id;

    const top = document.createElement("div");
    top.className = "message-row-top";

    const route = document.createElement("div");
    route.className = "message-route";
    route.appendChild(document.createTextNode(agentName(msg.from)));
    const arrow = document.createElement("span");
    arrow.className = "message-route-arrow";
    arrow.textContent = "→";
    route.appendChild(arrow);
    route.appendChild(document.createTextNode(agentName(msg.to)));

    const right = document.createElement("div");
    right.className = "message-meta-right";

    const outcome = document.createElement("span");
    outcome.className = `outcome-text outcome-${msg.outcome}`;
    outcome.textContent = msg.outcome;

    const time = document.createElement("span");
    time.className = "mono";
    time.textContent = `#${msg.seq} · ${msg.timestamp}`;

    right.appendChild(outcome);
    right.appendChild(time);
    top.appendChild(route);
    top.appendChild(right);

    const utterance = document.createElement("p");
    utterance.className = "message-utterance";
    utterance.textContent = msg.utterance;

    const foot = document.createElement("div");
    foot.className = "message-foot mono";
    foot.textContent = `${msg.channel} · Epoch ${msg.epoch} · ${msg.digest} · ${msg.boundary}`;

    row.appendChild(top);
    row.appendChild(utterance);
    row.appendChild(foot);

    row.addEventListener("click", () => {
      ui.selectedMessageId = msg.id;
      renderTopology();
      renderFeed();
      renderInspector();
    });

    els.messageFeed.appendChild(row);
  }
}

function makeKv(label, value, isMono = false) {
  const wrap = document.createElement("div");
  wrap.className = "kv-item";
  const k = document.createElement("span");
  k.className = "kv-key";
  k.textContent = label;
  const v = document.createElement("span");
  v.className = "kv-val" + (isMono ? " mono" : "");
  v.textContent = value;
  wrap.appendChild(k);
  wrap.appendChild(v);
  return wrap;
}

function renderInspector() {
  const msg = getSelectedMessage();
  const focusedAgent =
    ui.selectedAgentId !== "all"
      ? ui.state.agents.find((a) => a.id === ui.selectedAgentId)
      : null;

  els.inspectorBody.replaceChildren();

  if (focusedAgent) {
    const agentSec = document.createElement("div");
    agentSec.className = "inspector-section";

    const lbl = document.createElement("h3");
    lbl.className = "section-label";
    lbl.textContent = `Focused Agent · ${focusedAgent.name}`;

    const act = document.createElement("p");
    act.className = "inspector-utterance";
    act.textContent = focusedAgent.currentActivity;

    const grid = document.createElement("div");
    grid.className = "kv-grid";
    grid.appendChild(makeKv("Role", focusedAgent.role));
    grid.appendChild(makeKv("Authority Scope", focusedAgent.authority));
    grid.appendChild(makeKv("Status", focusedAgent.status));
    grid.appendChild(makeKv("Traffic", `${focusedAgent.sentCount} sent · ${focusedAgent.receivedCount} received`, true));

    agentSec.appendChild(lbl);
    agentSec.appendChild(act);
    agentSec.appendChild(grid);
    els.inspectorBody.appendChild(agentSec);
  }

  if (!msg) {
    els.inspectorSub.textContent = "Select any message to inspect authority checks";
    const empty = document.createElement("div");
    empty.className = "inspector-empty";
    empty.textContent = "No exchange selected.";
    els.inspectorBody.appendChild(empty);
    return;
  }

  els.inspectorSub.textContent = `Exchange #${msg.seq} · ${agentName(msg.from)} → ${agentName(msg.to)}`;

  const summarySec = document.createElement("div");
  summarySec.className = "inspector-section";
  const sumLbl = document.createElement("h3");
  sumLbl.className = "section-label";
  sumLbl.textContent = "What Was Communicated";
  const utt = document.createElement("p");
  utt.className = "inspector-utterance";
  utt.textContent = msg.utterance;
  const why = document.createElement("p");
  why.className = "inspector-why";
  why.textContent = msg.why;
  summarySec.appendChild(sumLbl);
  summarySec.appendChild(utt);
  summarySec.appendChild(why);
  els.inspectorBody.appendChild(summarySec);

  const metaSec = document.createElement("div");
  metaSec.className = "inspector-section";
  const metaLbl = document.createElement("h3");
  metaLbl.className = "section-label";
  metaLbl.textContent = "Trust & Protocol Metadata";
  const grid = document.createElement("div");
  grid.className = "kv-grid";
  grid.appendChild(makeKv("Channel", msg.channel, true));
  grid.appendChild(makeKv("Outcome", msg.outcome.toUpperCase(), true));
  grid.appendChild(makeKv("Trust Boundary", msg.boundary));
  grid.appendChild(makeKv("Epoch", `Epoch ${msg.epoch}`, true));
  grid.appendChild(makeKv("Operation Key", msg.operationKey, true));
  grid.appendChild(makeKv("Digest", msg.digest, true));
  metaSec.appendChild(metaLbl);
  metaSec.appendChild(grid);
  els.inspectorBody.appendChild(metaSec);

  const envSec = document.createElement("div");
  envSec.className = "inspector-section";
  const envLbl = document.createElement("h3");
  envLbl.className = "section-label";
  envLbl.textContent = "Signed Wire Envelope";
  const pre = document.createElement("pre");
  pre.className = "envelope-pre";
  pre.textContent = JSON.stringify(
    {
      seq: msg.seq,
      from: msg.from,
      to: msg.to,
      channel: msg.channel,
      epoch: msg.epoch,
      operation_key: msg.operationKey,
      digest: msg.digest,
      payload: msg.payload,
    },
    null,
    2
  );
  envSec.appendChild(envLbl);
  envSec.appendChild(pre);
  els.inspectorBody.appendChild(envSec);
}

function renderAll() {
  if (!ui.state) return;
  renderTopbar();
  renderRoster();
  renderTopology();
  renderFeed();
  renderInspector();
}

function openDispatchModal() {
  els.dispatchError.hidden = true;
  els.dispatchError.textContent = "";
  els.dispatchModal.hidden = false;
  els.taskTitleInput.focus();
}

function closeDispatchModal() {
  els.dispatchModal.hidden = true;
}

// Event bindings
els.scenarioSelect.addEventListener("change", (e) => {
  selectScenario(e.target.value);
});

els.btnPlay.addEventListener("click", () => {
  if (ui.isPlaying) {
    stopPlayback();
  } else {
    if (ui.state?.activeScenario?.isComplete) {
      postStep("reset", true).then(() => startPlayback());
    } else {
      startPlayback();
    }
  }
});

els.btnStep.addEventListener("click", () => {
  stopPlayback();
  postStep("next", true);
});

els.btnPrev.addEventListener("click", () => {
  stopPlayback();
  postStep("prev", true);
});

els.btnReset.addEventListener("click", () => {
  stopPlayback();
  postStep("reset", true);
});

els.btnRevealAll.addEventListener("click", () => {
  stopPlayback();
  postStep("all", true);
});

els.btnAllAgents.addEventListener("click", () => {
  ui.selectedAgentId = "all";
  renderAll();
});

els.categoryTabs.addEventListener("click", (e) => {
  const btn = e.target.closest(".tab-btn");
  if (!btn) return;
  ui.selectedCategory = btn.dataset.category;
  updateCategoryTabs();
  renderFeed();
});

els.messageSearch.addEventListener("input", (e) => {
  ui.searchQuery = e.target.value;
  renderFeed();
});

els.btnOpenDispatch.addEventListener("click", openDispatchModal);
els.btnCloseDispatch.addEventListener("click", closeDispatchModal);
els.btnCancelDispatch.addEventListener("click", closeDispatchModal);

els.dispatchModal.addEventListener("click", (e) => {
  if (e.target === els.dispatchModal) closeDispatchModal();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !els.dispatchModal.hidden) {
    closeDispatchModal();
  }
});

els.dispatchForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const title = els.taskTitleInput.value.trim();
  const goal = els.taskGoalInput.value.trim();
  if (!title) {
    els.dispatchError.textContent = "Please enter a task title.";
    els.dispatchError.hidden = false;
    return;
  }

  try {
    stopPlayback();
    const data = await fetchJson("/api/tasks", {
      method: "POST",
      body: JSON.stringify({ title, goal }),
    });
    els.taskTitleInput.value = "";
    els.taskGoalInput.value = "";
    ui.selectedAgentId = "all";
    ui.selectedCategory = "all";
    ui.searchQuery = "";
    els.messageSearch.value = "";
    updateCategoryTabs();
    closeDispatchModal();
    applyServerState(data, true);
    startPlayback();
  } catch (err) {
    els.dispatchError.textContent = err.message || "Failed to dispatch task.";
    els.dispatchError.hidden = false;
  }
});

loadState().catch((err) => {
  els.liveUtterance.textContent = `Failed to load agent network state: ${err.message}`;
});
