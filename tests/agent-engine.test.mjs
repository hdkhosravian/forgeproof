import test from "node:test";
import assert from "node:assert/strict";
import {
  AGENTS,
  AgentConversationEngine,
  buildCustomScenario,
  deriveAgentStates,
  deriveCommunicationEdges,
  filterMessages,
} from "../lib/agent-engine.mjs";

test("engine initializes with 8 trust-separated agents and populated initial messages", () => {
  const engine = new AgentConversationEngine();
  const snap = engine.getSnapshot();

  assert.equal(snap.agents.length, 8);
  assert.equal(AGENTS.length, 8);
  assert.equal(snap.activeScenario.id, "verified-delivery");
  assert.equal(snap.messages.length, 4);
  assert.equal(snap.activeScenario.isComplete, false);
  assert.ok(snap.edges.length >= 3);
});

test("stepNext and stepPrev advance and rewind conversation cleanly", () => {
  const engine = new AgentConversationEngine();
  const before = engine.getSnapshot();
  const stepped = engine.stepNext();
  assert.equal(stepped.messages.length, before.messages.length + 1);
  assert.equal(stepped.latestMessageId, stepped.messages[stepped.messages.length - 1].id);

  const rewound = engine.stepPrev();
  assert.equal(rewound.messages.length, before.messages.length);

  const reset = engine.reset();
  assert.equal(reset.messages.length, 1);

  const all = engine.revealAll();
  assert.equal(all.activeScenario.isComplete, true);
  assert.equal(all.messages.length, all.activeScenario.totalSteps);
});

test("deriveAgentStates reflects active talking agents and blocked holds accurately", () => {
  const engine = new AgentConversationEngine();
  engine.selectScenario("contradiction-hold", 5);
  const snap = engine.getSnapshot();

  const verifier = snap.agents.find((a) => a.id === "verifier");
  const controller = snap.agents.find((a) => a.id === "controller");
  const mailbox = snap.agents.find((a) => a.id === "mailbox");

  assert.equal(verifier.status, "blocked");
  assert.equal(controller.status, "blocked");
  assert.match(verifier.currentActivity, /CONTRADICTION_HOLD/i);
  assert.equal(mailbox.status, "idle");
  assert.equal(mailbox.sentCount, 0);
  assert.equal(mailbox.receivedCount, 0);
});

test("deriveCommunicationEdges marks only the latest edge as active and aggregates counts", () => {
  const engine = new AgentConversationEngine();
  engine.selectScenario("verified-delivery", 6);
  const snap = engine.getSnapshot();
  const edges = deriveCommunicationEdges(snap.messages);

  const activeEdges = edges.filter((e) => e.isActive);
  assert.equal(activeEdges.length, 1);
  assert.equal(activeEdges[0].from, "solver");
  assert.equal(activeEdges[0].to, "controller");
});

test("filterMessages filters by agent, category, and free-text query", () => {
  const engine = new AgentConversationEngine();
  const full = engine.revealAll();

  const verifierOnly = filterMessages(full.messages, { agentId: "verifier" });
  assert.ok(verifierOnly.length > 0);
  assert.ok(verifierOnly.every((m) => m.from === "verifier" || m.to === "verifier"));

  const verifications = filterMessages(full.messages, { category: "verification" });
  assert.ok(verifications.length > 0);
  assert.ok(verifications.every((m) => m.category === "verification"));

  const ed25519Matches = filterMessages(full.messages, { query: "ed25519" });
  assert.ok(ed25519Matches.length >= 1);

  const zeroMatches = filterMessages(full.messages, { query: "nonexistent-token-xyz" });
  assert.equal(zeroMatches.length, 0);
});

test("dispatchCustomTask builds a valid multi-agent workflow for arbitrary user input", () => {
  const custom = buildCustomScenario("Harden webhook replay check", "Reject duplicate delivery nonces");
  assert.equal(custom.messages.length, 9);
  assert.equal(custom.messages[0].from, "owner");
  assert.equal(custom.messages[custom.messages.length - 1].to, "owner");

  const engine = new AgentConversationEngine();
  const snap = engine.dispatchCustomTask("Rotate build signing key", "Enforce fresh epoch lease");
  assert.equal(snap.activeScenario.title, "Rotate build signing key");
  assert.equal(snap.messages.length, 1);
  assert.equal(snap.scenarios[0].custom, true);

  const states = deriveAgentStates(snap.messages);
  const owner = states.find((a) => a.id === "owner");
  assert.equal(owner.status, "talking");
});
