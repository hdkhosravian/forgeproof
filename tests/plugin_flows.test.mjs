// Plugin composer, recovery and typed-error checks that need neither the OpenCode binary nor a TTY.
// Run through tests/test_audit_fix2_plugin_transport.py (or `node --test tests/plugin_flows.test.mjs`).
import test from "node:test"
import assert from "node:assert/strict"
import { mkdtempSync, realpathSync, readdirSync, readFileSync, existsSync, chmodSync, rmSync } from "node:fs"
import { createServer } from "node:net"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { ControllerError, parseResponse, isTerminal } from "../plugin/forgeproof/controller.mjs"
import { createFlows, parseComposerText, decodePaste, socketAvailable, UNSUPPORTED } from "../plugin/forgeproof/flows.mjs"
import { readPending, readAction, persistPending, finishPending } from "../plugin/forgeproof/intent.mjs"

const TASK = "a".repeat(32)
const temp = () => realpathSync(mkdtempSync(join(tmpdir(), "fp-")))
const names = (dir, prefix) => readdirSync(dir).filter((name) => name.startsWith(prefix))

// A fake controller: records every call; `plan` decides the outcome of each.
function fake(plan = () => ({})) {
  const calls = []
  const call = async (args, data) => { calls.push({ args, data }); return await plan(args, data, calls.length) }
  return { calls, call }
}

function setup(plan, extra = {}) {
  const stateDir = temp()
  const native = []
  const controller = fake(plan)
  const flows = createFlows({
    options: { stateDir },
    call: controller.call,
    createSession: async () => { native.push("session.create"); return "ses_1" },
    navigate: (id) => native.push(`navigate:${id}`),
    ...extra,
  })
  return { stateDir, native, controller, flows }
}

const unavailable = () => { throw new ControllerError("UNAVAILABLE", "controller unavailable") }

test("typed controller answers: only UNAVAILABLE-like failures are retryable", () => {
  const body = (document) => JSON.stringify(document)
  for (const code of ["STALE_VERSION", "CONFLICT", "DENIED", "INVALID"]) {
    assert.throws(() => parseResponse(body({ ok: false, error: "request denied", code }), 2), (e) => e.code === code && isTerminal(e))
  }
  for (const output of ["", "not json", body({ ok: false, error: "x" }), body({ ok: false, code: "SURPRISE" }),
                        body({ ok: false, code: "UNAVAILABLE" }), body({ ok: true, result: {} })]) {
    assert.throws(() => parseResponse(output, 2), (e) => e.code === "UNAVAILABLE" && !isTerminal(e), output)
  }
  assert.deepEqual(parseResponse(body({ ok: true, result: { task: TASK } }), 0), { task: TASK })
  assert.equal(isTerminal(new Error("spawn failed")), false)
})

test("home composer: intent is durable before the controller sees it, no native prompt, duplicate Enter submits once", async () => {
  let seenOnDisk
  const { stateDir, native, controller, flows } = setup(async (args) => {
    seenOnDisk = await readPending(stateDir)
    return { task: TASK }
  })
  const results = await Promise.all([flows.submitHome("fix the thing"), flows.submitHome("fix the thing")])
  assert.deepEqual(results.sort(), ["accepted", "ignored"])
  assert.equal(controller.calls.length, 1)
  assert.equal(controller.calls[0].args[0], "submit")
  assert.equal(seenOnDisk.intent, controller.calls[0].args[2])
  assert.equal(seenOnDisk.request.text, "fix the thing")
  assert.equal(await readPending(stateDir), null)
  // Only a presentation session is created and navigated to; the flow has no handle to any native prompt API.
  assert.deepEqual(native, ["session.create", "navigate:ses_1"])
  assert.equal(await flows.submitHome("   "), "ignored")
})

test("home composer: lost acknowledgement then a fresh process resends the original intent once more", async () => {
  const first = setup(unavailable)
  assert.equal(await first.flows.submitHome("original"), "pending")
  const pending = await readPending(first.stateDir)
  assert.equal(pending.request.text, "original")
  // A new process: new flows object, same state directory, controller now reachable.
  const second = fake(async () => ({ task: TASK }))
  const restarted = createFlows({ options: { stateDir: first.stateDir }, call: second.call, createSession: async () => { throw Error("no new session on recovery") } })
  assert.equal(await restarted.recoverHome(), "accepted")
  assert.equal(second.calls.length, 1)
  assert.equal(second.calls[0].args[2], pending.intent)
  assert.deepEqual(second.calls[0].data, pending.request)
  assert.equal(await readPending(first.stateDir), null)
  assert.equal(names(first.stateDir, "ack-").length, 1)
  // Another intent cannot replace an unacknowledged one.
  const blocked = setup(unavailable)
  await blocked.flows.submitHome("one")
  assert.equal(await blocked.flows.submitHome("two"), "pending")
  assert.equal((await readPending(blocked.stateDir)).request.text, "one")
})

test("home composer: a terminal rejection is recorded and cleared, never silently dropped or retried forever", async () => {
  const { stateDir, controller, flows } = setup(() => { throw new ControllerError("DENIED", "controller denied") })
  assert.equal(await flows.submitHome("secret request"), "rejected")
  assert.equal(await readPending(stateDir), null)
  const [record] = names(stateDir, "rejected-")
  const saved = JSON.parse(readFileSync(join(stateDir, record), "utf8"))
  assert.equal(saved.code, "DENIED")
  assert.equal(saved.record.request.text, "secret request")
  assert.equal(await flows.recoverHome(), "none")
  assert.equal(controller.calls.length, 1)
})

test("composer text: multiline, paste and unsupported attachment kinds", () => {
  assert.deepEqual(parseComposerText("/steer line one\nline two"), { op: "steer", value: "line one\nline two" })
  assert.deepEqual(parseComposerText("/new   first\n\nsecond"), { op: "new", value: "first\n\nsecond" })
  assert.deepEqual(parseComposerText(" /cancel \n"), { op: "cancel", value: "" })
  assert.equal(parseComposerText("  \n "), null)
  for (const text of ["/steer", "/steer   ", "hello", "/cancel now", "/steer a\u0000b", "/steer a\u001bb", "/attach ./image.png", "/steer a\u007fb"]) {
    assert.deepEqual(parseComposerText(text), { error: UNSUPPORTED }, JSON.stringify(text))
  }
  assert.equal(decodePaste(Buffer.from("/steer a\r\nb\rc\n")), "/steer a\nb\nc\n")
  assert.equal(decodePaste(Buffer.from("héllo ✓")), "héllo ✓")
  for (const bytes of [Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from([0xff, 0xfe]), Buffer.from("a\u0000b"), Buffer.alloc(0)]) {
    assert.throws(() => decodePaste(bytes))
  }
})

async function enrolled(plan) {
  const context = setup(plan)
  const record = await persistPending(context.stateDir, "ses_1", "request")
  await finishPending(context.stateDir, record.intent, TASK)
  return { ...context, session: context.flows.session("ses_1") }
}

test("session composer: steer and cancel record intent and version first, replay once, and clear on success", async () => {
  let onDisk
  const context = await enrolled(async (args) => {
    if (args[0] === "status") return { version: 3 }
    onDisk = await readAction(context.stateDir, "ses_1")
    return {}
  })
  const first = await context.session.send("/steer line one\nline two")
  assert.equal(first.clear, true)
  const calls = context.controller.calls.filter((c) => c.args[0] === "action")
  assert.equal(calls.length, 1)
  assert.deepEqual(calls[0].data, { task: TASK, intent: onDisk.intent, expected_version: 3, text: "line one\nline two" })
  assert.equal(await readAction(context.stateDir, "ses_1"), null)
  assert.deepEqual(await context.session.retry(), {})
  assert.equal(context.controller.calls.filter((c) => c.args[0] === "action").length, 1)
  assert.deepEqual(await context.session.send("   "), {})
  assert.equal((await context.session.send("/steer a\u0000b")).message, UNSUPPORTED)
  assert.equal((await context.session.send("not a command")).message, UNSUPPORTED)
})

test("a pending action survives transient failure and is resent unchanged, with no second action recorded", async () => {
  let mode = "down"
  const context = await enrolled(async (args) => {
    if (args[0] === "status") return { version: 7 }
    if (mode === "down") throw new ControllerError("UNAVAILABLE", "controller unavailable")
    return {}
  })
  const first = await context.session.send("/cancel")
  assert.match(first.message, /pending or unavailable/)
  const pending = await readAction(context.stateDir, "ses_1")
  assert.equal(pending.expected_version, 7)
  // Still down: retry keeps it, and a new command does not create a second action.
  assert.match((await context.session.retry()).message, /pending/)
  assert.match((await context.session.send("/steer other")).message, /pending/)
  assert.deepEqual(await readAction(context.stateDir, "ses_1"), pending)
  mode = "up"
  const fresh = createFlows({ options: { stateDir: context.stateDir }, call: context.controller.call, createSession: async () => "x" }).session("ses_1")
  assert.equal((await fresh.retry()).message, "Recovered fixture action")
  const sent = context.controller.calls.filter((c) => c.args[0] === "action").map((c) => c.data.intent)
  assert.deepEqual([...new Set(sent)], [pending.intent])
  assert.equal(await readAction(context.stateDir, "ses_1"), null)
})

test("a stale or conflicting action is surfaced, recorded and discarded instead of retrying forever", async () => {
  for (const code of ["STALE_VERSION", "CONFLICT", "DENIED"]) {
    let rejectNext = true
    const context = await enrolled(async (args) => {
      if (args[0] === "status") return { version: 1 }
      if (rejectNext) throw new ControllerError(code, "controller denied")
      return {}
    })
    const result = await context.session.send("/steer too late")
    assert.match(result.message, new RegExp(`rejected \\(${code}\\)`))
    assert.notEqual(result.clear, true)
    assert.equal(await readAction(context.stateDir, "ses_1"), null)
    const [record] = names(context.stateDir, "action-rejected-")
    const saved = JSON.parse(readFileSync(join(context.stateDir, record), "utf8"))
    assert.equal(saved.code, code)
    assert.equal(saved.record.text, "too late")
    // Nothing is replayed on reopen, and the user can issue a fresh action.
    assert.deepEqual(await context.session.retry(), {})
    rejectNext = false
    assert.equal((await context.session.send("/steer too late")).clear, true)
  }
})

test("an action bound to a different task is rejected as INVALID, not retried", async () => {
  const context = await enrolled(async () => ({ version: 1 }))
  const { persistAction } = await import("../plugin/forgeproof/intent.mjs")
  await persistAction(context.stateDir, "ses_1", "b".repeat(32), "cancel", 1)
  const result = await context.session.retry()
  assert.match(result.message, /rejected \(INVALID\)/)
  assert.equal(await readAction(context.stateDir, "ses_1"), null)
  assert.equal(names(context.stateDir, "action-rejected-").length, 1)
})

test("transcript: a fresh process replays everything committed while it was stopped, paging included", async () => {
  const events = Array.from({ length: 45 }, (_, i) => ({ sequence: i + 1, record: { body: { history: [{ text: `event ${i + 1}` }] } } }))
  const replays = []
  const context = await enrolled(async (args) => {
    const cursor = Number(args[args.indexOf("--cursor") + 1])
    replays.push(cursor)
    const page = events.filter((e) => e.sequence > cursor).slice(0, 20)
    return { events: page, cursor: page.length ? page.at(-1).sequence : cursor, has_more: page.length === 20 }
  })
  const fresh = await context.session.refresh()
  assert.equal(fresh.lines.length, 45)
  assert.equal(fresh.lines.at(-1), "45: event 45")
  assert.deepEqual(replays, [0, 20, 40])
  events.push({ sequence: 46, record: { body: { text: "later\u001b[31m" } } })
  assert.deepEqual((await context.session.refresh()).lines.slice(-2), ["45: event 45", "46: later [31m"])
  // Unavailable controller: reported, not crashed, and no lines are invented.
  const down = await enrolled(unavailable)
  assert.deepEqual(await down.session.refresh(), { error: "Transcript unavailable" })
  assert.deepEqual(await createFlows({ options: { stateDir: temp() }, call: unavailable, createSession: async () => "x" }).session("nobody").refresh(), { error: "Transcript unavailable" })
})

test("availability indicator follows the socket: available, then disconnected when the service vanishes", async () => {
  const directory = temp()
  const path = join(directory, "c.sock")
  assert.equal(await socketAvailable(path), false)
  const server = createServer((connection) => connection.end())
  await new Promise((done) => server.listen(path, done))
  chmodSync(path, 0o600)
  assert.equal(await socketAvailable(path), true)
  chmodSync(path, 0o666)
  assert.equal(await socketAvailable(path), false)
  chmodSync(path, 0o600)
  assert.equal(await socketAvailable("relative.sock"), false)
  await new Promise((done) => server.close(done))
  assert.equal(await socketAvailable(path), false)
  rmSync(directory, { recursive: true, force: true })
})

// End to end against a real fixture server (started by the Python driver); skipped when run standalone.
const live = process.env.FP_SOCKET ? test : test.skip
live("live controller: stale action gets STALE_VERSION and is discarded; fresh process recovers a steer made while stopped", async () => {
  const { callController } = await import("../plugin/forgeproof/controller.mjs")
  const options = { socket: process.env.FP_SOCKET, stateDir: process.env.FP_STATE, python: process.env.FP_PYTHON, pythonpath: process.env.FP_PYTHONPATH }
  const flows = createFlows({ options, createSession: async () => "ses_live", navigate: () => {} })
  assert.equal(await flows.submitHome("live fixture task"), "accepted")
  const session = flows.session("ses_live")
  assert.match((await session.send("/steer first")).message, /recorded/)
  // Another client advances the task; our next action is built from fresh status, so make a stale one by hand.
  const { persistAction, lookupSession } = await import("../plugin/forgeproof/intent.mjs")
  const task = await lookupSession(options.stateDir, "ses_live")
  await persistAction(options.stateDir, "ses_live", task, "steer", 0, "built on version zero")
  const stale = await session.retry()
  assert.match(stale.message, /rejected \(STALE_VERSION\)/)
  assert.equal(await readAction(options.stateDir, "ses_live"), null)
  // Missed while stopped: a steer applied by another process, then a brand-new session object sees it.
  const status = await callController(options, ["status", "--task", task])
  await callController(options, ["action", "--action", "steer"], { task, intent: "other-process", expected_version: status.version, text: "while stopped" })
  const lines = (await flows.session("ses_live").refresh()).lines
  assert.ok(lines.some((line) => line.includes("while stopped")), lines.join("|"))
  // Cancel, then a conflicting second cancel is terminal rather than retried.
  assert.match((await session.send("/cancel")).message, /canceled/)
  assert.match((await session.send("/cancel")).message, /rejected \((CONFLICT|STALE_VERSION)\)/)
  assert.equal(await readAction(options.stateDir, "ses_live"), null)
})
