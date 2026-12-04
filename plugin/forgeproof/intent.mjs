// Fixture-only durable pending submission, stored outside the candidate checkout.
import { constants } from "node:fs"
import { lstat, open, realpath, link, unlink } from "node:fs/promises"
import { join, resolve } from "node:path"
import { randomUUID } from "node:crypto"

async function directory(path) {
  if (typeof path !== "string" || !path.startsWith("/") || typeof process.getuid !== "function") throw Error("unsafe state directory")
  const absolute = resolve(path)
  const stat = await lstat(absolute)
  if (await realpath(absolute) !== absolute || !stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) throw Error("unsafe state directory")
  return absolute
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
const ACK_RE = /^ack-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$/

function validate(record) {
  if (!record || Object.keys(record).sort().join(",") !== "intent,request,session" ||
      typeof record.intent !== "string" || !UUID_RE.test(record.intent) ||
      typeof record.session !== "string" || !record.session || record.session.length > 512 ||
      typeof record.request !== "object" || !record.request ||
      Object.keys(record.request).sort().join(",") !== "criteria,repository,route,scope,text" ||
      typeof record.request.text !== "string" || !record.request.text ||
      record.request.repository !== "fixture" || record.request.route !== "fake" ||
      JSON.stringify(record.request.scope) !== '["next_integer.py"]' || JSON.stringify(record.request.criteria) !== '["successor"]') throw Error("invalid pending intent")
  return record
}

export async function readPending(path) {
  const root = await directory(path)
  try {
    const handle = await open(join(root, "pending.json"), constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      const stat = await handle.stat()
      if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) || stat.size > 65536) throw Error("unsafe pending intent")
      return validate(JSON.parse(await handle.readFile("utf8")))
    } finally { await handle.close() }
  } catch (error) {
    if (error.code === "ENOENT") return null
    throw error
  }
}

export async function persistPending(path, session, text) {
  const root = await directory(path)
  const record = validate({ intent: randomUUID(), session, request: {
    repository: "fixture", text, scope: ["next_integer.py"], criteria: ["successor"], route: "fake",
  } })
  if (Buffer.byteLength(JSON.stringify(record), "utf8") > 65536) throw Error("fixture request too large")
  const temp = join(root, `.intent-${randomUUID()}`)
  const handle = await open(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  try {
    await handle.writeFile(JSON.stringify(record))
    await handle.sync()
  } finally { await handle.close() }
  try {
    await link(temp, join(root, "pending.json"))
    const dir = await open(root, constants.O_RDONLY | constants.O_DIRECTORY)
    try { await dir.sync() } finally { await dir.close() }
  } finally { await unlink(temp) }
  return record
}

export async function finishPending(path, intent, task) {
  if (typeof task !== "string" || !/^[0-9a-f]{32}$/.test(task)) throw Error("invalid acknowledged task")
  const root = await directory(path)
  const current = await readPending(root)
  if (!current || current.intent !== intent) throw Error("pending intent changed")
  // Retain a durable record of the acknowledged intent before removing pending.
  const completed = join(root, `completed-${intent}.json`)
  try {
    await link(join(root, "pending.json"), completed)
  } catch (error) {
    if (error.code !== "EEXIST") throw error
    const handle = await open(completed, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      const stat = await handle.stat()
      if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) || stat.size > 65536 ||
          JSON.stringify(validate(JSON.parse(await handle.readFile("utf8")))) !== JSON.stringify(current)) throw Error("completed intent conflict")
    } finally { await handle.close() }
  }
  const acknowledgement = join(root, `ack-${intent}.json`)
  const data = JSON.stringify({ intent, task, session: current.session })
  const tempAck = join(root, `.ack-${randomUUID()}`)
  const writer = await open(tempAck, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  try { await writer.writeFile(data); await writer.sync() } finally { await writer.close() }
  try {
    try {
      await link(tempAck, acknowledgement)
    } catch (error) {
      if (error.code !== "EEXIST") throw error
      const handle = await open(acknowledgement, constants.O_RDONLY | constants.O_NOFOLLOW)
      try {
        const stat = await handle.stat()
        if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) || stat.size > 65536 || await handle.readFile("utf8") !== data) throw Error("acknowledgement conflict")
      } finally { await handle.close() }
    }
  } finally { await unlink(tempAck) }
  const dir = await open(root, constants.O_RDONLY | constants.O_DIRECTORY)
  try {
    await dir.sync()
    await unlink(join(root, "pending.json"))
    await dir.sync()
  } finally { await dir.close() }
}

// Session actions are separate from home submissions and scoped by a hash of the
// native session identity; neither file names nor request text grant authority.
async function actionName(session) {
  if (typeof session !== "string" || !session || session.length > 512) throw Error("invalid session")
  const { createHash } = await import("node:crypto")
  return `action-${createHash("sha256").update(session).digest("hex")}.json`
}

async function readPrivate(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW)
  try {
    const stat = await handle.stat()
    if (!stat.isFile() || stat.uid !== process.getuid() || (stat.mode & 0o077) || stat.size > 65536) throw Error("unsafe fixture record")
    return JSON.parse(await handle.readFile("utf8"))
  } finally { await handle.close() }
}

function validAction(value, session) {
  if (!value || Object.keys(value).sort().join(",") !== "expected_version,intent,op,session,task,text" ||
      value.session !== session || typeof value.intent !== "string" || !UUID_RE.test(value.intent) ||
      typeof value.task !== "string" || !/^[0-9a-f]{32}$/.test(value.task) ||
      !Number.isSafeInteger(value.expected_version) || value.expected_version < 0 ||
      !["steer", "cancel"].includes(value.op) || typeof value.text !== "string" ||
      (value.op === "steer" ? !value.text : !!value.text)) throw Error("invalid fixture action")
  return value
}

export async function lookupSession(path, session) {
  const root = await directory(path)
  const { readdir } = await import("node:fs/promises")
  const matches = []
  for (const name of await readdir(root)) {
    if (!ACK_RE.test(name)) continue
    const ack = await readPrivate(join(root, name))
    if (ack?.session === session && typeof ack.task === "string" && /^[0-9a-f]{32}$/.test(ack.task) &&
        typeof ack.intent === "string" && name === `ack-${ack.intent}.json`) matches.push(ack.task)
  }
  if (matches.length !== 1) throw Error("session is not uniquely enrolled")
  return matches[0]
}

export async function readAction(path, session) {
  const root = await directory(path)
  try { return validAction(await readPrivate(join(root, await actionName(session))), session) }
  catch (error) { if (error.code === "ENOENT") return null; throw error }
}

export async function persistAction(path, session, task, op, version, text = "") {
  const root = await directory(path)
  const value = validAction({ intent: randomUUID(), session, task, op, expected_version: version, text }, session)
  const data = JSON.stringify(value)
  if (Buffer.byteLength(data, "utf8") > 65536) throw Error("fixture action too large")
  const temp = join(root, `.action-${randomUUID()}`)
  const handle = await open(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  try { await handle.writeFile(data); await handle.sync() } finally { await handle.close() }
  try {
    await link(temp, join(root, await actionName(session)))
    const dir = await open(root, constants.O_RDONLY | constants.O_DIRECTORY)
    try { await dir.sync() } finally { await dir.close() }
  } finally { await unlink(temp) }
  return value
}

export async function finishAction(path, action) {
  const root = await directory(path)
  const current = await readAction(root, action.session)
  if (!current || JSON.stringify(current) !== JSON.stringify(action)) throw Error("fixture action changed")
  const source = join(root, await actionName(action.session))
  const receipt = join(root, `action-done-${action.intent}.json`)
  try { await link(source, receipt) }
  catch (error) {
    if (error.code !== "EEXIST" || JSON.stringify(await readPrivate(receipt)) !== JSON.stringify(current)) throw error
  }
  const dir = await open(root, constants.O_RDONLY | constants.O_DIRECTORY)
  try { await dir.sync(); await unlink(source); await dir.sync() } finally { await dir.close() }
}

// Terminal controller answers (STALE_VERSION, CONFLICT, DENIED, INVALID): keep the full request in a durable
// rejection record, then clear the pending file so it is neither retried forever nor silently lost.
async function writeOutcome(root, name, document) {
  const data = JSON.stringify(document)
  const temp = join(root, `.outcome-${randomUUID()}`)
  const handle = await open(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  try { await handle.writeFile(data); await handle.sync() } finally { await handle.close() }
  try {
    try { await link(temp, join(root, name)) }
    catch (error) { // A crash after this point replays the same terminal answer: keep the first record.
      if (error.code !== "EEXIST" || (await readPrivate(join(root, name))).intent !== document.intent) throw error
    }
  } finally { await unlink(temp) }
}

async function clear(root, source) {
  const dir = await open(root, constants.O_RDONLY | constants.O_DIRECTORY)
  try { await dir.sync(); await unlink(source); await dir.sync() } finally { await dir.close() }
}

const TERMINAL = ["STALE_VERSION", "CONFLICT", "DENIED", "INVALID"]

export async function rejectPending(path, intent, code) {
  if (!TERMINAL.includes(code)) throw Error("not a terminal outcome")
  const root = await directory(path)
  const current = await readPending(root)
  if (!current || current.intent !== intent) throw Error("pending intent changed")
  await writeOutcome(root, `rejected-${intent}.json`, { intent, outcome: "rejected", code, record: current })
  await clear(root, join(root, "pending.json"))
}

export async function rejectAction(path, action, code) {
  if (!TERMINAL.includes(code)) throw Error("not a terminal outcome")
  const root = await directory(path)
  const current = await readAction(root, action.session)
  if (!current || JSON.stringify(current) !== JSON.stringify(action)) throw Error("fixture action changed")
  await writeOutcome(root, `action-rejected-${action.intent}.json`, { intent: action.intent, outcome: "rejected", code, record: current })
  await clear(root, join(root, await actionName(action.session)))
}
