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

function validate(record) {
  if (!record || Object.keys(record).sort().join(",") !== "intent,request,session" ||
      typeof record.intent !== "string" || !/^[0-9a-f-]{36}$/.test(record.intent) ||
      typeof record.session !== "string" || !record.session || typeof record.request !== "object" || !record.request ||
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
