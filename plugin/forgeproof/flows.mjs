// Fixture composer and transcript logic with no OpenCode or UI dependency, so it can be tested under plain node.
import { lstat, realpath } from "node:fs/promises"
import { dirname, resolve } from "node:path"
import { createConnection } from "node:net"
import {
  persistPending, readPending, finishPending, rejectPending,
  lookupSession, persistAction, readAction, finishAction, rejectAction,
} from "./intent.mjs"
import { callController, isTerminal } from "./controller.mjs"

const CONTROL = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/
export const UNSUPPORTED = "Unsupported action or attachment"

// This availability indicator is not an authenticated controller session.
export async function socketAvailable(path) {
  try {
    if (!path || !path.startsWith("/") || typeof process.getuid !== "function") return false
    const parent = dirname(resolve(path))
    const [directory, socket] = await Promise.all([lstat(parent), lstat(path)])
    if (await realpath(parent) !== parent || !directory.isDirectory() || !socket.isSocket() ||
        directory.uid !== process.getuid() || socket.uid !== process.getuid() ||
        (directory.mode & 0o077) !== 0 || (socket.mode & 0o077) !== 0) return false
    return await new Promise((done) => {
      const client = createConnection({ path })
      const timer = setTimeout(() => { client.destroy(); done(false) }, 500)
      client.once("connect", () => { clearTimeout(timer); client.destroy(); done(true) })
      client.once("error", () => { clearTimeout(timer); done(false) })
    })
  } catch {
    return false
  }
}

// null: nothing to do (blank). {error}: unsupported text. {op, value}: an explicit fixture action.
export function parseComposerText(text) {
  if (!text.trim()) return null
  const match = /^\/(steer|new)(?:[ \t]+)([\s\S]*\S[\s\S]*)$/.exec(text)
  const op = text.trim() === "/cancel" ? "cancel" : text.trim() === "/packet" ? "packet" : match?.[1]
  if (!op || CONTROL.test(text)) return { error: UNSUPPORTED }
  return { op, value: match?.[2] ?? "" }
}

// Pasted UTF-8 text only; line breaks are normalised, anything binary or control-laden is an unsupported attachment.
export function decodePaste(bytes) {
  const pasted = new TextDecoder("utf-8", { fatal: true }).decode(bytes).replace(/\r\n?/g, "\n")
  if (!pasted || CONTROL.test(pasted)) throw Error("unsupported attachment")
  return pasted
}

export function formatEvent(event) {
  const body = event.record?.body
  const last = Array.isArray(body?.history) ? body.history.at(-1) : null
  const text = last?.text ?? (typeof body?.text === "string" ? body.text : event.record?.type)
  if (!Number.isSafeInteger(event.sequence) || typeof text !== "string") throw Error("invalid event")
  return `${event.sequence}: ${text.replace(/[\x00-\x09\x0b-\x1f\x7f]/g, " ")}`
}

export function createFlows({ options, call, createSession, navigate = () => {}, notify = () => {} }) {
  const dir = options?.stateDir
  call = call ?? ((args, data) => callController(options, args, data))
  let homeBusy = false

  async function transmit(record) {
    try {
      const response = await call(["submit", "--intent", record.intent, "--request-stdin"], record.request)
      await finishPending(dir, record.intent, response.task)
    } catch (error) {
      if (!isTerminal(error)) throw error
      await rejectPending(dir, record.intent, error.code)
      notify(`Fixture request rejected (${error.code})`)
      return "rejected"
    }
    notify("Fixture task accepted")
    navigate(record.session)
    return "accepted"
  }

  async function newSession(text) {
    if (await readPending(dir)) throw Error("pending submission")
    const session = await createSession()
    if (typeof session !== "string") throw Error("session unavailable")
    const record = await persistPending(dir, session, text)
    notify("Submitting fixture task…")
    return await transmit(record)
  }

  async function submitHome(text) {
    if (homeBusy || !text.trim()) return "ignored"
    homeBusy = true
    try { return await newSession(text) }
    catch { notify("Pending or disconnected; restart to retry"); return "pending" }
    finally { homeBusy = false }
  }

  async function recoverHome() {
    if (homeBusy) return "ignored"
    homeBusy = true
    try {
      const pending = await readPending(dir)
      if (!pending) return "none"
      notify("Recovering fixture task…")
      return await transmit(pending)
    } catch { notify("Pending or disconnected; restart to retry"); return "pending" }
    finally { homeBusy = false }
  }

  function session(id) {
    let working = false
    let polling = false
    let cursor = 0
    let lines = []

    async function transmitAction(action) {
      const params = { task: action.task, intent: action.intent, expected_version: action.expected_version }
      if (action.op === "steer") params.text = action.text
      try {
        await call(["action", "--action", action.op], params)
        await finishAction(dir, action)
      } catch (error) {
        if (!isTerminal(error)) throw error
        await rejectAction(dir, action, error.code)
        return error.code
      }
      return null
    }

    const rejected = (code) => ({ message: `Action rejected (${code}); state changed, re-issue it` })

    async function retryPending() {
      const pending = await readAction(dir, id)
      if (!pending) return null
      if (await lookupSession(dir, id) !== pending.task) {
        await rejectAction(dir, pending, "INVALID")
        return rejected("INVALID")
      }
      const code = await transmitAction(pending)
      return code ? rejected(code) : { message: "Recovered fixture action", refresh: true }
    }

    // Resend a pending action with its original intent and expected version.
    async function retry() {
      if (working) return {}
      working = true
      try { return (await retryPending()) ?? {} }
      catch { return { message: "Action pending; restart to retry" } }
      finally { working = false }
    }

    async function packet(task) {
      const { recipient, builderId, builderKey, excludedKeys } = options
      if (typeof recipient !== "string" || !recipient || typeof builderId !== "string" || !builderId ||
          typeof builderKey !== "string" || !/^[0-9a-f]{64}$/.test(builderKey) ||
          !Array.isArray(excludedKeys) || !excludedKeys.length ||
          excludedKeys.some((key) => !/^[0-9a-f]{64}$/.test(key))) throw Error("fixture trust unavailable")
      const args = ["fetch", "--task", task, "--recipient", recipient, "--builder-id", builderId, "--builder-key", builderKey]
      for (const key of excludedKeys) args.push("--excluded-key", key)
      const bundle = await call(args)
      const manifest = JSON.parse(Buffer.from(bundle.manifest, "base64").toString("utf8"))
      if (manifest.body?.task !== task || typeof manifest.body?.subject !== "string" ||
          typeof manifest.body?.tree !== "string") throw Error("packet mismatch")
      return `Verified fixture packet at fetch: subject ${manifest.body.subject}\nTree ${manifest.body.tree}`
    }

    // Returns {message?, clear?, packet?, refresh?}; the caller owns the editor and view.
    async function send(text) {
      if (working) return {}
      const parsed = parseComposerText(text)
      if (!parsed) return {}
      if (parsed.error) return { message: parsed.error }
      working = true
      try {
        const task = await lookupSession(dir, id)
        // An unacknowledged action is resent unchanged before any new one can be recorded.
        if (await readAction(dir, id)) return (await retryPending()) ?? {}
        if (parsed.op === "packet") return { packet: await packet(task), clear: true, message: "Fixture packet verified" }
        if (parsed.op === "new") {
          const outcome = await newSession(parsed.value)
          return outcome === "accepted" ? {} : { message: "Action rejected (see notice)" }
        }
        const status = await call(["status", "--task", task])
        const action = await persistAction(dir, id, task, parsed.op, status.version, parsed.value)
        const code = await transmitAction(action)
        if (code) return rejected(code)
        return { clear: true, refresh: true, message: parsed.op === "cancel" ? "Fixture task canceled" : "Fixture steering recorded" }
      } catch {
        return { message: "Action pending or unavailable", packet: parsed.op === "packet" ? "" : undefined }
      } finally { working = false }
    }

    // Replays committed events after the last seen cursor; a fresh process starts from 0 and recovers everything.
    async function refresh() {
      if (polling) return null
      polling = true
      try {
        const task = await lookupSession(dir, id)
        let pages = 0
        let hasMore = true
        while (hasMore && pages < 16) {
          pages += 1
          const replay = await call(["replay", "--task", task, "--cursor", String(cursor), "--limit", "20", "--compact"])
          if (!Array.isArray(replay.events) || !Number.isSafeInteger(replay.cursor)) throw Error("invalid replay")
          const fresh = replay.events.map(formatEvent)
          if (fresh.length > 0) {
            lines = [...lines, ...fresh].slice(-200)
            cursor = replay.cursor
          }
          hasMore = replay.has_more === true && fresh.length > 0
        }
        return { lines }
      } catch { return { error: "Transcript unavailable" } }
      finally { polling = false }
    }

    return { send, retry, refresh }
  }

  return { submitHome, recoverHome, session }
}
