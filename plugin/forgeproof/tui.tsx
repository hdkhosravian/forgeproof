/** @jsxImportSource @opentui/solid */
import { createSignal, onMount, onCleanup } from "solid-js"
import { lstat, realpath } from "node:fs/promises"
import { dirname, resolve } from "node:path"
import { createConnection } from "node:net"
import { spawn } from "node:child_process"
import { persistPending, readPending, finishPending, lookupSession, persistAction, readAction, finishAction } from "./intent.mjs"

// This availability indicator is not an authenticated controller session.
async function socketAvailable(path: string): Promise<boolean> {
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

const plugin = {
  id: "forgeproof.fixture",
  async tui(api: any, options: { socket?: string, stateDir?: string, python?: string, pythonpath?: string, recipient?: string, builderId?: string, builderKey?: string, excludedKeys?: string[] }) {
    const [available, setAvailable] = createSignal(false)
    const [notice, setNotice] = createSignal("Enter a fixture task")
    const [input, setInput] = createSignal("")
    let busy = false
    const configured = () => [options?.socket, options?.stateDir, options?.python, options?.pythonpath]
      .every((value) => typeof value === "string" && value.startsWith("/"))
    async function callCli(args: string[], data?: object) {
      if (!configured()) throw Error("fixture configuration unavailable")
      return await new Promise<any>((resolve, reject) => {
        const child = spawn(options.python!, ["-m", "forgeproof.transport.cli", "--socket", options.socket!, ...args], {
          env: { PATH: "/usr/bin:/bin", HOME: process.env.HOME ?? "/dev/null", PYTHONPATH: options.pythonpath!, PYTHONNOUSERSITE: "1" },
          stdio: ["pipe", "pipe", "ignore"],
        })
        let output = ""
        const timer = setTimeout(() => { child.kill(); reject(Error("controller timeout")) }, 5000)
        child.stdout.on("data", (part) => { output += part.toString(); if (Buffer.byteLength(output, "utf8") > 65536) child.kill() })
        child.on("error", (error) => { clearTimeout(timer); reject(error) })
        child.on("close", (code) => {
          clearTimeout(timer)
          try {
            if (Buffer.byteLength(output, "utf8") > 65536) throw Error("controller response too large")
            const parsed = JSON.parse(output)
            if (code !== 0 || parsed.ok !== true || typeof parsed.result !== "object") throw Error("controller denied")
            resolve(parsed.result)
          } catch (error) { reject(error) }
        })
        child.stdin.on("error", () => {})
        child.stdin.end(data === undefined ? "" : JSON.stringify(data))
      })
    }
    async function transmit(record: any) {
      const response = await callCli(["submit", "--intent", record.intent, "--request-stdin"], record.request)
      await finishPending(options.stateDir!, record.intent, response.task)
      setNotice("Fixture task accepted")
      api.route.navigate("session", { sessionID: record.session })
    }
    async function transmitAction(action: any) {
      const params: any = {task: action.task, intent: action.intent, expected_version: action.expected_version}
      if (action.op === "steer") params.text = action.text
      await callCli(["action", "--action", action.op], params)
      await finishAction(options.stateDir!, action)
    }
    async function submit() {
      if (busy || !input().trim() || !configured()) return
      busy = true
      try {
        if (await readPending(options.stateDir!)) throw Error("pending submission")
        const session = await api.client.session.create({})
        if (session.error || typeof session.data?.id !== "string") throw Error("session unavailable")
        const record = await persistPending(options.stateDir!, session.data.id, input())
        setNotice("Submitting fixture task…")
        await transmit(record)
      } catch { setNotice("Pending or disconnected; restart to retry") }
      finally { busy = false }
    }
    async function recover() {
      if (!configured()) return
      try {
        const pending = await readPending(options.stateDir!)
        if (!pending) return
        busy = true
        setNotice("Recovering fixture task…")
        await transmit(pending)
      } catch { setNotice("Pending or disconnected; restart to retry") }
      finally { busy = false }
    }
    function SessionComposer(props: { session: string }) {
      const [message, setMessage] = createSignal("Use /steer, /new, /cancel or /packet")
      const [events, setEvents] = createSignal<string[]>([])
      const [packet, setPacket] = createSignal("")
      let editor: any
      let polling = false
      let mounted = true
      let cursor = 0
      let transcriptLines: string[] = []
      async function refreshEvents() {
        if (!configured() || polling) return
        polling = true
        try {
          const task = await lookupSession(options.stateDir!, props.session)
          let pages = 0
          let hasMore = true
          while (hasMore && pages < 16) {
            pages += 1
            const replay = await callCli([
              "replay", "--task", task, "--cursor", String(cursor), "--limit", "20", "--compact",
            ])
            if (!Array.isArray(replay.events) || !Number.isSafeInteger(replay.cursor)) throw Error("invalid replay")
            const lines = replay.events.map((event: any) => {
              const body = event.record?.body
              const last = Array.isArray(body?.history) ? body.history.at(-1) : null
              const text = last?.text ?? (typeof body?.text === "string" ? body.text : event.record?.type)
              if (!Number.isSafeInteger(event.sequence) || typeof text !== "string") throw Error("invalid event")
              return `${event.sequence}: ${text.replace(/[\x00-\x09\x0b-\x1f\x7f]/g, " ")}`
            })
            if (lines.length > 0) {
              transcriptLines = [...transcriptLines, ...lines].slice(-200)
              cursor = replay.cursor
              if (mounted) setEvents(transcriptLines)
            }
            hasMore = replay.has_more === true && lines.length > 0
          }
        } catch { if (mounted) setMessage("Transcript unavailable") }
        finally { polling = false }
      }
      onMount(() => {
        void refreshEvents()
        const timer = setInterval(refreshEvents, 1500)
        onCleanup(() => { mounted = false; clearInterval(timer) })
      })
      let working = false
      async function retry() {
        if (!configured()) return
        try {
          const pending = await readAction(options.stateDir!, props.session)
          if (!pending) return
          working = true
          await lookupSession(options.stateDir!, props.session).then((task: string) => {
            if (task !== pending.task) throw Error("session mismatch")
          })
          await transmitAction(pending)
          if (mounted) setMessage("Recovered fixture action")
          void refreshEvents()
        } catch { if (mounted) setMessage("Action pending; restart to retry") }
        finally { working = false }
      }
      onMount(() => { void retry() })
      async function send() {
        if (working || !configured() || !editor) return
        const text: string = editor.plainText
        const match = /^\/(steer|new)(?:[ \t]+)([\s\S]*\S[\s\S]*)$/.exec(text)
        const op = text.trim() === "/cancel" ? "cancel" : text.trim() === "/packet" ? "packet" : match?.[1]
        const value = match?.[2] ?? ""
        if (!op || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(text)) {
          setMessage("Unsupported action or attachment")
          return
        }
        working = true
        try {
          const task = await lookupSession(options.stateDir!, props.session)
          if (await readAction(options.stateDir!, props.session)) throw Error("pending action")
          if (op === "packet") {
            if (typeof options.recipient !== "string" || !options.recipient ||
                typeof options.builderId !== "string" || !options.builderId ||
                typeof options.builderKey !== "string" || !/^[0-9a-f]{64}$/.test(options.builderKey) ||
                !Array.isArray(options.excludedKeys) || !options.excludedKeys.length ||
                options.excludedKeys.some((key) => !/^[0-9a-f]{64}$/.test(key))) throw Error("fixture trust unavailable")
            const args = ["fetch", "--task", task, "--recipient", options.recipient,
                          "--builder-id", options.builderId, "--builder-key", options.builderKey]
            for (const key of options.excludedKeys) args.push("--excluded-key", key)
            const bundle = await callCli(args)
            const manifest = JSON.parse(Buffer.from(bundle.manifest, "base64").toString("utf8"))
            if (manifest.body?.task !== task || typeof manifest.body?.subject !== "string" ||
                typeof manifest.body?.tree !== "string") throw Error("packet mismatch")
            if (mounted) setPacket(`Verified fixture packet at fetch: subject ${manifest.body.subject}\nTree ${manifest.body.tree}`)
            if (editor.plainText === text) editor.clear()
            if (mounted) setMessage("Fixture packet verified")
          } else if (op === "new") {
            if (await readPending(options.stateDir!)) throw Error("pending submission")
            const session = await api.client.session.create({})
            if (session.error || typeof session.data?.id !== "string") throw Error("session unavailable")
            const record = await persistPending(options.stateDir!, session.data.id, value)
            await transmit(record)
          } else {
            const status = await callCli(["status", "--task", task])
            const action = await persistAction(options.stateDir!, props.session, task, op, status.version, value)
            await transmitAction(action)
            if (editor.plainText === text) editor.clear()
            if (mounted) setMessage(op === "cancel" ? "Fixture task canceled" : "Fixture steering recorded")
            void refreshEvents()
          }
        } catch {
          if (mounted) {
            if (op === "packet") setPacket("")
            setMessage("Action pending or unavailable")
          }
        }
        finally { working = false }
      }
      return <box flexDirection="column">
        <text>Forgeproof transcript</text>
        <text>{events().length ? events().slice(-8).join("\n") : "No events available"}</text>
        <text>{packet()}</text>
        <text>Forgeproof session: /steer, /new, /cancel, /packet</text>
        <textarea placeholder="Choose an action" minHeight={2} maxHeight={5}
          onSubmit={() => { setTimeout(() => { void send() }, 0) }}
          onPaste={(event: any) => {
            event.preventDefault()
            try {
              const pasted = new TextDecoder("utf-8", { fatal: true }).decode(event.bytes).replace(/\r\n?/g, "\n")
              if (!pasted || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(pasted)) throw Error("unsupported attachment")
              editor.insertText(pasted)
            } catch { setMessage("Unsupported action or attachment") }
          }}
          ref={(element: any) => { editor = element; setTimeout(() => { if (!element.isDestroyed) element.focus() }, 1) }} />
        <text>{message()}</text>
      </box>
    }
    void recover()
    let active = true
    const refresh = async () => {
      const result = await socketAvailable(options?.socket ?? "")
      if (active) setAvailable(result)
    }
    void refresh()
    const timer = setInterval(refresh, 1000)
    api.lifecycle.onDispose(() => { active = false; clearInterval(timer) })
    api.slots.register({
      slots: {
        home_prompt() {
          return <box flexDirection="column">
            <text>Forgeproof fixture task</text>
            <input placeholder="Describe a fixture task" onInput={setInput} onSubmit={() => { void submit() }}
              ref={(element: any) => { setTimeout(() => { if (!element.isDestroyed) element.focus() }, 1) }} />
            <text>{configured() ? notice() : "Forgeproof fixture is not configured"}</text>
          </box>
        },
        session_prompt(_context: unknown, props: { session_id: string }) {
          return <SessionComposer session={props.session_id} />
        },
        app_bottom() {
          return <text>{available() ? "Forgeproof: socket available (unverified)" : "Forgeproof: disconnected"}</text>
        },
      },
    })
  },
}

export default plugin
