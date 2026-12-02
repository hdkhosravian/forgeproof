/** @jsxImportSource @opentui/solid */
import { createSignal } from "solid-js"
import { lstat, realpath } from "node:fs/promises"
import { dirname, resolve } from "node:path"
import { createConnection } from "node:net"
import { spawn } from "node:child_process"
import { persistPending, readPending, finishPending } from "./intent.mjs"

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
  async tui(api: any, options: { socket?: string, stateDir?: string, python?: string, pythonpath?: string }) {
    const [available, setAvailable] = createSignal(false)
    const [notice, setNotice] = createSignal("Enter a fixture task")
    const [input, setInput] = createSignal("")
    let busy = false
    const configured = () => [options?.socket, options?.stateDir, options?.python, options?.pythonpath]
      .every((value) => typeof value === "string" && value.startsWith("/"))
    async function transmit(record: any) {
      if (!configured()) throw Error("fixture configuration unavailable")
      const response = await new Promise<any>((resolve, reject) => {
        const child = spawn(options.python!, ["-m", "forgeproof.transport.cli", "--socket", options.socket!,
          "submit", "--intent", record.intent, "--request-stdin"], {
          env: { PATH: "/usr/bin:/bin", HOME: process.env.HOME ?? "/dev/null", PYTHONPATH: options.pythonpath!, PYTHONNOUSERSITE: "1" },
          stdio: ["pipe", "pipe", "ignore"],
        })
        let output = ""
        const timer = setTimeout(() => { child.kill(); reject(Error("controller timeout")) }, 5000)
        child.stdout.on("data", (part) => { output += part.toString(); if (output.length > 65536) child.kill() })
        child.on("error", (error) => { clearTimeout(timer); reject(error) })
        child.on("close", (code) => {
          clearTimeout(timer)
          try {
            const parsed = JSON.parse(output)
            if (code !== 0 || parsed.ok !== true || typeof parsed.result?.task !== "string") throw Error("controller denied")
            resolve(parsed.result)
          } catch (error) { reject(error) }
        })
        child.stdin.on("error", () => {})
        child.stdin.end(JSON.stringify(record.request))
      })
      await finishPending(options.stateDir!, record.intent, response.task)
      setNotice("Fixture task accepted")
      api.route.navigate("session", { sessionID: record.session })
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
        session_prompt() {
          return <text>Forgeproof session input is unavailable in this fixture.</text>
        },
        app_bottom() {
          return <text>{available() ? "Forgeproof: socket available (unverified)" : "Forgeproof: disconnected"}</text>
        },
      },
    })
  },
}

export default plugin
