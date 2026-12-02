/** @jsxImportSource @opentui/solid */
import { createSignal } from "solid-js"
import { lstat, realpath } from "node:fs/promises"
import { dirname, resolve } from "node:path"
import { createConnection } from "node:net"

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
  async tui(api: any, options: { socket?: string }) {
    const [available, setAvailable] = createSignal(false)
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
        app_bottom() {
          return <text>{available() ? "Forgeproof: socket available (unverified)" : "Forgeproof: disconnected"}</text>
        },
      },
    })
  },
}

export default plugin
