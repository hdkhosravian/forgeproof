// Fixture controller client: spawns the authenticated CLI and maps its typed answers to errors.
import { spawn } from "node:child_process"

// Terminal answers: the controller (or the CLI's own validation) decided; resending the same intent cannot succeed.
// Anything else (UNAVAILABLE, timeouts, spawn or parse failures) is transient and keeps a pending intent for retry.
export const TERMINAL_CODES = new Set(["STALE_VERSION", "CONFLICT", "DENIED", "INVALID"])

export class ControllerError extends Error {
  constructor(code, message) { super(message); this.code = code }
}

export const isTerminal = (error) => error instanceof ControllerError && TERMINAL_CODES.has(error.code)

export function parseResponse(output, exitCode) {
  let parsed
  try { parsed = JSON.parse(output) } catch { throw new ControllerError("UNAVAILABLE", "controller unavailable") }
  if (parsed?.ok === true && exitCode === 0 && parsed.result && typeof parsed.result === "object") return parsed.result
  const code = parsed?.ok === false && typeof parsed.code === "string" && (TERMINAL_CODES.has(parsed.code) || parsed.code === "UNAVAILABLE")
    ? parsed.code : "UNAVAILABLE"
  throw new ControllerError(code, "controller denied")
}

export async function callController(options, args, data, { spawnImpl = spawn, timeoutMs = 5000 } = {}) {
  const absolute = [options?.socket, options?.stateDir, options?.python, options?.pythonpath]
  if (!absolute.every((value) => typeof value === "string" && value.startsWith("/"))) throw Error("fixture configuration unavailable")
  return await new Promise((resolve, reject) => {
    const child = spawnImpl(options.python, ["-m", "forgeproof.transport.cli", "--socket", options.socket, ...args], {
      env: { PATH: "/usr/bin:/bin", HOME: process.env.HOME ?? "/dev/null", PYTHONPATH: options.pythonpath, PYTHONNOUSERSITE: "1" },
      stdio: ["pipe", "pipe", "ignore"],
    })
    let output = ""
    const timer = setTimeout(() => { child.kill(); reject(new ControllerError("UNAVAILABLE", "controller timeout")) }, timeoutMs)
    child.stdout.on("data", (part) => { output += part.toString(); if (Buffer.byteLength(output, "utf8") > 65536) child.kill() })
    child.on("error", (error) => { clearTimeout(timer); reject(error) })
    child.on("close", (code) => {
      clearTimeout(timer)
      try {
        if (Buffer.byteLength(output, "utf8") > 65536) throw new ControllerError("UNAVAILABLE", "controller response too large")
        resolve(parseResponse(output, code))
      } catch (error) { reject(error) }
    })
    child.stdin.on("error", () => {})
    child.stdin.end(data === undefined ? "" : JSON.stringify(data))
  })
}
