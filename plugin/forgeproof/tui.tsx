/** @jsxImportSource @opentui/solid */
import { createSignal, onMount, onCleanup } from "solid-js"
import { socketAvailable, createFlows, decodePaste, UNSUPPORTED } from "./flows.mjs"

const plugin = {
  id: "forgeproof.fixture",
  async tui(api: any, options: { socket?: string, stateDir?: string, python?: string, pythonpath?: string, recipient?: string, builderId?: string, builderKey?: string, excludedKeys?: string[] }) {
    const [available, setAvailable] = createSignal(false)
    const [notice, setNotice] = createSignal("Enter a fixture task")
    const [input, setInput] = createSignal("")
    const configured = () => [options?.socket, options?.stateDir, options?.python, options?.pythonpath]
      .every((value) => typeof value === "string" && value.startsWith("/"))
    const flows = createFlows({
      options,
      createSession: async () => {
        const session = await api.client.session.create({})
        return session.error ? undefined : session.data?.id
      },
      navigate: (sessionID: string) => api.route.navigate("session", { sessionID }),
      notify: setNotice,
    })
    function SessionComposer(props: { session: string }) {
      const [message, setMessage] = createSignal("Use /steer, /new, /cancel or /packet")
      const [events, setEvents] = createSignal<string[]>([])
      const [packet, setPacket] = createSignal("")
      const session = flows.session(props.session)
      let editor: any
      let mounted = true
      async function refreshEvents() {
        if (!configured()) return
        const result = await session.refresh()
        if (!mounted || !result) return
        if (result.error) setMessage(result.error)
        else setEvents(result.lines)
      }
      onMount(() => {
        void refreshEvents()
        const timer = setInterval(refreshEvents, 1500)
        onCleanup(() => { mounted = false; clearInterval(timer) })
      })
      onMount(() => {
        if (!configured()) return
        void session.retry().then((result: any) => {
          if (mounted && result.message) setMessage(result.message)
          if (result.refresh) void refreshEvents()
        })
      })
      async function send() {
        if (!configured() || !editor) return
        const text: string = editor.plainText
        const result = await session.send(text)
        if (!mounted) return
        if (result.packet !== undefined) setPacket(result.packet)
        if (result.clear && editor.plainText === text) editor.clear()
        if (result.message) setMessage(result.message)
        if (result.refresh) void refreshEvents()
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
              editor.insertText(decodePaste(event.bytes))
            } catch { setMessage(UNSUPPORTED) }
          }}
          ref={(element: any) => { editor = element; setTimeout(() => { if (!element.isDestroyed) element.focus() }, 1) }} />
        <text>{message()}</text>
      </box>
    }
    if (configured()) void flows.recoverHome()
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
            <input placeholder="Describe a fixture task" onInput={setInput} onSubmit={() => { if (configured()) void flows.submitHome(input()) }}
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
