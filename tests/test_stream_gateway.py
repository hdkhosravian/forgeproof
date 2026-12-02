"""Terminal-only action validation against deterministic fake events."""
import unittest
from dataclasses import replace

from forgeproof.core.routes import resolve_binding
from forgeproof.gateway.fake import FakeEvent, FakeGateway
from forgeproof.gateway.stream import ValidatedAction, ValidatedText, assemble


class StreamTest(unittest.TestCase):
    def setUp(self):
        self.binding = resolve_binding("task", "epoch", "release", "solver")
        self.events = FakeGateway().emit(self.binding, "tool", "invoke")

    def test_complete_and_fragmented_actions_preserve_native_ids(self):
        action = assemble(self.binding, self.events)
        self.assertIsInstance(action, ValidatedAction)
        self.assertEqual((action.response_id, action.action_id, action.value),
                         (self.events[0].response_id, "fixture-tool-1", "hello"))
        payload = self.events[1].payload
        parts = (self.events[0], replace(self.events[1], kind="action_part", payload=payload[:15]),
                 replace(self.events[1], kind="action_part", event_id="fragment-2", payload=payload[15:]), self.events[2])
        assembled = assemble(self.binding, parts)
        self.assertEqual(assembled.event_ids, tuple(event.event_id for event in parts))
        self.assertEqual((assembled.action_id, assembled.name, assembled.value), (action.action_id, action.name, action.value))

    def test_text_fixture_and_unsupported_tool_route(self):
        binding = resolve_binding("task", "epoch", "release", "solver", {"solver": "fake-alternate"})
        text = FakeGateway().emit(binding, "text", "invoke")
        self.assertIsInstance(assemble(binding, text), ValidatedText)
        with self.assertRaises(ValueError):
            assemble(binding, self.events)

    def test_invalid_streams_are_rejected(self):
        start, action, terminal = self.events
        invalid = [(), (start,), (start, action), (start, action, action, terminal),
                   (start, action, replace(terminal, response_id="other")),
                   (start, replace(action, payload=b'{"id":"x","id":"y"}'), terminal),
                   (start, replace(action, payload=b'{"id":"x"}'), terminal),
                   (start, action, replace(terminal, payload=b'{"status":"failed"}')),
                   (start, action, terminal, terminal),
                   (start, action, replace(action, kind="action_part", event_id="extra"), terminal),
                   (start, replace(action, payload=b"x" * 65537), terminal)]
        for stream in invalid:
            with self.subTest(stream=stream), self.assertRaises(ValueError):
                assemble(self.binding, stream)

    def test_callback_only_after_valid_complete_stream_and_duplicate_once(self):
        from forgeproof.gateway.stream import StreamAssembler

        gateway = StreamAssembler()
        calls = []
        start, action, terminal = self.events
        invalid = ((start, action), (start, action, action, terminal),
                   (start, replace(action, payload=b'{"id":"x"}'), terminal),
                   (start, action, replace(terminal, payload=b'{"status":"failed"}')))
        for stream in invalid:
            with self.assertRaises(ValueError):
                gateway.process(self.binding, stream, lambda item: calls.append(item))
        self.assertEqual(calls, [])
        first = gateway.process(self.binding, self.events, lambda item: calls.append(item) or "ok")
        self.assertEqual(gateway.process(self.binding, self.events, lambda item: calls.append(item)), first)
        self.assertEqual(len(calls), 1)
        changed = (start, replace(action, payload=action.payload.replace(b"hello", b"other")), terminal)
        with self.assertRaises(ValueError):
            gateway.process(self.binding, changed, lambda item: calls.append(item))
        self.assertEqual(len(calls), 1)

    def test_stream_error_after_terminal_has_zero_callback(self):
        from forgeproof.gateway.stream import StreamAssembler

        calls = []
        def stream():
            yield from self.events
            raise RuntimeError("transport failed after terminal")
        with self.assertRaises(RuntimeError):
            StreamAssembler().process(self.binding, stream(), lambda item: calls.append(item))
        self.assertEqual(calls, [])

    def test_unknown_callback_outcome_is_not_retried(self):
        from forgeproof.gateway.stream import StreamAssembler, UnknownToolEffect

        gateway = StreamAssembler()
        calls = []
        def execute(action):
            calls.append(action)
            raise TimeoutError("reply lost")
        for _ in range(2):
            with self.assertRaises(UnknownToolEffect):
                gateway.process(self.binding, self.events, execute)
        self.assertEqual(len(calls), 1)

    def test_simultaneous_duplicate_is_claimed_once(self):
        import concurrent.futures
        import threading
        from forgeproof.gateway.stream import StreamAssembler

        gateway = StreamAssembler()
        entered, release = threading.Event(), threading.Event()
        calls = []
        def execute(action):
            calls.append(action)
            entered.set()
            if not release.wait(5):
                raise TimeoutError("barrier")
            return "ok"
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(gateway.process, self.binding, self.events, execute)
            try:
                self.assertTrue(entered.wait(5))
                with self.assertRaisesRegex(RuntimeError, "pending"):
                    gateway.process(self.binding, self.events, execute)
            finally:
                release.set()
            self.assertEqual(future.result(timeout=5).output, "ok")
        self.assertEqual(len(calls), 1)
