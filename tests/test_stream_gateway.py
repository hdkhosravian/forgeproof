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
