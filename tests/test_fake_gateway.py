"""Stable event fixtures and zero-effect role/capability denial."""
import unittest
from dataclasses import replace

from forgeproof.core.routes import resolve_binding
from forgeproof.gateway.fake import FakeGateway


class FakeGatewayTest(unittest.TestCase):
    def test_tool_and_text_fixtures_are_stable(self):
        gateway = FakeGateway()
        tool = resolve_binding("task", "epoch", "release", "solver")
        first = gateway.emit(tool, "tool", "invoke-1")
        self.assertEqual(first, gateway.emit(tool, "tool", "invoke-1"))
        self.assertEqual([event.kind for event in first], ["start", "action", "terminal"])
        self.assertEqual(len({event.event_id for event in first}), 3)
        self.assertEqual(len({event.response_id for event in first}), 1)
        self.assertEqual(first[1].payload, b'{"arguments":{"value":"hello"},"id":"fixture-tool-1","name":"fixture.echo"}')
        text = resolve_binding("task", "epoch", "release", "solver", {"solver": "fake-alternate"})
        events = gateway.emit(text, "text", "invoke-1")
        self.assertEqual([event.kind for event in events], ["start", "text", "terminal"])
        self.assertEqual(events[1].payload, b"offline fixture response")
        self.assertNotEqual(events[0].response_id, first[0].response_id)
        other = gateway.emit(tool, "tool", "invoke-2")
        self.assertNotEqual(other[0].response_id, first[0].response_id)
        self.assertEqual(gateway.dispatch_count, 4)

    def test_unsupported_actions_have_zero_dispatch(self):
        gateway = FakeGateway()
        solver = resolve_binding("task", "epoch", "release", "solver")
        text_only = resolve_binding("task", "epoch", "release", "solver", {"solver": "fake-alternate"})
        proposer = resolve_binding("task", "epoch", "release", "proposer")
        for binding, operation in ((text_only, "tool"), (proposer, "tool"),
                                   (replace(solver, preference="other"), "text"),
                                   (solver, "unknown")):
            with self.subTest(binding=binding, operation=operation), self.assertRaises(ValueError):
                gateway.emit(binding, operation, "invoke-1")
        self.assertEqual(gateway.dispatch_count, 0)
