"""Deterministic declared event fixtures without provider or tool execution."""
import hashlib
from dataclasses import dataclass

from forgeproof.core.canonical import canonical_json
from forgeproof.core.routes import RouteBinding, resolve_binding


@dataclass(frozen=True)
class FakeEvent:
    kind: str
    response_id: str
    event_id: str
    payload: bytes


def validate_binding_operation(binding, operation):
    """Validate the declared offline capability without performing a dispatch."""
    if not isinstance(binding, RouteBinding):
        raise ValueError("invalid binding")
    try:
        declared = resolve_binding(binding.task, binding.epoch, binding.release, binding.role,
                                   {binding.role: binding.route})
    except (TypeError, ValueError) as exc:
        raise ValueError("unknown binding") from exc
    if declared != binding:
        raise ValueError("binding does not match fixture configuration")
    if operation not in ("text", "tool"):
        raise ValueError("unsupported operation")
    if operation == "tool" and not (binding.role == "solver" and binding.route == "fake"):
        raise ValueError("role or route does not support tools")


class FakeGateway:
    """The solver on `fake` can propose a tool; `fake-alternate` is text-only."""

    def __init__(self):
        self.dispatch_count = 0

    def emit(self, binding, operation, invocation):
        validate_binding_operation(binding, operation)
        if type(invocation) is not str or not invocation or not invocation.isascii():
            raise ValueError("invalid invocation")
        identity = {"task": binding.task, "epoch": binding.epoch, "release": binding.release,
                    "role": binding.role, "route": binding.route, "operation": operation, "invocation": invocation}
        response_id = hashlib.sha256(b"forgeproof.fake.v1\0" + canonical_json(identity)).hexdigest()
        content = (canonical_json({"id": "fixture-tool-1", "name": "fixture.echo", "arguments": {"value": "hello"}})
                   if operation == "tool" else b"offline fixture response")
        events = (FakeEvent("start", response_id, response_id + ":0", b"{}"),
                  FakeEvent("action" if operation == "tool" else "text", response_id, response_id + ":1", content),
                  FakeEvent("terminal", response_id, response_id + ":2", b'{"status":"complete"}'))
        self.dispatch_count += 1
        return events
