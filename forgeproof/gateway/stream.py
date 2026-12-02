"""Validate bounded synthetic streams before exposing any action."""
from dataclasses import dataclass

from forgeproof.core.canonical import parse_json
from .fake import FakeEvent, validate_binding_operation


@dataclass(frozen=True)
class ValidatedAction:
    response_id: str
    action_id: str
    event_ids: tuple[str, ...]
    name: str
    value: str


@dataclass(frozen=True)
class ValidatedText:
    response_id: str
    event_ids: tuple[str, ...]
    text: str


def assemble(binding, events):
    """Consume the entire fake stream and return only a complete validated result."""
    response_id = None
    seen = set()
    ids = []
    chunks = []
    mode = None
    terminal = False
    full_action = False
    total = 0
    for index, event in enumerate(events):
        if index >= 128 or not isinstance(event, FakeEvent) or terminal:
            raise ValueError("invalid or oversized stream")
        if (type(event.response_id) is not str or not event.response_id or len(event.response_id) > 256 or
                not event.response_id.isascii() or not event.response_id.isprintable() or
                type(event.event_id) is not str or not event.event_id or len(event.event_id) > 256 or
                not event.event_id.isascii() or not event.event_id.isprintable() or
                type(event.payload) is not bytes):
            raise ValueError("invalid native event")
        if response_id is None:
            response_id = event.response_id
        if event.response_id != response_id or event.event_id in seen:
            raise ValueError("mismatched or duplicate native ID")
        seen.add(event.event_id)
        ids.append(event.event_id)
        total += len(event.payload)
        if total > 65536:
            raise ValueError("stream too large")
        if index == 0:
            if event.kind != "start" or parse_json(event.payload) != {}:
                raise ValueError("missing start")
        elif event.kind == "terminal":
            if mode is None or parse_json(event.payload) != {"status": "complete"}:
                raise ValueError("invalid terminal")
            terminal = True
        elif event.kind in ("action", "action_part", "text"):
            next_mode = "text" if event.kind == "text" else "action"
            if mode is not None and mode != next_mode:
                raise ValueError("mixed content")
            if not event.payload or (event.kind == "action" and chunks) or (next_mode == "action" and full_action):
                raise ValueError("invalid content fragment")
            if event.kind == "action":
                full_action = True
            mode = next_mode
            chunks.append(event.payload)
        else:
            raise ValueError("unexpected event")
    if not terminal:
        raise ValueError("unterminated stream")
    content = b"".join(chunks)
    if mode == "text":
        validate_binding_operation(binding, "text")
        try:
            return ValidatedText(response_id, tuple(ids), content.decode("utf-8"))
        except UnicodeError as exc:
            raise ValueError("invalid text") from exc
    validate_binding_operation(binding, "tool")
    action = parse_json(content)
    if (type(action) is not dict or set(action) != {"id", "name", "arguments"} or
            type(action["id"]) is not str or not action["id"] or len(action["id"]) > 256 or
            not action["id"].isascii() or not action["id"].isprintable() or action["name"] != "fixture.echo" or
            type(action["arguments"]) is not dict or set(action["arguments"]) != {"value"} or
            type(action["arguments"]["value"]) is not str or len(action["arguments"]["value"]) > 256):
        raise ValueError("invalid fixture action")
    return ValidatedAction(response_id, action["id"], tuple(ids), action["name"], action["arguments"]["value"])


class UnknownToolEffect(RuntimeError):
    """The callback may have acted but did not return a conclusive result."""


@dataclass(frozen=True)
class ActionResult:
    action: ValidatedAction
    output: object


class StreamAssembler:
    """In-process fixture claims; not a durable or live dispatch authority."""

    def __init__(self):
        import threading
        self._lock = threading.Lock()
        self._claims = {}

    def process(self, binding, events, execute):
        from forgeproof.core.canonical import canonical_json
        import hashlib

        result = assemble(binding, events)
        if isinstance(result, ValidatedText):
            return result
        if not callable(execute):
            raise ValueError("missing tool callback")
        fingerprint = hashlib.sha256(canonical_json({"action_id": result.action_id, "name": result.name,
                                                       "value": result.value, "event_ids": list(result.event_ids)})).hexdigest()
        key = (binding, result.response_id)
        with self._lock:
            existing = self._claims.get(key)
            if existing:
                if existing[0] != fingerprint:
                    raise ValueError("native response reused with changed action")
                if existing[1] == "complete":
                    return existing[2]
                if existing[1] == "unknown":
                    raise UnknownToolEffect("prior tool outcome is unknown")
                raise RuntimeError("tool action is already pending")
            self._claims[key] = (fingerprint, "pending", None)
        try:
            output = execute(result)
        except Exception as exc:
            with self._lock:
                self._claims[key] = (fingerprint, "unknown", None)
            raise UnknownToolEffect("tool outcome is unknown") from exc
        except BaseException:
            with self._lock:
                self._claims[key] = (fingerprint, "unknown", None)
            raise
        finished = ActionResult(result, output)
        with self._lock:
            self._claims[key] = (fingerprint, "complete", finished)
        return finished
