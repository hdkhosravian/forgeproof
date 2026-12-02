"""Canonical JSON for Forgeproof's integer-only RFC 8785 profile."""

import json

MAX_SAFE_INTEGER = 2**53 - 1


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object member")
        result[key] = value
    return result


def _invalid_number(_value):
    raise ValueError("non-integer JSON number")


def parse_json(data):
    """Parse untrusted UTF-8 JSON with duplicate and numeric checks."""
    if not isinstance(data, bytes):
        raise ValueError("JSON input must be bytes")
    try:
        value = json.loads(
            data.decode("utf-8"), object_pairs_hook=_pairs,
            parse_float=_invalid_number, parse_constant=_invalid_number,
        )
        canonical_json(value)
        return value
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("invalid JSON") from exc


def canonical_json(value):
    """Return canonical UTF-8 bytes for the supported JSON value subset."""
    def render(item):
        if item is None:
            return "null"
        if item is True:
            return "true"
        if item is False:
            return "false"
        if type(item) is int:
            if not -MAX_SAFE_INTEGER <= item <= MAX_SAFE_INTEGER:
                raise ValueError("integer outside interoperable range")
            return str(item)
        if isinstance(item, str):
            item.encode("utf-8")
            return json.dumps(item, ensure_ascii=False, separators=(",", ":"))
        if isinstance(item, list):
            return "[" + ",".join(render(part) for part in item) + "]"
        if isinstance(item, dict):
            if not all(isinstance(key, str) for key in item):
                raise ValueError("object keys must be strings")
            keys = sorted(item, key=lambda key: key.encode("utf-16be"))
            return "{" + ",".join(render(key) + ":" + render(item[key]) for key in keys) + "}"
        raise ValueError("unsupported JSON value")

    try:
        return render(value).encode("utf-8")
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid Unicode or nesting") from exc
