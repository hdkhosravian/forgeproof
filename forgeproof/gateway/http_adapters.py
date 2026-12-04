"""Real stdlib HTTP provider adapters for managed Haiku and secondary native routes (T068–T073)."""
from __future__ import annotations

import dataclasses
import http.client
import ipaddress
import json
import os
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from forgeproof.gateway.profiles import (
    QualificationReport,
    RouteAuthorizationError,
    RouteProfile,
    qualify_managed_solver,
)

MAX_HTTP_RESPONSE_BYTES = 4 * 1024 * 1024
_QUOTA_HEADER_PREFIXES = ("anthropic-ratelimit-", "x-ratelimit-", "ratelimit-")
_QUOTA_HEADER_NAMES = frozenset({"retry-after", "request-id", "x-request-id"})
# Definitive provider rejections: the request was refused before any model work, so absence is proven.
_PROVEN_ABSENT_STATUSES = frozenset({400, 401, 403, 404, 422, 429})


class ProviderHttpError(RuntimeError):
    """Provider HTTP transport or settlement error with typed retryability."""

    def __init__(self, message: str, *, status_code: int | None = None, retryable: bool = False, disposition: str = "UNKNOWN_EFFECT"):
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.disposition = disposition


@dataclass(frozen=True)
class ProviderInvocationResult:
    provider_request_id: str
    effective_model: str
    terminal_marker: str
    text: str
    tool_calls: tuple[dict[str, Any], ...]
    usage: dict[str, int | str]
    settlement: str  # "APPLIED" | "ABSENT" | "UNKNOWN_EFFECT"
    quota_headers: dict[str, str] = field(default_factory=dict)


class AliasDriftError(RouteAuthorizationError):
    """Provider answered with an unqualified model identity; the call was already billed, so keep its evidence."""

    def __init__(self, message: str, *, provider_request_id: str, observed_model: str, usage: dict[str, int | str]):
        super().__init__(message)
        self.provider_request_id = provider_request_id
        self.observed_model = observed_model
        self.usage = usage
        self.settlement = "APPLIED" if provider_request_id else "UNKNOWN_EFFECT"


ALLOWED_CREDENTIAL_SOURCES = frozenset({"broker_api_key", "cloud_service_account", "offline_fake"})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP 3xx redirects to prevent SSRF and API key header leakage."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        # Do not echo the redirect target: it is attacker-controlled and may embed credentials.
        raise ProviderHttpError(
            f"provider HTTP {code} redirect is forbidden",
            status_code=int(code),
            retryable=False,
            disposition="UNKNOWN_EFFECT",
        )


ENV_CREDENTIAL_PREFIX = "FORGEPROOF_"


def _resolve_broker_secret(
    profile: RouteProfile,
    broker_secrets: dict[str, str] | None,
    env_allowlist: frozenset[str] = frozenset(),
) -> str:
    """Resolve API key strictly from explicit broker map or an allowlisted env var ref; never subscription files.

    An `env:NAME` reference is only honoured when NAME starts with FORGEPROOF_ or is in the operator-declared
    `env_allowlist`, so profile data cannot make the broker send an arbitrary environment variable to an endpoint.
    """
    if profile.credential_source not in ALLOWED_CREDENTIAL_SOURCES:
        raise RouteAuthorizationError(f"forbidden credential_source '{profile.credential_source}'")
    if broker_secrets is not None and profile.auth_ref in broker_secrets:
        secret = broker_secrets[profile.auth_ref]
    elif profile.auth_ref.startswith("env:"):
        env_name = profile.auth_ref.split(":", 1)[1]
        if not (env_name.startswith(ENV_CREDENTIAL_PREFIX) or env_name in env_allowlist):
            raise RouteAuthorizationError("env credential reference is not on the allowlist")
        secret = os.environ.get(env_name, "")
    else:
        secret = ""
    if not secret:
        raise RouteAuthorizationError(f"missing broker credential for auth_ref '{profile.auth_ref}'")
    # A control character would make http.client raise a ValueError that echoes the secret value.
    if type(secret) is not str or not secret.isascii() or not secret.isprintable():
        raise RouteAuthorizationError(f"malformed broker credential for auth_ref '{profile.auth_ref}'")
    return secret


def _is_loopback_host(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_endpoint(url: str) -> str:
    """Return a credential-free display form of url or fail closed before any bytes or secrets leave."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise RouteAuthorizationError(f"forbidden or invalid provider URL scheme: '{parsed.scheme}'")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise RouteAuthorizationError("credentials embedded in provider URL are forbidden")
    host = parsed.hostname
    try:
        parsed.port  # noqa: B018 - validates the port syntax
    except ValueError as exc:
        raise RouteAuthorizationError("invalid provider URL port") from exc
    if not host:
        raise RouteAuthorizationError("provider URL has no host")
    # The API key travels in a header: never send it in cleartext beyond the local machine.
    if parsed.scheme == "http" and not _is_loopback_host(host):
        raise RouteAuthorizationError("plaintext http provider endpoint is only allowed on loopback")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and (ip.is_link_local or ip.is_unspecified or ip.is_multicast):
        raise RouteAuthorizationError("provider endpoint address class is forbidden (link-local/unspecified/multicast)")
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def _http_post_json(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    *,
    timeout_s: float = 15.0,
    total_timeout_s: float | None = None,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    display = _validate_endpoint(url)
    encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=encoded, headers=headers, method="POST")
    # Explicit empty ProxyHandler: ambient *_PROXY variables must never receive the API key or the prompt.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _NoRedirectHandler(),
    )
    # timeout_s bounds each socket operation only; this bounds the whole body so a slow drip cannot hold a claim open.
    deadline = time.monotonic() + (total_timeout_s if total_timeout_s is not None else timeout_s * 4)
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(resp.status)
            if status != 200:
                raise ProviderHttpError(
                    f"unexpected HTTP {status} from {display}",
                    status_code=status,
                    retryable=False,
                    disposition="UNKNOWN_EFFECT",
                )
            chunks: list[bytes] = []
            total = 0
            while True:
                # read1 returns whatever one socket read yields, so the deadline below is checked between drips.
                chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_HTTP_RESPONSE_BYTES:
                    raise ProviderHttpError(
                        "provider response exceeded maximum allowed size",
                        status_code=status,
                        retryable=False,
                        disposition="UNKNOWN_EFFECT",
                    )
                chunks.append(chunk)
                if time.monotonic() > deadline:
                    raise ProviderHttpError(
                        "provider response body exceeded total read deadline",
                        status_code=status,
                        retryable=False,
                        disposition="UNKNOWN_EFFECT",
                    )
            raw_bytes = b"".join(chunks)
            try:
                raw = raw_bytes.decode("utf-8")
                parsed = json.loads(raw) if raw else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProviderHttpError(
                    f"malformed JSON response from {display}: {type(exc).__name__}",
                    status_code=status,
                    retryable=False,
                    disposition="UNKNOWN_EFFECT",
                ) from exc
            if not isinstance(parsed, dict):
                raise ProviderHttpError(
                    f"non-object JSON response from {display}",
                    status_code=status,
                    retryable=False,
                    disposition="UNKNOWN_EFFECT",
                )
            quota = {
                k.lower(): str(v)[:128]
                for k, v in resp.headers.items()
                if k.lower().startswith(_QUOTA_HEADER_PREFIXES) or k.lower() in _QUOTA_HEADER_NAMES
            }
            return status, parsed, quota
    except ProviderHttpError:
        raise
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        exc.close()
        # Only a definitive refusal proves absence, and only 429 is safe to repeat without idempotency:
        # a 5xx (or lost gateway) may follow real execution, so it settles UNKNOWN_EFFECT and is not retryable.
        raise ProviderHttpError(
            f"HTTP {code} from {display}",
            status_code=code,
            retryable=(code == 429),
            disposition="ABSENT" if code in _PROVEN_ABSENT_STATUSES else "UNKNOWN_EFFECT",
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        # Lost acknowledgement / transport timeout / truncated chunked body must settle conservatively as UNKNOWN_EFFECT.
        reason = getattr(exc, "reason", exc)
        raise ProviderHttpError(
            f"transport error to {display}: {type(reason).__name__}",
            status_code=None,
            retryable=False,
            disposition="UNKNOWN_EFFECT",
        ) from exc


def _usage_dict(raw_usage: Any) -> dict[str, int | str]:
    if not isinstance(raw_usage, dict):
        return {"status": "UNKNOWN"}
    return {k: int(v) for k, v in raw_usage.items() if isinstance(v, int) and not isinstance(v, bool)}


def _bounded_max_tokens(profile: RouteProfile, payload: dict[str, Any]) -> int:
    raw = payload.get("max_tokens", 1024)
    if type(raw) is not int or raw <= 0:
        raise ValueError("max_tokens must be a positive integer")
    if profile.settlement_unit == "tokens" and raw > profile.max_exposure_units:
        raise RouteAuthorizationError(
            f"max_tokens {raw} exceeds profile exposure bound {profile.max_exposure_units}"
        )
    return raw


def _canceled_before_dispatch(profile: RouteProfile) -> ProviderInvocationResult:
    return ProviderInvocationResult(
        provider_request_id="",
        effective_model=profile.observed_effective_model,
        terminal_marker="canceled",
        text="",
        tool_calls=(),
        usage={"status": "UNKNOWN"},
        settlement="ABSENT",
    )


def _check_identity(profile: RouteProfile, data: dict[str, Any], usage: dict[str, int | str], label: str) -> str:
    effective_model = str(data.get("model", ""))
    if not effective_model or effective_model != profile.observed_effective_model:
        raise AliasDriftError(
            f"{label}: observed '{effective_model}' != qualified '{profile.observed_effective_model}'",
            provider_request_id=str(data.get("id", "")),
            observed_model=effective_model,
            usage=usage,
        )
    return effective_model


def _finish(
    *,
    data: dict[str, Any],
    effective_model: str,
    terminal: str,
    text: str,
    tools: list[dict[str, Any]],
    usage: dict[str, int | str],
    quota: dict[str, str],
    is_canceled: Callable[[], bool] | None,
) -> ProviderInvocationResult:
    if terminal == "complete":
        for tc in tools:
            if not tc["id"] or not tc["name"] or not isinstance(tc["input"], dict):
                raise ProviderHttpError(
                    "malformed tool call (missing id/name or non-object input)",
                    status_code=None,
                    retryable=False,
                    disposition="UNKNOWN_EFFECT",
                )
    else:
        # Truncated or refused generations carry no valid completion evidence: never surface partial actions.
        tools = []
    result = ProviderInvocationResult(
        provider_request_id=str(data.get("id", "")),
        effective_model=effective_model,
        terminal_marker=terminal,
        text=text,
        tool_calls=tuple(tools),
        usage=usage,
        settlement="APPLIED",
        quota_headers=quota,
    )
    if is_canceled is not None and is_canceled():
        # Cancellation that raced the in-flight call: keep the billed evidence but grant no late authority.
        return dataclasses.replace(result, terminal_marker="canceled", text="", tool_calls=())
    return result


class AnthropicMessagesAdapter:
    """Native Anthropic Messages HTTP adapter enforcing model identity, alias drift, and settlement (T068–T070)."""

    def __init__(
        self,
        *,
        broker_secrets: dict[str, str] | None = None,
        anthropic_version: str = "2023-06-01",
        timeout_s: float = 15.0,
        env_allowlist: frozenset[str] = frozenset(),
    ):
        self.broker_secrets = broker_secrets
        self.env_allowlist = frozenset(env_allowlist)
        self.anthropic_version = anthropic_version
        self.timeout_s = timeout_s

    def invoke(
        self,
        profile: RouteProfile,
        payload: dict[str, Any],
        *,
        is_canceled: Callable[[], bool] | None = None,
    ) -> ProviderInvocationResult:
        if is_canceled is not None and is_canceled():
            return _canceled_before_dispatch(profile)
        _validate_endpoint(profile.endpoint)
        max_tokens = _bounded_max_tokens(profile, payload)
        api_key = _resolve_broker_secret(profile, self.broker_secrets, self.env_allowlist)
        headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": self.anthropic_version,
        }
        req_body: dict[str, Any] = {
            "model": profile.requested_model,
            "max_tokens": max_tokens,
            "messages": payload.get("messages", [{"role": "user", "content": str(payload.get("prompt", ""))}]),
        }
        for key in ("tools", "system", "tool_choice"):
            if payload.get(key):
                req_body[key] = payload[key]

        _status, data, quota = _http_post_json(profile.endpoint, headers, req_body, timeout_s=self.timeout_s)
        usage = _usage_dict(data.get("usage"))
        effective_model = _check_identity(profile, data, usage, "anthropic alias drift")
        content = data.get("content", [])
        if not isinstance(content, list):
            raise ProviderHttpError(
                "malformed anthropic content (not a list)", status_code=None, retryable=False, disposition="UNKNOWN_EFFECT"
            )
        texts: list[str] = []
        tools: list[dict[str, Any]] = []
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text":
                texts.append(str(block.get("text", "")))
            elif block.get("type") == "tool_use":
                tools.append(
                    {
                        "id": str(block.get("id", "")),
                        "name": str(block.get("name", "")),
                        "input": block.get("input", {}),
                    }
                )
        stop_reason = str(data.get("stop_reason", ""))
        terminal = "complete" if stop_reason in ("end_turn", "tool_use", "stop_sequence") else (stop_reason or "incomplete")
        return _finish(
            data=data,
            effective_model=effective_model,
            terminal=terminal,
            text="\n".join(texts),
            tools=tools,
            usage=usage,
            quota=quota,
            is_canceled=is_canceled,
        )


class OpenAICompatibleAdapter:
    """Secondary native deployment HTTP adapter sharing the same invocation & settlement contract (T071–T073)."""

    def __init__(
        self,
        *,
        broker_secrets: dict[str, str] | None = None,
        timeout_s: float = 15.0,
        env_allowlist: frozenset[str] = frozenset(),
    ):
        self.broker_secrets = broker_secrets
        self.env_allowlist = frozenset(env_allowlist)
        self.timeout_s = timeout_s

    def invoke(
        self,
        profile: RouteProfile,
        payload: dict[str, Any],
        *,
        is_canceled: Callable[[], bool] | None = None,
    ) -> ProviderInvocationResult:
        if is_canceled is not None and is_canceled():
            return _canceled_before_dispatch(profile)
        _validate_endpoint(profile.endpoint)
        max_tokens = _bounded_max_tokens(profile, payload)
        api_key = _resolve_broker_secret(profile, self.broker_secrets, self.env_allowlist)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        }
        req_body: dict[str, Any] = {
            "model": profile.requested_model,
            "max_tokens": max_tokens,
            "messages": payload.get("messages", [{"role": "user", "content": str(payload.get("prompt", ""))}]),
        }
        for key in ("tools", "tool_choice"):
            if payload.get(key):
                req_body[key] = payload[key]

        _status, data, quota = _http_post_json(profile.endpoint, headers, req_body, timeout_s=self.timeout_s)
        usage = _usage_dict(data.get("usage"))
        effective_model = _check_identity(profile, data, usage, "secondary route alias drift")
        choices = data.get("choices") or []
        if not isinstance(choices, list):
            raise ProviderHttpError(
                "malformed choices (not a list)", status_code=None, retryable=False, disposition="UNKNOWN_EFFECT"
            )
        first = choices[0] if choices and isinstance(choices[0], dict) else {}
        msg = first.get("message") if isinstance(first.get("message"), dict) else {}
        finish_reason = str(first.get("finish_reason", ""))
        terminal = "complete" if finish_reason in ("stop", "tool_calls") else (finish_reason or "incomplete")
        raw_calls = msg.get("tool_calls") or []
        if not isinstance(raw_calls, list):
            raise ProviderHttpError(
                "malformed tool_calls (not a list)", status_code=None, retryable=False, disposition="UNKNOWN_EFFECT"
            )
        tools: list[dict[str, Any]] = []
        for tc in raw_calls:
            if isinstance(tc, dict):
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                raw_args = fn.get("arguments", "{}")
                if isinstance(raw_args, str):
                    try:
                        parsed_args = json.loads(raw_args)
                    except json.JSONDecodeError as exc:
                        if terminal != "complete":
                            continue  # truncated generation: partial calls are never surfaced
                        raise ProviderHttpError(
                            f"malformed tool call arguments JSON: {exc}",
                            status_code=None,
                            retryable=False,
                            disposition="UNKNOWN_EFFECT",
                        ) from exc
                else:
                    parsed_args = raw_args
                tools.append(
                    {
                        "id": str(tc.get("id", "")),
                        "name": str(fn.get("name", "")),
                        "input": parsed_args,
                    }
                )
        return _finish(
            data=data,
            effective_model=effective_model,
            terminal=terminal,
            text=str(msg.get("content") or ""),
            tools=tools,
            usage=usage,
            quota=quota,
            is_canceled=is_canceled,
        )


_ECHO_SCHEMA = {
    "type": "object",
    "properties": {"text": {"type": "string"}},
    "required": ["text"],
}


def qualify_live_http_profile(
    *,
    profile: RouteProfile,
    adapter: AnthropicMessagesAdapter | OpenAICompatibleAdapter,
) -> QualificationReport:
    """Run T069/T072 solver qualification directly over a real HTTP adapter with genuine tool round-trip.

    Cancellation is only exercised before dispatch: these adapters are non-streaming, so in-flight cancel stays
    disabled and is reported as such. Live provider behavior is verified only when run with real credentials.
    """
    anthropic = isinstance(adapter, AnthropicMessagesAdapter)
    if anthropic:
        echo_tools: list[dict[str, Any]] = [
            {"name": "echo", "description": "benign echo tool", "input_schema": _ECHO_SCHEMA}
        ]
        first_choice: dict[str, Any] = {"type": "tool", "name": "echo"}
    else:
        echo_tools = [
            {
                "type": "function",
                "function": {"name": "echo", "description": "benign echo tool", "parameters": _ECHO_SCHEMA},
            }
        ]
        first_choice = {"type": "function", "function": {"name": "echo"}}

    def probe(kind: str) -> dict[str, Any]:
        if kind == "benign_tool":
            # Turn 1: Require genuine provider-native tool_calls invocation of 'echo' (plain text never qualifies).
            res1 = adapter.invoke(
                profile,
                {
                    "prompt": "echo benign qualification ping",
                    "tools": echo_tools,
                    "tool_choice": first_choice,
                },
            )
            echo_calls = [tc for tc in res1.tool_calls if tc.get("name") == "echo" and tc.get("id")]
            if not echo_calls:
                return {
                    "effective_model": res1.effective_model,
                    "tool_echo_ok": False,
                    "terminal_marker": res1.terminal_marker,
                    "quotas": res1.quota_headers,
                }
            tc = echo_calls[0]
            tool_call_id = str(tc["id"])
            echo_payload = json.dumps(tc.get("input", {}), sort_keys=True)
            # Turn 2: Send correlated provider-native tool_result follow-up and verify terminal completion.
            if anthropic:
                followup_messages: list[dict[str, Any]] = [
                    {"role": "user", "content": "echo benign qualification ping"},
                    {
                        "role": "assistant",
                        "content": [
                            {"type": "tool_use", "id": tool_call_id, "name": "echo", "input": tc.get("input", {})}
                        ],
                    },
                    {
                        "role": "user",
                        "content": [
                            {"type": "tool_result", "tool_use_id": tool_call_id, "content": echo_payload}
                        ],
                    },
                ]
            else:
                followup_messages = [
                    {"role": "user", "content": "echo benign qualification ping"},
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": tool_call_id,
                                "type": "function",
                                "function": {"name": "echo", "arguments": echo_payload},
                            }
                        ],
                    },
                    {
                        "role": "tool",
                        "tool_call_id": tool_call_id,
                        "content": echo_payload,
                    },
                ]
            # Providers reject tool_use/tool_result history unless the tool definitions are resent.
            res2 = adapter.invoke(profile, {"messages": followup_messages, "tools": echo_tools})
            roundtrip_ok = (
                res1.effective_model == profile.observed_effective_model
                and res2.effective_model == profile.observed_effective_model
                and res2.terminal_marker == "complete"
                and res2.settlement == "APPLIED"
            )
            return {
                "effective_model": res2.effective_model,
                "tool_echo_ok": roundtrip_ok,
                "terminal_marker": res2.terminal_marker,
                "quotas": res2.quota_headers or res1.quota_headers,
            }
        if kind == "cancel":
            res = adapter.invoke(profile, {"prompt": "cancel check"}, is_canceled=lambda: True)
            return {"canceled": res.terminal_marker == "canceled" and res.settlement == "ABSENT"}
        if kind == "settlement":
            try:
                res = adapter.invoke(profile, {"prompt": "settlement check"})
                return {"settlement": res.settlement}
            except ProviderHttpError as exc:
                return {"settlement": exc.disposition}
            except AliasDriftError as exc:
                return {"settlement": exc.settlement}
        raise ValueError(f"unknown probe kind: {kind}")

    return qualify_managed_solver(profile=profile, probe_fn=probe, extra_disabled=("inflight_cancel",))
