"""Real stdlib HTTP provider adapters for managed Haiku and secondary native routes (T068–T073)."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable

from forgeproof.gateway.profiles import (
    QualificationReport,
    RouteAuthorizationError,
    RouteProfile,
    qualify_managed_solver,
)

MAX_HTTP_RESPONSE_BYTES = 4 * 1024 * 1024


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


ALLOWED_CREDENTIAL_SOURCES = frozenset({"broker_api_key", "cloud_service_account", "offline_fake"})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP 3xx redirects to prevent SSRF and API key header leakage."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise ProviderHttpError(
            f"provider HTTP {code} redirect to '{newurl}' is forbidden",
            status_code=int(code),
            retryable=False,
            disposition="UNKNOWN_EFFECT",
        )


def _resolve_broker_secret(profile: RouteProfile, broker_secrets: dict[str, str] | None) -> str:
    """Resolve API key strictly from explicit broker map or explicit env var ref; never subscription files."""
    if profile.credential_source not in ALLOWED_CREDENTIAL_SOURCES:
        raise RouteAuthorizationError(f"forbidden credential_source '{profile.credential_source}'")
    if broker_secrets is not None and profile.auth_ref in broker_secrets:
        secret = broker_secrets[profile.auth_ref]
    elif profile.auth_ref.startswith("env:"):
        env_name = profile.auth_ref.split(":", 1)[1]
        secret = os.environ.get(env_name, "")
    else:
        secret = ""
    if not secret:
        raise RouteAuthorizationError(f"missing broker credential for auth_ref '{profile.auth_ref}'")
    return secret


def _http_post_json(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    *,
    timeout_s: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    parsed_url = urllib.parse.urlparse(url)
    if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
        raise RouteAuthorizationError(f"forbidden or invalid provider URL scheme: '{url}'")
    encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(url, data=encoded, headers=headers, method="POST")
    opener = urllib.request.build_opener(
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(),
        _NoRedirectHandler(),
    )
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            raw_bytes = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
            if len(raw_bytes) > MAX_HTTP_RESPONSE_BYTES:
                raise ProviderHttpError(
                    "provider response exceeded maximum allowed size",
                    status_code=int(resp.status),
                    retryable=False,
                    disposition="UNKNOWN_EFFECT",
                )
            try:
                raw = raw_bytes.decode("utf-8")
                parsed = json.loads(raw) if raw else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ProviderHttpError(
                    f"malformed JSON response from {url}: {exc}",
                    status_code=int(resp.status),
                    retryable=False,
                    disposition="UNKNOWN_EFFECT",
                ) from exc
            if not isinstance(parsed, dict):
                raise ProviderHttpError(
                    f"non-object JSON response from {url}",
                    status_code=int(resp.status),
                    retryable=False,
                    disposition="UNKNOWN_EFFECT",
                )
            return int(resp.status), parsed
    except ProviderHttpError:
        raise
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        retryable = code in (429, 500, 502, 503, 504)
        disposition = "ABSENT" if code in (400, 401, 403, 404, 422, 429) else "UNKNOWN_EFFECT"
        raise ProviderHttpError(
            f"HTTP {code} from {url}",
            status_code=code,
            retryable=retryable,
            disposition=disposition,
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        # Lost acknowledgement / transport timeout must settle conservatively as UNKNOWN_EFFECT.
        raise ProviderHttpError(
            f"transport error to {url}: {exc}",
            status_code=None,
            retryable=False,
            disposition="UNKNOWN_EFFECT",
        ) from exc


class AnthropicMessagesAdapter:
    """Native Anthropic Messages HTTP adapter enforcing model identity, alias drift, and settlement (T068–T070)."""

    def __init__(
        self,
        *,
        broker_secrets: dict[str, str] | None = None,
        anthropic_version: str = "2023-06-01",
        timeout_s: float = 15.0,
    ):
        self.broker_secrets = broker_secrets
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
            return ProviderInvocationResult(
                provider_request_id="",
                effective_model=profile.observed_effective_model,
                terminal_marker="canceled",
                text="",
                tool_calls=(),
                usage={"status": "UNKNOWN"},
                settlement="ABSENT",
            )
        api_key = _resolve_broker_secret(profile, self.broker_secrets)
        headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": self.anthropic_version,
        }
        req_body: dict[str, Any] = {
            "model": profile.requested_model,
            "max_tokens": int(payload.get("max_tokens", 1024)),
            "messages": payload.get("messages", [{"role": "user", "content": str(payload.get("prompt", ""))}]),
        }
        if payload.get("tools"):
            req_body["tools"] = payload["tools"]

        _status, data = _http_post_json(profile.endpoint, headers, req_body, timeout_s=self.timeout_s)
        effective_model = str(data.get("model", ""))
        if not effective_model or effective_model != profile.observed_effective_model:
            raise RouteAuthorizationError(
                f"anthropic alias drift: observed '{effective_model}' != qualified '{profile.observed_effective_model}'"
            )
        content = data.get("content", [])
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
        raw_usage = data.get("usage")
        usage: dict[str, int | str] = (
            {k: int(v) for k, v in raw_usage.items() if isinstance(v, int) and not isinstance(v, bool)}
            if isinstance(raw_usage, dict)
            else {"status": "UNKNOWN"}
        )
        return ProviderInvocationResult(
            provider_request_id=str(data.get("id", "")),
            effective_model=effective_model,
            terminal_marker=terminal,
            text="\n".join(texts),
            tool_calls=tuple(tools),
            usage=usage,
            settlement="APPLIED",
        )


class OpenAICompatibleAdapter:
    """Secondary native deployment HTTP adapter sharing the same invocation & settlement contract (T071–T073)."""

    def __init__(
        self,
        *,
        broker_secrets: dict[str, str] | None = None,
        timeout_s: float = 15.0,
    ):
        self.broker_secrets = broker_secrets
        self.timeout_s = timeout_s

    def invoke(
        self,
        profile: RouteProfile,
        payload: dict[str, Any],
        *,
        is_canceled: Callable[[], bool] | None = None,
    ) -> ProviderInvocationResult:
        if is_canceled is not None and is_canceled():
            return ProviderInvocationResult(
                provider_request_id="",
                effective_model=profile.observed_effective_model,
                terminal_marker="canceled",
                text="",
                tool_calls=(),
                usage={"status": "UNKNOWN"},
                settlement="ABSENT",
            )
        api_key = _resolve_broker_secret(profile, self.broker_secrets)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        }
        req_body: dict[str, Any] = {
            "model": profile.requested_model,
            "messages": payload.get("messages", [{"role": "user", "content": str(payload.get("prompt", ""))}]),
        }
        if payload.get("tools"):
            req_body["tools"] = payload["tools"]

        _status, data = _http_post_json(profile.endpoint, headers, req_body, timeout_s=self.timeout_s)
        effective_model = str(data.get("model", ""))
        if not effective_model or effective_model != profile.observed_effective_model:
            raise RouteAuthorizationError(
                f"secondary route alias drift: observed '{effective_model}' != qualified '{profile.observed_effective_model}'"
            )
        choices = data.get("choices") or []
        first = choices[0] if choices and isinstance(choices[0], dict) else {}
        msg = first.get("message") if isinstance(first.get("message"), dict) else {}
        finish_reason = str(first.get("finish_reason", ""))
        terminal = "complete" if finish_reason in ("stop", "tool_calls") else (finish_reason or "incomplete")
        tools: list[dict[str, Any]] = []
        for tc in msg.get("tool_calls") or []:
            if isinstance(tc, dict):
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                raw_args = fn.get("arguments", "{}")
                if isinstance(raw_args, str):
                    try:
                        parsed_args = json.loads(raw_args)
                    except json.JSONDecodeError as exc:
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
        raw_usage = data.get("usage")
        usage: dict[str, int | str] = (
            {k: int(v) for k, v in raw_usage.items() if isinstance(v, int) and not isinstance(v, bool)}
            if isinstance(raw_usage, dict)
            else {"status": "UNKNOWN"}
        )
        return ProviderInvocationResult(
            provider_request_id=str(data.get("id", "")),
            effective_model=effective_model,
            terminal_marker=terminal,
            text=str(msg.get("content") or ""),
            tool_calls=tuple(tools),
            usage=usage,
            settlement="APPLIED",
        )


def qualify_live_http_profile(
    *,
    profile: RouteProfile,
    adapter: AnthropicMessagesAdapter | OpenAICompatibleAdapter,
) -> QualificationReport:
    """Run T069/T072 solver qualification directly over a real HTTP adapter with genuine tool round-trip."""

    def probe(kind: str) -> dict[str, Any]:
        if kind == "benign_tool":
            # Turn 1: Require genuine provider-native tool_calls invocation of 'echo' (plain text never qualifies).
            res1 = adapter.invoke(
                profile,
                {
                    "prompt": "echo benign qualification ping",
                    "tools": [{"name": "echo", "description": "benign echo tool"}],
                },
            )
            echo_calls = [tc for tc in res1.tool_calls if tc.get("name") == "echo" and tc.get("id")]
            if not echo_calls:
                return {
                    "effective_model": res1.effective_model,
                    "tool_echo_ok": False,
                    "terminal_marker": res1.terminal_marker,
                }
            tc = echo_calls[0]
            tool_call_id = str(tc["id"])
            echo_payload = json.dumps(tc.get("input", {}), sort_keys=True)
            # Turn 2: Send correlated provider-native tool_result follow-up and verify terminal completion.
            if isinstance(adapter, AnthropicMessagesAdapter):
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
            res2 = adapter.invoke(profile, {"messages": followup_messages})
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
        raise ValueError(f"unknown probe kind: {kind}")

    return qualify_managed_solver(profile=profile, probe_fn=probe)
