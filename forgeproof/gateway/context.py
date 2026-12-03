"""Native context preflight, deterministic optional trimming, and typed restart state (T065: AT-F13, AT-M3)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class OptionalExcerpt:
    excerpt_id: str
    priority: int  # higher number = trimmed first
    text: str
    source_version: str


@dataclass(frozen=True)
class TypedRestartState:
    """Only typed state crosses restarts: contract/ADR refs, unresolved checks, pending effects."""

    task: str
    contract_ref: str
    adr_refs: tuple[str, ...]
    unresolved_check_ids: tuple[str, ...]
    pending_effect_keys: tuple[str, ...]
    paired_tool_results: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class PreflightResult:
    status: str  # "FIT" | "CONTEXT_SHORTFALL"
    total_tokens: int
    context_limit: int
    output_reserve: int
    included_excerpts: tuple[str, ...]
    trimmed_excerpts: tuple[str, ...]
    unresolved_check_ids: tuple[str, ...]
    pending_effect_keys: tuple[str, ...]
    assembled_envelope: dict | None


def default_token_estimator(text: str) -> int:
    """Conservative token estimator (~3 chars per token + overhead); routes plug in native estimators."""
    if not text:
        return 0
    return (len(text.encode("utf-8")) + 2) // 3


def preflight_native_context(
    *,
    system_policy: str,
    restart_state: TypedRestartState,
    tool_schemas_json: str,
    optional_excerpts: list[OptionalExcerpt] | tuple[OptionalExcerpt, ...],
    context_limit_tokens: int,
    output_reserve_tokens: int,
    token_estimator: Callable[[str], int] = default_token_estimator,
) -> PreflightResult:
    """Measure complete native envelope with output reserve; trim optional excerpts first; fail closed on mandatory overflow."""
    if context_limit_tokens <= 0 or output_reserve_tokens < 0 or output_reserve_tokens >= context_limit_tokens:
        raise ValueError("invalid context_limit_tokens or output_reserve_tokens")

    mandatory_blocks = [
        system_policy,
        restart_state.contract_ref,
        ",".join(restart_state.adr_refs),
        ",".join(restart_state.unresolved_check_ids),
        ",".join(restart_state.pending_effect_keys),
        ";".join(f"{k}={v}" for k, v in restart_state.paired_tool_results),
        tool_schemas_json,
    ]
    mandatory_tokens = sum(token_estimator(b) for b in mandatory_blocks)
    available_for_inputs = context_limit_tokens - output_reserve_tokens

    # Mandatory overflow: never drop immutable policy, contract refs, unresolved check IDs, or pending effects!
    if mandatory_tokens > available_for_inputs:
        return PreflightResult(
            status="CONTEXT_SHORTFALL",
            total_tokens=mandatory_tokens + output_reserve_tokens,
            context_limit=context_limit_tokens,
            output_reserve=output_reserve_tokens,
            included_excerpts=(),
            trimmed_excerpts=tuple(e.excerpt_id for e in optional_excerpts),
            unresolved_check_ids=restart_state.unresolved_check_ids,
            pending_effect_keys=restart_state.pending_effect_keys,
            assembled_envelope=None,
        )

    # Sort optional excerpts so lower priority numbers are kept first, higher numbers trimmed first.
    ordered = sorted(optional_excerpts, key=lambda e: (e.priority, e.excerpt_id))
    used = mandatory_tokens
    included: list[OptionalExcerpt] = []
    trimmed: list[str] = []
    for ex in ordered:
        cost = token_estimator(ex.text)
        if used + cost <= available_for_inputs:
            included.append(ex)
            used += cost
        else:
            trimmed.append(ex.excerpt_id)

    envelope = {
        "system_policy": system_policy,
        "task": restart_state.task,
        "contract_ref": restart_state.contract_ref,
        "adr_refs": list(restart_state.adr_refs),
        "unresolved_check_ids": list(restart_state.unresolved_check_ids),
        "pending_effect_keys": list(restart_state.pending_effect_keys),
        "paired_tool_results": list(restart_state.paired_tool_results),
        "tool_schemas": tool_schemas_json,
        "excerpts": [
            {"id": e.excerpt_id, "source_version": e.source_version, "text": e.text}
            for e in included
        ],
        "output_reserve": output_reserve_tokens,
    }
    return PreflightResult(
        status="FIT",
        total_tokens=used + output_reserve_tokens,
        context_limit=context_limit_tokens,
        output_reserve=output_reserve_tokens,
        included_excerpts=tuple(e.excerpt_id for e in included),
        trimmed_excerpts=tuple(trimmed),
        unresolved_check_ids=restart_state.unresolved_check_ids,
        pending_effect_keys=restart_state.pending_effect_keys,
        assembled_envelope=envelope,
    )
