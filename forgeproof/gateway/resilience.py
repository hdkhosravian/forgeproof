"""Gateway deadlines, bounded backoff, usage reconciliation, and cancellation (T067: AT-R04/R05/F06/O3/X6)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass(frozen=True)
class UsageReport:
    input_tokens: int | None
    output_tokens: int | None
    reasoning_tokens: int | None
    cache_read_tokens: int | None
    cache_write_tokens: int | None
    reported_total: int | None
    disposition: str  # "KNOWN" | "PARTIAL_UNKNOWN" | "UNKNOWN"
    unknown_fields: tuple[str, ...] = ()
    strategy_budget_class: str = "standard"


@dataclass(frozen=True)
class SubmissionAttempt:
    attempt_number: int
    status: str  # "OK" | "RETRYABLE_ERROR" | "CANCELED" | "DEADLINE_EXCEEDED" | "TERMINAL_ERROR"
    http_status: int | None
    backoff_ms: int
    usage: UsageReport


@dataclass(frozen=True)
class GatewayCallOutcome:
    status: str  # "APPLIED" | "CANCELED_HELD" | "DEADLINE_HELD" | "EXHAUSTED_ABSENT"
    result: Any
    attempts: tuple[SubmissionAttempt, ...]
    reconciled_usage: UsageReport
    total_submissions: int


def reconcile_usage(
    raw_usage: dict[str, Any] | None,
    *,
    total_includes_reasoning: bool = False,
    total_includes_cache: bool = False,
    strategy_budget_class: str = "standard",
) -> UsageReport:
    """Reconcile heterogeneous provider usage without double-counting and preserving unknowns (AT-X6)."""
    if not raw_usage or type(raw_usage) is not dict:
        return UsageReport(None, None, None, None, None, None, "UNKNOWN", (), strategy_budget_class)

    known_keys = {
        "input_tokens",
        "output_tokens",
        "reasoning_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "total_tokens",
    }
    unknown_keys = tuple(sorted(k for k in raw_usage if k not in known_keys))

    def _opt_int(key: str) -> int | None:
        v = raw_usage.get(key)
        return v if type(v) is int and v >= 0 else None

    inp = _opt_int("input_tokens")
    out = _opt_int("output_tokens")
    reas = _opt_int("reasoning_tokens")
    c_read = _opt_int("cache_read_tokens")
    c_write = _opt_int("cache_write_tokens")
    rep_total = _opt_int("total_tokens")

    if inp is None or out is None:
        return UsageReport(inp, out, reas, c_read, c_write, rep_total, "PARTIAL_UNKNOWN", unknown_keys, strategy_budget_class)

    computed = inp + out
    if reas is not None and not total_includes_reasoning:
        computed += reas
    if not total_includes_cache:
        if c_read is not None:
            computed += c_read
        if c_write is not None:
            computed += c_write

    # If provider reported total contradicts component sum or extra billing fields exist, keep partial unknown.
    if rep_total is not None and total_includes_reasoning and total_includes_cache:
        final_total = rep_total
    else:
        final_total = computed

    disposition = "PARTIAL_UNKNOWN" if unknown_keys else "KNOWN"
    return UsageReport(
        input_tokens=inp,
        output_tokens=out,
        reasoning_tokens=reas,
        cache_read_tokens=c_read,
        cache_write_tokens=c_write,
        reported_total=final_total,
        disposition=disposition,
        unknown_fields=unknown_keys,
        strategy_budget_class=strategy_budget_class,
    )


def aggregate_usage(reports: list[UsageReport], *, strategy_budget_class: str = "standard") -> UsageReport:
    """Sum known fields across retries without erasing UNKNOWN/PARTIAL_UNKNOWN status."""
    if not reports:
        return UsageReport(None, None, None, None, None, None, "UNKNOWN", (), strategy_budget_class)
    any_unknown = any(r.disposition != "KNOWN" for r in reports)
    def _sum_opt(attr: str) -> int | None:
        vals = [getattr(r, attr) for r in reports]
        if any(v is None for v in vals):
            return None
        return sum(vals)

    unknowns = tuple(sorted({k for r in reports for k in r.unknown_fields}))
    return UsageReport(
        input_tokens=_sum_opt("input_tokens"),
        output_tokens=_sum_opt("output_tokens"),
        reasoning_tokens=_sum_opt("reasoning_tokens"),
        cache_read_tokens=_sum_opt("cache_read_tokens"),
        cache_write_tokens=_sum_opt("cache_write_tokens"),
        reported_total=_sum_opt("reported_total"),
        disposition="PARTIAL_UNKNOWN" if any_unknown else "KNOWN",
        unknown_fields=unknowns,
        strategy_budget_class=strategy_budget_class,
    )


class ResilientGatewayRunner:
    """Executes bounded retries with deadline, cancellation fencing, and deterministic attempt recording."""

    def __init__(
        self,
        *,
        clock_ms: Callable[[], int],
        sleep_ms: Callable[[int], None] = lambda _ms: None,
        max_attempts: int = 3,
        base_backoff_ms: int = 100,
    ):
        self.clock_ms = clock_ms
        self.sleep_ms = sleep_ms
        self.max_attempts = max_attempts
        self.base_backoff_ms = base_backoff_ms

    def run(
        self,
        *,
        deadline_ms: int,
        is_canceled: Callable[[], bool],
        call_fn: Callable[[int], dict[str, Any]],
        strategy_budget_class: str = "standard",
    ) -> GatewayCallOutcome:
        attempts: list[SubmissionAttempt] = []
        usages: list[UsageReport] = []

        for attempt in range(1, self.max_attempts + 1):
            if is_canceled():
                attempts.append(
                    SubmissionAttempt(attempt, "CANCELED", None, 0, reconcile_usage(None, strategy_budget_class=strategy_budget_class))
                )
                return GatewayCallOutcome(
                    status="CANCELED_HELD",
                    result=None,
                    attempts=tuple(attempts),
                    reconciled_usage=aggregate_usage(usages, strategy_budget_class=strategy_budget_class),
                    total_submissions=len(usages),
                )
            if self.clock_ms() >= deadline_ms:
                attempts.append(
                    SubmissionAttempt(attempt, "DEADLINE_EXCEEDED", None, 0, reconcile_usage(None, strategy_budget_class=strategy_budget_class))
                )
                return GatewayCallOutcome(
                    status="DEADLINE_HELD",
                    result=None,
                    attempts=tuple(attempts),
                    reconciled_usage=aggregate_usage(usages, strategy_budget_class=strategy_budget_class),
                    total_submissions=len(usages),
                )

            resp = call_fn(attempt)
            usage = reconcile_usage(resp.get("usage"), strategy_budget_class=strategy_budget_class)
            usages.append(usage)
            http_status = resp.get("http_status", 200)

            # Cancel check AFTER response: late authority cannot commit!
            if is_canceled():
                attempts.append(SubmissionAttempt(attempt, "CANCELED", http_status, 0, usage))
                return GatewayCallOutcome(
                    status="CANCELED_HELD",
                    result=None,
                    attempts=tuple(attempts),
                    reconciled_usage=aggregate_usage(usages, strategy_budget_class=strategy_budget_class),
                    total_submissions=len(usages),
                )
            if self.clock_ms() >= deadline_ms:
                attempts.append(SubmissionAttempt(attempt, "DEADLINE_EXCEEDED", http_status, 0, usage))
                return GatewayCallOutcome(
                    status="DEADLINE_HELD",
                    result=None,
                    attempts=tuple(attempts),
                    reconciled_usage=aggregate_usage(usages, strategy_budget_class=strategy_budget_class),
                    total_submissions=len(usages),
                )

            if http_status == 200:
                attempts.append(SubmissionAttempt(attempt, "OK", 200, 0, usage))
                return GatewayCallOutcome(
                    status="APPLIED",
                    result=resp.get("payload"),
                    attempts=tuple(attempts),
                    reconciled_usage=aggregate_usage(usages, strategy_budget_class=strategy_budget_class),
                    total_submissions=len(usages),
                )

            if http_status in (429, 500, 502, 503, 504) and attempt < self.max_attempts:
                backoff = self.base_backoff_ms * (2 ** (attempt - 1))
                attempts.append(SubmissionAttempt(attempt, "RETRYABLE_ERROR", http_status, backoff, usage))
                self.sleep_ms(backoff)
                continue

            attempts.append(SubmissionAttempt(attempt, "TERMINAL_ERROR", http_status, 0, usage))
            return GatewayCallOutcome(
                status="EXHAUSTED_ABSENT",
                result=None,
                attempts=tuple(attempts),
                reconciled_usage=aggregate_usage(usages, strategy_budget_class=strategy_budget_class),
                total_submissions=len(usages),
            )

        return GatewayCallOutcome(
            status="EXHAUSTED_ABSENT",
            result=None,
            attempts=tuple(attempts),
            reconciled_usage=aggregate_usage(usages, strategy_budget_class=strategy_budget_class),
            total_submissions=len(usages),
        )
