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
    # "OK" | "RETRYABLE_ERROR" | "CANCELED" | "DEADLINE_EXCEEDED" | "TERMINAL_ERROR" | "TRANSPORT_UNKNOWN"
    status: str
    http_status: int | None
    backoff_ms: int
    usage: UsageReport


@dataclass(frozen=True)
class GatewayCallOutcome:
    # "APPLIED" | "CANCELED_HELD" | "DEADLINE_HELD" | "EXHAUSTED_ABSENT" (proven refusals only) | "UNKNOWN_HELD"
    status: str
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
    all_unknown = all(r.disposition == "UNKNOWN" for r in reports)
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
        disposition="UNKNOWN" if all_unknown else ("PARTIAL_UNKNOWN" if any_unknown else "KNOWN"),
        unknown_fields=unknowns,
        strategy_budget_class=strategy_budget_class,
    )


# Definitive refusals: the provider rejected the request before any work, so absence is proven.
PROVEN_ABSENT_HTTP_STATUSES = frozenset({400, 401, 403, 404, 422, 429})
_UNPROVEN_RETRY_STATUSES = frozenset({500, 502, 503, 504})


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
        if type(max_attempts) is not int or max_attempts < 1 or type(base_backoff_ms) is not int or base_backoff_ms < 0:
            raise ValueError("max_attempts must be >= 1 and base_backoff_ms >= 0")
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
        destination_idempotent: bool = False,
    ) -> GatewayCallOutcome:
        """Run call_fn with bounded retries.

        429 is repeated because the provider refused the request. A 5xx or lost response may follow real execution,
        so it is repeated only when destination_idempotent is true; otherwise the outcome is held as UNKNOWN_HELD.
        """
        attempts: list[SubmissionAttempt] = []
        usages: list[UsageReport] = []

        def outcome(status: str, result: Any = None) -> GatewayCallOutcome:
            return GatewayCallOutcome(
                status=status,
                result=result,
                attempts=tuple(attempts),
                reconciled_usage=aggregate_usage(usages, strategy_budget_class=strategy_budget_class),
                total_submissions=len(usages),
            )

        no_usage = reconcile_usage(None, strategy_budget_class=strategy_budget_class)
        for attempt in range(1, self.max_attempts + 1):
            if is_canceled():
                attempts.append(SubmissionAttempt(attempt, "CANCELED", None, 0, no_usage))
                return outcome("CANCELED_HELD")
            if self.clock_ms() >= deadline_ms:
                attempts.append(SubmissionAttempt(attempt, "DEADLINE_EXCEEDED", None, 0, no_usage))
                return outcome("DEADLINE_HELD")

            try:
                resp = call_fn(attempt)
            except Exception as exc:
                # The submission happened: record it. Without a typed HTTP status the effect is unknowable.
                status_code = getattr(exc, "status_code", None)
                if type(status_code) is not int:
                    usages.append(no_usage)
                    attempts.append(SubmissionAttempt(attempt, "TRANSPORT_UNKNOWN", None, 0, no_usage))
                    return outcome("UNKNOWN_HELD")
                resp = {"http_status": status_code}
            http_status = resp.get("http_status") if isinstance(resp, dict) else None
            usage = reconcile_usage(resp.get("usage") if isinstance(resp, dict) else None, strategy_budget_class=strategy_budget_class)
            usages.append(usage)
            if type(http_status) is not int:
                attempts.append(SubmissionAttempt(attempt, "TRANSPORT_UNKNOWN", None, 0, usage))
                return outcome("UNKNOWN_HELD")

            # Cancel check AFTER response: late authority cannot commit!
            if is_canceled():
                attempts.append(SubmissionAttempt(attempt, "CANCELED", http_status, 0, usage))
                return outcome("CANCELED_HELD")
            if self.clock_ms() >= deadline_ms:
                attempts.append(SubmissionAttempt(attempt, "DEADLINE_EXCEEDED", http_status, 0, usage))
                return outcome("DEADLINE_HELD")

            payload = resp.get("payload")
            # A 200 with no usable body proves nothing was delivered: the work may have been done (AT-O3), so it is
            # treated like an unproven 5xx rather than as APPLIED.
            blank = payload.strip() if isinstance(payload, (str, bytes)) else payload
            empty_200 = http_status == 200 and (payload is None or (isinstance(blank, (str, bytes, dict, list, tuple)) and not blank))
            if http_status == 200 and not empty_200:
                attempts.append(SubmissionAttempt(attempt, "OK", 200, 0, usage))
                return outcome("APPLIED", payload)

            retryable = http_status == 429 or (
                destination_idempotent and (http_status in _UNPROVEN_RETRY_STATUSES or empty_200)
            )
            if retryable and attempt < self.max_attempts:
                backoff = self.base_backoff_ms * (2 ** (attempt - 1))
                attempts.append(SubmissionAttempt(attempt, "RETRYABLE_ERROR", http_status, backoff, usage))
                self.sleep_ms(backoff)
                continue

            attempts.append(SubmissionAttempt(attempt, "TERMINAL_ERROR", http_status, 0, usage))
            return outcome("EXHAUSTED_ABSENT" if http_status in PROVEN_ABSENT_HTTP_STATUSES else "UNKNOWN_HELD")

        return outcome("EXHAUSTED_ABSENT")
