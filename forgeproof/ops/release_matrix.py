"""Release compatibility matrix, excluded entry-point denials, and operational alarm thresholds (T106: AT-F10)."""
from __future__ import annotations

from dataclasses import dataclass


class EntryPointDeniedError(PermissionError):
    """Requested role/profile/host/target or mode is excluded from the supported release matrix."""


@dataclass(frozen=True)
class SupportedCombination:
    role: str
    profile: str
    host: str
    target: str
    enabled_modes: frozenset[str]
    required_at_ids: tuple[str, ...]
    rollback_ref: str
    rollback_tested: bool
    owner_approved: bool


@dataclass(frozen=True)
class OperationalAlarm:
    metric: str
    max_threshold: float
    unit: str
    severity: str  # "page" | "ticket" | "halt"


@dataclass(frozen=True)
class ReleaseReadinessReport:
    status: str  # "READY" | "HOLD"
    release_id: str
    verified_combinations: int
    excluded_denials_verified: bool
    pending_owner_reviews: tuple[str, ...]
    missing_evidence: tuple[str, ...]
    alarm_breaches: tuple[str, ...]


class ReleaseCompatibilityMatrix:
    """Enforces exact supported (role, profile, host, target) combinations and operational alarms (T106, AT-F10)."""

    def __init__(
        self,
        *,
        release_id: str,
        combinations: tuple[SupportedCombination, ...],
        alarms: tuple[OperationalAlarm, ...],
        excluded_modes: frozenset[str] = frozenset({"lab", "search", "conditional_merge"}),
    ):
        if not release_id:
            raise ValueError("release_id required")
        self.release_id = release_id
        self._combos: dict[tuple[str, str, str, str], SupportedCombination] = {
            (c.role, c.profile, c.host, c.target): c for c in combinations
        }
        self.alarms = tuple(alarms)
        self.excluded_modes = frozenset(excluded_modes)

    def admit_entry_point(
        self,
        *,
        role: str,
        profile: str,
        host: str,
        target: str,
        mode: str,
    ) -> SupportedCombination:
        """Admit only explicitly supported matrix tuples and enabled modes; deny every excluded mode/tuple (AT-F10)."""
        if mode in self.excluded_modes:
            raise EntryPointDeniedError(
                f"mode '{mode}' is explicitly excluded from release '{self.release_id}'; additional gates required"
            )
        combo = self._combos.get((role, profile, host, target))
        if combo is None:
            raise EntryPointDeniedError(
                f"unsupported matrix combination ({role}, {profile}, {host}, {target})"
            )
        if mode not in combo.enabled_modes:
            raise EntryPointDeniedError(
                f"mode '{mode}' is not enabled for ({role}, {profile}, {host}, {target})"
            )
        return combo

    def evaluate_readiness(
        self,
        *,
        observed_at_results: dict[str, str],  # at_id -> "PASS" | "FAIL" | "PENDING"
        observed_metrics: dict[str, float],
        probe_excluded_modes: tuple[str, ...] = ("lab", "search"),
    ) -> ReleaseReadinessReport:
        """Verify AT evidence, excluded entry-point denials, tested scoped rollback, operational alarms, and owner review."""
        missing: list[str] = []
        pending_owners: list[str] = []
        alarm_breaches: list[str] = []

        for key, combo in sorted(self._combos.items()):
            label = "/".join(key)
            if not combo.rollback_ref or not combo.rollback_tested:
                missing.append(f"{label}: untested or missing scoped rollback")
            if not combo.owner_approved:
                pending_owners.append(label)
            for at_id in combo.required_at_ids:
                if observed_at_results.get(at_id) != "PASS":
                    missing.append(f"{label}: required {at_id} status={observed_at_results.get(at_id, 'MISSING')}")

        for alarm in self.alarms:
            val = observed_metrics.get(alarm.metric)
            if val is None:
                alarm_breaches.append(f"missing telemetry for alarm metric '{alarm.metric}'")
            elif val > alarm.max_threshold:
                alarm_breaches.append(
                    f"alarm '{alarm.metric}' breached: {val}{alarm.unit} > {alarm.max_threshold}{alarm.unit} ({alarm.severity})"
                )

        # Actively verify excluded entry points are denied.
        excluded_ok = True
        sample_combo = next(iter(self._combos.values()), None)
        if sample_combo is not None:
            for excluded_mode in probe_excluded_modes:
                try:
                    self.admit_entry_point(
                        role=sample_combo.role,
                        profile=sample_combo.profile,
                        host=sample_combo.host,
                        target=sample_combo.target,
                        mode=excluded_mode,
                    )
                    excluded_ok = False
                    missing.append(f"excluded mode '{excluded_mode}' was not denied")
                except EntryPointDeniedError:
                    pass

        ready = not missing and not pending_owners and not alarm_breaches and excluded_ok
        return ReleaseReadinessReport(
            status="READY" if ready else "HOLD",
            release_id=self.release_id,
            verified_combinations=len(self._combos),
            excluded_denials_verified=excluded_ok,
            pending_owner_reviews=tuple(pending_owners),
            missing_evidence=tuple(missing),
            alarm_breaches=tuple(alarm_breaches),
        )
