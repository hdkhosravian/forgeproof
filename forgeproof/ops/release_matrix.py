"""Release compatibility matrix, excluded entry-point denials, and operational alarm thresholds (T106: AT-F10)."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Mapping

# T106 'Needs': each prerequisite task must contribute typed passing evidence bound to this release.
REQUIRED_PREREQUISITE_KINDS: Mapping[str, str] = {
    "T093": "paired_evaluation_promotion",
    "T096": "ops_drill_report",
    "T097": "install_upgrade_rollback",
    "T104": "scoped_engineering_rules",
    "T105": "retention_recipient_tracking",
}
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class PrerequisiteEvidence:
    """Reference to the passing evidence record a prerequisite task produced for exactly this release."""

    task_id: str
    kind: str
    release_id: str
    digest: str
    outcome: str = "PASS"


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

    @property
    def combo_label(self) -> str:
        return f"{self.role}/{self.profile}/{self.host}/{self.target}"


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
    unevaluated_exclusions: tuple[str, ...] = ()


def combination_at_key(combo: SupportedCombination, at_id: str) -> str:
    """Canonical key binding an acceptance scenario observation to an exact matrix combination."""
    return f"{combo.combo_label}:{at_id}"


class ReleaseCompatibilityMatrix:
    """Enforces exact supported (role, profile, host, target) combinations and operational alarms (T106, AT-F10)."""

    def __init__(
        self,
        *,
        release_id: str,
        combinations: tuple[SupportedCombination, ...],
        alarms: tuple[OperationalAlarm, ...],
        excluded_modes: frozenset[str] = frozenset({"lab", "search", "conditional_merge"}),
        prerequisite_evidence: tuple[PrerequisiteEvidence, ...] = (),
    ):
        if not release_id:
            raise ValueError("release_id required")
        self.release_id = release_id
        self._combos: dict[tuple[str, str, str, str], SupportedCombination] = {
            (c.role, c.profile, c.host, c.target): c for c in combinations
        }
        self.alarms = tuple(alarms)
        self.excluded_modes = frozenset(excluded_modes)
        self.prerequisite_evidence = tuple(prerequisite_evidence)

    def _check_prerequisites(self) -> list[str]:
        problems: list[str] = []
        by_task: dict[str, list[PrerequisiteEvidence]] = {}
        for ev in self.prerequisite_evidence:
            by_task.setdefault(ev.task_id, []).append(ev)
        for task_id, kind in REQUIRED_PREREQUISITE_KINDS.items():
            refs = by_task.get(task_id, [])
            if not refs:
                problems.append(f"missing_prerequisite_evidence:{task_id}")
            elif not any(
                e.kind == kind and e.release_id == self.release_id and e.outcome == "PASS"
                and _SHA256_HEX.fullmatch(e.digest or "") is not None
                for e in refs
            ):
                problems.append(f"invalid_prerequisite_evidence:{task_id}: need passing '{kind}' for {self.release_id} with sha256 digest")
        return problems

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

    @staticmethod
    def _resolve_at_status(
        observed_at_results: Mapping[str | tuple[str, str, str, str, str], str],
        *,
        key: tuple[str, str, str, str],
        label: str,
        at_id: str,
        multi_combo: bool,
        require_scoped_at_keys: bool,
    ) -> str:
        scoped_str_key = f"{label}:{at_id}"
        if scoped_str_key in observed_at_results:
            return str(observed_at_results[scoped_str_key])
        scoped_tuple_key = (*key, at_id)
        if scoped_tuple_key in observed_at_results:
            return str(observed_at_results[scoped_tuple_key])
        if require_scoped_at_keys:
            return "MISSING_SCOPED_OBSERVATION"
        # If ANY combination supplied a scoped observation for this AT, never let an unscoped flat key mask a missing one.
        has_any_scoped_for_at = any(
            (isinstance(k, str) and k.endswith(f":{at_id}"))
            or (isinstance(k, tuple) and len(k) == 5 and k[4] == at_id)
            for k in observed_at_results
        )
        if has_any_scoped_for_at:
            return "MISSING_SCOPED_OBSERVATION"
        if multi_combo and at_id in observed_at_results:
            # Flat unscoped AT observation cannot prove per-combination pass across distinct matrix rows!
            return "UNSCOPED_AMBIGUOUS"
        return str(observed_at_results.get(at_id, "MISSING"))

    def evaluate_readiness(
        self,
        *,
        observed_at_results: Mapping[str | tuple[str, str, str, str, str], str],
        observed_metrics: Mapping[str, float],
        probe_excluded_modes: tuple[str, ...] = ("lab", "search"),
        require_scoped_at_keys: bool = False,
    ) -> ReleaseReadinessReport:
        """Verify non-empty matrix, combination-bound AT evidence, exhaustive exclusion denials, rollback, alarms, and owner review."""
        missing: list[str] = []
        pending_owners: list[str] = []
        alarm_breaches: list[str] = []
        unevaluated_exclusions: list[str] = []

        if not self._combos:
            missing.append("empty_compatibility_matrix: at least one supported combination required")
            unevaluated_exclusions.extend(sorted(self.excluded_modes))
            return ReleaseReadinessReport(
                status="HOLD",
                release_id=self.release_id,
                verified_combinations=0,
                excluded_denials_verified=False,
                pending_owner_reviews=(),
                missing_evidence=tuple(missing),
                alarm_breaches=(),
                unevaluated_exclusions=tuple(unevaluated_exclusions),
            )

        missing.extend(self._check_prerequisites())
        multi_combo = len(self._combos) > 1
        verified_count = 0
        for key, combo in sorted(self._combos.items()):
            label = "/".join(key)
            combo_ok = True
            if not combo.rollback_ref or not combo.rollback_tested:
                missing.append(f"{label}: untested or missing scoped rollback")
                combo_ok = False
            if not combo.owner_approved:
                pending_owners.append(label)
                combo_ok = False
            if not combo.required_at_ids:
                missing.append(f"{label}: no required acceptance scenarios declared")
                combo_ok = False
            for at_id in combo.required_at_ids:
                status = self._resolve_at_status(
                    observed_at_results,
                    key=key,
                    label=label,
                    at_id=at_id,
                    multi_combo=multi_combo,
                    require_scoped_at_keys=require_scoped_at_keys,
                )
                if status != "PASS":
                    missing.append(f"{label}: required {at_id} status={status}")
                    combo_ok = False
            if combo_ok:
                verified_count += 1

        for alarm in self.alarms:
            val = observed_metrics.get(alarm.metric)
            if val is None or type(val) not in (int, float) or not math.isfinite(float(val)):
                alarm_breaches.append(f"missing or non-finite telemetry for alarm metric '{alarm.metric}'")
            elif float(val) > alarm.max_threshold:
                alarm_breaches.append(
                    f"alarm '{alarm.metric}' breached: {val}{alarm.unit} > {alarm.max_threshold}{alarm.unit} ({alarm.severity})"
                )

        # Actively verify excluded entry points are denied across EVERY supported combination!
        excluded_ok = True
        if not probe_excluded_modes:
            excluded_ok = False
            unevaluated_exclusions.extend(sorted(self.excluded_modes))
            missing.append("excluded_modes_not_probed: at least one excluded mode must be actively probed")
        else:
            probed_set = set(probe_excluded_modes)
            for m in sorted(self.excluded_modes - probed_set):
                unevaluated_exclusions.append(m)
            for key, combo in sorted(self._combos.items()):
                label = "/".join(key)
                for excluded_mode in probe_excluded_modes:
                    try:
                        self.admit_entry_point(
                            role=combo.role,
                            profile=combo.profile,
                            host=combo.host,
                            target=combo.target,
                            mode=excluded_mode,
                        )
                        excluded_ok = False
                        missing.append(f"{label}: excluded mode '{excluded_mode}' was not denied")
                    except EntryPointDeniedError:
                        pass

        ready = not missing and not pending_owners and not alarm_breaches and excluded_ok
        return ReleaseReadinessReport(
            status="READY" if ready else "HOLD",
            release_id=self.release_id,
            verified_combinations=verified_count,
            excluded_denials_verified=excluded_ok,
            pending_owner_reviews=tuple(pending_owners),
            missing_evidence=tuple(missing),
            alarm_breaches=tuple(alarm_breaches),
            unevaluated_exclusions=tuple(unevaluated_exclusions),
        )
