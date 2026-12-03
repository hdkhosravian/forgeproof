"""Predeclared confirmation design and journaled consumed-look ledger (T080: AT-F07)."""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass

from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.core.canonical import canonical_json


class LookBudgetExhaustedError(RuntimeError):
    """All predeclared confirmation looks have been consumed (including aborted looks)."""


@dataclass(frozen=True)
class ConfirmationDesign:
    design_id: str
    contender_id: str
    incumbent_id: str
    metric_name: str
    minimum_useful_effect: float
    alpha: float
    max_looks: int
    workload_id: str


@dataclass(frozen=True)
class LookOutcome:
    design_id: str
    look_index: int
    max_looks: int
    z_score: float
    critical_z: float
    decision: str  # "REJECT_NULL_CONFIRM_GAIN" | "CONTINUE" | "STOP_NO_GAIN" | "ABORTED"
    consumed_looks: int
    observations_digest: str = ""
    workload_id: str = ""


def _require_finite_float(value: object, name: str) -> float:
    if type(value) not in (int, float):
        raise ValueError(f"{name} must be a finite number")
    out = float(value)
    if not math.isfinite(out):
        raise ValueError(f"{name} must be finite")
    return out


def _float_to_canonical_str(value: float) -> str:
    if math.isinf(value):
        return "inf" if value > 0 else "-inf"
    if not math.isfinite(value):
        raise ValueError("non-finite float cannot be serialized")
    # Normalize -0.0 to 0.0 and use exact IEEE-754 hex representation for lossless roundtrip.
    if value == 0.0:
        value = 0.0
    return value.hex()


def _canonical_str_to_float(raw: str) -> float:
    if raw == "inf":
        return math.inf
    if raw == "-inf":
        return -math.inf
    return float.fromhex(raw)


def compute_look_observations_digest(
    *,
    design_id: str,
    workload_id: str,
    aborted: bool,
    paired_differences: list[float] | None,
) -> tuple[str, int]:
    """Validate finite paired differences and bind them canonically to design + workload."""
    if type(aborted) is not bool:
        raise ValueError("aborted must be bool")
    if paired_differences is None:
        encoded_diffs: list[str] | None = None
        n_obs = 0
    else:
        if not isinstance(paired_differences, (list, tuple)):
            raise ValueError("paired_differences must be a sequence of finite floats or None")
        encoded_diffs = [
            _float_to_canonical_str(_require_finite_float(x, f"paired_differences[{i}]"))
            for i, x in enumerate(paired_differences)
        ]
        n_obs = len(encoded_diffs)
    payload = {
        "design_id": design_id,
        "workload_id": workload_id,
        "aborted": aborted,
        "n_observations": n_obs,
        "paired_differences_hex": encoded_diffs,
    }
    digest = hashlib.sha256(
        b"forgeproof.confirmation_look.v1\x00" + canonical_json(payload)
    ).hexdigest()
    return digest, n_obs


def obrien_fleming_critical_z(alpha: float, look_index: int, max_looks: int) -> float:
    """Conservative O'Brien-Fleming-style sequential spending boundary for one-sided alpha."""
    alpha_f = _require_finite_float(alpha, "alpha")
    if (
        not (0.0 < alpha_f < 0.5)
        or type(look_index) is not int
        or type(max_looks) is not int
        or look_index < 1
        or look_index > max_looks
    ):
        raise ValueError("invalid sequential boundary arguments")
    # Exact Acklam-free bisection on erf for arbitrary alpha.
    lo, hi = 0.0, 6.0
    target_cdf = 1.0 - alpha_f
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        cdf = 0.5 * (1.0 + math.erf(mid / math.sqrt(2.0)))
        if cdf < target_cdf:
            lo = mid
        else:
            hi = mid
    base_z = 0.5 * (lo + hi)
    # Information fraction t = look_index / max_looks -> boundary Z_k = base_z / sqrt(t).
    return base_z / math.sqrt(look_index / max_looks)


def _compute_look_decision(
    design: ConfirmationDesign,
    *,
    look_idx: int,
    paired_differences: list[float] | None,
    aborted: bool,
) -> tuple[float, float, str]:
    crit_z = obrien_fleming_critical_z(design.alpha, look_idx, design.max_looks)
    if aborted or not paired_differences or len(paired_differences) < 2:
        return 0.0, crit_z, "ABORTED"

    vals = [float(x) for x in paired_differences]
    n = len(vals)
    mean_diff = sum(vals) / n
    var = sum((x - mean_diff) ** 2 for x in vals) / (n - 1)
    se = math.sqrt(var / n) if var > 0 else 0.0
    # Test H0: improvement <= minimum_useful_effect.
    z = (mean_diff - design.minimum_useful_effect) / se if se > 0 else (
        math.inf if mean_diff > design.minimum_useful_effect else -math.inf
    )
    if z >= crit_z:
        decision = "REJECT_NULL_CONFIRM_GAIN"
    elif look_idx >= design.max_looks:
        decision = "STOP_NO_GAIN"
    else:
        decision = "CONTINUE"
    return z, crit_z, decision


class ConfirmationLedger:
    """Journals frozen confirmation designs and binds each consumed look to exact observations & decision."""

    def __init__(self, journal: AuthorityJournal):
        self.journal = journal

    def register_design(self, design: ConfirmationDesign, *, operation_key: str) -> None:
        if (
            type(design.design_id) is not str
            or not design.design_id
            or type(design.workload_id) is not str
            or not design.workload_id
            or type(design.max_looks) is not int
            or design.max_looks < 1
        ):
            raise ValueError("invalid confirmation design")
        alpha = _require_finite_float(design.alpha, "alpha")
        mue = _require_finite_float(design.minimum_useful_effect, "minimum_useful_effect")
        if not (0.0 < alpha < 0.5):
            raise ValueError("invalid confirmation design alpha")
        with self.journal.sequenced():
            self.journal.append(
                "CONFIRMATION_DESIGN_FROZEN",
                design.design_id,
                operation_key,
                {
                    "contender_id": design.contender_id,
                    "incumbent_id": design.incumbent_id,
                    "metric_name": design.metric_name,
                    "minimum_useful_effect_ppm": int(round(mue * 1_000_000)),
                    "alpha_ppm": int(round(alpha * 1_000_000)),
                    "max_looks": design.max_looks,
                    "workload_id": design.workload_id,
                },
            )

    def _load_design(self, design_id: str) -> ConfirmationDesign:
        self.journal.verify_continuity()
        for entry in self.journal.read_entries():
            if entry.event_type == "CONFIRMATION_DESIGN_FROZEN" and entry.entity == design_id:
                b = entry.body
                return ConfirmationDesign(
                    design_id=design_id,
                    contender_id=b["contender_id"],
                    incumbent_id=b["incumbent_id"],
                    metric_name=b["metric_name"],
                    minimum_useful_effect=b["minimum_useful_effect_ppm"] / 1_000_000.0,
                    alpha=b["alpha_ppm"] / 1_000_000.0,
                    max_looks=int(b["max_looks"]),
                    workload_id=b["workload_id"],
                )
        raise LookupError(f"unknown confirmation design '{design_id}'")

    def consumed_looks(self, design_id: str) -> int:
        self.journal.verify_continuity()
        return sum(
            1
            for e in self.journal.read_entries()
            if e.event_type == "CONFIRMATION_LOOK_CONSUMED" and e.entity == design_id
        )

    def consume_look(
        self,
        *,
        design_id: str,
        paired_differences: list[float] | None,
        operation_key: str,
        aborted: bool = False,
    ) -> LookOutcome:
        """Bind look to frozen workload + observation digest and persist decision BEFORE releasing it."""
        with self.journal.sequenced():
            design = self._load_design(design_id)
            obs_digest, n_obs = compute_look_observations_digest(
                design_id=design_id,
                workload_id=design.workload_id,
                aborted=aborted,
                paired_differences=paired_differences,
            )

            existing_entry = None
            for entry in self.journal.read_entries():
                if (
                    entry.event_type == "CONFIRMATION_LOOK_CONSUMED"
                    and entry.entity == design_id
                    and entry.operation_key == operation_key
                ):
                    existing_entry = entry
                    break

            if existing_entry is not None:
                b = existing_entry.body
                look_idx = int(b["look_index"])
                if (
                    b.get("workload_id") != design.workload_id
                    or b.get("aborted") != aborted
                    or b.get("observations_digest") != obs_digest
                    or b.get("n_observations") != n_obs
                ):
                    raise JournalConflictError(
                        f"operation_key '{operation_key}' replayed with mutated observations or aborted flag"
                    )
                # Re-verify canonical journal idempotency on exact stored body.
                z_score = _canonical_str_to_float(str(b["z_score_hex"]))
                crit_z = _canonical_str_to_float(str(b["critical_z_hex"]))
                decision = str(b["decision"])
                self.journal.append(
                    "CONFIRMATION_LOOK_CONSUMED",
                    design_id,
                    operation_key,
                    {
                        "look_index": look_idx,
                        "workload_id": design.workload_id,
                        "aborted": aborted,
                        "n_observations": n_obs,
                        "observations_digest": obs_digest,
                        "z_score_hex": str(b["z_score_hex"]),
                        "critical_z_hex": str(b["critical_z_hex"]),
                        "decision": decision,
                    },
                )
                return LookOutcome(
                    design_id=design_id,
                    look_index=look_idx,
                    max_looks=design.max_looks,
                    z_score=z_score,
                    critical_z=crit_z,
                    decision=decision,
                    consumed_looks=self.consumed_looks(design_id),
                    observations_digest=obs_digest,
                    workload_id=design.workload_id,
                )

            prior = self.consumed_looks(design_id)
            if prior >= design.max_looks:
                raise LookBudgetExhaustedError(
                    f"design '{design_id}' exhausted all {design.max_looks} looks"
                )
            look_idx = prior + 1
            z_score, crit_z, decision = _compute_look_decision(
                design,
                look_idx=look_idx,
                paired_differences=paired_differences,
                aborted=aborted,
            )

            # Persist the charged look, observation digest, and decision atomically BEFORE releasing result.
            self.journal.append(
                "CONFIRMATION_LOOK_CONSUMED",
                design_id,
                operation_key,
                {
                    "look_index": look_idx,
                    "workload_id": design.workload_id,
                    "aborted": aborted,
                    "n_observations": n_obs,
                    "observations_digest": obs_digest,
                    "z_score_hex": _float_to_canonical_str(z_score),
                    "critical_z_hex": _float_to_canonical_str(crit_z),
                    "decision": decision,
                },
            )
            return LookOutcome(
                design_id=design_id,
                look_index=look_idx,
                max_looks=design.max_looks,
                z_score=z_score,
                critical_z=crit_z,
                decision=decision,
                consumed_looks=look_idx,
                observations_digest=obs_digest,
                workload_id=design.workload_id,
            )
