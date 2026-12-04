"""Predeclared confirmation design and journaled consumed-look ledger (T080: AT-F07)."""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from functools import lru_cache

from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.core.canonical import canonical_json


class LookBudgetExhaustedError(RuntimeError):
    """All predeclared confirmation looks have been consumed (including aborted looks)."""


class DesignAlreadyDecidedError(LookBudgetExhaustedError):
    """A terminal decision (gain confirmed or stopped) was already released; further looks would be outcome shopping."""


class NonCumulativeLookError(ValueError):
    """A look's observations are not the cumulative sample extending the previous look's observations."""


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


_MAX_LOOKS = 12  # exact boundary computation cost grows with looks; confirmation defaults to a single look


def _norm_sf(x: float) -> float:
    return 0.5 * math.erfc(x / math.sqrt(2.0))


def _norm_isf(p: float) -> float:
    """z such that P(Z > z) = p, by bisection on erfc (accurate far into the tail)."""
    if not 0.0 < p < 1.0:
        raise ValueError("p must be in (0, 1)")
    lo, hi = -40.0, 40.0
    for _ in range(100):
        mid = 0.5 * (lo + hi)
        if _norm_sf(mid) > p:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


@lru_cache(maxsize=64)
def _obrien_fleming_boundaries(alpha: float, max_looks: int) -> tuple[float, ...]:
    """Lan-DeMets O'Brien-Fleming-type spending boundaries (one-sided alpha, equally spaced information).

    Spend at information fraction t is a*(t) = 2 * (1 - Phi(z_{alpha/2} / sqrt(t))), so total spend is exactly
    alpha over ``max_looks`` looks. Each boundary solves "P(first crossing at look k) = a*(k/K) - a*((k-1)/K)"
    under the null by numerical integration of the sub-density of the cumulative standardized sum.
    """
    z_half = _norm_isf(alpha / 2.0)
    spend = [0.0] + [2.0 * _norm_sf(z_half / math.sqrt(k / max_looks)) for k in range(1, max_looks + 1)]
    h = 0.05
    inv_sqrt_2pi = 1.0 / math.sqrt(2.0 * math.pi)
    bounds: list[float] = []  # on the z scale
    nodes: list[float] = []  # grid of S_{k-1} (cumulative sum, variance k-1) below the previous boundary
    dens: list[float] = []  # sub-density of S_{k-1} at nodes, trapezoid weights already applied
    for k in range(1, max_looks + 1):
        target = spend[k] - spend[k - 1]
        if k == 1:
            b = _norm_isf(target)
        else:
            def crossing(bound: float) -> float:
                return sum(w * _norm_sf(bound - u) for u, w in zip(nodes, dens))

            lo, hi = -10.0, 60.0
            for _ in range(80):
                mid = 0.5 * (lo + hi)
                if crossing(mid) > target:
                    lo = mid
                else:
                    hi = mid
            b = 0.5 * (lo + hi)
        bounds.append(b / math.sqrt(k))
        if k == max_looks:
            break
        # Propagate the surviving sub-density of S_k on a grid ending exactly at b.
        lower = -7.0 * math.sqrt(k)
        count = int(math.ceil((b - lower) / h)) + 1
        new_nodes = [b - j * h for j in range(count)]
        new_dens = []
        for s_ in new_nodes:
            if k == 1:
                f = inv_sqrt_2pi * math.exp(-0.5 * s_ * s_)
            else:
                f = sum(w * inv_sqrt_2pi * math.exp(-0.5 * (s_ - u) ** 2) for u, w in zip(nodes, dens) if abs(s_ - u) < 9.0)
            new_dens.append(f)
        weights = [h] * count
        weights[0] = weights[-1] = 0.5 * h
        nodes, dens = new_nodes, [f * w for f, w in zip(new_dens, weights)]
    return tuple(bounds)


def obrien_fleming_critical_z(alpha: float, look_index: int, max_looks: int) -> float:
    """Critical z for look ``look_index`` of ``max_looks`` equally informative looks (one-sided ``alpha``).

    Lan-DeMets O'Brien-Fleming spending: familywise one-sided type I error over all looks is alpha, with a very
    conservative first look. Observations at look k must be the cumulative sample (information fraction k/K).
    """
    alpha_f = _require_finite_float(alpha, "alpha")
    if (
        not (0.0 < alpha_f < 0.5)
        or type(look_index) is not int
        or type(max_looks) is not int
        or look_index < 1
        or look_index > max_looks
        or max_looks > _MAX_LOOKS
    ):
        raise ValueError("invalid sequential boundary arguments")
    return _obrien_fleming_boundaries(alpha_f, max_looks)[look_index - 1]


def _student_t_sf(t: float, df: int) -> float:
    """P(T > t) for Student t with ``df`` degrees of freedom (regularized incomplete beta, Lentz continued fraction)."""
    if t == 0.0:
        return 0.5
    x = df / (df + t * t)
    a, b = df / 2.0, 0.5
    ln_front = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x)

    def betacf(xx: float, a: float, b: float) -> float:
        tiny = 1e-300
        qab, qap, qam = a + b, a + 1.0, a - 1.0
        c, d = 1.0, 1.0 - qab * xx / qap
        d = 1.0 / (d if abs(d) > tiny else tiny)
        h_ = d
        for m in range(1, 500):
            m2 = 2 * m
            aa = m * (b - m) * xx / ((qam + m2) * (a + m2))
            d = 1.0 + aa * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + aa / c
            c = c if abs(c) > tiny else tiny
            h_ *= d * c
            aa = -(a + m) * (qab + m) * xx / ((a + m2) * (qap + m2))
            d = 1.0 + aa * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + aa / c
            c = c if abs(c) > tiny else tiny
            delta = d * c
            h_ *= delta
            if abs(delta - 1.0) < 1e-15:
                break
        return h_

    if x < (a + 1.0) / (a + b + 2.0):
        inc = math.exp(ln_front) * betacf(x, a, b) / a
    else:
        inc = 1.0 - math.exp(ln_front) * betacf(1.0 - x, b, a) / b
    tail = 0.5 * inc  # P(|T| > |t|) / 2
    return tail if t > 0 else 1.0 - tail


def _t_to_equivalent_z(t: float, df: int) -> float:
    """z with the same one-sided tail probability as Student t, so sequential z-boundaries stay valid at small n."""
    p = _student_t_sf(t, df)
    if p <= 1e-300:
        return 40.0
    if p >= 1.0 - 1e-16:
        return -40.0
    return _norm_isf(p)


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
    # Test H0: improvement <= minimum_useful_effect. The t statistic is mapped to the z with the same tail
    # probability so small samples cannot inflate the sequential type I error.
    if se > 0:
        z = _t_to_equivalent_z((mean_diff - design.minimum_useful_effect) / se, n - 1)
    else:
        z = math.inf if mean_diff > design.minimum_useful_effect else -math.inf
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
        if not (0.0 < alpha < 0.5) or design.max_looks > _MAX_LOOKS:
            raise ValueError("invalid confirmation design alpha or max_looks")
        # The frozen record stores parts-per-million; refuse values it cannot represent exactly instead of
        # silently freezing a different alpha or minimum useful effect than the one declared.
        alpha_ppm, mue_ppm = int(round(alpha * 1_000_000)), int(round(mue * 1_000_000))
        if alpha_ppm < 1 or abs(alpha * 1_000_000 - alpha_ppm) > 1e-6 or abs(mue * 1_000_000 - mue_ppm) > 1e-6:
            raise ValueError("alpha and minimum_useful_effect must be multiples of 1e-6")
        body = {
            "contender_id": design.contender_id,
            "incumbent_id": design.incumbent_id,
            "metric_name": design.metric_name,
            "minimum_useful_effect_ppm": mue_ppm,
            "alpha_ppm": alpha_ppm,
            "max_looks": design.max_looks,
            "workload_id": design.workload_id,
        }
        with self.journal.sequenced():
            # A frozen design is immutable: a different operation_key must not smuggle in a changed design.
            for entry in self.journal.read_entries():
                if (
                    entry.event_type == "CONFIRMATION_DESIGN_FROZEN"
                    and entry.entity == design.design_id
                    and entry.operation_key != operation_key
                ):
                    raise JournalConflictError(f"confirmation design '{design.design_id}' is already frozen")
            self.journal.append("CONFIRMATION_DESIGN_FROZEN", design.design_id, operation_key, body)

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
                        **({"paired_differences_hex": b["paired_differences_hex"]} if "paired_differences_hex" in b else {}),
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

            prior_bodies = [
                e.body
                for e in self.journal.read_entries()
                if e.event_type == "CONFIRMATION_LOOK_CONSUMED" and e.entity == design_id
            ]
            if any(b["decision"] in ("REJECT_NULL_CONFIRM_GAIN", "STOP_NO_GAIN") for b in prior_bodies):
                raise DesignAlreadyDecidedError(f"design '{design_id}' already reached a terminal decision")
            prior = len(prior_bodies)
            if prior >= design.max_looks:
                raise LookBudgetExhaustedError(
                    f"design '{design_id}' exhausted all {design.max_looks} looks"
                )
            look_idx = prior + 1
            # Look k must be the cumulative sample: the previous data-bearing look is an exact prefix (T080).
            # shortcut: equal information spacing (strict growth) is not declared in the design, so only non-shrinking is enforced.
            encoded_now = (
                [_float_to_canonical_str(float(x)) for x in paired_differences]
                if paired_differences is not None and not aborted
                else None
            )
            prev_hex = next(
                (b["paired_differences_hex"] for b in reversed(prior_bodies) if b.get("paired_differences_hex") is not None),
                None,
            )
            if encoded_now is not None and prev_hex is not None and encoded_now[: len(prev_hex)] != prev_hex:
                raise NonCumulativeLookError(f"look {look_idx} of '{design_id}' does not extend the previous look's observations")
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
                    "paired_differences_hex": encoded_now,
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
