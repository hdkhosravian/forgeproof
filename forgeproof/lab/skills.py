"""Declarative skill schema validation, trigger matching, composition conflicts, and char/token fit (T087: AT-H2, AT-R08, AT-L4)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Callable

from forgeproof.core.canonical import canonical_json
from forgeproof.gateway.context import default_token_estimator

ALWAYS_ON_CHAR_CAP = 24_000


class SkillValidationError(ValueError):
    """Declarative skill failed schema, executable-ban, negative-example, character-cap, or token-fit checks."""


@dataclass(frozen=True)
class DeclarativeSkill:
    skill_id: str
    version: str
    source_version: str
    domain: str
    trigger_pattern: str
    negative_examples: tuple[str, ...]
    body_text: str
    requires_flags: frozenset[str] = frozenset()
    forbids_flags: frozenset[str] = frozenset()
    supported_models: frozenset[str] = frozenset({"haiku"})
    executable: bool = False


@dataclass(frozen=True)
class CompositionCheckResult:
    valid: bool
    quarantined_scopes: tuple[str, ...]
    conflicts: tuple[str, ...]
    total_chars: int
    total_tokens: int
    immutable_policy_preserved: bool


def compute_skill_digest(skill: DeclarativeSkill) -> str:
    """Deterministic SHA-256 over canonical declarative skill bytes."""
    payload = {
        "skill_id": skill.skill_id,
        "version": skill.version,
        "source_version": skill.source_version,
        "domain": skill.domain,
        "trigger_pattern": skill.trigger_pattern,
        "negative_examples": list(skill.negative_examples),
        "body_text": skill.body_text,
        "requires_flags": sorted(skill.requires_flags),
        "forbids_flags": sorted(skill.forbids_flags),
        "supported_models": sorted(skill.supported_models),
        "executable": bool(skill.executable),
    }
    return hashlib.sha256(
        b"forgeproof.declarative_skill.v1\x00" + canonical_json(payload)
    ).hexdigest()


def validate_skill_schema(skill: DeclarativeSkill) -> None:
    if skill.executable:
        raise SkillValidationError("executable skill code rejected; only declarative skills allowed")
    if any(
        type(v) is not str or not v
        for v in (skill.skill_id, skill.version, skill.source_version, skill.domain, skill.trigger_pattern, skill.body_text)
    ):
        raise SkillValidationError("missing required declarative skill fields")
    if not skill.supported_models or any(type(m) is not str or not m for m in skill.supported_models):
        raise SkillValidationError("declarative skill must declare at least one valid supported_models scope")
    try:
        compiled = re.compile(skill.trigger_pattern)
    except re.error as exc:
        raise SkillValidationError(f"invalid trigger regex: {exc}") from exc
    for idx, neg in enumerate(skill.negative_examples):
        if type(neg) is not str:
            raise SkillValidationError(f"negative_examples[{idx}] must be a string")
        if compiled.search(neg) is not None:
            raise SkillValidationError(
                f"trigger_pattern for skill '{skill.skill_id}' matches declared negative_example[{idx}]"
            )


def skill_activates(skill: DeclarativeSkill, input_text: str) -> bool:
    validate_skill_schema(skill)
    return re.search(skill.trigger_pattern, input_text) is not None


def validate_skill_composition(
    skills: list[DeclarativeSkill],
    *,
    immutable_policy_text: str,
    model_scope: str,
    token_budget: int,
    separator: str = "\n---\n",
    joint_fixture_check_fn: Callable[[list[DeclarativeSkill], str], list[str]] | None = None,
    token_estimator: Callable[[str], int] = default_token_estimator,
) -> CompositionCheckResult:
    """Validate declarative schema, negative examples, model scope compatibility, pairwise & joint conflicts, char cap, and token budget."""
    for sk in skills:
        validate_skill_schema(sk)

    conflicts: list[str] = []
    quarantined: set[str] = set()

    # Enforce declared model scope compatibility for every skill in the composition.
    for sk in skills:
        if model_scope not in sk.supported_models:
            conflicts.append(f"unsupported_model_scope:{sk.skill_id}:{model_scope}")
            quarantined.add(model_scope)

    # Check declared flag conflicts between any pair of skills in this scope.
    for i, a in enumerate(skills):
        for b in skills[i + 1 :]:
            if (a.requires_flags & b.forbids_flags) or (b.requires_flags & a.forbids_flags):
                conflicts.append(f"declared_conflict:{a.skill_id}:{b.skill_id}")
                quarantined.add(model_scope)

    # Optional joint fixture check (e.g. conflict visible ONLY on model B -> quarantines model B only!).
    if joint_fixture_check_fn is not None:
        joint_issues = joint_fixture_check_fn(skills, model_scope)
        for issue in joint_issues:
            conflicts.append(f"joint_conflict:{model_scope}:{issue}")
            quarantined.add(model_scope)

    # Independent always-on character cap (measured in Unicode characters including separators, AT-H2).
    concatenated = separator.join(sk.body_text for sk in skills)
    total_chars = len(concatenated)
    if total_chars > ALWAYS_ON_CHAR_CAP:
        conflicts.append(f"char_cap_exceeded:{total_chars}>{ALWAYS_ON_CHAR_CAP}")
        quarantined.add(model_scope)

    # Separate token budget check; immutable policy is NEVER dropped to make room for skills!
    policy_tokens = token_estimator(immutable_policy_text)
    skills_tokens = token_estimator(concatenated)
    total_tokens = policy_tokens + skills_tokens
    if total_tokens > token_budget:
        conflicts.append(f"token_budget_exceeded:{total_tokens}>{token_budget}")
        quarantined.add(model_scope)

    return CompositionCheckResult(
        valid=(len(conflicts) == 0),
        quarantined_scopes=tuple(sorted(quarantined)),
        conflicts=tuple(conflicts),
        total_chars=total_chars,
        total_tokens=total_tokens,
        immutable_policy_preserved=True,
    )
