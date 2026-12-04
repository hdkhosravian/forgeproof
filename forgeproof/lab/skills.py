"""Declarative skill schema validation, trigger matching, composition conflicts, and char/token fit (T087: AT-H2, AT-R08, AT-L4)."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Callable

from forgeproof.core.canonical import canonical_json
from forgeproof.gateway.context import default_token_estimator

ALWAYS_ON_CHAR_CAP = 24_000
MAX_TRIGGER_PATTERN_CHARS = 256
MAX_TRIGGER_INPUT_CHARS = 16_384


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
    # Retrieval must carry each skill's source version (AT-H2).
    skill_source_versions: tuple[tuple[str, str], ...] = ()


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


def _reject_redos_prone(pattern: str) -> None:
    """Restricted syntax: bounded length, no backreferences, no alternation or repeat nested inside an unbounded repeat.

    shortcut: structural heuristic over the sre parse tree (CPython re has no match timeout); upgrade to a linear-time
    engine such as RE2 if richer trigger syntax is ever needed.
    """
    if len(pattern) > MAX_TRIGGER_PATTERN_CHARS:
        raise SkillValidationError(f"trigger_pattern longer than {MAX_TRIGGER_PATTERN_CHARS} characters")
    from re import _constants as C, _parser as P

    def walk(items, in_unbounded: bool) -> None:
        for op, av in items:
            if op is C.GROUPREF:
                raise SkillValidationError("trigger_pattern backreferences are not allowed")
            if op in (C.MAX_REPEAT, C.MIN_REPEAT, C.POSSESSIVE_REPEAT):
                unbounded = av[1] == C.MAXREPEAT or av[1] > 1000
                if in_unbounded and (unbounded or av[1] > 1):
                    raise SkillValidationError("trigger_pattern has a nested quantifier (ReDoS risk)")
                walk(av[2], in_unbounded or unbounded)
            elif op is C.BRANCH:
                if in_unbounded:
                    raise SkillValidationError("trigger_pattern has alternation inside an unbounded repeat (ReDoS risk)")
                for branch in av[1]:
                    walk(branch, in_unbounded)
            elif op in (C.SUBPATTERN, C.ATOMIC_GROUP):
                walk(av[-1], in_unbounded)
            elif op in (C.ASSERT, C.ASSERT_NOT):
                walk(av[1], in_unbounded)

    try:
        walk(P.parse(pattern), False)
    except re.error:
        pass  # reported by re.compile below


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
    _reject_redos_prone(skill.trigger_pattern)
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
    # Bounded input: only the first MAX_TRIGGER_INPUT_CHARS characters are matched.
    return re.search(skill.trigger_pattern, input_text[:MAX_TRIGGER_INPUT_CHARS]) is not None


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

    # Two bodies under one skill_id would make retrieval ambiguous for the scope.
    seen_ids: set[str] = set()
    for sk in skills:
        if sk.skill_id in seen_ids:
            conflicts.append(f"duplicate_skill_id:{sk.skill_id}")
            quarantined.add(model_scope)
        seen_ids.add(sk.skill_id)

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
        skill_source_versions=tuple((sk.skill_id, sk.source_version) for sk in skills),
    )
