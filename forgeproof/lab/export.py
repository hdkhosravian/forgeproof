"""Allowlisted trace export and per-run/domain library isolation for offline lab (T085: AT-H6)."""
from __future__ import annotations

import re
from dataclasses import dataclass

_SECRET_PATTERN = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|ANTHROPIC_API_KEY\s*=\s*\S+|DUMMY_SECRET_[A-Z0-9_]+|BEGIN PRIVATE KEY)"
)


@dataclass(frozen=True)
class TraceRecord:
    trace_id: str
    source_id: str
    domain: str
    required_views: frozenset[str]
    hidden_label: str | None
    content: str
    revoked: bool = False


@dataclass(frozen=True)
class ExportedTrace:
    trace_id: str
    source_id: str
    domain: str
    sanitized_content: str


def export_allowlisted_traces(
    traces: list[TraceRecord],
    *,
    allowed_views: frozenset[str],
    revoked_sources: frozenset[str],
) -> tuple[list[ExportedTrace], list[tuple[str, str]]]:
    """Filter and redact traces for the proposer view; returns (exported, excluded_reasons)."""
    exported: list[ExportedTrace] = []
    excluded: list[tuple[str, str]] = []

    for tr in traces:
        if tr.revoked or tr.source_id in revoked_sources:
            excluded.append((tr.trace_id, "revoked_source"))
            continue
        if not tr.required_views.issubset(allowed_views):
            excluded.append((tr.trace_id, "acl_mismatch"))
            continue
        if _SECRET_PATTERN.search(tr.content):
            excluded.append((tr.trace_id, "credential_material_excluded"))
            continue
        # Hidden benchmark labels are NEVER copied into the proposer view.
        exported.append(
            ExportedTrace(
                trace_id=tr.trace_id,
                source_id=tr.source_id,
                domain=tr.domain,
                sanitized_content=tr.content,
            )
        )
    return exported, excluded


class IsolatedSkillLibrary:
    """Namespaces skill libraries strictly by (run_id, domain) so identical names stay isolated."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str, str], dict] = {}  # (run_id, domain, skill_name) -> payload

    def put(self, *, run_id: str, domain: str, skill_name: str, payload: dict) -> None:
        if any(type(v) is not str or not v for v in (run_id, domain, skill_name)):
            raise ValueError("invalid skill library key")
        self._entries[(run_id, domain, skill_name)] = dict(payload)

    def get(self, *, run_id: str, domain: str, skill_name: str) -> dict | None:
        val = self._entries.get((run_id, domain, skill_name))
        return dict(val) if val is not None else None

    def list_domain(self, *, run_id: str, domain: str) -> dict[str, dict]:
        return {
            name: dict(payload)
            for (r, d, name), payload in sorted(self._entries.items())
            if r == run_id and d == domain
        }
