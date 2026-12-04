"""Allowlisted structured trajectory export and per-run/domain library isolation for offline lab (T085: AT-H6)."""
from __future__ import annotations

import copy
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from forgeproof.core.canonical import canonical_json

_SECRET_PATTERN = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|ANTHROPIC_API_KEY\s*=\s*\S+|DUMMY_SECRET_[A-Z0-9_]+|BEGIN PRIVATE KEY)"
)
ALLOWED_TRAJECTORY_EVENT_KINDS = frozenset({"action", "observation", "verification", "failure"})
ALLOWED_TRAJECTORY_EVENT_KEYS = frozenset({"kind", "summary", "outcome"})
TRAJECTORY_SCHEMA_VERSION = "forgeproof.trajectory.v1"


@dataclass(frozen=True)
class TraceRecord:
    trace_id: str
    source_id: str
    domain: str
    required_views: frozenset[str]
    hidden_label: str | None
    content: str
    revoked: bool = False
    structured_events: tuple[dict[str, str], ...] = ()
    provenance_view_id: str | None = None


@dataclass(frozen=True)
class ExportedTrace:
    trace_id: str
    source_id: str
    domain: str
    sanitized_content: str
    schema_version: str = TRAJECTORY_SCHEMA_VERSION
    events: tuple[dict[str, str], ...] = ()
    provenance: dict[str, Any] = field(default_factory=dict)
    export_digest: str = ""


def _validate_and_sanitize_events(
    events: tuple[dict[str, str], ...],
    *,
    hidden_label: str | None,
) -> tuple[tuple[dict[str, str], ...] | None, str | None]:
    sanitized: list[dict[str, str]] = []
    for ev in events:
        if type(ev) is not dict:
            return None, "invalid_trajectory_event_schema"
        if not set(ev).issubset(ALLOWED_TRAJECTORY_EVENT_KEYS) or "kind" not in ev or "summary" not in ev:
            return None, "disallowed_trajectory_field"
        kind = ev.get("kind")
        summary = ev.get("summary")
        outcome = ev.get("outcome", "")
        if kind not in ALLOWED_TRAJECTORY_EVENT_KINDS:
            return None, "disallowed_trajectory_event_kind"
        if type(summary) is not str or type(outcome) is not str:
            return None, "invalid_trajectory_field_type"
        for text in (summary, outcome):
            if _SECRET_PATTERN.search(text):
                return None, "credential_material_excluded"
            if hidden_label and hidden_label in text:
                return None, "hidden_label_leakage"
        clean_ev: dict[str, str] = {"kind": kind, "summary": summary}
        if outcome:
            clean_ev["outcome"] = outcome
        sanitized.append(clean_ev)
    return tuple(sanitized), None


def export_allowlisted_traces(
    traces: list[TraceRecord],
    *,
    allowed_views: frozenset[str],
    revoked_sources: frozenset[str],
    require_structured_schema: bool = False,
) -> tuple[list[ExportedTrace], list[tuple[str, str]]]:
    """Filter and export positively schema-bound traces with controlled provenance; returns (exported, excluded_reasons)."""
    exported: list[ExportedTrace] = []
    excluded: list[tuple[str, str]] = []

    for tr in traces:
        if tr.revoked or tr.source_id in revoked_sources:
            excluded.append((tr.trace_id, "revoked_source"))
            continue
        # Allowlist semantics: a trace that declares no required view has an unknown ACL and fails closed.
        if not tr.required_views or not tr.required_views.issubset(allowed_views):
            excluded.append((tr.trace_id, "acl_mismatch"))
            continue
        # Metadata is an exfiltration channel too: scan identifiers that are copied into the proposer view.
        meta = (tr.trace_id, tr.source_id, tr.domain, tr.provenance_view_id or "")
        if any(_SECRET_PATTERN.search(m) for m in meta):
            excluded.append((tr.trace_id, "credential_material_excluded"))
            continue
        if tr.hidden_label and any(tr.hidden_label in m for m in meta):
            excluded.append((tr.trace_id, "hidden_label_leakage"))
            continue
        if _SECRET_PATTERN.search(tr.content):
            excluded.append((tr.trace_id, "credential_material_excluded"))
            continue
        if tr.hidden_label and tr.hidden_label in tr.content:
            excluded.append((tr.trace_id, "hidden_label_leakage"))
            continue

        if tr.structured_events:
            clean_events, err = _validate_and_sanitize_events(
                tr.structured_events, hidden_label=tr.hidden_label
            )
            if err is not None or clean_events is None:
                excluded.append((tr.trace_id, err or "invalid_trajectory_event_schema"))
                continue
            sanitized_content = "\n".join(
                f"[{ev['kind'].upper()}] {ev['summary']}" + (f" ({ev['outcome']})" if "outcome" in ev else "")
                for ev in clean_events
            )
        else:
            if require_structured_schema:
                excluded.append((tr.trace_id, "unstructured_blob_rejected"))
                continue
            clean_events = ({"kind": "observation", "summary": tr.content},)
            sanitized_content = tr.content

        provenance: dict[str, Any] = {
            "source_id": tr.source_id,
            "domain": tr.domain,
            "granted_views": sorted(tr.required_views),
            "provenance_view_id": tr.provenance_view_id or f"view:{tr.domain}:{tr.source_id}",
        }
        digest = hashlib.sha256(
            b"forgeproof.exported_trace.v1\x00"
            + canonical_json(
                {
                    "schema_version": TRAJECTORY_SCHEMA_VERSION,
                    "trace_id": tr.trace_id,
                    "provenance": provenance,
                    "events": list(clean_events),
                }
            )
        ).hexdigest()
        # Hidden benchmark labels are NEVER copied into the proposer view.
        exported.append(
            ExportedTrace(
                trace_id=tr.trace_id,
                source_id=tr.source_id,
                domain=tr.domain,
                sanitized_content=sanitized_content,
                schema_version=TRAJECTORY_SCHEMA_VERSION,
                events=clean_events,
                provenance=provenance,
                export_digest=digest,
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
        self._entries[(run_id, domain, skill_name)] = copy.deepcopy(dict(payload))

    def get(self, *, run_id: str, domain: str, skill_name: str) -> dict | None:
        val = self._entries.get((run_id, domain, skill_name))
        return copy.deepcopy(val) if val is not None else None

    def list_domain(self, *, run_id: str, domain: str) -> dict[str, dict]:
        return {
            name: copy.deepcopy(payload)
            for (r, d, name), payload in sorted(self._entries.items())
            if r == run_id and d == domain
        }
