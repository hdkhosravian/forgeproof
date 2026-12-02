# Forgeproof Claude Code guidance

Follow the shared rules in @AGENTS.md. Read the relevant task in `docs/implementation-tasks.md`, the matching specification sections, and applicable ADRs before editing. Skills are in `.claude/skills/` and load on demand.

Before `/compact`, use the `prepare-handoff` skill. Ask compaction to keep the active task, accepted decisions, changed files, commands and results, unresolved effects, and next step. Search targeted paths with `rg` and read relevant excerpts. Keep exact IDs and unresolved obligations through compaction.

Forgeproof is in early development. Describe implemented behavior and verification according to available evidence.

