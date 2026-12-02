# Research references

The guidance in this repository is adapted to Forgeproof's planned scope. The original sources provide details and tradeoffs.

- [Claude Code project memory](https://code.claude.com/docs/en/memory) and [skills](https://code.claude.com/docs/en/skills) describe project instructions, imports, and on-demand workflows.
- [Claude Code context management](https://code.claude.com/docs/en/how-claude-code-works) explains context, skills, and compaction.
- [Google's Rules of Machine Learning](https://developers.google.com/machine-learning/guides/rules-of-ml) discusses evaluation and training-serving skew.
- [OWASP prompt injection prevention](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) discusses untrusted content and authorization boundaries.
- [SLSA provenance](https://slsa.dev/spec/v1.0/provenance) describes build provenance and artifact subjects.
- [Ruff configuration](https://docs.astral.sh/ruff/configuration/) and [formatter](https://docs.astral.sh/ruff/formatter/) document proposed Python quality tools.
- [ADR guidance](https://adr.github.io/) explains recording architecture decisions and their history.
- [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) specifies canonical JSON for stable record identity.
- [SQLite atomic commit](https://sqlite.org/atomiccommit.html) and the [SQLite backup API](https://sqlite.org/backup.html) describe local durability assumptions and consistent database snapshots.
- [Git tree enumeration](https://git-scm.com/docs/git-ls-tree) and [conditional ref updates](https://git-scm.com/docs/git-update-ref) inform source reconstruction and target freshness.
- [Claude streaming messages](https://platform.claude.com/docs/en/build-with-claude/streaming) defines provider-native stream events and errors.
- [SLSA v1.2 build provenance](https://slsa.dev/spec/v1.2/build-provenance) distinguishes build inputs, invocation and artifact subjects.

- [Claude Code plugin marketplaces](https://code.claude.com/docs/en/plugin-marketplaces) and [skills](https://code.claude.com/docs/en/skills) explain distributing and discovering skills.
- [pytest fixtures](https://docs.pytest.org/en/stable/how-to/fixtures.html) describe fixture isolation and teardown practices.
