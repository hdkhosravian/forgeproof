# Forgeproof

**AI-assisted software engineering with verification built into the workflow.**

Forgeproof is an engineering system we are building to turn a developer's request into a reviewable change backed by independent evidence. It brings together AI models, isolated execution, reproducible builds, and verification so that developers can understand what changed, what was tested, and which questions remain open.

We want Forgeproof to make capable, affordable models more useful on real repositories. It will explore solutions, learn from reviewed experience, and give developers the information they need to make confident decisions about their software.

> **Early development.** The specification and implementation backlog are available. The application and its verification services are still being built.

## From request to review

The intended workflow begins in OpenCode. A developer describes a task, and Forgeproof works within the authorized repository and scope. It creates a candidate change, builds the resulting source in isolation, and runs independently controlled checks. The review packet brings the patch, tested artifact, results, and remaining limitations together for the developer.

A reviewer can trace each result to the requirements and exact bytes it covers. Merge and deployment remain separate decisions.

```mermaid
flowchart LR
    U[Developer] --> O[OpenCode]
    O --> C[Controller]
    C --> W[Isolated worker]
    W --> P[Proposed patch]
    P --> B[Clean build]
    B --> V[Independent verifier]
    V --> D[Review packet]
    D --> R[Reviewer]
```

The diagram shows the architecture we are building. Each boundary has its own acceptance checks before it is enabled for real work.

## How a change travels

```mermaid
sequenceDiagram
    actor Developer
    participant Controller
    participant Worker
    participant Verifier
    participant Reviewer
    Developer->>Controller: Submit an authorized task
    Controller->>Worker: Run an attempt with scoped access
    Worker-->>Controller: Propose a patch
    Controller->>Verifier: Build and verify the exact subject
    Verifier-->>Controller: Record evidence and observations
    Controller->>Reviewer: Offer a review packet if eligible
    Reviewer->>Reviewer: Inspect patch, evidence, and limitations
```

If the target changes, required evidence is missing, or a credible contradiction is unresolved, the intended result is a hold with a reason.

## What we are building toward

Forgeproof will support configurable model deployments and a workflow that can compare multiple solutions when a task calls for deeper investigation. Its offline learning loop will turn reviewed experience into scoped improvements, evaluated against independent tasks before release. The first milestone keeps that vision focused on one repository and one verified delivery.

1. **Reference task.** Pin an owned repository, a small reproducible defect, and an independent behavioral check.
2. **Offline path.** Exercise submission, build, verification, and review with deterministic fake inputs.
3. **Assisted Haiku pilot.** Import an owner-created proposal and verify it through the same review path.
4. **Managed execution.** Qualify an explicitly authorized programmable route before unattended calls.
5. **Broader capability.** Add a second deployment, bounded search, and reviewed learning releases through separate gates.

Start with the [engineering specification](docs/specification.md) for product requirements or the [architecture map](docs/architecture/README.md) for component boundaries and diagrams. Pick one row from the [implementation backlog](docs/implementation-tasks.md) and use the [implementation guide](docs/implementation-guide.md) to turn it into a small assignment with observable checks. The [ADR index](docs/adr/README.md) records the decisions under review.

## Working on Forgeproof

Read [AGENTS.md](AGENTS.md) for shared engineering rules and [CLAUDE.md](CLAUDE.md) for Claude Code setup. Focused workflows live under [.claude/skills](.claude/skills). The offline Python 3.12 foundation requires the Python dependencies declared in `pyproject.toml` and no provider credentials. In a virtual environment, install the project, then run its test suite and documentation check from the repository root:

```sh
python -m pip install .
python -m unittest discover -s tests
python3 scripts/check_docs.py
```

The [local setup guide](docs/local-setup.md) covers the Linux test container, the pinned OpenCode binary and the fixture controller. Application tests and quality checks will grow with the implementation.

## Research roots

Forgeproof builds on ideas from [Google Harness²](https://github.com/google-research/harness2), [SLSA provenance](https://slsa.dev/spec/v1.0/provenance), and independent evaluation. The [research notes](docs/references.md) link the guidance behind the working agreements.

