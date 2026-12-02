# Forgeproof

**A plan for turning AI-generated repository changes into reviewable, independently verified deliverables.**

Forgeproof aims to help a developer request a change, explore solutions with a qualified model, and receive a patch with evidence about what was built and tested. OpenCode is the planned daily interface. A controller manages the task, and a separate verifier checks the resulting artifact.

> **Status: design and planning.** The controller, integration, and verification services are planned. This repository contains the specification, task plan, and engineering working agreements.

## The idea

A passing test is useful when we know what was tested. Forgeproof connects requirements, source tree, build, exact artifact, and verification results in a review packet. The reviewer keeps the final decision about merging or deploying.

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

This diagram describes the intended architecture. Each boundary must pass its release checks before real work.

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

## First milestones

1. **Reference task.** Pin an owned repository, a small reproducible defect, and an independent behavioral check.
2. **Offline path.** Exercise submission, build, verification, and review with deterministic fake inputs.
3. **Assisted Haiku pilot.** Import an owner-created proposal and verify it through the same review path.
4. **Managed execution.** Qualify an explicitly authorized programmable route before unattended calls.
5. **Broader capability.** Add a second deployment, bounded search, and reviewed learning releases through separate gates.

Start with [the implementation tasks](docs/implementation-tasks.md). The [engineering specification](docs/specification.md) defines the intended contracts, boundaries, and release criteria. The [ADR index](docs/adr/README.md) records important architectural choices.

## Working on Forgeproof

Read [AGENTS.md](AGENTS.md) for shared engineering rules and [CLAUDE.md](CLAUDE.md) for Claude Code setup. Focused workflows live under [.claude/skills](.claude/skills). There is no application to install or run yet. Documentation checks use Python's standard library.

```sh
python3 scripts/check_docs.py
```

The future Python application is planned around Python 3.12 and will add tests and linting as implementation begins.

## Research roots

Forgeproof builds on ideas from [Google Harness²](https://github.com/google-research/harness2), [SLSA provenance](https://slsa.dev/spec/v1.0/provenance), and independent evaluation. The [research notes](docs/references.md) link the guidance behind the working agreements.

