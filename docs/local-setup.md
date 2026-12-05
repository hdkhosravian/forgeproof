# Local setup for a real test run

This page sets up a developer machine to run the offline fixture slice for real: the controller socket, the replaced OpenCode composers, and the pinned OpenCode binary. It does not set up the assisted Haiku pilot, managed routes or any production installation.

## What runs where

The fixtures (build, verifier, controller socket peer identity) are Linux x86_64 only, so the supported local path runs them in a `linux/amd64` container (`docker/linux-test`: Python 3.12, node 20, `cryptography==50.0.0`). On Apple silicon the image runs under emulation, so the full suite takes about five minutes. The macOS host runs the controller transport tests and plugin flow tests natively with Python 3.12, but not the fixture build or verifier. A macOS OpenCode install is not qualified: `plugin/forgeproof/opencode-pin.json` has Linux x64 hashes only, and `install_trusted_user_deployment` refuses any platform without a pinned checksum.

## One-time setup

Needs Docker, the GitHub CLI (`gh`, logged in) and Python 3.12.

```sh
scripts/dev_setup.sh
```

It creates `.venv`, builds the `forgeproof-linux` image, and downloads the OpenCode v1.19.6 Linux x64 release into `.local/` (not committed). It stops unless the archive and the extracted binary match the hashes in the pin file. Re-running it changes nothing once everything is in place. Set `PYTHON312=/path/to/python3.12` if `python3.12` is not on `PATH`.

## Run the checks

```sh
scripts/run_linux_tests.sh                       # full suite; the two live PTY tests run when the binary exists
scripts/run_linux_tests.sh -p test_submit.py     # one module
python3 scripts/check_docs.py                    # documentation links and skill metadata
.venv/bin/python -m unittest discover -s tests -p test_socket_transport.py   # native macOS subset
```

Without the binary the two OpenCode PTY tests are reported as skipped. Four tests skip for external inputs when nothing is provided: the two PTY tests, the pinned Harness² source check (put the archive described in [the reproduction notes](reproductions/harness2.md) on `PYTHONPATH`) and the kernel fork-refusal check (needs a non-root uid).

## Drive the fixture controller by hand

Inside the container (or any Linux host with the project installed), using an owner-only directory:

```sh
docker run --rm -it --platform linux/amd64 -v "$PWD":/work forgeproof-linux sh -c '
  D=$(mktemp -d); chmod 700 $D
  python -m forgeproof.transport.fixture_server --socket $D/controller.sock --db $D/state.db --fake-attempt --fixture-store $D/store --pipeline &
  sleep 2
  python -m forgeproof.transport.cli --socket $D/controller.sock --timeout 120 submit --intent intent-1 \
    --request-json "{\"repository\":\"fixture\",\"text\":\"repair\",\"scope\":[\"next_integer.py\"],\"criteria\":[\"successor\"],\"route\":\"fake\"}"
  python -m forgeproof.transport.cli --socket $D/controller.sock status --task <result.task from the submit output>'
```

`--pipeline` makes a submit continue through build, verification and publication, and the submit reply then contains `pipeline.status` (`PUBLISHED_FIXTURE` on success). It needs `git` and takes a few seconds, hence `--timeout`. Without `--pipeline` a submit stops at the candidate. The fixture accepts only the synthetic repository, scope and fake route, with deterministic public test keys. See [the socket notes](fixture-socket.md) for the protocol and typed error codes and [the OpenCode fixture notes](fixture-opencode.md) for the plugin.

## Try the OpenCode plugin interactively

```sh
scripts/try_plugin.sh /path/to/any/project
```

The script starts the fixture server (with `--pipeline`) and the pinned OpenCode 1.19.6 Linux binary inside the container, with a throwaway HOME and config. The project directory is mounted read-only and only shown to OpenCode: the fixture accepts a synthetic task, not your repository. Type any text in the composer and press Enter twice, then use `/packet` in the session to fetch and verify the packet. Quit with Ctrl+C. Your real OpenCode configuration is not touched. The plugin is qualified on 1.19.6 only, not on OpenCode v2.

## Operator tools

`scripts/forgeproof_ops.py` has `keygen`, `install-trust-manifest`, `enroll-key`, `revoke-key`, `signoff`, `qualify-http` and `verify-packaging`. Custodian authentication is on by default: install the independently supplied trust manifest first, then every enroll and revoke needs a signed custodian request. Human gate sign-offs (`T040_ADR_REVIEW`, `T060_ASSISTED_PILOT`, `T102_A4_EXPERT`, `T106_RELEASE_MATRIX`) need the reviewer's own key, which this setup does not create.

## Still needed from you for a real pilot

The [backlog status](backlog-status.md) lists the external prerequisites: reviewer sign-offs, live provider credentials for any managed route, a verified macOS OpenCode checksum before a macOS install, and the owner decisions in the specification. Do not copy fixture settings into your real OpenCode configuration.
