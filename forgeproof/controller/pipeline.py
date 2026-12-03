"""Recoverable fixture submission pipeline: CandidateState -> Build -> Verify -> Publish/Hold (T024-T039)."""
from __future__ import annotations

import hashlib
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from forgeproof.authority.policy import SignedDocument
from forgeproof.build.binding import (
    SignedFixtureBuildRecord,
    sign_fixture_build,
)
from forgeproof.build.fixture import BuildFailure, FixtureEnvironment, observe_fixture_environment
from forgeproof.build.supervised import (
    FixtureBuildObservation,
    capture_fixture_build,
    start_fixture_build,
)
from forgeproof.controller.history import _initial_state
from forgeproof.core.canonical import canonical_json, parse_json
from forgeproof.delivery.eligibility import publish_fixture_packet
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.sqlite import (
    StateConflict,
    compare_and_append_in_transaction,
    put_record,
    read_record,
)
from forgeproof.verify.invoke import FixtureVerifier
from forgeproof.verify.obligations import compile_fixture_plan
from forgeproof.verify.receipts import FixtureReceiptIssuer, accept_fixture_receipt


def _serialize_observation(obs: FixtureBuildObservation) -> dict[str, Any]:
    data = asdict(obs)
    data["invocation"] = list(obs.invocation)
    data["code_digests"] = [[k, v] for k, v in obs.code_digests]
    return data


def _deserialize_observation(raw: dict[str, Any]) -> FixtureBuildObservation:
    d = dict(raw)
    d["environment"] = FixtureEnvironment(**d["environment"])
    d["invocation"] = tuple(d["invocation"])
    d["code_digests"] = tuple((pair[0], pair[1]) for pair in d["code_digests"])
    return FixtureBuildObservation(**d)


class FixturePipeline:
    """Durable, restart-recoverable pipeline driving CandidateState through Build, Verify, and Publish/Hold."""

    def __init__(
        self,
        *,
        repository_path: str | Path,
        base_bundle: bytes,
        store: BlobStore,
        builder_id: str,
        builder_sign: Callable[[bytes], bytes],
        trusted_builders: dict[str, bytes],
        excluded_builder_keys: tuple[bytes, ...] = (),
        verifier_id: str,
        verifier_sign: Callable[[bytes], bytes],
        trusted_verifiers: dict[str, bytes],
        excluded_verifier_keys: tuple[bytes, ...] = (),
        revoked_verifiers: frozenset[str] | set[str] = frozenset(),
        drivers: dict[str, bytes],
        signed_plan_factory: Callable[[str, dict[str, Any]], SignedDocument],
        recipients: dict[str, str],
        repositories: dict[str, Any],
        output_parent: str | Path | None = None,
        clock: Callable[[], float] = time.time,
        access_window_s: int = 3600,
        after_stage_hook: Callable[[str, str], None] | None = None,
    ):
        self.repository_path = str(repository_path)
        self.base_bundle = base_bundle
        self.store = store
        self.output_parent = Path(output_parent) if output_parent is not None else Path(store.root).parent
        self.builder_id = builder_id
        self.builder_sign = builder_sign
        self.trusted_builders = dict(trusted_builders)
        self.excluded_builder_keys = tuple(excluded_builder_keys)
        self.verifier_id = verifier_id
        self.verifier_sign = verifier_sign
        self.trusted_verifiers = dict(trusted_verifiers)
        self.excluded_verifier_keys = tuple(excluded_verifier_keys)
        self.revoked_verifiers = frozenset(revoked_verifiers)
        self.drivers = dict(drivers)
        self.signed_plan_factory = signed_plan_factory
        self.recipients = dict(recipients)
        self.repositories = dict(repositories)
        self.clock = clock
        self.access_window_s = int(access_window_s)
        self.after_stage_hook = after_stage_hook
        self.verifier = FixtureVerifier(store)

    def _record_state_transition(
        self,
        controller: Any,
        principal: str,
        task: str,
        *,
        record_type: str,
        operation_key: str,
        mutator: Callable[[dict[str, Any]], None],
    ) -> dict[str, Any]:
        db = controller.connection
        db.execute("BEGIN IMMEDIATE")
        try:
            evidence = parse_json(controller._authorized_row(principal, task)[0])
            existing = db.execute(
                "SELECT record_digest FROM events WHERE operation_key=?",
                (operation_key,),
            ).fetchone()
            if existing is not None:
                rec = parse_json(read_record(db, existing[0]))
                db.execute("COMMIT")
                return rec["body"]
            row = db.execute(
                "SELECT version, record_digest FROM states WHERE entity=?",
                (task,),
            ).fetchone()
            if row is None:
                raise LookupError("task unavailable")
            state = _initial_state(controller, task, parse_json(read_record(db, row[1])), evidence)
            mutator(state)
            raw = canonical_json({"type": record_type, "version": 1, "body": state})
            digest = put_record(db, raw)
            compare_and_append_in_transaction(db, task, row[0], digest, operation_key)
            db.execute("COMMIT")
            return state
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def _record_hold(self, controller: Any, principal: str, task: str, status: str, reason: str) -> dict[str, Any]:
        def _apply(state: dict[str, Any]) -> None:
            decision: dict[str, Any] = {"status": status, "reason": reason}
            if "build" in state:
                decision["build"] = state.pop("build")
            if "verification" in state:
                decision["verification"] = state.pop("verification")
            state.setdefault(
                "lifecycle",
                {
                    "status": "pending",
                    "epoch": state["submission"]["epoch"],
                    "generation": 0,
                    "deadline": None,
                    "max_actions": 0,
                    "retired": [],
                },
            )
            state.setdefault("candidate", {})
            state["decision"] = decision
            state["history"].append(
                {
                    "actor": "pipeline",
                    "kind": "decision",
                    "text": f"{status}: {reason}",
                    "fingerprint": hashlib.sha256(canonical_json(decision)).hexdigest(),
                }
            )

        self._record_state_transition(
            controller,
            principal,
            task,
            record_type="DecisionState",
            operation_key=f"decision:{task}",
            mutator=_apply,
        )
        return {"status": status, "reason": reason}

    def run_for_task(
        self,
        controller: Any,
        principal: str,
        task: str,
        *,
        patch_bytes: bytes | None = None,
    ) -> dict[str, Any]:
        """Advance a submitted task from CandidateState through Build, Verify, and Publish/Hold idempotently."""
        db = controller.connection
        evidence = parse_json(controller._authorized_row(principal, task)[0])
        row = db.execute("SELECT version, record_digest FROM states WHERE entity=?", (task,)).fetchone()
        if row is None:
            raise LookupError("task unavailable")
        state = _initial_state(controller, task, parse_json(read_record(db, row[1])), evidence)

        # Terminal states are idempotent on recovery/replay.
        if db.execute("SELECT 1 FROM fixture_packets WHERE task=?", (task,)).fetchone() is not None:
            return {"status": "PUBLISHED_FIXTURE"}
        if "decision" in state:
            return dict(state["decision"])

        candidate_row = db.execute("SELECT patch, base FROM candidates WHERE task=?", (task,)).fetchone()
        if candidate_row is None:
            return self._record_hold(controller, principal, task, "HOLD_CANDIDATE", "no candidate recorded")
        cand_patch_digest, cand_base = candidate_row

        # Stage 1: Build & bind (resumes from BuiltState if already persisted).
        build_meta = state.get("build")
        if build_meta is None:
            session = None
            try:
                patch_store = controller.attempt.store if controller.attempt is not None else self.store
                raw_patch = patch_bytes if patch_bytes is not None else patch_store.read(cand_patch_digest)
                if hashlib.sha256(raw_patch).hexdigest() != cand_patch_digest:
                    return self._record_hold(controller, principal, task, "HOLD_SUBJECT", "patch digest mismatch")
                environment = observe_fixture_environment()
                session = start_fixture_build(
                    self.repository_path,
                    cand_base,
                    raw_patch,
                    allowed_paths=state["scope"],
                    expected_environment=environment,
                    output_parent=self.output_parent,
                )
                rc = session.wait()
                if rc != 0:
                    try:
                        session.result()
                    except BuildFailure as bf:
                        msg = str(bf)
                        status = "HOLD_SCOPE" if "scope" in msg.lower() or "allowed" in msg.lower() else "HOLD_BUILD"
                        return self._record_hold(controller, principal, task, status, msg)
                    return self._record_hold(controller, principal, task, "HOLD_BUILD", f"build failed rc={rc}")
                excluded_b = (
                    self.excluded_builder_keys
                    + tuple(
                        controller.keys[n]
                        for n in controller.owners | controller.controllers
                        if n in controller.keys
                    )
                    + tuple(self.trusted_verifiers.values())
                )
                signed_build = sign_fixture_build(
                    session,
                    self.store,
                    repository=self.repository_path,
                    commit=cand_base,
                    patch=raw_patch,
                    allowed_paths=state["scope"],
                    expected_environment=environment,
                    signer=self.builder_id,
                    sign=self.builder_sign,
                    trusted_builders=self.trusted_builders,
                    excluded_keys=excluded_b,
                )
                observation = capture_fixture_build(session, self.store)
                build_blob = self.store.seal(self.store.stage(signed_build.canonical))
                build_meta = {
                    "build_blob": build_blob,
                    "digest": signed_build.digest,
                    "signer": signed_build.signer,
                    "signature": signed_build.signature.hex(),
                    "observation": _serialize_observation(observation),
                }
            except (BuildFailure, ValueError, KeyError, TypeError, OSError) as exc:
                msg = str(exc)
                status = "HOLD_SCOPE" if "scope" in msg.lower() or "allowed" in msg.lower() else "HOLD_BUILD"
                return self._record_hold(controller, principal, task, status, msg)
            finally:
                if session is not None:
                    session.close()

            def _save_build(st: dict[str, Any]) -> None:
                st["build"] = build_meta
                st["history"].append(
                    {
                        "actor": self.builder_id,
                        "kind": "build",
                        "text": f"built subject {build_meta['observation']['sealed_blob'][:12]}",
                        "fingerprint": hashlib.sha256(canonical_json(build_meta)).hexdigest(),
                    }
                )

            state = self._record_state_transition(
                controller,
                principal,
                task,
                record_type="BuiltState",
                operation_key=f"build:{task}",
                mutator=_save_build,
            )
            if self.after_stage_hook is not None:
                self.after_stage_hook("BuiltState", task)

        # Rehydrate build record & observation from durable state/store (safe across restarts).
        observation = _deserialize_observation(build_meta["observation"])
        build_canonical = self.store.read(build_meta["build_blob"])
        build_record = SignedFixtureBuildRecord(
            canonical=build_canonical,
            digest=build_meta["digest"],
            signer=build_meta["signer"],
            signature=bytes.fromhex(build_meta["signature"]),
        )

        # Scope check before verification.
        if observation.artifact_path not in state["scope"]:
            return self._record_hold(
                controller, principal, task, "HOLD_SCOPE", f"product '{observation.artifact_path}' outside scope"
            )

        # Stage 2: Verify & issue signed receipts (resumes from VerifiedState if already persisted).
        signed_plan = self.signed_plan_factory(task, state)
        excluded_v = (
            self.excluded_verifier_keys
            + tuple(
                controller.keys[n]
                for n in controller.owners | controller.controllers
                if n in controller.keys
            )
            + tuple(self.trusted_builders.values())
        )
        if state.get("verification") is None:
            try:
                obligations = compile_fixture_plan(
                    signed_plan,
                    expected_task=task,
                    expected_repository=state["submission"]["repository"],
                    expected_contract=f"contract-{state['contract_version']}",
                    expected_plan=f"plan-{state['plan_version']}",
                    policy=controller.policy,
                    delegation=controller.delegation,
                    keys=controller.keys,
                    owners=controller.owners,
                    controllers=controller.controllers,
                    drivers=self.drivers,
                    observation=observation,
                    store=self.store,
                )
                issuer = FixtureReceiptIssuer(
                    self.verifier,
                    signer=self.verifier_id,
                    sign=self.verifier_sign,
                    trusted_verifiers=self.trusted_verifiers,
                    revoked=self.revoked_verifiers,
                    excluded_keys=excluded_v,
                    policy=controller.policy,
                    delegation=controller.delegation,
                    keys=controller.keys,
                    owners=controller.owners,
                    controllers=controller.controllers,
                    drivers=self.drivers,
                    task=task,
                    repository=state["submission"]["repository"],
                    contract=f"contract-{state['contract_version']}",
                    plan=f"plan-{state['plan_version']}",
                )
                outcomes: dict[str, list[str]] = {}
                for ob in obligations:
                    outcomes[ob.criterion] = []
                    for _ in range(ob.repetitions):
                        issued = issuer.issue(signed_plan, observation, ob.criterion)
                        outcomes[ob.criterion].append(issued.observation.outcome)
                        if issued.receipt is not None:
                            accept_fixture_receipt(
                                db,
                                issued.receipt,
                                ob,
                                trusted_verifiers=self.trusted_verifiers,
                                revoked=self.revoked_verifiers,
                                excluded_keys=excluded_v,
                            )
            except (ValueError, KeyError, TypeError, OSError, StateConflict) as exc:
                return self._record_hold(controller, principal, task, "HOLD_EVIDENCE", str(exc))

            ver_meta = {"outcomes": outcomes}

            def _save_ver(st: dict[str, Any]) -> None:
                st["verification"] = ver_meta
                st["history"].append(
                    {
                        "actor": self.verifier_id,
                        "kind": "verified",
                        "text": f"verified criteria {sorted(outcomes.keys())}",
                        "fingerprint": hashlib.sha256(canonical_json(ver_meta)).hexdigest(),
                    }
                )

            state = self._record_state_transition(
                controller,
                principal,
                task,
                record_type="VerifiedState",
                operation_key=f"verify:{task}",
                mutator=_save_ver,
            )
            if self.after_stage_hook is not None:
                self.after_stage_hook("VerifiedState", task)

        # Stage 3: Assess & publish or record durable DecisionState hold.
        access_until = int(self.clock()) + self.access_window_s
        result = publish_fixture_packet(
            controller,
            principal,
            task,
            f"pipeline-pub:{task}",
            recipients=self.recipients,
            access_until=access_until,
            base_bundle=self.base_bundle,
            build_record=build_record,
            trusted_builders=self.trusted_builders,
            excluded_builder_keys=self.excluded_builder_keys,
            signed_plan=signed_plan,
            observation=observation,
            store=self.store,
            drivers=self.drivers,
            trusted_verifiers=self.trusted_verifiers,
            revoked=self.revoked_verifiers,
            excluded_verifier_keys=self.excluded_verifier_keys,
            repositories=self.repositories,
            clock=self.clock,
        )
        if result["status"] != "PUBLISHED_FIXTURE":
            return self._record_hold(
                controller, principal, task, result["status"], f"publication held: {result['status']}"
            )
        return result
