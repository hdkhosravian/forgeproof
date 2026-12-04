"""Regression tests for Section 2 audit findings (2.1 - 2.7): authority, recovery, storage, execution."""
from __future__ import annotations

import json
import multiprocessing
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.crypto import ed25519_generate_keypair
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityFrozenError, AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError
from forgeproof.authority.reservations import CapacityExceededError, ReservationLedger
from forgeproof.authority.signoffs import GateSignoffError, GateSignoffLedger, canonical_gate_body, sign_gate_body
from forgeproof.authority.trust import TrustCustodian, TrustCustodyError
from forgeproof.build.dependencies import DependencyManifest, DependencySpec, OfflineDependencyResolver
from forgeproof.build.metadata_hooks import MetadataHookError, MetadataHookStep, run_dynamic_metadata_hook
from forgeproof.delivery.mailbox_reads import FencedMailboxReader
from forgeproof.delivery.recipients import RecipientTracker
from forgeproof.gateway.dispatch import EffectAlreadyClaimedError, GatewayClaimBoundary
from forgeproof.gateway.settlement import SettlementManager
from forgeproof.ops.retention import RetentionPolicyController
from forgeproof.ops.runners import run_assisted_pilot_e2e
from forgeproof.registry.revocation import ScopedRevocationCoordinator
from forgeproof.runtime.host import HostProfile, QualifiedWorkerHost
from forgeproof.runtime.supervisor import JobEvent, JobSupervisor
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.gc import PinAndErasureManager


def _mp_contend_reservation(
    journal_path: str,
    witness_path: str,
    blobs_dir: str,
    db_path: str,
    effect_key: str,
    barrier_file: str,
    out_queue: multiprocessing.Queue,
) -> None:
    blobs = BlobStore(blobs_dir)
    journal = AuthorityJournal(journal_path, witness_path, blobs, clock=lambda: 1000.0)
    proj = AuthorityProjection(db_path, journal)
    ledger = ReservationLedger(journal, proj, pool_limits={"tokens": 10})
    try:
        while not Path(barrier_file).exists():
            time.sleep(0.005)
        ledger.prepare(
            effect_key=effect_key,
            task="task-1",
            epoch_id="ep-1",
            incarnation=1,
            budget_pool="tokens",
            amount=10,
            destination="https://provider.local",
            payload={"k": effect_key},
        )
        out_queue.put(("OK", effect_key))
    except CapacityExceededError:
        out_queue.put(("EXCEEDED", effect_key))
    except Exception as exc:
        out_queue.put(("ERR", f"{type(exc).__name__}: {exc}"))
    finally:
        proj.close()


def _mp_contend_claim(
    journal_path: str,
    witness_path: str,
    blobs_dir: str,
    db_path: str,
    effect_key: str,
    barrier_file: str,
    out_queue: multiprocessing.Queue,
) -> None:
    blobs = BlobStore(blobs_dir)
    journal = AuthorityJournal(journal_path, witness_path, blobs, clock=lambda: 1000.0)
    proj = AuthorityProjection(db_path, journal)
    clock = SuspendAwareClock(lambda: 1000.0, lambda: 1000.0, lambda: 1000.0, clock_uncertainty_s=1.0)
    leases = LeaseManager(journal, proj, clock)
    boundary = GatewayClaimBoundary(journal, proj, leases)
    try:
        while not Path(barrier_file).exists():
            time.sleep(0.005)
        boundary.claim_once(effect_key=effect_key, incarnation=1, lease_id="lease-1")
        out_queue.put(("CLAIMED", effect_key))
    except EffectAlreadyClaimedError:
        out_queue.put(("ALREADY_CLAIMED", effect_key))
    except Exception as exc:
        out_queue.put(("ERR", f"{type(exc).__name__}: {exc}"))
    finally:
        proj.close()


class Section2AuthorityCustodyTests(unittest.TestCase):
    def _setup_authority(self, root: Path, now: list[float] | None = None):
        now_box = now if now is not None else [1000.0]
        blobs = BlobStore(root / "blobs")
        journal = AuthorityJournal(
            root / "journal" / "journal.jsonl",
            root / "witness" / "witness.json",
            blobs,
            clock=lambda: now_box[0],
            require_distinct_witness_domain=True,
        )
        proj = AuthorityProjection(root / "projection.sqlite3", journal)
        journal.mint_incarnation("boot-1", reason="test")
        proj.replay()
        clock = SuspendAwareClock(
            lambda: now_box[0], lambda: now_box[0], lambda: now_box[0], clock_uncertainty_s=1.0
        )
        leases = LeaseManager(journal, proj, clock)
        return blobs, journal, proj, leases, now_box

    def _admit_task(self, journal: AuthorityJournal, proj: AuthorityProjection, task: str, epoch_id: str, release: str = "rel-1"):
        inc = journal.current_incarnation()
        journal.append(
            "CONTRACT_ADMITTED",
            task,
            f"admit:{task}",
            {
                "repository": "fixture/demo",
                "principal": "alice",
                "release": release,
                "epoch_id": epoch_id,
                "deadline": 2000,
                "scope": ["a.py"],
                "criteria": ["c1"],
            },
            incarnation=inc,
        )
        proj.replay()

    def test_2_1_atomic_evidence_triage_and_plan_amendment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs, journal, proj, _leases, _now = self._setup_authority(root)
            try:
                self._admit_task(journal, proj, "task-1", "ep-1")
                ev = EvidenceLedger(journal, proj)
                payload = blobs.seal(blobs.stage(b"new requirement diagnostic"))
                ev.intake(
                    task="task-1",
                    diagnostic_id="diag-1",
                    subject="subj-1",
                    criterion="c2",
                    kind="new_requirement",
                    payload_digest=payload,
                    signer="verifier-1",
                    operation_key="intake-1",
                )
                # Missing or invalid amended_plan MUST fail before appending anything.
                for bad_plan in (None, {}, {"plan_version": 1}, {"plan_version": -2}, {"plan_version": "2"}):
                    with self.assertRaises(ValueError):
                        ev.triage(
                            task="task-1",
                            diagnostic_id="diag-1",
                            disposition="NEW_REQUIREMENT_APPROVED",
                            reason="attempt bad plan",
                            operation_key="triage-bad",
                            amended_plan=bad_plan,  # type: ignore[arg-type]
                        )
                # Replayed state must show frontier still 0/1 and plan still v1.
                proj2 = AuthorityProjection(root / "rebuilt.sqlite3", journal)
                try:
                    ev2 = EvidenceLedger(journal, proj2)
                    fr = ev2.frontier("task-1", "subj-1")
                    self.assertEqual((fr.triaged_through, fr.evidence_revision, fr.plan_version), (0, 1, 1))
                finally:
                    proj2.close()

                # Valid approval atomically updates both frontier and plan_version in one journal sequence.
                seq_before = journal.verify_continuity().sequence
                fr_ok = ev.triage(
                    task="task-1",
                    diagnostic_id="diag-1",
                    disposition="NEW_REQUIREMENT_APPROVED",
                    reason="approved v2",
                    operation_key="triage-ok",
                    amended_plan={"plan_version": 2, "criteria": ["c1", "c2"]},
                )
                seq_after = journal.verify_continuity().sequence
                self.assertEqual(seq_after - seq_before, 1)
                self.assertEqual((fr_ok.triaged_through, fr_ok.evidence_revision, fr_ok.plan_version), (1, 1, 2))
            finally:
                proj.close()

    def test_2_2_durable_audit_hold_across_restart_and_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs, journal, proj, leases, now = self._setup_authority(root)
            try:
                gc = PinAndErasureManager(journal, blobs)
                evidence = EvidenceLedger(journal, proj)
                mailbox = JournaledMailbox(journal, proj, leases, evidence)
                reader = FencedMailboxReader(journal, proj, blobs, clock=lambda: now[0], acl_check=lambda _r, _t: True)
                recipients = RecipientTracker(journal, proj, mailbox)
                retention = RetentionPolicyController(journal, gc, reader, recipients)

                audit_bytes = b"immutable audit artifact payload"
                audit_digest = blobs.seal(blobs.stage(audit_bytes))
                retention.register_retention(
                    object_id="audit-obj-1",
                    retention_class="audit_hold",
                    digest=audit_digest,
                    hold_id="hold-42",
                    operation_key="ret-hold-1",
                )

                # Simulate fresh restart (new PinAndErasureManager instance) before sweeping.
                restarted_gc = PinAndErasureManager(journal, blobs)
                sweep1 = restarted_gc.sweep_unpinned([audit_digest])
                self.assertIn(audit_digest, sweep1.preserved_pinned_digests)
                self.assertEqual(sweep1.deleted_digests, ())
                self.assertEqual(blobs.read(audit_digest), audit_bytes)

                # Release the hold, restart again, and verify GC now deletes the blob.
                retention.release_hold(
                    object_id="audit-obj-1",
                    hold_id="hold-42",
                    digest=audit_digest,
                    operation_key="ret-release-1",
                )
                restarted_gc2 = PinAndErasureManager(journal, blobs)
                sweep2 = restarted_gc2.sweep_unpinned([audit_digest])
                self.assertIn(audit_digest, sweep2.deleted_digests)
                self.assertFalse((blobs.blobs / audit_digest).exists())
            finally:
                proj.close()

    def test_2_3_settlement_and_lease_closure_task_and_incarnation_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs, journal, proj, leases, _now = self._setup_authority(root)
            try:
                self._admit_task(journal, proj, "task-A", "ep-A")
                self._admit_task(journal, proj, "task-B", "ep-B")
                inc1 = journal.current_incarnation()

                leases.issue_lease(
                    lease_id="lease-A",
                    task="task-A",
                    epoch_id="ep-A",
                    workload="w",
                    incarnation=inc1,
                    generation=1,
                    request_deadline_s=1800,
                    lease_deadline_s=1800,
                    operation_key="l-A",
                )
                res = ReservationLedger(journal, proj, pool_limits={"p": 100})
                res.prepare(
                    effect_key="eff-A",
                    task="task-A",
                    epoch_id="ep-A",
                    incarnation=inc1,
                    budget_pool="p",
                    amount=10,
                    destination="https://dest",
                    payload={"x": 1},
                )
                sm = SettlementManager(journal, proj)
                seq_before = journal.verify_continuity().sequence

                # Cross-task settlement MUST fail without writing to the journal or mutating task-A.
                with self.assertRaises(FenceViolationError):
                    sm.settle(effect_key="eff-A", task="task-B", settlement="ABSENT", live_incarnation=inc1)
                self.assertEqual(journal.verify_continuity().sequence, seq_before)

                # Cross-task lease closure MUST fail without closing lease-A or writing to journal.
                with self.assertRaises(FenceViolationError):
                    leases.close_lease("lease-A", task="task-B", status="canceled", operation_key="bad-close")
                self.assertEqual(journal.verify_continuity().sequence, seq_before)
                self.assertEqual(
                    leases.validate_lease("lease-A", incarnation=inc1)["task"],
                    "task-A",
                )

                # Mint new incarnation and reject stale incarnation settlement / lease closure callbacks.
                journal.mint_incarnation("takeover-2", reason="recovery")
                proj.replay()
                with self.assertRaises(FenceViolationError):
                    sm.settle(
                        effect_key="eff-A",
                        task="task-A",
                        settlement="ABSENT",
                        live_incarnation=inc1,
                    )
                with self.assertRaises(FenceViolationError):
                    leases.close_lease(
                        "lease-A",
                        task="task-A",
                        status="completed",
                        operation_key="stale-close",
                        incarnation=inc1,
                    )
            finally:
                proj.close()

    def test_2_4_cross_process_sequencer_and_witness_domain_separation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            # Collocated witness must be rejected when require_distinct_witness_domain=True.
            with self.assertRaises(ValueError):
                AuthorityJournal(
                    root / "same" / "journal.jsonl",
                    root / "same" / "witness.json",
                    blobs,
                    require_distinct_witness_domain=True,
                )

            j_path = root / "journal" / "journal.jsonl"
            w_path = root / "witness" / "witness.json"
            db_path = root / "projection.sqlite3"
            journal = AuthorityJournal(
                j_path, w_path, blobs, clock=lambda: 1000.0, require_distinct_witness_domain=True
            )
            proj = AuthorityProjection(db_path, journal)
            journal.mint_incarnation("boot-mp", reason="test")
            self._admit_task(journal, proj, "task-1", "ep-1")
            clock = SuspendAwareClock(lambda: 1000.0, lambda: 1000.0, lambda: 1000.0, clock_uncertainty_s=1.0)
            leases = LeaseManager(journal, proj, clock)
            leases.issue_lease(
                lease_id="lease-1",
                task="task-1",
                epoch_id="ep-1",
                workload="w",
                incarnation=1,
                generation=1,
                request_deadline_s=1800,
                lease_deadline_s=1800,
                operation_key="lease-mp",
            )
            proj.close()

            ctx = multiprocessing.get_context("spawn")
            q1 = ctx.Queue()
            barrier1 = root / "go1"
            p1 = ctx.Process(
                target=_mp_contend_reservation,
                args=(str(j_path), str(w_path), str(root / "blobs"), str(db_path), "eff-1", str(barrier1), q1),
            )
            p2 = ctx.Process(
                target=_mp_contend_reservation,
                args=(str(j_path), str(w_path), str(root / "blobs"), str(db_path), "eff-2", str(barrier1), q1),
            )
            p1.start()
            p2.start()
            time.sleep(0.15)
            barrier1.write_text("go")
            p1.join(timeout=10)
            p2.join(timeout=10)
            r_res = [q1.get(timeout=2), q1.get(timeout=2)]
            statuses = sorted(s for s, _ in r_res)
            self.assertEqual(statuses, ["EXCEEDED", "OK"], f"unexpected reservation race result: {r_res}")
            winner_key = next(k for s, k in r_res if s == "OK")

            # Two processes racing to claim the single prepared effect: exactly one claims.
            q2 = ctx.Queue()
            barrier2 = root / "go2"
            c1 = ctx.Process(
                target=_mp_contend_claim,
                args=(str(j_path), str(w_path), str(root / "blobs"), str(db_path), winner_key, str(barrier2), q2),
            )
            c2 = ctx.Process(
                target=_mp_contend_claim,
                args=(str(j_path), str(w_path), str(root / "blobs"), str(db_path), winner_key, str(barrier2), q2),
            )
            c1.start()
            c2.start()
            time.sleep(0.15)
            barrier2.write_text("go")
            c1.join(timeout=10)
            c2.join(timeout=10)
            c_res = [q2.get(timeout=2), q2.get(timeout=2)]
            self.assertEqual(sorted(s for s, _ in c_res), ["ALREADY_CLAIMED", "CLAIMED"], f"unexpected claim race: {c_res}")

            # Independent witness rollback detection: roll back journal directory while witness stays intact.
            saved_journal = j_path.read_bytes()
            lines = saved_journal.splitlines(keepends=True)
            j_path.write_bytes(b"".join(lines[:-1]))
            reopened = AuthorityJournal(j_path, w_path, blobs, require_distinct_witness_domain=True)
            with self.assertRaises(AuthorityFrozenError):
                reopened.verify_continuity()

    def test_2_5_cli_and_role_scoped_key_enrollment_vs_signoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = str(root / "ops-state")
            art_file = root / "artifact.txt"
            art_file.write_text("artifact-v1", encoding="utf-8")

            root_sk, root_pk = ed25519_generate_keypair()
            ver_sk, ver_pk = ed25519_generate_keypair()
            own_sk, own_pk = ed25519_generate_keypair()

            # Bootstrap root custodian.
            subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "enroll-key",
                    "--state-dir", state_dir,
                    "--key-id", "root-custodian",
                    "--role", "custodian",
                    "--public-key-hex", root_pk.hex(),
                    "--bootstrap-custodian",
                ],
                check=True, capture_output=True, text=True,
            )
            # Enroll a verifier key (valid key, wrong role for T106_RELEASE_MATRIX) and an owner key.
            subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "enroll-key",
                    "--state-dir", state_dir,
                    "--key-id", "verifier-1",
                    "--role", "verifier",
                    "--public-key-hex", ver_pk.hex(),
                    "--custodian-id", "root-custodian",
                    "--custodian-private-key-hex", root_sk.hex(),
                ],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "enroll-key",
                    "--state-dir", state_dir,
                    "--key-id", "owner-1",
                    "--role", "owner",
                    "--public-key-hex", own_pk.hex(),
                    "--custodian-id", "root-custodian",
                    "--custodian-private-key-hex", root_sk.hex(),
                ],
                check=True, capture_output=True, text=True,
            )

            # Wrong role for gate MUST fail.
            wrong_role = subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "signoff",
                    "--state-dir", state_dir,
                    "--gate-id", "T106_RELEASE_MATRIX",
                    "--subject-id", "rel-1",
                    "--signer-key-id", "verifier-1",
                    "--role", "verifier",
                    "--author-id", "rel-bot",
                    "--private-key-hex", ver_sk.hex(),
                    "--artifact", str(art_file),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(wrong_role.returncode, 0)

            # Valid independently enrolled owner succeeds.
            ok = subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "signoff",
                    "--state-dir", state_dir,
                    "--gate-id", "T106_RELEASE_MATRIX",
                    "--subject-id", "rel-1",
                    "--signer-key-id", "owner-1",
                    "--role", "owner",
                    "--author-id", "rel-bot",
                    "--private-key-hex", own_sk.hex(),
                    "--artifact", str(art_file),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(json.loads(ok.stdout)["status"], "RECORDED")

            # Revoke owner-1, then signoff MUST fail.
            subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "revoke-key",
                    "--state-dir", state_dir,
                    "--key-id", "owner-1",
                    "--compromised-at-seq", "1",
                    "--reason", "compromised",
                    "--custodian-private-key-hex", root_sk.hex(),
                ],
                check=True, capture_output=True, text=True,
            )
            revoked = subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "signoff",
                    "--state-dir", state_dir,
                    "--gate-id", "T106_RELEASE_MATRIX",
                    "--subject-id", "rel-2",
                    "--signer-key-id", "owner-1",
                    "--role", "owner",
                    "--author-id", "rel-bot",
                    "--private-key-hex", own_sk.hex(),
                    "--artifact", str(art_file),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(revoked.returncode, 0)

    def test_2_6_watchdog_kills_hanging_subprocess_and_hook_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs, journal, proj, leases, _now = self._setup_authority(root)
            try:
                self._admit_task(journal, proj, "task-hang", "ep-hang")
                leases.issue_lease(
                    lease_id="lease-hang",
                    task="task-hang",
                    epoch_id="ep-hang",
                    workload="worker",
                    incarnation=1,
                    generation=1,
                    request_deadline_s=1800,
                    lease_deadline_s=1800,
                    operation_key="lease-hang-op",
                )
                img = "d" * 64
                host = QualifiedWorkerHost(
                    HostProfile("h1", "linux", "x86_64", "fp-worker", img, "local-process", "/boot"),
                    approved_image_digests=frozenset({img}),
                    expected_service_identity="fp-worker",
                    lease_manager=leases,
                    work_root=root / "guests",
                )
                sup = JobSupervisor(host, leases)

                connected = [True]

                def drop_connection() -> None:
                    time.sleep(0.1)
                    connected[0] = False

                threading.Thread(target=drop_connection, daemon=True).start()
                t0 = time.monotonic()
                res, _out = sup.run_subprocess_job(
                    job_id="job-sleep",
                    lease_id="lease-hang",
                    incarnation=1,
                    signed_input_digest="e" * 64,
                    command=[sys.executable, "-c", "import time; time.sleep(30)"],
                    controller_connected_fn=lambda: connected[0],
                    watchdog_interval_s=0.02,
                )
                elapsed = time.monotonic() - t0
                self.assertEqual(res.status, "WATCHDOG_KILLED")
                self.assertTrue(res.teardown_observed)
                self.assertLess(elapsed, 2.0)
                self.assertEqual(host.active_guest_count(), 0)

                # Metadata hook timeout preemption.
                manifest = DependencyManifest(
                    manifest_id="m-hang",
                    target_platform="linux-x86_64",
                    approved_by="owner",
                    required_names=frozenset(),
                    specs=(),
                )
                resolver = OfflineDependencyResolver(blobs)
                t1 = time.monotonic()
                with self.assertRaises(MetadataHookError):
                    run_dynamic_metadata_hook(
                        hook_id="hang-hook",
                        scratch_root=root / "hook-scratch",
                        immutable_inputs={},
                        manifest=manifest,
                        resolver=resolver,
                        hook_fn=lambda _sb, _i: (time.sleep(5.0), MetadataHookStep((), True))[1],
                        timeout_s=0.15,
                    )
                self.assertLess(time.monotonic() - t1, 1.5)
            finally:
                proj.close()

    def test_2_7_transitive_erasure_and_authoritative_revocation_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs, journal, proj, leases, now = self._setup_authority(root)
            try:
                # 3-generation derivative chain: A -> B -> C -> D.
                gc = PinAndErasureManager(journal, blobs)
                dA = blobs.seal(blobs.stage(b"gen-A"))
                dB = blobs.seal(blobs.stage(b"gen-B"))
                dC = blobs.seal(blobs.stage(b"gen-C"))
                dD = blobs.seal(blobs.stage(b"gen-D"))
                gc.link_derived(dA, dB)
                gc.link_derived(dB, dC)
                gc.link_derived(dC, dD)
                gc.erase(dA, reason="gdpr", operation_key="erase-A")
                self.assertTrue(gc.is_claim_held_by_erasure(dD))

                # Authoritative revocation propagation with EMPTY caller hints and interrupted transfer.
                self._admit_task(journal, proj, "task-rel", "ep-rel", release="rel-bad")
                leases.issue_lease(
                    lease_id="lease-rel",
                    task="task-rel",
                    epoch_id="ep-rel",
                    workload="w",
                    incarnation=1,
                    generation=1,
                    request_deadline_s=1800,
                    lease_deadline_s=1800,
                    operation_key="lease-rel",
                )
                ev = EvidenceLedger(journal, proj)
                mb = JournaledMailbox(journal, proj, leases, ev)
                pkt_blob = blobs.seal(blobs.stage(b"packet-bytes"))
                pub = publish_covered(mb,
                    task="task-rel",
                    packet_id="pkt-rel-1",
                    recipient="bob",
                    manifest_blob=pkt_blob,
                    subject="subj-rel",
                    expected_trust_revision=proj.trust_revision(),
                    expected_contract_version=1,
                    expected_plan_version=1,
                    expected_evidence_revision=0,
                    epoch_id="ep-rel",
                    incarnation=1,
                    lease_id="lease-rel",
                    target_status="MATCHED_AT_OBSERVATION",
                    access_until_s=1900,
                    operation_key="pub-rel-1",
                )
                self.assertEqual(pub.status, "PUBLISHED")

                # Simulate interrupted read dispatch (READ_DISPATCHED committed, then transfer crashes).
                reader = FencedMailboxReader(journal, proj, blobs, clock=lambda: now[0], acl_check=lambda _r, _t: True)
                with self.assertRaises(RuntimeError):
                    reader.read_packet(
                        task="task-rel",
                        recipient="bob",
                        before_bytes_hook=lambda _did: (_ for _ in ()).throw(RuntimeError("network cut")),
                    )

                # Simulate restart before notice emission, then revoke with empty caller dicts.
                proj.close()
                proj = AuthorityProjection(root / "projection.sqlite3", journal)
                mb2 = JournaledMailbox(journal, proj, leases, EvidenceLedger(journal, proj))
                tracker = RecipientTracker(journal, proj, mb2)
                coord = ScopedRevocationCoordinator(journal, proj, mb2, tracker)
                rep = coord.revoke_release_scope(
                    release_id="rel-bad",
                    reason="regression",
                    active_tasks_by_release={},
                    queued_tasks_by_release={},
                    issued_packets_by_release={},
                    operation_key="rev-rel-bad",
                )
                self.assertIn("task-rel", rep.fenced_active_tasks)
                self.assertIn("pkt-rel-1", rep.withdrawn_packets)
                self.assertEqual(rep.notices_recorded, 1)
            finally:
                proj.close()


if __name__ == "__main__":
    unittest.main()
