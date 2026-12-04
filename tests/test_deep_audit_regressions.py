"""Adversarial regression tests for the 10 deep multi-perspective audit fixes."""
from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal, JournalConflictError
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection, FenceViolationError
from forgeproof.authority.reservations import ReservationLedger
from forgeproof.build.isolated import IsolatedBuildError, run_isolated_build
from forgeproof.delivery.acl import ScopedObjectStore, SourceAccessDeniedError
from forgeproof.delivery.conditional_merge import (
    ConditionalMergeDestination,
    DestinationAuthorityGrant,
    VerifiedMergeCandidate,
)
from forgeproof.delivery.mailbox_reads import FencedMailboxReader, PacketReadDeniedError
from forgeproof.evaluation.queries import EvaluationQueryCustodian
from forgeproof.gateway.dispatch import GatewayClaimBoundary
from forgeproof.gateway.http_adapters import AnthropicMessagesAdapter
from forgeproof.gateway.profiles import RouteAuthorizationError, RouteProfile
from forgeproof.registry.releases import DeclarativeRelease, ReleaseRegistry, ReleaseRegistryError
from forgeproof.runtime.host import HostProfile, QualifiedWorkerHost
from forgeproof.runtime.supervisor import JobSupervisor
from forgeproof.storage.blobs import BlobStore
from forgeproof.storage.gc import PinAndErasureManager
from forgeproof.verify.isolated import (
    IsolatedVerifier,
    ReceiptDeduplicator,
    VerificationIsolationError,
)


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class DeepAuditRegressionsTests(unittest.TestCase):
    def test_1_acl_transitive_classification_rank_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs)
            proj = AuthorityProjection(root / "p.sqlite3", journal)
            store = ScopedObjectStore(blobs, proj)

            store.set_principal_access("pub-user", classification="public", views={"v1"})
            store.set_principal_access("res-user", classification="restricted", views={"v1"})

            secret_child = store.register_object(b"secret", classification="restricted", required_views={"v1"})
            parent = store.register_object(
                b"wrapper", classification="public", required_views={"v1"}, nested_digests=(secret_child,)
            )
            # Even with matching view 'v1', public principal MUST be denied reading parent with restricted nested child.
            with self.assertRaises(SourceAccessDeniedError):
                store.read_object("pub-user", parent)
            self.assertEqual(store.read_object("res-user", parent), b"wrapper")
            proj.close()

    def test_2_fenced_mailbox_blocks_stale_or_unknown_fresh_target_retrieval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            now = [100.0]
            clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=1.0)
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs, clock=lambda: now[0])
            proj = AuthorityProjection(root / "p.sqlite3", journal)
            leases = LeaseManager(journal, proj, clock)
            evidence = EvidenceLedger(journal, proj)
            mailbox = JournaledMailbox(journal, proj, leases, evidence)
            reader = FencedMailboxReader(journal, proj, blobs, clock=lambda: now[0], acl_check=lambda _r, _t: True)

            journal.mint_incarnation("inc-1", reason="boot")
            inc = journal.current_incarnation()
            journal.append(
                "CONTRACT_ADMITTED", "t1", "admit:t1",
                {
                    "repository": "repo", "principal": "alice", "release": "rel-1",
                    "epoch_id": "ep1", "deadline": 500, "scope": ["a.py"], "criteria": ["c1"],
                },
                incarnation=inc,
            )
            proj.replay()
            leases.issue_lease(
                lease_id="l1", task="t1", epoch_id="ep1", workload="w1",
                incarnation=inc, generation=1, request_deadline_s=400, lease_deadline_s=400, operation_key="lk1",
            )
            pkt_blob = blobs.seal(blobs.stage(b"manifest"))
            pub = publish_covered(mailbox, 
                task="t1", packet_id="pkt-1", recipient="alice", manifest_blob=pkt_blob,
                subject=_sha("s"), expected_trust_revision=proj.trust_revision(),
                expected_contract_version=1, expected_plan_version=1, expected_evidence_revision=0,
                epoch_id="ep1", incarnation=inc, lease_id="l1", target_status="MATCHED_AT_OBSERVATION",
                access_until_s=450, operation_key="pub1",
            )
            self.assertEqual(pub.status, "PUBLISHED")

            for bad_status in ("STALE", "UNKNOWN", None):
                with self.assertRaises(PacketReadDeniedError):
                    reader.read_packet(
                        task="t1", recipient="alice",
                        require_fresh_target=True, target_observation_status=bad_status,
                    )
            ok = reader.read_packet(
                task="t1", recipient="alice",
                require_fresh_target=True, target_observation_status="MATCHED_AT_OBSERVATION",
            )
            self.assertEqual(ok.packet_id, "pkt-1")
            proj.close()

    def test_3_http_adapter_blocks_file_scheme_ssrf(self) -> None:
        profile = RouteProfile(
            profile_id="bad-scheme", adapter_version="v1", endpoint="file:///etc/passwd",
            auth_ref="k", credential_source="broker_api_key", requested_model="m",
            observed_effective_model="m", alias_expires_at_s=None, context_limit_tokens=1000,
            supported_modes=frozenset({"text"}), supports_lookup=False, supports_idempotency=False,
            settlement_unit="tokens", max_exposure_units=10, allowed_compartments=frozenset({"a"}),
            enabled_roles=frozenset({"solver"}), evidence_digest="0" * 64,
        )
        with self.assertRaises(RouteAuthorizationError):
            AnthropicMessagesAdapter(broker_secrets={"k": "sk-123"}).invoke(profile, {"prompt": "hi"})

    def test_4_isolated_build_rejects_case_collision_and_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            now = [100.0]
            clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=1.0)
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs, clock=lambda: now[0])
            proj = AuthorityProjection(root / "p.sqlite3", journal)
            leases = LeaseManager(journal, proj, clock)
            journal.mint_incarnation("i1", reason="boot")
            inc = journal.current_incarnation()
            journal.append(
                "CONTRACT_ADMITTED", "t1", "admit:t1",
                {"repository": "r", "principal": "a", "release": "rel", "epoch_id": "ep1", "deadline": 500, "scope": ["a"], "criteria": ["c"]},
                incarnation=inc,
            )
            proj.replay()
            leases.issue_lease(
                lease_id="l1", task="t1", epoch_id="ep1", workload="w",
                incarnation=inc, generation=1, request_deadline_s=400, lease_deadline_s=400, operation_key="l1",
            )
            img = "a" * 64
            host = QualifiedWorkerHost(
                HostProfile("h1", "linux", "x86_64", "svc", img, "synthetic", "/boot"),
                approved_image_digests=frozenset({img}), expected_service_identity="svc",
                lease_manager=leases, work_root=root / "g",
            )
            sup = JobSupervisor(host, leases)
            sk, _ = ed25519_generate_keypair()

            # AT-F12: Readme + README rejected on case-insensitive target filesystem.
            with self.assertRaises(IsolatedBuildError):
                run_isolated_build(
                    supervisor=sup, blob_store=blobs, lease_id="l1", incarnation=inc,
                    base_files={"Readme": b"lower", "README": b"upper"}, patch_bytes=b"noop",
                    apply_patch_fn=lambda b, _p: b,
                    recipe_fn=lambda _sb, _f: {"out.txt": b"x"},
                    declared_outputs=("out.txt",), environment_digest="e" * 64,
                    signer_id="b1", sign_fn=lambda m: ed25519_sign(sk, m),
                    target_case_sensitive=False,
                )
            # Path traversal rejected.
            with self.assertRaises(IsolatedBuildError):
                run_isolated_build(
                    supervisor=sup, blob_store=blobs, lease_id="l1", incarnation=inc,
                    base_files={"../escape.py": b"bad"}, patch_bytes=b"noop",
                    apply_patch_fn=lambda b, _p: b,
                    recipe_fn=lambda _sb, _f: {"out.txt": b"x"},
                    declared_outputs=("out.txt",), environment_digest="e" * 64,
                    signer_id="b1", sign_fn=lambda m: ed25519_sign(sk, m),
                )
            proj.close()

    def test_5_verifier_sensitivity_control_and_receipt_deduplication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            blobs = BlobStore(Path(tmp) / "blobs")
            sk, _ = ed25519_generate_keypair()
            ver = IsolatedVerifier(blobs, signer_id="v1", sign_fn=lambda m: ed25519_sign(sk, m))
            good = blobs.seal(blobs.stage(b"GOOD_IMPL"))
            broken = blobs.seal(blobs.stage(b"BROKEN_BASELINE"))

            # Broken driver that always passes MUST fail sensitivity control.
            with self.assertRaises(VerificationIsolationError):
                ver.verify_with_sensitivity_control(
                    criterion="c1", expected_subject_digest=good, failing_baseline_digest=broken,
                    driver_id="rubber-stamp", driver_fn=lambda _b, _c: (True, "always pass"),
                    guest_runner_fn=lambda _b: {},
                )

            # Sensitive driver fails baseline and passes good subject.
            rcpt, base_rcpt = ver.verify_with_sensitivity_control(
                criterion="c1", expected_subject_digest=good, failing_baseline_digest=broken,
                driver_id="real-driver", driver_fn=lambda b, _c: (b"GOOD_IMPL" in b, "checked"),
                guest_runner_fn=lambda _b: {},
            )
            self.assertEqual(base_rcpt.observation.outcome, "FAIL")
            self.assertEqual(rcpt.observation.outcome, "PASS")

            # AT-F04: Replaying same receipt 3 times counts strictly once.
            dedup = ReceiptDeduplicator()
            self.assertTrue(dedup.record(rcpt))
            self.assertFalse(dedup.record(rcpt))
            self.assertFalse(dedup.record(rcpt))
            self.assertEqual(dedup.unique_count(criterion="c1", outcome="PASS"), 1)

    def test_6_gateway_claim_blocks_cross_task_lease_substitution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            now = [100.0]
            clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=1.0)
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs, clock=lambda: now[0])
            proj = AuthorityProjection(root / "p.sqlite3", journal)
            leases = LeaseManager(journal, proj, clock)
            res = ReservationLedger(journal, proj, pool_limits={"api": 10})
            claim = GatewayClaimBoundary(journal, proj, leases)

            journal.mint_incarnation("i1", reason="boot")
            inc = journal.current_incarnation()
            for t, ep in (("task-A", "ep-A"), ("task-B", "ep-B")):
                journal.append(
                    "CONTRACT_ADMITTED", t, f"admit:{t}",
                    {"repository": "r", "principal": "p", "release": "rel", "epoch_id": ep, "deadline": 500, "scope": ["a"], "criteria": ["c"]},
                    incarnation=inc,
                )
            proj.replay()
            leases.issue_lease(
                lease_id="lease-A", task="task-A", epoch_id="ep-A", workload="w",
                incarnation=inc, generation=1, request_deadline_s=400, lease_deadline_s=400, operation_key="la",
            )
            res.prepare(
                effect_key="eff-B", task="task-B", epoch_id="ep-B", incarnation=inc,
                budget_pool="api", amount=1, destination="api", payload={"x": 1},
            )
            # Lease minted for task-A MUST NOT claim an effect prepared for task-B.
            with self.assertRaises(FenceViolationError):
                claim.claim_once(effect_key="eff-B", incarnation=inc, lease_id="lease-A")
            proj.close()

    def test_7_8_9_10_sealed_query_redaction_interface_revalidation_tenant_gc_and_merge_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs)

            # #7 AT-R09: Non-custodian optimizer gets redacted output on sealed final holdout.
            qc = EvaluationQueryCustodian(journal, holdout_limits={"final-h": 2}, authorized_custodians=frozenset({"cust-1"}))
            admitted = qc.admit_query(
                holdout_id="final-h", campaign_id="c1", variant_label="v1", contender_spec={"p": 1},
                operation_key="q1", evaluate_fn=lambda _s: {"secret_log": "trace-xyz", "score": 0.9},
                caller="optimizer-bot", sealed_final=True,
            )
            self.assertNotIn("secret_log", admitted.output)
            self.assertEqual(admitted.output["status"], "SEALED_CUSTODY_ONLY")
            self.assertEqual(qc.read_output(admitted.query_id, caller="cust-1")["secret_log"], "trace-xyz")

            # #8 AT-L4: Unrelated patch does not mass-expire; breaking referenced interface blocks until revalidated.
            reg = ReleaseRegistry(journal)
            r_auth = DeclarativeRelease(
                "rel-auth", 1, "scope-auth", "lab", "rev-1", _sha("d1"), "p1",
                referenced_interfaces=frozenset({"iface.auth.v1"}),
            )
            r_other = DeclarativeRelease(
                "rel-other", 1, "scope-other", "lab", "rev-1", _sha("d2"), "p1",
                referenced_interfaces=frozenset({"iface.math.v1"}),
            )
            reg.install_release(r_auth, expected_pointer_version=0, operation_key="inst-a")
            reg.install_release(r_other, expected_pointer_version=0, operation_key="inst-o")

            # Non-breaking / unrelated patch leaves both active.
            self.assertEqual(reg.handle_interface_change(changed_interface="iface.logging.v1", breaking=False, operation_key="chg-0"), ())
            # Breaking change on iface.auth.v1 blocks ONLY rel-auth, NOT rel-other!
            affected = reg.handle_interface_change(changed_interface="iface.auth.v1", breaking=True, operation_key="chg-1")
            self.assertEqual(affected, ("rel-auth",))
            self.assertEqual(reg.pin_task("t-math", "scope-other"), "rel-other")
            with self.assertRaises(ReleaseRegistryError):
                reg.pin_task("t-auth", "scope-auth")
            reg.complete_revalidation(release_id="rel-auth", reviewer_id="rev-2", passed=True, operation_key="reval-1")
            self.assertEqual(reg.pin_task("t-auth-2", "scope-auth"), "rel-auth")

            # #9 AT-C03: Foreign tenant knowing exact digest is denied.
            gc = PinAndErasureManager(journal, blobs)
            d = blobs.seal(blobs.stage(b"tenant-a-confidential"))
            gc.register_tenant_object(d, "tenant-A")
            with self.assertRaises(PermissionError):
                gc.read_with_erasure_check(d, tenant="tenant-B")
            self.assertEqual(gc.read_with_erasure_check(d, tenant="tenant-A"), b"tenant-a-confidential")

            # #10 AT-N02 + AT-N06: Lost-ACK merge replay is idempotent; mutated payload conflicts.
            dest = ConditionalMergeDestination(journal, repo="org/r", target_ref="refs/heads/main", initial_oid="base-1")
            dest.install_grant(DestinationAuthorityGrant("g1", "org/r", "refs/heads/main", "bot", enabled=True))
            tree = _sha("verified-tree")
            cand = VerifiedMergeCandidate("tm", _sha("s1"), tree, "base-1", tree, True)
            m1 = dest.conditional_merge(grant_id="g1", principal="bot", candidate=cand, operation_key="merge-op-1")
            m1_replay = dest.conditional_merge(grant_id="g1", principal="bot", candidate=cand, operation_key="merge-op-1")
            self.assertEqual(m1.status, "MERGED")
            self.assertEqual(m1_replay, m1)
            mutated = VerifiedMergeCandidate("tm", _sha("s2"), _sha("other-tree"), "base-1", _sha("other-tree"), True)
            with self.assertRaises(JournalConflictError):
                dest.conditional_merge(grant_id="g1", principal="bot", candidate=mutated, operation_key="merge-op-1")


if __name__ == "__main__":
    unittest.main()
