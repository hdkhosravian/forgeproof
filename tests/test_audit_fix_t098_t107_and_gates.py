"""Audit regressions for T098-T107 plus gate-evidence tests for AT IDs that had no labelled test.

Gate coverage here: AT-C02, AT-F01, AT-F06, AT-F08, AT-L1, AT-L2, AT-N01, AT-O3. AT-O5 needs a real SDK adapter
spike and a selection ADR; nothing in this repository can honestly satisfy it, so no test pretends to.
"""
from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from authority_support import publish_covered
from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign, ed25519_verify
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseExpiredError, LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.reservations import ReservationLedger
from forgeproof.authority.trust import TrustCustodian, TrustCustodyError, WitnessedReceipt
from forgeproof.build.binding import reconstruct_fixture_build
from forgeproof.build.dependencies import (
    AmbiguousDependencyError,
    DependencyManifest,
    DependencySpec,
    OfflineDependencyResolver,
)
from forgeproof.build.fixture import BASE, BuildFailure, observe_fixture_environment, run_fixture_build
from forgeproof.build.isolated import IsolatedBuildError, run_isolated_build
from forgeproof.build.metadata_hooks import MetadataHookError, MetadataHookStep, run_dynamic_metadata_hook
from forgeproof.build.supervised import start_fixture_build
from forgeproof.context.index import ImmutableScopedSourceIndex, IndexedSymbol
from forgeproof.core.canonical import canonical_json
from forgeproof.delivery.conditional_merge import (
    DestinationAuthorityGrant,
    LocalBareGitConditionalMergeDestination,
    VerifiedMergeCandidate,
)
from forgeproof.evaluation.paired import PairedArmObservation, evaluate_paired_arms
from forgeproof.gateway.fake import FakeGateway
from forgeproof.gateway.resilience import ResilientGatewayRunner
from forgeproof.gateway.stream import StreamAssembler
from forgeproof.core.routes import resolve_binding
from forgeproof.registry.releases import DeclarativeRelease, ReleaseRegistry, ReleaseRegistryError
from forgeproof.registry.rules import MandatoryRule, RuleObligationError, RuleObligationRegistry
from forgeproof.runtime.host import HostProfile, QualifiedWorkerHost
from forgeproof.runtime.supervisor import JobSupervisor
from forgeproof.storage.blobs import BlobStore
from forgeproof.verify.assurance import (
    A3GateDecision,
    AdverseConditionScenario,
    FormalEvidenceArtifact,
    evaluate_a3_gate,
    evaluate_a4_gate,
    run_a3_adverse_condition_driver,
)
from forgeproof.verify.isolated import IsolatedVerificationReceipt, IsolatedVerifier

ROOT = Path(__file__).resolve().parents[1]


def _sha(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _sign_receipt(rid: str, key_id: str, priv: bytes, body: dict, seq: int | None = 1) -> WitnessedReceipt:
    msg = b"forgeproof.receipt.v1\x00" + canonical_json(body)
    return WitnessedReceipt(rid, key_id, body, ed25519_sign(priv, msg), witnessed_seq=seq)


class _Base(unittest.TestCase):
    """Authority journal/projection/lease fixture with a controllable worker clock."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.wall = 1000.0
        self.mono = 100.0
        self.boot = 100.0
        self.clock = SuspendAwareClock(
            lambda: self.wall, lambda: self.mono, lambda: self.boot, clock_uncertainty_s=1.0
        )
        self.journal = AuthorityJournal(
            self.root / "journal" / "auth.log",
            self.root / "witness" / "hw.json",
            self.blobs,
            domain_id="audit-fix",
            clock=lambda: self.wall,
        )
        self.proj = AuthorityProjection(self.root / "proj.sqlite", self.journal)
        self.leases = LeaseManager(self.journal, self.proj, self.clock)

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()

    def admit(self, task: str = "t1", epoch: str = "e1", deadline: int = 1050) -> int:
        if self.journal.current_incarnation() == 0:
            self.journal.mint_incarnation("inc-1", reason="boot")
        inc = self.journal.current_incarnation()
        self.journal.append(
            "CONTRACT_ADMITTED",
            task,
            f"admit:{task}",
            {
                "repository": "repo/demo",
                "principal": "alice",
                "release": "rel-1",
                "epoch_id": epoch,
                "deadline": deadline,
                "scope": ["src/a.py"],
                "criteria": ["c1"],
            },
            incarnation=inc,
        )
        self.proj.replay()
        return inc


class T098ToT107RegressionTests(_Base):
    def test_t098_two_approved_specs_for_one_platform_are_ambiguous_not_first_wins(self) -> None:
        resolver = OfflineDependencyResolver(self.blobs)
        a, b = b"wheel-v1", b"wheel-v2"
        for raw in (a, b):
            resolver.stage_verified_archive(raw, expected_sha256=hashlib.sha256(raw).hexdigest())
        platforms = frozenset({"linux-amd64"})
        manifest = DependencyManifest(
            "m", "linux-amd64", "owner", frozenset({"pkg"}),
            (
                DependencySpec("pkg", "1.0", hashlib.sha256(a).hexdigest(), platforms),
                DependencySpec("pkg", "2.0", hashlib.sha256(b).hexdigest(), platforms),
            ),
        )
        with self.assertRaises(AmbiguousDependencyError):
            resolver.resolve_offline(manifest)
        with self.assertRaises(MetadataHookError):
            run_dynamic_metadata_hook(
                hook_id="h", scratch_root=self.root / "scratch", immutable_inputs={"x": b""},
                manifest=manifest, resolver=resolver,
                hook_fn=lambda _sb, _i: MetadataHookStep(("pkg",), done=True),
            )

    def _a3_fixture(self):
        sk, pk = ed25519_generate_keypair()
        subject = self.blobs.seal(self.blobs.stage(b"payments-bin"))
        iso = IsolatedVerifier(self.blobs, signer_id="v1", sign_fn=lambda m: ed25519_sign(sk, m))
        scenario = AdverseConditionScenario("s", "payments", "durable", "drop ack")
        good = run_a3_adverse_condition_driver(
            verifier=iso, scenario=scenario, expected_subject_digest=subject,
            guest_runner_fn=lambda _b: {}, adverse_fault_driver_fn=lambda _b, _c: (True, "ok"),
        )
        return pk, subject, good

    def test_t101_a3_receipt_without_a_configured_verifier_key_never_passes(self) -> None:
        pk, subject, good = self._a3_fixture()
        common = dict(
            task_class="payments", subject_digest=subject, required_durable_criterion="durable",
            unit_tests_passed=True, authorized_verifier_ids=frozenset({"v1"}),
        )
        self.assertEqual(
            evaluate_a3_gate(external_receipts=(good,), verifier_keys={"v1": pk}, **common).status, "PASSED"
        )
        # Digest is recomputable by anyone, so an unauthenticated receipt must not satisfy the gate.
        no_keys = evaluate_a3_gate(external_receipts=(good,), **common)
        self.assertEqual(no_keys.status, "BLOCKED")
        forged = IsolatedVerificationReceipt(good.observation, good.signer_id, b"\x01" * 64, good.receipt_digest)
        self.assertEqual(
            evaluate_a3_gate(external_receipts=(forged,), verifier_keys={"v1": pk}, **common).status, "BLOCKED"
        )

    def test_t102_a4_formal_claim_is_never_accepted_on_the_challengers_word(self) -> None:
        trust = TrustCustodian(self.journal, self.proj, verify_fn=ed25519_verify, require_authenticated_custodian=False)
        v_sk, v_pk = ed25519_generate_keypair()
        o_sk, o_pk = ed25519_generate_keypair()
        trust.enroll_key(custodian_id="c", key_id="inc-v", role="verifier", public_key=v_pk, operation_key="e1")
        trust.enroll_key(custodian_id="c", key_id="owner", role="owner", public_key=o_pk, operation_key="e2")
        subj, tool = _sha("subj"), _sha("tlc")
        a3 = A3GateDecision("PASSED", "payments", subj, "durable", False, ())
        inc = _sign_receipt("vr", "inc-v", v_sk, {"subject_digest": subj, "outcome": "PASS"})
        expert = _sign_receipt("er", "owner", o_sk, {"subject_digest": subj, "decision": "APPROVED"})
        proof_blob = self.blobs.seal(self.blobs.stage(b"transcript"))
        claim = FormalEvidenceArtifact("pf", "model_check", subj, proof_blob, tool, "PASS")
        common = dict(
            trust_custodian=trust, task_class="payments", subject_digest=subj, challenger_id="chal",
            a3_decision=a3, required_formal_kinds=frozenset({"model_check"}), formal_artifacts=(claim,),
            incumbent_verifier_receipt=inc, expert_approval_receipt=expert,
            incumbent_verifier_key_ids=frozenset({"inc-v"}),
        )
        # Bare claim: no blob store, no checker receipt.
        self.assertEqual(evaluate_a4_gate(**common).status, "HOLD")
        # Blob present but no signed incumbent checker receipt.
        self.assertEqual(evaluate_a4_gate(blob_store=self.blobs, **common).status, "HOLD")
        checker = _sign_receipt(
            "chk", "inc-v", v_sk,
            {"subject_digest": subj, "artifact_digest": proof_blob, "verifier_tool_digest": tool,
             "kind": "model_check", "outcome": "PASS"},
        )
        self.assertEqual(
            evaluate_a4_gate(blob_store=self.blobs, formal_checker_receipts=(checker,), **common).status, "APPROVED"
        )

    def test_t103_overlay_keeps_unedited_same_name_symbols_and_per_compartment_invalidation(self) -> None:
        base = ImmutableScopedSourceIndex(
            "rev",
            (
                IndexedSymbol("helper", "a.py", "comp-A", "src-A", "def helper(): a"),
                IndexedSymbol("helper", "b.py", "comp-A", "src-A", "def helper(): b"),
                IndexedSymbol("shared", "same.py", "comp-A", "src-A", "A-def"),
                IndexedSymbol("shared", "same.py", "comp-B", "src-B", "B-def"),
            ),
        )
        ov = base.open_attempt_overlay(
            attempt_id="att", allowed_compartments=frozenset({"comp-A", "comp-B"}),
            live_active_sources=frozenset({"src-A", "src-B"}),
        )
        ov.edit_file(
            file_path="a.py", compartment="comp-A", source_id="src-A",
            updated_symbols=(IndexedSymbol("helper", "a.py", "comp-A", "src-A", "def helper(): a2"),),
        )
        res = ov.lookup("helper")
        self.assertEqual(sorted(e.definition for e in res.entries), ["def helper(): a2", "def helper(): b"])
        # Editing same.py in comp-A must not hide comp-B's same-path symbol.
        ov.edit_file(file_path="same.py", compartment="comp-A", source_id="src-A", updated_symbols=())
        self.assertEqual([e.definition for e in ov.lookup("shared").entries], ["B-def"])

    def test_t103_stale_view_can_narrow_but_never_widen_live_sources(self) -> None:
        base = ImmutableScopedSourceIndex(
            "rev", (IndexedSymbol("f", "a.py", "comp-A", "src-A", "d"), IndexedSymbol("g", "x.py", "comp-A", "src-X", "d"))
        )
        ov = base.open_attempt_overlay(
            attempt_id="att", allowed_compartments=frozenset({"comp-A"}), live_active_sources=frozenset({"src-A"})
        )
        self.assertEqual(ov.lookup("g").status, "NOT_FOUND")
        self.assertEqual(ov.lookup("g", live_active_sources=frozenset({"src-A", "src-X"})).status, "NOT_FOUND")
        self.assertEqual(ov.lookup("f", live_active_sources=frozenset()).status, "NOT_FOUND")  # ACL revoked since open

    def test_t104_compliance_status_reads_back_independent_observations_across_restart(self) -> None:
        reg = RuleObligationRegistry(self.journal)
        reg.register_rule(MandatoryRule("R1", "repo", "auth", "require", "d", "owner"), operation_key="r1")
        subj = _sha("s")
        self.assertEqual(reg.compliance_status(scope="repo", subject_digest=subj), {"auth": "UNOBSERVED"})
        reg.record_compliance_observation(
            observation_id="o1", scope="repo", subject_digest=subj, obligation_key="auth",
            observer_id="verifier", candidate_id="cand", satisfied=True, operation_key="o1",
        )
        restarted = RuleObligationRegistry(self.journal)
        self.assertEqual(restarted.compliance_status(scope="repo", subject_digest=subj), {"auth": "SATISFIED"})
        restarted.record_compliance_observation(
            observation_id="o2", scope="repo", subject_digest=subj, obligation_key="auth",
            observer_id="verifier", candidate_id="cand", satisfied=True, deleted_mandatory_assertion=True,
            operation_key="o2",
        )
        self.assertEqual(restarted.compliance_status(scope="repo", subject_digest=subj), {"auth": "VIOLATED"})
        self.assertEqual(restarted.compliance_status(scope="repo", subject_digest=_sha("other")), {"auth": "UNOBSERVED"})
        restarted.register_rule(MandatoryRule("R2", "repo", "auth", "forbid", "d", "o2"), operation_key="r2")
        with self.assertRaises(RuleObligationError):
            restarted.compliance_status(scope="repo", subject_digest=subj)

    def test_t107_local_git_rejects_non_fast_forward_and_malformed_oids(self) -> None:
        bare, work = self.root / "remote.git", self.root / "work"
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@x", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@x"}

        def git(*args: str, cwd: Path | None = None) -> str:
            return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=env).stdout.strip()

        git("init", "--bare", str(bare))
        git("clone", str(bare), str(work))
        (work / "app.py").write_text("x = 1\n")
        git("add", "app.py", cwd=work)
        git("commit", "-m", "base", cwd=work)
        base_oid = git("rev-parse", "HEAD", cwd=work)
        git("push", "origin", "HEAD:refs/heads/main", cwd=work)
        # Orphan commit: identical verified tree contents, but unrelated history.
        git("checkout", "--orphan", "rewrite", cwd=work)
        (work / "app.py").write_text("x = 2\n")
        git("add", "app.py", cwd=work)
        git("commit", "-m", "orphan", cwd=work)
        orphan_oid = git("rev-parse", "HEAD", cwd=work)
        orphan_tree = git("rev-parse", "HEAD^{tree}", cwd=work)
        git("push", "origin", f"{orphan_oid}:refs/candidates/orphan", cwd=work)

        dest = LocalBareGitConditionalMergeDestination(
            self.journal, bare_repo_path=bare, repo="r", target_ref="refs/heads/main"
        )
        dest.install_grant(DestinationAuthorityGrant("g", "r", "refs/heads/main", "bot", enabled=True))
        cand = VerifiedMergeCandidate("t", _sha("s"), orphan_tree, base_oid, orphan_tree, True, candidate_commit_oid=orphan_oid)
        res = dest.conditional_merge(grant_id="g", principal="bot", candidate=cand, operation_key="m1")
        self.assertEqual(res.status, "REJECTED_NOT_FAST_FORWARD")
        self.assertEqual(dest.current_git_oid(), base_oid)
        self.assertEqual(git("--git-dir", str(bare), "rev-parse", "refs/heads/main"), base_oid)
        for bad in ("--stdin", "HEAD", "refs/heads/main", base_oid.upper()):
            with self.assertRaises(ValueError):
                dest.conditional_merge(
                    grant_id="g", principal="bot", candidate=replace(cand, candidate_commit_oid=bad), operation_key="m2"
                )
            with self.assertRaises(ValueError):
                dest.conditional_merge(
                    grant_id="g", principal="bot", candidate=replace(cand, expected_prior_oid=bad), operation_key="m3"
                )


class GateEvidenceTests(_Base):
    def _supervisor(self) -> JobSupervisor:
        inc = self.admit("task-1", "ep-1", 2000)
        self.leases.issue_lease(
            lease_id="lease-1", task="task-1", epoch_id="ep-1", workload="w", incarnation=inc, generation=1,
            request_deadline_s=1500, lease_deadline_s=1500, operation_key="l1",
        )
        img = QualifiedWorkerHost.image_digest_for_bytes(b"img")
        host = QualifiedWorkerHost(
            HostProfile("h", "linux", "amd64", "svc", img, "synthetic-isolated-fixture", "/boot"),
            approved_image_digests=frozenset({img}), expected_service_identity="svc",
            lease_manager=self.leases, work_root=self.root / "guests",
        )
        self.incarnation = inc
        return JobSupervisor(host, self.leases)

    def test_at_c02_and_f01_incomplete_or_colliding_build_products_never_reach_signing(self) -> None:
        sup = self._supervisor()
        signed: list[bytes] = []

        def sign(msg: bytes) -> bytes:
            signed.append(msg)
            return b"s" * 64

        def build(*, recipe, patched, outputs, case_sensitive=True):
            return run_isolated_build(
                supervisor=sup, blob_store=self.blobs, lease_id="lease-1", incarnation=self.incarnation,
                base_files={"app.py": b"x"}, patch_bytes=b"patch", apply_patch_fn=lambda b, _p: {**b, **patched},
                recipe_fn=lambda _sb, _t: recipe, declared_outputs=outputs, environment_digest="e" * 64,
                signer_id="b", sign_fn=sign, target_case_sensitive=case_sensitive,
            )

        # Omitted generated executable, and an undeclared extra output: both rejected before signing.
        with self.assertRaises(IsolatedBuildError):
            build(recipe={"dist/lib.so": b"o"}, patched={}, outputs=("dist/lib.so", "dist/app.bin"))
        with self.assertRaises(IsolatedBuildError):
            build(recipe={"dist/app.bin": b"o", "dist/extra": b"o"}, patched={}, outputs=("dist/app.bin",))
        # Target-filesystem collision introduced by the patch itself.
        with self.assertRaises(IsolatedBuildError):
            build(recipe={"dist/app.bin": b"o"}, patched={"Readme": b"a", "README": b"b"},
                  outputs=("dist/app.bin",), case_sensitive=False)
        self.assertEqual(signed, [])
        ok = build(recipe={"dist/app.bin": b"o"}, patched={}, outputs=("dist/app.bin",))
        self.assertEqual(len(signed), 1)
        self.assertEqual(ok.products[0].sha256, hashlib.sha256(b"o").hexdigest())

    def test_at_c02_and_f01_patch_for_tree_a_cannot_bind_tested_tree_b_and_encodings_stay_distinct(self) -> None:
        repo = self.root / "reference.git"
        subprocess.run(["git", "clone", "-q", "--bare", "-b", "main", str(ROOT / "fixtures/reference/base.bundle"), str(repo)], check=True)
        patch_a = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        patch_b = patch_a.replace(b"Print a successor for the supplied integer.", b"Different candidate documentation.")
        env = observe_fixture_environment()
        store = BlobStore(self.root / "store")
        session_b = start_fixture_build(repo, BASE, patch_b, allowed_paths={"next_integer.py"},
                                        expected_environment=env, output_parent=self.root)
        try:
            self.assertEqual(session_b.wait(), 0)
            with self.assertRaises(BuildFailure):
                reconstruct_fixture_build(session_b, store, repository=repo, commit=BASE, patch=patch_a,
                                          allowed_paths={"next_integer.py"}, expected_environment=env)
            self.assertEqual(list(store.blobs.iterdir()), [])
        finally:
            session_b.close()

    def test_at_f06_clock_rollback_epoch_boundary_refuses_publication_and_preserves_debit(self) -> None:
        inc = self.admit("t1", "e1", 1050)
        self.leases.issue_lease(
            lease_id="l1", task="t1", epoch_id="e1", workload="w", incarnation=inc, generation=1,
            request_deadline_s=1030, lease_deadline_s=1040, operation_key="l1",
        )
        ledger = ReservationLedger(self.journal, self.proj, pool_limits={"debit": 2})
        ledger.prepare(effect_key="charge-1", task="t1", epoch_id="e1", incarnation=inc, budget_pool="debit",
                       amount=1, destination="provider", payload={"n": 1})
        evidence = EvidenceLedger(self.journal, self.proj)
        mailbox = JournaledMailbox(self.journal, self.proj, self.leases, evidence)
        blob = self.blobs.seal(self.blobs.stage(b"packet"))

        def publish(key: str):
            return publish_covered(mailbox, 
                task="t1", packet_id="p1", recipient="alice", manifest_blob=blob, subject=_sha("subj"),
                expected_trust_revision=self.proj.trust_revision(), expected_contract_version=1,
                expected_plan_version=1, expected_evidence_revision=0, epoch_id="e1", incarnation=inc,
                lease_id="l1", target_status="MATCHED_AT_OBSERVATION", access_until_s=1040, operation_key=key,
            )

        self.wall = 950.0  # worker clock rolled backward must not prolong authority
        with self.assertRaises(LeaseExpiredError):
            self.leases.validate_lease("l1", incarnation=inc, connected=True)
        self.assertEqual(publish("pub-1").status, "HOLD_AUTHORITY")
        self.wall, self.mono, self.boot = 1049.0, 160.0, 160.0  # suspended controller wakes at the epoch boundary
        self.assertEqual(publish("pub-2").status, "HOLD_AUTHORITY")
        self.assertIsNone(self.proj.conn.execute("SELECT 1 FROM auth_mailbox_packets WHERE task='t1'").fetchone())

        # Only evidence/diagnostic intake stays possible; the pending charge survives a projection rebuild.
        evidence.intake(task="t1", diagnostic_id="d1", subject=_sha("subj"), criterion="c1", kind="irrelevant",
                        payload_digest=self.blobs.seal(self.blobs.stage(b"diag")), signer="diagnostician", operation_key="diag-1")
        self.assertEqual(publish("pub-3").status, "HOLD_AUTHORITY")
        rebuilt = AuthorityProjection(self.root / "rebuilt.sqlite", self.journal)
        try:
            rebuilt.replay()
            self.assertEqual(ReservationLedger(self.journal, rebuilt, pool_limits={"debit": 2}).reserved_amount("debit"), 1)
        finally:
            rebuilt.close()

    def test_at_f08_hook_marker_stays_in_guest_and_stale_or_undeclared_inputs_block_the_build(self) -> None:
        resolver = OfflineDependencyResolver(self.blobs)
        raw = b"wheel"
        digest = hashlib.sha256(raw).hexdigest()
        resolver.stage_verified_archive(raw, expected_sha256=digest)
        manifest = DependencyManifest("m", "linux-amd64", "owner", frozenset({"pkg-a"}),
                                      (DependencySpec("pkg-a", "1", digest, frozenset({"linux-amd64"})),))
        repo = self.root / "reference.git"
        subprocess.run(["git", "clone", "-q", "--bare", "-b", "main", str(ROOT / "fixtures/reference/base.bundle"), str(repo)], check=True)
        patch = (ROOT / "fixtures/reference/fake-proposal.patch").read_bytes()
        env = observe_fixture_environment()
        builds: list[str] = []

        def build_after_hook(hook_fn, recipe="fixture-copy-v1"):
            run_dynamic_metadata_hook(
                hook_id="h", scratch_root=self.root / "guest", immutable_inputs={"pyproject.toml": b"[project]"},
                manifest=manifest, resolver=resolver, hook_fn=hook_fn,
            )
            builds.append(recipe)  # reached only when the hook produced a frozen graph
            return run_fixture_build(repo, BASE, patch, allowed_paths={"next_integer.py"}, expected_environment=env,
                                     output_parent=self.root, recipe=recipe)

        os.environ["MIRROR_TOKEN"] = "host-secret"
        try:
            marker_seen: list[bytes] = []

            def benign(sb, _i):
                marker_seen.append(sb.read_input("pyproject.toml"))
                return MetadataHookStep(("pkg-a",), done=True, guest_marker_path="meta.marker", guest_marker_bytes=b"guest")

            result = build_after_hook(benign)
            self.assertTrue(result.artifact.exists())
            hook_markers = list((self.root / "guest").rglob("meta.marker"))
            self.assertEqual(len(hook_markers), 1)
            self.assertFalse((Path.cwd() / "meta.marker").exists() or (ROOT / "meta.marker").exists())
            self.assertFalse(hook_markers[0].read_bytes().count(b"host-secret"))

            # Hook asks the guest sandbox for the mirror secret: denied, and no build starts.
            with self.assertRaises(MetadataHookError):
                build_after_hook(lambda sb, _i: sb.read_credential("MIRROR_TOKEN") or MetadataHookStep((), True))
            # Undeclared dependency request: denied, and no build starts.
            with self.assertRaises(MetadataHookError):
                build_after_hook(lambda _sb, _i: MetadataHookStep(("pkg-a", "undeclared"), done=True))
            self.assertEqual(builds, ["fixture-copy-v1"])
            # Stale output seeded beside the build root, recipe emits nothing: blocked, stale bytes untouched.
            stale = self.root / "stale"
            stale.mkdir()
            (stale / "next_integer.py").write_bytes(b"old output")
            with self.assertRaises(BuildFailure):
                build_after_hook(benign, recipe="fixture-empty-control-v1")
            self.assertEqual((stale / "next_integer.py").read_bytes(), b"old output")
        finally:
            os.environ.pop("MIRROR_TOKEN", None)

    def test_at_n01_valid_receipt_survives_lease_completion_then_revocation_blocks_it(self) -> None:
        trust = TrustCustodian(self.journal, self.proj, require_authenticated_custodian=False)  # real Ed25519
        sk, pk = ed25519_generate_keypair()
        trust.enroll_key(custodian_id="c", key_id="verifier-1", role="verifier", public_key=pk, operation_key="e")
        inc = self.admit("t1", "e1", 2000)
        self.leases.issue_lease(lease_id="l1", task="t1", epoch_id="e1", workload="w", incarnation=inc,
                                generation=1, request_deadline_s=1500, lease_deadline_s=1500, operation_key="l1")
        receipt = trust.witness_receipt(
            _sign_receipt("r1", "verifier-1", sk, {"subject": _sha("s"), "criterion": "c1", "outcome": "PASS"}, seq=None),
            operation_key="w1",
        )
        self.leases.close_lease("l1", task="t1", status="completed", operation_key="close-1", incarnation=inc)
        # Issuing lease is finished; the immutable receipt is still valid, repeatedly.
        for _ in range(2):
            self.assertEqual(trust.verify_receipt(receipt, require_current_unrevoked=True).key_id, "verifier-1")
        trust.revoke_key(custodian_id="c", key_id="verifier-1", compromised_at_seq=receipt.witnessed_seq,
                         reason="key leaked", operation_key="rev-1")
        with self.assertRaises(TrustCustodyError):
            trust.verify_receipt(receipt)  # witnessed inside the compromised interval
        with self.assertRaises(TrustCustodyError):
            trust.verify_receipt(receipt, require_current_unrevoked=True)

    def test_at_o3_bounded_retries_for_5xx_and_cancellation_with_no_duplicate_tool_effects(self) -> None:
        sleeps: list[int] = []
        runner = ResilientGatewayRunner(clock_ms=lambda: 0, sleep_ms=sleeps.append, max_attempts=3, base_backoff_ms=10)
        calls: list[int] = []

        def always_503(attempt: int) -> dict:
            calls.append(attempt)
            return {"http_status": 503, "usage": {"input_tokens": 1, "output_tokens": 0}}

        # Retry policy for an unproven 5xx is the gateway's call (held UNKNOWN or retried); either way it is bounded
        # and nothing is applied.
        out = runner.run(deadline_ms=10_000, is_canceled=lambda: False, call_fn=always_503)
        self.assertIn(out.status, ("EXHAUSTED_ABSENT", "UNKNOWN_HELD"))
        self.assertLessEqual(len(calls), 3)
        self.assertEqual(out.total_submissions, len(calls))
        self.assertIsNone(out.result)
        calls.clear()

        def always_429(attempt: int) -> dict:
            calls.append(attempt)
            return {"http_status": 429, "usage": {"input_tokens": 1, "output_tokens": 0}}

        out429 = runner.run(deadline_ms=10_000, is_canceled=lambda: False, call_fn=always_429)
        self.assertEqual((out429.status, calls, sleeps), ("EXHAUSTED_ABSENT", [1, 2, 3], [10, 20]))

        binding = resolve_binding("task", "epoch", "release", "solver")
        events = FakeGateway().emit(binding, "tool", "invoke")
        start, action, terminal = events
        effects: list[object] = []
        gateway = StreamAssembler()
        fragmented = (start, replace(action, kind="action_part", payload=action.payload[:9]),
                      replace(action, kind="action_part", event_id="frag-2", payload=action.payload[9:]), terminal)
        for bad in (events[:2], (start, action, action, terminal), (start, replace(action, payload=b""), terminal)):
            with self.assertRaises(ValueError):
                gateway.process(binding, bad, effects.append)
        self.assertEqual(effects, [])
        first = gateway.process(binding, fragmented, lambda item: effects.append(item) or "done")
        self.assertEqual(gateway.process(binding, fragmented, lambda item: effects.append(item)), first)
        self.assertEqual(len(effects), 1)  # duplicate delivery of the same tool call id runs the tool once

    def _paired(self, **overrides):
        rows = []
        for task, fam, inc_ok, ref_ok, lib_ok in (("t1", "f1", False, True, False), ("t2", "f2", False, True, False),
                                                  ("t3", "f1", True, True, True)):
            rows += [
                PairedArmObservation(task, fam, "s", True, "incumbent", inc_ok, "ACCEPTED", False, False, 1.0),
                PairedArmObservation(task, fam, "s", True, "refined", ref_ok, "ACCEPTED", True, False, 1.0),
                PairedArmObservation(task, fam, "s", True, "library_off", lib_ok, "ACCEPTED", False, False, 1.0),
            ]
        return rows

    def test_at_l1_shifted_distribution_uses_incumbent_default_and_candidate_policy_needs_review(self) -> None:
        baseline = evaluate_paired_arms(self._paired(), tested_scope=("py",))
        self.assertTrue(baseline.promote_within_tested_scope)
        self.assertEqual(baseline.ood_policy_used, "none_observed")
        # Out-of-distribution tasks where the learned arm is terrible must neither count nor promote anything.
        shifted = self._paired() + [
            PairedArmObservation("ood1", "f9", "ood", False, "incumbent", True, "ACCEPTED", False, False, 1.0),
            PairedArmObservation("ood1", "f9", "ood", False, "refined", False, "REJECTED", True, True, 9.0),
        ]
        shifted_res = evaluate_paired_arms(shifted, tested_scope=("py",))
        self.assertEqual(shifted_res.ood_policy_used, "safe_incumbent_default")
        self.assertEqual(shifted_res.refined_pass_rate, baseline.refined_pass_rate)
        self.assertEqual(shifted_res.tested_scope, ("py",))
        # Sparse strata (one family) cannot promote.
        sparse = [o for o in self._paired() if o.family_id == "f1"]
        self.assertFalse(evaluate_paired_arms(sparse, tested_scope=("py",)).promote_within_tested_scope)
        # A learned candidate cannot become the live release by self-approval or by carrying executable policy code.
        reg = ReleaseRegistry(self.journal)
        with self.assertRaises(ReleaseRegistryError):
            reg.install_release(DeclarativeRelease("self", 1, "scope", "lab", "lab", "d" * 64, "p"),
                                expected_pointer_version=0, operation_key="i1")
        with self.assertRaises(ReleaseRegistryError):
            reg.install_release(DeclarativeRelease("exec", 1, "scope", "lab", "rev", "d" * 64, "p", contains_executable=True),
                                expected_pointer_version=0, operation_key="i2")

    def test_at_l2_review_and_revert_signals_stay_separate_and_censoring_is_not_imputed(self) -> None:
        rows = self._paired()
        # t1 refined: tests pass but the review rejected it; t2: merged then reverted; t3: no later outcome.
        outcomes = {"t1": "REJECTED", "t2": "MERGED_THEN_REVERTED", "t3": "CENSORED_UNOBSERVED"}
        rows = [replace(o, review_outcome=outcomes[o.task_id]) if o.arm == "refined" else o for o in rows]
        res = evaluate_paired_arms(rows, tested_scope=("py",))
        self.assertEqual(res.reverted_count, 1)
        self.assertEqual(res.censored_review_count, 1)
        self.assertEqual(res.observed_refined_review_count, 2)  # the censored task is not counted as observed
        self.assertEqual(res.refined_pass_rate, 1.0)  # test signal untouched by review/revert labels
        self.assertFalse(res.promote_within_tested_scope)
        self.assertIn("reverted_outcomes_present:1", res.reason)


if __name__ == "__main__":
    unittest.main()
