"""Second audit pass regressions: T076-T083, T087, T091, T099, T100, T106 (see docs/backlog-status.md)."""
from __future__ import annotations

import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path

from prereq_evidence import prereqs

from forgeproof.authority.crypto import ed25519_generate_keypair, ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.trust import TrustCustodian, WitnessedReceipt
from forgeproof.build.dependencies import DependencyManifest, DependencySpec, OfflineDependencyResolver
from forgeproof.build.metadata_hooks import MetadataHookError, MetadataHookStep, run_dynamic_metadata_hook
from forgeproof.build.subjects import (
    SubjectIdentityError,
    build_native_executable_subject,
    build_oci_platform_image_subject,
    build_service_bundle_subject,
)
from forgeproof.core.canonical import canonical_json
from forgeproof.evaluation.confirmation import ConfirmationDesign, ConfirmationLedger, NonCumulativeLookError
from forgeproof.gateway.profiles import ProfileBroker, RouteProfile
from forgeproof.gateway.roles import MultiRoleGateway, RoleBoundaryError
from forgeproof.lab.skills import DeclarativeSkill, SkillValidationError, skill_activates, validate_skill_schema
from forgeproof.ops.release_matrix import (
    OperationalAlarm,
    PrerequisiteEvidence,
    ReleaseCompatibilityMatrix,
    SupportedCombination,
)
from forgeproof.registry.releases import DeclarativeRelease, ReleaseRegistry
from forgeproof.search.ancestry import CandidateNode, SearchAncestryStore
from forgeproof.search.bundles import (
    BundleArchive,
    JointVerificationEvidence,
    ModuleCandidate,
    compute_integrated_tree_digest,
)
from forgeproof.search.extreme import ChallengeWave, evaluate_extreme_mode
from forgeproof.search.matrix import run_diagnostic_matrix
from forgeproof.search.repair import reproduce_and_repair
from forgeproof.storage.blobs import BlobStore


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.blobs = BlobStore(self.root / "blobs")
        self.journal = AuthorityJournal(
            self.root / "j" / "a.log", self.root / "w" / "w.json", self.blobs, domain_id="fix2", clock=lambda: 1000.0
        )
        self.proj = AuthorityProjection(self.root / "p.sqlite", self.journal)
        self.journal.mint_incarnation("inc-1", reason="boot")
        self.journal.append(
            "CONTRACT_ADMITTED", "task-1", "admit:task-1",
            {"repository": "r", "principal": "o", "release": "rel", "epoch_id": "ep-1", "deadline": 5000, "scope": ["a.py"], "criteria": ["c1"]},
            incarnation=1,
        )
        self.proj.replay()

    def tearDown(self) -> None:
        self.proj.close()
        self._tmp.cleanup()


class SearchGaps(Base):
    def test_t081_extreme_is_pending_before_expiry_and_shortfall_on_expiry(self) -> None:
        kw = dict(initial_incumbent_id="c1", applicable_axes=("latency", "memory"), waves=[], residual_risk_reviewer_approved=True)
        pending = evaluate_extreme_mode(**kw)
        self.assertEqual(pending.status, "EXTREME_PENDING")
        self.assertTrue(pending.reason.startswith("unmet_extreme_criteria"))
        expired = evaluate_extreme_mode(**kw, expired=True)
        self.assertEqual(expired.status, "QUALITY_SHORTFALL")
        self.assertTrue(expired.reason.startswith("expired_with_unmet_criteria"))

    def test_t083_bare_joint_check_is_not_independent_verification(self) -> None:
        arch = BundleArchive()
        arch.register_candidate(ModuleCandidate("A", "a1", 1, "v", b"pa"))
        out = arch.resolve_and_verify_bundle(merge_base_oid="0" * 40, glue_bytes=b"g", budget=2, verify_joint_fn=lambda *_: True)
        self.assertEqual(out.status, "NOT_INDEPENDENTLY_VERIFIED")
        self.assertFalse(out.bundle.verified)

    def test_t083_verifier_must_not_be_a_candidate_author(self) -> None:
        trust = TrustCustodian(self.journal, self.proj, require_authenticated_custodian=False)
        priv, pub = ed25519_generate_keypair()
        trust.enroll_key(custodian_id="c", key_id="ver-1", role="verifier", public_key=pub, operation_key="enr")

        def evidence(combo, glue):
            tree = compute_integrated_tree_digest(merge_base_oid="a" * 40, glue_bytes=glue, combo=combo)
            body = {"outcome": "PASS", "subject": _sha(b"p"), "tree_digest": tree, "build_digest": _sha(b"b"),
                    "modules": {m: c.candidate_id for m, c in combo.items()}}
            sig = ed25519_sign(priv, b"forgeproof.receipt.v1\x00" + canonical_json(body))
            return JointVerificationEvidence(tree, _sha(b"p"), _sha(b"b"), WitnessedReceipt("r1", "ver-1", body, sig))

        def run(authors):
            arch = BundleArchive()
            arch.register_candidate(ModuleCandidate("A", "a1", 1, "v", b"pa"))
            return arch.resolve_and_verify_bundle(
                merge_base_oid="a" * 40, glue_bytes=b"g", budget=2, verify_joint_fn=evidence, trust=trust, author_ids=authors
            )

        self.assertEqual(run(frozenset({"ver-1"})).status, "NO_COMPATIBLE_BUNDLE")
        ok = run(frozenset({"solver-9"}))
        self.assertEqual(ok.status, "VERIFIED_BUNDLE")
        self.assertTrue(ok.bundle.verified)

    def test_t076_selector_offers_must_be_eligible(self) -> None:
        broker = ProfileBroker(allowlisted_profiles={"p"}, clock=lambda: 1.0)
        broker.register_profile(
            RouteProfile("p", "v1", "https://api", "r1", "broker_api_key", "haiku", "claude-haiku-4-5", None, 1000, frozenset({"text"}),
                         True, True, "u", 3, frozenset({"A"}), frozenset({"selector"}), "a" * 64),
            broker_credential_ref="vault:x",
        )
        gw = MultiRoleGateway(broker)
        called: list[int] = []
        with self.assertRaises(RoleBoundaryError):
            gw.invoke_selector(profile_id="p", compartments=frozenset({"A"}), offered_candidate_ids=("c1", "c-ineligible"),
                               eligible_candidate_ids=frozenset({"c1"}), handler=lambda o: called.append(1) or o[0])
        self.assertEqual((called, gw.ledger), ([], []))  # refused before any provider call or charge

    def test_t077_unapproved_diagnostic_tests_never_run(self) -> None:
        ran: list[str] = []
        with self.assertRaises(ValueError):
            run_diagnostic_matrix(candidates=("c1",), test_ids=("ok", "rogue"), approved_test_ids=frozenset({"ok"}), budget_cap=9,
                                  run_cell_fn=lambda s, t: ran.append(t) or ("PASS", ""))
        self.assertEqual(ran, [])

    def test_t078_reproducer_must_be_independent_of_candidate_authors(self) -> None:
        anc = SearchAncestryStore(self.root / "anc.sqlite")
        try:
            ev = EvidenceLedger(self.journal, self.proj)
            subj = self.blobs.seal(self.blobs.stage(b"subj"))
            anc.record_candidate(CandidateNode("c1", "task-1", "p1", subj, "A", (), (), True, True, {}))
            calls: list[int] = []
            with self.assertRaises(PermissionError):
                reproduce_and_repair(
                    task="task-1", candidate_id="c1", diagnostic_id="d1", criterion="c1", counterexample_bytes=b"x", ancestry=anc,
                    evidence=ev, blob_store=self.blobs, reproduce_fn=lambda *_: calls.append(1) or True,
                    repair_fn=lambda *_: (b"p", b"s"), verify_full_final_plan_fn=lambda _s: True,
                    candidate_author_ids=frozenset({"verifier-1"}), signer="verifier-1",
                )
            self.assertEqual(calls, [])
            self.assertEqual(anc.get_incumbent("task-1").candidate_id, "c1")  # nothing held
        finally:
            anc.close()

    def test_t080_looks_must_be_cumulative_prefixes(self) -> None:
        ledger = ConfirmationLedger(self.journal)
        ledger.register_design(ConfirmationDesign("d", "c", "i", "m", 0.0, 0.05, 3, "wl"), operation_key="reg")
        first = [0.01, -0.01, 0.02, 0.0, 0.01, -0.02]
        ledger.consume_look(design_id="d", paired_differences=first, operation_key="l1")
        with self.assertRaises(NonCumulativeLookError):  # cherry-picked fresh sample, not the cumulative one
            ledger.consume_look(design_id="d", paired_differences=[0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 1.1], operation_key="l2")
        with self.assertRaises(NonCumulativeLookError):  # shrunk sample
            ledger.consume_look(design_id="d", paired_differences=first[:4], operation_key="l2")
        self.assertEqual(ledger.consumed_looks("d"), 1)  # refused looks are not charged
        ok = ledger.consume_look(design_id="d", paired_differences=first + [0.0, 0.01], operation_key="l2")
        self.assertEqual(ok.look_index, 2)
        # Replay of the extended look still works after restart.
        again = ConfirmationLedger(self.journal).consume_look(design_id="d", paired_differences=first + [0.0, 0.01], operation_key="l2")
        self.assertEqual(again.look_index, 2)


class SkillAndRegistry(Base):
    def _skill(self, pattern: str) -> DeclarativeSkill:
        return DeclarativeSkill("s", "1", "sv1", "d", pattern, ("negative",), "body")

    def test_t087_redos_prone_triggers_rejected_and_input_bounded(self) -> None:
        for bad in ("(a+)+$", "(a|aa)+b", "(\\w+\\s?)*$", "(a)\\1", "x" * 300):
            with self.assertRaises(SkillValidationError, msg=bad):
                validate_skill_schema(self._skill(bad))
        good = self._skill("^fix (the )?bug\\b")
        self.assertTrue(skill_activates(good, "fix the bug now"))
        self.assertFalse(skill_activates(good, "x" * 20_000 + "fix the bug"))  # only the bounded prefix is matched

    def test_t091_canary_routes_by_task_hash_and_full_canary_reaches_next_task(self) -> None:
        reg = ReleaseRegistry(self.journal)
        reg.install_release(DeclarativeRelease("rel-1", 1, "s", "lab", "rev", "d1", "p"), expected_pointer_version=0, operation_key="i1")
        reg.install_release(DeclarativeRelease("rel-2", 2, "s", "lab", "rev", "d2", "p", canary_percentage=20),
                            expected_pointer_version=1, operation_key="i2")
        seen = {reg.pin_task(f"task-{i}", "s") for i in range(60)}
        self.assertEqual(seen, {"rel-1", "rel-2"})  # some tasks canary, others stay on the stable release
        share = sum(reg.pin_task(f"task-{i}", "s") == "rel-2" for i in range(60)) / 60
        self.assertTrue(0.05 < share < 0.4, share)
        # Deterministic: the same task id (even on a fresh registry instance) gets the same release.
        self.assertEqual(ReleaseRegistry(self.journal).task_release("task-3"), reg.task_release("task-3"))
        reg.install_release(DeclarativeRelease("rel-3", 3, "s", "lab", "rev", "d3", "p", canary_percentage=100),
                            expected_pointer_version=2, operation_key="i3")
        self.assertEqual(reg.pin_task("next-eligible", "s"), "rel-3")


class ReleaseMatrix(unittest.TestCase):
    def _matrix(self, evidence) -> ReleaseCompatibilityMatrix:
        combo = SupportedCombination("solver", "p", "h", "t", frozenset({"standard"}), ("AT-R01",), "rel-prev", True, True)
        return ReleaseCompatibilityMatrix(
            release_id="rel-x", combinations=(combo,), alarms=(OperationalAlarm("m", 10.0, "ms", "page"),), prerequisite_evidence=evidence
        )

    def _report(self, matrix):
        return matrix.evaluate_readiness(observed_at_results={"AT-R01": "PASS"}, observed_metrics={"m": 1.0})

    def test_t106_ready_requires_t093_t096_t097_t104_t105_evidence(self) -> None:
        self.assertEqual(self._report(self._matrix(prereqs("rel-x"))).status, "READY")
        none = self._report(self._matrix(()))
        self.assertEqual(none.status, "HOLD")
        for task in ("T093", "T096", "T097", "T104", "T105"):
            self.assertIn(f"missing_prerequisite_evidence:{task}", none.missing_evidence)
        full = prereqs("rel-x")
        for mutate in (
            lambda e: PrerequisiteEvidence(e.task_id, "wrong_kind", e.release_id, e.digest),
            lambda e: PrerequisiteEvidence(e.task_id, e.kind, "other-release", e.digest),
            lambda e: PrerequisiteEvidence(e.task_id, e.kind, e.release_id, "not-a-digest"),
            lambda e: PrerequisiteEvidence(e.task_id, e.kind, e.release_id, e.digest, outcome="FAIL"),
        ):
            bad = tuple(mutate(e) if e.task_id == "T096" else e for e in full)
            rep = self._report(self._matrix(bad))
            self.assertEqual(rep.status, "HOLD")
            self.assertTrue(any("T096" in m for m in rep.missing_evidence))
        # Evidence for one task cannot stand in for another.
        swapped = tuple(PrerequisiteEvidence("T093", e.kind, e.release_id, e.digest) for e in full if e.task_id == "T096")
        self.assertEqual(self._report(self._matrix(swapped)).status, "HOLD")


class MetadataHookGuest(Base):
    def _resolver(self):
        dep = b"wheel"
        resolver = OfflineDependencyResolver(self.blobs)
        resolver.stage_verified_archive(dep, expected_sha256=_sha(dep))
        manifest = DependencyManifest("m", "linux", "owner", frozenset({"pkg"}), (DependencySpec("pkg", "1", _sha(dep), frozenset({"linux"})),))
        return resolver, manifest

    def test_t099_hook_runs_in_separate_scrubbed_process_with_guest_local_cwd(self) -> None:
        resolver, manifest = self._resolver()
        os.environ["MIRROR_TOKEN"] = "host-secret"
        try:
            def hook(_sb, _i):
                report = f"{os.getpid()}|{os.environ.get('MIRROR_TOKEN')}|{len(os.environ)}|{os.getcwd()}"
                return MetadataHookStep(("pkg",), done=True, guest_marker_path="probe.txt", guest_marker_bytes=report.encode())

            scratch = self.root / "guest"
            res = run_dynamic_metadata_hook(hook_id="h", scratch_root=scratch, immutable_inputs={}, manifest=manifest, resolver=resolver, hook_fn=hook)
            pid, token, env_len, cwd = res.guest_scratch_markers[0].read_text().split("|")
            self.assertNotEqual(int(pid), os.getpid())
            self.assertEqual((token, env_len), ("None", "1"))  # only HOME remains; no inherited secret
            self.assertEqual(Path(cwd).resolve(), scratch.resolve())
            self.assertEqual([p.name for p in scratch.rglob("*") if p.is_file()], ["probe.txt"])
        finally:
            del os.environ["MIRROR_TOKEN"]

    def test_t099_timeout_kills_the_guest_process(self) -> None:
        resolver, manifest = self._resolver()
        pidfile = self.root / "hook.pid"

        def hang(_sb, _i):
            Path(pidfile).write_text(str(os.getpid()))
            time.sleep(30)
            return MetadataHookStep((), True)

        t0 = time.monotonic()
        with self.assertRaises(MetadataHookError):
            run_dynamic_metadata_hook(hook_id="h", scratch_root=self.root / "g2", immutable_inputs={}, manifest=manifest,
                                      resolver=resolver, hook_fn=hang, timeout_s=0.5)
        self.assertLess(time.monotonic() - t0, 3.0)
        pid = int(pidfile.read_text())
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)  # reaped and gone, not left running

    def test_t099_hook_exception_and_wrong_return_type_fail_closed(self) -> None:
        resolver, manifest = self._resolver()
        for fn in (lambda _s, _i: 1 / 0, lambda _s, _i: "not a step"):
            with self.assertRaises(MetadataHookError):
                run_dynamic_metadata_hook(hook_id="h", scratch_root=self.root / "g3", immutable_inputs={}, manifest=manifest,
                                          resolver=resolver, hook_fn=fn)


class SubjectBytes(unittest.TestCase):
    def test_t100_supplied_bytes_must_hash_to_declared_digests(self) -> None:
        manifest, layers = b'{"layers":2}', [b"layer-1", b"layer-2"]
        kw = dict(name="img", platform="linux/amd64", platform_manifest_digest=_sha(manifest),
                  layer_digests=[_sha(b) for b in layers], runtime_closure_digest=_sha(b"rt"))
        declared_only = build_oci_platform_image_subject(**kw)
        verified = build_oci_platform_image_subject(**kw, manifest_bytes=manifest, layer_blobs=layers)
        self.assertEqual(declared_only.identity_digest, verified.identity_digest)
        with self.assertRaises(SubjectIdentityError):
            build_oci_platform_image_subject(**kw, manifest_bytes=b"tampered")
        with self.assertRaises(SubjectIdentityError):
            build_oci_platform_image_subject(**kw, layer_blobs=[layers[0], b"swapped"])
        with self.assertRaises(SubjectIdentityError):
            build_oci_platform_image_subject(**kw, layer_blobs=[layers[0]])
        with self.assertRaises(SubjectIdentityError):
            build_native_executable_subject(name="n", platform="p", binary_digest=_sha(b"bin"), toolchain_digest=_sha(b"tc"), binary_bytes=b"evil")
        build_native_executable_subject(name="n", platform="p", binary_digest=_sha(b"bin"), toolchain_digest=_sha(b"tc"), binary_bytes=b"bin")
        mig = [b"m1", b"m2"]
        skw = dict(name="svc", platform="linux", service_artifact_digest=_sha(b"svc"), migration_digests=[_sha(m) for m in mig],
                   config_schema_digest=_sha(b"cfg"))
        build_service_bundle_subject(**skw, service_artifact_bytes=b"svc", migration_blobs=mig)
        with self.assertRaises(SubjectIdentityError):
            build_service_bundle_subject(**skw, migration_blobs=list(reversed(mig)))  # order is part of identity


if __name__ == "__main__":
    unittest.main()
