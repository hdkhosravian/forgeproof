"""End-to-end tests for real RFC 8032 Ed25519, signed gate ledger, real HTTP adapters, T062 pilot, T097 PTY, and CLI."""
from __future__ import annotations

import hashlib
import http.server
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from forgeproof.authority.crypto import (
    ed25519_backend_name,
    ed25519_generate_keypair,
    ed25519_public_key_from_private,
    ed25519_sign,
    ed25519_verify,
)
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.signoffs import (
    GateSignoffError,
    GateSignoffLedger,
    canonical_gate_body,
    compute_t106_matrix_digest,
    digest_artifacts,
    sign_gate_body,
)
from forgeproof.authority.trust import TrustCustodian, WitnessedReceipt
from forgeproof.core.canonical import canonical_json
from forgeproof.gateway.http_adapters import (
    AnthropicMessagesAdapter,
    OpenAICompatibleAdapter,
    ProviderHttpError,
)
from forgeproof.gateway.profiles import RouteAuthorizationError, RouteProfile
from forgeproof.ops.packaging import PackageManifest
from forgeproof.ops.release_matrix import (
    OperationalAlarm,
    ReleaseCompatibilityMatrix,
    SupportedCombination,
)
from prereq_evidence import prereqs
from forgeproof.ops.runners import (
    run_assisted_pilot_e2e,
    run_managed_dual_route_integration,
    run_os_packaging_harness,
)
from forgeproof.storage.blobs import BlobStore
from forgeproof.verify.assurance import A3GateDecision, FormalEvidenceArtifact, evaluate_a4_gate


def _install_fixture_deployment(root: Path) -> dict:
    """Install the plugin into a temp OpenCode config with a fixture binary; returns inspect_deployment kwargs."""
    from forgeproof.ops.install import install_trusted_user_deployment, sha256_file  # noqa: PLC0415

    binary = root / "opencode-fixture"
    binary.write_bytes(b"fixture-opencode-binary")
    kw = dict(
        config_path=root / "opencode.json",
        binary_path=binary,
        expected_binary_sha256=sha256_file(binary),
        plugin_entrypoint="forgeproof/tui",
        socket_dir=root / "sock",
    )
    install_trusted_user_deployment(pin=None, backup_path=root / "opencode.bak", **kw)
    return kw


class _LoopbackProviderHandler(http.server.BaseHTTPRequestHandler):
    """Real loopback HTTP server simulating Anthropic Messages & OpenAI-compatible endpoints."""

    observed_headers: list[dict[str, str]] = []
    drift_model: str | None = None
    force_status: int | None = None

    def log_message(self, _format: str, *_args) -> None:  # silence stderr in tests
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        self.__class__.observed_headers.append(
            {
                "path": self.path,
                "x-api-key": self.headers.get("x-api-key", ""),
                "authorization": self.headers.get("Authorization", ""),
                "anthropic-version": self.headers.get("anthropic-version", ""),
            }
        )
        if self.__class__.force_status is not None:
            self.send_response(self.__class__.force_status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b'{"error":"injected"}')
            return

        if self.path == "/v1/messages":
            model = self.__class__.drift_model or "claude-haiku-4-5-20251001"
            resp = {
                "id": "msg_01realhttp",
                "type": "message",
                "role": "assistant",
                "model": model,
                "stop_reason": "tool_use" if body.get("tools") else "end_turn",
                "content": (
                    [{"type": "tool_use", "id": "toolu_01", "name": "echo", "input": {"ok": True}}]
                    if body.get("tools")
                    else [{"type": "text", "text": "haiku ok"}]
                ),
                "usage": {"input_tokens": 20, "output_tokens": 12},
            }
        elif self.path == "/v1/chat/completions":
            model = self.__class__.drift_model or "alt-native-model-2026"
            resp = {
                "id": "chatcmpl_01realhttp",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls" if body.get("tools") else "stop",
                        "message": {
                            "role": "assistant",
                            "content": "alt ok",
                            "tool_calls": (
                                [
                                    {
                                        "id": "call_01",
                                        "type": "function",
                                        "function": {"name": "echo", "arguments": '{"ok":true}'},
                                    }
                                ]
                                if body.get("tools")
                                else []
                            ),
                        },
                    }
                ],
                "usage": {"prompt_tokens": 18, "completion_tokens": 9, "total_tokens": 27},
            }
        else:
            self.send_response(404)
            self.send_header("Connection", "close")
            self.end_headers()
            return

        encoded = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)


class GatesHttpPtyAndEd25519Tests(unittest.TestCase):
    def test_real_rfc8032_ed25519_vectors_and_tamper_rejection(self) -> None:
        self.assertIn(ed25519_backend_name(), ("cryptography", "openssl-libcrypto"))
        # RFC 8032 Section 7.1 Test Vector 1 (empty message)
        sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk1_exp = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig1_exp = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(ed25519_public_key_from_private(sk1), pk1_exp)
        self.assertEqual(ed25519_sign(sk1, b""), sig1_exp)
        ed25519_verify(pk1_exp, sig1_exp, b"")

        # RFC 8032 Section 7.1 Test Vector 2 (message = 0x72)
        sk2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        pk2_exp = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig2_exp = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        self.assertEqual(ed25519_public_key_from_private(sk2), pk2_exp)
        self.assertEqual(ed25519_sign(sk2, b"\x72"), sig2_exp)
        ed25519_verify(pk2_exp, sig2_exp, b"\x72")

        # Tampered signature or message MUST fail.
        bad_sig = bytes([sig2_exp[0] ^ 0x01]) + sig2_exp[1:]
        with self.assertRaises(ValueError):
            ed25519_verify(pk2_exp, bad_sig, b"\x72")
        with self.assertRaises(ValueError):
            ed25519_verify(pk2_exp, sig2_exp, b"\x73")
        with self.assertRaises(ValueError):
            ed25519_verify(pk1_exp, sig2_exp, b"\x72")

    def test_ed25519_signed_gate_ledger_for_t040_t102_t106_t107(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            blobs = BlobStore(root / "blobs")
            journal = AuthorityJournal(root / "j.jsonl", root / "w.json", blobs)
            proj = AuthorityProjection(root / "p.sqlite3", journal)
            trust = TrustCustodian(journal, proj, require_authenticated_custodian=False)  # REAL Ed25519!
            ledger = GateSignoffLedger(journal, trust)

            rev_sk, rev_pk = ed25519_generate_keypair()
            own_sk, own_pk = ed25519_generate_keypair()
            ver_sk, ver_pk = ed25519_generate_keypair()
            chl_sk, chl_pk = ed25519_generate_keypair()

            trust.enroll_key(custodian_id="root", key_id="reviewer-1", role="custodian", public_key=rev_pk, operation_key="ek1")
            trust.enroll_key(custodian_id="root", key_id="owner-1", role="owner", public_key=own_pk, operation_key="ek2")
            trust.enroll_key(custodian_id="root", key_id="inc-verifier-1", role="verifier", public_key=ver_pk, operation_key="ek3")
            trust.enroll_key(custodian_id="root", key_id="challenger-1", role="verifier", public_key=chl_pk, operation_key="ek4")

            # T040 ADR 0014 real artifact digest sign-off + self-approval rejection + drift rejection.
            adr_bytes = Path("docs/adr/0014-journal-witness-custody.md").read_bytes()
            arch_bytes = Path("docs/authority-journal.md").read_bytes()
            t040_digest = digest_artifacts({"adr0014": adr_bytes, "arch": arch_bytes})

            # Self-signing by author MUST fail.
            self_body = canonical_gate_body(
                gate_id="T040_ADR_REVIEW",
                subject_id="ADR-0014",
                artifact_digest=t040_digest,
                author_or_challenger_id="reviewer-1",
                decision="APPROVED",
                metadata={},
            )
            with self.assertRaises(GateSignoffError):
                ledger.record_signoff(
                    gate_id="T040_ADR_REVIEW",
                    subject_id="ADR-0014",
                    artifact_digest=t040_digest,
                    signer_key_id="reviewer-1",
                    expected_role="custodian",
                    author_or_challenger_id="reviewer-1",
                    decision="APPROVED",
                    signature=sign_gate_body(rev_sk, self_body),
                    operation_key="t040-self",
                )

            # Independent reviewer Ed25519 sign-off succeeds.
            ok_body = canonical_gate_body(
                gate_id="T040_ADR_REVIEW",
                subject_id="ADR-0014",
                artifact_digest=t040_digest,
                author_or_challenger_id="arch-author",
                decision="APPROVED",
                metadata={},
            )
            ledger.record_signoff(
                gate_id="T040_ADR_REVIEW",
                subject_id="ADR-0014",
                artifact_digest=t040_digest,
                signer_key_id="reviewer-1",
                expected_role="custodian",
                author_or_challenger_id="arch-author",
                decision="APPROVED",
                signature=sign_gate_body(rev_sk, ok_body),
                operation_key="t040-ok",
            )
            verified = ledger.verify_recorded_approval(
                gate_id="T040_ADR_REVIEW",
                subject_id="ADR-0014",
                expected_artifact_digest=t040_digest,
                expected_role="custodian",
                author_or_challenger_id="arch-author",
            )
            self.assertEqual(verified.signer_key_id, "reviewer-1")

            # Any modification to ADR invalidates prior sign-off.
            with self.assertRaises(GateSignoffError):
                ledger.verify_recorded_approval(
                    gate_id="T040_ADR_REVIEW",
                    subject_id="ADR-0014",
                    expected_artifact_digest=digest_artifacts({"adr0014": adr_bytes + b"\nedit", "arch": arch_bytes}),
                    expected_role="custodian",
                    author_or_challenger_id="arch-author",
                )

            # T102 A4 real Ed25519 approval gate.
            subj = hashlib.sha256(b"a4-subject").hexdigest()
            a3_ok = A3GateDecision("PASSED", "payments", subj, "durable_effect", False, ())
            v_body = {"subject_digest": subj, "outcome": "PASS"}
            e_body = {"subject_digest": subj, "decision": "APPROVED"}
            inc_v = WitnessedReceipt(
                "v1", "inc-verifier-1", v_body, ed25519_sign(ver_sk, b"forgeproof.receipt.v1\x00" + canonical_json(v_body)), 1
            )
            exp_o = WitnessedReceipt(
                "o1", "owner-1", e_body, ed25519_sign(own_sk, b"forgeproof.receipt.v1\x00" + canonical_json(e_body)), 2
            )
            proof_blob = blobs.seal(blobs.stage(b"proof"))
            coq_digest = hashlib.sha256(b"coq").hexdigest()
            proof = FormalEvidenceArtifact("p1", "proof", subj, proof_blob, coq_digest, "PASS")
            chk_body = {
                "subject_digest": subj, "artifact_digest": proof_blob, "verifier_tool_digest": coq_digest,
                "kind": "proof", "outcome": "PASS",
            }
            chk_rcpt = WitnessedReceipt(
                "chk1", "inc-verifier-1", chk_body,
                ed25519_sign(ver_sk, b"forgeproof.receipt.v1\x00" + canonical_json(chk_body)), 3,
            )
            a4_res = evaluate_a4_gate(
                trust_custodian=trust,
                task_class="payments",
                subject_digest=subj,
                challenger_id="challenger-1",
                a3_decision=a3_ok,
                required_formal_kinds=frozenset({"proof"}),
                formal_artifacts=(proof,),
                incumbent_verifier_receipt=inc_v,
                expert_approval_receipt=exp_o,
                incumbent_verifier_key_ids=frozenset({"inc-verifier-1"}),
                blob_store=blobs,
                formal_checker_receipts=(chk_rcpt,),
            )
            self.assertEqual(a4_res.status, "APPROVED")

            # T106 Release matrix holds before Ed25519 owner sign-off, then becomes READY after.
            combo = SupportedCombination(
                "solver", "managed-haiku", "ubuntu-24.04-amd64", "review-mailbox",
                frozenset({"standard"}), ("AT-R01", "AT-F10"), "rel-prev", True, True,
            )
            matrix = ReleaseCompatibilityMatrix(
                release_id="rel-2026.05",
                combinations=(combo,),
                alarms=(OperationalAlarm("p95_ms", 2000.0, "ms", "page"),),
                prerequisite_evidence=prereqs("rel-2026.05"),
            )
            at_obs = {"AT-R01": "PASS", "AT-F10": "PASS"}
            met_obs = {"p95_ms": 800.0}
            held = ledger.verify_t106_release_matrix_signoff(
                matrix=matrix, observed_at_results=at_obs, observed_metrics=met_obs, author_id="rel-bot"
            )
            self.assertEqual(held.status, "HOLD")

            t106_digest = compute_t106_matrix_digest(matrix, at_obs, met_obs)
            t106_body = canonical_gate_body(
                gate_id="T106_RELEASE_MATRIX",
                subject_id="rel-2026.05",
                artifact_digest=t106_digest,
                author_or_challenger_id="rel-bot",
                decision="APPROVED",
                metadata={},
            )
            ledger.record_signoff(
                gate_id="T106_RELEASE_MATRIX",
                subject_id="rel-2026.05",
                artifact_digest=t106_digest,
                signer_key_id="owner-1",
                expected_role="owner",
                author_or_challenger_id="rel-bot",
                decision="APPROVED",
                signature=sign_gate_body(own_sk, t106_body),
                operation_key="t106-sign",
            )
            ready = ledger.verify_t106_release_matrix_signoff(
                matrix=matrix, observed_at_results=at_obs, observed_metrics=met_obs, author_id="rel-bot"
            )
            self.assertEqual(ready.status, "READY")
            # Mutating matrix alarms or combinations after sign-off must revert to HOLD.
            mutated_matrix = ReleaseCompatibilityMatrix(
                release_id="rel-2026.05",
                combinations=(combo,),
                alarms=(OperationalAlarm("p95_ms", 5000.0, "ms", "page"),),
                prerequisite_evidence=prereqs("rel-2026.05"),
            )
            held_after_mutation = ledger.verify_t106_release_matrix_signoff(
                matrix=mutated_matrix, observed_at_results=at_obs, observed_metrics=met_obs, author_id="rel-bot"
            )
            self.assertEqual(held_after_mutation.status, "HOLD")

            # T107 Destination grant fails closed without signed owner approval, then materializes after.
            with self.assertRaises(GateSignoffError):
                ledger.materialize_t107_destination_grant(
                    grant_id="dg-1", repo="org/repo", target_ref="refs/heads/main",
                    authorized_principal="merge-bot", requester_id="merge-bot",
                )
            t107_digest = hashlib.sha256(
                b"forgeproof.t107-grant.v1\x00"
                + canonical_json({
                    "grant_id": "dg-1", "repo": "org/repo", "target_ref": "refs/heads/main",
                    "authorized_principal": "merge-bot",
                })
            ).hexdigest()
            t107_body = canonical_gate_body(
                gate_id="T107_DESTINATION_MERGE_GRANT",
                subject_id="dg-1",
                artifact_digest=t107_digest,
                author_or_challenger_id="merge-bot",
                decision="APPROVED",
                metadata={},
            )
            ledger.record_signoff(
                gate_id="T107_DESTINATION_MERGE_GRANT",
                subject_id="dg-1",
                artifact_digest=t107_digest,
                signer_key_id="owner-1",
                expected_role="owner",
                author_or_challenger_id="merge-bot",
                decision="APPROVED",
                signature=sign_gate_body(own_sk, t107_body),
                operation_key="t107-sign",
            )
            grant = ledger.materialize_t107_destination_grant(
                grant_id="dg-1", repo="org/repo", target_ref="refs/heads/main",
                authorized_principal="merge-bot", requester_id="merge-bot",
            )
            self.assertTrue(grant.enabled)
            proj.close()

    def test_t062_assisted_pilot_e2e_with_real_ed25519_and_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rev_sk, rev_pk = ed25519_generate_keypair()
            bld_sk, _ = ed25519_generate_keypair()
            ver_sk, _ = ed25519_generate_keypair()
            deploy = _install_fixture_deployment(Path(tmp))
            report = run_assisted_pilot_e2e(
                owner_account_authorized=True,
                owner_approved_data_view=True,
                deployment=deploy,
                work_dir=Path(tmp) / "pilot",
                owner_key_id="owner-alice",
                reviewer_key_id="reviewer-bob",
                reviewer_private_key=rev_sk,
                reviewer_public_key=rev_pk,
                builder_private_key=bld_sk,
                verifier_private_key=ver_sk,
            )
            self.assertEqual(report.execution_mode, "assisted_import")
            self.assertEqual(report.usage_disposition, "UNKNOWN")
            self.assertEqual(report.provider_dispatches, 0)
            self.assertTrue(report.reconstructed_after_restart)
            self.assertTrue(report.review_only_denials_verified)

    def test_t068_to_t073_real_http_adapters_dual_route_and_faults(self) -> None:
        _LoopbackProviderHandler.observed_headers = []
        _LoopbackProviderHandler.drift_model = None
        _LoopbackProviderHandler.force_status = None
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackProviderHandler)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            primary = RouteProfile(
                profile_id="managed-haiku",
                adapter_version="anthropic-http-v1",
                endpoint=f"http://127.0.0.1:{port}/v1/messages",
                auth_ref="broker:haiku",
                credential_source="broker_api_key",
                requested_model="claude-haiku-4-5",
                observed_effective_model="claude-haiku-4-5-20251001",
                alias_expires_at_s=5000,
                context_limit_tokens=200000,
                supported_modes=frozenset({"text", "tool"}),
                supports_lookup=False,
                supports_idempotency=False,
                settlement_unit="tokens",
                max_exposure_units=100000,
                allowed_compartments=frozenset({"repo-a"}),
                enabled_roles=frozenset({"solver"}),
                evidence_digest="1" * 64,
            )
            secondary = RouteProfile(
                profile_id="secondary-native",
                adapter_version="openai-http-v1",
                endpoint=f"http://127.0.0.1:{port}/v1/chat/completions",
                auth_ref="broker:alt",
                credential_source="broker_api_key",
                requested_model="alt-native-model",
                observed_effective_model="alt-native-model-2026",
                alias_expires_at_s=5000,
                context_limit_tokens=128000,
                supported_modes=frozenset({"text", "tool"}),
                supports_lookup=False,
                supports_idempotency=False,
                settlement_unit="tokens",
                max_exposure_units=100000,
                allowed_compartments=frozenset({"repo-a"}),
                enabled_roles=frozenset({"solver"}),
                evidence_digest="2" * 64,
            )
            secrets = {"broker:haiku": "sk-test-haiku", "broker:alt": "sk-test-alt"}
            report = run_managed_dual_route_integration(
                primary_profile=primary,
                secondary_profile=secondary,
                broker_secrets=secrets,
            )
            self.assertTrue(report.primary_qualified)
            self.assertTrue(report.secondary_qualified)
            self.assertEqual(report.primary_calls, 2)
            self.assertEqual(report.secondary_calls, 1)
            self.assertTrue(report.distinct_namespaces)
            self.assertTrue(report.secondary_revoked_blocked)
            self.assertTrue(report.primary_survived_secondary_revocation)
            self.assertTrue(any(h["x-api-key"] == "sk-test-haiku" for h in _LoopbackProviderHandler.observed_headers))
            self.assertTrue(any(h["authorization"] == "Bearer sk-test-alt" for h in _LoopbackProviderHandler.observed_headers))

            # Alias drift on live HTTP response is rejected.
            _LoopbackProviderHandler.drift_model = "unexpected-model-99"
            with self.assertRaises(RouteAuthorizationError):
                AnthropicMessagesAdapter(broker_secrets=secrets).invoke(primary, {"prompt": "hi"})
            with self.assertRaises(RouteAuthorizationError):
                OpenAICompatibleAdapter(broker_secrets=secrets).invoke(secondary, {"prompt": "hi"})

            # HTTP 429 settles ABSENT & retryable; HTTP 502 settles UNKNOWN_EFFECT.
            _LoopbackProviderHandler.drift_model = None
            _LoopbackProviderHandler.force_status = 429
            with self.assertRaises(ProviderHttpError) as ctx_429:
                AnthropicMessagesAdapter(broker_secrets=secrets).invoke(primary, {"prompt": "hi"})
            self.assertEqual(ctx_429.exception.disposition, "ABSENT")
            self.assertTrue(ctx_429.exception.retryable)

            _LoopbackProviderHandler.force_status = 502
            with self.assertRaises(ProviderHttpError) as ctx_502:
                AnthropicMessagesAdapter(broker_secrets=secrets).invoke(primary, {"prompt": "hi"})
            self.assertEqual(ctx_502.exception.disposition, "UNKNOWN_EFFECT")
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_t097_os_packaging_service_units_real_pty_and_ops_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for os_target, expected_unit in (
                ("ubuntu-24.04-amd64", "forgeproof-controller.service"),
                ("macos-arm64", "dev.forgeproof.controller.plist"),
            ):
                v1 = b"opencode-v1-bin"
                v2 = b"opencode-v2-bin"
                m1 = PackageManifest(
                    os_target=os_target,
                    release_version="1.0.0",
                    opencode_binary_sha256=hashlib.sha256(v1).hexdigest(),
                    plugin_entrypoint="plugin/forgeproof/v1",
                    config_rel_path=".config/opencode/config.json",
                    socket_rel_dir=".local/state/fp",
                )
                m2 = PackageManifest(
                    os_target=os_target,
                    release_version="1.1.0",
                    opencode_binary_sha256=hashlib.sha256(v2).hexdigest(),
                    plugin_entrypoint="plugin/forgeproof/v2",
                    config_rel_path=".config/opencode/config.json",
                    socket_rel_dir=".local/state/fp",
                )
                res = run_os_packaging_harness(
                    sandbox_home=Path(tmp) / os_target,
                    v1_manifest=m1,
                    v2_manifest=m2,
                    v1_binary_bytes=v1,
                    v2_binary_bytes=v2,
                    preexisting_user_settings={"theme": "nord"},
                )
                self.assertEqual(res.service_unit_filename, expected_unit)
                self.assertTrue(res.lifecycle.settings_preserved)
                self.assertTrue(res.lifecycle.conflicted_plugins_detected)
                self.assertTrue(res.lifecycle.rollback_verified)
                self.assertEqual(res.pty_exit_code, 0)
                self.assertTrue(res.pty_output_ok)

            # Verify operator CLI scripts/forgeproof_ops.py end-to-end (keygen + enroll-key + signoff + verify-packaging).
            kg_root = subprocess.run(
                [sys.executable, "scripts/forgeproof_ops.py", "keygen"],
                capture_output=True, text=True, check=True,
            )
            root_keys = json.loads(kg_root.stdout)
            kg = subprocess.run(
                [sys.executable, "scripts/forgeproof_ops.py", "keygen"],
                capture_output=True, text=True, check=True,
            )
            keys = json.loads(kg.stdout)
            self.assertEqual(len(keys["private_key_hex"]), 64)
            self.assertEqual(len(keys["public_key_hex"]), 64)

            cli_state = str(Path(tmp) / "cli-state")
            # Unenrolled key MUST be denied by signoff (no auto-enrollment).
            unfamiliar = subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "signoff",
                    "--state-dir", cli_state,
                    "--gate-id", "T040_ADR_REVIEW",
                    "--subject-id", "ADR-0014",
                    "--signer-key-id", "rev-cli-1",
                    "--role", "custodian",
                    "--author-id", "arch-author",
                    "--private-key-hex", keys["private_key_hex"],
                    "--artifact", "docs/adr/0014-journal-witness-custody.md",
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(unfamiliar.returncode, 0)

            # Bootstrap root custodian, then independently enroll reviewer key.
            subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "enroll-key",
                    "--state-dir", cli_state,
                    "--key-id", "root-custodian",
                    "--role", "custodian",
                    "--public-key-hex", root_keys["public_key_hex"],
                    "--bootstrap-custodian",
                ],
                capture_output=True, text=True, check=True,
            )
            subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "enroll-key",
                    "--state-dir", cli_state,
                    "--key-id", "rev-cli-1",
                    "--role", "custodian",
                    "--public-key-hex", keys["public_key_hex"],
                    "--custodian-id", "root-custodian",
                    "--custodian-private-key-hex", root_keys["private_key_hex"],
                ],
                capture_output=True, text=True, check=True,
            )

            so = subprocess.run(
                [
                    sys.executable, "scripts/forgeproof_ops.py", "signoff",
                    "--state-dir", cli_state,
                    "--gate-id", "T040_ADR_REVIEW",
                    "--subject-id", "ADR-0014",
                    "--signer-key-id", "rev-cli-1",
                    "--role", "custodian",
                    "--author-id", "arch-author",
                    "--private-key-hex", keys["private_key_hex"],
                    "--artifact", "docs/adr/0014-journal-witness-custody.md",
                    "--artifact", "docs/authority-journal.md",
                ],
                capture_output=True, text=True, check=True,
            )
            so_data = json.loads(so.stdout)
            self.assertEqual(so_data["status"], "RECORDED")

            vp = subprocess.run(
                [sys.executable, "scripts/forgeproof_ops.py", "verify-packaging", "--os-target", "ubuntu-24.04-amd64"],
                capture_output=True, text=True, check=True,
            )
            vp_data = json.loads(vp.stdout)
            self.assertTrue(vp_data["pty_output_ok"])
            self.assertTrue(vp_data["rollback_verified"])


if __name__ == "__main__":
    unittest.main()
