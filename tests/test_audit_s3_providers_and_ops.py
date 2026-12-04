"""Focused regression tests for Section 3 (Issues 3.1–3.6): Providers, Context, Packaging, PTY, Capacity."""
from __future__ import annotations

import hashlib
import http.server
import importlib.resources
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from forgeproof.core.canonical import canonical_json
from forgeproof.gateway.context import (
    OptionalExcerpt,
    TypedRestartState,
    default_token_estimator,
    preflight_native_context,
)
from forgeproof.gateway.http_adapters import (
    AnthropicMessagesAdapter,
    OpenAICompatibleAdapter,
    qualify_live_http_profile,
)
from forgeproof.gateway.portability import ContextShortfallError, MultiRouteResolver
from forgeproof.gateway.profiles import ProfileBroker, RouteAuthorizationError, RouteProfile
from forgeproof.ops.capacity import CapacityController
from forgeproof.ops.install import (
    DeploymentError,
    inspect_deployment,
    install_trusted_user_deployment,
    rollback_trusted_user_deployment,
)
from forgeproof.ops.packaging import PackageManifest
from forgeproof.ops.runners import (
    run_linux_pty_smoke,
    run_managed_dual_route_integration,
    run_os_packaging_harness,
)


class _TextOnlyProviderHandler(http.server.BaseHTTPRequestHandler):
    """Simulates a provider that ignores tools and only returns plain text (must FAIL qualification)."""

    def log_message(self, _format: str, *_args) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        if self.path == "/v1/messages":
            resp = {
                "id": "msg_text_only",
                "type": "message",
                "role": "assistant",
                "model": "claude-haiku-4-5-20251001",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "echo plain text only"}],
                "usage": {"input_tokens": 10, "output_tokens": 5},
            }
        else:
            resp = {
                "id": "chat_text_only",
                "model": "alt-native-model-2026",
                "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "plain text"}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }
        raw = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)


class _FullToolRoundtripHandler(http.server.BaseHTTPRequestHandler):
    """Verifies real tool_calls + correlated tool_result follow-up turn."""

    seen_tool_results: list[dict] = []

    def log_message(self, _format: str, *_args) -> None:
        return

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        msgs = body.get("messages", [])
        if self.path == "/v1/messages":
            has_tool_result = any(
                isinstance(m.get("content"), list)
                and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in m["content"])
                for m in msgs
            )
            if has_tool_result:
                self.__class__.seen_tool_results.append({"path": self.path, "messages": msgs})
            resp = {
                "id": "msg_rt",
                "type": "message",
                "role": "assistant",
                "model": "claude-haiku-4-5-20251001",
                "stop_reason": "tool_use" if body.get("tools") else "end_turn",
                "content": (
                    [{"type": "tool_use", "id": "tu_99", "name": "echo", "input": {"ping": 1}}]
                    if body.get("tools")
                    else [{"type": "text", "text": "roundtrip complete"}]
                ),
                "usage": {"input_tokens": 40, "output_tokens": 15},
            }
        else:
            has_tool_msg = any(m.get("role") == "tool" and m.get("tool_call_id") for m in msgs)
            if has_tool_msg:
                self.__class__.seen_tool_results.append({"path": self.path, "messages": msgs})
            resp = {
                "id": "chat_rt",
                "model": "alt-native-model-2026",
                "choices": [
                    {
                        "index": 0,
                        "finish_reason": "tool_calls" if body.get("tools") else "stop",
                        "message": {
                            "role": "assistant",
                            "content": None if body.get("tools") else "roundtrip ok",
                            "tool_calls": (
                                [{"id": "tc_88", "type": "function", "function": {"name": "echo", "arguments": '{"ping":2}'}}]
                                if body.get("tools")
                                else []
                            ),
                        },
                    }
                ],
                "usage": {"prompt_tokens": 30, "completion_tokens": 12, "total_tokens": 42},
            }
        raw = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)


def _profile(pid: str, url: str, model: str, auth_ref: str) -> RouteProfile:
    return RouteProfile(
        profile_id=pid,
        adapter_version="http-v1",
        endpoint=url,
        auth_ref=auth_ref,
        credential_source="broker_api_key",
        requested_model=model,
        observed_effective_model=model,
        alias_expires_at_s=5000,
        context_limit_tokens=100000,
        supported_modes=frozenset({"text", "tool"}),
        supports_lookup=False,
        supports_idempotency=False,
        settlement_unit="tokens",
        max_exposure_units=100000,
        allowed_compartments=frozenset({"repo-a"}),
        enabled_roles=frozenset({"solver"}),
        evidence_digest="1" * 64,
    )


class Section3ProvidersAndOpsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_3_1_text_only_provider_fails_qualification_and_blocks_dual_route_dispatch(self):
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TextOnlyProviderHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            p1 = _profile("p1", f"http://127.0.0.1:{port}/v1/messages", "claude-haiku-4-5-20251001", "k1")
            p2 = _profile("p2", f"http://127.0.0.1:{port}/v1/chat/completions", "alt-native-model-2026", "k2")
            secrets = {"k1": "sk-1", "k2": "sk-2"}

            q1 = qualify_live_http_profile(profile=p1, adapter=AnthropicMessagesAdapter(broker_secrets=secrets))
            self.assertFalse(q1.qualified)
            self.assertFalse(q1.tool_roundtrip_ok)

            # Dual-route integration MUST fail closed when qualification fails.
            with self.assertRaises(RouteAuthorizationError):
                run_managed_dual_route_integration(primary_profile=p1, secondary_profile=p2, broker_secrets=secrets)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_3_1_tool_roundtrip_sends_correlated_tool_result_and_records_real_usage(self):
        _FullToolRoundtripHandler.seen_tool_results = []
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FullToolRoundtripHandler)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            p1 = _profile("p1", f"http://127.0.0.1:{port}/v1/messages", "claude-haiku-4-5-20251001", "k1")
            p2 = _profile("p2", f"http://127.0.0.1:{port}/v1/chat/completions", "alt-native-model-2026", "k2")
            secrets = {"k1": "sk-1", "k2": "sk-2"}
            report = run_managed_dual_route_integration(primary_profile=p1, secondary_profile=p2, broker_secrets=secrets)
            self.assertTrue(report.primary_qualified)
            self.assertTrue(report.secondary_qualified)
            paths = {item["path"] for item in _FullToolRoundtripHandler.seen_tool_results}
            self.assertEqual(paths, {"/v1/messages", "/v1/chat/completions"})
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_3_2_preflight_measures_full_serialized_envelope_and_blocks_provider_dispatch(self):
        state = TypedRestartState(
            task="very-long-task-identifier-" + ("z" * 180),
            contract_ref="contract-v1",
            adr_refs=("ADR-0001",),
            unresolved_check_ids=("chk-1",),
            pending_effect_keys=("eff-1",),
            paired_tool_results=(("t1", "ok"),),
        )
        excerpts = [OptionalExcerpt("ex-with-long-metadata-" + ("m" * 90), priority=1, text="short", source_version="v123456")]
        # Exact serialized envelope measurement must never report FIT when serialized envelope + reserve exceeds limit.
        pf = preflight_native_context(
            system_policy="policy",
            restart_state=state,
            tool_schemas_json='{"tools":[]}',
            optional_excerpts=excerpts,
            context_limit_tokens=240,
            output_reserve_tokens=40,
        )
        self.assertEqual(pf.status, "FIT")
        self.assertIsNotNone(pf.assembled_envelope)
        actual_env_tokens = default_token_estimator(canonical_json(pf.assembled_envelope).decode("utf-8"))
        self.assertEqual(pf.total_tokens, actual_env_tokens + 40)
        self.assertLessEqual(pf.total_tokens, 240)

        # Tight limit where raw fields alone would look small, but task + JSON framing overflows -> CONTEXT_SHORTFALL.
        pf_short = preflight_native_context(
            system_policy="policy",
            restart_state=state,
            tool_schemas_json='{"tools":[]}',
            optional_excerpts=excerpts,
            context_limit_tokens=120,
            output_reserve_tokens=40,
        )
        self.assertEqual(pf_short.status, "CONTEXT_SHORTFALL")
        self.assertIsNone(pf_short.assembled_envelope)

        # MultiRouteResolver blocks provider adapter call on CONTEXT_SHORTFALL!
        broker = ProfileBroker(allowlisted_profiles={"p-small"}, clock=lambda: 1000.0)
        prof = _profile("p-small", "http://127.0.0.1:1/v1", "m1", "k1")
        broker.register_profile(prof, broker_credential_ref="k1")
        resolver = MultiRouteResolver(broker)
        calls = [0]
        resolver.register_adapter("a", lambda _p, _pay: (calls.__setitem__(0, calls[0] + 1) or {"effective_model": "m1", "units": 5}))
        resolver.bind_profile_adapter("p-small", "a")
        sess = resolver.open_session(
            profile_id="p-small", role="solver", task="t1",
            required_compartments=frozenset({"repo-a"}), requested_operation="tool",
        )
        with self.assertRaises(ContextShortfallError):
            resolver.invoke(
                session=sess, role="solver", required_compartments=frozenset({"repo-a"}),
                requested_operation="tool", payload={"prompt": "hi"}, context_preflight=pf_short,
            )
        self.assertEqual(calls[0], 0)

    def test_3_3_fixture_assets_packaged_in_forgeproof_fixtures_data(self):
        patch_bytes = importlib.resources.files("forgeproof.fixtures_data").joinpath("fake-proposal.patch").read_bytes()
        self.assertEqual(
            hashlib.sha256(patch_bytes).hexdigest(),
            "bdf4b2334c7092a648fe0381a838449e473021f3733f01bb824e4d0a85a78ad3",
        )
        bundle_bytes = importlib.resources.files("forgeproof.fixtures_data").joinpath("base.bundle").read_bytes()
        self.assertEqual(
            hashlib.sha256(bundle_bytes).hexdigest(),
            "f6ab5bbe3b47059501cdbf3d5c0460ef0e14f7e2109b6602b957b220e26550cd",
        )

    def test_3_4_installer_preserves_original_backup_uses_plugin_key_and_controller_service_unit(self):
        cfg = self.root / "tui.json"
        bak = self.root / "tui.backup.json"
        binary = self.root / "opencode"
        sock_dir = self.root / "sock"
        binary.write_bytes(b"pinned-bin")
        sha = hashlib.sha256(b"pinned-bin").hexdigest()
        original_cfg = {"theme": "gruvbox", "plugin": ["other-plugin"]}
        cfg.write_text(json.dumps(original_cfg), encoding="utf-8")

        install_trusted_user_deployment(
            pin=None,
            config_path=cfg, backup_path=bak, binary_path=binary, expected_binary_sha256=sha,
            plugin_entrypoint="forgeproof/v1", socket_dir=sock_dir, plugin_options={"socket": "/tmp/s"},
        )
        written = json.loads(cfg.read_text(encoding="utf-8"))
        self.assertIn("plugin", written)
        self.assertEqual(written["plugin"][-1], ["forgeproof/v1", {"socket": "/tmp/s"}])
        self.assertEqual(
            inspect_deployment(
                config_path=cfg, binary_path=binary, expected_binary_sha256=sha,
                plugin_entrypoint="forgeproof/v1", socket_dir=sock_dir,
            ).plugin_state,
            "INSTALLED",
        )

        # Re-installing same entrypoint or failing with a conflicting entrypoint MUST NOT clobber original backup!
        install_trusted_user_deployment(
            pin=None,
            config_path=cfg, backup_path=bak, binary_path=binary, expected_binary_sha256=sha,
            plugin_entrypoint="forgeproof/v1", socket_dir=sock_dir,
        )
        with self.assertRaises(DeploymentError):
            install_trusted_user_deployment(
                pin=None,
                config_path=cfg, backup_path=bak, binary_path=binary, expected_binary_sha256=sha,
                plugin_entrypoint="forgeproof/v2", socket_dir=sock_dir,
            )

        restored = rollback_trusted_user_deployment(config_path=cfg, backup_path=bak)
        self.assertEqual(restored, original_cfg)

        # Service unit points to forgeproof-controller, NOT opencode-v2.
        v1, v2 = b"v1bin", b"v2bin"
        m1 = PackageManifest("ubuntu-24.04-amd64", "1.0", hashlib.sha256(v1).hexdigest(), "forgeproof/v1", ".config/opencode/tui.json", ".local/state/fp")
        m2 = PackageManifest("ubuntu-24.04-amd64", "2.0", hashlib.sha256(v2).hexdigest(), "forgeproof/v2", ".config/opencode/tui.json", ".local/state/fp")
        home = self.root / "pkg_home"
        res = run_os_packaging_harness(
            sandbox_home=home, v1_manifest=m1, v2_manifest=m2,
            v1_binary_bytes=v1, v2_binary_bytes=v2, preexisting_user_settings={"theme": "nord"},
        )
        unit_text = (home / "services" / res.service_unit_filename).read_text(encoding="utf-8")
        self.assertIn("forgeproof-controller", unit_text)
        self.assertNotIn("opencode-v2", unit_text)

    def test_3_5_linux_pty_smoke_waits_for_exit_after_tty_close(self):
        # Child closes stdout/stderr/stdin (triggering PTY EOF/EIO), sleeps 0.15s, then exits 0.
        script = (
            "import os, sys, time; "
            "print('pty-closing-early', flush=True); "
            "os.close(0); os.close(1); os.close(2); "
            "time.sleep(0.15); "
            "sys.exit(0)"
        )
        rc, out = run_linux_pty_smoke([sys.executable, "-c", script], timeout_s=3.0)
        self.assertEqual(rc, 0)
        self.assertIn("pty-closing-early", out)

    def test_3_6_capacity_controller_protects_verifier_reserve_on_single_slot_host(self):
        with self.assertRaises(ValueError):
            CapacityController(caps={"host": 1, "build": 1, "verifier": 2, "gateway": 1}, verifier_reserve=2)

        cap = CapacityController(caps={"host": 1, "build": 1, "verifier": 1, "gateway": 1}, verifier_reserve=1)
        # Ordinary work MUST queue when all host slots are reserved for verifier-critical work.
        self.assertEqual(cap.acquire("host", "ordinary-1", is_verifier_critical=False), "QUEUED")
        # Verifier-critical work MUST be immediately admitted into the reserved slot.
        self.assertEqual(cap.acquire("host", "verifier-1", is_verifier_critical=True), "ADMITTED")
        snap = cap.snapshot("host")
        self.assertEqual(snap.in_use, 1)
        self.assertEqual(snap.queued, 1)
        # Releasing verifier work MUST NOT promote ordinary work into the reserved slot.
        promoted = cap.release("host", "verifier-1", latency_ms=5.0)
        self.assertIsNone(promoted)
        self.assertEqual(cap.snapshot("host").in_use, 0)
        self.assertEqual(cap.snapshot("host").queued, 1)


if __name__ == "__main__":
    unittest.main()
