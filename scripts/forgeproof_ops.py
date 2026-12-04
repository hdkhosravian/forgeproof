#!/usr/bin/env python3
"""Operator CLI for Forgeproof Ed25519 keygen, gate sign-offs, live HTTP qualification, and packaging checks."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from forgeproof.authority.crypto import (
    ed25519_backend_name,
    ed25519_generate_keypair,
    ed25519_public_key_from_private,
)
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.signoffs import (
    SIGNOFF_GATE_ROLES,
    SIGNOFF_GATES,
    GateSignoffError,
    GateSignoffLedger,
    canonical_gate_body,
    digest_artifacts,
    sign_gate_body,
)
from forgeproof.authority.trust import (
    TRUST_ROLES,
    TrustCustodian,
    TrustCustodyError,
    sign_enrollment_request,
    sign_revocation_request,
)
from forgeproof.gateway.http_adapters import (
    AnthropicMessagesAdapter,
    OpenAICompatibleAdapter,
    qualify_live_http_profile,
)
from forgeproof.gateway.profiles import RouteProfile
from forgeproof.ops.packaging import PackageManifest
from forgeproof.ops.runners import run_os_packaging_harness
from forgeproof.storage.blobs import BlobStore


def _open_ops_authority(state_dir: Path) -> tuple[AuthorityJournal, AuthorityProjection, TrustCustodian]:
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    blobs = BlobStore(state_dir / "blobs")
    journal = AuthorityJournal(
        state_dir / "journal" / "journal.jsonl",
        state_dir / "witness" / "witness.json",
        blobs,
        require_distinct_witness_domain=True,
    )
    proj = AuthorityProjection(state_dir / "projection.sqlite3", journal)
    trust = TrustCustodian(journal, proj)
    return journal, proj, trust


def _cmd_keygen(_args: argparse.Namespace) -> int:
    sk, pk = ed25519_generate_keypair()
    print(
        json.dumps(
            {
                "backend": ed25519_backend_name(),
                "private_key_hex": sk.hex(),
                "public_key_hex": pk.hex(),
            },
            sort_keys=True,
        )
    )
    return 0


def _cmd_enroll_key(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    journal, proj, trust = _open_ops_authority(state_dir)
    try:
        pk = bytes.fromhex(args.public_key_hex)
        custodian_sig: bytes | None = None
        if not args.bootstrap_custodian:
            if not args.custodian_private_key_hex:
                print(json.dumps({"status": "DENIED", "error": "--custodian-private-key-hex required"}), file=sys.stderr)
                return 1
            cust_sk = bytes.fromhex(args.custodian_private_key_hex)
            custodian_sig = sign_enrollment_request(
                cust_sk,
                custodian_id=args.custodian_id,
                key_id=args.key_id,
                role=args.role,
                public_key=pk,
            )
        enrolled = trust.enroll_key(
            custodian_id=args.custodian_id,
            key_id=args.key_id,
            role=args.role,
            public_key=pk,
            operation_key=f"enroll:{args.key_id}",
            custodian_signature=custodian_sig,
            require_authenticated_custodian=True,
            bootstrap_root_custodian=bool(args.bootstrap_custodian),
        )
        print(
            json.dumps(
                {
                    "status": "ENROLLED",
                    "key_id": enrolled.key_id,
                    "role": enrolled.role,
                    "enrolled_seq": enrolled.enrolled_seq,
                },
                sort_keys=True,
            )
        )
        return 0
    except (TrustCustodyError, ValueError) as exc:
        print(json.dumps({"status": "DENIED", "error": str(exc)}), file=sys.stderr)
        return 1
    finally:
        proj.close()


def _cmd_install_trust_manifest(args: argparse.Namespace) -> int:
    journal, proj, trust = _open_ops_authority(Path(args.state_dir))
    try:
        keys = trust.install_manifest(Path(args.manifest).read_bytes())
        print(json.dumps({"status": "INSTALLED", "keys": [k.key_id for k in keys]}, sort_keys=True))
        return 0
    except (TrustCustodyError, ValueError, OSError) as exc:
        print(json.dumps({"status": "DENIED", "error": str(exc)}), file=sys.stderr)
        return 1
    finally:
        proj.close()


def _cmd_revoke_key(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    journal, proj, trust = _open_ops_authority(state_dir)
    try:
        if not args.custodian_private_key_hex:
            print(json.dumps({"status": "DENIED", "error": "--custodian-private-key-hex required"}), file=sys.stderr)
            return 1
        seq = trust.revoke_key(
            custodian_id=args.custodian_id,
            key_id=args.key_id,
            compromised_at_seq=args.compromised_at_seq,
            reason=args.reason,
            operation_key=f"revoke:{args.key_id}:{args.compromised_at_seq}",
            custodian_signature=sign_revocation_request(
                bytes.fromhex(args.custodian_private_key_hex), custodian_id=args.custodian_id, key_id=args.key_id,
                compromised_at_seq=args.compromised_at_seq, reason=args.reason),
        )
        print(json.dumps({"status": "REVOKED", "key_id": args.key_id, "revoked_seq": seq}, sort_keys=True))
        return 0
    except (TrustCustodyError, LookupError, ValueError) as exc:
        print(json.dumps({"status": "DENIED", "error": str(exc)}), file=sys.stderr)
        return 1
    finally:
        proj.close()


def _cmd_signoff(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    journal, proj, trust = _open_ops_authority(state_dir)
    try:
        ledger = GateSignoffLedger(journal, trust)
        artifacts = {Path(p).name: Path(p).read_bytes() for p in args.artifact}
        art_digest = digest_artifacts(artifacts)
        sk = bytes.fromhex(args.private_key_hex)
        pk = ed25519_public_key_from_private(sk)
        enrolled = trust.get_key(args.signer_key_id)
        if enrolled is None:
            print(
                json.dumps(
                    {
                        "status": "DENIED",
                        "error": f"signer '{args.signer_key_id}' is not enrolled; enroll independently first",
                    }
                ),
                file=sys.stderr,
            )
            return 1
        if enrolled.public_key != pk:
            print(
                json.dumps({"status": "DENIED", "error": "private key does not match enrolled public key"}),
                file=sys.stderr,
            )
            return 1
        allowed_roles = SIGNOFF_GATE_ROLES.get(args.gate_id, frozenset())
        if args.role not in allowed_roles:
            print(
                json.dumps(
                    {
                        "status": "DENIED",
                        "error": f"role '{args.role}' is not authorized for gate '{args.gate_id}'",
                    }
                ),
                file=sys.stderr,
            )
            return 1
        body = canonical_gate_body(
            gate_id=args.gate_id,
            subject_id=args.subject_id,
            artifact_digest=art_digest,
            author_or_challenger_id=args.author_id,
            decision=args.decision,
            metadata={"artifacts": sorted(artifacts.keys())},
        )
        sig = sign_gate_body(sk, body)
        rec = ledger.record_signoff(
            gate_id=args.gate_id,
            subject_id=args.subject_id,
            artifact_digest=art_digest,
            signer_key_id=args.signer_key_id,
            expected_role=args.role,
            author_or_challenger_id=args.author_id,
            decision=args.decision,
            signature=sig,
            metadata={"artifacts": sorted(artifacts.keys())},
            operation_key=f"signoff:{args.gate_id}:{args.subject_id}:{art_digest[:12]}",
        )
        print(
            json.dumps(
                {
                    "status": "RECORDED",
                    "gate_id": rec.gate_id,
                    "subject_id": rec.subject_id,
                    "artifact_digest": rec.artifact_digest,
                    "signer_key_id": rec.signer_key_id,
                    "journal_sequence": rec.journal_sequence,
                    "backend": ed25519_backend_name(),
                },
                sort_keys=True,
            )
        )
        return 0
    except (GateSignoffError, TrustCustodyError, ValueError) as exc:
        print(json.dumps({"status": "DENIED", "error": str(exc)}), file=sys.stderr)
        return 1
    finally:
        proj.close()


def _cmd_qualify_http(args: argparse.Namespace) -> int:
    if args.alias_expires_at_s <= int(time.time()):
        print(json.dumps({"status": "DENIED", "error": "alias expiry must be a future epoch second"}), file=sys.stderr)
        return 1
    # Pre-qualification the profile only references its own configuration; the qualified evidence digest is the
    # probe-transcript digest in the report below.
    config_digest = hashlib.sha256(
        json.dumps(
            [args.protocol, args.profile_id, args.endpoint, args.requested_model, args.expected_effective_model],
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    profile = RouteProfile(
        profile_id=args.profile_id,
        adapter_version="http-v1",
        endpoint=args.endpoint,
        auth_ref=f"env:{args.api_key_env}",
        credential_source="broker_api_key",
        requested_model=args.requested_model,
        observed_effective_model=args.expected_effective_model,
        alias_expires_at_s=args.alias_expires_at_s,
        context_limit_tokens=200000,
        supported_modes=frozenset({"text", "tool"}),
        supports_lookup=False,
        supports_idempotency=False,
        settlement_unit="tokens",
        max_exposure_units=50000,
        allowed_compartments=frozenset({"default"}),
        enabled_roles=frozenset({"solver"}),
        evidence_digest=config_digest,
    )
    # The operator names the env var on this command line, which declares it on the adapter allowlist.
    allow = frozenset({args.api_key_env})
    adapter = (
        AnthropicMessagesAdapter(env_allowlist=allow)
        if args.protocol == "anthropic"
        else OpenAICompatibleAdapter(env_allowlist=allow)
    )
    rep = qualify_live_http_profile(profile=profile, adapter=adapter)
    print(
        json.dumps(
            {
                "profile_id": rep.profile_id,
                "effective_model": rep.effective_model,
                "qualified": rep.qualified,
                "tool_roundtrip_ok": rep.tool_roundtrip_ok,
                "terminal_marker_ok": rep.terminal_marker_ok,
                "cancellation_ok": rep.cancellation_ok,
                "settlement_ok": rep.settlement_ok,
                "disabled_operations": list(rep.disabled_operations),
                "evidence_digest": rep.evidence_digest,
                "alias_expires_at_s": args.alias_expires_at_s,
                "errors": list(rep.errors),
            },
            sort_keys=True,
        )
    )
    return 0 if rep.qualified else 1


def _cmd_verify_packaging(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory() as tmp:
        v1 = b"opencode-binary-v1"
        v2 = b"opencode-binary-v2"
        m1 = PackageManifest(
            os_target=args.os_target,
            release_version="1.0.0",
            opencode_binary_sha256=hashlib.sha256(v1).hexdigest(),
            plugin_entrypoint="plugin/forgeproof/v1",
            config_rel_path=".config/opencode/config.json",
            socket_rel_dir=".local/state/forgeproof/sock",
        )
        m2 = PackageManifest(
            os_target=args.os_target,
            release_version="1.1.0",
            opencode_binary_sha256=hashlib.sha256(v2).hexdigest(),
            plugin_entrypoint="plugin/forgeproof/v2",
            config_rel_path=".config/opencode/config.json",
            socket_rel_dir=".local/state/forgeproof/sock",
        )
        res = run_os_packaging_harness(
            sandbox_home=Path(tmp) / "home",
            v1_manifest=m1,
            v2_manifest=m2,
            v1_binary_bytes=v1,
            v2_binary_bytes=v2,
            preexisting_user_settings={"theme": "dark", "editor": "vim"},
        )
        print(
            json.dumps(
                {
                    "os_target": res.os_target,
                    "service_unit": res.service_unit_filename,
                    "settings_preserved": res.lifecycle.settings_preserved,
                    "conflicted_plugins_detected": res.lifecycle.conflicted_plugins_detected,
                    "rollback_verified": res.lifecycle.rollback_verified,
                    "pty_exit_code": res.pty_exit_code,
                    "pty_output_ok": res.pty_output_ok,
                    "observed_system": res.lifecycle.observed_system,
                    "observed_machine": res.lifecycle.observed_machine,
                    "host_matches_target": res.lifecycle.host_matches_target,
                    "service_restart_verified": False,  # unit file is generated only; no service is started here
                },
                sort_keys=True,
            )
        )
        if not res.lifecycle.host_matches_target:
            print(
                f"NOT QUALIFIED: ran on {res.lifecycle.observed_system}/{res.lifecycle.observed_machine}, "
                f"not on {args.os_target}; this run is not evidence for that target",
                file=sys.stderr,
            )
            return 2
        return 0 if (res.lifecycle.rollback_verified and res.pty_output_ok) else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("keygen", help="Generate a fresh RFC 8032 Ed25519 keypair")

    p_enr = sub.add_parser("enroll-key", help="Independently enroll a role-scoped public key under custodian authority")
    p_enr.add_argument("--state-dir", required=True)
    p_enr.add_argument("--key-id", required=True)
    p_enr.add_argument("--role", required=True, choices=sorted(TRUST_ROLES))
    p_enr.add_argument("--public-key-hex", required=True)
    p_enr.add_argument("--custodian-id", default="root-custodian")
    p_enr.add_argument("--custodian-private-key-hex", default="")
    p_enr.add_argument("--bootstrap-custodian", action="store_true")

    p_rev = sub.add_parser("revoke-key", help="Revoke a compromised enrolled key at a sequence boundary")
    p_rev.add_argument("--state-dir", required=True)
    p_rev.add_argument("--key-id", required=True)
    p_rev.add_argument("--custodian-id", default="root-custodian")
    p_rev.add_argument("--compromised-at-seq", type=int, required=True)
    p_rev.add_argument("--reason", required=True)
    p_rev.add_argument("--custodian-private-key-hex", default="")

    p_man = sub.add_parser("install-trust-manifest", help="Install the independently supplied trust manifest on an empty trust table")
    p_man.add_argument("--state-dir", required=True)
    p_man.add_argument("--manifest", required=True)

    p_sig = sub.add_parser("signoff", help="Record an Ed25519-signed human/owner gate approval using an enrolled key")
    p_sig.add_argument("--state-dir", required=True)
    p_sig.add_argument("--gate-id", required=True, choices=sorted(SIGNOFF_GATES))
    p_sig.add_argument("--subject-id", required=True)
    p_sig.add_argument("--signer-key-id", required=True)
    p_sig.add_argument("--role", required=True, choices=sorted(TRUST_ROLES))
    p_sig.add_argument("--author-id", required=True)
    p_sig.add_argument("--decision", default="APPROVED", choices=("APPROVED", "REJECTED"))
    p_sig.add_argument("--private-key-hex", required=True)
    p_sig.add_argument("--artifact", action="append", required=True)

    p_q = sub.add_parser("qualify-http", help="Qualify a managed HTTP provider profile")
    p_q.add_argument("--protocol", required=True, choices=("anthropic", "openai-compat"))
    p_q.add_argument("--profile-id", required=True)
    p_q.add_argument("--endpoint", required=True)
    p_q.add_argument("--api-key-env", required=True)
    p_q.add_argument("--requested-model", required=True)
    p_q.add_argument("--expected-effective-model", required=True)
    p_q.add_argument("--alias-expires-at-s", required=True, type=int, help="epoch second after which the alias observation lapses")

    p_pkg = sub.add_parser("verify-packaging", help="Run OS packaging, service unit, and PTY drill")
    p_pkg.add_argument("--os-target", default="ubuntu-24.04-amd64", choices=("ubuntu-24.04-amd64", "macos-arm64"))

    args = parser.parse_args(argv)
    if args.cmd == "keygen":
        return _cmd_keygen(args)
    if args.cmd == "enroll-key":
        return _cmd_enroll_key(args)
    if args.cmd == "install-trust-manifest":
        return _cmd_install_trust_manifest(args)
    if args.cmd == "revoke-key":
        return _cmd_revoke_key(args)
    if args.cmd == "signoff":
        return _cmd_signoff(args)
    if args.cmd == "qualify-http":
        return _cmd_qualify_http(args)
    if args.cmd == "verify-packaging":
        return _cmd_verify_packaging(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
