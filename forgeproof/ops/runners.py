"""End-to-end runners for T062 assisted pilot, T070/T073 dual-route integration, and T097 OS packaging + PTY."""
from __future__ import annotations

import hashlib
import os
import pty
import select
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from forgeproof.authority.assisted_gate import AssistedGateInputs
from forgeproof.authority.crypto import ed25519_sign
from forgeproof.authority.evidence import EvidenceLedger
from forgeproof.authority.journal import AuthorityJournal
from forgeproof.authority.leases import LeaseManager, SuspendAwareClock
from forgeproof.authority.mailbox import JournaledMailbox
from forgeproof.authority.projection import AuthorityProjection
from forgeproof.authority.signoffs import GateSignoffLedger, canonical_gate_body, sign_gate_body
from forgeproof.authority.trust import TrustCustodian
from forgeproof.build.isolated import run_isolated_build
from forgeproof.controller.assisted_import import AssistedImportController
from forgeproof.delivery.mailbox_reads import FencedMailboxReader
from forgeproof.gateway.http_adapters import (
    AnthropicMessagesAdapter,
    OpenAICompatibleAdapter,
    qualify_live_http_profile,
)
from forgeproof.gateway.portability import MultiRouteResolver
from forgeproof.gateway.profiles import ProfileBroker, RouteAuthorizationError, RouteProfile
from forgeproof.ops.packaging import PackageManifest, UpgradeOutcome, verify_os_package_lifecycle
from forgeproof.runtime.host import HostProfile, QualifiedWorkerHost
from forgeproof.runtime.supervisor import JobSupervisor
from forgeproof.storage.blobs import BlobStore
from forgeproof.verify.isolated import IsolatedVerifier


@dataclass(frozen=True)
class AssistedPilotRunReport:
    task: str
    packet_id: str
    import_id: str
    execution_mode: str
    usage_disposition: str
    provider_dispatches: int
    reconstructed_after_restart: bool
    review_only_denials_verified: bool
    manifest_digest: str


def run_assisted_pilot_e2e(
    *,
    work_dir: str | Path,
    owner_key_id: str,
    reviewer_key_id: str,
    reviewer_private_key: bytes,
    reviewer_public_key: bytes,
    builder_private_key: bytes,
    verifier_private_key: bytes,
    task: str = "pilot-task-001",
    observed_model: str = "claude-haiku-4-5-20251001",
    profile_id: str = "assisted-haiku-local",
) -> AssistedPilotRunReport:
    """Execute the full T062 assisted Haiku pilot end-to-end with real Ed25519 custody and restart reconstruction."""
    root = Path(work_dir)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    blobs = BlobStore(root / "blobs")
    journal_path = root / "journal.jsonl"
    witness_path = root / "witness.json"
    db_path = root / "projection.sqlite3"
    now = [1000.0]
    clock = SuspendAwareClock(lambda: now[0], lambda: now[0], lambda: now[0], clock_uncertainty_s=1.0)

    journal = AuthorityJournal(journal_path, witness_path, blobs, clock=lambda: now[0])
    proj = AuthorityProjection(db_path, journal)
    trust = TrustCustodian(journal, proj)  # Uses REAL RFC 8032 Ed25519 default!
    signoffs = GateSignoffLedger(journal, trust)
    leases = LeaseManager(journal, proj, clock)
    evidence = EvidenceLedger(journal, proj)
    mailbox = JournaledMailbox(journal, proj, leases, evidence)
    reader = FencedMailboxReader(journal, proj, blobs, clock=lambda: now[0], acl_check=lambda _r, _t: True)

    # Enroll independent reviewer key for T060 Ed25519 signoff.
    trust.enroll_key(
        custodian_id="root-custodian",
        key_id=reviewer_key_id,
        role="custodian",
        public_key=reviewer_public_key,
        operation_key="enroll-reviewer",
    )
    evidence_digest = hashlib.sha256(b"t060-isolation-recovery-deployment-evidence").hexdigest()
    body = canonical_gate_body(
        gate_id="T060_ASSISTED_PILOT",
        subject_id="pilot-haiku-1",
        artifact_digest=evidence_digest,
        author_or_challenger_id=owner_key_id,
        decision="APPROVED",
        metadata={"observed_model": observed_model},
    )
    sig = sign_gate_body(reviewer_private_key, body)
    signoffs.record_signoff(
        gate_id="T060_ASSISTED_PILOT",
        subject_id="pilot-haiku-1",
        artifact_digest=evidence_digest,
        signer_key_id=reviewer_key_id,
        expected_role="custodian",
        author_or_challenger_id=owner_key_id,
        decision="APPROVED",
        signature=sig,
        metadata={"observed_model": observed_model},
        operation_key="signoff-t060",
    )
    gate = signoffs.evaluate_t060_with_cryptographic_signoff(
        pilot_id="pilot-haiku-1",
        inputs_without_reviewer=AssistedGateInputs(
            owner_account_authorized=True,
            owner_approved_data_view=True,
            observed_effective_model=observed_model,
            required_model_family="haiku",
            isolation_evidence_passed=True,
            recovery_drill_passed=True,
            trust_custody_enrolled=True,
            deployment_verified=True,
            reviewer_approved=False,  # Proven strictly via Ed25519 ledger above.
        ),
        evidence_digest=evidence_digest,
        author_id=owner_key_id,
    )

    journal.mint_incarnation("pilot-boot", reason="t062")
    inc = journal.current_incarnation()
    journal.append(
        "CONTRACT_ADMITTED",
        task,
        f"admit:{task}",
        {
            "repository": "fixture/demo",
            "principal": owner_key_id,
            "release": "rel-pilot-1",
            "epoch_id": "ep-pilot-1",
            "deadline": 2000,
            "scope": ["next_integer.py"],
            "criteria": ["successor"],
        },
        incarnation=inc,
    )
    proj.replay()
    leases.issue_lease(
        lease_id="lease-pilot-1",
        task=task,
        epoch_id="ep-pilot-1",
        workload="builder-worker",
        incarnation=inc,
        generation=1,
        request_deadline_s=1800,
        lease_deadline_s=1800,
        operation_key="lease-pilot-1",
    )

    base_oid = "a" * 40
    patch_bytes = b"def next_int(x: int) -> int:\n    return x + 1\n"
    importer = AssistedImportController(journal, proj, blobs)
    imported = importer.import_patch(
        gate=gate,
        task=task,
        expected_task=task,
        base_oid=base_oid,
        expected_base_oid=base_oid,
        patch_bytes=patch_bytes,
        observed_model=observed_model,
        profile_id=profile_id,
        operation_key="import-1",
        opaque_usage=True,
    )

    # Verify review-only gate denies production merge, non-solver roles, and search.
    denials = 0
    for kwargs in (
        {"requested_action": "merge"},
        {"requested_roles": ("solver", "proposer")},
        {"search_enabled": True},
    ):
        try:
            importer.import_patch(
                gate=gate,
                task=task,
                expected_task=task,
                base_oid=base_oid,
                expected_base_oid=base_oid,
                patch_bytes=patch_bytes,
                observed_model=observed_model,
                profile_id=profile_id,
                operation_key="import-denied",
                **kwargs,
            )
        except ValueError:
            denials += 1

    # Isolated build & external independent verification.
    img_digest = "b" * 64
    host = QualifiedWorkerHost(
        HostProfile(
            host_id="pilot-host-1",
            os_name="linux",
            arch="x86_64",
            service_identity="forgeproof-worker",
            image_digest=img_digest,
            isolation_backend="synthetic-isolated-fixture",
            boot_path="/usr/libexec/forgeproof-guest-boot",
        ),
        approved_image_digests=frozenset({img_digest}),
        expected_service_identity="forgeproof-worker",
        lease_manager=leases,
        work_root=root / "guests",
    )
    supervisor = JobSupervisor(host, leases)
    build_res = run_isolated_build(
        supervisor=supervisor,
        blob_store=blobs,
        lease_id="lease-pilot-1",
        incarnation=inc,
        base_files={"next_integer.py": b"def next_int(x: int) -> int:\n    return x\n"},
        patch_bytes=patch_bytes,
        apply_patch_fn=lambda base, patch: {**base, "next_integer.py": patch},
        recipe_fn=lambda _sb, files: {"out/next_integer.py": files["next_integer.py"]},
        declared_outputs=("out/next_integer.py",),
        environment_digest="c" * 64,
        signer_id="builder-1",
        sign_fn=lambda msg: ed25519_sign(builder_private_key, msg),
    )

    iso_verifier = IsolatedVerifier(
        blobs,
        signer_id="verifier-1",
        sign_fn=lambda msg: ed25519_sign(verifier_private_key, msg),
    )
    v_rcpt = iso_verifier.verify_subject(
        criterion="successor",
        expected_subject_digest=build_res.products[0].sha256,
        driver_id="successor-external-driver",
        driver_fn=lambda raw, _ch: (b"return x + 1" in raw, "external check passed"),
        guest_runner_fn=lambda _raw: {"self_report": "PASS"},
    )
    if v_rcpt.observation.outcome != "PASS":
        raise RuntimeError("isolated verification failed during pilot")

    packet_blob = blobs.seal(
        blobs.stage(
            f"packet:{task}:{imported.import_id}:{build_res.manifest_digest}".encode("utf-8")
        )
    )
    pub = mailbox.publish(
        task=task,
        packet_id="pkt-pilot-1",
        recipient=owner_key_id,
        manifest_blob=packet_blob,
        subject=build_res.manifest_digest,
        expected_trust_revision=proj.trust_revision(),
        expected_contract_version=1,
        expected_plan_version=1,
        expected_evidence_revision=0,
        epoch_id="ep-pilot-1",
        incarnation=inc,
        lease_id="lease-pilot-1",
        target_status="MATCHED_AT_OBSERVATION",
        access_until_s=1900,
        operation_key="pub-pilot-1",
    )
    if pub.status != "PUBLISHED":
        raise RuntimeError(f"pilot publish failed: {pub.status} ({pub.reason})")

    # Simulate full controller restart: close SQLite projection, reopen fresh journal + projection, read packet.
    proj.close()
    restarted_journal = AuthorityJournal(journal_path, witness_path, blobs, clock=lambda: now[0])
    restarted_proj = AuthorityProjection(db_path, restarted_journal)
    restarted_reader = FencedMailboxReader(
        restarted_journal, restarted_proj, blobs, clock=lambda: now[0], acl_check=lambda _r, _t: True
    )
    fenced_read = restarted_reader.read_packet(task=task, recipient=owner_key_id)
    reconstructed_ok = (
        fenced_read.packet_id == "pkt-pilot-1"
        and imported.import_id.encode("utf-8") in fenced_read.manifest_bytes
        and build_res.manifest_digest.encode("utf-8") in fenced_read.manifest_bytes
    )
    restarted_proj.close()

    return AssistedPilotRunReport(
        task=task,
        packet_id=fenced_read.packet_id,
        import_id=imported.import_id,
        execution_mode=imported.execution_mode,
        usage_disposition=imported.usage_disposition,
        provider_dispatches=imported.provider_dispatches,
        reconstructed_after_restart=reconstructed_ok,
        review_only_denials_verified=(denials == 3),
        manifest_digest=build_res.manifest_digest,
    )


@dataclass(frozen=True)
class DualRouteIntegrationReport:
    primary_qualified: bool
    secondary_qualified: bool
    primary_calls: int
    secondary_calls: int
    distinct_namespaces: bool
    secondary_revoked_blocked: bool
    primary_survived_secondary_revocation: bool


def run_managed_dual_route_integration(
    *,
    primary_profile: RouteProfile,
    secondary_profile: RouteProfile,
    broker_secrets: dict[str, str],
    clock_s: float = 1000.0,
) -> DualRouteIntegrationReport:
    """Execute T068–T073 HTTP qualification, isolated multi-route calls, and independent alternate revocation."""
    haiku_adapter = AnthropicMessagesAdapter(broker_secrets=broker_secrets)
    secondary_adapter = OpenAICompatibleAdapter(broker_secrets=broker_secrets)

    q_primary = qualify_live_http_profile(profile=primary_profile, adapter=haiku_adapter)
    q_secondary = qualify_live_http_profile(profile=secondary_profile, adapter=secondary_adapter)

    broker = ProfileBroker(
        allowlisted_profiles={primary_profile.profile_id, secondary_profile.profile_id},
        clock=lambda: clock_s,
    )
    broker.register_profile(primary_profile, broker_credential_ref=primary_profile.auth_ref)
    broker.register_profile(secondary_profile, broker_credential_ref=secondary_profile.auth_ref)

    resolver = MultiRouteResolver(broker)
    resolver.register_adapter(
        "anthropic_http",
        lambda prof, pay: {
            "effective_model": haiku_adapter.invoke(prof, pay).effective_model,
            "units": 1,
        },
    )
    resolver.register_adapter(
        "openai_compat_http",
        lambda prof, pay: {
            "effective_model": secondary_adapter.invoke(prof, pay).effective_model,
            "units": 1,
        },
    )
    resolver.bind_profile_adapter(primary_profile.profile_id, "anthropic_http")
    resolver.bind_profile_adapter(secondary_profile.profile_id, "openai_compat_http")

    s1 = resolver.open_session(
        profile_id=primary_profile.profile_id,
        role="solver",
        task="task-dual-1",
        required_compartments=frozenset({"repo-a"}),
        requested_operation="tool",
    )
    s2 = resolver.open_session(
        profile_id=secondary_profile.profile_id,
        role="solver",
        task="task-dual-1",
        required_compartments=frozenset({"repo-a"}),
        requested_operation="tool",
    )
    resolver.invoke(
        session=s1,
        role="solver",
        required_compartments=frozenset({"repo-a"}),
        requested_operation="tool",
        payload={"prompt": "solve fixture on primary"},
    )
    resolver.invoke(
        session=s2,
        role="solver",
        required_compartments=frozenset({"repo-a"}),
        requested_operation="tool",
        payload={"prompt": "solve fixture on secondary"},
    )

    # Revoke alternate route and verify Haiku stays live while alternate is immediately denied.
    broker.revoke_profile(secondary_profile.profile_id)
    secondary_blocked = False
    try:
        resolver.invoke(
            session=s2,
            role="solver",
            required_compartments=frozenset({"repo-a"}),
            requested_operation="tool",
            payload={"prompt": "should fail after revoke"},
        )
    except RouteAuthorizationError:
        secondary_blocked = True

    primary_survived = False
    try:
        resolver.invoke(
            session=s1,
            role="solver",
            required_compartments=frozenset({"repo-a"}),
            requested_operation="tool",
            payload={"prompt": "primary survives"},
        )
        primary_survived = True
    except RouteAuthorizationError:
        primary_survived = False

    return DualRouteIntegrationReport(
        primary_qualified=q_primary.qualified,
        secondary_qualified=q_secondary.qualified,
        primary_calls=len(resolver.accounting_entries(s1.accounting_namespace)),
        secondary_calls=len(resolver.accounting_entries(s2.accounting_namespace)),
        distinct_namespaces=(
            s1.session_namespace != s2.session_namespace
            and s1.accounting_namespace != s2.accounting_namespace
        ),
        secondary_revoked_blocked=secondary_blocked,
        primary_survived_secondary_revocation=primary_survived,
    )


def generate_service_unit(
    *,
    os_target: str,
    exec_path: str,
    socket_path: str,
) -> tuple[str, str]:
    """Generate strict least-privilege user service descriptor for Ubuntu 24.04 (systemd) or macOS (launchd)."""
    from xml.sax.saxutils import escape as xml_escape

    for label, val in (("exec_path", exec_path), ("socket_path", socket_path)):
        if not val or any(ch in val for ch in ("\n", "\r", "\x00")) or any(ord(ch) < 32 for ch in val):
            raise ValueError(f"invalid control character or empty value in {label}")
    if os_target == "ubuntu-24.04-amd64":
        if any(ch in exec_path or ch in socket_path for ch in ('"', "'", ";", "`", "$", " ", "\t")):
            raise ValueError("unsafe whitespace or quoting character in systemd service path")
        content = (
            "[Unit]\n"
            "Description=Forgeproof Local Controller\n\n"
            "[Service]\n"
            f"ExecStart={exec_path} --socket {socket_path}\n"
            "UMask=0077\n"
            "Restart=on-failure\n"
            "NoNewPrivileges=yes\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )
        return "forgeproof-controller.service", content
    if os_target == "macos-arm64":
        safe_exec = xml_escape(exec_path)
        safe_sock = xml_escape(socket_path)
        content = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>\n'
            "  <key>Label</key><string>dev.forgeproof.controller</string>\n"
            f"  <key>ProgramArguments</key><array><string>{safe_exec}</string><string>--socket</string><string>{safe_sock}</string></array>\n"
            "  <key>Umask</key><integer>63</integer>\n"
            "  <key>RunAtLoad</key><true/>\n"
            "</dict></plist>\n"
        )
        return "dev.forgeproof.controller.plist", content
    raise ValueError(f"unsupported os_target: {os_target}")


def run_linux_pty_smoke(command: list[str], *, timeout_s: float = 5.0) -> tuple[int, str]:
    """Run a command attached to a real POSIX pseudo-terminal (PTY) and capture its output (T097)."""
    master_fd, slave_fd = pty.openpty()
    output = bytearray()
    try:
        proc = subprocess.Popen(
            command,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            close_fds=True,
        )
        os.close(slave_fd)
        slave_fd = -1
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            ready, _, _ = select.select([master_fd], [], [], 0.1)
            if ready:
                try:
                    chunk = os.read(master_fd, 4096)
                    if not chunk:
                        break
                    output.extend(chunk)
                except OSError:
                    break
            if proc.poll() is not None:
                # Drain any remaining bytes.
                while True:
                    r2, _, _ = select.select([master_fd], [], [], 0.05)
                    if not r2:
                        break
                    try:
                        chunk = os.read(master_fd, 4096)
                        if not chunk:
                            break
                        output.extend(chunk)
                    except OSError:
                        break
                break
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=2)
            return -1, output.decode("utf-8", errors="replace")
        return int(proc.returncode), output.decode("utf-8", errors="replace")
    finally:
        if slave_fd >= 0:
            os.close(slave_fd)
        os.close(master_fd)


@dataclass(frozen=True)
class PackagingHarnessResult:
    os_target: str
    lifecycle: UpgradeOutcome
    service_unit_filename: str
    pty_exit_code: int
    pty_output_ok: bool


def run_os_packaging_harness(
    *,
    sandbox_home: str | Path,
    v1_manifest: PackageManifest,
    v2_manifest: PackageManifest,
    v1_binary_bytes: bytes,
    v2_binary_bytes: bytes,
    preexisting_user_settings: dict[str, Any],
    pty_smoke_command: list[str] | None = None,
) -> PackagingHarnessResult:
    """Execute T097 OS package lifecycle, user service unit generation, and real PTY verification."""
    lifecycle = verify_os_package_lifecycle(
        sandbox_home=sandbox_home,
        v1_manifest=v1_manifest,
        v2_manifest=v2_manifest,
        v1_binary_bytes=v1_binary_bytes,
        v2_binary_bytes=v2_binary_bytes,
        preexisting_user_settings=preexisting_user_settings,
    )
    unit_name, unit_content = generate_service_unit(
        os_target=v2_manifest.os_target,
        exec_path=str(Path(sandbox_home) / "bin" / "opencode-v2"),
        socket_path=str(Path(sandbox_home) / v2_manifest.socket_rel_dir / "controller.sock"),
    )
    unit_path = Path(sandbox_home) / "services" / unit_name
    unit_path.parent.mkdir(parents=True, exist_ok=True)
    unit_path.write_text(unit_content, encoding="utf-8")

    cmd = pty_smoke_command or ["python3", "-c", "import sys; print('forgeproof-pty-ok:', sys.stdout.isatty())"]
    exit_code, pty_out = run_linux_pty_smoke(cmd)
    return PackagingHarnessResult(
        os_target=v2_manifest.os_target,
        lifecycle=lifecycle,
        service_unit_filename=unit_name,
        pty_exit_code=exit_code,
        pty_output_ok=(exit_code == 0 and "True" in pty_out),
    )
