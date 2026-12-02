"""Run trusted synthetic drivers over immutable Linux memory snapshots."""
import hashlib
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
from contextlib import contextmanager
from dataclasses import asdict, dataclass

from forgeproof.build.fixture import observe_fixture_environment
from forgeproof.core.canonical import canonical_json
from forgeproof.storage.blobs import BlobStore
from .obligations import FixtureObligation, open_fixture_criteria

# Linux UAPI values (include/uapi/linux/fcntl.h); Python 3.12 may omit these names.
_F_ADD_SEALS = 1033
_F_GET_SEALS = 1034
_REQUIRED_SEALS = 0x0001 | 0x0002 | 0x0004 | 0x0008


class VerificationUnavailable(RuntimeError):
    """The controlled fixture invocation cannot be safely performed."""


@dataclass(frozen=True)
class FixtureInvocation:
    task: str
    contract: str
    plan: str
    plan_digest: str
    criterion: str
    definition_digest: str
    driver_digest: str
    subject_digest: str
    environment_digest: str
    assurance: str
    freshness: str
    kind: str
    control_label: str | None
    invocation: str
    challenge: str
    outcome: str
    reason: str
    driver_output_digest: str
    observation_digest: str


@contextmanager
def _sealed_snapshot(name, data):
    if sys.platform != "linux" or not hasattr(os, "memfd_create"):
        raise VerificationUnavailable("sealed memory is unavailable")
    try:
        import fcntl
    except ImportError as exc:
        raise VerificationUnavailable("sealed memory is unavailable") from exc
    fd = None
    try:
        fd = os.memfd_create(name, os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        remaining = memoryview(data)
        while remaining:
            count = os.write(fd, remaining)
            if count <= 0:
                raise VerificationUnavailable("cannot write memory snapshot")
            remaining = remaining[count:]
        fcntl.fcntl(fd, _F_ADD_SEALS, _REQUIRED_SEALS)
        if fcntl.fcntl(fd, _F_GET_SEALS) & _REQUIRED_SEALS != _REQUIRED_SEALS:
            raise VerificationUnavailable("memory snapshot is not sealed")
        if os.pread(fd, len(data) + 1, 0) != data:
            raise VerificationUnavailable("memory snapshot differs")
        yield f"/proc/{os.getpid()}/fd/{fd}"
    except OSError as exc:
        raise VerificationUnavailable("sealed memory is unavailable") from exc
    finally:
        if fd is not None:
            os.close(fd)


class FixtureVerifier:
    """Trusted local fixture executor; not a qualified untrusted-code sandbox."""

    def __init__(self, store, *, token_source=secrets.token_hex):
        if not isinstance(store, BlobStore) or not callable(token_source):
            raise ValueError("invalid fixture verifier")
        self.store = store
        self._token_source = token_source
        self._lock = threading.Lock()
        self._invocations = set()
        self._challenges = set()

    def _fresh_pair(self):
        with self._lock:
            for _ in range(16):
                invocation, challenge = self._token_source(16), self._token_source(32)
                if (type(invocation) is not str or not re.fullmatch(r"[0-9a-f]{32}", invocation, re.ASCII) or
                        type(challenge) is not str or not re.fullmatch(r"[0-9a-f]{64}", challenge, re.ASCII)):
                    raise VerificationUnavailable("invalid fixture entropy")
                if invocation not in self._invocations and challenge not in self._challenges:
                    self._invocations.add(invocation)
                    self._challenges.add(challenge)
                    return invocation, challenge
        raise VerificationUnavailable("fixture entropy repeated")

    def invoke(self, obligation, driver, *, timeout=10):
        """Observe the compiled subject; the result is not yet a signed receipt."""
        return self._invoke(obligation, driver, self.store, "SUBJECT", None, timeout)

    def invoke_control(self, obligation, driver, *, control_store, subject, label, timeout=10):
        """Run a verifier-controlled sensitivity subject in a separate private store."""
        from dataclasses import replace

        if (type(obligation) is not FixtureObligation or type(driver) is not bytes or not driver or
                len(driver) > 1024 * 1024 or type(timeout) is not int or not 1 <= timeout <= 30 or
                hashlib.sha256(driver).hexdigest() != obligation.driver_digest or
                not isinstance(control_store, BlobStore) or type(subject) is not bytes or not subject or
                len(subject) > 16 * 1024 * 1024 or type(label) is not str or
                not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", label, re.ASCII)):
            raise ValueError("invalid fixture control")
        open_fixture_criteria([obligation], [])
        environment = observe_fixture_environment()
        if (environment.system != "Linux" or environment.machine != "x86_64" or
                hashlib.sha256(canonical_json(asdict(environment))).hexdigest() != obligation.environment_digest):
            raise ValueError("verification environment mismatch")
        private_root, product_root = control_store.root.resolve(), self.store.root.resolve()
        if private_root.is_relative_to(product_root) or product_root.is_relative_to(private_root):
            raise ValueError("control store must be separate")
        digest = control_store.seal(control_store.stage(subject))
        control = replace(obligation, subject_digest=digest)
        return self._invoke(control, driver, control_store, "CONTROL", label, timeout)

    def _invoke(self, obligation, driver, store, kind, control_label, timeout):
        """Observe an external driver using exact driver and sealed subject bytes."""
        if (type(obligation) is not FixtureObligation or type(driver) is not bytes or not driver or
                len(driver) > 1024 * 1024 or type(timeout) is not int or not 1 <= timeout <= 30):
            raise ValueError("invalid fixture invocation")
        open_fixture_criteria([obligation], [])  # Validate the compiled fixture shape.
        if hashlib.sha256(driver).hexdigest() != obligation.driver_digest:
            raise ValueError("driver identity mismatch")
        environment = observe_fixture_environment()
        if (environment.system != "Linux" or environment.machine != "x86_64" or
                hashlib.sha256(canonical_json(asdict(environment))).hexdigest() != obligation.environment_digest):
            raise ValueError("verification environment mismatch")
        subject = store.read(obligation.subject_digest)
        if len(subject) > 16 * 1024 * 1024 or hashlib.sha256(subject).hexdigest() != obligation.subject_digest:
            raise ValueError("subject identity mismatch")
        invocation, challenge = self._fresh_pair()
        with _sealed_snapshot("forgeproof-subject", subject) as subject_path:
            with _sealed_snapshot("forgeproof-driver", driver) as driver_path:
                outcome, reason, output_digest = self._run_driver(driver_path, subject_path, invocation, challenge, timeout)
        identity = {"task": obligation.task, "contract": obligation.contract, "plan": obligation.plan,
                    "plan_digest": obligation.plan_digest, "criterion": obligation.criterion,
                    "definition_digest": obligation.definition_digest, "driver_digest": obligation.driver_digest,
                    "subject_digest": obligation.subject_digest, "environment_digest": obligation.environment_digest,
                    "assurance": obligation.assurance, "freshness": obligation.freshness,
                    "kind": kind, "control_label": control_label, "invocation": invocation, "challenge": challenge, "outcome": outcome,
                    "reason": reason, "driver_output_digest": output_digest}
        observation_digest = hashlib.sha256(b"forgeproof.fixture-observation.v1\0" + canonical_json(identity)).hexdigest()
        return FixtureInvocation(**identity, observation_digest=observation_digest)

    @staticmethod
    def _run_driver(driver_path, subject_path, invocation, challenge, timeout):
        env = {"PATH": os.defpath, "LC_ALL": "C", "FORGEPROOF_INVOCATION": invocation,
               "FORGEPROOF_CHALLENGE": challenge}
        stdout = stderr = b""
        code = None
        reason = "driver-protocol"
        try:
            process = subprocess.Popen([sys.executable, "-I", "-S", driver_path, subject_path],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       env=env, start_new_session=True)
            try:
                stdout, stderr = process.communicate(timeout=timeout)
                code = process.returncode
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
                reason = "driver-timeout"
            finally:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
        except OSError:
            reason = "driver-unavailable"
        if code == 0 and stdout == b"PASS\n" and stderr == b"":
            outcome, reason = "PASS", "assertion"
        elif code == 1 and stdout == b"FAIL\n" and stderr == b"":
            outcome, reason = "FAIL", "assertion"
        else:
            outcome = "INFRASTRUCTURE_FAILURE"
        transcript = {"returncode": code, "stdout_sha256": hashlib.sha256(stdout).hexdigest(),
                      "stderr_sha256": hashlib.sha256(stderr).hexdigest(), "reason": reason}
        return outcome, reason, hashlib.sha256(b"forgeproof.fixture-driver-output.v1\0" + canonical_json(transcript)).hexdigest()
