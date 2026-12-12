"""Git, patch, scope, hashing and signing helpers for local mode. No fixture assumptions."""
from __future__ import annotations

import contextlib
import time

import fnmatch
import hashlib
import io
import json
import os
import re
import signal
import subprocess
import tarfile
from pathlib import Path

from forgeproof.authority.crypto import ed25519_sign, ed25519_verify
from forgeproof.core.canonical import canonical_json

MAX_OUTPUT = 1_000_000
MAX_TEST_OUTPUT = 64 << 20     # a test run printing more is killed
MAX_MODEL_OUTPUT = 256 << 20   # the same for one model CLI call (its JSON event stream included)


class LocalError(Exception):
    """A typed, user-facing failure. `code` is stable; `hold` names the decision status when it ends a task."""

    def __init__(self, message: str, code: str = "ERROR", hold: str | None = None):
        super().__init__(message)
        self.code, self.hold = code, hold


# Memory one command tree (a test run, or a model CLI and everything its tools start) may use. macOS enforces no
# memory rlimit, so a watcher measures the tree and kills its largest process when the total goes over.
# The default is an eighth of physical memory (at least 1.5 GB): several trees run at once in a team.
MEMORY_LIMIT_MB = int(os.environ.get("FORGEPROOF_MEMORY_LIMIT_MB", "0")) or max(
    1536, os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 8 >> 20)


def _footprint(pid: int, rss_kb: int) -> int:
    """Bytes a process really holds. On macOS this is the physical footprint, which also counts compressed memory
    (RSS stays small while a runaway allocation is compressed); elsewhere it is RSS."""
    if _LIBPROC is not None:
        import ctypes
        buf = ctypes.create_string_buffer(256)  # rusage_info_v0; ri_phys_footprint is at byte 72
        if _LIBPROC.proc_pid_rusage(pid, 0, buf) == 0:
            return int.from_bytes(buf.raw[72:80], "little")
    return rss_kb * 1024


def _load_libproc():
    import sys
    if sys.platform != "darwin":
        return None
    import ctypes
    try:
        return ctypes.CDLL("/usr/lib/libproc.dylib")
    except OSError:
        return None


_LIBPROC = _load_libproc()


def tree_memory(root: int) -> list[tuple[int, int]]:
    """(pid, bytes) for `root` and all its descendants."""
    out = subprocess.run(["ps", "-A", "-o", "pid=,ppid=,rss="], capture_output=True, text=True).stdout
    kids: dict[int, list[tuple[int, int]]] = {}
    rss: dict[int, int] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            pid, ppid, kb = map(int, parts)
            kids.setdefault(ppid, []).append((pid, kb))
            rss[pid] = kb
    found, todo = [], [root]
    while todo:
        pid = todo.pop()
        found.append((pid, _footprint(pid, rss.get(pid, 0))))
        todo.extend(child for child, _ in kids.get(pid, []))
    return found


class Capture:
    """Read a pipe to its end in a thread while holding at most `keep` bytes (the last ones). A command that prints
    without end would otherwise grow Forgeproof's own memory by gigabytes per second. The hash covers every byte.
    After `limit` bytes the process group `pgid` is killed: no test or model call needs that much output."""

    def __init__(self, pipe, keep: int, limit: int, pgid: int):
        import threading
        self.pipe, self.keep, self.limit, self.pgid = pipe, keep, limit, pgid
        self.digest, self.data, self.total, self.flooded = hashlib.sha256(), bytearray(), 0, False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        fd = self.pipe.fileno()
        while chunk := os.read(fd, 1 << 16):
            self.digest.update(chunk)
            self.total += len(chunk)
            self.data += chunk
            if len(self.data) > 2 * self.keep:
                del self.data[:-self.keep]
            if self.total > self.limit and not self.flooded:
                self.flooded = True
                kill_group(self.pgid)

    def result(self) -> bytes:
        self._thread.join(timeout=10)
        return bytes(self.data[-self.keep:])


# All guarded trees together may hold this much (default: half of physical memory). When they go over, the
# guard whose tree is the largest kills that tree's largest process.
TOTAL_MEMORY_LIMIT_MB = int(os.environ.get("FORGEPROOF_TOTAL_MEMORY_LIMIT_MB", "0")) or (
    os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 2 >> 20)


class MemoryGuard:
    """While the block runs, measure the tree under `pid` and kill its largest process when the tree holds more than
    `limit_mb`, or when all running guards together hold more than TOTAL_MEMORY_LIMIT_MB and this tree is the
    largest. With `count_root=False` (a model CLI) the root is neither counted nor killed: only what its tools start."""

    _active: set = set()

    def __init__(self, pid: int, limit_mb: int | None = None, interval: float = 0.5, count_root: bool = True):
        import threading
        self.pid, self.limit = pid, (limit_mb or MEMORY_LIMIT_MB) << 20
        self.interval, self.killed, self.size, self.count_root = interval, [], 0, count_root
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            tree = tree_memory(self.pid)[0 if self.count_root else 1:]
            self.size = total = sum(size for _, size in tree)
            if not tree:
                continue
            everyone = sum(guard.size for guard in list(MemoryGuard._active))
            largest = max(list(MemoryGuard._active), key=lambda guard: guard.size, default=self) is self
            if total <= self.limit and not (everyone > TOTAL_MEMORY_LIMIT_MB << 20 and largest):
                continue
            pid, size = max(tree, key=lambda item: item[1])
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGKILL)
                self.killed.append({"pid": pid, "mb": size >> 20, "tree_mb": total >> 20, "all_mb": everyone >> 20})

    def __enter__(self) -> "MemoryGuard":
        MemoryGuard._active.add(self)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join()
        MemoryGuard._active.discard(self)


def kill_group(pid: int) -> None:
    """Kill a process group started with its own session, so nothing it spawned outlives it."""
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, signal.SIGKILL)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_env() -> dict[str, str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "LC_ALL": "C"}
    return env


def git(*args: str, cwd: str | Path, input: bytes | None = None) -> bytes:
    done = subprocess.run(["git", *args], cwd=str(cwd), input=input, capture_output=True, env=git_env())
    if done.returncode != 0:
        raise LocalError(f"git {args[0]} failed: {done.stderr.decode('utf-8', 'replace').strip()[:300]}", "GIT")
    return done.stdout


def repo_root(path: str | Path) -> Path:
    return Path(git("rev-parse", "--show-toplevel", cwd=path).decode().strip()).resolve()


def head(repo: Path) -> str:
    return git("rev-parse", "--verify", "HEAD^{commit}", cwd=repo).decode().strip()


def is_clean(repo: Path) -> bool:
    return git("status", "--porcelain", "--untracked-files=no", cwd=repo) == b""


def export(repo: Path, commit: str, dest: Path) -> None:
    """Materialize the tracked files of `commit` into the empty directory `dest`."""
    raw = git("archive", "--format=tar", commit, cwd=repo)
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        archive.extractall(dest, filter="data")


def tree_digest(root: Path) -> str:
    """Deterministic digest of file paths, executable bit and content (symlinks by target). Ignores .git."""
    h = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            path = Path(dirpath, name)
            rel = path.relative_to(root).as_posix()
            info = path.lstat()
            if path.is_symlink():
                entry = f"l {rel} {sha256(os.readlink(path).encode())}\n"
            else:
                kind = "x" if info.st_mode & 0o111 else "f"
                entry = f"{kind} {rel} {sha256(path.read_bytes())}\n"
            h.update(entry.encode())
    return h.hexdigest()


_HEADER = re.compile(r"diff --git a/(\S+) b/(\S+)")
_RESERVED = (".git", ".forgeproof")  # a path may never start with these


def _check_path(path: str) -> str:
    parts = path.split("/")
    if (not path or path.startswith("/") or ".." in parts or "" in parts or parts[0] in _RESERVED
            or "\\" in path or "\x00" in path):
        raise LocalError(f"unsafe path in patch: {path!r}", "PATCH", "HOLD_SCOPE")
    return path


def patch_paths(patch: bytes) -> list[str]:
    """Every path a unified diff names. Rejects binary, mode, symlink and unparsable headers."""
    try:
        text = patch.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LocalError("patch is not UTF-8 text", "PATCH", "HOLD_BUILD") from exc
    paths: set[str] = set()
    headers: set[str] = set()
    for line in text.splitlines():
        if line.startswith("diff --git "):
            match = _HEADER.fullmatch(line)
            if not match:
                raise LocalError("unsupported diff header (spaces or quoting in a path)", "PATCH", "HOLD_BUILD")
            headers.update(match.groups())
            paths.update(match.groups())
        elif line.startswith(("GIT binary patch", "Binary files")):
            raise LocalError("binary changes are not accepted", "PATCH", "HOLD_BUILD")
        elif line.startswith(("old mode", "new mode", "new file mode 120000", "deleted file mode 120000")):
            raise LocalError("mode and symlink changes are not accepted", "PATCH", "HOLD_BUILD")
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            paths.add(line.split(" ", 2)[2])
        elif line.startswith(("--- ", "+++ ")):
            name = line[4:].split("\t")[0]
            if name != "/dev/null":
                paths.add(name[2:] if name[:2] in ("a/", "b/") else name)
    if not paths:
        raise LocalError("patch changes nothing", "PATCH", "HOLD_EMPTY")
    if not headers or not paths <= headers:
        raise LocalError("patch names a path that its diff --git header does not", "PATCH", "HOLD_BUILD")
    return sorted(_check_path(p) for p in paths)


def snapshot(root: Path) -> dict[str, str]:
    """Path -> content/mode/link digest for every file under root (ignores .git)."""
    out: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            path = Path(dirpath, name)
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                out[rel] = "l" + sha256(os.readlink(path).encode())
            else:
                out[rel] = ("x" if path.lstat().st_mode & 0o111 else "f") + sha256(path.read_bytes())
    return out


def changed_paths(before: dict[str, str], after: dict[str, str]) -> list[str]:
    return sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p))


def in_scope(path: str, scope: list[str]) -> bool:
    return any(path == s or (s.endswith("/") and path.startswith(s)) or fnmatch.fnmatchcase(path, s) for s in scope)


def apply_patch(patch: bytes, workdir: Path) -> None:
    """Apply in a directory that is not inside any git repository: inside one, git silently skips paths."""
    env = git_env()
    env["GIT_CEILING_DIRECTORIES"] = str(workdir.parent)
    before = tree_digest(workdir)
    done = subprocess.run(["git", "apply", "--whitespace=nowarn", "-"], cwd=str(workdir), input=patch,
                          capture_output=True, env=env)
    if done.returncode != 0:
        raise LocalError(f"patch does not apply: {done.stderr.decode('utf-8', 'replace').strip()[:300]}",
                         "PATCH", "HOLD_BUILD")
    if tree_digest(workdir) == before:
        raise LocalError("patch applied but changed nothing", "PATCH", "HOLD_BUILD")


# A dot-directory of the real home that holds one of these is a toolchain store (rustup, cargo, nvm, pyenv, asdf,
# sdkman, bun, ...). Stores that hold credentials are never mirrored.
TOOLCHAIN_MARKERS = ("bin", "toolchains", "versions", "installs", "candidates")
SECRET_DIRS = frozenset({".ssh", ".gnupg", ".aws", ".azure", ".config", ".docker", ".kube", ".gcloud", ".gemini",
                         ".claude", ".codex", ".password-store", ".terraform.d", ".vault-token", ".netrc"})
_SECRET_NAME = re.compile(r"cred|token|secret|auth|passw|key|cookie|session|\.pem$|netrc", re.IGNORECASE)


def link_toolchains(home: Path) -> list[str]:
    """Commands run with a scratch HOME (no user config leaks into the result), but language toolchains installed under
    the real home must still be found, whatever the language. Each toolchain store is mirrored into `home` as a real
    directory holding links to only its marker subdirectories (bin, toolchains, ...) and its plain files whose names do
    not look like credentials (settings.toml yes, credentials.toml no); its other subdirectories (caches, app data such
    as .local/share) are left out. Not a sandbox: the commands still run as the user."""
    real = Path(os.path.expanduser("~"))
    mirrored = []
    try:
        entries = sorted(real.iterdir())
    except OSError:
        return mirrored
    for entry in entries:
        if not (entry.name.startswith(".") and entry.name not in SECRET_DIRS and entry.is_dir()
                and not entry.is_symlink() and any((entry / m).is_dir() for m in TOOLCHAIN_MARKERS)):
            continue
        mirror = home / entry.name
        if mirror.is_symlink():  # a whole-store link from an older Forgeproof: replace it with a mirror
            mirror.unlink()
        elif mirror.exists():
            continue
        try:
            mirror.mkdir()
            for child in entry.iterdir():
                wanted = (child.name in TOOLCHAIN_MARKERS and child.is_dir()) or (
                    child.is_file() and not child.is_symlink() and not _SECRET_NAME.search(child.name))
                if wanted:
                    (mirror / child.name).symlink_to(child)
            mirrored.append(entry.name)
        except OSError:
            pass
    return mirrored


def run_command(command: str, cwd: Path, timeout_s: int, home: Path) -> dict:
    """Run one owner command in `cwd` with a scrubbed environment, a time limit and capped output."""
    import resource

    def limits():
        os.setsid()
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_FSIZE, (256 << 20, 256 << 20))

    import time
    started = time.monotonic()
    if Path(home).resolve() != Path(cwd).resolve():
        link_toolchains(Path(home))
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LANG": "C.UTF-8",
           "PYTHONDONTWRITEBYTECODE": "1", "CI": "1"}
    process = subprocess.Popen(["/bin/sh", "-c", command], cwd=str(cwd), env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, preexec_fn=limits)
    capture = Capture(process.stdout, MAX_OUTPUT, MAX_TEST_OUTPUT, process.pid)
    with MemoryGuard(process.pid) as guard:
        try:
            process.wait(timeout=timeout_s)
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
    kill_group(process.pid)  # on timeout, and background processes the command left behind
    process.wait()
    output = capture.result()
    if guard.killed:
        output += f"\n[forgeproof] killed {guard.killed}: over the {MEMORY_LIMIT_MB} MB memory limit\n".encode()
    if capture.flooded:
        output += f"\n[forgeproof] killed: printed more than {MAX_TEST_OUTPUT >> 20} MB\n".encode()
    return {"exit_code": -9 if timed_out else process.returncode, "timed_out": timed_out,
            "memory_killed": bool(guard.killed), "output_flooded": capture.flooded,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "output_sha256": capture.digest.hexdigest(), "output_tail": output[-2000:].decode("utf-8", "replace")}


def signing_input(purpose: str, body: dict) -> bytes:
    return b"forgeproof.local.v1\0" + purpose.encode("ascii") + b"\0" + canonical_json(body)


def sign(private: bytes, purpose: str, body: dict) -> str:
    return ed25519_sign(private, signing_input(purpose, body)).hex()


def verify(public: bytes, purpose: str, body: dict, signature_hex: str) -> None:
    try:
        ed25519_verify(public, bytes.fromhex(signature_hex), signing_input(purpose, body))
    except ValueError as exc:
        raise LocalError(f"invalid {purpose} signature", "SIGNATURE") from exc


def _trace(role: str, model: str | None, label: str, started: float, ok: bool, attempt: int) -> None:
    path = os.environ.get("FORGEPROOF_TRACE")
    if not path:
        return
    line = json.dumps({"role": role, "model": model or "default", "label": label[:80], "start": round(started, 3),
                       "end": round(time.time(), 3), "ok": ok, "attempt": attempt}, sort_keys=True) + "\n"
    try:
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line.encode())
        finally:
            os.close(fd)
    except OSError:
        pass


@contextlib.contextmanager
def traced(role: str, model: str | None, label: str = ""):
    """Append one line per model call to the file named by FORGEPROOF_TRACE (no prompt text, no output)."""
    started, ok = time.time(), False
    try:
        yield
        ok = True
    finally:
        _trace(role, model, label, started, ok, 1)


# Provider or network blips, not model answers. Only these are retried.
TRANSIENT = re.compile(r"ECONNRESET|ETIMEDOUT|ECONNREFUSED|socket connection was closed|overloaded|rate.?limit|"
                       r"\b(429|502|503|529)\b", re.IGNORECASE)


def _run_tree(command: list[str], cwd: Path | str, env: dict, timeout_s: int) -> subprocess.CompletedProcess:
    """subprocess.run in its own session, under a MemoryGuard. Whatever the model's tools started (test runs, servers)
    is killed when the CLI exits or times out. The call waits for the CLI process, not for its pipes to close: a
    leftover background child holding the pipes would otherwise keep the call open until the timeout."""
    process = subprocess.Popen(command, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True)
    out = Capture(process.stdout, 64 << 20, MAX_MODEL_OUTPUT, process.pid)
    err = Capture(process.stderr, MAX_OUTPUT, MAX_MODEL_OUTPUT, process.pid)
    try:
        with MemoryGuard(process.pid, count_root=False):
            process.wait(timeout=timeout_s)
    finally:
        kill_group(process.pid)
        process.wait()
    return subprocess.CompletedProcess(command, process.returncode, out.result(), err.result())


def run_model(command: list[str], *, cwd: Path | str, env: dict, timeout_s: int, role: str, model: str | None,
              label: str = "", retries: int = 2, before_retry=None, delays=(5, 20)) -> subprocess.CompletedProcess:
    """Run one model CLI call. A nonzero exit is traced as a failure. A transient provider error is retried up to
    `retries` times; `before_retry` resets any partial work first. Timeouts are not retried."""
    for attempt in range(1, retries + 2):
        started = time.time()
        try:
            done = _run_tree(command, cwd, env, timeout_s)
        except (subprocess.TimeoutExpired, OSError):
            _trace(role, model, label, started, False, attempt)
            raise
        _trace(role, model, label, started, done.returncode == 0, attempt)
        transient = done.returncode != 0 and TRANSIENT.search(done.stderr.decode("utf-8", "replace")[-2000:])
        if not transient or attempt > retries:
            return done
        if before_retry is not None:
            before_retry()
        time.sleep(delays[min(attempt - 1, len(delays) - 1)])
    return done
