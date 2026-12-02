"""Owner-bound, local fixture Git target observations, never a remote merge lock."""
import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from forgeproof.authority.policy import verify_fixture_grant, verify_policy


@dataclass(frozen=True)
class TargetObservation:
    repository: str
    ref: str
    expected: str
    observed: str | None
    observed_at: int
    status: str


def observe_fixture_target(grant, *, policy, delegation, keys, owners, controllers, request,
                           repositories, clock=time.time):
    """Observe an owner-enrolled ref in a trusted local bare repository mapping.

    This records a point-in-time fixture observation; it is not a reservation or
    authentication of any hosted Git service. Unavailable observations fail closed.
    """
    approved = verify_policy(policy, delegation, keys, owners)
    binding = verify_fixture_grant(grant, keys, owners, controllers, approved, request)
    repository, ref, expected = binding['repository'], binding['ref'], binding['base']
    if (type(repositories) is not dict or repository not in repositories or
            type(ref) is not str or not ref.startswith('refs/heads/') or
            len(ref) > 1024 or any(ord(char) < 33 or ord(char) > 126 for char in ref)):
        raise ValueError('invalid enrolled fixture target')
    path = repositories[repository]
    if not isinstance(path, (str, Path)) or not Path(path).is_absolute():
        raise ValueError('invalid trusted fixture repository')
    env = {'PATH': '/usr/bin:/bin', 'HOME': '/dev/null', 'LC_ALL': 'C',
           'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
           'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1',
           'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0'}
    observed = None
    try:
        check = subprocess.run(['git', 'check-ref-format', ref], env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
        if check.returncode:
            raise ValueError('invalid enrolled ref')
        # The path is operator-controlled, never taken from the signed or candidate payload.
        result = subprocess.run(['git', '--git-dir', os.fspath(path), 'rev-parse', '--verify', ref + '^{commit}'],
                                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=5, check=False)
        if result.returncode == 0:
            output = result.stdout.decode('ascii').strip()
            if re.fullmatch(r'[0-9a-f]{40}', output, re.ASCII):
                observed = output
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    now = clock()
    if type(now) not in (int, float) or not 0 <= now < 2**53:
        raise ValueError('invalid observation time')
    status = 'UNKNOWN' if observed is None else ('MATCHED_AT_OBSERVATION' if observed == expected else 'STALE')
    return TargetObservation(repository, ref, expected, observed, int(now), status)
