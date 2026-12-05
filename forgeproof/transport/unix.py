"""Owner-scoped Unix transport (Linux SO_PEERCRED, macOS LOCAL_PEERCRED) for the offline controller fixture."""
import os
import socket
import sqlite3
import stat
import struct
import sys
import time
from pathlib import Path

from forgeproof.core.canonical import canonical_json, parse_json

MAX_FRAME = 65536


def _directory(path, owner):
    parent = Path(path).absolute().parent
    info = parent.lstat()
    if (parent.resolve() != parent or not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or
            stat.S_IMODE(info.st_mode) & 0o077):
        raise ValueError('unsafe socket directory')


# macOS <sys/un.h>: SOL_LOCAL=0, LOCAL_PEERCRED=1 returns struct xucred (version, uid, ngroups, groups[16]).
_DARWIN_SOL_LOCAL, _DARWIN_LOCAL_PEERCRED, _XUCRED_SIZE = 0, 1, 76


def _peer_uid(connection, platform=None):
    """Kernel-reported UID of the connected peer; fails closed on platforms without a qualified path."""
    platform = sys.platform if platform is None else platform
    if platform.startswith('linux'):
        return struct.unpack('iII', connection.getsockopt(socket.SOL_SOCKET, getattr(socket, 'SO_PEERCRED', 17), struct.calcsize('iII')))[1]
    if platform == 'darwin':
        raw = connection.getsockopt(_DARWIN_SOL_LOCAL, _DARWIN_LOCAL_PEERCRED, _XUCRED_SIZE)
        version, uid = struct.unpack_from('II', raw)
        if len(raw) != _XUCRED_SIZE or version != 0:
            raise PermissionError('unrecognized peer credential structure')
        return uid
    raise PermissionError('peer identity unavailable on this platform')


# Typed, stable error codes. Clients retry only UNAVAILABLE; every other code is a terminal answer.
STALE_VERSION, CONFLICT, DENIED, INVALID, UNAVAILABLE = 'STALE_VERSION', 'CONFLICT', 'DENIED', 'INVALID', 'UNAVAILABLE'


def error_code(error, controller=None, principal=None, params=None):
    from forgeproof.storage.sqlite import StateConflict
    if isinstance(error, (PermissionError, LookupError)):
        return DENIED
    if isinstance(error, StateConflict):
        expected, task = (params or {}).get('expected_version'), (params or {}).get('task')
        if type(expected) is int and controller is not None:
            try:
                if controller.status(principal, task)['version'] != expected:
                    return STALE_VERSION
            except (LookupError, ValueError, TypeError, KeyError, AttributeError, sqlite3.Error):
                pass
        return CONFLICT
    if isinstance(error, (ValueError, TypeError)):
        return INVALID
    return UNAVAILABLE


def _receive(connection, timeout=3.0):
    chunks = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('frame timeout')
        connection.settimeout(remaining)
        part = connection.recv(min(4096, MAX_FRAME + 1 - len(chunks)))
        if not part:
            raise ValueError('incomplete frame')
        chunks.extend(part)
        if len(chunks) > MAX_FRAME:
            raise ValueError('frame too large')
        if b'\n' in chunks:
            if chunks[-1:] != b'\n' or chunks.count(b'\n') != 1:
                raise ValueError('invalid frame')
            return parse_json(bytes(chunks[:-1]))


def _send(connection, document):
    raw = canonical_json(document) + b'\n'
    if len(raw) > MAX_FRAME:
        raise ValueError('response too large')
    connection.sendall(raw)


def _parse_signed_document(raw):
    from forgeproof.authority.policy import SignedDocument
    if type(raw) is not dict or set(raw) != {'body', 'signer', 'signature'}:
        raise ValueError('invalid signed document envelope')
    if type(raw['signer']) is not str or not raw['signer'] or type(raw['signature']) is not str:
        raise ValueError('invalid signed document fields')
    return SignedDocument(raw['body'], raw['signer'], bytes.fromhex(raw['signature']))


def _dispatch(controller, principal, request, packet_reader=None, assisted_importer=None):
    if (type(request) is not dict or set(request) != {'version', 'op', 'params'} or
            type(request['version']) is not int or request['version'] != 1 or
            type(request['op']) is not str or type(request['params']) is not dict):
        raise ValueError('invalid protocol frame or version')
    op, params = request['op'], request['params']
    shapes = {
        'submit': ({'intent', 'request'}, set()),
        'status': ({'task'}, set()),
        'replay': ({'task', 'cursor'}, {'limit', 'compact'}),
        'steer': ({'task', 'intent', 'expected_version', 'text'}, set()),
        'pause': ({'task', 'intent', 'expected_version'}, set()),
        'cancel': ({'task', 'intent', 'expected_version'}, set()),
        'amend': ({'task', 'intent', 'expected_version', 'document'}, set()),
        'continue_epoch': ({'task', 'intent', 'expected_version', 'document'}, set()),
        'assisted_import': (
            {'task', 'expected_task', 'base_oid', 'expected_base_oid', 'patch_b64', 'observed_model', 'profile_id', 'operation_key'},
            {'opaque_usage', 'requested_action', 'requested_roles', 'search_enabled'},
        ),
        'recover': ({'task'}, set()),
        'fetch': ({'task'}, set()),
    }
    if op not in shapes:
        raise ValueError('unsupported operation or parameters')
    required_keys, optional_keys = shapes[op]
    param_keys = set(params)
    if not required_keys.issubset(param_keys) or not param_keys.issubset(required_keys | optional_keys):
        raise ValueError('unsupported operation or parameters')
    if op == 'fetch':
        if packet_reader is None:
            raise ValueError('fixture packet reads unavailable')
        return packet_reader(principal, params['task'])
    if op == 'recover':
        return controller.recover_task(principal, params['task'])
    if op in ('amend', 'continue_epoch'):
        doc = _parse_signed_document(params['document'])
        return getattr(controller, op)(
            principal,
            params['task'],
            params['intent'],
            params['expected_version'],
            doc,
        )
    if op == 'assisted_import':
        import base64
        if assisted_importer is None:
            raise ValueError('assisted import unavailable')
        if type(params['patch_b64']) is not str:
            raise ValueError('invalid patch_b64')
        patch_bytes = base64.b64decode(params['patch_b64'].encode('ascii'), validate=True)
        call_kwargs = {k: v for k, v in params.items() if k != 'patch_b64'}
        call_kwargs['patch_bytes'] = patch_bytes
        if 'requested_roles' in call_kwargs and isinstance(call_kwargs['requested_roles'], list):
            call_kwargs['requested_roles'] = tuple(call_kwargs['requested_roles'])
        return assisted_importer(principal, **call_kwargs)
    return getattr(controller, op)(principal, **params)


class FixtureSocketServer:
    """One single-writer fixture controller; the embedding process owns its lifecycle."""
    def __init__(self, path, controller, *, principal, allowed_uid, packet_reader=None, assisted_importer=None):
        if type(principal) is not str or not principal or type(allowed_uid) is not int or allowed_uid < 0:
            raise ValueError('invalid fixture identity mapping')
        self.path = Path(path).absolute()
        _directory(self.path, os.geteuid())
        self.controller, self.principal, self.allowed_uid = controller, principal, allowed_uid
        self.packet_reader = packet_reader
        self.assisted_importer = assisted_importer
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound = False
        try:
            self.socket.bind(str(self.path))
            bound = True
            os.chmod(self.path, 0o600)
            self.identity = self.path.lstat().st_ino
            self.socket.listen(8)
        except BaseException:
            self.socket.close()
            if bound:
                try:
                    self.path.unlink()
                except OSError:
                    pass
            raise

    def serve_once(self):
        connection, _ = self.socket.accept()
        with connection:
            connection.settimeout(3)
            request = None
            try:
                if _peer_uid(connection) != self.allowed_uid:
                    raise PermissionError('unauthorized peer')
                request = _receive(connection)
                result = _dispatch(
                    self.controller,
                    self.principal,
                    request,
                    self.packet_reader,
                    self.assisted_importer,
                )
                _send(connection, {'ok': True, 'result': result})
            except (ValueError, TypeError, LookupError, PermissionError, OSError, sqlite3.Error) as error:
                params = request.get('params') if type(request) is dict else None
                code = error_code(error, self.controller, self.principal, params if type(params) is dict else None)
                try:
                    _send(connection, {'ok': False, 'error': 'request denied', 'code': code})
                except OSError:
                    pass
            finally:
                try:
                    connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

    def close(self):
        self.socket.close()
        try:
            if self.path.lstat().st_ino == self.identity:
                self.path.unlink()
        except FileNotFoundError:
            pass


def fixture_call(path, request, *, server_uid=None, timeout=3):
    """Authenticate the configured local server before sending fixture input."""
    uid = os.geteuid() if server_uid is None else server_uid
    path = Path(path).absolute()
    _directory(path, uid)
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o077:
        raise PermissionError('untrusted fixture socket')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.connect(str(path))
        if _peer_uid(connection) != uid:
            raise PermissionError('untrusted fixture server')
        try:
            _send(connection, request)
        except (BrokenPipeError, ConnectionResetError):
            pass
        return _receive(connection)
