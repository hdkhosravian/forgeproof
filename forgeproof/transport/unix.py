"""Owner-scoped Linux Unix transport for the offline controller fixture."""
import os
import socket
import sqlite3
import stat
import struct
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


def _peer_uid(connection):
    return struct.unpack('iII', connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('iII')))[1]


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


def _dispatch(controller, principal, request, packet_reader=None):
    if (type(request) is not dict or set(request) != {'version', 'op', 'params'} or
            type(request['version']) is not int or request['version'] != 1 or
            type(request['op']) is not str or type(request['params']) is not dict):
        raise ValueError('invalid protocol frame or version')
    op, params = request['op'], request['params']
    shapes = {'submit': {'intent', 'request'}, 'status': {'task'}, 'replay': {'task', 'cursor'},
              'steer': {'task', 'intent', 'expected_version', 'text'},
              'pause': {'task', 'intent', 'expected_version'}, 'cancel': {'task', 'intent', 'expected_version'},
              'fetch': {'task'}}
    if op not in shapes or set(params) != shapes[op]:
        raise ValueError('unsupported operation or parameters')
    if op == 'fetch':
        if packet_reader is None:
            raise ValueError('fixture packet reads unavailable')
        return packet_reader(principal, params['task'])
    return getattr(controller, op)(principal, **params)


class FixtureSocketServer:
    """One single-writer fixture controller; the embedding process owns its lifecycle."""
    def __init__(self, path, controller, *, principal, allowed_uid, packet_reader=None):
        if type(principal) is not str or not principal or type(allowed_uid) is not int or allowed_uid < 0:
            raise ValueError('invalid fixture identity mapping')
        self.path = Path(path).absolute()
        _directory(self.path, os.geteuid())
        self.controller, self.principal, self.allowed_uid = controller, principal, allowed_uid
        self.packet_reader = packet_reader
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
            try:
                if _peer_uid(connection) != self.allowed_uid:
                    raise PermissionError('unauthorized peer')
                request = _receive(connection)
                result = _dispatch(self.controller, self.principal, request, self.packet_reader)
                _send(connection, {'ok': True, 'result': result})
            except (ValueError, TypeError, LookupError, PermissionError, OSError, sqlite3.Error):
                try:
                    _send(connection, {'ok': False, 'error': 'request denied'})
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


def fixture_call(path, request, *, server_uid=None):
    """Authenticate the configured local server before sending fixture input."""
    uid = os.geteuid() if server_uid is None else server_uid
    path = Path(path).absolute()
    _directory(path, uid)
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) & 0o077:
        raise PermissionError('untrusted fixture socket')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.connect(str(path))
        if _peer_uid(connection) != uid:
            raise PermissionError('untrusted fixture server')
        try:
            _send(connection, request)
        except (BrokenPipeError, ConnectionResetError):
            pass
        return _receive(connection)
