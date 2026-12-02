"""Install the offline fixture into an explicitly chosen private Linux config directory."""
import argparse
import ctypes
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from forgeproof.core.canonical import canonical_json, parse_json

BINARY_SHA256 = 'aab0a58cd7fc5a1f17495b76c08e79989d331653d8b63156aca2f6e9e36d1173'
NAME = 'forgeproof-fixture'
DATA_NAME = 'forgeproof-fixture-data'
PLUGIN_ID = 'forgeproof.fixture'


def _directory(path):
    path = Path(path).absolute()
    info = path.lstat()
    if (path.resolve() != path or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) & 0o077):
        raise ValueError('fixture config must be an owner-only real directory')
    probe = subprocess.run(['git', '-C', str(path), 'rev-parse', '--show-toplevel'],
                           env={'PATH': '/usr/bin:/bin', 'HOME': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null'},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if probe.returncode == 0:
        raise ValueError('fixture config must be outside a Git worktree')
    return path


def _read(path, *, maximum=1024 * 1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError('unsafe fixture file')
        with os.fdopen(fd, 'rb', closefd=False) as file:
            return file.read()
    finally:
        os.close(fd)


def _hash(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('unsafe fixture executable')
        digest = hashlib.sha256()
        with os.fdopen(fd, 'rb', closefd=False) as file:
            for block in iter(lambda: file.read(1024 * 1024), b''):
                digest.update(block)
        return digest.hexdigest()
    finally:
        os.close(fd)


def _sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_atomic(parent, name, data, mode=0o600):
    fd, temporary = tempfile.mkstemp(prefix='.forgeproof-write-', dir=parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, 'wb', closefd=False) as file:
            file.write(data)
            file.flush()
            os.fsync(fd)
        os.replace(temporary, parent / name)
        _sync(parent)
    finally:
        os.close(fd)
        if os.path.exists(temporary):
            os.unlink(temporary)


def _settings(config):
    path = config / 'tui.json'
    try:
        raw = _read(path)
    except FileNotFoundError:
        return {}
    settings = parse_json(raw)
    if type(settings) is not dict:
        raise ValueError('invalid TUI configuration')
    return settings


def _plugins(settings):
    plugins = settings.get('plugin', [])
    enabled = settings.get('plugin_enabled', {})
    if type(plugins) is not list or type(enabled) is not dict or PLUGIN_ID in enabled:
        raise ValueError('conflicting fixture plugin settings')
    return plugins


def _rename_new(source, target):
    """Publish a directory only if no target already exists (Linux)."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        renameat2 = libc.renameat2
    except AttributeError as exc:
        raise RuntimeError('atomic no-replace rename unavailable') from exc
    renameat2.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    renameat2.restype = ctypes.c_int
    if renameat2(-100, os.fsencode(source), -100, os.fsencode(target), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def _copy(source, target, mode):
    missing = []
    parent = target.parent
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
    source_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(source_fd).st_mode):
            raise ValueError('unsafe source')
        target_fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        try:
            with os.fdopen(source_fd, 'rb', closefd=False) as inp, os.fdopen(target_fd, 'wb', closefd=False) as out:
                shutil.copyfileobj(inp, out, 1024 * 1024)
                out.flush()
                os.fsync(target_fd)
        finally:
            os.close(target_fd)
    finally:
        os.close(source_fd)


def install(config_path, binary_path):
    """Create an isolated fixture install; existing plugins fail closed."""
    config = _directory(config_path)
    import cryptography
    if sys.version_info[:2] != (3, 12) or cryptography.__version__ != '50.0.0':
        raise ValueError('fixture Python or cryptography version mismatch')
    binary = Path(binary_path).absolute()
    if _hash(binary) != BINARY_SHA256:
        raise ValueError('OpenCode binary checksum mismatch')
    settings = _settings(config)
    if _plugins(settings):
        raise ValueError('existing TUI plugins require conflict review')
    destination = config / NAME
    if destination.exists() or destination.is_symlink():
        raise ValueError('fixture installation already exists')
    source_root = Path(__file__).resolve().parents[2]
    data_root = config / DATA_NAME
    data_root.mkdir(mode=0o700, exist_ok=True)
    _directory(data_root)
    for folder in ('state', 'run', 'home', 'project'):
        (data_root / folder).mkdir(mode=0o700, exist_ok=True)
        _directory(data_root / folder)
    stage = Path(tempfile.mkdtemp(prefix='.forgeproof-stage-', dir=config))
    try:
        files = []
        for source in sorted((source_root / 'forgeproof').rglob('*.py')):
            if '__pycache__' not in source.parts:
                files.append((source, source.relative_to(source_root), 0o600))
        for name in ('tui.tsx', 'intent.mjs', 'package.json', 'opencode-pin.json'):
            source = source_root / 'plugin/forgeproof' / name
            files.append((source, Path('plugin') / name, 0o600))
        for name in ('base.bundle', 'fake-proposal.patch'):
            source = source_root / 'fixtures/reference' / name
            files.append((source, Path('fixtures/reference') / name, 0o600))
        files.append((binary, Path('bin/opencode'), 0o700))
        hashes = {}
        for source, relative, mode in files:
            target = stage / relative
            _copy(source, target, mode)
            hashes[str(relative)] = _hash(target)
        if hashes['bin/opencode'] != BINARY_SHA256:
            raise ValueError('installed binary checksum mismatch')
        python = str(Path(sys.executable).absolute())
        launcher = ('#!' + python + ' -I\n' + 'import sys\nsys.path.insert(0, ' + repr(str(destination)) + ')\n' +
                    'from forgeproof.ops.fixture_install import main\nmain()\n').encode()
        _write_atomic(stage / 'bin', 'forgeproof-fixture', launcher, 0o700)
        hashes['bin/forgeproof-fixture'] = _hash(stage / 'bin/forgeproof-fixture')
        entry = [str(destination / 'plugin/tui.tsx'), {'socket': str(data_root / 'run/controller.sock'),
            'stateDir': str(data_root / 'state'), 'python': python, 'pythonpath': str(destination)}]
        manifest = {'version': 1, 'files': hashes, 'plugin': entry, 'python': python, 'python_sha256': _hash(Path(python).resolve()),
                    'plugin_was_present': 'plugin' in settings}
        _write_atomic(stage, 'manifest.json', canonical_json(manifest))
        # Sync every populated directory before publishing the staged tree.
        for path in sorted((p for p in stage.rglob('*') if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
            _sync(path)
        _sync(stage)
        _rename_new(stage, destination)
        _sync(config)
        settings['plugin'] = [entry]
        _write_atomic(config, 'tui.json', canonical_json(settings))
        return {'status': 'installed-fixture', 'binary_sha256': BINARY_SHA256}
    except BaseException:
        if stage.exists():
            shutil.rmtree(stage)
        raise


def inspect(config_path, *, require_plugin=True, allow_missing=False):
    """Fail closed if installed code, binary or the enabled plugin entry changed."""
    config = _directory(config_path)
    root = config / NAME
    _directory(root)
    manifest = parse_json(_read(root / 'manifest.json'))
    if (type(manifest) is not dict or set(manifest) != {'version', 'files', 'plugin', 'python', 'python_sha256', 'plugin_was_present'} or
            manifest['version'] != 1 or type(manifest['files']) is not dict or type(manifest['plugin_was_present']) is not bool or
            manifest['files'].get('bin/opencode') != BINARY_SHA256 or
            type(manifest['python']) is not str or not Path(manifest['python']).is_absolute() or
            _hash(Path(manifest['python']).resolve()) != manifest['python_sha256']):
        raise ValueError('invalid fixture installation manifest')
    required = {'bin/opencode', 'bin/forgeproof-fixture', 'plugin/tui.tsx', 'plugin/intent.mjs',
                'forgeproof/ops/fixture_install.py', 'forgeproof/transport/fixture_server.py',
                'forgeproof/transport/cli.py', 'fixtures/reference/fake-proposal.patch'}
    if not required.issubset(manifest['files']):
        raise ValueError('fixture installation manifest incomplete')
    data = config / DATA_NAME
    expected_entry = [str(root / 'plugin/tui.tsx'), {'socket': str(data / 'run/controller.sock'),
                      'stateDir': str(data / 'state'), 'python': manifest['python'], 'pythonpath': str(root)}]
    if manifest['plugin'] != expected_entry:
        raise ValueError('fixture plugin manifest mismatch')
    for name, digest in manifest['files'].items():
        if type(name) is not str:
            raise ValueError('invalid fixture path')
        path = Path(name)
        if path.is_absolute() or '..' in path.parts or not path.parts or type(digest) is not str:
            raise ValueError('invalid fixture path')
        parent = root
        missing_parent = False
        for part in path.parts[:-1]:
            parent = parent / part
            try:
                info = parent.lstat()
            except FileNotFoundError:
                if allow_missing:
                    missing_parent = True
                    break
                raise ValueError('fixture installation missing') from None
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise ValueError('unsafe fixture path')
        if missing_parent:
            continue
        try:
            info = (root / path).lstat()
            expected_mode = 0o700 if path.parts[0] == 'bin' else 0o600
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != expected_mode:
                raise ValueError('unsafe fixture file permissions')
            actual = _hash(root / path)
        except FileNotFoundError:
            if allow_missing:
                continue
            raise ValueError('fixture installation missing') from None
        if actual != digest:
            raise ValueError('fixture installation changed')
    if require_plugin and _plugins(_settings(config)) != [manifest['plugin']]:
        raise ValueError('fixture plugin missing or conflicting')
    return manifest


def rollback(config_path):
    """Remove only unchanged installed code; retain user and fixture data."""
    config = _directory(config_path)
    manifest = inspect(config, require_plugin=False, allow_missing=True)
    settings = _settings(config)
    plugins = _plugins(settings)
    matches = [item for item in plugins if item == manifest['plugin']]
    owned_spec = manifest['plugin'][0]
    for item in plugins:
        spec = item[0] if isinstance(item, list) and item else item
        if spec == owned_spec and item != manifest['plugin']:
            raise ValueError('fixture plugin entry was modified')
    if len(matches) > 1:
        raise ValueError('conflicting fixture plugin entries')
    if matches:
        remaining = [item for item in plugins if item != manifest['plugin']]
        if remaining:
            settings['plugin'] = remaining
        elif manifest['plugin_was_present']:
            settings['plugin'] = []
        else:
            settings.pop('plugin', None)
        _write_atomic(config, 'tui.json', canonical_json(settings))
    root = config / NAME
    # Do not recursively delete: unexpected/user files and all state survive.
    for name in manifest['files']:
        (root / name).unlink(missing_ok=True)
    (root / 'manifest.json').unlink()
    created_dirs = set()
    for name in manifest['files']:
        parent = (root / name).parent
        while parent != root:
            created_dirs.add(parent)
            parent = parent.parent
    for path in sorted(created_dirs, key=lambda p: len(p.parts), reverse=True):
        try:
            path.rmdir()
        except OSError:
            pass
    try:
        root.rmdir()
    except OSError:
        pass
    _sync(config)
    return {'status': 'removed-fixture', 'data_retained': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('install', 'check', 'rollback', 'serve', 'launch'))
    parser.add_argument('--config-dir', required=True)
    parser.add_argument('--binary')
    args = parser.parse_args()
    if args.operation == 'install':
        if not args.binary:
            parser.error('--binary is required for install')
        result = install(args.config_dir, args.binary)
    elif args.operation == 'check':
        inspect(args.config_dir)
        result = {'status': 'ready-fixture', 'binary_sha256': BINARY_SHA256}
    elif args.operation == 'rollback':
        result = rollback(args.config_dir)
    else:
        manifest = inspect(args.config_dir)
        config = _directory(args.config_dir)
        root, data = config / NAME, config / DATA_NAME
        _directory(data)
        for folder in ('state', 'run', 'home', 'project'):
            _directory(data / folder)
        home = data / 'home'
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(home), 'LANG': 'C.UTF-8',
               'TERM': os.environ.get('TERM', 'xterm-256color'),
               'XDG_CONFIG_HOME': str(home / '.config'), 'XDG_DATA_HOME': str(home / '.local/share'),
               'XDG_STATE_HOME': str(home / '.local/state'), 'XDG_CACHE_HOME': str(home / '.cache'),
               'OPENCODE_CONFIG_DIR': str(config)}
        if args.operation == 'serve':
            bootstrap = 'import sys;sys.path.insert(0,sys.argv.pop(1));from forgeproof.transport.fixture_server import main;main()'
            os.execve(manifest['python'], [manifest['python'], '-I', '-c', bootstrap, str(root),
                      '--socket', str(data / 'run/controller.sock'), '--db', str(data / 'state/controller.db'),
                      '--fixture-store', str(data / 'store'), '--fake-attempt'], env)
        os.execve(str(root / 'bin/opencode'), [str(root / 'bin/opencode'), str(data / 'project')], env)
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
