#!/usr/bin/env python3
"""Exclusive engine placement primitive. The installer owns approval, locking and startup gates."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import tarfile
from types import ModuleType

ROOT = Path('/')
DIR_FLAGS = os.O_DIRECTORY | os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
FILE_FLAGS = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


class Refused(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def protected(info, directory=False):
    require((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
            'Expected a protected root-owned directory or single regular file.')


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _engine():
    """Load the adjacent trusted source directly. Python -B does not prevent cache reads."""
    require(sys.platform == 'linux' and sys.version_info >= (3, 11)
            and os.geteuid() == os.getegid() == 0, 'Linux root and Python 3.11 or newer are required.')
    path = Path(__file__).absolute().with_name('owner_engine.py')
    for parent in path.parents:
        protected(parent.lstat(), True)
    before = path.lstat()
    protected(before)
    require(0 < before.st_size <= 1024**2, 'Unexpected engine inspection tool size.')
    fd = os.open(path, os.O_RDONLY | FILE_FLAGS)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(before.st_size + 1)
        require(len(raw) == before.st_size and _identity(before) == _identity(os.fstat(fd)) == _identity(path.lstat()),
                'The engine verifier changed while loading.')
    module = ModuleType('owner_engine')
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def _check_row(row, mode, limit):
    require(type(row) is dict and type(row.get('bytes')) is int and 0 < row['bytes'] <= limit
            and type(row.get('mode')) is int and row['mode'] == mode
            and type(row.get('sha256')) is str and re.fullmatch('[a-f0-9]{64}', row['sha256']),
            'Unexpected engine file identity.')


def _checked(engine, manifest):
    # Detach the approved manifest from mutable caller data. An input field
    # never determines a destination outside the fixed allowlist.
    raw = engine.canonical(manifest)
    require(type(manifest) is dict and len(raw) <= engine.MANIFEST_LIMIT, 'Invalid manifest.')
    m = json.loads(raw)
    require(m.keys() == {'schemaVersion', 'scope', 'platform', 'bundle', 'files', 'gvisor', 'health'}
            and type(m['schemaVersion']) is int and m['schemaVersion'] == 1 and m['scope'] == engine.SCOPE,
            'Expected an owner engine artifact manifest.')
    p = m['platform']
    require(p == engine.target(p['osId'] + ':' + p['versionId']), 'Unsupported engine target.')
    require(type(m['bundle']['bytes']) is int and 0 < m['bundle']['bytes'] <= engine.BUNDLE_LIMIT
            and re.fullmatch('[0-9a-f]{64}', m['bundle']['sha256']), 'Invalid bundle identity.')
    paths = sorted(engine.EXECUTABLES | engine.SUPPORT)
    require(len(paths) == len(m['files']) == 27, 'Exactly 27 engine destinations are required.')
    for row, name in zip(m['files'], paths):
        executable = name in engine.EXECUTABLES
        _check_row(row, 0o755 if executable else 0o644, (256 if executable else 32)*engine.MIB)
        require(row.keys() == {'path', 'bytes', 'mode', 'sha256'} and row['path'] == '/' + name,
                'Unexpected engine destination.')
    engine.check_library(m['files'], error=Refused)
    _check_row(m['gvisor'], 0o600, 128*engine.MIB)
    require(m['gvisor']['path'] in engine.RUNTIMES and re.fullmatch('[a-f0-9]{128}', m['gvisor']['sha512']),
            'Unexpected runtime archive.')
    if m['health'] is not None:
        _check_row(m['health'], 0o600, 16*engine.MIB)
        require(m['health']['path'] == engine.PROBE, 'Unexpected probe archive.')
    return m


def _archives(m, directory):
    path = os.fspath(directory)
    require(re.fullmatch(r'/srv/[A-Za-z0-9][A-Za-z0-9._-]{0,62}/engine-bundle', path),
            'Use engine-bundle directly under the encrypted /srv mount.')
    folder = PurePosixPath(path)
    targets = {folder / 'gvisor.tar.zstd': m['gvisor']}
    if m['health'] is not None:
        targets[folder / 'health.tar'] = m['health']
    return folder, targets


def _capture(engine, bundle_path, m):
    # Take one immutable copy of the exact approved bytes. Rescan the same
    # descriptor, including all nested runtime members, before making changes.
    with engine.held(os.fspath(bundle_path), engine.BUNDLE_LIMIT) as (stream, length):
        require(length == m['bundle']['bytes'], 'The engine bundle length has changed.')
        data = stream.read(length)
        require(len(data) == length and not stream.read(1) and hashlib.sha256(data).hexdigest() == m['bundle']['sha256'],
                'The engine bundle digest has changed.')
        stream.seek(0)
        observed = engine.inspect_bundle(stream, length, m['platform'])
        require(engine.canonical(observed) == engine.canonical(m), 'Engine bundle differs from its approval.')
    return memoryview(data)


def _members(data, targets):
    """Index the verified USTAR copy without extraction or archive-supplied paths."""
    remaining = {row['path'].removeprefix('/'): (path, row) for path, row in targets.items()}
    offsets = {}
    offset = 0
    while remaining:
        info = tarfile.TarInfo.frombuf(bytes(data[offset:offset+512]), 'ascii', 'strict')
        require(info.type == tarfile.REGTYPE and info.name in remaining, 'Unexpected engine archive entry.')
        path, row = remaining.pop(info.name)
        offset += 512
        content = data[offset:offset + info.size]
        require(info.mode == row['mode'] and info.size == len(content) == row['bytes']
                and hashlib.sha256(content).hexdigest() == row['sha256'], 'Engine member identity mismatch.')
        offsets[path] = content
        offset += info.size + (-info.size) % 512
    require(len(data) - offset >= 1024 and not any(data[offset:]), 'Unexpected trailing engine payload.')
    return offsets

class _Tree:
    """Hold every traversed directory and recheck all parent edges before success."""
    def __init__(self, stack):
        self.stack = stack
        self.opened = {}
        self._retain(PurePosixPath('/'), os.open(ROOT, DIR_FLAGS))

    def _retain(self, path, fd):
        self.stack.callback(os.close, fd)
        info = os.fstat(fd)
        protected(info, True)
        self.opened[path] = fd, _identity(info)[:5]
        return fd

    def check(self):
        for path, (fd, original) in self.opened.items():
            current = (ROOT.lstat() if path == PurePosixPath('/') else
                       os.stat(path.name, dir_fd=self.opened[path.parent][0], follow_symlinks=False))
            require(_identity(current)[:5] == original == _identity(os.fstat(fd))[:5],
                    'An engine directory changed during placement.')

    def directory(self, path, *, create=False, optional=False, new=False):
        if path in self.opened:
            require(not new, 'The engine archive directory already exists.')
            return self.opened[path][0]
        parent = self.directory(path.parent, create=create, optional=optional)
        if parent is None:
            return None
        try:
            fd = os.open(path.name, DIR_FLAGS, dir_fd=parent)
        except FileNotFoundError:
            if optional:
                return None
            if not (create or new):
                raise
            self.check()
            os.mkdir(path.name, 0o700, dir_fd=parent)
            fd = os.open(path.name, DIR_FLAGS, dir_fd=parent)
            try:
                protected(os.fstat(fd), True)
                os.fchmod(fd, 0o700 if new else 0o755)
                os.fsync(fd)
                os.fsync(parent)
            except BaseException:
                os.close(fd)
                raise
        else:
            if new:
                os.close(fd)
                raise Refused('The engine archive directory already exists.')
        return self._retain(path, fd)

    def absent(self, path):
        fd = self.directory(path.parent, optional=True)
        if fd is None:
            return
        try:
            os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        raise Refused('An engine target already exists. Preserve it for IT review.')


def _mount(tree, folder):
    mount = os.fstat(tree.directory(folder.parent))
    parent = os.fstat(tree.directory(folder.parent.parent))
    require(mount.st_dev != parent.st_dev and stat.S_IMODE(mount.st_mode) == 0o700,
            'Expected the private data volume mounted directly below /srv.')


def _fresh(tree, m):
    tree.directory(PurePosixPath('/usr'))
    for row in m['files']:
        tree.absent(PurePosixPath(row['path']))
    tree.check()


def _write(tree, path, row, data):
    parent = tree.directory(path.parent, create=True)
    tree.check()
    fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FILE_FLAGS, 0o600, dir_fd=parent)
    try:
        protected(os.fstat(fd))
        while data:
            written = os.write(fd, data[:1024**2])
            require(written > 0, 'Incomplete engine file write.')
            data = data[written:]
        os.fchmod(fd, row['mode'])
        os.fsync(fd)
        info = os.fstat(fd)
        require(_identity(info) == _identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False)),
                'An engine file was replaced during placement.')
        os.fsync(parent)
        return _identity(info)
    finally:
        os.close(fd)


def _digest(tree, path, row):
    parent = tree.directory(path.parent)
    before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
    protected(before)
    require(before.st_size == row['bytes'] and stat.S_IMODE(before.st_mode) == row['mode'],
            'Engine file size or permissions differ.')
    fd = os.open(path.name, os.O_RDONLY | FILE_FLAGS, dir_fd=parent)
    try:
        require(_identity(before) == _identity(os.fstat(fd)) and 'security.capability' not in os.listxattr(fd),
                'Unexpected engine file identity or capabilities.')
        hashes = {'sha256': hashlib.sha256()}
        if 'sha512' in row:
            hashes['sha512'] = hashlib.sha512()
        left = before.st_size
        while left:
            chunk = os.read(fd, min(left, 1024**2))
            require(chunk, 'An installed engine file is truncated.')
            for digest in hashes.values():
                digest.update(chunk)
            left -= len(chunk)
        require(not os.read(fd, 1) and all(d.hexdigest() == row[k] for k, d in hashes.items()),
                'Installed engine file digest differs.')
        require(_identity(before) == _identity(os.fstat(fd)), 'Engine file changed during readback.')
        return _identity(before)
    finally:
        os.close(fd)


def _readback(tree, folder, targets, created=None):
    private = tree.directory(folder)
    require(stat.S_IMODE(os.fstat(private).st_mode) == 0o700, 'The engine archive directory is not private.')
    expected = {p.name for p in targets if p.parent == folder}
    with os.scandir(private) as entries:
        for entry in entries:
            require(entry.name in expected, 'Unexpected file in the engine archive directory.')
            expected.remove(entry.name)
    require(not expected, 'An engine archive is missing.')
    observed = {path: _digest(tree, path, row) for path, row in targets.items()}
    require(created is None or observed == created, 'New engine files changed before readback.')
    for path, signature in observed.items():
        current = os.stat(path.name, dir_fd=tree.directory(path.parent), follow_symlinks=False)
        require(_identity(current) == signature, 'Installed engine file changed during readback.')
    tree.check()


def preflight(manifest):
    """Read-only check for the absence of all 27 system files."""
    m = _checked(_engine(), manifest)
    with ExitStack() as stack:
        _fresh(_Tree(stack), m)


def install(bundle_path, manifest, directory):
    """One fresh write only. Never replace, remove, retry or start anything."""
    engine = _engine()
    m = _checked(engine, manifest)
    folder, targets = _archives(m, directory)
    targets.update({PurePosixPath(row['path']): row for row in m['files']})
    with ExitStack() as stack:
        tree = _Tree(stack)
        _mount(tree, folder)
        tree.absent(folder)
        _fresh(tree, m)
        data = _capture(engine, bundle_path, m)
        contents = _members(data, targets)
        _fresh(tree, m)
        tree.directory(folder, new=True)
        created = {}
        # The caller closes the startup gates first. Units are also placed last.
        for path in sorted(targets, key=lambda p: str(p).startswith('/usr/lib/systemd/')):
            created[path] = _write(tree, path, targets[path], contents[path])
        _readback(tree, folder, targets, created)


def installed(manifest, directory):
    """Verify all stored engine and archive files without modifying or executing them."""
    m = _checked(_engine(), manifest)
    folder, targets = _archives(m, directory)
    targets.update({PurePosixPath(row['path']): row for row in m['files']})
    with ExitStack() as stack:
        tree = _Tree(stack)
        _mount(tree, folder)
        _readback(tree, folder, targets)
