"""Stage service inputs once, under the installer lock on the checked private mount.

The intent precedes all service files. The completion record follows a durable
readback. Neither is permission to render, create containers or start services.
An interrupted or modified tree is evidence for IT, never a repair target.
"""
from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat


INTENT = 'owner-inputs.intent.json'
READY = 'owner-inputs.ready'
ROOTS = frozenset(('config', 'secrets', 'tls', 'public-tls'))
MAX = 2 * 1024**2


def require(ok):
    if not ok:
        raise ValueError('Service inputs failed verification. Preserve the encrypted volume for IT.')


def _gid(uid, mode):
    # Inventory admits 0640 only for the broker's root-owned import catalog.
    # No caller-supplied group and no group access to any credential file.
    return 10001 if mode == 0o640 else uid


def inventory(directories, files):
    """Only public layout metadata may be shown in a proposal. Never hash individual secrets."""
    require(type(files) is dict and type(directories) is dict and
            0 < len(files) <= 256 and len(directories) <= 64 and not directories.keys() & files.keys())
    require({d for d in directories if '/' not in d} == ROOTS)
    result = {}
    for path in sorted(directories.keys() | files.keys()):
        parts = path.split('/')
        require(1 <= len(parts) <= 4 and parts[0] in ROOTS and
                all(re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,80}', p) for p in parts) and
                (len(parts) == 1 or '/'.join(parts[:-1]) in directories))
        if path in directories:
            require(path != 'config/filesystem-sources.json')
            uid, mode = directories[path], 0o700
        else:
            content, uid, mode = files[path]
            require(type(content) is bytes and len(content) <= MAX and type(mode) is int)
            if path == 'config/filesystem-sources.json':
                require(uid == 0 and mode == 0o640 and content == b'{"schemaVersion":1,"sources":[]}\n')
            else:
                require(mode in (0o600, 0o644))
            if mode == 0o644:
                require(path in ('config/images.lock.json', 'config/runtime-manifest.json', 'config/models.json',
                                 'config/mysql.cnf', 'config/mysqld.my', 'config/component_keyring_file.cnf',
                                 'config/rabbitmq.conf', 'config/redis/redis.conf', 'config/keycloak-start.sh',
                                 'config/prometheus.yml', 'config/prometheus-web.yml', 'config/otel.yml',
                                 'config/loki.yml', 'config/grafana-datasources.yml', 'config/squid.conf',
                                 'config/caddy.json') or
                        (parts[0] in ('tls', 'public-tls') and path.endswith('.crt')))
        require(type(uid) is int and uid in (0, 472, 999, 1000, 10001, 65534))
        result[path] = dict(uid=uid, gid=_gid(uid, mode), mode=format(mode, '04o'))
    return result


def presence(root):
    names = {name for name in (INTENT, READY, *ROOTS) if os.path.lexists(root / name)}
    require(not names or names == {INTENT, READY, *ROOTS})
    return bool(names)


def _identity(info, directory, uid, mode):
    require((stat.S_ISDIR(info.st_mode) if directory else
             stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX)
            and info.st_uid == uid and info.st_gid == _gid(uid, mode) and stat.S_IMODE(info.st_mode) == mode)
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size


@contextmanager
def _open(parent, name, flags, mount):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=parent)
    try:
        require(mount(fd) == mount(parent))
        yield fd
        require(mount(fd) == mount(parent) and os.path.samestat(
            os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)))
    finally:
        os.close(fd)


def _read(fd, name, uid, mode, mount):
    first = _identity(os.stat(name, dir_fd=fd, follow_symlinks=False), False, uid, mode)
    with _open(fd, name, os.O_RDONLY, mount) as child:
        require(_identity(os.fstat(child), False, uid, mode) == first)
        with os.fdopen(child, 'rb', closefd=False) as stream:
            raw = stream.read(MAX+1)
        require(len(raw) == first[-1] and _identity(os.fstat(child), False, uid, mode) == first)
    return raw


def _write(fd, name, content, uid, mode, mount):
    with _open(fd, name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mount) as child:
        with os.fdopen(child, 'wb', closefd=False) as stream:
            require(stream.write(content) == len(content))
            stream.flush()
        os.fchown(child, uid, _gid(uid, mode))
        os.fchmod(child, mode)
        os.fsync(child)
        require(_identity(os.fstat(child), False, uid, mode)[-1] == len(content))
    os.fsync(fd)


def _tree(fd, directories, files, mount, create=False, prefix=''):
    children = {path[len(prefix):] for path in directories.keys() | files.keys()
                if path.startswith(prefix) and '/' not in path[len(prefix):]}
    if prefix:
        require(set(os.listdir(fd)) == (set() if create else children))
    for name in sorted(children):
        relative = prefix + name
        if relative in files:
            content, uid, mode = files[relative]
            if create:
                _write(fd, name, content, uid, mode, mount)
            else:
                require(_read(fd, name, uid, mode, mount) == content)
            continue
        uid = directories[relative]
        if create:
            os.mkdir(name, 0o700, dir_fd=fd)
        with _open(fd, name, os.O_RDONLY | os.O_DIRECTORY, mount) as child:
            first = _identity(os.fstat(child), True, 0 if create else uid, 0o700)
            _tree(child, directories, files, mount, create, relative + '/')
            if create:
                os.fchown(child, uid, uid)
                os.fsync(child)
                _identity(os.fstat(child), True, uid, 0o700)
            else:
                require(_identity(os.fstat(child), True, uid, 0o700) == first)
        if create:
            os.fsync(fd)
    if prefix:
        require(set(os.listdir(fd)) == children)


def _completion(raw):
    return (hashlib.sha256(raw).hexdigest() + '\n').encode('ascii')


def verify(path, vault, engine, directories, files, proposal, *, broker_files=None):
    inventory(directories, files)
    with vault._directory(path) as (_, fd):
        raw = _read(fd, INTENT, 0, 0o600, vault._mount)
        require(_read(fd, READY, 0, 0o600, vault._mount) == _completion(raw))
        review = json.loads(raw)
        require(type(review) is dict and type(review['issuedAt']) is int and
                re.fullmatch('[a-f0-9]{64}', review['bootSha256']) and
                raw == engine.encode(proposal(review['issuedAt'], review['bootSha256'])))
        # Only the placement verifier may supply these separately approved
        # records. They are never service inputs and cannot be staged here.
        if broker_files is not None:
            prefix = 'config/runtime-layout'
            require(type(broker_files) is dict and set(broker_files) == {
                    prefix + '/' + name for name in ('intent.json', 'layout.json', 'confirmed.json')})
            require(prefix not in directories and prefix not in files and not files.keys() & broker_files.keys())
            for content, uid, mode in broker_files.values():
                require(type(content) is bytes and 0 < len(content) <= MAX and
                        type(uid) is int and uid == 0 and mode == 0o600)
            directories = {**directories, prefix: 0}
            files = {**files, **broker_files}
        _tree(fd, directories, files, vault._mount)
        require(_read(fd, INTENT, 0, 0o600, vault._mount) == raw and
                _read(fd, READY, 0, 0o600, vault._mount) == _completion(raw))


def stage(path, vault, directories, files, approved, guard):
    require(type(approved) is bytes and 0 < len(approved) <= MAX)
    inventory(directories, files)
    with vault._directory(path) as (root, fd):
        require(not presence(root))
        guard()
        vault._current(root, fd)
        require(not presence(root))
        # A partial tree requires IT intervention. Leave space for metadata,
        # both records and subsequent filesystem activity before starting.
        fs = os.fstatvfs(fd)
        entries = len(directories) + len(files) + 2
        needed = len(approved) + sum(len(item[0]) for item in files.values())
        require(fs.f_frsize > 0 and fs.f_bavail * fs.f_frsize >=
                needed + entries * max(fs.f_bsize, fs.f_frsize) + (16 << 20))
        require(fs.f_favail >= entries + 16)
        _write(fd, INTENT, approved, 0, 0o600, vault._mount)
        require(_read(fd, INTENT, 0, 0o600, vault._mount) == approved)
        _tree(fd, directories, files, vault._mount, create=True)
        guard()
        vault._current(root, fd)
        _tree(fd, directories, files, vault._mount)
        require(_read(fd, INTENT, 0, 0o600, vault._mount) == approved)
        _write(fd, READY, _completion(approved), 0, 0o600, vault._mount)
