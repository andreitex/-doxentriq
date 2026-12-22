"""Host-bound credentials for the already verified owner data mount, Linux only."""
import base64
import binascii
from contextlib import contextmanager
import os
from pathlib import Path
import re
import stat
import subprocess

FILENAME = 'owner-configuration.cred'
PLAIN_LIMIT = 256 * 1024
SEALED_LIMIT = 512 * 1024
# CRED_AES256_GCM_BY_HOST in systemd src/shared/creds-util.h. In particular
# the service also supports a keyless format, which must never be accepted.
_HOST_KEY = bytes.fromhex('5a1c6a86df9d4096b1d5a65e0862f19a')


def _require(ok):
    if not ok:
        raise ValueError('Owner credential protection or identity check failed.')


def _check_envelope(data):
    _require(type(data) is bytes and 0 < len(data) <= SEALED_LIMIT)
    compact = data.replace(b'\n', b'')
    try:
        payload = base64.b64decode(compact, validate=True)
    except binascii.Error:
        raise ValueError('Invalid owner credential format.') from None
    _require(len(payload) >= 64 and payload.startswith(_HOST_KEY) and base64.b64encode(payload) == compact)


def _transport(name, data, encrypt):
    _require(type(name) is str and re.fullmatch(r'doxentriq-[a-f0-9]{64}', name))
    args = ['encrypt', '--with-key=host'] if encrypt else ['decrypt', '--newline=no']
    try:
        result = subprocess.run(
            ['/usr/bin/systemd-creds', *args, '--name=' + name, '-', '-'],
            input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd='/', close_fds=True, timeout=30, check=False,
            env={'PATH': '/usr/bin:/bin', 'HOME': '/', 'LC_ALL': 'C', 'SYSTEMD_CREDENTIAL_VALIDATE_NAME': '1'})
    except (OSError, subprocess.SubprocessError):
        # A timeout exception may contain a partial plaintext output.
        pass
    else:
        if result.returncode == 0:
            return result.stdout
    raise ValueError('The host credential service could not process owner settings.')


def seal(name, raw):
    """Encrypt via the local systemd host key and prove exact recoverability."""
    _require(type(raw) is bytes and 0 < len(raw) <= PLAIN_LIMIT)
    encrypted = _transport(name, raw, True)
    _require(unseal(name, encrypted) == raw)
    return encrypted


def unseal(name, encrypted):
    """The caller must also validate the recovered installation and release bindings."""
    _check_envelope(encrypted)
    raw = _transport(name, encrypted, False)
    _require(type(raw) is bytes and 0 < len(raw) <= PLAIN_LIMIT)
    return raw


def _mount(fd):
    # st_dev alone does not distinguish a bind mount of another file on XFS.
    with open(f'/proc/self/fdinfo/{fd}', 'rb') as info:
        found = re.findall(rb'^mnt_id:\s*([0-9]+)$', info.read(4096), re.M)
    _require(len(found) == 1)
    return found[0]


def _root(path):
    flags = os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        for part in path.parts[1:]:
            info = os.fstat(fd)
            _require(info.st_uid == 0 and not info.st_mode & 0o022)
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        _require(info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700)
        return fd
    except BaseException:
        os.close(fd)
        raise


def _current(path, fd):
    other = _root(path)
    try:
        _require(os.path.samestat(os.fstat(fd), os.fstat(other)) and _mount(fd) == _mount(other))
    finally:
        os.close(other)


@contextmanager
def _directory(path):
    path = Path(path)
    _require(os.geteuid() == 0 and path.anchor == '/' and len(path.parts) >= 3
             and '..' not in path.parts and path.name == FILENAME)
    fd = _root(path.parent)
    try:
        yield path.parent, fd
        _current(path.parent, fd)
    finally:
        os.close(fd)


def _file(info, links):
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
             and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == links
             and 0 < info.st_size <= SEALED_LIMIT)
    return (info.st_dev, info.st_ino, info.st_size, info.st_ctime_ns, info.st_mtime_ns)


def _read(directory, expected=None):
    before = _file(os.stat(FILENAME, dir_fd=directory, follow_symlinks=False), 1)
    _require(expected is None or expected == before)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(FILENAME, flags, dir_fd=directory)
    try:
        _require(_mount(fd) == _mount(directory) and _file(os.fstat(fd), 1) == before)
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(SEALED_LIMIT + 1)
        _require(len(data) == before[2] and _file(os.fstat(fd), 1) == before
                 and _file(os.stat(FILENAME, dir_fd=directory, follow_symlinks=False), 1) == before)
        _check_envelope(data)
        return data
    finally:
        os.close(fd)


def read(path):
    """Return bounded ciphertext only. The caller verifies the encrypted mount first."""
    with _directory(path) as (_, directory):
        return _read(directory)


def publish(path, encrypted):
    """Commit ciphertext exactly once. Preserve a linked file on any sync or readback failure."""
    _check_envelope(encrypted)
    with _directory(path) as (parent, directory):
        fd = os.open('.', os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=directory)
        try:
            _require(_mount(fd) == _mount(directory))
            with os.fdopen(fd, 'wb', closefd=False) as stream:
                _require(stream.write(encrypted) == len(encrypted))
                stream.flush()
            os.fsync(fd)
            _require(_file(os.fstat(fd), 0)[2] == len(encrypted))
            _current(parent, directory)
            os.link(f'/proc/self/fd/{fd}', FILENAME, dst_dir_fd=directory, follow_symlinks=True)
            os.fsync(directory)
            _require(_read(directory, _file(os.fstat(fd), 1)) == encrypted)
        finally:
            os.close(fd)
