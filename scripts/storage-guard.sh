#!/usr/bin/env bash
set -Eeuo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib.sh"
load_installation
[[ $(wc -l < /proc/swaps) -le 1 ]] || die 'Swap must remain disabled before service startup.'
[[ $(findmnt -n -o FSTYPE --target "$DATA_DIR") = xfs ]] || die 'Expected encrypted XFS storage is unavailable.'
xfs_quota -x -c 'state -p' "$DATA_DIR" | grep -q 'Enforcement: ON' || die 'Kernel project quota enforcement is unavailable.'
mountpoint -q /var/log/journal || die 'Encrypted persistent journal is not mounted.'

# ExecStartPre runs before either daemon can report its effective configuration.
# Keep this check self-contained, including when the storage fault probe holds
# only authenticated copies of this guard and lib.sh outside the hidden mount.
engine_python -I -B -S - "$DATA_DIR" "$@" <<'DOXENTRIQ_ENGINE_STORAGE'
import json
import os
from pathlib import PurePosixPath
import stat
import sys

JOURNAL = '/var/log/journal'
SOCKET = '/run/containerd/containerd.sock'

class Refused(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise Refused(message)

def directory(path):
    # Inspect every component without following a symlink.
    current = PurePosixPath('/')
    for part in PurePosixPath(path).parts:
        current /= part
        info = os.lstat(str(current))
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'Storage or configuration directory is linked or unprotected.')
    return info

def configuration(path):
    directory(str(PurePosixPath(path).parent))
    def identity(info):
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                and info.st_nlink == 1 and not info.st_mode & 0o022 and 0 < info.st_size <= 65536,
                'Engine configuration is unprotected or has an invalid size.')
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    before = identity(os.lstat(path))
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        raw = os.read(fd, 65537)
        require(len(raw) == before[2] and before == identity(os.fstat(fd)) == identity(os.lstat(path)),
                'Engine configuration changed during startup.')
        return raw.decode('utf-8')
    finally:
        os.close(fd)

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Docker configuration has a duplicate setting.')
        result[key] = value
    return result

def invalid_constant(_):
    raise Refused('Docker configuration contains invalid JSON.')

def canonical_keys(settings, names):
    # Avoid ambiguous aliases in engines that match fields case-insensitively.
    return type(settings) is dict and all(key in names or key.casefold() not in names for key in settings)

def exists(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return False
    return True


def owner_labels(docker):
    # The community engine installs this guard under its own required
    # directory. Leave separately managed daemon profiles independent.
    if exists('/etc/autosoft/engine') and (exists('/etc/rocky-release') or exists('/sys/fs/selinux/enforce')):
        require(docker.get('selinux-enabled') is True, 'Docker SELinux isolation must be enabled.')
        with open('/sys/fs/selinux/enforce', 'rb') as current:
            require(current.read(8).strip() == b'1', 'SELinux must remain enforcing.')


def configs(data):
    try:
        import tomllib
    except ImportError:
        raise Refused('Engine storage checks require the approved Python 3.11+ TOML decoder.') from None
    docker = json.loads(configuration('/etc/docker/daemon.json'), object_pairs_hook=unique,
                        parse_constant=invalid_constant)
    require(canonical_keys(docker, {'data-root', 'log-driver', 'containerd', 'runtimes', 'live-restore', 'selinux-enabled'})
            and docker.get('data-root') == data + '/docker'
            and docker.get('log-driver') == 'journald' and docker.get('containerd', SOCKET) == SOCKET,
            'Check the Docker data root, journal driver and containerd socket.')
    owner_labels(docker)
    # A name alone does not establish which binary will run generated code.
    # Only the installer registers custom runtimes on this dedicated VM.
    require(docker.get('live-restore') is False and docker.get('runtimes') == {
                'runsc': {'path': '/usr/local/bin/runsc', 'runtimeArgs': ['--platform=systrap']}},
            'Restore the approved gVisor runtime and disable Docker live restore.')
    engine = tomllib.loads(configuration('/etc/containerd/config.toml'))
    grpc = engine.get('grpc', {})
    require(canonical_keys(engine, {'root', 'state', 'imports', 'grpc'}) and canonical_keys(grpc, {'address'})
            and engine.get('root') == data + '/containerd' and engine.get('state', '/run/containerd') == '/run/containerd'
            and engine.get('imports', []) == [] and grpc.get('address', SOCKET) == SOCKET,
            'Check the containerd root, state, imports and socket.')

def storage(data, quota_service):
    path = PurePosixPath(data)
    require(data.startswith('/srv/') and str(path) == data and '..' not in path.parts,
            'Invalid encrypted data directory.')
    mapper = os.stat('/dev/mapper/autosoft-data')
    base = directory(data)
    require(stat.S_ISBLK(mapper.st_mode) and base.st_dev == mapper.st_rdev,
            'Encrypted data directory is on an unexpected device.')
    for name in ('docker', 'containerd'):
        info = directory(data + '/' + name)
        require(info.st_dev == base.st_dev and info.st_gid == 0,
                'Engine storage directory is outside encrypted storage or has the wrong group.')
    journal, mounted = directory(data + '/journal'), directory(JOURNAL)
    require(journal.st_dev == mounted.st_dev == base.st_dev and journal.st_ino == mounted.st_ino,
            'Persistent journal is not bound to the encrypted journal directory.')
    # A bind over an engine directory can retain the same device number.
    targets = {data + '/' + name for name in ('docker', 'containerd', 'journal')}
    # ProtectSystem=strict applies to the quota service's ExecStartPre too.
    # Require its private read-only view, never accept that view for engines.
    root_access = b'ro' if quota_service else b'rw'
    expected = {data: (b'/', root_access), JOURNAL: (b'/journal', root_access)}
    if quota_service:
        for suffix in ('/quota', '/runtime/storage'):
            info = directory(data + suffix)
            require(info.st_dev == base.st_dev and info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
                    'Quota service write directory is not protected on the encrypted volume.')
            expected[data + suffix] = (suffix.encode(), b'rw')
        runtime = directory('/run/autosoft')
        require(runtime.st_gid in (0, 10001) and stat.S_IMODE(runtime.st_mode) == 0o750
                and not os.statvfs('/run/autosoft').f_flag & os.ST_RDONLY,
                'Quota service socket directory is unavailable or read-only.')
    seen = set()
    with open('/proc/self/mountinfo', 'rb') as table:
        raw = table.read(1048577)
    require(0 < len(raw) <= 1048576 and raw.endswith(b'\n'), 'Mount inventory is incomplete.')
    for row in raw.splitlines():
        fields = row.split()
        require(len(fields) >= 10, 'Mount inventory is incomplete.')
        target = os.fsdecode(fields[4])
        require(target not in targets, 'Unexpected mount over an engine or journal directory.')
        if target in expected:
            root, access = expected[target]
            options = set(fields[5].split(b','))
            require(target not in seen and root == fields[3] and fields[-3] == b'xfs'
                    and {b'nosuid', b'nodev'} <= options and options & {b'ro', b'rw'} == {access},
                    'Check the encrypted directory mount roots and access modes.')
            seen.add(target)
    require(seen == expected.keys(), 'Missing required encrypted directory mount.')

def main(data, *args):
    try:
        require(args in ((), ('--quota-service',)), 'Unknown storage guard profile.')
        storage(data, bool(args))
        configs(data)
    except Refused as error:
        sys.exit('ERROR: Engine startup refused. ' + str(error))
    except (OSError, ValueError, RecursionError, OverflowError):
        sys.exit('ERROR: Engine startup refused. Check storage paths and both engine configuration files.')

if __name__ == '__main__':
    main(*sys.argv[1:])
DOXENTRIQ_ENGINE_STORAGE
