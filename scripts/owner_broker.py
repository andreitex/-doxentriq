"""First placement of empty broker storage under the owner installation lock.

The caller verifies the sealed inputs, owner-data storage and approval before
and after placement. The trusted runtime layout owns its three records. Only
verified records may be added to the projection's read-only tree comparison.
"""
import json
import os
import re
import stat


INTENT = 'owner-broker.intent.json'
READY = 'owner-broker.ready'
DATA = 'owner-data.ready'
BASE = 'config/runtime-layout'
RECORDS = ('intent.json', 'layout.json', 'confirmed.json')
DIRECTORY = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0)
LIMIT = 2 << 30


def require(ok):
    if not ok:
        raise ValueError('Broker storage is incomplete, in use or different from the approved layout. '
                         'Preserve the volume for IT review. Do not initialize it again.')


def inventory(layout):
    """Public review. runtime/builds is an existing mount and is never recreated."""
    names = layout.BROKER_DIRECTORIES
    require(type(names) is tuple and 1 <= len(names) <= 48 and len(set(names)) == len(names)
            and {'artifacts', 'builds', 'repository'} <= set(names) and 'storage' not in names
            and all(type(n) is str and re.fullmatch('[a-z][a-z0-9-]{0,63}', n) for n in names))
    result = {'runtime/' + n: dict(uid=10001, gid=10001, mode='0700') for n in names}
    for path in ('runtime/storage', BASE):
        result[path] = dict(uid=0, gid=0, mode='0700')
    for name in RECORDS:
        result[BASE + '/' + name] = dict(uid=0, gid=0, mode='0600')
    return dict(sorted(result.items()))


def _names(fd, expected):
    remaining = set(expected)
    with os.scandir(fd) as entries:
        for item in entries:
            require(item.name in remaining)
            remaining.remove(item.name)
    require(not remaining)


def presence(root):
    """Bounded, non-authorizing probe. Reject partial markers and preexisting layouts."""
    def found(path, directory, mode, uid=0):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return False
        require((stat.S_ISDIR(info.st_mode) if directory else
                 stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 2 << 20)
                and info.st_uid == info.st_gid == uid and stat.S_IMODE(info.st_mode) == mode)
        return True

    def exact(path, expected):
        fd = os.open(path, DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            _names(fd, expected)
            require(os.path.samestat(os.fstat(fd), path.lstat()))
        finally:
            os.close(fd)

    require(found(root, True, 0o700))
    present = found(root/INTENT, False, 0o600)
    require(found(root/READY, False, 0o600) == present)
    require((found(root/'config', True, 0o700) and found(root/BASE, True, 0o700)) == present)
    runtime = found(root/'runtime', True, 0o755)
    if runtime:
        require(found(root/'runtime/builds', True, 0o700, 10001))
    if present:
        require(runtime and found(root/'runtime/storage', True, 0o700))
        require(all(found(root/BASE/name, False, 0o600) for name in RECORDS))
        exact(root/BASE, RECORDS)
    elif runtime:
        exact(root/'runtime', {'builds'})
    return present


def _review(raw, profile, layout, limit):
    require(type(raw) is bytes and 0 < len(raw) <= limit and profile in ('core', 'full'))
    plan = json.loads(raw)
    canonical = json.dumps(plan, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n'
    require(raw == canonical.encode('ascii') and type(plan) is dict and plan.get('scope') == 'OWNER_BROKER_PREPARATION'
            and plan.get('action') == 'prepare-broker' and plan.get('monitoringProfile') == profile
            and plan.get('layout') == inventory(layout)
            and all(type(row['uid']) is type(row['gid']) is int for row in plan['layout'].values())
            and plan.get('startsServices') is False and plan.get('deletesData') is False
            and type(plan.get('issuedAt')) is int and type(plan.get('bootSha256')) is str
            and re.fullmatch('[a-f0-9]{64}', plan['bootSha256']))
    return plan


def _data(fd, vault, projection):
    raw = projection._read(fd, DATA, 0, 0o600, vault._mount)
    require(re.fullmatch(rb'[a-f0-9]{64}\n', raw))
    return raw


def _builds(parent, vault, projection):
    # This one directory crosses a mount boundary. The trusted layout also
    # checks the exact target, tmpfs type, mount options and numeric owners.
    fd = os.open('builds', DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        mount = vault._mount(fd)
        first = projection._identity(os.fstat(fd), True, 10001, 0o700)
        fs = os.fstatvfs(fd)
        require(mount != vault._mount(parent) and fs.f_blocks * fs.f_frsize == LIMIT)
        _names(fd, ())
        require(vault._mount(fd) == mount and projection._identity(os.fstat(fd), True, 10001, 0o700)
                == first == projection._identity(os.stat('builds', dir_fd=parent, follow_symlinks=False),
                                                True, 10001, 0o700))
        return mount, first
    finally:
        os.close(fd)


def _snapshot(fd, vault, projection, layout, placed):
    """Keep transient mount identity for this check only, never across boots."""
    records, permanent = {}, {}
    with projection._open(fd, 'config', DIRECTORY, vault._mount) as config:
        config_id = projection._identity(os.fstat(config), True, 0, 0o700)
        if placed:
            with projection._open(config, 'runtime-layout', DIRECTORY, vault._mount) as base:
                before = projection._identity(os.fstat(base), True, 0, 0o700)
                _names(base, RECORDS)
                for name in RECORDS:
                    raw = projection._read(base, name, 0, 0o600, vault._mount)
                    require(0 < len(raw) <= 65536)
                    path = BASE + '/' + name
                    records[path] = (raw, 0, 0o600)
                    info = os.stat(name, dir_fd=base, follow_symlinks=False)
                    permanent[path] = projection._identity(info, False, 0, 0o600)[1:3]
                require(before == projection._identity(os.fstat(base), True, 0, 0o700))
        else:
            with os.scandir(config) as entries:
                for i, entry in enumerate(entries):
                    require(i < 320 and entry.name != 'runtime-layout')
        require(config_id == projection._identity(os.fstat(config), True, 0, 0o700))
    with projection._open(fd, 'runtime', DIRECTORY, vault._mount) as runtime:
        runtime_id = projection._identity(os.fstat(runtime), True, 0, 0o755)
        expected = set(layout.BROKER_DIRECTORIES) | {'storage'} if placed else {'builds'}
        _names(runtime, expected)
        builds = _builds(runtime, vault, projection)
        for name in sorted(expected - {'builds'}):
            uid = 0 if name == 'storage' else 10001
            with projection._open(runtime, name, DIRECTORY, vault._mount) as child:
                before = projection._identity(os.fstat(child), True, uid, 0o700)
                _names(child, ())
                require(before == projection._identity(os.fstat(child), True, uid, 0o700))
                permanent['runtime/' + name] = before[1:3]
        require(runtime_id == projection._identity(os.fstat(runtime), True, 0, 0o755))
    return (config_id[:2], runtime_id[:2], builds), records, permanent


def _checked(result, changed):
    require(type(result) is dict and result.get('scope') == 'RUNTIME_PLACEMENT_ONLY'
            and result.get('status') == 'verified' and result.get('changed') is changed
            and result.get('backupReady') is False)


def _completion(projection, approved, data, snapshot):
    _, records, permanent = snapshot
    digests = {name: projection._completion(raw).decode('ascii') for name, (raw, _, _) in records.items()}
    bound = json.dumps([digests, permanent], sort_keys=True, separators=(',', ':')).encode('ascii')
    return projection._completion(projection._completion(approved) + data + bound)


def stage(path, vault, projection, layout, profile, approved, guard):
    _review(approved, profile, layout, projection.MAX)
    with vault._directory(path) as (root, fd):
        require(projection.presence(root) and not presence(root))
        data = _data(fd, vault, projection)
        before = _snapshot(fd, vault, projection, layout, False)
        guard({})
        vault._current(root, fd)
        require(not presence(root) and _data(fd, vault, projection) == data)
        fs = os.fstatvfs(fd)
        entries = len(inventory(layout)) + 2
        require(fs.f_frsize > 0 and fs.f_favail >= entries + 16
                and fs.f_frsize * fs.f_bavail >= len(approved) + entries * max(fs.f_bsize, 65536) + (16 << 20))
        target = root/'runtime/builds'
        require(layout.validate_build_mount(layout.builds_proof(target)) ==
                dict(target=str(target), filesystem='tmpfs', maximumBytes=LIMIT,
                     uid=10001, gid=10001, mode=0o700, nosuid=True, nodev=True))
        require(_snapshot(fd, vault, projection, layout, False) == before)
        projection._write(fd, INTENT, approved, 0, 0o600, vault._mount)
        require(projection._read(fd, INTENT, 0, 0o600, vault._mount) == approved)
        require(_snapshot(fd, vault, projection, layout, False) == before)
        _checked(layout.prepare(root), True)
        placed = _snapshot(fd, vault, projection, layout, True)
        require(placed[0] == before[0])
        guard(dict(placed[1]))
        vault._current(root, fd)
        _checked(layout.verify(root), False)
        require(projection.presence(root) and _data(fd, vault, projection) == data
                and _snapshot(fd, vault, projection, layout, True) == placed
                and projection._read(fd, INTENT, 0, 0o600, vault._mount) == approved)
        receipt = _completion(projection, approved, data, placed)
        projection._write(fd, READY, receipt, 0, 0o600, vault._mount)
        require(presence(root) and projection._read(fd, READY, 0, 0o600, vault._mount) == receipt)
        return placed[1]


def verify(path, vault, projection, engine, layout, profile, proposal):
    """Verify the original approval and return only the three protected layout files."""
    with vault._directory(path) as (root, fd):
        require(projection.presence(root) and presence(root))
        raw = projection._read(fd, INTENT, 0, 0o600, vault._mount)
        plan = _review(raw, profile, layout, projection.MAX)
        require(raw == engine.encode(proposal(plan['issuedAt'], plan['bootSha256'])))
        data = _data(fd, vault, projection)
        placed = _snapshot(fd, vault, projection, layout, True)
        receipt = _completion(projection, raw, data, placed)
        require(projection._read(fd, READY, 0, 0o600, vault._mount) == receipt)
        _checked(layout.verify(root), False)
        require(_snapshot(fd, vault, projection, layout, True) == placed
                and projection._read(fd, INTENT, 0, 0o600, vault._mount) == raw
                and projection._read(fd, READY, 0, 0o600, vault._mount) == receipt
                and _data(fd, vault, projection) == data and presence(root))
        return placed[1]
