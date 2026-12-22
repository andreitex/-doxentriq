"""Prepare empty service bind mounts on a verified private volume, before first startup.

The caller holds the installation lock, verifies the complete staged inputs and
supplies the reviewed Redis seed. Never adopt populated directories, repair an
interrupted placement or run this against a started installation. The existing
runtime/builds mount and broker placement have their own storage contract.
"""
import json
import os
import re


INTENT = 'owner-data.intent.json'
READY = 'owner-data.ready'
SEED = 'redis/users.acl'
REGISTRY = 'registry/docker'
_OWNERS = {
    'platform': 10001, 'workspaces': 10001, 'caddy': 10001, 'caddy-config': 10001,
    'caddy-admin': 10001, 'loki': 10001, 'logs': 10001, 'otel-offsets': 10001,
    'mysql': 999, 'mysql-keyring': 999, 'redis': 999, 'rabbitmq': 999, 'prometheus': 65534,
    'registry': 0, 'acme': 0, 'security': 0, 'security-cache': 0, 'imports': 0,
}


def require(ok):
    if not ok:
        raise ValueError('Service storage is incomplete, already in use or differs from the approved layout. '
                         'Preserve the volume for IT review. Do not reinitialize it.')


def inventory(profile):
    """Public first-start layout, without file contents or password hashes."""
    require(type(profile) is str and profile in ('core', 'full'))
    owners = dict(_OWNERS)
    if profile == 'full':
        owners['grafana'] = 472
    result = {}
    for name, uid in sorted(owners.items()):
        # The broker reads these two root-owned mounts as an unprivileged user.
        mode = '0755' if name in ('imports', 'security-cache') else (
            '0750' if name in ('logs', 'otel-offsets') else '0700')
        result[name] = dict(uid=uid, gid=uid, mode=mode)
    result[REGISTRY] = dict(uid=0, gid=0, mode='0700')
    result[SEED] = dict(uid=999, gid=999, mode='0600')
    return result


def _found(root, expected):
    reserved = expected | {'grafana', READY, 'owner-seed.intent.json', 'owner-seed.ready'}
    with os.scandir(root) as entries:
        return {item.name for item in entries if item.name in reserved}


def presence(root, profile):
    """Only absence or a complete set may proceed. Verification is separate."""
    expected = (set(inventory(profile)) - {SEED, REGISTRY}) | {INTENT, READY}
    found = _found(root, expected)
    require(not found or found == expected)
    return bool(found)


def _review(raw, profile, layout, limit):
    require(type(raw) is bytes and 0 < len(raw) <= limit)
    plan = json.loads(raw)
    require(type(plan) is dict and plan.get('layout') == layout and plan.get('monitoringProfile') == profile
            and plan.get('scope') == 'OWNER_DATA_PREPARATION' and plan.get('action') == 'prepare-data'
            and plan.get('startsServices') is False and plan.get('deletesData') is False
            and type(plan.get('issuedAt')) is int and type(plan.get('bootSha256')) is str
            and re.fullmatch('[a-f0-9]{64}', plan['bootSha256']))
    require(all(type(row['uid']) is type(row['gid']) is int for row in plan['layout'].values()))
    return plan


def _inputs(fd, vault, projection, profile, acl):
    """Bind the receipt to the exact staged inputs. Copy only the caller's verified bytes."""
    require(type(acl) is bytes and 0 < len(acl) <= 16384)
    intent = projection._read(fd, projection.INTENT, 0, 0o600, vault._mount)
    ready = projection._read(fd, projection.READY, 0, 0o600, vault._mount)
    require(ready == projection._completion(intent))
    plan = json.loads(intent)
    require(type(plan) is dict and plan.get('scope') == 'OWNER_STAGE_INPUTS'
            and plan.get('action') == 'stage-inputs' and plan.get('monitoringProfile') == profile)
    flags = os.O_RDONLY | os.O_DIRECTORY
    with projection._open(fd, 'config', flags, vault._mount) as config:
        projection._identity(os.fstat(config), True, 0, 0o700)
        with projection._open(config, 'redis', flags, vault._mount) as redis:
            projection._identity(os.fstat(redis), True, 999, 0o700)
            require(projection._read(redis, 'users.acl', 999, 0o600, vault._mount) == acl)
    return ready


def _children(fd, expected=None):
    # Stop at the first unexpected entry, even on a large existing database.
    with os.scandir(fd) as entries:
        if expected is not None:
            row = next(entries, None)
            require(row is not None and row.name == expected)
        require(next(entries, None) is None)


def _tree(fd, layout, acl, vault, projection, *, create=False, inspect_registry=None):
    require(not create or inspect_registry is None)
    identities = {}
    for name, meta in layout.items():
        if name in (SEED, REGISTRY):
            continue
        if create:
            os.mkdir(name, 0o700, dir_fd=fd)
        with projection._open(fd, name, os.O_RDONLY | os.O_DIRECTORY, vault._mount) as child:
            uid, mode = meta['uid'], int(meta['mode'], 8)
            if create:
                projection._identity(os.fstat(child), True, 0, 0o700)
                _children(child)
                if name == 'redis':
                    projection._write(child, 'users.acl', acl, 999, 0o600, vault._mount)
                if name == 'registry':
                    # Distribution writes below this child. Create it inside the
                    # approved parent before recording the parent's identity.
                    os.mkdir('docker', 0o700, dir_fd=child)
                    with projection._open(child, 'docker', os.O_RDONLY | os.O_DIRECTORY, vault._mount) as payload:
                        projection._identity(os.fstat(payload), True, 0, 0o700)
                        _children(payload)
                        os.fsync(payload)
                os.fchown(child, uid, uid)
                os.fchmod(child, mode)
                os.fsync(child)
            before = projection._identity(os.fstat(child), True, uid, mode)
            _children(child, {'redis': 'users.acl', 'registry': 'docker'}.get(name))
            if name == 'registry':
                with projection._open(child, 'docker', os.O_RDONLY | os.O_DIRECTORY, vault._mount) as payload:
                    recorded = projection._identity(os.fstat(payload), True, 0, 0o700)
                    if inspect_registry is None:
                        _children(payload)
                    else:
                        inspect_registry(child)
                    require(projection._identity(os.fstat(payload), True, 0, 0o700) == recorded)
                    identities[REGISTRY] = recorded[1:3]
            if name == 'redis':
                require(projection._read(child, 'users.acl', 999, 0o600, vault._mount) == acl)
                info = os.stat('users.acl', dir_fd=child, follow_symlinks=False)
                identities[SEED] = projection._identity(info, False, 999, 0o600)[1:3]
            require(projection._identity(os.fstat(child), True, uid, mode) == before)
            # Device numbers may change after a reboot. The caller verifies the
            # encrypted volume, and each open verifies the current mount ID.
            identities[name] = before[1:3]  # inode and ctime in nanoseconds
        if create:
            os.fsync(fd)
    return identities


def _completion(projection, approved, inputs, identities):
    records = json.dumps(identities, sort_keys=True, separators=(',', ':')).encode('ascii')
    return projection._completion(projection._completion(approved) + inputs + records)


def stage(path, vault, projection, profile, acl, approved, guard):
    layout = inventory(profile)
    _review(approved, profile, layout, projection.MAX)
    with vault._directory(path) as (root, fd):
        require(projection.presence(root) and not presence(fd, profile))
        inputs = _inputs(fd, vault, projection, profile, acl)
        guard()
        vault._current(root, fd)
        require(not presence(fd, profile) and _inputs(fd, vault, projection, profile, acl) == inputs)
        fs = os.fstatvfs(fd)
        entries = len(layout) + 2
        needed = len(approved) + len(acl) + entries * max(fs.f_bsize, fs.f_frsize) + (16 << 20)
        require(fs.f_frsize > 0 and fs.f_bavail * fs.f_frsize >= needed and fs.f_favail >= entries + 16)
        projection._write(fd, INTENT, approved, 0, 0o600, vault._mount)
        require(projection._read(fd, INTENT, 0, 0o600, vault._mount) == approved)
        created = _tree(fd, layout, acl, vault, projection, create=True)
        guard()
        vault._current(root, fd)
        pending = (set(layout) - {SEED, REGISTRY}) | {INTENT}
        require(projection.presence(root) and _found(fd, pending) == pending
                and _inputs(fd, vault, projection, profile, acl) == inputs
                and _tree(fd, layout, acl, vault, projection) == created
                and projection._read(fd, INTENT, 0, 0o600, vault._mount) == approved)
        receipt = _completion(projection, approved, inputs, created)
        projection._write(fd, READY, receipt, 0, 0o600, vault._mount)
        require(presence(fd, profile) and projection._read(fd, READY, 0, 0o600, vault._mount) == receipt)


def _snapshot(fd, vault, projection, engine, profile, acl, proposal, *, inspect_registry=None, original=None):
    """Check the initial data receipt. Only the verified registry can change its child's ctime."""
    layout = inventory(profile)
    raw = projection._read(fd, INTENT, 0, 0o600, vault._mount)
    plan = _review(raw, profile, layout, projection.MAX)
    require(raw == engine.encode(proposal(plan['issuedAt'], plan['bootSha256'])))
    inputs = _inputs(fd, vault, projection, profile, acl)
    observed = _tree(fd, layout, acl, vault, projection, inspect_registry=inspect_registry)
    inode, changed = observed[REGISTRY]
    if inspect_registry is not None:
        require(type(original) is list and len(original) == 2 and all(type(i) is int for i in original)
                and original[0] == inode)
        observed[REGISTRY] = tuple(original)
    receipt = projection._read(fd, READY, 0, 0o600, vault._mount)
    require(receipt == _completion(projection, raw, inputs, observed))
    require(projection._read(fd, INTENT, 0, 0o600, vault._mount) == raw)
    return receipt, [inode, changed]


def verify(path, vault, projection, engine, profile, acl, proposal):
    """Read-only pre-start check against the original review and service inputs."""
    with vault._directory(path) as (root, fd):
        require(projection.presence(root) and presence(fd, profile))
        _snapshot(fd, vault, projection, engine, profile, acl, proposal)
        require(presence(fd, profile))
