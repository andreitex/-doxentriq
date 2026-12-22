"""Read-only check of a stopped Distribution registry after initial mirroring.

The trusted caller holds the installation lock, has stopped all writers and
verified the encrypted volume, the original directory identity and the exact
approved mirrors. Expected values are verified owner_mirror_source.open_image
results, never a list discovered on disk. This format is only for the initial
seed, before any application images are published. Never adopt or repair data.
"""
import hashlib
import json
import os
import re
import stat
import time


_TARGET = re.compile(r'registry:5000/(base/(?:node|python)|connectors/(?:samba|filesystem))@(sha256:[0-9a-f]{64})')
_DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
_PREFIX = 'docker/registry/v2/'
_META = 2 << 20


def _check(ok):
    if not ok:
        raise ValueError('Invalid registry storage.')


def _unique(items):
    result = {}
    for key, value in items:
        _check(key not in result)
        result[key] = value
    return result


def _descriptors(raw, blobs):
    _check(type(blobs) is tuple and 2 <= len(blobs) <= 129)
    value = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique, parse_constant=lambda _: _check(False))
    _check(type(value) is dict and type(value['schemaVersion']) is int and value['schemaVersion'] == 2
           and type(value['layers']) is list and len(value['layers']) + 1 == len(blobs))
    total = 0
    for i, (entry, pair) in enumerate(zip([value['config'], *value['layers']], blobs)):
        _check(type(entry) is dict and type(pair) is tuple and len(pair) == 2)
        digest, size = pair
        _check(type(digest) is str and _DIGEST.fullmatch(digest) and entry['digest'] == digest
               and type(entry['size']) is type(size) is int and entry['size'] == size
               and 0 < size <= (2 << 30 if i else _META))
        if i:
            total += size
            _check(total <= 6 << 30 and digest != blobs[0][0])
        yield digest, size


def _layout(expected):
    _check(type(expected) is dict and 1 <= len(expected) <= 8)
    tree = {}
    uploads = set()

    def add(path, record):
        current = tree
        *dirs, name = (_PREFIX + path).split('/')
        for part in dirs:
            current = current.setdefault(part, {})
        _check(current.setdefault(name, record) == record)

    def blob(digest, size):
        key = digest[7:]
        add('blobs/sha256/' + key[:2] + '/' + key + '/data', (size, key))

    def link(path, digest):
        raw = digest.encode('ascii')
        add(path + '/link', (len(raw), hashlib.sha256(raw).hexdigest()))

    for target, content in expected.items():
        match = _TARGET.fullmatch(target)
        _check(match)
        repo, digest = match.groups()
        key = digest[7:]
        raw = content.manifest
        _check(type(raw) is bytes and 0 < len(raw) <= _META and hashlib.sha256(raw).hexdigest() == key)
        blob(digest, len(raw))
        root = 'repositories/' + repo + '/'
        uploads.add(_PREFIX + root + '_uploads')
        for child, size in _descriptors(raw, content.blobs):
            _check(child != digest)
            blob(child, size)
            link(root + '_layers/sha256/' + child[7:], child)
        base = root + '_manifests/'
        link(base + 'revisions/sha256/' + key, digest)
        tag = base + 'tags/approved-' + key + '/'
        link(tag + 'current', digest)
        link(tag + 'index/sha256/' + key, digest)
    return tree, uploads


def _identity(info, directory, private):
    _check(info.st_uid == info.st_gid == 0)
    if directory:
        modes = (0o700,) if private else (0o700, 0o750, 0o755)
        _check(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) in modes)
    else:
        _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
               and stat.S_IMODE(info.st_mode) in (0o600, 0o640, 0o644))
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size


def _digest(fd, size):
    check = hashlib.sha256()
    remaining = size
    while remaining:
        raw = os.read(fd, min(remaining, 1 << 20))
        _check(raw)
        remaining -= len(raw)
        check.update(raw)
    _check(not os.read(fd, 1))
    return check.hexdigest()


def _inspect(fd, tree, uploads, vault, projection, *, read, flush=False):
    identities = {}
    files = 0
    mount = vault._mount(fd)

    def visit(parent, path, required):
        nonlocal files
        seen = set()
        with os.scandir(parent) as entries:
            for entry in entries:
                name = entry.name
                key = path + name
                # Registry garbage collection may leave the empty upload parent.
                _check(name not in seen and (name in required or key in uploads))
                seen.add(name)
                node = required.get(name, {})
                directory = type(node) is dict
                private = key == 'docker'
                first = _identity(entry.stat(follow_symlinks=False), directory, private)
                flags = os.O_RDONLY | (os.O_DIRECTORY if directory else 0)
                with projection._open(parent, name, flags, vault._mount) as child:
                    _check(vault._mount(child) == mount and _identity(os.fstat(child), directory, private) == first)
                    if directory:
                        visit(child, key + '/', node)
                    else:
                        size, digest = node
                        _check(size == first[-1] and (not read or _digest(child, size) == digest))
                        files += 1
                    if flush:
                        os.fsync(child)
                    _check(_identity(os.fstat(child), directory, private) == first)
                identities[key] = first
        _check(required.keys() <= seen)

    root = _identity(os.fstat(fd), True, True)
    visit(fd, '', tree)
    if flush:
        os.fsync(fd)
    _check(_identity(os.fstat(fd), True, True) == root and vault._mount(fd) == mount)
    return root, mount, identities, files


def verify(fd, expected, vault, projection, *, flush=False):
    """Check all files by digest and recheck the complete path and inode snapshot."""
    try:
        tree, uploads = _layout(expected)
        first = _inspect(fd, tree, uploads, vault, projection, read=True, flush=flush)
        _check(first == _inspect(fd, tree, uploads, vault, projection, read=False))
        return dict(imagesVerified=len(expected), filesVerified=first[-1], productionAuthorized=False)
    except (ValueError, KeyError, TypeError, OSError, AttributeError, RecursionError, OverflowError):
        pass
    raise ValueError('Private registry storage did not verify. Keep it stopped and preserve the data for IT.')


# Internal first-write protocol. Only the trusted installer may call it under
# its exclusive lock. The guard checks the host, release, broker, service files,
# security eligibility and stopped receiver. No external actions on recovery.
INTENT = 'owner-seed.intent.json'
READY = 'owner-seed.ready'


def _read(fd, name, vault, projection):
    return projection._read(fd, name, 0, 0o600, vault._mount)


def _records(fd, data, profile, *markers):
    names = (set(data.inventory(profile)) - {data.SEED, data.REGISTRY}) | {data.INTENT, data.READY, *markers}
    _check(data._found(fd, names) == names)


def _plan(fd, vault, projection, profile, expected, receipt, original, issued, boot):
    _check(type(issued) is int and issued > 0 and type(boot) is str and re.fullmatch('[a-f0-9]{64}', boot))
    broker = _read(fd, 'owner-broker.ready', vault, projection)
    _check(re.fullmatch(rb'[a-f0-9]{64}\n', broker))
    _layout(expected)
    # Each target includes the digest of its verified manifest. The service
    # and broker receipts already bind the release, settings and installation.
    return dict(schemaVersion=1, scope='OWNER_REGISTRY_SEED', action='seed-registry',
                issuedAt=issued, expiresAt=issued + 900, bootSha256=boot, monitoringProfile=profile,
                dataReceipt=receipt[:-1].decode('ascii'), brokerReceipt=broker[:-1].decode('ascii'),
                directory='registry/docker', originalIdentity=original, targets=sorted(expected),
                startsRegistry=True, startsApplications=False, deletesData=False)


def prepare_seed(path, vault, projection, data, engine, profile, acl, proposal, expected):
    """Prepare a fresh IT review, only for the original unused storage."""
    with vault._directory(path) as (root, fd):
        _check(projection.presence(root) and data.presence(fd, profile))
        receipt, original = data._snapshot(fd, vault, projection, engine, profile, acl, proposal)
        return _plan(fd, vault, projection, profile, expected, receipt, original,
                     int(time.time()), engine.boot_identity())


def _check_seed(fd, vault, projection, data, engine, profile, acl, proposal, expected, approved, finishing):
    plan = json.loads(approved)
    _check(type(plan) is dict and type(plan.get('originalIdentity')) is list)
    reports = []

    def inspect(registry):
        reports.append(verify(registry, expected, vault, projection, flush=finishing))

    receipt, observed = data._snapshot(fd, vault, projection, engine, profile, acl, proposal,
                                       inspect_registry=inspect, original=plan['originalIdentity'])
    rebuilt = _plan(fd, vault, projection, profile, expected, receipt, plan['originalIdentity'],
                    plan.get('issuedAt'), plan.get('bootSha256'))
    _check(engine.encode(rebuilt) == approved and len(reports) == 1)
    _check(_read(fd, INTENT, vault, projection) == approved)
    return reports[0], projection._completion(approved + engine.encode(observed))


def seed(path, vault, projection, data, engine, profile, acl, proposal, expected, approved, guard, transfer):
    """Run one reviewed transfer. Any failure after recording intent requires separate IT recovery.

    Both callbacks must raise on failure and return None on success.
    The caller confirms the exact proposal interactively. transfer starts only
    the approved private receiver, transfers the exact targets, checks them by
    digest, stops the receiver and raises on any failure or uncertain result.
    """
    _check(type(approved) is bytes and 0 < len(approved) <= projection.MAX)
    plan = json.loads(approved)
    _check(type(plan) is dict and type(plan.get('issuedAt')) is int)
    _check(guard() is None)
    with vault._directory(path) as (root, fd):
        _check(projection.presence(root) and data.presence(fd, profile))
        receipt, original = data._snapshot(fd, vault, projection, engine, profile, acl, proposal)
        fresh = _plan(fd, vault, projection, profile, expected, receipt, original,
                      plan['issuedAt'], engine.boot_identity())
        _check(engine.encode(fresh) == approved)
        engine.approve(fresh, engine.sha(approved), int(time.time()))
        vault._current(root, fd)
        projection._write(fd, INTENT, approved, 0, 0o600, vault._mount)
        _check(_read(fd, INTENT, vault, projection) == approved)
        _records(fd, data, profile, INTENT)
        engine.approve(fresh, engine.sha(approved), int(time.time()))
        _check(transfer() is None)
        _check(guard() is None)
        vault._current(root, fd)
        _check(projection.presence(root))
        _records(fd, data, profile, INTENT)
        report, completion = _check_seed(fd, vault, projection, data, engine, profile, acl,
                                          proposal, expected, approved, True)
        vault._current(root, fd)
        projection._write(fd, READY, completion, 0, 0o600, vault._mount)
        _check(_read(fd, READY, vault, projection) == completion)
        _records(fd, data, profile, INTENT, READY)
        return report


def verify_seed(path, vault, projection, data, engine, profile, acl, proposal, expected, guard):
    """Read back a completed seed with the receiver stopped. Never replay a transfer."""
    _check(guard() is None)
    with vault._directory(path) as (root, fd):
        _check(projection.presence(root))
        _records(fd, data, profile, INTENT, READY)
        approved = _read(fd, INTENT, vault, projection)
        report, completion = _check_seed(fd, vault, projection, data, engine, profile, acl,
                                          proposal, expected, approved, False)
        _check(_read(fd, READY, vault, projection) == completion)
        _records(fd, data, profile, INTENT, READY)
        return report
