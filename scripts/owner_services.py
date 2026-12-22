"""First start and reboot of the three private data services.

Internal installer API. The trusted caller holds the installation lock and
authorizes the exact review. It checks the original input, broker and stopped
registry inventories before review. guard() must verify the live engine and
security policy, sealed configuration, mounts and deployment on every call.
All callbacks raise on failure. create returns a stopped container's full ID.
start and resume must validate the exact ID, mounts and networks before start.
stop must confirm the same container is stopped, without deleting anything.
No shell, secrets, generated commands or service output belong in a receipt.
"""
from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat
import time


INTENT = 'owner-services.intent.json'
READY = 'owner-services.ready'
RECOVERY = 'owner-services.reboot-'
ROLES = ('mysql', 'redis', 'rabbitmq')
NETWORKS = ('database', 'cache', 'queue')
DIRECTORIES = {
    'mysql': ('mysql', 'mysql-keyring'),
    'redis': ('redis',),
    'rabbitmq': ('rabbitmq',),
}
# Restart prerequisites. These are never a substitute for service-level
# authentication and integrity checks or for a verified backup.
_REQUIRED = {
    'mysql': ('auto.cnf', 'ibdata1', 'mysql.ibd', 'mysql/'),
    'mysql-keyring': ('keyring',),
    'redis': ('appendonlydir/',),
    'rabbitmq': ('.erlang.cookie', 'mnesia/'),
}
_SHA = re.compile('[a-f0-9]{64}')
_DIR = os.O_DIRECTORY | os.O_RDONLY


def _check(ok):
    if not ok:
        raise ValueError('Private service startup is unconfirmed. Keep storage and records intact. '
                         'Do not recreate containers or initialize data again.')


def _hash(raw):
    return hashlib.sha256(raw).hexdigest()


def _read(fd, name, vault, projection):
    return projection._read(fd, name, 0, 0o600, vault._mount)


def _write(fd, name, raw, vault, projection):
    _check(0 < len(raw) <= projection.MAX)
    projection._write(fd, name, raw, 0, 0o600, vault._mount)
    _check(_read(fd, name, vault, projection) == raw)


def _bindings(fd, vault, projection):
    values = {}
    for step in ('inputs', 'data', 'broker', 'seed'):
        prefix = 'owner-' + step
        for suffix in ('.intent.json', '.ready'):
            raw = _read(fd, prefix + suffix, vault, projection)
            if suffix == '.ready':
                _check(re.fullmatch(rb'[0-9a-f]{64}\n', raw))
            values[prefix + suffix] = _hash(raw)
    with projection._open(fd, 'config', _DIR, vault._mount) as config:
        projection._identity(os.fstat(config), True, 0, 0o700)
        values['configuration'] = _hash(projection._read(config, 'mysql-init.sql', 999, 0o600, vault._mount))
    return values


def _redis_log(fd, vault, projection):
    """Refuse an empty replacement log before Redis can initialize over it."""
    manifest = projection._read(fd, 'appendonly.aof.manifest', 999, 0o600, vault._mount)
    segments = set()
    for line in manifest.splitlines():
        if line.startswith(b'#'):
            continue
        fields = line.split()
        _check(len(fields) >= 6 and fields[0] == b'file' and fields[2] == b'seq'
               and fields[3].isdigit() and fields[4] == b'type' and fields[5] in (b'b', b'i', b'h'))
        if fields[5] == b'h':
            continue  # Obsolete history files are not needed to replay the current log.
        base = fields[5] == b'b'
        pattern = rb'appendonly\.aof\.[0-9]+\.base\.(?:aof|rdb)' if base else rb'appendonly\.aof\.[0-9]+\.incr\.aof'
        _check(re.fullmatch(pattern, fields[1]) and fields[1] not in segments)
        segments.add(fields[1])
        info = os.stat(fields[1], dir_fd=fd, follow_symlinks=False)
        _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 999
               and not info.st_mode & 0o077 and (not base or info.st_size > 0))
        with projection._open(fd, fields[1], os.O_RDONLY, vault._mount) as f:
            _check(os.path.samestat(info, os.fstat(f)))
    _check(any(b'.base.' in n for n in segments) and any(n.endswith(b'.incr.aof') for n in segments))
    _check(projection._read(fd, 'appendonly.aof.manifest', 999, 0o600, vault._mount) == manifest)


def _populated(fd, name, vault, projection):
    anchors = {}
    for entry in _REQUIRED[name]:
        directory = entry.endswith('/')
        child = entry.rstrip('/')
        first = os.stat(child, dir_fd=fd, follow_symlinks=False)
        _check(stat.S_ISDIR(first.st_mode) if directory else stat.S_ISREG(first.st_mode))
        with projection._open(fd, child, _DIR if directory else os.O_RDONLY, vault._mount) as opened:
            info = os.fstat(opened)
            _check(os.path.samestat(first, info) and info.st_uid == 999 and not info.st_mode & 0o022)
            if not directory:
                _check(info.st_nlink == 1 and info.st_size > 0)
            if child in ('appendonlydir', 'mnesia'):
                anchors[child] = _hash(str(info.st_ino).encode('ascii'))
                if child == 'appendonlydir':
                    _redis_log(opened, vault, projection)
                else:
                    with projection._open(opened, 'rabbit@rabbitmq', _DIR, vault._mount) as node:
                        node_info = os.fstat(node)
                        _check(node_info.st_uid == 999 and not node_info.st_mode & 0o022)
                        anchors['rabbit@rabbitmq'] = _hash(str(node_info.st_ino).encode('ascii'))
                        with os.scandir(node) as entries:
                            _check(any(e.is_dir(follow_symlinks=False) or
                                       (e.is_file(follow_symlinks=False) and e.stat().st_size > 0)
                                       for e in entries))
            if child in ('auto.cnf', '.erlang.cookie'):
                _check(info.st_size <= 4096)
                raw = os.read(opened, 4097)
                _check(len(raw) == info.st_size and os.fstat(opened).st_ctime_ns == info.st_ctime_ns)
                anchors[child] = _hash(raw)
    return anchors


def _snapshot(fd, vault, projection, running=()):
    identities, anchors = {}, {}
    for role, names in DIRECTORIES.items():
        for name in names:
            with projection._open(fd, name, _DIR, vault._mount) as child:
                initial = projection._identity(os.fstat(child), True, 999, 0o700)
                if name == 'redis':
                    anchors['acl'] = _hash(projection._read(child, 'users.acl', 999, 0o600, vault._mount))
                if role in running:
                    anchors.update(_populated(child, name, vault, projection))
                else:
                    with os.scandir(child) as entries:
                        if name == 'redis':
                            only = next(entries, None)
                            _check(only is not None and only.name == 'users.acl')
                        _check(next(entries, None) is None)
                final = projection._identity(os.fstat(child), True, 999, 0o700)
                _check(initial[1] == final[1] and (role in running or initial == final))
                identities[name] = list(initial[1:3])
    return identities, anchors


def _id(value):
    return type(value) is str and _SHA.fullmatch(value) and value != '0'*64


def _ids(values, names):
    _check(type(values) is dict and values.keys() == set(names) and all(map(_id, values.values()))
           and len(set(values.values())) == len(names))


def _proposal(images, networks, issued, boot, bindings, initial, anchors):
    _check(type(issued) is int and issued > 0 and _id(boot))
    _check(type(images) is dict and images.keys() == set(ROLES)
           and all(type(v) is str and v.startswith('sha256:') and _id(v[7:]) for v in images.values())
           and len(set(images.values())) == len(ROLES))
    _ids(networks, NETWORKS)
    _check(type(initial) is dict and initial.keys() == _REQUIRED.keys()
           and all(type(pair) is list and len(pair) == 2 and all(type(n) is int and n > 0 for n in pair)
                   for pair in initial.values()))
    _check(type(anchors) is dict and anchors.keys() == {'acl'} and _id(anchors['acl']))
    return dict(schemaVersion=2, scope='OWNER_DATA_SERVICES', action='initialize-private-services',
                issuedAt=issued, expiresAt=issued + 900, bootSha256=boot,
                images=dict(images), networks=dict(networks), bindings=bindings, initial=initial, anchors=anchors,
                order=list(ROLES), deletesData=False, publishesPorts=False, startsApplications=False)


def _records(fd, names):
    with os.scandir(fd) as entries:
        for item in entries:
            if item.name.startswith('owner-services.'):
                _check(item.name in names)


def _plan(fd, vault, projection, images, networks, issued, boot):
    _records(fd, ())
    initial, anchors = _snapshot(fd, vault, projection)
    return _proposal(images, networks, issued, boot, _bindings(fd, vault, projection), initial, anchors)


def review(path, vault, projection, engine, images, networks):
    """Describe the exact write set. Read only. No permission to start services."""
    with vault._directory(path) as (_, fd):
        return _plan(fd, vault, projection, images, networks, int(time.time()), engine.boot_identity())


def _check_storage(fd, vault, projection, plan, running, grant_state=None):
    _check(_bindings(fd, vault, projection) == plan['bindings'])
    observed, anchors = _snapshot(fd, vault, projection, running)
    if grant_state is None:
        _check(anchors['acl'] == plan['anchors']['acl'])
    else:
        _check(anchors['acl'] == grant_state[0])
        # Preserve the original approval and READY. Later permissions have
        # their own root-owned chain, checked again before each resume.
        anchors['acl'] = plan['anchors']['acl']
    for role, names in DIRECTORIES.items():
        for name in names:
            before = plan['initial'][name]
            _check(observed[name][0] == before[0] if role in running else observed[name] == before)
    return anchors


def _result():
    return dict(servicesVerified=len(ROLES), productionAuthorized=False, activationAuthorized=False)


def _created(role):
    return 'owner-services.' + role + '.created'


def _record(engine, digest, role, cid):
    return engine.encode(dict(approval=digest, role=role, container=cid))


def _verify_created(fd, vault, projection, engine, digest, ids):
    for role, cid in ids.items():
        _check(_read(fd, _created(role), vault, projection) == _record(engine, digest, role, cid))


@contextmanager
def _quarantine(stop):
    # An exception from start/resume does not prove that the service stayed down.
    # Record each attempt before invoking the callback, including on interruption.
    _check(callable(stop))
    attempted = {}
    try:
        yield attempted
    except BaseException:
        failed = False
        for role, cid in reversed(attempted.items()):
            try:
                _check(stop(role, cid) is None)
            except BaseException:
                failed = True
        if failed:
            raise ValueError('Unable to confirm all private services stopped. '
                             'Isolate the host and preserve storage and records.') from None
        raise


def _envelope(plan, release, evidence):
    _check(type(plan) is dict and _id(release) and _id(evidence))
    return dict(schemaVersion=1, scope='OWNER_CHECKED_DATA_SERVICES',
                releaseSha256=release, evidenceSha256=evidence, plan=plan)


def _approved_plan(engine, approved, checked_release):
    document = json.loads(approved)
    _check(type(document) is dict)
    if checked_release is None:
        _check(document.get('scope') == 'OWNER_DATA_SERVICES' and engine.encode(document) == approved)
        return document
    # Recovery may require a newer scan. Preserve the original evidence digest
    # and bind the original release, never adopt an older bare service proposal.
    plan = document.get('plan')
    _check(engine.encode(_envelope(plan, checked_release, document.get('evidenceSha256'))) == approved)
    return plan


def activate(path, vault, projection, engine, images, networks, approved, guard, create, start, probe, stop,
             *, checked_release=None):
    """Initialize empty storage once. Any uncertain outcome leaves a durable stop."""
    _check(type(approved) is bytes and 0 < len(approved) <= projection.MAX)
    review_data = _approved_plan(engine, approved, checked_release)
    _check(all(map(callable, (guard, create, start, probe))))
    # The approval window belongs to the inner plan. The intent and all
    # subsequent receipts bind the entire document reviewed by the operator.
    plan_bytes = engine.encode(review_data)
    plan_digest, digest = _hash(plan_bytes), _hash(approved)
    with _quarantine(stop) as attempted, vault._directory(path) as (root, fd):
        _check(guard() is None)
        vault._current(root, fd)
        plan = _plan(fd, vault, projection, images, networks, review_data.get('issuedAt'), engine.boot_identity())
        _check(engine.encode(plan) == plan_bytes)
        engine.approve(plan, plan_digest, int(time.time()))
        _write(fd, INTENT, approved, vault, projection)
        ids = {}

        def verify():
            _check(guard() is None)
            vault._current(root, fd)
            _check(_read(fd, INTENT, vault, projection) == approved)
            _check(images == plan['images'] and networks == plan['networks'])
            _records(fd, (INTENT, *map(_created, ids)))
            _verify_created(fd, vault, projection, engine, digest, ids)
            return _check_storage(fd, vault, projection, plan, attempted)

        for role in ROLES:
            verify()
            engine.approve(plan, plan_digest, int(time.time()))
            cid = create(role)
            _check(_id(cid) and cid not in ids.values())
            ids[role] = cid
            _write(fd, _created(role), _record(engine, digest, role, cid), vault, projection)
            verify()
            engine.approve(plan, plan_digest, int(time.time()))
            attempted[role] = cid
            _check(start(role, cid) is None)
            _check(probe(role, cid) is None)
        ready = engine.encode(dict(approval=digest, containers=ids, anchors=verify()))
        _write(fd, READY, ready, vault, projection)
    return _result()


def _recoveries(fd, vault, projection, boot, digest, epochs=()):
    # Bound work on malformed directories and refuse a partial pair from ANY
    # boot. Never infer permission to retry from a new boot ID.
    known = (INTENT, READY, *map(_created, ROLES))
    ledger = {'owner-services.redis-acl-' + str(i) for i in range(1, len(epochs)+1)}
    previous = {}
    with os.scandir(fd) as entries:
        for item in entries:
            if not item.name.startswith('owner-services.') or item.name in known or item.name in ledger:
                continue
            _check(len(previous) < 16384 and item.name.startswith(RECOVERY))
            token, _, suffix = item.name[len(RECOVERY):].partition('.')
            _check(_id(token) and token != boot and suffix in ('intent', 'ready'))
            previous.setdefault(token, set()).add(suffix)
    for token, seen in previous.items():
        _check(seen == {'intent', 'ready'})
        intent = _read(fd, RECOVERY + token + '.intent', vault, projection)
        _check(intent == _read(fd, RECOVERY + token + '.ready', vault, projection))
        if len(intent) == 65:
            _check(intent == digest(token, b''))
        else:
            _check(len(intent) == 130 and intent[:64] in epochs and intent == digest(token, intent[:64]))


def recover(path, vault, projection, engine, images, networks, guard, resume, probe, stop, *,
            ledger=None, checked_release=None):
    """Resume recorded containers once per new boot. Never run first placement here."""
    _check(all(map(callable, (guard, resume, probe))))
    with _quarantine(stop) as attempted, vault._directory(path) as (root, fd):
        _check(guard() is None)
        approved = _read(fd, INTENT, vault, projection)
        ready = _read(fd, READY, vault, projection)
        prior, result = _approved_plan(engine, approved, checked_release), json.loads(ready)
        boot = engine.boot_identity()
        _check(type(prior) is type(result) is dict and _id(boot) and prior.get('bootSha256') != boot)
        plan = _proposal(images, networks, prior.get('issuedAt'), prior.get('bootSha256'),
                         _bindings(fd, vault, projection), prior.get('initial'), prior.get('anchors'))
        _check(engine.encode(plan) == engine.encode(prior))
        ids = result.get('containers')
        _ids(ids, ROLES)
        approval = _hash(approved)
        # Like guard, this is a trusted host adapter, never request data.
        def grants():
            if ledger is not None:
                return ledger.verify(fd, vault, projection, plan['anchors']['acl'], ready)
        grant_state = grants()
        epochs = () if grant_state is None else grant_state[1]

        def verify():
            vault._current(root, fd)
            _check(_read(fd, INTENT, vault, projection) == approved and _read(fd, READY, vault, projection) == ready)
            _check(images == plan['images'] and networks == plan['networks'])
            _verify_created(fd, vault, projection, engine, approval, ids)
            _check(grants() == grant_state)
            anchors = _check_storage(fd, vault, projection, plan, ROLES, grant_state)
            _check(ready == engine.encode(dict(approval=approval, containers=ids, anchors=anchors)))

        def digest(token, epoch=epochs[-1] if epochs else b''):
            prefix = epoch + b'\n' if epoch else b''
            return prefix + projection._completion(ready + prefix + token.encode('ascii'))

        verify()
        _recoveries(fd, vault, projection, boot, digest, epochs)
        _write(fd, RECOVERY + boot + '.intent', digest(boot), vault, projection)
        for role in ROLES:
            _check(guard() is None)
            verify()
            _check(_read(fd, RECOVERY + boot + '.intent', vault, projection) == digest(boot))
            attempted[role] = ids[role]
            _check(resume(role, ids[role]) is None)
            _check(probe(role, ids[role]) is None)
        _check(guard() is None)
        verify()
        _check(_read(fd, RECOVERY + boot + '.intent', vault, projection) == digest(boot))
        _write(fd, RECOVERY + boot + '.ready', digest(boot), vault, projection)
    return _result()


def local_services(action, path, vault, projection, engine, runtime, inventory, host, networks,
                   authorize, *, approved=None, probe=None, ledger=None, health=None, checked_release=None):
    """Run a single trusted data-service phase with the installation lock held.

    authorize() must revalidate the installation, sealed configuration, release,
    stopped mirror, mounts and current security evidence. It returns the reviewed
    local-image references and config digests for exactly ROLES, never registry
    credentials. The caller must obtain explicit approval of the canonical
    review bytes and supply a service-specific authenticated readiness probe.
    Only use with dedicated networks before any application or broker attachment.
    """
    _check(action in ('review', 'initialize', 'recover') and callable(authorize))
    _check(ledger is None or (action == 'recover' and callable(getattr(ledger, 'verify', None))))
    _check((type(approved) is bytes and 0 < len(approved) <= projection.MAX)
           if action == 'initialize' else approved is None)
    if action == 'review':
        _check(probe is None and health is None)
    elif health is not None:
        _check(probe is None and callable(getattr(health, 'bind', None)))
    else:
        _check(callable(probe))
    _check(path.name == vault.FILENAME and path.is_absolute() and path.resolve(strict=True) == path)
    _ids(networks, NETWORKS)
    selected = networks.copy()
    root = path.parent
    _check(engine.require_service_runtime(host) is None)
    daemon, boot = inventory.daemon(), engine.boot_identity()
    active = {}

    def resolve():
        _check(host.state['proposal']['data_dir'] == str(root) and selected == networks)
        _check(engine.boot_identity() == boot and inventory.daemon() == daemon)
        records = authorize()
        _check(type(records) is dict and records.keys() == set(ROLES))
        expected = engine.encode(records)
        ids = inventory.resolve(root, records)
        _check(type(ids) is dict and ids.keys() == set(ROLES) and len(set(ids.values())) == len(ROLES))
        _check(all(type(v) is str and v.startswith('sha256:') and _id(v[7:]) for v in ids.values()))
        _check(expected == engine.encode(records) and engine.boot_identity() == boot and inventory.daemon() == daemon)
        return expected, ids.copy()

    release, images = resolve()

    def guard():
        _check(engine.require_service_runtime(host) is None)
        _check(resolve() == (release, images))
        _check(client.verify_networks(active.copy()) is None)

    client = runtime.local_runtime(root, images.copy(), selected.copy(), host, engine, inventory, guard)
    if health is not None:
        probe = health.bind(path, vault, projection, client, host, engine, inventory, guard, runtime=runtime)
        _check(callable(probe))
    args = (path, vault, projection, engine, images, selected)
    if action == 'review':
        guard()
        result = review(*args)
        guard()
        return result

    def ready(role, cid):
        _check(role not in active)
        active[role] = cid
        guard()
        _check(probe(role, cid) is None)
        for name, existing in active.items():
            _check(client.check(name, existing, running=True))
        guard()

    if action == 'initialize':
        return activate(*args, approved, guard, client.create, client.start, ready, client.stop,
                        checked_release=checked_release)
    return recover(*args, guard, client.resume, ready, client.stop, ledger=ledger, checked_release=checked_release)


def checked_services(action, path, vault, projection, engine, runtime, inventory, host, networks,
                     check_installation, *, release_sha256, evidence, evidence_sha256, security,
                     health, gate, approved=None, ledger=None):
    """Trusted installer entry point. Never accepts caller-supplied image IDs or probes.

    check_installation must revalidate the sealed inputs, deployment and stopped
    mirror under the host lock, returning the bound release SHA-256. A refreshed
    scan may be used on a subsequent boot, never to change the approved images.
    """
    _check(action in ('review', 'initialize', 'recover') and callable(check_installation))
    _check(_id(release_sha256) and _id(evidence_sha256) and callable(getattr(health, 'bind', None)))
    _check(approved is None if action != 'initialize' else
           type(approved) is bytes and 0 < len(approved) <= projection.MAX)

    def unchanged():
        _check(check_installation() == release_sha256)

    def authorize():
        unchanged()
        destination = path.parent / 'owner'
        source = inventory.O.check(destination, release_sha256)
        _check(destination.stat().st_dev == path.parent.stat().st_dev)
        locked = inventory.V.decode(source.release[inventory.LOCK], inventory.V.CONFIG_LIMIT)
        inventory.I.validate(locked, profile=inventory.O.profile(source.release))
        # Inventory-only evidence must never supply startup authorization.
        return security.verify(evidence, evidence_sha256, locked, inventory, unchanged, gate)

    args = (path, vault, projection, engine, runtime, inventory, host, networks, authorize)
    if action == 'review':
        _check(ledger is None)
        return _envelope(local_services(action, *args), release_sha256, evidence_sha256)
    if action == 'initialize':
        parsed = json.loads(approved)
        _check(type(parsed) is dict and
               approved == engine.encode(_envelope(parsed.get('plan'), release_sha256, evidence_sha256)))
    return local_services(action, *args, approved=approved, health=health, ledger=ledger,
                          checked_release=release_sha256)
