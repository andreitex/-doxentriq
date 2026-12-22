"""Read-only post-seed guard for owner_services.checked_services.

The trusted installer holds the lock. Supply the verified sealed binding, service
plan, original projection inputs (including the catalog), and exact approved
mirror descriptors. guard() must recheck the protected tools, live host, volume,
sealed settings, release and stopped registry, returning None on success.

Bind once per operation, before any intent is written. Never reuse a callback
after an interruption. This phase ends before application grants or broker use.
No authorization, startup, repair, scan exemption or receipt writes here.
"""
import json
import os
import time


_ERROR = ('The private service installation could not be verified. Preserve the '
          'encrypted volume, registry, containers and original approvals for IT.')


def _check(ok):
    if not ok:
        raise ValueError(_ERROR)


def _safe(operation):
    try:
        return operation()
    except Exception:
        pass
    raise ValueError(_ERROR)


def _storage(fd, vault, projection, engine, data, registry, services, profile, acl,
             proposal, expected, plan, created):
    """Reconstruct the initial data receipt and the stopped registry receipt.

    Only the data directories of already recorded containers may have changed
    ctime. Their inodes must match the initial review. The ACL file itself
    must still have its original contents, permissions, inode and ctime.
    """
    def read(name):
        return projection._read(fd, name, 0, 0o600, vault._mount)

    registry._records(fd, data, profile, registry.INTENT, registry.READY)
    layout = data.inventory(profile)
    raw = read(data.INTENT)
    review = data._review(raw, profile, layout, projection.MAX)
    _check(raw == engine.encode(proposal(review['issuedAt'], review['bootSha256'])))
    inputs = data._inputs(fd, vault, projection, profile, acl)
    changed = {name for role in created for name in services.DIRECTORIES[role]}
    fixed = {name: row for name, row in layout.items() if name not in changed}

    def inspect(parent):
        report = registry.verify(parent, expected, vault, projection)
        _check(report['imagesVerified'] == len(expected) and report['productionAuthorized'] is False)

    observed = data._tree(fd, fixed, acl, vault, projection, inspect_registry=inspect)
    for role in created:
        for name in services.DIRECTORIES[role]:
            with projection._open(fd, name, os.O_RDONLY | os.O_DIRECTORY, vault._mount) as child:
                info = projection._identity(os.fstat(child), True, 999, 0o700)
                _check(info[1] == plan['initial'][name][0])
                observed[name] = plan['initial'][name]
                if name == 'redis':
                    _check(projection._read(child, 'users.acl', 999, 0o600, vault._mount) == acl)
                    item = os.stat('users.acl', dir_fd=child, follow_symlinks=False)
                    observed[data.SEED] = projection._identity(item, False, 999, 0o600)[1:3]
                # The last recorded container may still be initializing. Its
                # final anchors are mandatory in activate() before READY.
                if role != created[-1]:
                    services._populated(child, name, vault, projection)
    _check(observed.keys() == layout.keys())
    if plan is not None:
        for name, original in plan['initial'].items():
            _check(list(observed[name]) == original)
    approved = read(registry.INTENT)
    seed = json.loads(approved)
    original = seed['originalIdentity']
    actual = observed[data.REGISTRY]
    _check(type(original) is list and len(original) == 2 and all(type(i) is int and i > 0 for i in original)
           and actual[0] == original[0])
    observed[data.REGISTRY] = original
    receipt = data._completion(projection, raw, inputs, observed)
    recreated = registry._plan(fd, vault, projection, profile, expected, receipt, original,
                               seed['issuedAt'], seed['bootSha256'])
    _check(read(data.INTENT) == raw and read(data.READY) == receipt and approved == engine.encode(recreated)
           and read(registry.READY) == projection._completion(approved + engine.encode(actual)))
    registry._records(fd, data, profile, registry.INTENT, registry.READY)


def bind(path, vault, projection, engine, data, broker, registry, services, *, layout,
         binding, service_plan, directories, files, expected, guard, action, approved=None):
    """Check immediately and return check_installation() for one checked_services action."""
    def setup():
        _check(action in ('review', 'initialize', 'recover') and guard() is None)
        _check((type(approved) is bytes and 0 < len(approved) <= projection.MAX)
               if action == 'initialize' else approved is None)
        _check(binding.keys() == {'installationId', 'storageApproval', 'monitoringProfile', 'releaseSha256',
                                  'engineApproval', 'installerSha256', 'encryptedRoot'})
        profile, release = binding['monitoringProfile'], binding['releaseSha256']
        _check(all(services._id(binding[k]) for k in ('releaseSha256', 'storageApproval', 'engineApproval',
                                                     'installerSha256')))
        _check(binding['encryptedRoot'] == str(path.parent) and service_plan['monitoringProfile'] == profile)
        boot = engine.boot_identity()
        credential = engine.sha(vault.read(path))
        plan_hash = engine.sha(engine.encode(service_plan))
        targets = json.loads(files['config/approved-mirrors.json'][0])
        _check(type(targets) is list and len(targets) == len(expected) and
               {row['targetImage'] for row in targets} == expected.keys())
        acl = files['config/redis/users.acl'][0]
        records = {}
        first = True

        def proposal(stage, issued, token):
            _check(type(issued) is int and issued > 0 and services._id(token))
            common = dict(schemaVersion=1, **binding, issuedAt=issued, expiresAt=issued + 900,
                          bootSha256=token, startsServices=False, deletesData=False,
                          credentialEnvelopeSha256=credential)
            if stage == 'inputs':
                return dict(common, scope='OWNER_STAGE_INPUTS', action='stage-inputs',
                            writesPlaintextInsideEncryptedVolume=True,
                            modelCatalogSha256=engine.sha(files['config/models.json'][0]),
                            layout=projection.inventory(directories, files))
            return dict(common, scope='OWNER_' + stage.upper() + '_PREPARATION', action='prepare-' + stage,
                        servicePlanSha256=plan_hash, layout=(broker.inventory(layout) if stage == 'broker'
                                                         else data.inventory(profile)))

        def inspect_services(fd):
            def read(name):
                return services._read(fd, name, vault, projection)

            def present(name):
                try:
                    os.stat(name, dir_fd=fd, follow_symlinks=False)
                    return True
                except FileNotFoundError:
                    return False

            if action == 'review' or (action == 'initialize' and (first or not present(services.INTENT))):
                _check(not records)
                services._records(fd, ())
                if action == 'initialize':
                    plan = services._approved_plan(engine, approved, release)
                    initial = services._plan(fd, vault, projection, plan['images'], plan['networks'],
                                             plan['issuedAt'], boot)
                    _check(engine.encode(plan) == engine.encode(initial))
                    engine.approve(initial, engine.sha(engine.encode(plan)), int(time.time()))
                return None, ()
            raw = read(services.INTENT)
            plan = services._approved_plan(engine, raw, release)
            rebuilt = services._proposal(plan['images'], plan['networks'], plan['issuedAt'], plan['bootSha256'],
                                         services._bindings(fd, vault, projection), plan['initial'], plan['anchors'])
            _check(engine.encode(rebuilt) == engine.encode(plan) and plan['anchors']['acl'] == engine.sha(acl))
            if action == 'initialize':
                _check(raw == approved and plan['bootSha256'] == boot)
            else:
                _check(plan['bootSha256'] != boot)
            seen = {services.INTENT: raw}
            ids = {}
            for role in services.ROLES:
                name = services._created(role)
                if not present(name):
                    break
                seen[name] = read(name)
                ids[role] = json.loads(seen[name])['container']
            services._ids(ids, services.ROLES[:len(ids)])
            services._verify_created(fd, vault, projection, engine, engine.sha(raw), ids)
            if action == 'recover' or present(services.READY):
                services._ids(ids, services.ROLES)
                anchors = services._check_storage(fd, vault, projection, plan, services.ROLES)
                ready = read(services.READY)
                _check(ready == engine.encode(dict(approval=engine.sha(raw), containers=ids, anchors=anchors)))
                seen[services.READY] = ready
                if action == 'recover' and first:
                    services._recoveries(fd, vault, projection, boot,
                                         lambda token, epoch: projection._completion(ready + token.encode('ascii')))
            if action == 'initialize':
                services._records(fd, seen)
            _check(all(seen.get(name) == value for name, value in records.items()))
            records.update(seen)
            return plan, tuple(ids)

        def check():
            nonlocal first
            _check(guard() is None and engine.boot_identity() == boot and engine.sha(vault.read(path)) == credential)
            with vault._directory(path) as (root, fd):
                stamp = services._bindings(fd, vault, projection)
                extra = broker.verify(path, vault, projection, engine, layout, profile,
                                      lambda t, b: proposal('broker', t, b))
                projection.verify(path, vault, engine, directories, files,
                                  lambda t, b: proposal('inputs', t, b), broker_files=extra)
                plan, created = inspect_services(fd)
                _storage(fd, vault, projection, engine, data, registry, services, profile, acl,
                         lambda t, b: proposal('data', t, b), expected, plan, created)
                _check(guard() is None and engine.boot_identity() == boot and engine.sha(vault.read(path)) == credential)
                _check(stamp == services._bindings(fd, vault, projection))
                _check(all(services._read(fd, name, vault, projection) == raw for name, raw in records.items()))
                vault._current(root, fd)
            first = False
            return release

        check()
        return lambda: _safe(check)

    return _safe(setup)


def checked_action(action, path, vault, projection, engine, data, broker, registry, services, *,
                   layout, binding, service_plan, directories, files, expected, guard,
                   runtime, inventory, host, networks, evidence, evidence_sha256, security,
                   health, gate, approved=None):
    """Trusted adapter for the initial three services. No caller-supplied image IDs or probes.

    guard has the same host and sealed-input responsibilities as in bind().
    Only checked_services may authorize a transition. Preserve its containment
    errors so operators know if a stop could not be confirmed.
    """
    def prepare():
        release, profile = binding['releaseSha256'], binding['monitoringProfile']
        _check(services._id(release) and services._id(evidence_sha256))
        if action == 'initialize':
            _check(type(approved) is bytes and 0 < len(approved) <= projection.MAX)
            plan = services._approved_plan(engine, approved, release)
            _check(approved == engine.encode(services._envelope(plan, release, evidence_sha256)))

        def verify():
            _check(guard() is None and host.bootstrap._layout is layout
                   and host.state['proposal']['data_dir'] == str(path.parent)
                   and host.state['installationId'] == binding['installationId']
                   and host.state['approvalSha256'] == binding['storageApproval']
                   and binding['releaseSha256'] == release and binding['monitoringProfile'] == profile)
            source = inventory.O.check(path.parent/'owner', release)
            _check(inventory.O.profile(source.release) == profile
                   and service_plan['services'] == sorted(inventory.O.services(profile))
                   and files['config/models.json'][0] == source.files['models/catalog.json'])
            for name in ('images.lock.json', 'runtime-manifest.json', 'approved-mirrors.json'):
                _check(files['config/'+name][0] == source.release[name])

        check = bind(path, vault, projection, engine, data, broker, registry, services,
                     layout=layout, binding=binding, service_plan=service_plan, directories=directories,
                     files=files, expected=expected, guard=verify, action=action, approved=approved)
        return release, check

    release, check = _safe(prepare)
    return services.checked_services(action, path, vault, projection, engine, runtime, inventory, host,
                                     networks, check, release_sha256=release, evidence=evidence,
                                     evidence_sha256=evidence_sha256, security=security, health=health,
                                     gate=gate, approved=approved)
