#!/usr/bin/env python3
"""Stage a reviewed release on its encrypted volume and prepare the local image inventory."""
import argparse
from contextlib import nullcontext, redirect_stdout
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).absolute().parent
SCOPE = 'OWNER_PLATFORM_PREPARATION'
GUARDS = ('owner_platform.py', 'owner_engine_install.py', 'owner_images.py', 'owner_source.py',
          'verify-release.py', 'platform_source.py', 'resolve-images.py', 'maintenance_scanner.py',
          'bootstrap.py', 'installation_identity.py', 'checkpoint_admission.py', 'quota_allocation.py',
          'quota_runtime.py', 'runtime_layout.py', 'registry_manifest.py', 'identity.py')
LIFETIME = 900
SETTINGS_ACTIONS = ('configure', 'settings-status', 'export-ca', 'stage-inputs', 'prepare-data', 'prepare-broker', 'service-check')


class Stopped(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Stopped(reason)


def local(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / (name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def show(message):
    print(message, file=sys.stderr, flush=True)


def decision(plan, phrase, engine):
    require(sys.stdin.isatty() and sys.stderr.isatty(), 'An interactive IT terminal is required.')
    raw = engine.encode(plan)
    show(json.dumps(plan, sort_keys=True, indent=2))
    show('Review SHA-256 '+engine.sha(raw))
    print('Type '+phrase+' to proceed, or press Enter to cancel. ', file=sys.stderr, end='', flush=True)
    if sys.stdin.readline(64).rstrip('\n') != phrase:
        return False
    engine.approve(plan, engine.sha(raw), int(time.time()))
    return True


def references(source, images):
    release = source.release
    locked = images.V.decode(release[images.LOCK], images.V.CONFIG_LIMIT)
    images.I.validate(locked, profile=images.O.profile(release))
    mirrors = images.V.decode(release['approved-mirrors.json'], images.V.CONFIG_LIMIT)
    # The source verifier has already required exact mirror, connector and template membership.
    refs = {images.pin(v) for v in locked.values()}
    refs.update(images.pin(row['sourceImage']) for row in mirrors)
    require(None not in refs and refs, 'The release contains an unsafe image reference.')
    return sorted(refs)


def new_plan(engine, state, release, approval, effect, **changes):
    issued = int(time.time())
    return dict(schemaVersion=1, scope=SCOPE, issuedAt=issued, expiresAt=issued+LIFETIME,
                installationId=state['installationId'], engineApproval=approval,
                bootSha256=engine.boot_identity(), storageApproval=state['approvalSha256'],
                releaseSha256=release, startsServices=False, deletesData=False, action=effect, **changes)


def pull(ref, lock_fd):
    # This profile deliberately uses the verified empty engine client directory.
    # No user-controlled Docker context, credential helpers, tags or shell.
    command = ['/usr/bin/docker', '--host=unix:///run/docker.sock', '--config=/etc/autosoft/engine/client',
               'image', 'pull', '--quiet', '--platform=linux/amd64', '--', ref]
    subprocess.run(command, cwd='/', env={'PATH':'/usr/bin:/bin', 'LC_ALL':'C', 'HOME':'/'},
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   pass_fds=(lock_fd,), check=True, timeout=600)


def inventory(states, expected):
    require(set(states) == set(expected) and all(v in ('matched', 'missing') for v in states.values()),
            'The engine has a different or unverifiable image. Preserve it for IT review.')
    return [ref for ref in expected if states[ref] == 'missing']


def prepare(args, host, engine, images, pins):
    result = dict(scope=SCOPE, sourceChanged=False, imagesFetched=0, servicesStarted=False,
                  securityVerified=False, productionAuthorized=False, activationAuthorized=False)
    status, rc = host.execute(argparse.Namespace(action='status'))
    require(rc == 0 and status.get('state') == 'running', 'Check encrypted storage and engine status first.')
    state = host.state
    data = Path(state['proposal']['data_dir'])
    destination = data/'owner'
    require(state['proposal']['install_root'] == str(destination/'source'), 'Wrong installation destination.')
    source_api = images.O
    approved = args.release_sha256
    current = engine.boot_identity()
    engine_id = images.daemon()

    def guard():
        host.recheck()
        require(current == engine.boot_identity() and engine_id == images.daemon(), 'Engine or boot changed.')
        require(all(engine.sha(engine.capture(ROOT / n)) == h for n,h in pins.items()),
                'The installer changed. Review the trusted checkout.')
        require(engine.history(host.files)['approvalSha256'] == status['approvalSha256'],
                'Installed engine approval changed.')

    def release_check(source):
        require(source.files[images.COMPOSE] == engine.capture(ROOT.parent / images.COMPOSE),
                'Use the approved Compose file and matching installer.')
        return references(source, images)

    def verify():
        guard()
        held = source_api.check(destination, approved)
        require(destination.stat().st_dev == data.stat().st_dev, 'Release storage changed.')
        refs = release_check(held)
        guard()
        return held, refs

    if not os.path.lexists(destination):
        if args.action == 'status':
            return dict(result, state='no-source'), 3
        require(args.release, 'Supply the approved release directory with --release.')
        source = source_api.capture(args.release, approved)
        refs = release_check(source)
        bundle = source_api.path(args.release)
        require(bundle != destination and destination not in bundle.parents and bundle not in destination.parents,
                'Keep the release bundle separate from the encrypted destination.')
        required = sum(map(len, source.release.values())) + sum(map(len, source.files.values()))
        require(shutil.disk_usage(data).free >= required + (1 << 30), 'Insufficient space on the encrypted volume.')
        plan = new_plan(engine, state, approved, status['approvalSha256'], 'stage-source',
                        monitoringProfile=source_api.profile(source.release),
                        destination=str(destination), sourceFiles=len(source.files), contentBytes=required,
                        revision=json.loads(source.receipt)['sourceRevision'], lockedImages=len(refs))
        show('Copy the reviewed release to encrypted storage. No downloaded program or service will run.')
        if not decision(plan, 'STAGE SOURCE', engine):
            return dict(result, state='cancelled'), 2
        guard()
        require(not os.path.lexists(destination), 'Destination appeared. Stop and inspect the volume.')
        require(shutil.disk_usage(data).free >= required + (1 << 30), 'Insufficient space on the encrypted volume.')
        engine.approve(plan, engine.sha(engine.encode(plan)), int(time.time()))
        held, created = source_api.stage(bundle, destination, approved)
        require(created and held.receipt == source.receipt, 'Staging was interrupted. Preserve the release directory.')
        result['sourceChanged'] = True
    else:
        require(not os.path.ismount(destination), 'Unexpected mount at the release destination.')
    source, refs = verify()
    profile = source_api.profile(source.release)
    result.update(releaseSha256=approved, lockedImages=len(refs), sourceVerified=True,
                  monitoringProfile=profile)
    show('Core monitoring includes Prometheus and Loki. Grafana is disabled.' if profile == 'core'
         else 'Full monitoring includes Grafana and requires its own passing security checks.')
    identities = {ref:ref for ref in refs}
    missing = inventory(images.live(identities), refs)
    result['missingImages'] = len(missing)
    if missing and args.action == 'guided':
        plan = new_plan(engine, state, approved, status['approvalSha256'], 'fetch-images',
                        platform='linux/amd64', downloads=missing, encryptedRoot=str(data), monitoringProfile=profile)
        show('Download only these exact images into the encrypted engine. Registry hosts will see the requests.')
        show('Existing images stay in place. If interrupted, check status before retrying.')
        if not decision(plan, 'FETCH IMAGES', engine):
            return dict(result, state='cancelled'), 2
        require(verify()[1] == refs and inventory(images.live(identities), refs) == missing,
                'Image inventory changed during review.')
        for index, ref in enumerate(missing, 1):
            # Recheck the installed CLI, empty client configuration, and boot
            # gates after review and any earlier downloads.
            checked, rc = host.execute(argparse.Namespace(action='status'))
            require(rc == 0 and checked == status, 'The installed engine changed. Check its status.')
            guard()
            require(shutil.disk_usage(data).free > (1 << 30), 'Encrypted volume is running low on space.')
            engine.approve(plan, engine.sha(engine.encode(plan)), int(time.time()))
            show(f'Downloading image {index} of {len(missing)}.')
            try:
                pull(ref, host.lock_fd)
            except (OSError, subprocess.SubprocessError):
                raise Stopped(f'Download {index} of {len(missing)} failed. Check the registry, TLS trust, '
                              'access and disk space. Run status before retrying. Completed images remain in place.') from None
            require(images.live({ref:ref}) == {ref:'matched'}, 'Downloaded digest or platform did not match.')
            result['imagesFetched'] += 1
        missing = inventory(images.live(identities), refs)
        result['missingImages'] = len(missing)
    require(verify()[1] == refs, 'Release changed during inventory.')
    if missing:
        show(f'{len(missing)} approved images are missing. Run the guided step to review downloads.')
        return dict(result, state='missing-images'), 3
    show('Source and local image inventory verified. Security and service startup remain separate checks.')
    return dict(result, state='inventory-verified'), 0


def scan_status(args, host, engine, images, pins, security, gate):
    """Read-only package coverage for the staged release. No download or activation."""
    request = argparse.Namespace(action='status', release=None, release_sha256=args.release_sha256)
    state, rc = prepare(request, host, engine, images, pins)
    require(rc == 0 and state.get('state') == 'inventory-verified',
            'Finish source staging and image inventory before checking the scan.')
    root = Path(host.state['proposal']['data_dir'])
    boot, daemon = engine.boot_identity(), images.daemon()

    def check():
        host.recheck()
        require(engine.boot_identity() == boot and images.daemon() == daemon
                and host.state['proposal']['data_dir'] == str(root)
                and all(engine.sha(engine.capture(ROOT / n)) == h for n,h in pins.items()),
                'The installation changed during the scan check. Repeat the check.')
        source = images.O.check(root/'owner', args.release_sha256)
        require((root/'owner').stat().st_dev == root.stat().st_dev, 'Release storage changed.')
        lock = images.V.decode(source.release[images.LOCK], images.V.CONFIG_LIMIT)
        images.I.validate(lock, profile=images.O.profile(source.release))
        return lock

    locked = check()

    def guard():
        require(check() == locked, 'The release changed during verification.')

    try:
        result = security.verify_packages(args.evidence, args.evidence_sha256, locked, images, guard, gate)
        images.resolve(root, result['reviewed'])
        guard()
        require(time.time_ns() < result['expiresAtNs'], 'Scan evidence expired. Refresh the reports.')
    except Stopped:
        raise
    except (ValueError, OSError):
        raise Stopped('Unable to verify the scan. Check the report directory, reviewed digest, '
                      'feed dates and exact local images. Keep services stopped.') from None
    missing, gaps = result['uncovered'], result['comparisonGaps']
    for role, names in missing.items():
        show(f'{role} needs separate coverage for ' + ', '.join(names) + '.')
    advice = {'unknown-os-lifecycle':'Verify support dates for this operating system.',
              'unknown-advisory-repository':'Identify the correct advisory repository.',
              'partial-package-comparison':'Check packages omitted from advisory matching.'}
    for role, issues in gaps.items():
        for issue in issues:
            show(f'{role}. ' + advice[issue])
    complete = not missing and not gaps
    show('Package checks alone cannot authorize startup. Leave services stopped.')
    return dict(state, state='packages-checked' if complete else 'coverage-incomplete',
                scope='OWNER_DATA_PACKAGE_CHECK', packages=result['packages'], uncovered=missing,
                comparisonGaps=gaps, expiresAtNs=result['expiresAtNs'], evidenceSha256=args.evidence_sha256,
                servicesStarted=False, productionAuthorized=False, activationAuthorized=False,
                securityVerified=False), 0 if complete else 3


def settings(args, host, engine, images, pins, inputs, vault, stack, certificates, credentials,
             mapping=None, projection=None, storage=None, broker=None):
    """Seal settings or separately approve staging them on the verified private volume."""
    status = argparse.Namespace(action='status', release=None, release_sha256=args.release_sha256)
    def inspect():
        inventory_result, rc = prepare(status, host, engine, images, pins)
        require(rc == 0 and inventory_result['state'] == 'inventory-verified',
                'Finish source staging and image inventory first.')
        state = host.state
        return dict(installationId=state['installationId'], storageApproval=state['approvalSha256'],
                    monitoringProfile=inventory_result['monitoringProfile'],
                    releaseSha256=args.release_sha256, engineApproval=engine.history(host.files)['approvalSha256'],
                    installerSha256=engine.sha(engine.encode(pins)), encryptedRoot=state['proposal']['data_dir'])
    binding = inspect()
    boot = engine.boot_identity()
    daemon = images.daemon()
    quota = host.bootstrap._layout.Q
    path = Path(binding['encryptedRoot'])/'owner-configuration.cred'
    name = 'doxentriq-' + engine.sha(engine.encode(binding))
    result = dict(scope='OWNER_SETTINGS_ONLY', settingsChanged=False, servicesStarted=False,
                  monitoringProfile=binding['monitoringProfile'],
                  securityVerified=False, productionAuthorized=False, activationAuthorized=False)

    def unused_service_paths(allow_staged=False):
        # A power loss can leave a private CA in the temporary directory.
        # Never silently generate a second identity over unresolved enrollment.
        with os.scandir(path.parent) as entries:
            require(not any(item.name.startswith('.enrollment-') or (not allow_staged and
                            item.name in ('config','secrets','tls','public-tls',
                                          'owner-inputs.intent.json','owner-inputs.ready')) for item in entries),
                    'Unfinished certificate enrollment or existing service configuration. '
                    'Preserve the encrypted volume for IT review. Do not copy private keys into support logs.')

    def verify(allow_staged=False):
        require(inspect() == binding and engine.boot_identity() == boot and images.daemon() == daemon,
                'The installation changed during review. Check status and start again.')
        unused_service_paths(allow_staged)

    def fresh(config):
        backup = config['backup_directory']
        if backup:
            mount = Path(backup)
            require(path.parent != mount and path.parent not in mount.parents and mount not in path.parent.parents
                    and mount.resolve(strict=True) == mount and mount.is_mount() and
                    mount.stat().st_dev != path.parent.stat().st_dev and mount.stat().st_dev != Path('/').stat().st_dev,
                    'Select a separate mounted backup volume outside the installation, or leave it blank.')
            host.files.protected(mount, directory=True)
        try:
            stack.check_listeners()
            quota.validate_fresh_network_pool(config['app_network_pool'], quota.host_network_snapshot())
        except stack.ListenerError as error:
            raise Stopped(str(error)) from None
        except (ValueError, OSError, subprocess.SubprocessError):
            raise Stopped('Check host routes and reserve a private network that does not overlap them. '
                          'Preserve any saved settings.') from None

    def service_plan(config, subject):
        source = images.O.check(path.parent/'owner', binding['releaseSha256'])
        try:
            plan = stack.plan(path.parent, config, subject, source, images, host.lock_fd)
        except stack.ListenerError as error:
            raise Stopped(str(error)) from None
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            raise Stopped('The service configuration did not verify. Check the installed Compose version, '
                          'service images and release profile. No services started.') from None
        require(plan['monitoringProfile'] == binding['monitoringProfile'], 'Monitoring profile changed.')
        result['servicePlan'] = plan
        show(f"Verified the Compose configuration for {len(plan['services'])} services. No containers were started.")
        return plan

    def read():
        raw = vault.unseal(name, vault.read(path))
        saved = json.loads(raw)
        require(engine.encode(saved) == raw and type(saved) is dict and set(saved) ==
                {'version', 'binding', 'settings', 'secrets', 'review', 'nonce', 'ownerSubject', 'servicePlan',
                 'tls', 'serviceCredentials', 'registryVerifier'} and
                type(saved['version']) is int and saved['version'] == 4 and saved['binding'] == binding,
                'The private configuration does not match this installation. Preserve it for IT review.')
        inputs.validate(saved['settings'], saved['secrets'], quota)
        credentials.validate(saved['serviceCredentials'], binding['monitoringProfile'])
        try:
            credentials.registry_check(saved['serviceCredentials'], saved['registryVerifier'])
        except ValueError:
            raise Stopped('Registry authentication could not be verified. Preserve the existing settings '
                          'and check the installed htpasswd utility.') from None
        metadata = saved['review']
        require(type(metadata) is dict and type(metadata['issuedAt']) is int
                and images.V.digest(metadata['bootSha256']) and images.V.digest(saved['nonce'])
                and engine.encode(metadata) == engine.encode(review(saved, metadata['issuedAt'], metadata['bootSha256'])),
                'The saved review is inconsistent. Preserve the existing settings for IT.')
        fresh(saved['settings'])
        require(saved['servicePlan'] == service_plan(saved['settings'], saved['ownerSubject']),
                'Deployment configuration changed. Keep the original encrypted settings for review.')
        result['certificates'] = certificates.verify(saved['tls'], saved['settings'], binding['monitoringProfile'])
        result['sealedServiceCredentials'] = len(saved['serviceCredentials'])
        return saved

    def review(data, issued, reviewed_boot):
        cfg = data['settings']
        return dict(schemaVersion=1, scope=result['scope'], issuedAt=issued, expiresAt=issued+LIFETIME,
                    bootSha256=reviewed_boot, **binding, startsServices=False, deletesData=False,
                    action='save-settings', destination=str(path),
                    servicePlan=data['servicePlan'],
                    credentialPlan=credentials.plan(binding['monitoringProfile']),
                    certificatePlan=certificates.policy(cfg, binding['monitoringProfile']),
                    createsHostKeyIfAbsent='/var/lib/systemd/credential.secret',
                    settings=cfg, configuredSecrets=sorted(k for k,v in data['secrets'].items() if v),
                    # Include randomness kept inside the encrypted record. The public review
                    # digest must never become an offline oracle for a low-entropy password.
                    inputSha256=engine.sha(engine.encode({k:v for k,v in data.items()
                                                         if k not in ('review','tls','serviceCredentials','registryVerifier')})))

    def service_inputs(saved, exists):
        require(projection is not None and mapping is not None, 'Check the installer tools.')
        profile = binding['monitoringProfile']
        source = images.O.check(path.parent/'owner', binding['releaseSha256'])
        directories = mapping.directories(profile)
        files = mapping.files(saved, source.release, credentials, certificates, source.files, host.bootstrap.realm)
        catalog = source.files['models/catalog.json']

        def prices():
            require(catalog == engine.capture(ROOT.parent/'models/catalog.json'),
                    'Use the same reviewed model catalog in the release and the trusted installer.')
            status = mapping.catalog_status(catalog, saved['secrets'], int(time.time()))
            result['modelCatalog'] = status
            if not exists:
                require(status['current'], 'The model price review has expired or the clock is incorrect. '
                        'Preserve the sealed settings. IT must verify the clock and release before staging.')
                require(status['strongProviderConfigured'], 'No configured provider has a qualified review model.')
        prices()
        files['config/models.json'] = (catalog, 0, 0o644)
        layout = projection.inventory(directories, files)
        envelope = vault.read(path)
        require(vault.unseal(name, envelope) == engine.encode(saved),
                'Saved credentials changed during review. Preserve the volume.')

        def proposal(issued, reviewed_boot):
            return dict(schemaVersion=1, scope='OWNER_STAGE_INPUTS', issuedAt=issued, expiresAt=issued+LIFETIME,
                        bootSha256=reviewed_boot, **binding, startsServices=False, deletesData=False,
                        action='stage-inputs', writesPlaintextInsideEncryptedVolume=True,
                        credentialEnvelopeSha256=engine.sha(envelope), modelCatalogSha256=engine.sha(catalog),
                        layout=layout)

        def recheck():
            verify(True)
            fresh(saved['settings'])
            prices()
            require(vault.read(path) == envelope, 'Saved credentials changed. Preserve the volume.')

        if not exists:
            require(args.action == 'stage-inputs' and sys.stdout.isatty(),
                    'Use an interactive IT terminal to stage service inputs.')
            plan = proposal(int(time.time()), boot)
            approved = engine.encode(plan)
            show('Write private service files inside the encrypted volume. These include passwords, provider '
                 'credentials and TLS keys. Each listed user will own its files. The host owner can read them.')
            show('This includes service tokens, connection files, registry logins, initial MySQL permissions, '
                 'Redis access rules, RabbitMQ definitions and an initial Keycloak realm containing the temporary '
                 'owner password and any SSO client secrets. No database commands will run.')
            show('Keep the original sealed settings. No existing files will be overwritten. No service will start.')
            if not decision(plan, 'STAGE INPUTS', engine):
                return dict(result, state='cancelled'), 2

            def guard():
                recheck()
                engine.approve(plan, engine.sha(approved), int(time.time()))

            verify()
            projection.stage(path, vault, directories, files, approved, guard)

        def broker_plan(issued, reviewed_boot):
            return dict(schemaVersion=1, scope='OWNER_BROKER_PREPARATION', **binding,
                        issuedAt=issued, expiresAt=issued+LIFETIME, bootSha256=reviewed_boot,
                        action='prepare-broker', startsServices=False, deletesData=False,
                        credentialEnvelopeSha256=engine.sha(envelope),
                        servicePlanSha256=engine.sha(engine.encode(saved['servicePlan'])),
                        layout=broker.inventory(host.bootstrap._layout))

        def verify_broker():
            return broker.verify(path, vault, projection, engine, host.bootstrap._layout, profile, broker_plan)

        def verify_inputs(records):
            projection.verify(path, vault, engine, directories, files, proposal, broker_files=records or None)

        verify_inputs(verify_broker() if placed else None)
        recheck()
        # Keep the original sealed settings review independent of later file staging.
        result.update(scope='OWNER_STAGE_INPUTS', serviceInputsVerified=True,
                      serviceInputsChanged=not exists, serviceInputFiles=len(files))
        show('Verified service files and permissions. No services started.')

        if not prepared and args.action == 'prepare-broker':
            show('Run prepare-data and verify the service directories first.')
            return dict(result, state='data-missing'), 3
        if not prepared and args.action != 'prepare-data':
            return
        require(storage is not None, 'Check the storage preparation tools.')
        data_layout = storage.inventory(profile)
        acl = files['config/redis/users.acl'][0]

        def data_plan(issued, reviewed_boot):
            return dict(schemaVersion=1, scope='OWNER_DATA_PREPARATION', **binding,
                        issuedAt=issued, expiresAt=issued+LIFETIME, bootSha256=reviewed_boot,
                        action='prepare-data', startsServices=False, deletesData=False,
                        credentialEnvelopeSha256=engine.sha(envelope),
                        servicePlanSha256=engine.sha(engine.encode(saved['servicePlan'])),
                        layout=data_layout)

        try:
            if not prepared:
                require(sys.stdout.isatty(), 'Use a private IT terminal to prepare service storage.')
                plan = data_plan(int(time.time()), boot)
                approved = engine.encode(plan)
                show('Create private service directories on the encrypted volume, including the empty '
                     'registry/docker folder. Copy the initial Redis '
                     'access rules once. No accounts, databases or running services will be created. '
                     'Existing files will never be replaced.')
                if not decision(plan, 'PREPARE DATA', engine):
                    return dict(result, state='cancelled'), 2

                def guard_data():
                    recheck()
                    projection.verify(path, vault, engine, directories, files, proposal)
                    engine.approve(plan, engine.sha(approved), int(time.time()))

                storage.stage(path, vault, projection, profile, acl, approved, guard_data)
            storage.verify(path, vault, projection, engine, profile, acl, data_plan)
            recheck()
        except Stopped:
            raise
        except (OSError, ValueError, LookupError, TypeError):
            raise Stopped('Service storage differs from its first-start review. Preserve all data, keys '
                          'and receipts for IT. Do not initialize existing databases or Redis again.') from None
        result.update(scope='OWNER_DATA_PREPARATION', serviceDataVerified=True,
                      serviceDataChanged=not prepared, serviceDirectories=len(data_layout)-1)
        show('Verified initial storage, the empty registry folder and the Redis rules. No services started.')

        if not placed and args.action != 'prepare-broker':
            return
        require(broker is not None, 'Check the broker preparation tools.')
        layout_module = host.bootstrap._layout
        if not placed:
            require(sys.stdout.isatty(), 'Use a private IT terminal to prepare the application workspace.')
            plan = broker_plan(int(time.time()), boot)
            approved = engine.encode(plan)
            show('Prepare empty private folders for application source, build artifacts and permissions. '
                 'The existing build mount will be checked. No files will be replaced, no application will '
                 'start and no disk quota will be assigned.')
            if not decision(plan, 'PREPARE BROKER', engine):
                return dict(result, state='cancelled'), 2

            def guard_broker(records):
                recheck()
                verify_inputs(records)
                storage.verify(path, vault, projection, engine, profile, acl, data_plan)
                engine.approve(plan, engine.sha(approved), int(time.time()))

            broker.stage(path, vault, projection, layout_module, profile, approved, guard_broker)
        verify_inputs(verify_broker())
        storage.verify(path, vault, projection, engine, profile, acl, data_plan)
        recheck()
        result.update(scope='OWNER_BROKER_PREPARATION', brokerStorageVerified=True,
                      brokerStorageChanged=not placed, brokerDirectories=len(layout_module.BROKER_DIRECTORIES))
        show('Verified the empty application workspace and build mount. Service startup remains pending.')

    staged = projection is not None and os.path.lexists(path) and os.path.lexists(path.parent/projection.READY)
    unused_service_paths(staged)
    with os.scandir(path.parent) as entries:
        require(not any(entry.name.startswith('owner-services.') for entry in entries),
                'Private service startup records exist. Keep the original databases and containers. '
                'Preserve the volume for IT review. Do not initialize the services again.')
    if os.path.lexists(path.parent/'owner-seed.intent.json') or os.path.lexists(path.parent/'owner-seed.ready'):
        raise Stopped('Registry transfer records exist. Initial setup cannot verify an interrupted or '
                      'completed transfer. Leave the registry stopped. Preserve the encrypted volume, records '
                      'and original image exports for IT review. Do not retry the upload or remove the records.')
    try:
        placed = broker is not None and broker.presence(path.parent)
        prepared = storage is not None and storage.presence(path.parent, binding['monitoringProfile'])
    except (OSError, ValueError):
        raise Stopped('Incomplete or unexpected service storage. Preserve the volume for IT review.') from None
    require(not placed or prepared, 'Existing broker storage requires its original service data. Preserve it for IT.')
    require(not prepared or staged, 'Existing data requires its original service inputs. Preserve it for IT.')
    if os.path.lexists(path):
        saved = read()
        if not staged and args.action in ('prepare-data', 'prepare-broker'):
            show('Run stage-inputs and verify the service files first.')
            return dict(result, state='inputs-missing'), 3
        if staged or args.action == 'stage-inputs':
            try:
                require(projection is not None and projection.presence(path.parent) == staged,
                        'Unfinished service setup. Preserve all files for IT.')
                outcome = service_inputs(saved, staged)
            except Stopped:
                raise
            except (OSError, ValueError, LookupError, TypeError):
                raise Stopped('Service input staging or readback failed. Preserve the original settings, '
                              'intent and service directories. Do not remove or replace files.') from None
            if outcome:
                return outcome
        if args.action == 'export-ca':
            require(saved['settings']['certificate_mode'] == 'selfsigned',
                    'Only private HTTPS installations have a CA for clients. DNS validation uses a public certificate.')
            public = certificates.public_ca(saved['tls'], result['certificates'])
            verify(staged)
            return public, 0
        if args.action == 'stage-inputs':
            return dict(result, state='inputs-staged'), 0
        if args.action == 'prepare-data':
            require(result.get('serviceDataVerified') is True, 'Storage preparation was not verified.')
            return dict(result, state='data-prepared'), 0
        if args.action == 'service-check':
            require(all(result.get(key) is True for key in
                        ('serviceInputsVerified', 'serviceDataVerified', 'brokerStorageVerified')),
                    'Complete and verify all seven preparation steps first.')
            try:
                require(engine.require_service_runtime(host) is None,
                        'Unexpected engine result. Keep services stopped.')
            except engine.Halt:
                policy = engine.service_runtime(host.platform)
                message = policy['message'] if policy['status'] == 'blocked' else (
                    'Docker security settings could not be verified. Keep services stopped and check engine status.')
                raise Stopped(message) from None
            verify(staged)
            show('The prepared host passed the runtime preflight. Service image security, private transfer '
                 'and workload checks remain pending. No services started.')
            return dict(result, state='service-preflight', runtimePreflight=True), 0
        if args.action == 'prepare-broker':
            require(result.get('brokerStorageVerified') is True, 'Application storage was not verified.')
            return dict(result, state='broker-prepared'), 0
        verify(staged)
        show('Verified the existing private settings. No services started. No settings changed.')
        return dict(result, state='settings-saved'), 0
    if args.action in ('settings-status', 'export-ca', 'stage-inputs', 'prepare-data', 'prepare-broker', 'service-check'):
        if args.action == 'export-ca':
            show('No saved settings. Complete configuration before exporting the public CA.')
        return dict(result, state='settings-missing'), 3
    require(args.action == 'configure' and all(s.isatty() for s in (sys.stdin, sys.stdout, sys.stderr)),
            'Use an interactive IT terminal to configure this installation.')
    show('Enter the installation settings in this private terminal. No provider will be contacted.')
    show('Use only test credentials in this preview. A local host key cannot protect a stolen VM.')
    settings_data, supplied = inputs.collect(quota)
    inputs.validate(settings_data, supplied, quota)
    fresh(settings_data)
    subject = str(uuid.uuid4())
    verify()
    record = dict(version=4, binding=binding, settings=settings_data, secrets=supplied,
                  nonce=os.urandom(32).hex(), ownerSubject=subject, servicePlan=service_plan(settings_data, subject))
    proposal = review(record, int(time.time()), boot)
    record['review'] = proposal
    reviewed = engine.encode(record)
    digest = engine.sha(engine.encode(proposal))
    show('Save these settings in one private encrypted file. The system may create its local host key.')
    show('Generate service keys and passwords, including the initial local owner password. '
         'These stay encrypted. This step does not create accounts or allow sign-in.')
    show('Create an installation CA and the listed certificates on this encrypted volume. '
         'No certificate will be trusted on this computer or requested from an external service.')
    if not decision(proposal, 'SAVE SETTINGS', engine):
        return dict(result, state='cancelled'), 2

    def before_write():
        verify()
        fresh(settings_data)
        require(not os.path.lexists(path), 'Existing settings appeared. Preserve them and check status.')
        require(engine.encode(record) == reviewed, 'Inputs changed. Repeat the review.')
        engine.approve(proposal, digest, int(time.time()))

    before_write()
    show('Generating and checking the local certificates. This may take a minute.')
    source = images.O.check(path.parent/'owner', binding['releaseSha256'])
    tls = certificates.issue(path.parent, settings_data, source, images)
    certificates.verify(tls, settings_data, binding['monitoringProfile'])
    before_write()
    # Generate only after approval. Keep the primary values in the same authenticated
    # envelope as the installation ID, owner subject and TLS identities.
    generated = credentials.make(binding['monitoringProfile'])
    credentials.validate(generated, binding['monitoringProfile'])
    try:
        verifier = credentials.registry_verifier(generated)
    except ValueError:
        raise Stopped('Cannot verify registry authentication. Check the installed htpasswd utility. '
                      'No settings were saved.') from None
    raw = engine.encode(dict(record, tls=tls, serviceCredentials=generated, registryVerifier=verifier))
    sealed = vault.seal(name, raw)
    before_write()
    vault.publish(path, sealed)
    require(engine.encode(read()) == raw, 'Saved settings could not be verified. Preserve them for IT.')
    verify()
    show('Encrypted settings saved and verified. Platform startup is still pending.')
    return dict(result, settingsChanged=True, state='settings-saved'), 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('action', choices=('status', 'guided', 'scan-status', *SETTINGS_ACTIONS))
    parser.add_argument('--release')
    parser.add_argument('--release-sha256', required=True)
    parser.add_argument('--evidence')
    parser.add_argument('--evidence-sha256')
    args = parser.parse_args()
    if args.action != 'guided' and args.release is not None:
        parser.error('Only guided preparation accepts an external release directory.')
    if args.action == 'scan-status':
        if not (args.evidence and Path(args.evidence).is_absolute() and args.evidence_sha256):
            parser.error('Supply an absolute evidence path and a reviewed scan digest.')
    elif args.evidence is not None or args.evidence_sha256 is not None:
        parser.error('Only scan-status accepts scan evidence.')
    if any(sum(x == flag or x.startswith(flag+'=') for x in sys.argv) > 1
           for flag in ('--release','--release-sha256','--evidence','--evidence-sha256')):
        parser.error('Supply each option only once.')
    try:
        require(sys.platform == 'linux' and sys.version_info >= (3,11) and os.geteuid() == 0
                and sys.flags.isolated and sys.dont_write_bytecode, 'Use root and isolated Linux Python 3.11+.')
        os.environ.clear()
        os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME='/', LANG='C', LC_ALL='C', TZ='UTC')
        os.umask(0o077)
        # This file and all tools come from the trusted, root-owned installer, never the received bundle.
        for p in (ROOT/'owner_engine_install.py', ROOT, *ROOT.parents):
            st = p.lstat()
            require(st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022 and
                    (stat.S_ISDIR(st.st_mode) if p != ROOT/'owner_engine_install.py' else
                     stat.S_ISREG(st.st_mode) and st.st_nlink == 1), 'Use a protected installer checkout.')
        # -B prevents writing bytecode. Also prevent reading stale bytecode
        # beside a reviewed helper, including for its nested imports.
        sys.pycache_prefix = str(ROOT/'owner_platform.py')
        engine = local('owner_engine_install')
        pins = {name:engine.sha(engine.capture(ROOT/name)) for name in GUARDS}
        images = local('owner_images')
        require(images.V.digest(args.release_sha256) and args.release_sha256 != '0'*64,
                'Supply the independent release digest.')
        # A redirected export is a PEM file. Suppress incidental progress on stdout
        # and emit nothing until all checks pass and the lock is released.
        output = redirect_stdout(None) if args.action == 'export-ca' else nullcontext()
        with output, engine.locked() as lock:
            host = engine.Installer(lock)
            if args.action == 'scan-status':
                require(images.V.digest(args.evidence_sha256) and args.evidence_sha256 != '0'*64,
                        'Supply the independently reviewed scan digest.')
                tools = []
                for name in ('owner_service_security.py', 'release-manifest.py'):
                    raw = engine.capture(ROOT/name)
                    pins[name] = engine.sha(raw)
                    tools.append(engine.module(name, raw))
                result, rc = scan_status(args, host, engine, images, pins, *tools)
            elif args.action in SETTINGS_ACTIONS:
                import resource
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                tools = []
                for name in ('owner_inputs.py', 'owner_vault.py', 'owner_stack.py', 'owner_certificates.py',
                             'owner_service_inputs.py', 'owner_projection_inputs.py', 'owner_projection.py',
                             'owner_data.py', 'owner_broker.py'):
                    raw = engine.capture(ROOT/name)
                    pins[name] = engine.sha(raw)
                    tools.append(engine.module(name, raw))
                result, rc = settings(args, host, engine, images, pins, *tools)
            else:
                result, rc = prepare(args, host, engine, images, pins)
    except KeyboardInterrupt:
        show('Installation interrupted. Check status before continuing. Preserve any saved settings.')
        result, rc = dict(state='interrupted', productionAuthorized=False, activationAuthorized=False), 130
    except (OSError, ValueError, LookupError, TypeError, RecursionError, AttributeError,
            OverflowError, subprocess.SubprocessError, EOFError) as error:
        show(str(error) if isinstance(error, Stopped) else
             'Settings verification failed. Preserve the encrypted record and host key. Check storage, network and credentials.'
             if args.action in SETTINGS_ACTIONS else
             'Could not verify or prepare the release. Preserve the volume and check the approved files, engine and registry access.')
        result, rc = dict(state='blocked', productionAuthorized=False, activationAuthorized=False), 1
    if args.action == 'export-ca':
        if rc:
            return rc
        if type(result) is not bytes or not result.startswith(b'-----BEGIN CERTIFICATE-----\n'):
            show('The public CA could not be verified.')
            return 1
        try:
            if sys.stdout.buffer.write(result) != len(result):
                raise OSError
            sys.stdout.buffer.flush()
        except OSError:
            show('Could not write the public CA. Discard any partial export.')
            return 1
    else:
        sys.stdout.buffer.write((json.dumps(result, sort_keys=True)+'\n').encode())
    return rc


if __name__ == '__main__':
    sys.exit(main())
