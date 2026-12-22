#!/usr/bin/env python3
"""Create a signed-bundle payload from concrete pushed company images."""
from datetime import datetime, timezone
import argparse
import gzip
import zlib
import tarfile
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from types import ModuleType

COMPANY_DEPLOYMENT = (
    'deploy/compose.yaml', 'deploy/config/grafana-datasources.yml',
    'deploy/config/loki.yml', 'deploy/config/mysql.cnf', 'deploy/config/otel.yml',
    'deploy/config/prometheus-web.yml', 'deploy/config/prometheus.yml',
    'deploy/config/rabbitmq.conf', 'deploy/config/redis.conf', 'deploy/config/squid.conf',
)


def _trusted_sibling(filename):
    """Company builder only: deterministic bytes, never ambient sibling imports."""
    if filename not in ('company_source.py', 'registry_manifest.py', 'platform_source.py') or os.name != 'posix':
        raise ValueError('Trusted company builder source unavailable')
    path = Path(__file__).with_name(filename)
    before = path.lstat()
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_mode & 0o022 or (before.st_uid, before.st_gid) != (os.getuid(), os.getgid()) or not 0 < before.st_size <= 1024**2:
        raise ValueError('Trusted company builder source unavailable')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        held = os.fstat(fd)
        raw = b''
        while len(raw) <= before.st_size:
            chunk = os.read(fd, min(65536, before.st_size + 1 - len(raw)))
            if not chunk: break
            raw += chunk
        after, current = os.fstat(fd), path.lstat()
        if len(raw) != before.st_size or any(getattr(before, field) != getattr(held, field) or getattr(held, field) != getattr(after, field) or getattr(after, field) != getattr(current, field) for field in fields):
            raise ValueError('Trusted company builder source unavailable')
    finally:
        os.close(fd)
    module = ModuleType('company_builder_' + filename.replace('.', '_'))
    module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module


def _exclusive(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_CLOEXEC', 0), 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def prepare_payload(directory, source_root, version, architecture, *, source_module=None,
                    source_files=None, owner_uid=0, owner_gid=0, created_at=None):
    """Fresh schema2 metadata only. Caller supplies an independently trusted tree."""
    directory = Path(directory)
    if type(version) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', version) is None or type(architecture) is not str or architecture != 'x86_64':
        raise ValueError('Supported company release version/architecture required')
    for name in ('company-sources.json', 'release.json'):
        if os.path.lexists(directory / name):
            raise ValueError('Company release metadata already exists; preserve partial state')
    source = source_module or _trusted_sibling('company_source.py')
    manifest = source.create(source_root, files=source_files, owner_uid=owner_uid, owner_gid=owner_gid)
    manifest_raw = source.encode(manifest)
    if tuple(row['path'] for row in manifest['files']) != PLATFORM_HOST_SOURCES:
        raise ValueError('Exact company source catalog required')
    entries = {'company-sources.json': dict(bytes=len(manifest_raw), sha256=hashlib.sha256(manifest_raw).hexdigest())}
    # The reviewed source backend also measures the finite configuration set.
    # Its held FD/path/content rechecks apply; do not use mutable read_text paths.
    measured = source.create(directory, paths=('images.lock.json', 'runtime-manifest.json', 'approved-mirrors.json'),
                             files=source_files, owner_uid=owner_uid, owner_gid=owner_gid)
    for row in measured['files']:
        entries[row['path']] = dict(bytes=row['bytes'], sha256=row['sha256'])
    timestamp = created_at if created_at is not None else datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    if type(timestamp) is not str or re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', timestamp) is None:
        raise ValueError('Canonical UTC creation time required')
    datetime.strptime(timestamp, '%Y-%m-%dT%H:%M:%SZ')
    payload = dict(schemaVersion=2, version=version, createdAt=timestamp, architecture=architecture, files=entries)
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
    _exclusive(directory / 'company-sources.json', manifest_raw)
    _exclusive(directory / 'release.json', raw)
    return payload

def prepare_deployment_payload(directory, source_root, version, architecture, *, source_module=None,
                               source_files=None, owner_uid=0, owner_gid=0, created_at=None):
    """Trusted builder: schema3 source/config/template byte binding, no activation."""
    directory = Path(directory)
    if type(version) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', version) is None or type(architecture) is not str or architecture != 'x86_64':
        raise ValueError('Supported company release version/architecture required')
    for name in ('company-sources.json', 'company-deployment.json', 'release.json'):
        if os.path.lexists(directory / name):
            raise ValueError('Company release metadata already exists; preserve partial state')
    source = source_module or _trusted_sibling('company_source.py')
    if tuple(source.INSTALLER_RUNTIME_SOURCES) != PLATFORM_HOST_SOURCES:
        raise ValueError('Exact company source catalog required')
    # Measure all 56 inputs in one held snapshot; no directory discovery.
    measured = source.create(source_root, paths=(*source.INSTALLER_RUNTIME_SOURCES, *COMPANY_DEPLOYMENT),
                             files=source_files, owner_uid=owner_uid, owner_gid=owner_gid)
    sources = dict(schemaVersion=1, scope='COMPANY_SOURCE_BYTES_ONLY',
                   files=[row for row in measured['files'] if row['path'] in source.INSTALLER_RUNTIME_SOURCES])
    deployment = dict(schemaVersion=1, scope='COMPANY_DEPLOYMENT_BYTES_ONLY',
                      files=[row for row in measured['files'] if row['path'] in COMPANY_DEPLOYMENT])
    if tuple(row['path'] for row in deployment['files']) != COMPANY_DEPLOYMENT or sum(row['bytes'] for row in deployment['files']) > 4 * 1024**2:
        raise ValueError('Exact bounded company deployment catalog required')
    sources_raw = source.encode(sources)
    deployment_raw = json.dumps(deployment, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
    if len(deployment_raw) > 8192:
        raise ValueError('Bounded company deployment manifest required')
    entries = {name: dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
               for name, raw in (('company-sources.json', sources_raw), ('company-deployment.json', deployment_raw))}
    configs = source.create(directory, paths=('images.lock.json', 'runtime-manifest.json', 'approved-mirrors.json'),
                            files=source_files, owner_uid=owner_uid, owner_gid=owner_gid)
    for row in configs['files']:
        entries[row['path']] = dict(bytes=row['bytes'], sha256=row['sha256'])
    timestamp = created_at if created_at is not None else datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    if type(timestamp) is not str or re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', timestamp) is None:
        raise ValueError('Canonical UTC creation time required')
    datetime.strptime(timestamp, '%Y-%m-%dT%H:%M:%SZ')
    payload = dict(schemaVersion=3, version=version, createdAt=timestamp, architecture=architecture, files=entries)
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii') + b'\n'
    _exclusive(directory / 'company-sources.json', sources_raw)
    _exclusive(directory / 'company-deployment.json', deployment_raw)
    _exclusive(directory / 'release.json', raw)
    return payload


PLATFORM_HOST_SOURCES = ('scripts/autosoft.sh', 'scripts/backup_quiescence.py', 'scripts/backup_recovery.py', 'scripts/boot_binding_refresh.py', 'scripts/bootstrap.py', 'scripts/build-company-release.sh', 'scripts/certificates.sh', 'scripts/checkpoint_admission.py', 'scripts/company_source.py', 'scripts/host_kernel_security.py', 'scripts/host_package_inventory.py', 'scripts/identity.py', 'scripts/install-lock.sh', 'scripts/install-runtime-gate.sh', 'scripts/install.sh', 'scripts/installation-status.py', 'scripts/installation_identity.py', 'scripts/installer_parent.py', 'scripts/keycloak-provision.mjs', 'scripts/keycloak-start.sh', 'scripts/lib.sh', 'scripts/maintenance-broker-security.mjs', 'scripts/maintenance.py', 'scripts/maintenance_broker_security.py', 'scripts/maintenance_image_export.py', 'scripts/maintenance_scanner.py', 'scripts/qualify-filesystem.py', 'scripts/qualify-samba.py', 'scripts/quota-helper.py', 'scripts/quota_allocation.py', 'scripts/quota_runtime.py', 'scripts/recovery_catalog.py', 'scripts/recovery_chain.py', 'scripts/recovery_services.py', 'scripts/recovery_tools.py', 'scripts/refresh-sources.py', 'scripts/registry_manifest.py', 'scripts/release-manifest.py', 'scripts/resolve-images.py', 'scripts/runtime_layout.py', 'scripts/runtime_pair_init.py', 'scripts/security-check.sh', 'scripts/sign-company-release.sh', 'scripts/startup_binding.py', 'scripts/storage-guard.sh', 'scripts/verify-release.py')

def prepare_platform_payload(directory,source_root,version,architecture,*,revision,git,
                             platform_module=None,source_module=None,platform_files=None,source_files=None,
                             owner_uid=0,owner_gid=0,created_at=None):
    """Explicit schema4 trusted producer; one complete clean Git capture, no sign."""
    directory = Path(directory)
    if type(version) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',version) is None or architecture != 'x86_64':
        raise ValueError('Supported company release version/architecture required')
    if type(revision) is not str or re.fullmatch('[a-f0-9]{40}',revision) is None or git is None:
        raise ValueError('Explicit reviewed revision and bounded trusted Git adapter required')
    generated = ('company-sources.json','company-deployment.json','platform-sources.json','platform-sources.tar.gz','release.json')
    if any(os.path.lexists(directory/name) for name in generated):
        raise ValueError('Company release metadata already exists; preserve partial state')
    platform = platform_module or _trusted_sibling('platform_source.py')
    source = source_module or _trusted_sibling('company_source.py')
    if tuple(source.INSTALLER_RUNTIME_SOURCES) != PLATFORM_HOST_SOURCES:
        raise ValueError('Independent exact company source catalog required')
    timestamp = created_at if created_at is not None else datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    if type(timestamp) is not str or re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z',timestamp) is None:
        raise ValueError('Canonical UTC creation time required')
    datetime.strptime(timestamp,'%Y-%m-%dT%H:%M:%SZ')
    with platform.capture_git_revision(source_root,revision,git=git,backend=platform_files,uid=owner_uid,gid=owner_gid) as captured:
        captured.recheck(); rows = {}
        for name in (*PLATFORM_HOST_SOURCES,*COMPANY_DEPLOYMENT):
            raw = captured.files.get(name)
            if type(raw) is not bytes or not 0 < len(raw) <= 1024**2:
                raise ValueError('Complete capture does not contain exact host/template bytes')
            rows[name] = dict(path=name,bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        sources = dict(schemaVersion=1,scope='COMPANY_SOURCE_BYTES_ONLY',files=[rows[name] for name in PLATFORM_HOST_SOURCES])
        deployment = dict(schemaVersion=1,scope='COMPANY_DEPLOYMENT_BYTES_ONLY',files=[rows[name] for name in COMPANY_DEPLOYMENT])
        if sum(row['bytes'] for row in sources['files']) > 16*1024**2 or sum(row['bytes'] for row in deployment['files']) > 4*1024**2:
            raise ValueError('Bounded company host/template catalog required')
        encode = lambda value:json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')+b'\n'
        sources_raw,deployment_raw = encode(sources),encode(deployment)
        if len(sources_raw)>32768 or len(deployment_raw)>8192: raise ValueError('Bounded company catalogs required')
        platform.verify_archive(captured.manifest_bytes,captured.archive_bytes,host_manifest_raw=sources_raw,
            deployment_manifest_raw=deployment_raw,host_paths=PLATFORM_HOST_SOURCES,deployment_paths=COMPANY_DEPLOYMENT)
        measured = source.create(directory,paths=('images.lock.json','runtime-manifest.json','approved-mirrors.json'),
                                 files=source_files,owner_uid=owner_uid,owner_gid=owner_gid)
        entries = {row['path']:dict(bytes=row['bytes'],sha256=row['sha256']) for row in measured['files']}
        if set(entries) != {'images.lock.json','runtime-manifest.json','approved-mirrors.json'}:
            raise ValueError('Exact signed configuration set required')
        output = {'company-sources.json':sources_raw,'company-deployment.json':deployment_raw,
                  'platform-sources.json':captured.manifest_bytes,'platform-sources.tar.gz':captured.archive_bytes}
        entries.update({name:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest()) for name,raw in output.items()})
        payload = dict(schemaVersion=4,version=version,createdAt=timestamp,architecture=architecture,files=entries)
        output['release.json'] = encode(payload)
        # All capacity, capture, archive and exact catalog checks precede writes.
        captured.recheck()
        for name,raw in output.items():
            captured.recheck();_exclusive(directory/name,raw);captured.recheck()
        return payload


def digest(reference):
    evidence=_trusted_sibling('registry_manifest.py').qualify(reference)
    if 'evidence' not in digest.__dict__:digest.evidence=[]
    digest.evidence.append(evidence)
    return evidence['reference']


def bounded_git(argv, *, env, limit, timeout):
    """Trusted producer's bounded Git transport; no shell or ambient Git config.

    NativeGit supplies the fixed read-only query grammar. Both pipes share one
    finite memory budget; timeout/overflow kills and reaps the owned process
    group. Raw diagnostics stay out of release metadata and terminal output.
    """
    import selectors
    import signal
    import time
    if (os.name != 'posix' or type(limit) is not int or not 0 < limit <= 16 * 1024 ** 2
            or type(timeout) is not int or not 0 < timeout <= 30
            or type(argv) is not tuple or not argv or argv[0] != '/usr/bin/git'):
        raise ValueError('Bounded native company Git query required')
    process = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
        start_new_session=True, cwd='/', bufsize=0)
    output, errors = bytearray(), bytearray()
    deadline = time.monotonic() + timeout
    reaped = False
    try:
        with selectors.DefaultSelector() as poll:
            for pipe, target in ((process.stdout, output), (process.stderr, errors)):
                os.set_blocking(pipe.fileno(), False)
                poll.register(pipe, selectors.EVENT_READ, target)
            while poll.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError('Company Git query exceeded its deadline')
                for key, unused in poll.select(min(remaining, .2)):
                    raw = os.read(key.fd, min(65536, limit + 1 - len(output) - len(errors)))
                    if not raw:
                        poll.unregister(key.fileobj)
                    else:
                        key.data.extend(raw)
                        if len(output) + len(errors) > limit:
                            raise ValueError('Company Git query exceeded its output limit')
            code = process.wait(timeout=max(.001, deadline - time.monotonic()))
            reaped = True
            if code != 0 or errors:
                raise ValueError('Company Git query failed; no source artifact emitted')
            return bytes(output)
    finally:
        # Fixed queries use no child helpers. Also remove descendants on an
        # abnormal exit so a failed producer cannot leave an inherited writer.
        if not reaped:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
        process.stdout.close(); process.stderr.close()


def protected_producer_directories(directory, source_root):
    """Shared native producer boundary, not permission to trust candidate input."""
    if os.name != 'posix' or os.getuid() != os.getgid() or os.getuid() != 0:
        raise ValueError('Trusted root-owned Linux company producer required')
    for path in (directory, source_root):
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError('Exact absolute protected company directories required')
        for parent in (path, *path.parents):
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != info.st_gid or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError('Protected company directory ancestry required')


class ProducerPrerequisiteUnavailable(ValueError):
    """An actionable fixed diagnostic before repository reads or output writes."""


def producer_git_prerequisite():
    """Check the actual fixed tool; never retry a repository read unprotected."""
    instruction = ('Use a company-approved, security-maintained Git package for this OS '
        'or an approved Linux builder. Do not remove --no-lazy-fetch or substitute '
        'an environment-only fallback.')
    if os.name != 'posix':
        raise ProducerPrerequisiteUnavailable('Company source production requires Linux. ' + instruction)
    environment = dict(PATH='/usr/bin:/bin', HOME='/nonexistent', LANG='C', LC_ALL='C', TZ='UTC',
        GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL='/dev/null',
        GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1')
    try:
        raw = bounded_git(('/usr/bin/git', '--version'), env=environment, limit=4096, timeout=10)
    except (OSError, ValueError):
        raise ProducerPrerequisiteUnavailable('Required /usr/bin/git is missing or cannot be checked. ' + instruction) from None
    parsed = re.fullmatch(rb'git version ([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,4})(?:[ .-][A-Za-z0-9._+-]{1,64})?\n', raw)
    if parsed is None:
        raise ProducerPrerequisiteUnavailable('Cannot identify the required /usr/bin/git version. ' + instruction)
    version = tuple(int(value) for value in parsed.groups())
    display = '.'.join(str(value) for value in version)
    if version < (2, 45, 1):
        raise ProducerPrerequisiteUnavailable('Company source capture requires Git 2.45.1 or newer; '
            'this host reports Git ' + display + '. ' + instruction)
    try:
        protected = bounded_git(('/usr/bin/git', '--no-lazy-fetch', '--version'),
            env=environment, limit=4096, timeout=10)
    except (OSError, ValueError):
        raise ProducerPrerequisiteUnavailable('Required /usr/bin/git cannot enforce --no-lazy-fetch. ' + instruction) from None
    if protected != raw:
        raise ProducerPrerequisiteUnavailable('Git prerequisite results disagree; keep the existing source unchanged. ' + instruction)
    return dict(scope='GIT_FUNCTIONAL_PREREQUISITE_ONLY', gitVersion=display,
        noLazyFetchOption=True, securityQualification=False, sourceCaptured=False)


def prepare_deployment_cli(argv):
    """Expose the original schema3 capture for a matching fresh foundation."""
    import argparse
    parser = argparse.ArgumentParser(description='Capture reviewed deployment source into a fresh schema3 release. Does not build/scan images, sign, install or activate.')
    parser.add_argument('directory', type=Path)
    parser.add_argument('source_root', type=Path)
    parser.add_argument('version')
    args = parser.parse_args(argv)
    protected_producer_directories(args.directory, args.source_root)
    result = prepare_deployment_payload(args.directory, args.source_root, args.version,
        'x86_64', owner_uid=0, owner_gid=0)
    raw = (args.directory / 'release.json').read_bytes()
    print(json.dumps(dict(scope='UNSIGNED_DEPLOYMENT_SOURCE_ONLY',
        schemaVersion=result['schemaVersion'], releaseSha256=hashlib.sha256(raw).hexdigest(),
        signed=False, imageSecurityQualified=False, installationActivated=False), sort_keys=True))


def prepare_platform_cli(argv):
    """Expose the existing schema4 producer without inventing image qualification."""
    import argparse
    parser = argparse.ArgumentParser(description='Capture reviewed clean Git source into a fresh schema4 release. Does not build/scan images, sign, install or activate.')
    parser.add_argument('directory', type=Path)
    parser.add_argument('source_root', type=Path)
    parser.add_argument('revision')
    parser.add_argument('version')
    args = parser.parse_args(argv)
    protected_producer_directories(args.directory, args.source_root)
    producer_git_prerequisite()
    # The three configuration files must already come from the reviewed image
    # pipeline. Their existence/hash is never labelled an image scan result.
    platform = _trusted_sibling('platform_source.py')
    result = prepare_platform_payload(args.directory, args.source_root, args.version,
        'x86_64', revision=args.revision, git=platform.NativeGit('/usr/bin/git', bounded_git),
        platform_module=platform, owner_uid=0, owner_gid=0)
    raw = (args.directory / 'release.json').read_bytes()
    print(json.dumps(dict(scope='UNSIGNED_COMPLETE_PLATFORM_SOURCE_ONLY',
        schemaVersion=result['schemaVersion'], sourceRevision=args.revision,
        releaseSha256=hashlib.sha256(raw).hexdigest(), signed=False,
        imageSecurityQualified=False, installationActivated=False), sort_keys=True))


class Blocked(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Blocked(message)


def parse(raw):
    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), 'Duplicate JSON keys.')
        return result

    def invalid(_):
        raise Blocked('Nonfinite value in scanner evidence.')

    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_constant=invalid)


def read(path, limit):
    require(not path.is_symlink() and path.is_file(), 'Expected a regular evidence file.')
    with path.open('rb') as f:
        data = f.read(limit + 1)
    require(0 < len(data) <= limit, 'Empty or oversized evidence.')
    return data


def instant(text):
    require(isinstance(text, str) and re.fullmatch(
        r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(Z|\+00:00)', text), 'Expected a UTC timestamp.')
    return datetime.fromisoformat(text.replace('Z', '+00:00'))


def feed(data, version, now, report_time):
    require(type(data['Version']) is int and data['Version'] == version, 'Unexpected advisory database schema.')
    update, deadline = instant(data['UpdatedAt']), instant(data['NextUpdate'])
    require(update <= report_time < deadline and -60 <= (now-update).total_seconds() <= 86400
            and now < deadline, 'Advisory database is stale or does not cover this scan. Refresh it and rescan.')


def is_scan_digest(value):
    return isinstance(value, str) and re.fullmatch('sha256:[a-f0-9]{64}', value) and value != 'sha256:'+'0'*64


def check_layers(archive, names, layers, ids):
    remaining = 16 * 1024**3
    for name, diff_id in zip(layers, ids):
        require(re.fullmatch(r'(blobs/sha256/[a-f0-9]{64}|[a-f0-9]{64}/layer\.tar)', name),
                'Unexpected saved layer path.')
        entry = names[name]
        require(entry.size <= 8 * 1024**3, 'Oversized saved layer.')
        digest = hashlib.sha256()
        with archive.extractfile(entry) as stream:
            if name.startswith('blobs/'):
                for block in iter(lambda: stream.read(1024**2), b''):
                    digest.update(block)
                require(digest.hexdigest() == name.rsplit('/', 1)[-1], 'Saved layer hash differs.')
                stream.seek(0)
            zipped = stream.read(2) == b'\x1f\x8b'
            stream.seek(0)
            content = gzip.GzipFile(fileobj=stream) if zipped else stream
            digest = hashlib.sha256()
            with content:
                for block in iter(lambda: content.read(1024**2), b''):
                    remaining -= len(block)
                    require(remaining >= 0, 'Image exceeds the uncompressed review limit.')
                    digest.update(block)
            require('sha256:'+digest.hexdigest() == diff_id,
                    'Layer content differs from the configuration or uses an unsupported compression format.')


def saved_image(path):
    # Inspect the single Docker save descriptor. Never extract files into the builder.
    require(path.is_file() and not path.is_symlink(), 'Missing image archive.')
    with tarfile.open(path, 'r:') as archive:
        names = {}
        for member in archive:
            require(len(names) < 4096 and member.name not in names and (member.isfile() or member.isdir())
                    and not member.name.startswith('/') and '..' not in member.name.split('/'),
                    'Unexpected image archive layout.')
            names[member.name] = member

        def document(name):
            item = names[name]
            require(item.isfile() and 0 < item.size <= 4*1024**2, 'Invalid image metadata.')
            return archive.extractfile(item).read()

        rows = parse(document('manifest.json'))
        require(isinstance(rows, list) and len(rows) == 1, 'Expected exactly one saved image.')
        record = rows[0]
        config_path = record['Config']
        raw = document(config_path)
        config_hash = hashlib.sha256(raw).hexdigest()
        require(config_path in (config_hash+'.json', 'blobs/sha256/'+config_hash), 'Configuration hash differs.')
        config = parse(raw)
        layers = record['Layers']
        ids = config['rootfs']['diff_ids']
        require(config['os'] == 'linux' and config['architecture'] == 'amd64'
                and config['rootfs']['type'] == 'layers'
                and type(layers) is list and type(ids) is list and 0 < len(layers) == len(ids) <= 128
                and all(is_scan_digest(v) for v in ids)
                and all(names[name].isfile() and names[name].size > 0 for name in layers),
                'Expected one complete Linux amd64 image.')
        check_layers(archive, names, layers, ids)
        return 'sha256:'+config_hash, ids


UPSTREAM_ROLES = frozenset('mysql redis rabbitmq registry caddy node python keycloak lego prometheus loki grafana otel trivy'.split())
GO_ENTRYPOINTS = {'registry':'registry', 'caddy':'caddy', 'otel':'otelcol-contrib', 'prometheus':'prometheus',
                  'loki':'loki', 'grafana':'grafana', 'trivy':'trivy', 'lego':'lego', 'runtime':'autosoft-runtime'}


def upstream_roles(profile):
    require(profile in ('core', 'full'), 'Unknown monitoring profile.')
    return UPSTREAM_ROLES - {'grafana'} if profile == 'core' else UPSTREAM_ROLES


def evaluate(report, expected, feeds, now, role, *, profile='full'):
    created = instant(report['CreatedAt'])
    require(-60 <= (now-created).total_seconds() <= 86400, 'Rescan the image with a current feed.')
    for version, db in feeds.items():
        feed(db, version, now, created)
    require(set(feeds) == {1, 2}, 'Both OS and Java advisory metadata are required.')
    image, layers = expected
    require(is_scan_digest(image) and type(layers) is list and 1 <= len(layers) <= 128
            and all(is_scan_digest(layer) for layer in layers), 'Invalid image configuration or layer inventory.')
    meta = report['Metadata']
    cfg = meta['ImageConfig']
    require(type(report['SchemaVersion']) is int and report['SchemaVersion'] == 2 and report['ArtifactType'] == 'container_image'
            and report['Trivy']['Version'] and isinstance(report['Trivy']['Version'], str)
            and meta['ImageID'] == image
            and meta['DiffIDs'] == layers and cfg['rootfs']['type'] == 'layers' and cfg['rootfs']['diff_ids'] == layers
            and cfg['os'] == 'linux' and cfg['architecture'] == 'amd64', 'Scanner inspected a different image.')
    require(not report.get('SuppressedFindings') and not report.get('Errors'), 'Incomplete scanner evidence.')
    os_info = meta.get('OS')
    if os_info is not None:
        require(os_info.get('EOSL', False) is False and os_info.get('Family') and os_info.get('Name'),
                'Unsupported, unrecognized or end-of-life system.')
    kinds = set()
    executables = set()
    count = 0
    findings = 0
    rows = report['Results']
    require(isinstance(rows, list) and rows, 'No package coverage. Check the image inventory.')
    for row in rows:
        kind = row['Type']
        require(isinstance(kind, str) and kind and not row.get('SuppressedFindings') and not row.get('Errors'),
                'Incomplete scanner result.')
        packages = row.get('Packages', [])
        require(isinstance(packages, list) and all(isinstance(p.get('Name'), str) and p['Name'] for p in packages),
                'Malformed package inventory.')
        if packages:
            kinds.add(kind)
            if kind == 'gobinary' and isinstance(row.get('Target'), str):
                executables.add(row['Target'].rsplit('/', 1)[-1])
        count += len(packages)
        vulnerabilities = row.get('Vulnerabilities', [])
        require(isinstance(vulnerabilities, list), 'Malformed advisory evidence.')
        findings += sum(v.get('Severity') != 'LOW' for v in vulnerabilities)
    require(count and (os_info is None or os_info['Family'] in kinds), 'Missing OS or package coverage.')
    built = {'platform','runtime','proxy','samba-connector','samba-fixture','mysql-recovery','filesystem-connector'}
    roles = upstream_roles(profile)
    require(role in built or role in {'upstream-'+key for key in roles}, 'Unexpected image role for this profile.')
    key = role.removeprefix('upstream-')
    if key == 'keycloak':
        require('jar' in kinds and os_info, 'Keycloak requires both Java and OS package coverage.')
    if key in GO_ENTRYPOINTS:
        require(GO_ENTRYPOINTS[key] in executables, 'Missing Go module inventory for the service executable.')
    if key in built or key in {'mysql', 'redis', 'rabbitmq', 'node', 'python', 'grafana'}:
        require(os_info, 'Missing OS inventory.')
    require(not findings, 'Medium or higher or unclassified findings block publication. Review the saved report.')
    result = dict(role=role, imageConfig=image, packages=count, types=sorted(kinds), scannerVersion=report['Trivy']['Version'],
                  scope='package-inventory-only', productionAuthorized=False)
    if profile == 'core':
        result['monitoringProfile'] = profile
    return result


def protected_hash(path, maximum):
    require(not path.is_symlink() and path.is_file() and 0 < path.stat().st_size <= maximum,
            'Unavailable or oversized build input.')
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024**2), b''):
            digest.update(block)
    return digest.hexdigest()


def _review_inputs(directory, lock_sha, profile):
    raw = read(directory/'upstream.lock.json', 65536)
    require(hashlib.sha256(raw).hexdigest() == lock_sha, 'Upstream lock changed during the build.')
    images = parse(raw)
    require(type(images) is dict and set(images) == upstream_roles(profile), 'Upstream lock differs from the selected profile.')
    require(all(type(ref) is str and ref.count('@') == 1 and ref.split('@')[0]
                and is_scan_digest(ref.split('@')[1]) for ref in images.values()), 'Invalid upstream image pin.')
    table = ''.join(f'{name}\t{images[name]}\n' for name in sorted(images)).encode()
    require(read(directory/'scan-inputs.tsv', 65536) == table, 'Scan list differs from the accepted lock.')
    cache = directory/'scan-cache'
    inputs = {'upstreamLockSha256': lock_sha}
    if profile == 'core':
        inputs['monitoringProfile'] = profile
    feeds = {}
    for version, sub, file in [(2, 'db','trivy.db'), (1, 'java-db','trivy-java.db')]:
        inputs[sub+'/'+file] = protected_hash(cache/sub/file, 4*1024**3)
        metadata = read(cache/sub/'metadata.json', 65536)
        inputs[sub+'/metadata.json'] = hashlib.sha256(metadata).hexdigest()
        feeds[version] = parse(metadata)
    return images, hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest(), feeds


def review_inputs(directory, lock_sha, *, profile='full'):
    return _review_inputs(directory, lock_sha, profile)[:2]


def _scan_time():
    return datetime.now(timezone.utc)


def _scan_receipt(raw, expected, feeds, role, reference, context, *, profile, upstream_config=None):
    require(re.fullmatch('[a-f0-9]{64}', context) and reference, 'Missing review context.')
    report = parse(raw)
    if expected is None:
        # An upstream lock pins a registry manifest, not a Docker config.
        # Use the archive receipt's config and cross-check both report layer
        # inventories. Registry publication supplies an independent pair.
        require(role.startswith('upstream-'), 'Registry identity is missing.')
        expected = upstream_config, report['Metadata']['DiffIDs']
    result = evaluate(report, expected, feeds, _scan_time(), role, profile=profile)
    return dict(result, reportSha256=hashlib.sha256(raw).hexdigest(), reference=reference, contextSha256=context)


def _recheck_receipt(directory, role, reference, context, feeds, *, profile, expected=None):
    """Reapply publication policy to the exact report bytes used for the receipt hash."""
    prefix = directory/'reports'/role
    receipt = parse(read(prefix.with_suffix('.inventory.json'), 65536))
    raw = read(prefix.with_suffix('.json'), 96*1024**2)
    try:
        actual = _scan_receipt(raw, expected, feeds, role, reference, context, profile=profile,
                               upstream_config=receipt['imageConfig'])
        # Python considers True == 1. Compare typed JSON, including every field.
        require(json.dumps(receipt, sort_keys=True, allow_nan=False) == json.dumps(actual, sort_keys=True),
                'Scan receipt differs from the reviewed image set.')
    except (LookupError, TypeError, AttributeError) as error:
        raise Blocked('Malformed scan evidence.') from error


def recheck_upstream(directory, lock_sha, context_sha, *, profile='full', published=()):
    images, context, feeds = _review_inputs(directory, lock_sha, profile)
    require(context == context_sha, 'The upstream lock or advisory databases changed. Discard these scan results.')
    expected = {'upstream-'+key+suffix for key in images for suffix in ('.json', '.inventory.json')}
    require({p.name for p in (directory/'reports').glob('upstream-*.json')} == expected,
            'Missing or unexpected reports for the selected profile.')
    for key in sorted(images):
        _recheck_receipt(directory, 'upstream-'+key, images[key], context, feeds, profile=profile)
    for row in published:
        require(type(row) is dict and type(row.get('tag')) is str and '/' in row['tag']
                and 'sourceConfigId' in row and 'filesystemDiffIds' in row, 'Incomplete registry evidence.')
        tag = row['tag']
        component = tag.rsplit('/', 1)[1].rsplit(':', 1)[0]
        require(component in {'platform', 'runtime', 'proxy', 'base-node', 'base-python', 'mysql-recovery',
                              'samba-connector', 'filesystem-connector'}, 'Unexpected published component.')
        base = {'base-node':'node', 'base-python':'python'}.get(component)
        role = 'upstream-'+base if base else component
        reference = images[base] if base else tag
        _recheck_receipt(directory, role, reference, context, feeds, profile=profile,
                         expected=(row['sourceConfigId'], row['filesystemDiffIds']))
    return images


def profile_args(parser, argv):
    parser.add_argument('--profile', action='append', choices=('full','core'))
    args = parser.parse_args(argv)
    if args.profile and len(args.profile) != 1:
        parser.error('Supply --profile only once.')
    args.profile = args.profile[0] if args.profile else 'full'
    return args


def check_scan_inputs_cli(argv):
    parser = argparse.ArgumentParser(description='Bind the profile, upstream lock and both advisory databases.', allow_abbrev=False)
    parser.add_argument('directory', type=Path)
    parser.add_argument('lock')
    parser.add_argument('context', nargs='?')
    args = profile_args(parser, argv)
    if args.context is None:
        print(review_inputs(args.directory, args.lock, profile=args.profile)[1])
    else:
        recheck_upstream(args.directory, args.lock, args.context, profile=args.profile)


def verify_scan_cli(argv):
    parser = argparse.ArgumentParser(description="Check one package report against the saved image and both advisory feeds.", allow_abbrev=False)
    for name in ('report', 'archive', 'cache'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--role', required=True)
    parser.add_argument('--reference', required=True)
    parser.add_argument('--context', required=True)
    args = profile_args(parser, argv)
    try:
        feeds = {v: parse(read(args.cache/name/'metadata.json', 65536)) for v, name in [(2, 'db'), (1, 'java-db')]}
        raw = read(args.report, 96*1024**2)
        expected = saved_image(args.archive)
        receipt = _scan_receipt(raw, expected, feeds, args.role, args.reference, args.context, profile=args.profile)
        print(json.dumps(receipt, sort_keys=True))
    except Blocked as error:
        print(str(error), file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, LookupError, AttributeError, RecursionError, OverflowError,
            tarfile.TarError, EOFError, zlib.error):
        print('Invalid or unavailable image, scan or feed. Check the protected build records.', file=sys.stderr)
        return 1
    return 0


def monitoring_services(images, *, profile='full'):
    """Keep the original full service map. Core is an explicit unsigned variant."""
    roles = upstream_roles(profile)
    require(set(images) == roles | {'platform','runtime','dependency_proxy'},
            'Service image inputs differ from the selected profile.')
    keys = {'mysql':'mysql','redis':'redis','rabbitmq':'rabbitmq','keycloak':'keycloak',
            'registry':'registry','dependency-proxy':'dependency_proxy','control':'platform',
            'worker':'platform','broker':'runtime','packager':'runtime','caddy':'caddy',
            'prometheus':'prometheus','loki':'loki','grafana':'grafana','otel':'otel'}
    result = {}
    if profile == 'core':
        del keys['grafana']
        result['monitoringProfile'] = profile
    result['serviceImages'] = {name: images[key] for name, key in keys.items()}
    return result


def production_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('directory', type=Path)
    for name in ('registry', 'version', 'lock', 'context'):
        parser.add_argument(name)
    args = profile_args(parser, argv)
    if args.profile == 'core' and (not re.fullmatch('[a-f0-9]{40}', os.environ.get('COMPLETE_PLATFORM_REVISION', ''))
                                   or os.environ.get('SIGNING_KEY') or os.environ.get('WITH_GRAFANA', '0') != '0'):
        parser.error('Core is available only for unsigned complete community releases without Grafana.')
    return args


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == '--check-scan-inputs':
        try:
            check_scan_inputs_cli(sys.argv[2:])
        except (OSError, ValueError, LookupError, TypeError, RecursionError):
            raise SystemExit('Upstream inputs or reports are unavailable or have changed. Stop and rescan.') from None
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == '--verify-image-scan':
        sys.exit(verify_scan_cli(sys.argv[2:]))
    if len(sys.argv) > 1 and sys.argv[1] == '--producer-preflight':
        if len(sys.argv) != 2: raise SystemExit('Usage: release-manifest.py --producer-preflight')
        try: print(json.dumps(producer_git_prerequisite(), sort_keys=True))
        except ProducerPrerequisiteUnavailable as error: raise SystemExit(str(error)) from None
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == '--complete-deployment-source':
        prepare_deployment_cli(sys.argv[2:])
        sys.exit(0)
    if len(sys.argv) > 1 and sys.argv[1] == '--complete-platform-source':
        try: prepare_platform_cli(sys.argv[2:])
        except ProducerPrerequisiteUnavailable as error: raise SystemExit(str(error)) from None
        sys.exit(0)
    args = production_args(sys.argv[1:])
    directory, registry, version = args.directory, args.registry.rstrip("/"), args.version
    complete_revision = os.environ.get('COMPLETE_PLATFORM_REVISION')
    if complete_revision:
        try: producer_git_prerequisite()
        except ProducerPrerequisiteUnavailable as error: raise SystemExit(str(error)) from None
    if any(os.path.lexists(directory / name) for name in ('company-sources.json', 'company-deployment.json', 'release.json')):
        raise SystemExit('Existing company release metadata must be preserved')
    images = recheck_upstream(directory, args.lock, args.context, profile=args.profile)
    images.update(platform=digest(f"{registry}/platform:{version}"), runtime=digest(f"{registry}/runtime:{version}"), dependency_proxy=digest(f"{registry}/proxy:{version}"))
    base = digest(f"{registry}/base-node:{version}")
    private = "registry:5000/base/node@" + base.split("@", 1)[1]
    manifest = dict(schemaVersion=1, registry="registry:5000", scannerImage=images["trivy"], scannerCache="/data/security-cache", dependencyProxy="http://dependency-proxy:3128", allowedPackageHosts=["registry.npmjs.org","pypi.org","files.pythonhosted.org"], templates={})
    manifest.update(monitoring_services(images, profile=args.profile))
    for name in ("node-web", "node-api", "node-worker", "node-mcp"):
        manifest["templates"][name] = dict(toolchainImage=base, runtimeImage=private, entrypoint=["node", "/app/server.mjs"], port=8080)
    mirrors = [dict(sourceImage=base, targetImage=private)]
    python_base=digest(f'{registry}/base-python:{version}')
    python_private='registry:5000/base/python@'+python_base.split('@',1)[1]
    manifest['templates']['python-api']=dict(toolchainImage=python_base,runtimeImage=python_private,entrypoint=['python','/app/server.py'],port=8080)
    mirrors.append(dict(sourceImage=python_base,targetImage=python_private))
    qualification=directory/'reports/samba-protocol.json'
    if qualification.exists():
        report=json.loads(qualification.read_text())
        if report.get('status')!='passed' or report.get('encryptedDialect')!='SMB3.1.1' or report.get('fixtureOnly') is not True:
            raise SystemExit('Only successful actual synthetic SMB protocol qualification can enable the connector')
        connector_source=digest(f'{registry}/samba-connector:{version}')
        current_id=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',f'{registry}/samba-connector:{version}'],text=True).strip()
        current_source=(Path(__file__).resolve().parents[1]/'deploy/connectors/samba.py').read_bytes()
        if report.get('connectorImageID')!=current_id or report.get('sourceSha256')!=hashlib.sha256(current_source).hexdigest():
            raise SystemExit('Connector qualification no longer matches the exact built image/source')
        connector_private='registry:5000/connectors/samba@'+connector_source.split('@',1)[1]
        images['samba_connector']=connector_source
        manifest['connectors']={'samba':dict(image=connector_private,protocolQualification=dict(status='passed',reportSha256=hashlib.sha256(qualification.read_bytes()).hexdigest(),checkedAt=report['checkedAt'],scope='synthetic-samba-server'))}
        mirrors.append(dict(sourceImage=connector_source,targetImage=connector_private))
    recovery_scan=directory/'reports/mysql-recovery.json'
    if recovery_scan.exists():
        # The fixed recovery Dockerfile checks signed exact MySQL client RPMs;
        # company pipeline scan gates run before this prepared manifest.
        images['mysql_recovery']=digest(f'{registry}/mysql-recovery:{version}')
    filesystem_qualification=directory/'reports/filesystem-protocol.json'
    if filesystem_qualification.exists():
        report=json.loads(filesystem_qualification.read_text())
        filesystem_source=digest(f'{registry}/filesystem-connector:{version}')
        current_id=subprocess.check_output(['docker','image','inspect','--format','{{.Id}}',f'{registry}/filesystem-connector:{version}'],text=True).strip()
        current_source=(Path(__file__).resolve().parents[1]/'deploy/connectors/filesystem.py').read_bytes()
        source_hash=hashlib.sha256(current_source).hexdigest()
        if report.get('status')!='passed' or report.get('fixtureOnly') is not True or report.get('scope')!='synthetic-readonly-filesystem-runsc' or report.get('connectorImageID')!=current_id or report.get('sourceSha256')!=source_hash:
            raise SystemExit('Filesystem qualification must match the exact real runsc-tested image and company source')
        filesystem_private='registry:5000/connectors/filesystem@'+filesystem_source.split('@',1)[1]
        images['filesystem_connector']=filesystem_source
        manifest.setdefault('connectors',{})['filesystem']=dict(image=filesystem_private,sourceSha256=source_hash,protocolQualification=dict(status='passed',reportSha256=hashlib.sha256(filesystem_qualification.read_bytes()).hexdigest(),checkedAt=report['checkedAt'],scope='synthetic-readonly-filesystem-runsc'))
        mirrors.append(dict(sourceImage=filesystem_source,targetImage=filesystem_private))
    # Registry checks can outlive a feed. Recheck all inputs and reports at the
    # last boundary before writing the release, including the pushed config IDs.
    recheck_upstream(directory, args.lock, args.context, profile=args.profile, published=digest.evidence)
    for name, payload in (("images.lock.json", images), ("runtime-manifest.json", manifest), ("approved-mirrors.json", mirrors)):
        (directory / name).write_text(json.dumps(payload, indent=2) + "\n")
    if complete_revision:
        platform = _trusted_sibling('platform_source.py')
        prepare_platform_payload(directory, Path(__file__).resolve().parents[1], version,
            'x86_64', revision=complete_revision, git=platform.NativeGit('/usr/bin/git', bounded_git),
            platform_module=platform, owner_uid=os.getuid(), owner_gid=os.getgid())
    else:
        prepare_deployment_payload(directory, Path(__file__).resolve().parents[1], version,
                        subprocess.check_output(["uname", "-m"], text=True).strip(),
                        owner_uid=os.getuid(), owner_gid=os.getgid())
    reports=directory/'reports';reports.mkdir(exist_ok=True)
    (reports/'registry-content.json').write_text(json.dumps(dict(schemaVersion=1,scope='Target registry manifest/config/available layer comparison against independently inspected Linux amd64 source images',images=digest.evidence),indent=2)+'\n')
