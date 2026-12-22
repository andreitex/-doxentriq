#!/usr/bin/env python3
"""Stage or recheck an owner-built, independently digest-pinned source release.

This separate entry has no signing, company installer or activation authority.
The operator trusts this tool and its local modules before supplying a bundle.
"""
import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import sys
from types import MappingProxyType
from typing import NamedTuple


def trusted_module(name):
    # Fixed siblings in the operator's trusted tools. Never load a candidate
    # archive's verifier, resolver, bootstrap or parser, even after pinning.
    spec = importlib.util.spec_from_file_location('owner_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


V = trusted_module('verify-release')
PLATFORM = trusted_module('platform_source')
IMAGES = trusted_module('resolve-images')
BOOT = trusted_module('bootstrap')
SERVICES = {
    'mysql': 'mysql', 'redis': 'redis', 'rabbitmq': 'rabbitmq', 'keycloak': 'keycloak',
    'registry': 'registry', 'dependency-proxy': 'dependency_proxy', 'control': 'platform',
    'worker': 'platform', 'broker': 'runtime', 'packager': 'runtime', 'caddy': 'caddy',
    'prometheus': 'prometheus', 'loki': 'loki', 'grafana': 'grafana', 'otel': 'otel',
}


class Refused(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def path(value, *, destination=False):
    text = os.fspath(value)
    p = Path(text)
    longest = p / 'release' if destination else p
    require(p.is_absolute() and p.anchor == '/' and len(p.parts) > 2 and len(longest.parts) <= 32
            and '..' not in p.parts and str(p) == text and len(str(longest)) <= 2048,
            'Use a canonical absolute path below an existing protected directory.')
    return p


def _monitoring_profile(runtime):
    require(type(runtime) is dict, 'A runtime manifest is required.')
    if 'monitoringProfile' not in runtime:
        return 'full'
    require(runtime['monitoringProfile'] == 'core', 'Unknown owner monitoring profile.')
    return 'core'


def profile(release):
    """Read the explicit profile from verified release bytes, never infer it from missing images."""
    return _monitoring_profile(V.decode(release['runtime-manifest.json'], V.CONFIG_LIMIT))


def services(profile):
    require(profile in ('core', 'full'), 'Unknown owner monitoring profile.')
    return {name: key for name, key in SERVICES.items() if profile == 'full' or name != 'grafana'}


def check_images(release):
    # Check the concrete service, scanner and mirror graph without invoking
    # Docker. The build scans and the launch-time security gate remain separate.
    images, runtime, mirrors = (V.decode(release[name], V.CONFIG_LIMIT) for name in
                               ('images.lock.json', 'runtime-manifest.json', 'approved-mirrors.json'))
    reason = 'The runtime, image lock and mirror references must match exactly.'
    require(type(images) is dict and type(runtime) is dict and type(mirrors) is list, reason)
    monitoring = _monitoring_profile(runtime)
    IMAGES.validate(images, profile=monitoring)
    require(all(not image.endswith(':' + '0'*64) for image in images.values()), reason)
    require(type(runtime.get('schemaVersion')) is int and runtime['schemaVersion'] == 1
            and runtime.get('registry') == 'registry:5000'
            and runtime.get('dependencyProxy') == 'http://dependency-proxy:3128'
            and runtime.get('scannerImage') == images['trivy']
            and runtime.get('serviceImages') == {key: images[name] for key, name in services(monitoring).items()}, reason)
    require(BOOT.package_hosts_match(runtime.get('allowedPackageHosts')), reason)
    templates = runtime.get('templates')
    require(type(templates) is dict and set(templates) ==
            {'node-web', 'node-api', 'node-worker', 'node-mcp', 'python-api'}, reason)
    for name, row in templates.items():
        language = name.split('-')[0]
        require(type(row) is dict and type(row.get('toolchainImage')) is str
                and IMAGES.PIN.fullmatch(row['toolchainImage'])
                and not row['toolchainImage'].endswith(':' + '0'*64)
                and row.get('runtimeImage') == 'registry:5000/base/' + language + '@' + row['toolchainImage'].split('@')[1], reason)
    connectors = runtime.get('connectors', {})
    require(type(connectors) is dict and set(connectors) ==
            {kind for kind in ('samba', 'filesystem') if kind + '_connector' in images}, reason)
    for row in connectors.values():
        require(type(row) is dict and type(row.get('protocolQualification')) is dict
                and row['protocolQualification'].get('status') == 'passed'
                and V.digest(row['protocolQualification'].get('reportSha256')), reason)
    BOOT.validate_mirrors(mirrors, runtime, images)
    return monitoring


def read_configuration(path, limit):
    """Read one bounded, private-tree configuration file without following its final link."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= limit:
        raise ValueError('Community configuration needs bounded regular files without links')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        raw = stream.read(limit + 1)
        for info in (os.fstat(stream.fileno()), path.lstat()):
            # Only POSIX provides consistent metadata-change times for both
            # descriptor and path stat calls.
            if (not os.path.samestat(before, info) or (os.name == 'posix' and before.st_ctime_ns != info.st_ctime_ns)
                    or before.st_mtime_ns != info.st_mtime_ns or info.st_nlink != 1
                    or before.st_size != len(raw) or info.st_size != len(raw)):
                raise ValueError('Community configuration changed during inspection')
        return raw


def core_inputs(data):
    release = {name: read_configuration(data / 'config' / name, V.CONFIG_LIMIT)
               for name in ('images.lock.json', 'runtime-manifest.json', 'approved-mirrors.json')}
    if check_images(release) != 'core':
        raise ValueError('Core monitoring requires the matching release and image lock')
    for entry in ('grafana', 'tls/grafana', 'secrets/grafana', 'config/grafana-datasources.yml'):
        path = data / entry
        if os.path.lexists(path):
            raise ValueError('Preserve existing Grafana data for IT review before choosing core monitoring')
    # An interrupted full render can leave a live route or service image even
    # when its separate secret and certificate directories are absent.
    for name, marker in (('Caddyfile', b'grafana:3000'), ('caddy.json', b'grafana:3000'),
                         ('compose.env', b'\ngrafana_image=')):
        path = data / 'config' / name
        if os.path.lexists(path) and marker in b'\n' + read_configuration(path, V.CONFIG_LIMIT).lower():
            raise ValueError('Preserve existing Grafana configuration for IT review')
    return (V.decode(release['images.lock.json'], V.CONFIG_LIMIT),
            V.decode(release['runtime-manifest.json'], V.CONFIG_LIMIT))


# Only this separately loaded bootstrap instance may read a core release.
BOOT._owner_core_inputs = core_inputs


class OwnerSource(NamedTuple):
    """Immutable verified data for a separate consumer. No path-based trust."""
    release: MappingProxyType
    files: MappingProxyType
    git_modes: MappingProxyType
    receipt: bytes


def capture(directory, expected_sha256):
    directory = path(directory)
    require(V.digest(expected_sha256) and expected_sha256 != '0'*64,
            'Supply the independently approved lowercase release SHA-256.')
    owner = os.geteuid(), os.getegid()
    backend = V.NativeFiles()
    with V.PlatformInputSnapshot(directory, backend, *owner) as bundle, \
            V.PlatformArchiveSnapshot(directory, backend, *owner) as archive:
        raw = bundle.read('release.json', V.RELEASE_LIMIT)
        require(sha(raw) == expected_sha256, 'The release differs from the independent digest.')
        # This mode is explicit. Never reinterpret a failed company signature.
        require(not exists(bundle.root_directory(), 'release.sig'),
                'A signature is present. Use the signed release workflow.')
        release = V.validate_platform_release(V.decode(raw, V.RELEASE_LIMIT, canonical_only=True), 'x86_64')
        data = {'release.json': raw}
        for name, row in release['files'].items():
            blob = archive.read_archive() if name == 'platform-sources.tar.gz' else bundle.read(name, row['bytes'])
            require(len(blob) == row['bytes'] and sha(blob) == row['sha256'],
                    'A release component differs from its manifest.')
            data[name] = blob
        bundle.recheck()
        archive.recheck()

    V.source_manifest(data['company-sources.json'])
    V.deployment_manifest(data['company-deployment.json'])
    header = V.platform_manifest_header(data['platform-sources.json'])
    require(header['archive'] == release['files']['platform-sources.tar.gz'], 'Archive records disagree.')
    source = PLATFORM.verify_archive(
        data['platform-sources.json'], data['platform-sources.tar.gz'],
        host_manifest_raw=data['company-sources.json'], deployment_manifest_raw=data['company-deployment.json'],
        host_paths=V.COMPANY_SOURCES, deployment_paths=V.COMPANY_DEPLOYMENT)
    monitoring = check_images(data)
    receipt = dict(schemaVersion=1, scope='OWNER_SOURCE_ONLY', trust='independent-sha256',
                   releaseSha256=expected_sha256, version=release['version'],
                   sourceRevision=source.source_revision, sourceTree=source.source_tree,
                   fileCount=len(source.files), signatureVerified=False,
                   productionAuthorized=False, servicesStarted=False)
    # A full stage must still verify byte-for-byte against its original receipt.
    if monitoring == 'core':
        receipt['monitoringProfile'] = monitoring
    return OwnerSource(MappingProxyType(data), source.files, source.git_modes, V.canonical(receipt))


def contents(source):
    tree = {'release': dict(source.release), 'source': {}, 'owner-source.json': source.receipt}
    for path_name, raw in source.files.items():
        branch = tree['source']
        *parts, name = PLATFORM.relative_path(path_name).split('/')
        for part in parts:
            branch = branch.setdefault(part, {})
        branch[name] = raw
    return tree


def exists(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def identity(info):
    return tuple(getattr(info, field) for field in V.FIELDS)


@contextmanager
def entry(parent, name, directory, *, create=False):
    flags = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    if directory:
        flags |= os.O_DIRECTORY | os.O_RDONLY
    elif create:
        flags |= os.O_WRONLY | os.O_CREAT | os.O_EXCL
    else:
        flags |= os.O_RDONLY
    if create and directory:
        os.mkdir(name, 0o700, dir_fd=parent)
    info = lambda: os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not create:
        before = info()
        require((stat.S_ISDIR if directory else stat.S_ISREG)(before.st_mode),
                'Unexpected file type in the staged source.')
    fd = os.open(name, flags, 0o400, dir_fd=parent)
    try:
        start = os.fstat(fd)
        require((start.st_uid, start.st_gid) == (os.geteuid(), os.getegid())
                and (directory or start.st_nlink == 1)
                and stat.S_IMODE(start.st_mode) == ((0o700 if create else 0o500) if directory else 0o400)
                and identity(start) == identity(info())
                and (create or identity(before) == identity(start)), 'Staged ownership, mode or identity differs.')
        yield fd
        if create:
            if directory:
                os.fchmod(fd, 0o500)
            os.fsync(fd)
        final = os.fstat(fd)
        require(identity(final) == identity(info()) and (create or identity(final) == identity(start)),
                'A staged file or directory changed during the operation.')
    finally:
        os.close(fd)


def write_tree(fd, tree):
    for name, value in tree.items():
        with entry(fd, name, isinstance(value, dict), create=True) as out:
            if isinstance(value, dict):
                write_tree(out, value)
            else:
                offset = 0
                while offset < len(value):
                    count = os.write(out, value[offset:offset+65536])
                    require(count > 0, 'Writing the source stopped early.')
                    offset += count


def verify_tree(fd, tree):
    remaining = set(tree)
    with os.scandir(fd) as members:
        for member in members:
            require(member.name in remaining, 'An unexpected file is present in the stage.')
            remaining.remove(member.name)
    require(not remaining, 'The stage is incomplete.')
    for name, value in tree.items():
        with entry(fd, name, isinstance(value, dict)) as child:
            if isinstance(value, dict):
                verify_tree(child, value)
            else:
                require(os.fstat(child).st_size == len(value), 'A staged file has the wrong length.')
                offset = 0
                while offset < len(value):
                    block = os.read(child, min(65536, len(value) - offset))
                    require(block and block == value[offset:offset+len(block)], 'A staged file changed.')
                    offset += len(block)
                require(not os.read(child, 1), 'A staged file grew.')


def materialize(destination, source, *, allow_create):
    tree = contents(source)
    with V.Snapshot(destination.parent, V.NativeFiles(), os.geteuid(), os.getegid()) as parent:
        directory = parent.root_directory()
        created = False
        if allow_create and not exists(directory, destination.name):
            with entry(directory, destination.name, True, create=True) as root:
                write_tree(root, tree)
            os.fsync(directory)
            created = True
        parent.guard()
        with entry(directory, destination.name, True) as root:
            verify_tree(root, tree)
        parent.guard()
    return created


def stage(bundle, destination, expected_sha256):
    bundle, destination = path(bundle), path(destination, destination=True)
    require(bundle != destination and bundle not in destination.parents and destination not in bundle.parents,
            'Keep the release bundle and destination separate.')
    source = capture(bundle, expected_sha256)
    created = materialize(destination, source, allow_create=True)
    return source, created


def check(destination, expected_sha256):
    """Return verified immutable bytes, never permission to execute a path."""
    destination = path(destination, destination=True)
    source = capture(destination / 'release', expected_sha256)
    materialize(destination, source, allow_create=False)
    return source


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error('Supply each path and digest only once.')
        setattr(namespace, self.dest, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest='operation', required=True)
    for name in ('stage', 'check'):
        action = actions.add_parser(name, allow_abbrev=False)
        action.add_argument('--destination', action=Once, required=True)
        action.add_argument('--release-sha256', action=Once, required=True)
        if name == 'stage':
            action.add_argument('--bundle', action=Once, required=True)
    args = parser.parse_args()
    try:
        require(sys.platform == 'linux' and os.uname().machine == 'x86_64', 'Use x86-64 Linux.')
        os.umask(0o077)
        if args.operation == 'stage':
            source, created = stage(args.bundle, args.destination, args.release_sha256)
        else:
            source, created = check(args.destination, args.release_sha256), False
        result = V.decode(source.receipt, 4096)
        result['created'] = created
        sys.stdout.buffer.write(V.canonical(result))
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        reason = str(exc) if isinstance(exc, Refused) else 'Check the protected paths and complete schema-4 bundle.'
        print('Owner source verification stopped. ' + reason + ' Preserve any partial stage for inspection.',
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
