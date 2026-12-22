#!/usr/bin/env python3
"""Check owner-pinned stack images offline or inspect an already running local Docker engine."""
import argparse
from contextlib import closing, contextmanager, ExitStack
import http.client
import importlib.util
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time

# Only the trusted checkout supplies code. Never import or execute a staged file.
HERE = Path(__file__).absolute().parent
SPEC = importlib.util.spec_from_file_location('owner_source', HERE / 'owner_source.py')
O = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(O)
S = O.trusted_module('maintenance_scanner')
V, I = O.V, O.IMAGES
SCOPE = 'OWNER_IMAGE_INVENTORY_ONLY'
SERVICES = O.SERVICES
LOCK = 'images.lock.json'
COMPOSE = 'deploy/compose.yaml'
LIMIT = 16 * 1024**2
FAILURES = (OSError, ValueError, TypeError, RecursionError, OverflowError, KeyError,
            subprocess.SubprocessError, http.client.HTTPException)
GUIDANCE = {
    'input': 'Check the protected paths, SHA-256 and Compose version. Replace incomplete or invalid locks with the reviewed originals.',
    'pin': 'Lock bytes differ from the approved SHA-256. Stop and obtain the exact approved file.',
    'docker': 'Check local Docker service, protected socket, API access and engine stability. Do not bypass storage startup checks.',
    'missing': 'Have IT supply the exact approved Linux amd64 images to the local engine, then repeat --live.',
    'changed': 'A repository is present without its approved digest. Restore the approved digest. Do not substitute a tag.',
    'blocked': 'Check immutable references, exact repository digests and Linux amd64 metadata. Review with IT before retrying.',
    'pinned': 'Run --live on the target VM to check actual image availability.',
    'matched': 'Verify current scans, runtime, mirrors and release approvals separately. This report never authorizes startup.',
}


class WrongPin(ValueError):
    pass


def inputs(args):
    if args.destination is not None:
        O.require(args.profile is None, 'The release selects the monitoring profile.')
        source = O.check(args.destination, args.release_sha256)
        profile = O.profile(source.release)
        O.require(source.files[COMPOSE] == (HERE.parent / COMPOSE).read_bytes(), 'compose')
        raw = source.release[LOCK]
        mirrors = V.decode(source.release['approved-mirrors.json'], V.CONFIG_LIMIT)
    else:
        profile = 'full' if args.profile is None else args.profile
        p = O.path(args.lock)
        with V.Snapshot(p.parent, V.NativeFiles(), os.geteuid(), os.getegid()) as folder:
            raw = folder.read(p.name, V.CONFIG_LIMIT)
            folder.recheck()
        mirrors = []
    digest = O.sha(raw)
    if args.destination is None or args.lock_sha256 is not None:
        if args.lock_sha256 != digest:
            raise WrongPin
    images = V.decode(raw, V.CONFIG_LIMIT)
    O.require(type(images) is dict, 'lock')
    # A staged release has separately pinned mirror sources. Never require the
    # private registry to be running before the initial inventory.
    extra = {}
    for language in ('node', 'python'):
        sources = {row['sourceImage'] for row in mirrors
                   if row['targetImage'].startswith('registry:5000/base/' + language + '@')}
        for i, ref in enumerate(sorted(sources), 1):
            extra['base_' + language + (f'_{i}' if i > 1 else '')] = ref
    return images, extra, digest, profile


def repository(name):
    """Match Docker Hub's familiar and fully qualified forms, never just a digest."""
    host, _, tail = name.partition('/')
    if not tail or ('.' not in host and ':' not in host and host != 'localhost'):
        host, tail = 'docker.io', name
    if host == 'index.docker.io':
        host = 'docker.io'
    if host == 'docker.io' and '/' not in tail:
        tail = 'library/' + tail
    return host + '/' + tail


def pin(value):
    if not isinstance(value, str) or not I.PIN.fullmatch(value) or value.endswith(':' + '0'*64):
        return None
    name, digest = value.split('@')
    repo = repository(name)
    # A reference becomes part of a local HTTP GET path. Forbid tags, URL
    # components, traversal, missing path segments and unusual registry names.
    host, path = repo.split('/', 1)
    if (len(repo) > 255 or not re.fullmatch(r'[a-z0-9]+(?:[.-][a-z0-9]+)*(?::[0-9]{1,5})?', host)
            or (':' in host and not 1 <= int(host.split(':')[1]) <= 65535)
            or not all(re.fullmatch(r'[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*', part)
                       for part in path.split('/'))):
        return None
    return repo + '@' + digest


def daemon():
    # A socket probe by itself could start a socket-activated idle daemon.
    proc = subprocess.run(['/usr/bin/systemctl', 'show', '-p', 'ActiveState', '-p', 'MainPID', 'docker.service'],
                          env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=5)
    fields = dict(line.split('=', 1) for line in proc.stdout.decode('ascii').splitlines())
    pid = int(fields['MainPID'])
    O.require(fields['ActiveState'] == 'active' and pid > 1 and
              os.readlink('/proc/%d/exe' % pid) == '/usr/bin/dockerd', 'inactive')
    return pid, S.local_socket_proof()


class LocalDocker(http.client.HTTPConnection):
    """One bounded local connection, no redirects, retries, remote contexts or credentials."""
    _images = '/v1.48/images/'

    def connect(self):
        raise O.Refused('reconnect')

    def open(self):
        self.deadline = time.monotonic() + 45
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(5)
        self.sock.connect('/run/docker.sock')

    def get(self, suffix):
        O.require(self.sock is not None and time.monotonic() < self.deadline, 'timeout')
        self.request('GET', self._images + suffix)
        with self.getresponse() as response:
            O.require(response.status == 200 and response.headers.get_content_type() == 'application/json', 'response')
            raw = response.read(LIMIT + 1)
            O.require(len(raw) <= LIMIT and time.monotonic() < self.deadline, 'limit')
            return S.typed_json(raw)


def digests(row):
    O.require(type(row) is dict and isinstance(row.get('Id'), str) and S.DIGEST.fullmatch(row['Id'])
              and not row['Id'].endswith('0'*64)
              and 'RepoDigests' in row, 'identity')
    values = row['RepoDigests']
    if values is None:
        return set()
    O.require(type(values) is list and all(type(value) is str for value in values), 'digests')
    return {pin(value) for value in values} - {None}


def index(get, repos):
    rows = get('json?all=1')
    O.require(type(rows) is list, 'inventory')
    current = {name: set() for name in repos}
    for row in rows:
        for ref in digests(row):
            name = ref.split('@')[0]
            if name in current:
                current[name].add((ref, row['Id']))
        tags = row.get('RepoTags')
        if tags is not None:
            O.require(type(tags) is list and all(type(tag) is str for tag in tags), 'tags')
            for tag in tags:
                name = repository(tag.rsplit(':', 1)[0])
                if name in current:
                    current[name].add((None, row['Id']))
    return current


def inspect(get, refs):
    first = index(get, {ref.split('@')[0] for ref in refs.values()})
    result = {}
    for key, ref in refs.items():
        local = first[ref.split('@')[0]]
        candidates = [image_id for value, image_id in local if value == ref]
        if not candidates:
            result[key] = 'changed' if any(value for value, _ in local) else 'blocked' if local else 'missing'
            continue
        row = get(ref + '/json')
        valid = (ref in digests(row) and candidates == [row['Id']] and row.get('Os') == 'linux'
                 and row.get('Architecture') == 'amd64')
        result[key] = 'matched' if valid else 'blocked'
    O.require(first == index(get, first), 'drift')
    return result


def live(refs):
    proof = daemon()
    with closing(LocalDocker('localhost')) as client:
        client.open()
        states = inspect(client.get, refs)
    O.require(daemon() == proof, 'changed')
    return states


# The display-only inventory above deliberately accepts less evidence. A
# concrete identity needs both a Docker manifest and the reviewed config.
class _ConcreteDocker(LocalDocker):
    # v1.48 includes Descriptor. Explicit image-inspect platform selection
    # requires v1.49 and the JSON encoding of the OCI platform.
    _images = '/v1.49/images/'


_QUERY = '/json?platform=%7B%22architecture%22%3A%22amd64%22%2C%22os%22%3A%22linux%22%7D'
_PLATFORM = {'architecture': 'amd64', 'os': 'linux'}
_LIMIT = 2 << 20
_CONTENT = ('containerd', 'io.containerd.content.v1.content', 'blobs', 'sha256')
_CONFIGS = {'application/vnd.oci.image.config.v1+json', 'application/vnd.docker.container.image.v1+json'}
_RAW = {'application/vnd.oci.image.layer.v1.tar', 'application/vnd.docker.image.rootfs.diff.tar'}
_LAYERS = _RAW | {'application/vnd.oci.image.layer.v1.tar+gzip', 'application/vnd.oci.image.layer.v1.tar+zstd',
                  'application/vnd.docker.image.rootfs.diff.tar.gzip'}


def _exact(ok):
    O.require(ok, 'image identity')


def _reviewed(reviewed):
    _exact(type(reviewed) is dict and 0 < len(reviewed) <= len(SERVICES) and reviewed.keys() <= SERVICES.keys())
    result, shared, owners = {}, {}, {}
    for service, spec in reviewed.items():
        _exact(type(spec) is dict and spec.keys() == {'reference', 'platform', 'configDigest'}
               and spec['platform'] == 'linux/amd64')
        ref = I.pin(spec['reference'])
        manifest, config = ref.split('@')[1], spec['configDigest']
        _exact(type(config) is str and I.DIGEST.fullmatch(config) and config != manifest)
        # The worker/control and broker/packager pairs intentionally share
        # images. Independent services must not silently collapse to one ID.
        key = SERVICES[service]
        _exact(shared.setdefault(key, (ref, config)) == (ref, config))
        for value in (manifest, config):
            _exact(owners.setdefault(value, key) == key)
        result[service] = (ref, config)
    return result


def _mount(fd):
    with open(f'/proc/self/fdinfo/{fd}', 'rb') as info:
        matches = re.findall(rb'^mnt_id:\s*([0-9]+)$', info.read(4096), re.M)
    _exact(len(matches) == 1)
    return matches[0]


@contextmanager
def _store(data):
    # The caller binds the encrypted mount to the installation. Anchor every
    # lookup below that root and refuse any nested mounts, even bind mounts.
    raw = os.fspath(data)
    path = Path(raw)
    _exact(path.anchor == '/' and str(path) == raw and '..' not in path.parts
           and 2 <= len(path.parts) <= 64 and len(raw) <= 4096)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as stack:
        parent, mount = None, None
        edges = []
        for i, part in enumerate(path.parts + _CONTENT, 1):
            fd = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            _exact(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)
            if i == len(path.parts):
                _exact(stat.S_IMODE(info.st_mode) == 0o700)
                mount = _mount(fd)
            if mount is not None:
                _exact(_mount(fd) == mount)
            edges.append((parent, part, info))
            parent = fd
        yield parent
        for parent, part, info in edges:
            current = os.stat(part, dir_fd=parent, follow_symlinks=False)
            _exact(os.path.samestat(info, current) and info.st_mode == current.st_mode
                   and info.st_uid == current.st_uid and info.st_gid == current.st_gid)


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _blob(directory, descriptor):
    digest, size = descriptor['digest'], descriptor['size']
    _exact(type(digest) is str and I.DIGEST.fullmatch(digest) and type(size) is int and 0 < size <= _LIMIT)
    name = digest[7:]
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    _exact(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == size
           and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o7022)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
    with os.fdopen(fd, 'rb') as stream:
        _exact(_identity(os.fstat(fd)) == _identity(info) and _mount(fd) == _mount(directory))
        raw = stream.read(size + 1)
        _exact(_identity(os.fstat(fd)) == _identity(info)
               == _identity(os.stat(name, dir_fd=directory, follow_symlinks=False)))
    _exact(len(raw) == size and O.sha(raw) == name)
    return S.typed_json(raw), _identity(info)


def _descriptor(desc, media, limit):
    _exact(type(desc) is dict and desc.keys() <= {'digest', 'size', 'mediaType', 'platform', 'annotations'}
           and desc['mediaType'] in media and I.DIGEST.fullmatch(desc['digest'])
           and type(desc['size']) is int and 0 < desc['size'] <= limit
           and desc.get('platform', _PLATFORM) == _PLATFORM)
    annotations = desc.get('annotations', {})
    _exact(type(annotations) is dict and all(type(v) is str for v in annotations.values()))


def _metadata(directory, row, config_digest):
    desc = row['Descriptor']
    doc, manifest_file = _blob(directory, desc)
    _exact(type(doc) is dict and type(doc['schemaVersion']) is int and doc['schemaVersion'] == 2
           and doc['mediaType'] == desc['mediaType'] and not {'artifactType', 'subject'} & doc.keys())
    config = doc['config']
    _descriptor(config, _CONFIGS, _LIMIT)
    _exact(config['digest'] == config_digest)
    settings, config_file = _blob(directory, config)
    _exact(type(settings) is dict and settings['architecture'] == 'amd64' and settings['os'] == 'linux'
           and settings.get('variant', '') == '' and settings.get('os.version', '') == '')
    roots, layers = settings['rootfs'], doc['layers']
    _exact(type(roots) is dict and roots['type'] == row['RootFS']['Type'] == 'layers'
           and type(layers) is list and 1 <= len(layers) <= 128 and type(roots['diff_ids']) is list
           and roots['diff_ids'] == row['RootFS']['Layers'] and len(layers) == len(roots['diff_ids']))
    for layer, diff in zip(layers, roots['diff_ids'], strict=True):
        _descriptor(layer, _LAYERS, 2 << 30)
        _exact(I.DIGEST.fullmatch(diff) and (layer['mediaType'] not in _RAW or diff == layer['digest']))
    expected, actual = settings.get('config', {}), row['Config']
    _exact(type(expected) is type(actual) is dict)
    # Docker API 1.49 can serialize an explicitly empty entrypoint as null.
    # Require the key on the wire for this conversion. Never normalize a command.
    for key, value in expected.items():
        if key == 'Entrypoint' and value == [] and key in actual and actual[key] is None:
            continue
        _exact(S.canonical(actual.get(key)) == S.canonical(value))
    # Older APIs emit additional empty legacy fields. Do not accept injected
    # runtime settings absent from the pinned image.
    _exact(not any(actual.get(k) for k in actual.keys() - expected.keys()))
    return manifest_file, config_file


def _selected(row, ref, config_digest):
    digest = ref.split('@')[1]
    _exact(type(row) is dict and row['Id'] == digest)
    _exact(type(row['RepoDigests']) is list and 0 < len(row['RepoDigests']) <= 256)
    refs = [I.pin(value) for value in row['RepoDigests']]
    _exact(ref in refs and len(refs) == len(set(refs)) and all(value.endswith('@' + digest) for value in refs))
    desc = row['Descriptor']
    _descriptor(desc, S.MANIFEST_TYPES, _LIMIT)
    _exact(desc['digest'] == digest and desc.get('annotations', {}).get('config.digest', config_digest) == config_digest)
    return dict(desc, platform=_PLATFORM)


def _snapshot(get, directory, specs):
    rows = get('json?all=1&manifests=1')
    _exact(type(rows) is list and 0 < len(rows) <= 4096)
    by_id, by_ref = {}, {}
    for row in rows:
        refs = digests(row)
        by_id.setdefault(row['Id'], []).append(row)
        for ref in refs:
            by_ref.setdefault(ref, []).append(row['Id'])
    evidence = {}
    for ref, config in sorted(set(specs.values())):
        digest = ref.split('@')[1]
        _exact(by_ref.get(ref) == [digest] and len(by_id[digest]) == 1)
        summary = by_id[digest][0]
        descriptor = _selected(summary, ref, config)
        # A partial content store can still list a preferred manifest.
        # Require the local daemon to report every layer available.
        manifests = summary['Manifests']
        _exact(type(manifests) is list and len(manifests) == 1)
        item = manifests[0]
        _exact(type(item) is dict and item['ID'] == digest and item['Kind'] == 'image'
               and item['Available'] is True and item.get('AttestationData') is None
               and item['ImageData']['Platform'] == _PLATFORM)
        _descriptor(item['Descriptor'], S.MANIFEST_TYPES, _LIMIT)
        _exact(dict(item['Descriptor'], platform=_PLATFORM) == dict(summary['Descriptor'], platform=_PLATFORM))
        # Resolve the reference AND the exact ID passed to docker create.
        # Reject classic stores (config ID), indexes and implicit selection.
        selected = get(ref + _QUERY)
        direct = get(digest + _QUERY)
        for image in (selected, direct):
            _exact(_selected(image, ref, config) == descriptor and image['Os'] == 'linux'
                   and image['Architecture'] == 'amd64' and image.get('Variant', '') == ''
                   and image.get('OsVersion', '') == '')
        _exact(S.canonical(selected) == S.canonical(direct))
        evidence[ref] = (O.sha(S.canonical(summary)), O.sha(S.canonical(selected)),
                         _metadata(directory, selected, config))
    return evidence


def resolve(data, reviewed):
    """Return concrete IDs for the caller's reviewed service subset, never launch authority.

    Each entry specifies reference (repository@manifest digest), platform
    (linux/amd64) and configDigest. Call under the installation lock on the
    verified encrypted mount. Does not read layer bodies or establish scan status.
    """
    try:
        specs = _reviewed(reviewed)
        with _store(data) as directory:
            proof = daemon()
            with closing(_ConcreteDocker('localhost')) as client:
                client.open()
                first = _snapshot(client.get, directory, specs)
                _exact(first == _snapshot(client.get, directory, specs))
            _exact(daemon() == proof and _reviewed(reviewed) == specs)
        return {service: spec[0].split('@')[1] for service, spec in specs.items()}
    except FAILURES + (AttributeError, RuntimeError, IndexError):
        pass
    raise O.Refused('Local service image identity could not be verified. Keep services stopped.')


def report(args):
    keys = I.KEYS
    services, profile = SERVICES, None
    states = dict.fromkeys(keys, 'blocked')
    refs, digest, verified, issue = {}, None, False, 'input'
    try:
        images, extra, digest, profile = inputs(args)
        services = O.services(profile)
        keys = I.upstream(profile) | I.BUILT
        keys = keys | (I.OPTIONAL_KEYS & images.keys()) | extra.keys()
        refs = {name: pin(value) for name, value in (images | extra).items() if name in keys}
        states = {key: ('missing' if key not in refs else 'pinned' if refs[key] else 'blocked') for key in keys}
        I.validate(images, profile=profile)
        O.require(all(refs.values()), 'unsafe pin')
        verified = True
        if args.live:
            issue = 'docker'
            states = live(refs)
        issue = None
    except WrongPin:
        issue = 'pin'
    except FAILURES:
        if issue == 'docker':
            states = dict.fromkeys(keys, 'blocked')
    expected = 'matched' if args.live else 'pinned'
    ok = not issue and states.keys() == keys and set(states.values()) == {expected}
    status = expected if ok else 'blocked'
    reasons = [issue] if issue else [s for s in ('missing', 'changed', 'blocked') if s in states.values()]
    return dict(schemaVersion=1, scope=SCOPE, status=status, monitoringProfile=profile,
                lockVerified=verified, liveRequested=args.live,
                inventoryVerified=ok and args.live, securityVerified=False, activationAuthorized=False,
                productionAuthorized=False, servicesStarted=False, signatureVerified=False,
                releaseSha256=args.release_sha256 if verified else None, lockSha256=digest,
                images={k: dict(status=v, digest=refs[k].split('@')[1] if refs.get(k) else None)
                        for k, v in states.items()},
                services={name: dict(image=key, status=states[key]) for name, key in services.items()},
                actions=[GUIDANCE[reason] for reason in reasons or [status]])


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('operation', choices=['check'])
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--lock', action=O.Once)
    source.add_argument('--destination', action=O.Once)
    parser.add_argument('--release-sha256', action=O.Once)
    parser.add_argument('--lock-sha256', action=O.Once)
    parser.add_argument('--profile', action=O.Once, choices=('full','core'),
                        help='Standalone lock only. Defaults to full. A staged release declares its own profile.')
    parser.add_argument('--live', action='store_true', help='Inspect the already running local Docker engine')
    args = parser.parse_args()
    if args.lock is not None:
        if args.lock_sha256 is None or args.release_sha256 is not None:
            parser.error('A standalone lock requires --lock-sha256 and no release digest.')
    elif not args.destination or args.release_sha256 is None or args.profile is not None:
        parser.error('Supply --destination and --release-sha256 without --profile for a staged release.')
    if not (sys.platform == 'linux' and os.uname().machine == 'x86_64' and
            sys.flags.isolated and sys.dont_write_bytecode and sys.version_info >= (3, 11)):
        parser.error('Use x86-64 Linux Python 3.11+ with -I -B.')
    result = report(args)
    sys.stdout.buffer.write(V.canonical(result))
    return int(result['status'] == 'blocked')


if __name__ == '__main__':
    sys.exit(main())
