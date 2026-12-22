"""Recheck independently pinned offline scan evidence for the three data services.

The trusted caller supplies owner_images and release-manifest from its checkout,
a reviewed pack digest from outside the pack, verified service references and a
guard under the installation lock. The guard checks the encrypted parent, release
and install state. Call owner_images.resolve with the reviewed mapping and
recheck here immediately before use. This module never executes or pulls images,
installs software, accepts waivers, or authorizes startup.

prepare() is a read-only transport helper for a trusted scanner workspace.
Its output is *not* approval. Approval must cover the actual scan, including
the archive and feed checks in the isolated scan producer. Their hashes travel
in the receipt; those large inputs are not re-scanned on the installation VM.
"""
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time


ROLES = ('mysql', 'redis', 'rabbitmq')
TOOL = 'fef465d41c1efd1529b6ade68e13f906a6c49ddb33d3ed22a5c500e95d6b9ec7'
VERSION = '0.76.2-doxentriq.3'
GATE = 'd964f5f225a9c2d0d352b41548b4f816989e3107d88a1b86629fd2f364fc41a2'
_ARGUMENTS = (
    '/trivy image --config= --ignorefile= --cache-dir /scan-cache --cache-backend memory '
    '--skip-db-update --skip-java-db-update --offline-scan --input /inventory/image.tar '
    '--list-all-pkgs --severity UNKNOWN,MEDIUM,HIGH,CRITICAL --exit-code 1 --skip-check-update '
    '--skip-vex-repo-update --skip-version-check --disable-telemetry --no-progress --parallel 1 '
    '--timeout 4m --scanners vuln --format json'
).split()
_FEEDS = {'db': (2, 'trivy.db', 'trivy-db'), 'java-db': (1, 'trivy-java.db', 'trivy-java-db')}
# Only these individual OS packages establish service package coverage.
# A dependency metapackage such as .redis-rundeps supplies no such evidence.
_COMPONENTS = {
    'mysql': {'mysql': {'mysql-community-server', 'mysql-community-server-minimal'}},
    'redis': {'redis': {'redis', 'redis-server'}},
    'rabbitmq': {'rabbitmq': {'rabbitmq-server'}, 'erlang': {'erlang-base', 'erlang-erts'}},
}
_FILES = {
    'refresh.json': ('refresh.json', 65536),
    'upstream.lock.json': ('upstream.lock.json', 65536),
    'summary.json': ('reports/summary.json', 2 << 20),
    **{key+'.metadata.json': ('scan-cache/'+key+'/metadata.json', 65536) for key in _FEEDS},
    **{name: ('reports/'+name, limit)
       for role in ROLES
       for suffix, limit in (('.json', 16 << 20), ('.inventory.json', 65536), ('.stderr', 65536))
       for name in ['upstream-'+role+suffix]},
}
_REFUSAL = 'Service scan evidence is missing, invalid, expired or incomplete. Keep services stopped.'
_DAY = 86400 * 10**9


def _check(ok):
    if not ok:
        raise ValueError(_REFUSAL)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _pin(data):
    body = dict(scope='owner-service-package-evidence-v1', files={k: _sha(v) for k, v in data.items()})
    return _sha(json.dumps(body, sort_keys=True, separators=(',', ':')).encode())


def _hex(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) and value != '0'*64


def _time(scanner, value):
    return scanner.feed_timestamp(value.removesuffix('+00:00')+'Z' if value.endswith('+00:00') else value)


def _context(pack, info, images, gate, now):
    check = _time(images.S, info['checkedAt'])
    _check(info['productionAuthorized'] is False and info['tool'] == TOOL and info['releaseGate'] == GATE
           and 0 <= now-check < _DAY and set(info['feeds']) == _FEEDS.keys())
    lock = pack['upstream.lock.json']
    refs = gate.parse(lock)
    profile = info['profile']
    _check(_sha(lock) == info['lock'] and type(refs) is dict and refs == info['images']
           and set(refs) == gate.upstream_roles(profile))
    for ref in refs.values():
        images.I.pin(ref)
    context = {'upstreamLockSha256': info['lock']}
    if profile == 'core':
        context['monitoringProfile'] = profile
    feeds = {}
    expiry = check + _DAY
    for key, (schema, name, repository) in _FEEDS.items():
        feed = info['feeds'][key]
        raw = pack[key+'.metadata.json']
        meta = images.S.feed_metadata(raw, version=schema, now_ns=now)
        files = feed['files']
        _check(type(feed['schema']) is int and feed['schema'] == schema
               and feed['source'].startswith('ghcr.io/aquasecurity/'+repository+'@')
               and images.I.pin(feed['source']) == feed['source']
               and type(feed['bytes']) is int and (128 << 20) < feed['bytes'] <= (4 << 30)
               and files.keys() == {'metadata.json', name} and _hex(files[name])
               and files['metadata.json'] == _sha(raw)
               and images.S.canonical(meta) == images.S.canonical(feed['metadata']))
        update, downloaded, following = (_time(images.S, meta[k]) for k in ('UpdatedAt', 'DownloadedAt', 'NextUpdate'))
        _check(update <= downloaded <= check < following)
        expiry = min(expiry, following, update + _DAY)
        feeds[schema] = meta
        for filename, digest in files.items():
            context[key+'/'+filename] = digest
    _check(info['context'] == _sha(json.dumps(context, sort_keys=True).encode()))
    return refs, feeds, expiry


def _diagnostics(raw, family, version, inventory):
    """Keep unknown OS lifecycle and comparator gaps visible, even in the lab."""
    lines = raw.decode('utf-8').splitlines()
    _check(5 <= len(lines) <= 6)
    records = []
    for line in lines:
        stamp, entry = line.split('\t', 1)
        _check(re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', stamp))
        records.append(entry)
    _check(records[:3] == [
        'INFO\t[vex] Skipping VEX repository update',
        'INFO\t[vuln] Vulnerability scanning is enabled',
        f'INFO\tDetected OS\tfamily="{family}" version="{version}"',
    ] and records[-1] == 'INFO\tNumber of language-specific files\tnum=0')
    branch = '.'.join(version.split('.')[:2 if family == 'alpine' else 1])
    gaps = []
    if len(records) == 6:
        _check(records[3] == f'WARN\tThis OS version is not on the EOL list\tfamily="{family}" version="{branch}"')
        gaps.append('unknown-os-lifecycle')
    prefix = f'INFO\t[{family}] Detecting vulnerabilities...\tos_version="{branch}"'
    if family == 'alpine':
        if records[-2].startswith(prefix+' repository="" '):
            prefix += ' repository=""'
            gaps.append('unknown-advisory-repository')
        else:
            prefix += f' repository="{branch}"'
    match = re.fullmatch(re.escape(prefix)+r' pkg_num=([1-9][0-9]{0,5})', records[-2])
    _check(match and int(match[1]) <= inventory)
    compared = int(match[1])
    if compared != inventory:
        gaps.append('partial-package-comparison')
    return compared, gaps


def _coverage(role, report, diagnostics):
    meta = report['Metadata']
    family, version = meta['OS']['Family'], meta['OS']['Name']
    _check(family == ('oracle' if role == 'mysql' else 'alpine')
           and re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,2}', version)
           and [layer['DiffID'] for layer in meta['Layers']] == meta['DiffIDs'])
    row, = report['Results']
    _check(row['Class'] == 'os-pkgs' and row['Type'] == family and row['Target']
           and not row.get('Vulnerabilities'))
    for record in (row, report):
        _check(not any(record.get(field) for field in (
            'Warnings', 'Error', 'Misconfigurations', 'Secrets', 'Vulnerabilities', 'ExperimentalModifiedFindings')))
    entries = row['Packages']
    ids, native = set(), set()
    for package in entries:
        for field in ('ID', 'Name', 'Version'):
            value = package[field]
            _check(type(value) is str and 0 < len(value) <= 1024 and value.strip() == value
                   and value.lower() not in ('unknown', 'none', 'n/a'))
        _check(package['ID'] not in ids)
        ids.add(package['ID'])
        if package['Arch'] == 'x86_64':
            native.add(package['Name'])
    missing = [key for key, names in _COMPONENTS[role].items() if not names & native]
    compared, gaps = _diagnostics(diagnostics, family, version, len(ids))
    return dict(inventoried=len(ids), compared=compared, family=family), missing, gaps


def _package(pack, role, info, summary, feeds, images, gate):
    reference = info['images'][role]
    result = summary['results'][role]
    stem = 'upstream-'+role
    raw, receipt, diagnostics = (pack[stem+key] for key in ('.json', '.inventory.json', '.stderr'))
    _check(result['accepted'] is result['sameCoverageCounts'] is True
           and type(result['scannerExit']) is int and result['scannerExit'] == 0
           and result['severity'] == {} and result['findings'] == []
           and not {'blocked', 'error'} & result.keys()
           and result['manifest'] == reference.split('@')[1] and _hex(result['archiveSha256'])
           and result['reportSha256'] == _sha(raw) and result['receiptSha256'] == _sha(receipt)
           and result['stderrSha256'] == _sha(diagnostics))
    expected = result['config'], result['diffIds']
    actual = gate._scan_receipt(raw, expected, feeds, stem, reference, info['context'], profile=info['profile'])
    _check(images.S.canonical(actual) == images.S.canonical(gate.parse(receipt))
           and actual['scope'] == 'package-inventory-only' and actual['productionAuthorized'] is False
           and actual['scannerVersion'] == VERSION)
    report = gate.parse(raw)
    _check(report['ArtifactID'] == result['config'] and report['CreatedAt'] == result['scanned']
           and _time(images.S, info['checkedAt']) <= _time(images.S, result['scanned'])
           <= _time(images.S, summary['checkedAt']))
    coverage, missing, gaps = _coverage(role, report, diagnostics)
    count = coverage['inventoried']
    _check(type(result['previousPackageCount']) is int and count == result['previousPackageCount']
           and images.S.canonical(result['packages']) == images.S.canonical({coverage['family']: count}))
    reviewed = dict(reference=reference, platform='linux/amd64', configDigest=result['config'])
    return reviewed, coverage, missing, gaps


def _review(pack, approved, locked, images, gate):
    _check(_hex(approved) and approved == _pin(pack) and _sha(_source(Path(gate.__file__), 1 << 20)) == GATE)
    now = time.time_ns()
    info, summary = (gate.parse(pack[name]) for name in ('refresh.json', 'summary.json'))
    refs, feeds, expiry = _context(pack, info, images, gate, now)
    _check(summary['profile'] == info['profile'] and summary['context'] == info['context']
           and summary['source'] == _sha(pack['refresh.json']) and summary['args'] == _ARGUMENTS
           and summary['gate'] == GATE and summary['scanner'] == TOOL
           and summary['upstreamRechecked'] is True and summary['upstreamAccepted'] == sorted(refs)
           and summary['published'] is summary['productionAuthorized'] is False
           and _time(images.S, summary['checkedAt']) <= now < expiry)
    _check(type(locked) is dict)
    if locked.keys() != set(ROLES):
        images.I.validate(locked, profile=info['profile'])
    reviewed, coverage, uncovered, gaps = {}, {}, {}, {}
    for role in ROLES:
        _check(refs[role] == locked[role])
        reviewed[role], coverage[role], missing, issues = _package(pack, role, info, summary, feeds, images, gate)
        if missing:
            uncovered[role] = missing
        if issues:
            gaps[role] = issues
    images._reviewed(reviewed)
    return dict(scope='package-inventory-only', reviewed=reviewed, packages=coverage, uncovered=uncovered,
                comparisonGaps=gaps, productionAuthorized=False, expiresAtNs=expiry, evidenceSha256=approved)


def _source(path, limit):
    """Bounded stable read in the operator's trusted preparation workspace."""
    _check(path.is_absolute() and path.resolve(strict=True) == path)
    info = path.lstat()
    _check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)

    def stable(current):
        return (current.st_dev, current.st_ino, current.st_uid, current.st_gid, current.st_mode,
                current.st_size, current.st_nlink, current.st_mtime_ns, current.st_ctime_ns)

    with path.open('rb') as stream:
        raw = stream.read(info.st_size+1)
        _check(len(raw) == info.st_size and stable(path.lstat()) == stable(info))
    return raw


def prepare(source, images, gate):
    """Return flat transport bytes and their candidate digest for independent review."""
    try:
        folder = Path(source)
        data = {name: _source(folder/path, bound) for name, (path, bound) in _FILES.items()}
        candidate = _pin(data)
        refs = gate.parse(data['upstream.lock.json'])
        _review(data, candidate, {role: refs[role] for role in ROLES}, images, gate)
        return data, candidate
    except Exception:
        pass
    raise ValueError(_REFUSAL)


@contextmanager
def _protected(directory, images):
    """Hold each path component and each private file through the final guard."""
    path = images.O.path(directory)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    with ExitStack() as stack:
        held = []

        def capture(parent, name, is_dir):
            fd = os.open(name, flags | (os.O_DIRECTORY if is_dir else 0), dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            _check(info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)
            held.append((parent, name, fd, info, images._mount(fd)))
            return fd, info

        parent = None
        for part in path.parts:
            parent, _ = capture(parent, part, True)
        _check(len(held) >= 3 and held[-2][4] == held[-1][4]
               and all(stat.S_IMODE(item[3].st_mode) == 0o700 for item in held[-2:]))
        root = parent
        with os.scandir(parent) as entries:
            for i, entry in enumerate(entries):
                _check(i < len(_FILES) and entry.name in _FILES)
        pack = {}
        for name, (_, limit) in _FILES.items():
            entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
            _check(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1 and stat.S_IMODE(entry.st_mode) == 0o600
                   and 0 < entry.st_size <= limit)
            fd, info = capture(parent, name, False)
            _check(images._identity(entry) == images._identity(info) and images._mount(fd) == images._mount(parent))
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                pack[name] = stream.read(entry.st_size+1)
            _check(len(pack[name]) == entry.st_size)
        yield pack
        for parent, name, fd, info, mount in held:
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            _check(os.path.samestat(info, current) and info.st_mode == current.st_mode
                   and info.st_uid == current.st_uid and info.st_gid == current.st_gid and images._mount(fd) == mount)
            if not stat.S_ISDIR(info.st_mode) or fd == root:
                _check(images._identity(info) == images._identity(current) == images._identity(os.fstat(fd)))


def verify_packages(directory, approved_sha256, locked, images, guard, gate):
    """Inventory evidence for a disposable lab only. Includes unresolved coverage."""
    try:
        start = time.time_ns()
        before = images.S.canonical(locked)
        _check(guard() is None)
        with _protected(directory, images) as data:
            result = _review(data, approved_sha256, locked, images, gate)
            _check(guard() is None and images.S.canonical(locked) == before)
        _check(start <= time.time_ns() < result['expiresAtNs'])
        return result
    except Exception:
        pass
    raise ValueError(_REFUSAL)


def verify(directory, approved_sha256, locked, images, guard, gate):
    """Require service packages, lifecycle and full comparison before resolution."""
    result = verify_packages(directory, approved_sha256, locked, images, guard, gate)
    _check(not result['uncovered'] and not result['comparisonGaps'])
    return result['reviewed']
