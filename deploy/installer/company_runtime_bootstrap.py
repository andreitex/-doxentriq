"""Company producer for an additive, offline Rocky runtime bootstrap phase.

This runs on the company build station, never to decode authority on a host
without Python. The independently authenticated emitted Bash entry contains
closed literal tables. A matching data digest alone does not qualify its reports.
"""
import hashlib
import json
import re
from pathlib import Path
import shlex

MAX_PLAN = 512 * 1024
MAX_ENTRY = 64 * 1024
MAX_PACKAGES = 32
MAX_RPM_BYTES = 256 * 1024**2
DATABASE_FILES = ('.rpm.lock', '.rpmdbdirsymlink_created', 'rpmdb.sqlite',
                  'rpmdb.sqlite-shm', 'rpmdb.sqlite-wal')
ROCKY9_DATABASE_FILES = ('.rpm.lock', 'rpmdb.sqlite', 'rpmdb.sqlite-shm', 'rpmdb.sqlite-wal')
EMPTY = hashlib.sha256(b'').hexdigest()
IDENTITY = ('name', 'epoch', 'version', 'release', 'architecture')
EVIDENCE = ('metadata', 'solver', 'qualification', 'security', 'license',
            'scriptlets', 'payloads', 'recovery')
FORBIDDEN = {'rpm', 'rpm-libs', 'rpm-build-libs', 'rpm-sign-libs', 'dnf',
             'dnf-data', 'python3-dnf', 'libdnf', 'glibc', 'glibc-common',
             'systemd', 'systemd-libs', 'openssh', 'openssh-server',
             'rocky-release', 'rocky-repos', 'rocky-gpg-keys'}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'),
                       allow_nan=False) + '\n').encode('ascii')


def fields(value, names):
    require(type(value) is dict and set(value) == set(names), 'Closed bootstrap fields required')


def pin(value):
    require(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) and value != '0'*64,
            'Bootstrap digest required')
    return value


def identity(row):
    fields(row, IDENTITY)
    for field in ('name', 'version', 'release'):
        require(type(row[field]) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9+_.~^-]{0,127}', row[field]),
                'Literal RPM identity required')
    require(type(row['epoch']) is int and 0 <= row['epoch'] < 2**32
            and row['architecture'] in ('x86_64', 'noarch'), 'Exact RPM epoch and architecture required')
    return tuple(row[k] for k in IDENTITY)


def packages(rows):
    require(type(rows) is list and 1 <= len(rows) <= 4096, 'Bounded bootstrap inventory required')
    keys = [identity(row) for row in rows]
    require(keys == sorted(set(keys)), 'Sorted unique bootstrap inventory required')
    names = [(row['name'], row['architecture']) for row in rows]
    require(len(set(names)) == len(names), 'Bootstrap cannot resolve multiple installed versions')
    return {name: row for name, row in zip(names, rows)}


def inventory_bytes(rows, key):
    """Fixed rpm query format; the exact known public-key header is explicit."""
    lines = ['\t'.join(str(row[k]) for k in IDENTITY) + '\n' for row in rows]
    if key:
        lines.append('gpg-pubkey\t0\t' + key['version'] + '\t' + key['release'] + '\t(none)\n')
    return ''.join(sorted(lines)).encode('ascii')


def decode(raw, *, expected_sha256, company_fingerprint, now):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_PLAN and sha(raw) == pin(expected_sha256),
            'Independently authenticated bootstrap plan required')
    value = json.loads(raw)
    require(canonical(value) == raw, 'Canonical bootstrap plan required')
    fields(value, ('schemaVersion', 'scope', 'companyFingerprint', 'platform', 'evidence',
                   'baseline', 'finalPackages', 'artifacts', 'vendorKey', 'finalTools', 'finalAliases'))
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1
            and value['scope'] == 'COMPANY_ADDITIVE_ROCKY_RUNTIME_BOOTSTRAP', 'Bootstrap scope differs')
    require(value['companyFingerprint'] == pin(company_fingerprint), 'Independent company identity differs')
    require(value['platform'] in (dict(osId='rocky', versionId='10.3', architecture='x86_64'),
                                  dict(osId='rocky', versionId='9.9', architecture='x86_64')),
            'A Rocky 10.3 or Rocky 9.9 bootstrap target is required')
    version = value['platform']['versionId']
    rocky9 = version == '9.9'
    evidence = value['evidence']
    fields(evidence, (*EVIDENCE, 'metadataRetrievedAt', 'qualifiedAt', 'validUntil'))
    for name in EVIDENCE:
        pin(evidence[name])
    require(type(now) is int and all(type(evidence[k]) is int for k in
            ('metadataRetrievedAt', 'qualifiedAt', 'validUntil')), 'Actual bootstrap evidence times required')
    require(0 < evidence['metadataRetrievedAt'] <= evidence['qualifiedAt'] <= now < evidence['validUntil']
            and now - evidence['metadataRetrievedAt'] <= 86400
            and evidence['validUntil'] - evidence['qualifiedAt'] <= 86400,
            'Bootstrap evidence is future dated or expired')
    baseline = value['baseline']
    fields(baseline, ('osReleaseSha256', 'packages', 'databaseFiles', 'tools', 'vendorKeyPresent'))
    pin(baseline['osReleaseSha256'])
    require(type(baseline['vendorKeyPresent']) is bool, 'Explicit prior key state required')
    old, final = packages(baseline['packages']), packages(value['finalPackages'])
    require(all([(row['epoch'], row['version']) for row in old.values() if row['name'] == name] == [(0, version)]
                for name in ('rocky-release', 'rocky-repos', 'rocky-gpg-keys')),
            'Exact Rocky release packages required')
    require(all(final.get(name) == row for name, row in old.items()), 'Bootstrap may only add packages')
    runtimes = ('python3', 'openssl', 'python3.12') if rocky9 else ('python3', 'openssl')
    require(any((name, 'x86_64') not in old for name in runtimes)
            and all((name, 'x86_64') in final for name in runtimes),
            'Bootstrap must add a missing Python or OpenSSL runtime')
    if rocky9:
        require(final.get(('python3.12-libs', 'x86_64')) ==
                dict(final['python3.12', 'x86_64'], name='python3.12-libs'),
                'Rocky 9 needs the matching Python 3.12 standard library')
    artifacts = value['artifacts']
    require(type(artifacts) is list and 1 <= len(artifacts) <= MAX_PACKAGES, 'Bounded exact RPM closure required')
    additions, total = {}, 0
    for row in artifacts:
        fields(row, ('package', 'bytes', 'sha256'))
        identity(row['package']); package = row['package']; key = package['name'], package['architecture']
        require(key not in old and key not in additions and package['name'] not in FORBIDDEN
                and not package['name'].startswith(('kernel', 'grub', 'shim', 'systemd-', 'glibc-')),
                'Bootstrap cannot replace or add protected platform packages')
        require(type(row['bytes']) is int and 0 < row['bytes'] <= MAX_RPM_BYTES, 'Bounded RPM bytes required')
        pin(row['sha256']); total += row['bytes']; additions[key] = package
    require(total <= MAX_RPM_BYTES and {**old, **additions} == final, 'Exact additive closure required')
    require([identity(r['package']) for r in artifacts] == sorted(identity(r['package']) for r in artifacts),
            'Stable artifact ordering required')
    key = value['vendorKey']
    fields(key, ('bytes', 'sha256', 'version', 'release', 'rpmDescriptionSha256'))
    require(type(key['bytes']) is int and 0 < key['bytes'] <= 16384, 'Bounded vendor key required')
    pin(key['sha256']); pin(key['rpmDescriptionSha256'])
    require(all(type(key[k]) is str and re.fullmatch('[a-f0-9]{8}', key[k]) for k in ('version', 'release')),
            'Exact RPM public-key header required')
    rows = baseline['databaseFiles']
    expected_files = ROCKY9_DATABASE_FILES if rocky9 else DATABASE_FILES
    require(type(rows) is list and all(type(r) is dict for r in rows)
            and [r.get('name') for r in rows] == list(expected_files),
            'Complete frozen RPMDB file set required')
    for row in rows:
        fields(row, ('name', 'bytes', 'sha256'))
        require(type(row['bytes']) is int and 0 <= row['bytes'] <= 256 * 1024**2, 'Bounded RPMDB file required')
        pin(row['sha256'])
        if not row['bytes']:
            require(row['sha256'] == EMPTY, 'Empty-file digest differs')
    require(sum(r['bytes'] for r in rows) <= 256 * 1024**2
            and next(r for r in rows if r['name'] == 'rpmdb.sqlite')['bytes'] > 0
            and next(r for r in rows if r['name'] == 'rpmdb.sqlite-wal')['bytes'] == 0,
            'Coherent bounded baseline with empty WAL required')
    # The plan cannot choose another interpreter, alias or executable owner.
    final_owners = {'/usr/bin/openssl':'openssl', '/usr/bin/python3.12':'python3.12' if rocky9 else 'python3'}
    if rocky9:
        final_owners['/usr/bin/python3.9'] = 'python3'
    for rows, required, owners in ((baseline['tools'], {'/usr/bin/rpm':'rpm', '/usr/bin/rpmkeys':'rpm'}, old),
                                   (value['finalTools'], final_owners, final)):
        require(type(rows) is list and 1 <= len(rows) <= 3, 'Finite physical tool set required')
        paths = []
        for row in rows:
            fields(row, ('path', 'bytes', 'sha256', 'package'))
            require(type(row['path']) is str and row['path'] in required,
                    'Fixed physical runtime tools required')
            require(type(row['bytes']) is int and 0 < row['bytes'] <= 32 * 1024**2, 'Bounded physical tool required')
            pin(row['sha256']); identity(row['package'])
            require(owners.get((required[row['path']], 'x86_64')) == row['package'],
                    'Physical tool owner differs')
            if row['path'].startswith('/usr/bin/python'):
                minor = '9' if row['path'] == '/usr/bin/python3.9' else '12'
                require(re.fullmatch(r'3\.' + minor + r'\.[0-9]+', row['package']['version']),
                        'Python executable package version differs')
            paths.append(row['path'])
        require(paths == sorted(required), 'Complete unique physical tools required')
    require(value['finalAliases'] == [dict(path='/usr/bin/python3', target='python3.9' if rocky9 else 'python3.12')],
            'One literal Python alias to the measured physical executable required')
    return value


def build(template, lock, raw, *, expected_sha256, company_fingerprint, now):
    """Compile authenticated company inputs; no host-side authority decoder."""
    plan = decode(raw, expected_sha256=expected_sha256, company_fingerprint=company_fingerprint, now=now)
    require(type(template) is bytes and type(lock) is bytes and 0 < len(lock) <= 32768,
            'Exact maintained template and lock source required')
    quote = shlex.quote
    key = plan['vendorKey']; baseline = plan['baseline']; final = plan['finalPackages']
    version = plan['platform']['versionId']
    scalar = dict(RB_PLAN=expected_sha256, RB_COMPANY=company_fingerprint,
                  RB_VERSION=version, RB_DATABASE='/var/lib/rpm' if version=='9.9' else '/usr/lib/sysimage/rpm',
                  RB_DATABASE_COUNT=len(baseline['databaseFiles']),
                  RB_NOT_BEFORE=plan['evidence']['qualifiedAt'], RB_EXPIRES=plan['evidence']['validUntil'],
                  RB_METADATA_AT=plan['evidence']['metadataRetrievedAt'],
                  RB_OS_SHA=baseline['osReleaseSha256'], RB_PRIOR_KEY=str(baseline['vendorKeyPresent']).lower(),
                  RB_BEFORE=sha(inventory_bytes(baseline['packages'], key if baseline['vendorKeyPresent'] else None)),
                  RB_AFTER_KEY=sha(inventory_bytes(baseline['packages'], key)),
                  RB_FINAL=sha(inventory_bytes(final, key)), RB_KEY_DESCRIPTION=key['rpmDescriptionSha256'],
                  RB_KEY_INVENTORY=sha(inventory_bytes([], key)),
                  RB_ALIAS=plan['finalAliases'][0]['target'], RB_COUNT=len(plan['artifacts']) + 1)
    pins = [('vendor-key.asc', key['bytes'], key['sha256'])] + [
        ('%02d.rpm' % index, row['bytes'], row['sha256']) for index, row in enumerate(plan['artifacts'])]
    def tool_line(row):
        return '  _rb_tool '+quote(row['path'])+' '+str(row['bytes'])+' '+row['sha256']
    prior = [tool_line(row) if row['package'] in baseline['packages'] else '  _rb_absent '+quote(row['path'])
             for row in plan['finalTools']]
    prior.append('  _rb_python_alias' if any(r['name']=='python3' and r['architecture']=='x86_64'
                                              for r in baseline['packages']) else '  _rb_absent /usr/bin/python3')
    replacements = {
        b'# @EMBED_INSTALL_LOCK@': lock,
        b'# @RUNTIME_BOOTSTRAP_CONSTANTS@': '\n'.join(k+'='+quote(str(v)) for k,v in scalar.items()).encode('ascii'),
        b'# @RUNTIME_BOOTSTRAP_FILES@': '\n'.join('  _rb_packet_file '+quote(n)+' '+str(s)+' '+h for n,s,h in pins).encode('ascii'),
        b'# @RUNTIME_BOOTSTRAP_DATABASE@': '\n'.join('  _rb_expected_db '+quote(r['name'])+' '+str(r['bytes'])+' '+r['sha256'] for r in baseline['databaseFiles']).encode('ascii'),
        b'# @RUNTIME_BOOTSTRAP_BASE_TOOLS@': '\n'.join(map(tool_line,baseline['tools'])).encode('ascii'),
        b'# @RUNTIME_BOOTSTRAP_PRIOR_TOOLS@': '\n'.join(prior).encode('ascii'),
        b'# @RUNTIME_BOOTSTRAP_FINAL_TOOLS@': '\n'.join(map(tool_line,plan['finalTools'])).encode('ascii'),
        b'# @RUNTIME_BOOTSTRAP_RPMS@': '\n'.join('  RB_RPMS+=("$RB_PACKET/%02d.rpm")' % i for i in range(len(plan['artifacts']))).encode('ascii'),
        b'# @RUNTIME_BOOTSTRAP_IDENTITIES@': '\n'.join('  _rb_package_identity '+quote('%02d.rpm' % i)+' '+quote(sha(inventory_bytes([r['package']], None))) for i,r in enumerate(plan['artifacts'])).encode('ascii'),
    }
    for marker, body in replacements.items():
        require(template.count(marker) == 1, 'Exact runtime bootstrap template markers required')
        template = template.replace(marker, body)
    require(len(template) <= MAX_ENTRY, 'Bounded runtime bootstrap entry required')
    return template


def assemble(root, raw, *, expected_sha256, company_fingerprint, reader, now):
    root = Path(root)
    paths = {'template': root/'deploy/installer/company-runtime-bootstrap.sh', 'lock': root/'scripts/install-lock.sh'}
    captured = {key: reader(path, 32768) for key,path in paths.items()}
    entry = build(captured['template'], captured['lock'], raw, expected_sha256=expected_sha256,
                  company_fingerprint=company_fingerprint, now=now)
    require(all(reader(path, len(captured[key])) == captured[key] for key,path in paths.items()),
            'Bootstrap producer source changed')
    return {'doxentriq-runtime-bootstrap.sh': entry}
