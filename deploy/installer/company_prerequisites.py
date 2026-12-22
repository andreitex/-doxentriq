"""Exact Rocky prerequisite profile data and readback contract; no host effects.

This module does not grant installation authority. The company must separately
authenticate the supplied digest and verify the pinned signature, licensing,
scriptlet, solver and security evidence. Native consumers must supply protected
observations and an authenticated RPM EVR comparator. No executable profile is
shipped here: an observed package set alone is not a qualified offline closure.
"""
import hashlib
import json
import re
from types import MappingProxyType

MAX_BYTES = 2 * 1024**2
MAX_PACKAGES = 4096
ROOTS = ('ca-certificates', 'curl', 'gnupg2', 'openssl', 'cryptsetup', 'util-linux',
         'iproute', 'xfsprogs', 'e2fsprogs', 'python3', 'tar', 'xz', 'zstd', 'rsync',
         'git', 'httpd-tools', 'policycoreutils', 'policycoreutils-python-utils',
         'libselinux-utils', 'shadow-utils', 'container-selinux', 'nftables', 'iptables-nft')
RELEASE_PACKAGES = ('rocky-release', 'rocky-repos', 'rocky-gpg-keys')
ROCKY9_PYTHON = ('python3.12', 'python3.12-libs')
IDENTITY_FIELDS = ('name', 'epoch', 'version', 'release', 'architecture')
EVIDENCE_FIELDS = frozenset(('metadataReportSha256', 'solverReportSha256',
    'qualificationReportSha256', 'advisoryReportSha256', 'licenseReportSha256',
    'scriptletReportSha256', 'payloadInventorySha256'))
ARTIFACT_EVIDENCE_FIELDS = frozenset(('signatureEvidenceSha256', 'securityEvidenceSha256',
    'licenseEvidenceSha256', 'scriptletEvidenceSha256', 'payloadInventorySha256'))


def require(value, reason='Prerequisite profile refused'):
    if not value:
        raise ValueError(reason)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    require(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) and value != '0' * 64,
            'An independent nonzero SHA256 digest is required')
    return value


def fields(value, expected):
    require(type(value) is dict and set(value) == set(expected), 'Exact profile fields required')


def unique(rows):
    result = {}
    for key, value in rows:
        require(key not in result, 'Duplicate profile key')
        result[key] = value
    return result


def freeze(value):
    if type(value) is dict:
        return MappingProxyType({key: freeze(item) for key, item in value.items()})
    if type(value) is list:
        return tuple(freeze(item) for item in value)
    return value


def package_identity(value):
    fields(value, IDENTITY_FIELDS)
    require(type(value['name']) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9+_.-]{0,127}', value['name']))
    require(type(value['epoch']) is int and 0 <= value['epoch'] <= 2**31 - 1)
    for field in ('version', 'release'):
        require(type(value[field]) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9.+_~^%-]{0,127}', value[field]))
    require(value['architecture'] in ('x86_64', 'noarch'))
    return tuple(value[field] for field in IDENTITY_FIELDS)


def package_set(rows):
    require(type(rows) is list and 1 <= len(rows) <= MAX_PACKAGES, 'Bounded package inventory required')
    keys = [package_identity(row) for row in rows]
    require(keys == sorted(set(keys)), 'Package inventory must be unique and sorted')
    return dict(zip(keys, rows))


def platform(value):
    fields(value, ('osId', 'versionId', 'architecture'))
    require(value['osId'] == 'rocky' and value['architecture'] == 'x86_64'
            and type(value['versionId']) is str
            and re.fullmatch(r'(?:9\.(?:[4-9]|[1-9][0-9])|10\.[1-9][0-9]?)', value['versionId']),
            'An exact Rocky 9.4+ or Rocky 10 minor-release profile is required')
    return value


def rocky9_python(value):
    """Keep the system interpreter and measure a separate stdlib TOML runtime."""
    require(value['schemaVersion'] == 3 and value['changes'] == value['artifacts'] == [],
            'Rocky 9 requires an existing schema 3 prerequisite baseline')
    baseline = value['baseline']
    require(baseline['packages'] == value['finalPackages'] and baseline['tools'] == value['finalTools']
            and baseline['toolAliases'] == value['finalToolAliases'],
            'Rocky 9 cannot change the approved prerequisite baseline')
    tools = {row['path']: row['package'] for row in value['finalTools']}
    aliases = {row['path']: row for row in value['finalToolAliases']}
    system, parallel = tools.get('/usr/bin/python3.9'), tools.get('/usr/bin/python3.12')
    require(system and system['name'] == 'python3' and system['architecture'] == 'x86_64'
            and re.fullmatch(r'3\.9\.[0-9]+', system['version'])
            and aliases.get('/usr/bin/python3') == dict(path='/usr/bin/python3', target='python3.9', package=system),
            'Preserve the measured Rocky 9 system Python alias and executable')
    require(parallel and parallel['name'] == 'python3.12' and parallel['architecture'] == 'x86_64'
            and re.fullmatch(r'3\.12\.[0-9]+', parallel['version'])
            and dict(parallel, name='python3.12-libs') in value['finalPackages'],
            'Rocky 9 requires the measured Python 3.12 executable and matching standard library')


def release_identity(rows, version):
    for name in RELEASE_PACKAGES:
        selected = [row for row in rows if row['name'] == name]
        require(len(selected) == 1 and selected[0]['epoch'] == 0 and selected[0]['version'] == version,
                'Prerequisites cannot silently change the exact minor release')


def tool_path(name):
    require(type(name) is str and re.fullmatch('/usr/(?:s?bin|libexec)/[A-Za-z0-9_+./-]{1,160}', name)
            and all(part not in ('', '.', '..') for part in name.split('/')[1:]), 'Canonical tool path required')
    return name


def tool_rows(rows, *, mount_tools=False):
    require(type(rows) is list and 1 <= len(rows) <= 128, 'Bounded tool inventory required')
    names = []
    for row in rows:
        fields(row, ('path', 'bytes', 'sha256', 'mode', 'package'))
        name = tool_path(row['path'])
        require(type(row['bytes']) is int and 1 <= row['bytes'] <= 128 * 1024**2)
        package_identity(row['package'])
        require(type(row['mode']) is int and (row['mode'] == 0o755 or
            mount_tools and row['mode'] == 0o4755 and name in ('/usr/bin/mount', '/usr/bin/umount')
            and row['package'].get('name') == 'util-linux-core' and row['package'].get('architecture') == 'x86_64'),
            'Only schema 3 can represent exact vendor mount/umount setuid permissions')
        pin(row['sha256'])
        names.append(name)
    require(names == sorted(set(names)), 'Tool inventory must be unique and sorted')


def tool_alias_rows(rows, tools, packages):
    """Validate literal, single-hop aliases; the native caller verifies symlinks."""
    require(type(rows) is list and len(rows) <= 128, 'Bounded explicit tool aliases required')
    physical = {row['path'] for row in tools}
    names = []
    for row in rows:
        fields(row, ('path', 'target', 'package'))
        name = tool_path(row['path'])
        target = row['target']
        require(type(target) is str and re.fullmatch('[A-Za-z0-9_+.-]{1,128}', target)
                and target not in ('.', '..'), 'A literal same-directory alias target is required')
        resolved = name.rsplit('/', 1)[0] + '/' + target
        require(name not in physical and resolved in physical,
                'Tool aliases must point directly to a separately measured executable')
        require(package_identity(row['package']) in packages, 'Alias owner is absent from package inventory')
        names.append(name)
    require(names == sorted(set(names)), 'Tool aliases must be unique and sorted')


def evidence(value, now):
    fields(value, EVIDENCE_FIELDS | {'metadataRetrievedAt', 'qualifiedAt', 'validUntil'})
    for field in EVIDENCE_FIELDS:
        pin(value[field])
    require(type(now) is int and now > 0, 'Current caller observation time required')
    for field in ('metadataRetrievedAt', 'qualifiedAt', 'validUntil'):
        require(type(value[field]) is int and value[field] > 0)
    require(value['metadataRetrievedAt'] <= value['qualifiedAt'] <= now < value['validUntil'],
            'Future or expired prerequisite evidence')
    require(now - value['metadataRetrievedAt'] <= 86400
            and value['validUntil'] - value['qualifiedAt'] <= 86400,
            'Prerequisite evidence requires fresh acquisition and qualification')


def decode(raw, *, expected_profile_sha256, expected_platform, now, compare_evr):
    """Validate exact data/projection; comparator must be trusted native RPM code.

    The comparator receives two validated identities and returns -1, 0 or 1.
    Its own provenance and native behavior belong to the authenticated producer
    or consumer, never to this profile. The expected platform also comes from
    independent company policy; syntactically valid versions do not establish
    vendor support or qualification. Pinned evidence is still unverified.
    """
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, 'Bounded profile bytes required')
    require(sha(raw) == pin(expected_profile_sha256), 'Independent profile digest mismatch')
    require(callable(compare_evr), 'Authenticated RPM EVR comparator required')
    try:
        value = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))
        require(canonical(value) == raw, 'Canonical profile bytes required')
    except (UnicodeError, TypeError, RecursionError) as error:
        raise ValueError('Malformed prerequisite profile') from error
    require(type(value) is dict and type(value.get('schemaVersion')) is int and value['schemaVersion'] in (1, 2, 3),
            'Supported prerequisite schema required')
    has_aliases = value['schemaVersion'] in (2, 3)
    fields(value, ('schemaVersion', 'scope', 'platform', 'backendSha256', 'baseline',
                   'changes', 'finalPackages', 'finalTools', 'roots', 'artifacts', 'evidence')
           + (('finalToolAliases',) if has_aliases else ()))
    require(value['scope'] == 'COMPANY_PREREQUISITE_PROFILE_DATA')
    require(platform(value['platform']) == platform(expected_platform), 'Independent exact platform differs')
    pin(value['backendSha256'])
    evidence(value['evidence'], now)
    baseline = value['baseline']
    fields(baseline, ('osReleaseSha256', 'rpmDatabaseSha256', 'packages', 'tools')
           + (('toolAliases',) if has_aliases else ()))
    pin(baseline['osReleaseSha256'])
    pin(baseline['rpmDatabaseSha256'])
    before = package_set(baseline['packages'])
    final = package_set(value['finalPackages'])
    release_identity(baseline['packages'], expected_platform['versionId'])
    release_identity(value['finalPackages'], expected_platform['versionId'])
    tool_rows(baseline['tools'], mount_tools=value['schemaVersion'] == 3)
    tool_rows(value['finalTools'], mount_tools=value['schemaVersion'] == 3)
    for rows, packages in ((baseline['tools'], before), (value['finalTools'], final)):
        require(all(package_identity(row['package']) in packages for row in rows), 'Tool owner is absent from package inventory')
    if has_aliases:
        tool_alias_rows(baseline['toolAliases'], baseline['tools'], before)
        tool_alias_rows(value['finalToolAliases'], value['finalTools'], final)
    final_paths = {row['path'] for row in value['finalTools']}
    if has_aliases:
        final_paths.update(row['path'] for row in value['finalToolAliases'])
    require({'/usr/bin/python3', '/usr/bin/openssl'} <= final_paths,
            'Request intake tools are required in the final profile')
    roots_required = ROOTS
    if expected_platform['versionId'].startswith('9.'):
        rocky9_python(value)
        roots_required += ROCKY9_PYTHON
    changes = value['changes']
    require(type(changes) is list and len(changes) <= 512, 'Bounded offline transaction required')
    projected = dict(before)
    changed = {}
    names = []
    for change in changes:
        fields(change, ('before', 'after', 'artifactSha256'))
        after_key = package_identity(change['after'])
        after = change['after']
        pin(change['artifactSha256'])
        name_arch = (after['name'], after['architecture'])
        require(name_arch not in names and after_key not in projected, 'Duplicate transaction target')
        require(not after['name'].startswith('kernel'), 'Kernel changes require a separate host operation')
        names.append(name_arch)
        old = change['before']
        if old is None:
            require(not any((row['name'], row['architecture']) == name_arch for row in before.values()),
                    'An installed package cannot be disguised as a new addition')
        else:
            old_key = package_identity(old)
            require(old_key in before and old_key in projected, 'Replacement must name one exact baseline package')
            require((old['name'], old['architecture']) == name_arch, 'Package rename or architecture change refused')
            comparison = compare_evr(dict(after), dict(old))
            require(type(comparison) is int and comparison == 1, 'Downgrades and reinstalls are refused')
            del projected[old_key]
        projected[after_key] = after
        changed[after_key] = change['artifactSha256']
    require(names == sorted(names), 'Canonical transaction order required')
    require(projected == final, 'Final package set must preserve every retained baseline package')
    roots = value['roots']
    require(type(roots) is list and len(roots) == len(roots_required),
            f'All {len(roots_required)} prerequisite roots are required')
    for name, row in zip(roots_required, roots):
        require(package_identity(row) in final and row['name'] == name, 'Exact ordered root coverage required')
        require(sum(package['name'] == name for package in final.values()) == 1, 'Ambiguous prerequisite root')
    artifacts = value['artifacts']
    require(type(artifacts) is list and len(artifacts) == len(changes), 'Every transaction target needs one offline artifact')
    artifact_keys = []
    artifact_digests = []
    total = 0
    for artifact in artifacts:
        fields(artifact, {'package', 'filename', 'bytes', 'sha256'} | ARTIFACT_EVIDENCE_FIELDS)
        key = package_identity(artifact['package'])
        digest = pin(artifact['sha256'])
        require(key in changed and changed[key] == digest, 'Artifact does not match the exact transaction target')
        require(artifact['filename'] == digest + '.rpm', 'Content-addressed offline RPM filename required')
        require(type(artifact['bytes']) is int and 1024 <= artifact['bytes'] <= 256 * 1024**2)
        total += artifact['bytes']
        for field in ARTIFACT_EVIDENCE_FIELDS:
            pin(artifact[field])
        artifact_keys.append(key)
        artifact_digests.append(digest)
    require(artifact_keys == sorted(set(artifact_keys)) and len(set(artifact_digests)) == len(artifacts),
            'Artifacts must be unique and sorted')
    require(total <= 2 * 1024**3, 'Bounded offline artifact set required')
    return value


def bind(raw, *, expected_profile_sha256, expected_platform, now, compare_evr):
    value = decode(raw, expected_profile_sha256=expected_profile_sha256,
                   expected_platform=expected_platform, now=now, compare_evr=compare_evr)
    return freeze(dict(scope='PREREQUISITE_DATA_BINDING_ONLY', profileSha256=expected_profile_sha256,
                       profile=value, artifactSignaturesVerified=False, qualificationEvidenceVerified=False,
                       applyAuthorized=False, packagesInstalled=False))


def verify_readback(binding, *, observed_platform, os_release_sha256, observed_packages,
                    observed_tools, phase, now, rpm_database_sha256=None, observed_tool_aliases=None):
    """Compare fresh protected observations; no queries, execution or completion.

    For baseline admission the frozen RPM database must also match. After a
    transaction, its physical bytes may differ; exact package/tool readback is
    required instead. This cannot reconcile unknown effects or produce approval.
    """
    require(type(binding) is MappingProxyType and binding.get('scope') == 'PREREQUISITE_DATA_BINDING_ONLY')
    require(phase in ('baseline', 'final'), 'Explicit prerequisite readback phase required')
    profile = binding['profile']
    evidence(dict(profile['evidence']), now)
    require(type(observed_platform) is dict and observed_platform == dict(profile['platform']), 'Current platform differs')
    require(pin(os_release_sha256) == profile['baseline']['osReleaseSha256'], 'Current OS release bytes differ')
    observed_package_set = package_set(observed_packages)
    tool_rows(observed_tools, mount_tools=profile['schemaVersion'] == 3)
    expected_packages = profile['baseline']['packages'] if phase == 'baseline' else profile['finalPackages']
    expected_tools = profile['baseline']['tools'] if phase == 'baseline' else profile['finalTools']
    require(observed_packages == [dict(row) for row in expected_packages], 'Current package inventory differs')
    # Explicitly unfreeze nested package identities before comparing native data.
    tools = [dict(row, package=dict(row['package'])) for row in expected_tools]
    require(observed_tools == tools, 'Current tool identity differs')
    if profile['schemaVersion'] in (2, 3):
        tool_alias_rows(observed_tool_aliases, observed_tools, observed_package_set)
        expected_aliases = profile['baseline']['toolAliases'] if phase == 'baseline' else profile['finalToolAliases']
        aliases = [dict(row, package=dict(row['package'])) for row in expected_aliases]
        require(observed_tool_aliases == aliases, 'Current tool alias identity differs')
    else:
        require(observed_tool_aliases is None, 'Schema 1 cannot attest tool aliases')
    if phase == 'baseline':
        require(pin(rpm_database_sha256) == profile['baseline']['rpmDatabaseSha256'], 'Current RPM database bytes differ')
    else:
        require(rpm_database_sha256 is None, 'Final readback does not accept a claimed frozen RPM database')
    result = dict(scope='PREREQUISITE_DATA_READBACK_ONLY', phase=phase,
                  profileSha256=binding['profileSha256'], packagesSha256=sha(canonical(observed_packages)),
                  toolsSha256=sha(canonical(observed_tools)), applyAuthorized=False, completionRecorded=False)
    if profile['schemaVersion'] in (2, 3):
        result['toolAliasesSha256'] = sha(canonical(observed_tool_aliases))
    return result
