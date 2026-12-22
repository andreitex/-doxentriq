"""Stage four Rocky Linux RPM recipes and inventories for release review.

Run in a private workspace with an independently reviewed manifest digest.
Inputs are read through no-follow descriptors. No payload execution, package
builds, installation, signing or release approval occurs here.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROLES = ('engine', 'cli', 'containerd', 'compose')
NAMES = {role: 'doxentriq-' + role for role in ROLES}
EXECUTABLES = {
    'engine': ('/usr/bin/docker-proxy', '/usr/bin/dockerd', '/usr/libexec/docker/docker-init'),
    'cli': ('/usr/bin/docker',),
    'containerd': ('/usr/bin/containerd', '/usr/bin/containerd-shim-runc-v2', '/usr/bin/runc'),
    'compose': ('/usr/libexec/docker/cli-plugins/docker-compose',),
}
LIBRARY = '/usr/lib64/doxentriq-runtime/libseccomp.so.2'
RUNPATH = '/usr/lib64/doxentriq-runtime'
INTERPRETER = '/lib64/ld-linux-x86-64.so.2'
RUNC_NEEDED = frozenset(('libseccomp.so.2', 'libc.so.6', 'libgcc_s.so.1', 'libm.so.6',
                        'libdl.so.2', 'libpthread.so.0', 'librt.so.1', 'libresolv.so.2',
                        'ld-linux-x86-64.so.2'))

SUPPORT = {
    'engine': ('/usr/lib/systemd/system/docker.service', '/usr/lib/systemd/system/docker.socket',
               '/usr/share/doxentriq-engine/selinux/docker-af-alg-deny.cil',
               '/usr/share/doxentriq-engine/selinux/docker-af-vsock-deny.cil',
               '/usr/share/doxentriq-engine/selinux/docker_client.cil'),
    'cli': (), 'containerd': ('/usr/lib/systemd/system/containerd.service', LIBRARY), 'compose': (),
}
EVIDENCE = ('sourceManifestSha256', 'buildProvenanceSha256', 'dependencyClosureSha256', 'licenseReviewSha256')


def require(ok, message='Company RPM payload refused'):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    require(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) and value != '0' * 64)
    return value


def files_for(role):
    licenses = tuple('/usr/share/licenses/' + NAMES[role] + '/' + name for name in ('LICENSES.tar.gz', 'NOTICE', 'SOURCE.json'))
    return sorted(EXECUTABLES[role] + SUPPORT[role] + licenses)


def linkage_contract(value):
    require(type(value) is dict and set(value) == {'schemaVersion', 'scope', 'runc', 'library'})
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 1 and
            value['scope'] == 'COMPANY_PRIVATE_SECCOMP_ELF_CONTRACT')
    r, library = value['runc'], value['library']
    require(type(r) is dict and set(r) == {'path', 'needed', 'interpreter', 'runpath'} and
            r['path'] == '/usr/bin/runc' and r['interpreter'] == INTERPRETER and r['runpath'] == RUNPATH)
    require(type(r['needed']) is list and all(type(x) is str for x in r['needed']) and
            r['needed'] == sorted(set(r['needed'])) and {'libseccomp.so.2', 'libc.so.6'} <= set(r['needed']) <= RUNC_NEEDED)
    require(type(library) is dict and set(library) == {'path', 'needed', 'soname'} and
            library['path'] == LIBRARY and library['needed'] == ['libc.so.6'] and library['soname'] == 'libseccomp.so.2')
    return value


def unique(rows):
    result = {}
    for key, value in rows:
        require(key not in result, 'Duplicate manifest key')
        result[key] = value
    return result


def decode(raw, expected_sha256):
    require(type(raw) is bytes and 0 < len(raw) <= 65536, 'Invalid manifest size')
    require(sha(raw) == digest(expected_sha256), 'Manifest SHA-256 does not match the reviewed digest')
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False))
    require(canonical(value) == raw and type(value) is dict)
    require(set(value) == {'schemaVersion', 'scope', 'platform', 'revision', 'sourceDateEpoch', 'packages'})
    require(type(value['schemaVersion']) is int and value['schemaVersion'] == 2 and value['scope'] == 'COMPANY_ENGINE_RPM_PAYLOAD')
    platform = value['platform']
    require(type(platform) is dict and set(platform) == {'osId', 'versionId', 'architecture'})
    require(platform['osId'] == 'rocky' and platform['architecture'] == 'x86_64'
            and type(platform['versionId']) is str and re.fullmatch(r'(9|10)(?:\.[0-9]{1,2})?', platform['versionId']))
    require(type(value['revision']) is int and 1 <= value['revision'] <= 99999)
    require(type(value['sourceDateEpoch']) is int and 1577836800 <= value['sourceDateEpoch'] <= 4102444800)
    packages = value['packages']
    require(type(packages) is list and len(packages) == 4 and all(type(p) is dict for p in packages))
    require([p.get('role') for p in packages] == list(ROLES))
    for item in packages:
        require(set(item) == {'role', 'upstreamVersion', 'licenseExpression', 'files', 'linkage'} | set(EVIDENCE))
        role = item['role']
        if role == 'containerd':
            linkage_contract(item['linkage'])
        else:
            require(item['linkage'] is None)
        require(type(item['upstreamVersion']) is str and re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', item['upstreamVersion']))
        # License completeness needs a separate review.
        require(type(item['licenseExpression']) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.()+ -]{0,1023}', item['licenseExpression']))
        for key in EVIDENCE:
            digest(item[key])
        rows = item['files']
        require(type(rows) is list and len(rows) == len(files_for(role)))
        require(all(type(row) is dict and set(row) == {'path', 'mode', 'bytes', 'sha256'} for row in rows))
        require([row['path'] for row in rows] == files_for(role), 'Exact payload inventory required')
        for row in rows:
            executable = row['path'] in EXECUTABLES[role]
            require(type(row['mode']) is int and row['mode'] == (0o755 if executable else 0o644))
            require(type(row['bytes']) is int and (64 if executable else 1) <= row['bytes'] <= (256 if executable else 32) * 1024**2)
            digest(row['sha256'])
    require(sum(row['bytes'] for item in packages for row in item['files']) <= 1024**3)
    return value


def version(value, role):
    item = next(p for p in value['packages'] if p['role'] == role)
    release = '1.doxentriq.' + str(value['revision']) + '.el' + value['platform']['versionId'].split('.')[0]
    return item['upstreamVersion'], release


def spec(value, role):
    """Render a recipe from a decoded manifest."""
    value = decode(canonical(value), sha(canonical(value)))
    require(role in ROLES)
    item = next(p for p in value['packages'] if p['role'] == role)
    ver, release = version(value, role)
    lines = ['%global debug_package %{nil}', '%global _build_id_links none',
             '# Preserve the independently inventoried payload bytes, including ELF sections.',
             '%global __os_install_post %{nil}', 'Name: ' + NAMES[role], 'Version: ' + ver,
             'Release: ' + release, 'Summary: Doxentriq-maintained ' + role + ' runtime component',
             'License: ' + item['licenseExpression'], 'URL: https://doxentriq.com',
             'Vendor: Doxentriq', 'Packager: Doxentriq', 'BuildArch: x86_64', 'AutoReqProv: yes']
    if role == 'containerd':
        lines += ['%global __provides_exclude_from ^/usr/lib64/doxentriq-runtime/libseccomp[.]so[.]2$',
                  r'%global __requires_exclude ^libseccomp[.]so[.]2[(][)][(]64bit[)]$']
    conflicts = ('docker', 'docker-io', 'docker-ee', 'docker-ee-cli', 'docker-ce', 'docker-ce-cli',
                 'docker-ce-rootless-extras', 'containerd', 'containerd.io', 'runc', 'podman-docker',
                 'docker-buildx-plugin', 'docker-compose-plugin', 'docker-model-plugin')
    lines += ['Conflicts: ' + name for name in conflicts]
    required_roles = ('cli', 'containerd') if role == 'engine' else (('cli',) if role == 'compose' else ())
    for dependency in required_roles:
        dep_version, dep_release = version(value, dependency)
        lines += ['Requires: ' + NAMES[dependency] + '(x86-64) = ' + dep_version + '-' + dep_release]
    if role == 'engine':
        lines += ['Requires: ' + dependency for dependency in
                  ('systemd', 'container-selinux', '(iptables-nft or iptables)', 'nftables', 'tar', 'xz')]
    lines += ['', '%description', 'Prebuilt company-maintained runtime component. The Doxentriq installer owns',
              'configuration, SELinux policy activation and guarded service startup.', '', '%prep', '', '%build', '', '%install']
    for row in item['files']:
        lines.append('install -D -m ' + format(row['mode'], '04o') + ' "%{_sourcedir}/' + NAMES[role] + row['path'] + '" "%{buildroot}' + row['path'] + '"')
    lines += ['', '%files']
    for row in item['files']:
        label = '%license ' if row['path'].startswith('/usr/share/licenses/') else ''
        lines.append(label + '%attr(' + format(row['mode'], '04o') + ',root,root) ' + row['path'])
    return ('\n'.join(lines) + '\n').encode('ascii')


def payload_inventory(value, role):
    """The extracted package must match this inventory."""
    value = decode(canonical(value), sha(canonical(value)))
    require(role in ROLES)
    item = next(p for p in value['packages'] if p['role'] == role)
    ver, release = version(value, role)
    return canonical(dict(schemaVersion=2, linkage=item['linkage'], scope='COMPANY_ENGINE_PACKAGE_PAYLOAD',
        package=dict(role=role, name=NAMES[role], version=ver + '-' + release, architecture='x86_64'),
        files=[dict(row, uid=0, gid=0, type='file') for row in item['files']]))


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _directory(path):
    """Pin each path component before using it as a parent."""
    path = Path(path)
    require('..' not in path.parts, 'Parent references are not allowed')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    current = os.open(path.anchor or '.', flags)
    try:
        for part in path.parts[1:] if path.anchor else path.parts:
            child = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = child
        return current
    except BaseException:
        os.close(current)
        raise


def _read_manifest(path):
    require(path.name not in ('', '..'), 'Expected a manifest file')
    parent = _directory(path.parent)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb', buffering=0) as stream:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= 65536,
                    'Manifest must be a regular file of at most 65536 bytes with a single link')
            raw = stream.read(info.st_size + 1)
            require(len(raw) == info.st_size and _signature(os.fstat(fd)) == _signature(info))
            require(_signature(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) == _signature(info))
            return raw
    finally:
        os.close(parent)


def _new_output(path):
    path = Path(path)
    require(path.name not in ('', '..'), 'Expected a fresh output directory')
    parent = _directory(path.parent)
    try:
        info = os.fstat(parent)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                'Use an output parent you own with no group or other write access')
        os.mkdir(path.name, 0o700, dir_fd=parent)
        return os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    finally:
        os.close(parent)


def _capture(root_fd, row):
    """Capture a caller-owned regular file without following links."""
    current = os.dup(root_fd)
    try:
        parts = row['path'].lstrip('/').split('/')
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            os.close(current)
            current = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
        try:
            initial = os.fstat(fd)
            require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and initial.st_uid == os.geteuid())
            require(stat.S_IMODE(initial.st_mode) == row['mode'] and initial.st_size == row['bytes'])
            chunks, remaining = [], row['bytes']
            while remaining:
                chunk = os.read(fd, min(remaining, 1024**2))
                require(chunk)
                chunks.append(chunk)
                remaining -= len(chunk)
            require(not os.read(fd, 1))
            raw = b''.join(chunks)
            require(sha(raw) == row['sha256'] and _signature(os.fstat(fd)) == _signature(initial))
            require(_signature(os.stat(parts[-1], dir_fd=current, follow_symlinks=False)) == _signature(initial))
            return raw
        finally:
            os.close(fd)
    finally:
        os.close(current)


def stage(raw, expected_sha256, *, input_root, output_root):
    """Create fresh SOURCES/SPECS without invoking RPM or executing a payload.

    The caller owns an isolated workspace. A privileged process replacing
    the workspace is outside this helper's boundary. Partial output is retained.
    """
    require(os.name == 'posix' and hasattr(os, 'O_NOFOLLOW'))
    value = decode(raw, expected_sha256)
    source = _directory(input_root)
    try:
        source_info = os.fstat(source)
        require(source_info.st_uid == os.geteuid() and not source_info.st_mode & 0o022)
        output = _new_output(output_root)
        try:
            for directory in ('SOURCES', 'SPECS', 'INVENTORIES'):
                os.mkdir(directory, 0o700, dir_fd=output)

            def write(relative, content, mode):
                parts = relative.split('/')
                current = os.dup(output)
                try:
                    for part in parts[:-1]:
                        try:
                            os.mkdir(part, 0o700, dir_fd=current)
                        except FileExistsError:
                            pass
                        child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
                        os.close(current)
                        current = child
                    fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=current)
                    with os.fdopen(fd, 'wb') as stream:
                        stream.write(content)
                        stream.flush()
                        os.fchmod(stream.fileno(), mode)
                        timestamp = value['sourceDateEpoch'] * 1000000000
                        os.utime(stream.fileno(), ns=(timestamp, timestamp))
                finally:
                    os.close(current)

            for item in value['packages']:
                role = item['role']
                for row in item['files']:
                    write('SOURCES/' + NAMES[role] + row['path'], _capture(source, row), row['mode'])
                write('SPECS/' + NAMES[role] + '.spec', spec(value, role), 0o644)
                write('INVENTORIES/' + NAMES[role] + '.payload.json', payload_inventory(value, role), 0o644)
            write('payload-manifest.json', raw, 0o644)
        finally:
            os.close(output)
    finally:
        os.close(source)
    return {'scope': 'COMPANY_RPM_SOURCES_STAGED_ONLY', 'manifestSha256': expected_sha256,
            'packages': 4, 'executables': 8, 'rpmbuildExecuted': False, 'payloadExecuted': False,
            'packagesSigned': False, 'packagesInstalled': False, 'qualified': False}


class _Once(argparse.Action):
    """Prevent an appended argument from overriding an independently supplied pin or path."""

    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error(f'Supply {option_string} exactly once')
        setattr(namespace, self.dest, values)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--manifest', required=True, action=_Once, type=Path, help='Canonical schema 2 payload manifest')
    parser.add_argument('--sha256', required=True, action=_Once, help='Independently reviewed manifest digest in lowercase hex')
    parser.add_argument('--inputs', required=True, action=_Once, type=Path, help='Prebuilt input tree containing usr/')
    parser.add_argument('--output', required=True, action=_Once, type=Path, help='New directory under a private workspace')
    args = parser.parse_args(argv)
    if not sys.platform.startswith('linux'):
        parser.error('Staging requires Linux')
    try:
        raw = _read_manifest(args.manifest)
        result = stage(raw, args.sha256, input_root=args.inputs, output_root=args.output)
    except (OSError, ValueError, RecursionError) as error:
        reason = error.strerror if isinstance(error, OSError) else str(error)
        print(f'RPM staging stopped. {reason}. Preserve any partial output for review.', file=sys.stderr)
        return 1
    print(canonical(result).decode('ascii'), end='')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
