"""Compare locally built Rocky RPMs to producer inventories without extraction.

Run isolated under the unprivileged builder account in a private staging tree.
Use Python 3.11+ on Linux with -I -B. Each input directory must contain
exactly four inventories or packages, respectively. Use an isolated builder
with resource limits and a trusted RPM installation. This comparison checks
the declared linkage contract, independent of the installed ELF inspection.
Catalog trust, signatures,
license eligibility, host dependency resolution and installation remain separate.
"""
import argparse
import contextlib
import hashlib
import json
import io
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

ROLES = ('engine', 'cli', 'containerd', 'compose')
BINS = {
    'engine': ('/usr/bin/dockerd', '/usr/bin/docker-proxy', '/usr/libexec/docker/docker-init'),
    'cli': ('/usr/bin/docker',),
    'containerd': ('/usr/bin/containerd', '/usr/bin/containerd-shim-runc-v2', '/usr/bin/runc'),
    'compose': ('/usr/libexec/docker/cli-plugins/docker-compose',),
}
SUPPORT = {
    'engine': ('/usr/lib/systemd/system/docker.service', '/usr/lib/systemd/system/docker.socket',
               '/usr/share/doxentriq-engine/selinux/docker-af-alg-deny.cil',
               '/usr/share/doxentriq-engine/selinux/docker-af-vsock-deny.cil',
               '/usr/share/doxentriq-engine/selinux/docker_client.cil'),
    'containerd': ('/usr/lib/systemd/system/containerd.service', '/usr/lib64/doxentriq-runtime/libseccomp.so.2'),
    'cli': (), 'compose': (),
}
CHANNELS = (
    'PREIN PREINPROG PREINFLAGS POSTIN POSTINPROG POSTINFLAGS PREUN PREUNPROG PREUNFLAGS '
    'POSTUN POSTUNPROG POSTUNFLAGS PRETRANS PRETRANSPROG PRETRANSFLAGS POSTTRANS POSTTRANSPROG '
    'POSTTRANSFLAGS PREUNTRANS PREUNTRANSPROG PREUNTRANSFLAGS POSTUNTRANS POSTUNTRANSPROG '
    'POSTUNTRANSFLAGS VERIFYSCRIPT VERIFYSCRIPTPROG VERIFYSCRIPTFLAGS TRIGGERSCRIPTS '
    'TRIGGERSCRIPTPROG TRIGGERSCRIPTFLAGS FILETRIGGERSCRIPTS FILETRIGGERSCRIPTPROG '
    'FILETRIGGERSCRIPTFLAGS TRANSFILETRIGGERSCRIPTS TRANSFILETRIGGERSCRIPTPROG '
    'TRANSFILETRIGGERSCRIPTFLAGS FILECAPS SYSUSERS POLICIES POLICYNAMES POLICYFLAGS '
    'RECOMMENDNAME SUGGESTNAME ENHANCENAME SUPPLEMENTNAME'
).split()
ACTIVATION = ''.join('%|' + name + '?{' + name + '\\n}:{}|' for name in CHANNELS)
HEADER = (
    r'%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\t%{FILEDIGESTALGO}\n'
    r'[%{FILENAMES}\t%{LONGFILESIZES}\t%{FILEDIGESTS}\t%{FILEMODES:octal}\t%{FILEUSERNAME}'
    r'\t%{FILEGROUPNAME}\t%{FILELINKTOS}\t%{FILEFLAGS}\t%{FILEDEVICES}\t%{FILEINODES}\n]'
)
BUILD = (
    r'%{BUILDTIME}\t%{BUILDHOST}\t%{PAYLOADFORMAT}\t%{PAYLOADCOMPRESSOR}\t%{PAYLOADFLAGS}\n'
    r'[%{FILENAMES}\t%{FILEMTIMES}\n]'
)
CONFLICTS = set(('docker docker-io docker-ee docker-ee-cli docker-ce docker-ce-cli '
                 'docker-ce-rootless-extras containerd containerd.io runc podman-docker '
                 'docker-buildx-plugin docker-compose-plugin docker-model-plugin').split())
ENV = {'HOME': '/', 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TZ': 'UTC'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_uid, s.st_gid,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def open_directory(path):
    """Walk parent directories by descriptor and refuse symlink traversal."""
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.absolute().parts[1:]:
            require(part != '..', 'use directory paths without parent traversal')
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextlib.contextmanager
def directory(path):
    fd = open_directory(path)
    try:
        before = identity(os.fstat(fd))
        yield fd
        again = open_directory(path)
        try:
            require(before == identity(os.fstat(fd)) == identity(os.fstat(again)), 'directory changed')
        finally:
            os.close(again)
    finally:
        os.close(fd)


@contextlib.contextmanager
def hold(parent, name, minimum, maximum):
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            minimum <= before.st_size <= maximum, 'file type or size ' + name)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=parent), 'rb') as f:
        require(identity(before) == identity(os.fstat(f.fileno())), 'changed input')
        yield f
        after = os.stat(name, dir_fd=parent, follow_symlinks=False)
        require(identity(before) == identity(os.fstat(f.fileno())) == identity(after), 'changed input')


# Match the declaration in deploy/installer/company_engine_native.py. The
# verifier is standalone for use before trusted delivery to an installer.
RUNC_NEEDED = {'ld-linux-x86-64.so.2', 'libc.so.6', 'libdl.so.2', 'libgcc_s.so.1',
               'libm.so.6', 'libpthread.so.0', 'libresolv.so.2', 'librt.so.1', 'libseccomp.so.2'}


def check_linkage(role, linkage):
    if role != 'containerd':
        require(linkage is None, 'unexpected linkage')
        return
    require(type(linkage) is dict and type(linkage.get('schemaVersion')) is int
            and type(linkage.get('runc')) is dict, 'invalid linkage')
    needed = linkage['runc'].get('needed')
    require(type(needed) is list and all(type(x) is str for x in needed)
            and sorted(set(needed)) == needed
            and {'libseccomp.so.2', 'libc.so.6'} <= set(needed) <= RUNC_NEEDED, 'invalid linkage requirements')
    require(linkage == dict(
        schemaVersion=1, scope='COMPANY_PRIVATE_SECCOMP_ELF_CONTRACT',
        runc=dict(path='/usr/bin/runc', interpreter='/lib64/ld-linux-x86-64.so.2',
                  runpath='/usr/lib64/doxentriq-runtime', needed=needed),
        library=dict(path='/usr/lib64/doxentriq-runtime/libseccomp.so.2',
                     needed=['libc.so.6'], soname='libseccomp.so.2')), 'unexpected private library')


def inventory(raw, role):
    require(role in ROLES and type(raw) is bytes and 0 < len(raw) <= 65536, 'inventory size or role')
    try:
        value = json.loads(raw.decode('ascii'))
        canonical = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    except (ValueError, RecursionError):
        raise ValueError('invalid inventory JSON') from None
    require((canonical + '\n').encode() == raw, 'non-canonical inventory')
    require(type(value) is dict and set(value) == {'schemaVersion', 'scope', 'package', 'files', 'linkage'}
            and type(value['schemaVersion']) is int and value['schemaVersion'] == 2
            and value['scope'] == 'COMPANY_ENGINE_PACKAGE_PAYLOAD', 'unexpected inventory schema')
    check_linkage(role, value['linkage'])
    package = value['package']
    name = 'doxentriq-' + role
    require(type(package) is dict and type(package.get('version')) is str and
            package == dict(role=role, name=name, version=package['version'], architecture='x86_64') and
            re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}-1\.doxentriq\.[1-9][0-9]{0,4}\.el(?:9|10)',
                         package['version']), 'unexpected package identity')
    license_files = tuple('/usr/share/licenses/' + name + '/' + p for p in ('LICENSES.tar.gz', 'NOTICE', 'SOURCE.json'))
    data = value['files']
    require(type(data) is list and all(type(r) is dict for r in data) and
            [r.get('path') for r in data] == sorted(BINS[role] + SUPPORT[role] + license_files), 'inventory path set')
    for r in data:
        binary = r['path'] in BINS[role]
        require(set(r) == {'path', 'mode', 'bytes', 'sha256', 'uid', 'gid', 'type'} and r['type'] == 'file' and
                type(r['mode']) is int and r['mode'] == (0o755 if binary else 0o644) and
                type(r['bytes']) is int and (64 if binary else 1) <= r['bytes'] <= (256 if binary else 32) << 20 and
                type(r['uid']) is type(r['gid']) is int and r['uid'] == r['gid'] == 0 and
                type(r['sha256']) is str and re.fullmatch('[a-f0-9]{64}', r['sha256']) and
                r['sha256'] != '0'*64, 'inventory file metadata')
    return value


def lines_of(raw):
    require(0 < len(raw) <= 65536 and raw.endswith(b'\n') and
            re.fullmatch(rb'[\t\n\x20-\x7e]+', raw), 'invalid RPM query output')
    return raw[:-1].decode('ascii').split('\n')


def header(raw, value):
    lines = lines_of(raw)
    p = value['package']
    require(lines.pop(0).split('\t') == [p['name'], '0:' + p['version'], 'x86_64', '8'],
            'package identity or SHA-256 tag')
    ids, found = set(), []
    for line in lines:
        path, size, digest, mode, owner, group, link, flags, device, inode = line.split('\t')
        expected = '128' if path.startswith('/usr/share/licenses/' + p['name'] + '/') else '0'
        require(device.isdigit() and inode.isdigit() and int(inode) > 0 and
                (int(device), int(inode)) not in ids, 'header inode alias')
        ids.add((int(device), int(inode)))
        require(owner == group == 'root' and not link and flags == expected and size.isdigit() and
                mode in ('100644', '100755'), 'invalid mode, link, owner or file flags')
        found.append(dict(path=path, bytes=int(size), sha256=digest, mode=stat.S_IMODE(int(mode, 8)),
                          uid=0, gid=0, type='file'))
    require(sorted(found, key=lambda x: x['path']) == value['files'], 'header differs from inventory')


def build_header(raw, value, epoch):
    lines = lines_of(raw)
    timestamp, host, payload, algorithm, flags = lines.pop(0).split('\t')
    require(payload == 'cpio' and timestamp.isdigit() and 0 < int(timestamp) < 2**32 and
            re.fullmatch(r'[A-Za-z0-9._-]{1,255}', host) and algorithm in ('zstd', 'xz', 'gzip', 'bzip2')
            and re.fullmatch(r'[A-Za-z0-9.]{1,32}', flags), 'invalid packaging metadata')
    if epoch is not None:
        require(int(timestamp) == epoch, 'BUILDTIME differs from SOURCE_DATE_EPOCH')
    times = {}
    for row in lines:
        name, tick = row.split('\t')
        require(name not in times and tick.isdigit() and 0 <= int(tick) < 2**32, 'duplicate or invalid mtime')
        times[name] = int(tick)
    require(sorted(times) == [r['path'] for r in value['files']], 'mtime inventory differs')
    if epoch is not None:
        require(set(times.values()) == {epoch}, 'file mtime differs from SOURCE_DATE_EPOCH')
    return times, dict(epoch=int(timestamp), host=host, compression=algorithm, flags=flags)


def dependencies(role, manifests, needs, provides, conflicts):
    require(set(conflicts) == CONFLICTS and len(conflicts) == len(CONFLICTS), 'vendor conflicts differ')
    parent = manifests[role]['package']
    name = parent['name']
    require(len(provides) == 2 and set(provides) == {
        name + ' = ' + parent['version'], name + '(x86-64) = ' + parent['version']}, 'RPM provides differ')
    require(len(needs) == len(set(needs)), 'duplicate RPM dependency')
    required = {'engine': ('cli', 'containerd'), 'compose': ('cli',)}.get(role, ())
    pinned = {'doxentriq-' + k + '(x86-64) = ' + manifests[k]['package']['version'] for k in required}
    if role == 'engine':
        pinned.update({'systemd', 'container-selinux', '(iptables-nft or iptables)', 'nftables', 'tar', 'xz'})
    require(pinned <= set(needs), 'package interdependency or runtime pin')
    # Only the RPM format capabilities and dynamic linker dependencies may
    # supplement explicit requirements. The private library must stay private.
    for capability in set(needs) - pinned:
        if re.fullmatch(r'rpmlib\([A-Za-z0-9]+\) <= [0-9.-]+', capability):
            continue
        require(role in ('containerd', 'engine') and (
            capability == 'rtld(GNU_HASH)' or re.fullmatch(
                r'(?:ld-linux-x86-64|libc|libgcc_s|libm|libresolv|libsystemd|libdl|libpthread|librt)'
                r'\.so\.[0-9]+\([A-Za-z0-9._]*\)\(64bit\)', capability)), 'unexpected RPM dependency')


def exact(f, size):
    buf = f.read(size)
    require(len(buf) == size, 'truncated cpio')
    return buf


def cpio(f, rows, mtimes):
    """Consume only bounded newc regular files. Never create destination paths."""
    pending = {r['path']: r for r in rows}
    seen = set()
    for count in range(len(rows) + 1):
        h = exact(f, 110)
        require(h[:6] == b'070701' and re.fullmatch(b'[0-9a-fA-F]{104}', h[6:]), 'cpio newc header')
        ino, mode, uid, gid, links, tick, size, major, minor, rmajor, rminor, n, check = [
            int(h[i:i+8], 16) for i in range(6, 110, 8)]
        require(1 < n <= 1024 and check == 0, 'cpio namesize or checksum')
        name = exact(f, n)
        require(name[-1:] == b'\0' and b'\0' not in name[:-1], 'cpio path encoding')
        pad = (-(110 + n)) % 4
        require(exact(f, pad) == bytes(pad), 'cpio name padding')
        if name == b'TRAILER!!!\0':
            require(not pending and size == 0 and count == len(rows), 'premature cpio trailer')
            tail = f.read(513)
            require(len(tail) < 512 and not any(tail), 'extra cpio payload')
            return count
        require(name.startswith(b'./'), 'cpio relative path')
        path = name[1:-1].decode('ascii')
        require(path in pending, 'unknown or duplicate cpio path')
        row = pending.pop(path)
        key = (major, minor, ino)
        require(key not in seen and links == 1 and mode == (stat.S_IFREG | row['mode']) and
                uid == gid == rmajor == rminor == 0 and tick == mtimes[path] and size == row['bytes'],
                'cpio metadata mismatch for ' + path)
        seen.add(key)
        digest = hashlib.sha256()
        left = size
        while left:
            data = exact(f, min(left, 1 << 20))
            digest.update(data)
            left -= len(data)
        require(digest.hexdigest() == row['sha256'], 'payload digest differs for ' + path)
        pad = (-size) % 4
        require(exact(f, pad) == bytes(pad), 'cpio content padding')
    raise ValueError('missing cpio trailer')


class CommandOutput(io.RawIOBase):
    """Read both pipes under one deadline, including during decompression."""

    def __init__(self, process, selector, deadline):
        self.selector = selector
        self.deadline = deadline
        selector.register(process.stdout, selectors.EVENT_READ, 'stdout')
        selector.register(process.stderr, selectors.EVENT_READ, 'stderr')

    def readable(self):
        return True

    def readinto(self, buf):
        while self.selector.get_map():
            remaining = self.deadline - time.monotonic()
            require(remaining > 0, 'RPM inspection timed out')
            for key, _ in self.selector.select(remaining):
                data = os.read(key.fd, min(len(buf), 65536))
                if not data:
                    self.selector.unregister(key.fd)
                    continue
                require(key.data == 'stdout', 'unexpected RPM diagnostics')
                buf[:len(data)] = data
                return len(data)
        return 0


def command(args, fd, consume, timeout=45):
    """Use a held file as input. Refuse warnings, unexpected bytes and hung tools."""
    deadline = time.monotonic() + timeout
    with subprocess.Popen(args, pass_fds=(fd,), env=ENV, start_new_session=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          bufsize=0) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                with io.BufferedReader(CommandOutput(proc, selector, deadline), 65536) as stream:
                    result = consume(stream)
                    require(not stream.read(1), 'extra RPM output')
            require(proc.wait(timeout=max(0, deadline - time.monotonic())) == 0, 'RPM command failed')
            return result
        finally:
            if proc.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)


def bounded(stream):
    data = stream.read(65537)
    require(len(data) <= 65536, 'oversize RPM query result')
    return data


def inspect_headers(q, manifests, role, epoch):
    value = manifests[role]
    header(q('--queryformat', HEADER), value)
    mtimes, build = build_header(q('--queryformat', BUILD), value, epoch)
    require(not q('--queryformat', ACTIVATION), 'forbidden activation tags')
    for field in ('--scripts', '--triggers', '--filetriggers', '--obsoletes'):
        require(not q(field), 'unexpected ' + field)
    needs, provided, conflicts = [lines_of(q(k)) for k in ('--requires', '--provides', '--conflicts')]
    dependencies(role, manifests, needs, provided, conflicts)
    return mtimes, dict(package=value['package'], build=build, inventoryFiles=len(value['files']),
                        requires=needs, provides=provided, conflicts=conflicts, forbiddenActivationTags=False)


def verify_rpm(f, role, manifests, epoch, headers_only):
    fd = f.fileno()
    source = '/proc/self/fd/' + str(fd)

    def query(*args):
        return command(['/usr/bin/rpm', '-qp', *args, '--', source], fd, bounded)

    def compare(stream):
        return cpio(stream, manifests[role]['files'], mtimes)

    pin = hashlib.file_digest(f, 'sha256').hexdigest()
    mtimes, result = inspect_headers(query, manifests, role, epoch)
    checked = 0 if headers_only else command(['/usr/bin/rpm2cpio', source], fd, compare, timeout=120)
    return dict(result, rpmSha256=pin, bytes=os.fstat(fd).st_size, payloadFilesChecked=checked)


def contents(fd):
    with os.scandir(fd) as entries:
        names = set()
        for entry in entries:
            require(len(names) < len(ROLES), 'extra file in input directory')
            names.add(entry.name)
    require(len(names) == len(ROLES), 'incomplete input directory')
    return names


def verify(inventories, rpms, epoch=None, headers_only=False):
    """Keep all eight inputs open and recheck identities before reporting."""
    manifests, pins, selected = {}, {}, {}
    with contextlib.ExitStack() as stack:
        source = stack.enter_context(directory(inventories))
        output = stack.enter_context(directory(rpms))
        expected = {'doxentriq-' + role + '.payload.json' for role in ROLES}
        require(contents(source) == expected, 'inventory file set')
        names = contents(output)
        for role in ROLES:
            name = 'doxentriq-' + role
            f = stack.enter_context(hold(source, name + '.payload.json', 1, 65536))
            raw = f.read(65537)
            manifests[role] = inventory(raw, role)
            pins[role] = hashlib.sha256(raw).hexdigest()
            version = manifests[role]['package']['version']
            files = {name + '.rpm', name + '-' + version + '.x86_64.rpm'} & names
            require(len(files) == 1, 'missing or ambiguous RPM ' + role)
            selected[role] = stack.enter_context(hold(output, files.pop(), 16384, 256 << 20))
        require(len({x['package']['version'].split('-')[1] for x in manifests.values()}) == 1,
                'inconsistent release revisions')
        require(sum(r['bytes'] for x in manifests.values() for r in x['files']) <= 1 << 30,
                'aggregate payload too large')
        rows = {}
        for role in ROLES:
            try:
                rows[role] = verify_rpm(selected[role], role, manifests, epoch, headers_only)
            except (ValueError, OSError, subprocess.SubprocessError) as e:
                raise ValueError(role + ': ' + str(e)) from e
    return dict(scope='UNSIGNED_LOCAL_RPM_COMPARISON_ONLY', eligible=False, signaturesVerified=False,
                installed=False, headersOnly=headers_only, payloadComparisonComplete=not headers_only,
                inventorySha256=pins, packages=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('inventories', type=Path)
    parser.add_argument('rpms', type=Path)
    parser.add_argument('--epoch', type=int, help='require exact build and file timestamps')
    parser.add_argument('--headers-only', action='store_true',
                        help='incomplete check, skips decompressed file comparison')
    args = parser.parse_args()
    try:
        require(sys.platform == 'linux' and sys.version_info >= (3, 11) and sys.flags.isolated,
                'use python3 -I -B on Linux with Python 3.11 or newer')
        result = verify(args.inventories, args.rpms, args.epoch, args.headers_only)
    except (ValueError, OSError, subprocess.SubprocessError) as e:
        parser.error('RPM comparison failed: ' + ascii(str(e))[:384])
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
