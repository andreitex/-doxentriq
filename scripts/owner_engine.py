#!/usr/bin/env python3
"""Read-only, offline inspection of an owner-reviewed engine and gVisor bundle."""
import argparse
from contextlib import contextmanager, ExitStack
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tarfile

MIB = 1024**2
BUNDLE_LIMIT = 1024*MIB + 128*MIB + 16*MIB + 128*1024
MANIFEST_LIMIT = 65536
SCOPE = 'OWNER_ENGINE_ARTIFACTS_ONLY'
# The same exact file set as tools/engine-rpm/producer.py. The engine bundle
# is an inert transport for both families, independent of RPM trust policy.
EXECUTABLES = {
    'usr/bin/docker-proxy', 'usr/bin/dockerd', 'usr/libexec/docker/docker-init',
    'usr/bin/docker', 'usr/bin/containerd', 'usr/bin/containerd-shim-runc-v2',
    'usr/bin/runc', 'usr/libexec/docker/cli-plugins/docker-compose',
}
LIBRARY = 'usr/lib64/doxentriq-runtime/libseccomp.so.2'
BLOCKED_LIBSECCOMP_SHA256 = '0b6fa97c5d7a662a2e1133c9ed67a85fd5dc73813439dcb2cd31d98c3be3b5eb'
SUPPORT = {
    LIBRARY, 'usr/lib/systemd/system/docker.service', 'usr/lib/systemd/system/docker.socket',
    'usr/lib/systemd/system/containerd.service', 'usr/share/doxentriq-engine/selinux/docker-af-alg-deny.cil',
    'usr/share/doxentriq-engine/selinux/docker-af-vsock-deny.cil', 'usr/share/doxentriq-engine/selinux/docker_client.cil',
} | {f'usr/share/licenses/doxentriq-{role}/{name}' for role in ('engine', 'cli', 'containerd', 'compose')
     for name in ('LICENSES.tar.gz', 'NOTICE', 'SOURCE.json')}
# Mirror the four complete layouts accepted by runtime_layout.py.
PRIMARY = ('runsc', 'containerd-shim-runsc-v1')
COMPANIONS = tuple('gvisor-bin/' + name for name in (
    'checkpointgofer', 'gvisor-sentry-prewarmer', 'gvisor_sentry', 'runsc-fd-parking',
    'runsc-metric-server', 'gvisor-proc-umounter', 'runsc-netgofer'))
LAYOUTS = tuple(set(PRIMARY + COMPANIONS[:count]) for count in (0, 5, 6, 7))
RUNTIMES = ('gvisor.tar.zstd', 'fixture/gvisor.tar.zstd')
PROBE = 'fixture/health.tar'


class Refused(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def check_library(files, *, error=Refused):
    # Check the measured private library independently of version strings and approval pins.
    if any(row['path'] == '/' + LIBRARY and row['sha256'] == BLOCKED_LIBSECCOMP_SHA256 for row in files):
        raise error('This engine contains an affected libseccomp 2.6.1 build. Preserve the installation '
                    'and request a reviewed engine rebuild with the upstream security fixes.')


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def target(value):
    require(re.fullmatch(r'(?:debian:(?:12|13)|rocky:(?:9\.(?:[4-9]|[1-9][0-9])|10\.[1-9][0-9]?))', value),
            'Choose debian:12, debian:13 or an exact rocky:9.4+ or rocky:10.x target.')
    name, version = value.split(':')
    return dict(osId=name, versionId=version, architecture='x86_64')


def identity(info):
    return tuple(getattr(info, field) for field in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
                                                    'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


@contextmanager
def held(path, maximum):
    """No extraction. Keep the path anchored while checking the same regular file."""
    p = Path(path)
    require(p.is_absolute() and p.anchor == '/' and str(p) == path and '..' not in p.parts
            and 1 < len(p.parts) <= 128 and len(path) <= 4096, 'Provide a canonical absolute file path.')
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as stack:
        parent = None
        links = []
        for component in p.parts[:-1]:
            fd = os.open(component, flags | os.O_DIRECTORY, dir_fd=parent)
            stack.callback(os.close, fd)
            links.append((parent, component, os.fstat(fd)))
            parent = fd
        before = os.stat(p.name, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum,
                'Expected a bounded, unlinked regular input file.')
        fd = os.open(p.name, flags, dir_fd=parent)
        stack.callback(os.close, fd)
        require(identity(before) == identity(os.fstat(fd)), 'Input changed during open.')
        stream = stack.enter_context(io.FileIO(fd, 'rb', closefd=False))
        yield stream, before.st_size
        require(identity(before) == identity(os.fstat(fd)) ==
                identity(os.stat(p.name, dir_fd=parent, follow_symlinks=False)), 'Input changed during inspection.')
        for root, name, original in links:
            require(os.path.samestat(original, os.stat(name, dir_fd=root, follow_symlinks=False)),
                    'An input directory changed during inspection.')


def zstd_frame(data):
    """One bounded frame with declared content size, decoded in memory only."""
    from ctypes import c_size_t, c_void_p, c_uint, c_uint64
    require(data[:4] == b'\x28\xb5\x2f\xfd', 'Expected a standard Zstandard frame.')
    lib = None
    for name in ('/usr/lib/x86_64-linux-gnu/libzstd.so.1', '/usr/lib64/libzstd.so.1'):
        try:
            lib = ctypes.CDLL(name)
            break
        except OSError:
            pass
    require(lib is not None, 'Install the distribution Zstandard library first.')
    size = lib.ZSTD_getFrameContentSize
    size.argtypes, size.restype = (c_void_p, c_size_t), c_uint64
    frame = lib.ZSTD_findFrameCompressedSize
    frame.argtypes, frame.restype = (c_void_p, c_size_t), c_size_t
    decompress = lib.ZSTD_decompress
    decompress.argtypes, decompress.restype = (c_void_p, c_size_t, c_void_p, c_size_t), c_size_t
    error = lib.ZSTD_isError
    error.argtypes, error.restype = (c_size_t,), c_uint
    source = (ctypes.c_ubyte * len(data)).from_buffer(data)
    length = size(source, len(data))
    require(1024 <= length <= 512*MIB + 128*1024 and length % 512 == 0,
            'Invalid, unknown or excessive gVisor tar size.')
    require(frame(source, len(data)) == len(data), 'Invalid frame or trailing data after gVisor.')
    result = bytearray(length)
    count = decompress((ctypes.c_ubyte * length).from_buffer(result), length, source, len(data))
    require(not error(count) and count == length, 'gVisor decompression failed.')
    return result


def check_elf(header, size):
    require(len(header) == 64 and header[:7] == b'\x7fELF\x02\x01\x01', 'Expected an x86-64 ELF file.')
    kind, machine, version, _, offset = struct.unpack_from('<HHIQQ', header, 16)
    ehsize, phsize, count = struct.unpack_from('<HHH', header, 52)
    require(kind in (2, 3) and machine == 62 and version == 1 and ehsize == 64 and phsize == 56
            and 1 <= count <= 128 and 64 <= offset <= size - count * phsize, 'Unexpected ELF target or header.')


def inspect_tar(read, length, rules, directories, *, nested=False):
    """Read each physical USTAR header, including otherwise hidden extension records."""
    left = length
    rows, seen = {}, set()
    require(length % 512 == 0, 'Unaligned tar archive.')

    def take(count):
        nonlocal left
        require(0 <= count <= left, 'Truncated archive.')
        block = read(count)
        require(len(block) == count, 'Short archive read.')
        left -= count
        return block

    while True:
        block = take(512)
        if block == bytes(512):
            require(512 <= left <= 128*1024 and not any(take(left)), 'Invalid archive terminator or trailing data.')
            break
        member = tarfile.TarInfo.frombuf(block, 'ascii', 'strict')
        name = member.name
        require(name not in seen and (name in rules or name in directories), 'Unexpected or duplicate archive member.')
        seen.add(name)
        require(member.uid == member.gid == 0 and not member.linkname and member.mtime >= 0
                and member.tobuf(format=tarfile.USTAR_FORMAT, encoding='ascii', errors='strict') == block,
                'Require canonical root-owned USTAR headers without hidden metadata.')
        if name in directories:
            require(member.type == tarfile.DIRTYPE and member.mode == 0o755 and member.size == 0,
                    'Invalid archive directory.')
            continue
        mode, maximum, elf = rules[name]
        require(member.type == tarfile.REGTYPE and member.mode == mode and 0 < member.size <= maximum,
                'Unexpected file type, mode or size.')
        nested_runtime = not nested and name in RUNTIMES
        captured = bytearray() if nested_runtime or (not nested and name == PROBE) else None
        sha = hashlib.sha256()
        remaining = member.size
        while remaining:
            part = take(min(remaining, MIB))
            if elf and remaining == member.size:
                check_elf(part[:64], member.size)
            sha.update(part)
            if captured is not None:
                captured.extend(part)
            remaining -= len(part)
        require(not any(take((-member.size) % 512)), 'Invalid file padding.')
        row = dict(path=name, mode=mode, bytes=member.size, sha256=sha.hexdigest())
        if nested_runtime:
            row['sha512'] = hashlib.sha512(captured).hexdigest()
            row['files'] = inspect_runtime(zstd_frame(captured))
        elif captured is not None:
            row['files'] = inspect_probe(captured)
        rows[name] = row
    return rows, seen - rows.keys()

def nested_tar(data, rules, directories):
    view = memoryview(data)
    offset = 0

    def read(count):
        nonlocal offset
        offset += count
        return bytes(view[offset-count:offset])

    return inspect_tar(read, len(view), rules, directories, nested=True)


def ordered(rows):
    return [rows[key] for key in sorted(rows)]


def inspect_runtime(data):
    rules = {name: (0o755, 256*MIB, True) for name in LAYOUTS[-1]}
    rows, dirs = nested_tar(data, rules, {'gvisor-bin'})
    require(set(rows) in LAYOUTS and dirs == (set() if set(rows) == set(PRIMARY) else {'gvisor-bin'})
            and sum(item['bytes'] for item in rows.values()) <= 512*MIB,
            'Incomplete or excessive gVisor runtime.')
    return ordered(rows)


def inspect_probe(data):
    rules = {'fixture': (0o444, 65536, False), 'health': (0o555, 16*MIB, True)}
    rows, dirs = nested_tar(data, rules, {'.'})
    require(rows.keys() == rules.keys() and dirs == {'.'}, 'Incomplete optional health archive.')
    return ordered(rows)


def inspect_bundle(stream, length, platform):
    rules = {name: (0o755, 256*MIB, True) for name in EXECUTABLES}
    rules.update({name: (0o644, 32*MIB, name == LIBRARY) for name in SUPPORT})
    rules.update({name: (0o600, 128*MIB, False) for name in RUNTIMES})
    rules[PROBE] = (0o600, 16*MIB, False)
    digest = hashlib.sha256()

    def read(count):
        part = stream.read(count)
        digest.update(part)
        return part

    rows, _ = inspect_tar(read, length, rules, set())
    require(not stream.read(1), 'Unexpected bytes after the archive.')
    runtime = [rows.pop(name) for name in RUNTIMES if name in rows]
    require(len(runtime) == 1, 'Expected exactly one gVisor archive.')
    probe = rows.pop(PROBE, None)
    require(rows.keys() == EXECUTABLES | SUPPORT and sum(item['bytes'] for item in rows.values()) <= 1024*MIB,
            'Expected the complete set of 27 engine files.')
    for row in rows.values():
        row['path'] = '/' + row['path']
    check_library(rows.values())
    return dict(schemaVersion=1, scope=SCOPE, platform=platform, bundle=dict(bytes=length, sha256=digest.hexdigest()),
                files=ordered(rows), gvisor=runtime[0], health=probe)


def plan(bundle, platform):
    with held(bundle, BUNDLE_LIMIT) as (stream, length):
        return inspect_bundle(stream, length, platform)


def verify(bundle, platform, manifest, pin):
    require(re.fullmatch('[a-f0-9]{64}', pin) and pin != '0'*64, 'Supply an independent SHA-256 manifest digest.')
    with held(manifest, MANIFEST_LIMIT) as (record, size):
        raw = record.read(size)
        require(len(raw) == size and hashlib.sha256(raw).hexdigest() == pin, 'Manifest digest mismatch.')
        expected = json.loads(raw.decode('ascii'))
        require(type(expected) is dict and canonical(expected) == raw and expected.get('scope') == SCOPE
                and expected.get('platform') == platform, 'Expected a canonical manifest for the selected target.')
        archive = expected.get('bundle')
        require(type(archive) is dict and type(archive.get('bytes')) is int
                and type(archive.get('sha256')) is str, 'Missing bundle identity.')
        with held(bundle, BUNDLE_LIMIT) as (stream, length):
            require(length == archive['bytes'], 'Bundle length differs from the manifest.')
            # Validate the independently pinned container before parsing any of its members.
            digest = hashlib.sha256()
            remaining = length
            while remaining:
                part = stream.read(min(MIB, remaining))
                require(part, 'Bundle ended before the approved length.')
                remaining -= len(part)
                digest.update(part)
            require(not stream.read(1) and digest.hexdigest() == archive['sha256'], 'Bundle digest mismatch.')
            stream.seek(0)
            measured = inspect_bundle(stream, length, platform)
            # Byte comparison also refuses duplicate keys, alternate types and unrecognised fields.
            require(canonical(measured) == raw, 'Measured file inventory differs from the approved manifest.')
    return dict(scope=SCOPE, platform=platform, manifestSha256=pin, bundleSha256=digest.hexdigest(),
                engineFiles=len(measured['files']), gvisorFiles=len(measured['gvisor']['files']),
                healthArchivePresent=measured['health'] is not None, integrityVerified=True,
                signatureVerified=False, productionAuthorized=False, installed=False, servicesStarted=False)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error('Supply each option only once.')
        setattr(namespace, self.dest, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest='operation', required=True)
    for name in ('plan', 'verify'):
        action = actions.add_parser(name, allow_abbrev=False)
        action.add_argument('--target', required=True, action=Once, help='Example: debian:13 or rocky:10.3')
        action.add_argument('--bundle', required=True, action=Once, help='Absolute path to the engine tar file')
        if name == 'verify':
            action.add_argument('--manifest', required=True, action=Once, help='Absolute path to the reviewed plan')
            action.add_argument('--manifest-sha256', required=True, action=Once, help='Independently approved digest')
    args = parser.parse_args()
    try:
        require(sys.platform == 'linux' and sys.version_info >= (3, 11) and sys.flags.isolated and sys.dont_write_bytecode,
                'Use trusted Linux Python 3.11 or newer with -I -B.')
        platform = target(args.target)
        if args.operation == 'plan':
            result = plan(args.bundle, platform)
        else:
            result = verify(args.bundle, platform, args.manifest, args.manifest_sha256)
        sys.stdout.buffer.write(canonical(result))
        return 0
    except (OSError, ValueError, tarfile.TarError, OverflowError, RecursionError, MemoryError, AttributeError) as error:
        print('Inspection stopped. ' + (str(error) if isinstance(error, Refused)
              else 'Could not verify the input files or archive format.'), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
