#!/usr/bin/env python3
"""Assemble an offline engine transport from four reviewed inventories and a pinned runtime."""
import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile
from types import ModuleType

ROOT = Path(__file__).absolute().parents[1]


def trusted(relative):
    # Only these fixed modules from the operator's reviewed checkout are used.
    # Compile their source directly without importing nearby bytecode caches.
    path = ROOT / relative
    module = ModuleType(path.stem)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


ENGINE = trusted('scripts/owner_engine.py')
PRODUCER = trusted('tools/engine-rpm/producer.py')
ELF = trusted('deploy/installer/company_engine_elf.py')
require = ENGINE.require
# Symbol version ceilings for the target system libraries, independent of
# the build host and the RPM inventory revision used to transport the files.
GLIBC_BASELINES = {
    ('debian', '12'): (2, 36), ('debian', '13'): (2, 41),
    ('rocky', '9'): (2, 34), ('rocky', '10'): (2, 39),
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(value):
    require(type(value) is str and re.fullmatch('[a-f0-9]{64}', value) and value != '0'*64,
            'Provide each independently reviewed SHA-256 digest in lowercase hexadecimal.')
    return value


def absolute(value):
    path = Path(value)
    require(path.is_absolute() and path.anchor == '/' and str(path) == value and '..' not in path.parts
            and 1 < len(path.parts) <= 64 and len(value) <= 4096,
            'Use canonical absolute paths without parent references.')
    return path


@contextmanager
def directory(path, *, output=False):
    with ExitStack() as stack:
        parent = None
        edges = []
        for name in path.parts:
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            stack.callback(os.close, fd)
            edges.append((parent, name, os.fstat(fd)))
            parent = fd
        info = os.fstat(parent)
        require(not info.st_mode & 0o022 and (info.st_uid == os.geteuid() or (not output and info.st_uid == 0)),
                'Use a protected directory owned by the operator.')
        yield parent
        for parent, name, before in edges:
            current = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(ENGINE.identity(current)[:5] == ENGINE.identity(before)[:5], 'Directory changed during assembly.')


def capture(stack, path, limit, digest, *, mode=None, size=None):
    stream, length = stack.enter_context(ENGINE.held(str(path), limit))
    info = os.fstat(stream.fileno())
    require(info.st_uid in (0, os.geteuid()) and not info.st_mode & 0o7022,
            'Expected an operator-owned or root-owned file without other writers or special permissions.')
    require((mode is None or stat.S_IMODE(info.st_mode) == mode) and (size is None or length == size),
            'An input size or file mode differs from the inventory.')
    raw = stream.read(length)
    require(len(raw) == length and not stream.read(1) and sha(raw) == pin(digest),
            'An input differs from its independent pin or approved inventory.')
    return raw


def inventory(raw, role):
    value = json.loads(raw.decode('ascii'))
    require(ENGINE.canonical(value) == raw and type(value) is dict and
            set(value) == {'schemaVersion', 'scope', 'package', 'linkage', 'files'}
            and type(value['schemaVersion']) is int and value['schemaVersion'] == 2
            and value['scope'] == 'COMPANY_ENGINE_PACKAGE_PAYLOAD', 'Expected a canonical schema 2 inventory.')
    package = value['package']
    require(type(package) is dict and set(package) == {'role', 'name', 'architecture', 'version'}
            and package['role'] == role and package['name'] == PRODUCER.NAMES[role]
            and package['architecture'] == 'x86_64', 'Unexpected package identity.')
    version = re.fullmatch(r'[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}-(1\.doxentriq\.[1-9][0-9]{0,4}\.el(?:9|10))',
                           package['version'])
    require(version, 'Expected a version from the engine inventory producer.')
    if role == 'containerd':
        ELF.contract(value['linkage'])
    else:
        require(value['linkage'] is None, 'Unexpected linkage declaration.')
    rows = value['files']
    require(type(rows) is list and all(type(row) is dict for row in rows)
            and [row['path'] for row in rows] == PRODUCER.files_for(role), 'Unexpected paths or inventory order.')
    for row in rows:
        binary = row['path'] in PRODUCER.EXECUTABLES[role]
        require(set(row) == {'path', 'bytes', 'sha256', 'mode', 'type', 'uid', 'gid'} and row['type'] == 'file'
                and all(type(row[key]) is int for key in ('uid', 'gid', 'bytes', 'mode'))
                and row['uid'] == row['gid'] == 0 and row['mode'] == (0o755 if binary else 0o644)
                and (64 if binary else 1) <= row['bytes'] <= (256 if binary else 32)*ENGINE.MIB,
                'Invalid payload file metadata.')
        pin(row['sha256'])
    return version[1], rows, value['linkage'], package['version'].split('-', 1)[0]


def verify_sources(role, version, records, payload):
    """Treat the role's own build record as a second claim about the captured bytes."""
    package = PRODUCER.NAMES[role]
    folder = 'usr/share/licenses/' + package + '/'
    raw = payload[folder + 'SOURCE.json'][1]
    reason = 'Source record does not match the ' + role + ' payload. Rebuild the records and review the new pins.'

    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), reason)
        return obj

    def invalid_constant(_):
        raise ENGINE.Refused(reason)

    require(0 < len(raw) <= ENGINE.MIB, reason)
    try:
        source = json.loads(raw.decode('ascii'), object_pairs_hook=unique, parse_constant=invalid_constant)
    except (ValueError, RecursionError):
        raise ENGINE.Refused(reason) from None
    require(type(source) is dict and source.get('package') == package and source.get('version') == version, reason)
    inputs, review = source.get('inputs'), source.get('review')
    require(type(inputs) is dict and inputs.get('role') == role and type(review) is dict
            and review.get('archiveSha256') == records[folder + 'LICENSES.tar.gz']['sha256'], reason)
    expected = set(PRODUCER.EXECUTABLES[role])
    if role == 'containerd':
        expected.add(PRODUCER.LIBRARY)
    files = inputs.get('files')
    require(type(files) is list and len(files) == len(expected), reason)
    for item in files:
        require(type(item) is dict and item.get('role') == role, reason)
        destination = item.get('destination')
        require(type(destination) is str and destination in expected, reason)
        expected.remove(destination)
        captured = records[destination[1:]]
        measured = item.get('measuredVersion')
        require(type(item.get('sourceBytes')) is int and item['sourceBytes'] == captured['bytes']
                and item.get('sourceSha256') == captured['sha256']
                and 'measuredVersion' in item
                and ((destination == PRODUCER.LIBRARY and measured is None)
                     or (type(measured) is str and measured.strip() and len(measured) <= 4096)), reason)
    require(not expected, reason)


def inputs(stack, tree, inventories, pins, layout, platform):
    names = {role: PRODUCER.NAMES[role] + '.payload.json' for role in PRODUCER.ROLES}
    require(set(pins) == set(names) and layout in ('tree', 'sources'), 'Missing inventory pin or unknown input layout.')
    folder = stack.enter_context(directory(inventories))
    expected = set(names.values())
    with os.scandir(folder) as entries:
        for entry in entries:
            require(entry.name in expected, 'Unexpected inventory file.')
            expected.remove(entry.name)
    require(not expected, 'Missing role inventory.')
    revisions, sources, records, versions = set(), {}, {}, {}
    for role, name in names.items():
        raw = capture(stack, inventories/name, 65536, pins[role])
        revision, rows, linkage, versions[role] = inventory(raw, role)
        revisions.add(revision)
        if role == 'containerd':
            contract = linkage
        root = tree if layout == 'tree' else tree / PRODUCER.NAMES[role]
        for row in rows:
            member = row['path'][1:]
            require(member not in sources, 'Duplicate engine file.')
            sources[member] = root / member
            records[member] = {k: row[k] for k in ('path', 'bytes', 'sha256', 'mode')}
    require(len(revisions) == 1, 'The four inventories must describe the same build revision.')
    require(len(records) == 27 and records.keys() == ENGINE.EXECUTABLES | ENGINE.SUPPORT and
            sum(row['bytes'] for row in records.values()) <= 1024*ENGINE.MIB, 'Unexpected engine payload.')
    payload = {}
    for name in sorted(sources):
        row = records[name]
        data = capture(stack, sources[name], row['bytes'], row['sha256'], mode=row['mode'], size=row['bytes'])
        if name in ENGINE.EXECUTABLES or name == ENGINE.LIBRARY:
            ENGINE.check_elf(data[:64], len(data))
        payload[name] = (row['mode'], data)
    ENGINE.check_library(records.values())
    baseline = GLIBC_BASELINES[platform['osId'], platform['versionId'].split('.')[0]]
    try:
        ELF.verify_pair(payload['usr/bin/runc'][1], payload[ENGINE.LIBRARY][1], contract,
                        glibc_baseline=baseline)
    except ELF.GlibcMismatch as error:
        raise ENGINE.Refused(str(error)) from error
    for role, version in versions.items():
        verify_sources(role, version, records, payload)
    return payload, ENGINE.ordered(records)

def new_file(folder, name, writer):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_WRONLY,
                 0o600, dir_fd=folder)
    with os.fdopen(fd, 'wb') as stream:
        writer(stream)
        stream.flush()
        os.fsync(fd)
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) == 0o600, 'Unexpected output protection.')
        return ENGINE.identity(info)


def write_tar(stream, payload):
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT, copybufsize=ENGINE.MIB) as archive:
        for name in sorted(payload):
            mode, raw = payload[name]
            info = tarfile.TarInfo(name)
            info.mode, info.size = mode, len(raw)
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ''
            archive.addfile(info, io.BytesIO(raw))


def emit(output, payload, rows, platform, gvisor_pin):
    with directory(output.parent, output=True) as parent:
        os.mkdir(output.name, 0o700, dir_fd=parent)
        os.fsync(parent)
        with directory(output, output=True) as folder:
            info = os.fstat(folder)
            require(stat.S_IMODE(info.st_mode) == 0o700 and os.path.samestat(info,
                    os.stat(output.name, dir_fd=parent, follow_symlinks=False)), 'Unexpected output directory.')
            archive = str(output/'engine.tar')
            manifest = str(output/'manifest.json')
            tar_id = new_file(folder, 'engine.tar', lambda file: write_tar(file, payload))
            plan = ENGINE.plan(archive, platform)
            require(plan['files'] == rows and plan['gvisor']['sha256'] == gvisor_pin and plan['health'] is None,
                    'Assembled files differ from the input inventories.')
            raw = ENGINE.canonical(plan)
            record_id = new_file(folder, 'manifest.json', lambda file: file.write(raw))
            os.fsync(folder)
            receipt = ENGINE.verify(archive, platform, manifest, sha(raw))
            require(receipt['integrityVerified'] and receipt['engineFiles'] == 27 and not receipt['installed'],
                    'Independent readback did not complete.')
            for name, binding in [('engine.tar', tar_id), ('manifest.json', record_id)]:
                require(ENGINE.identity(os.stat(name, dir_fd=folder, follow_symlinks=False)) == binding,
                        'Assembled output was replaced.')
    return receipt


def assemble(*, target, tree, inventories, pins, gvisor, gvisor_pin, output, layout='tree'):
    platform = ENGINE.target(target)
    tree, inventories, gvisor, output = map(absolute, (tree, inventories, gvisor, output))
    require(output != gvisor and inventories not in output.parents and tree not in output.parents,
            'Keep the fresh output separate from the input directories.')
    pin(gvisor_pin)
    with ExitStack() as stack:
        stack.enter_context(directory(tree))
        payload, rows = inputs(stack, tree, inventories, pins, layout, platform)
        runtime = capture(stack, gvisor, 128*ENGINE.MIB, gvisor_pin)
        ENGINE.inspect_runtime(ENGINE.zstd_frame(bytearray(runtime)))
        payload['gvisor.tar.zstd'] = (0o600, runtime)
        result = emit(output, payload, rows, platform, gvisor_pin)
    return dict(result, inventorySha256=pins, gvisorSha256=gvisor_pin, independentReviewRequired=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ('target', 'inputs', 'inventories', 'gvisor', 'output'):
        parser.add_argument('--' + name, required=True, action=ENGINE.Once)
    for name in (*PRODUCER.ROLES, 'gvisor'):
        parser.add_argument('--' + name + '-sha256', required=True, action=ENGINE.Once, metavar='HEX')
    parser.add_argument('--layout', choices=('tree', 'sources'), action=ENGINE.Once, help='Default: tree')
    args = parser.parse_args()
    try:
        require(sys.platform == 'linux' and sys.version_info >= (3, 11) and sys.flags.isolated and sys.dont_write_bytecode,
                'Use trusted Linux Python 3.11 or newer with -I -B.')
        os.umask(0o077)
        result = assemble(target=args.target, tree=args.inputs, inventories=args.inventories,
                          pins={role: getattr(args, role + '_sha256') for role in PRODUCER.ROLES},
                          gvisor=args.gvisor, gvisor_pin=args.gvisor_sha256, output=args.output, layout=args.layout or 'tree')
        sys.stdout.buffer.write(ENGINE.canonical(result))
        return 0
    except (OSError, ValueError, tarfile.TarError, OverflowError, TypeError, KeyError, RecursionError,
            MemoryError, AttributeError) as error:
        reason = str(error) if isinstance(error, ENGINE.Refused) else 'Check file identities, permissions and binary metadata.'
        print('Assembly stopped. ' + reason + ' Preserve any partial output for review.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
