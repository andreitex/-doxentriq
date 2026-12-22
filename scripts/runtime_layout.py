"""Company runtime placement only; never initialize admission or quota state."""
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import tarfile
import time

if '__company_captured_dependencies__' in globals():
    from types import MappingProxyType, ModuleType
    _captured_dependencies = __company_captured_dependencies__
    if type(_captured_dependencies) is not MappingProxyType or set(_captured_dependencies) != {'scripts/quota_runtime.py'}:
        raise ValueError('company-captured-dependencies-unavailable')
    if any(type(_captured_dependencies[key]) is not ModuleType for key in _captured_dependencies):
        raise ValueError('company-captured-dependencies-unavailable')
    Q = _captured_dependencies['scripts/quota_runtime.py']
else:
    _spec = importlib.util.spec_from_file_location('runtime_layout_quota', Path(__file__).resolve().with_name('quota_runtime.py'))
    Q = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(Q)
    C = Q._allocation.C
C = Q._allocation.C

# Reviewed production broker first path components. Root-owned storage is separate.
BROKER_DIRECTORIES = (
    'access-operations', 'access-pending', 'access-policies', 'access-used-approvals',
    'active', 'app-accounts', 'artifacts', 'builds', 'connector-secrets', 'connectors',
    'fences', 'identity-policies', 'jwks-rotations', 'jwks-stops', 'migration-imports',
    'migration-snapshots', 'observations', 'operations', 'receipts', 'recovery-grants',
    'reports', 'repository', 'resources', 'secrets', 'security', 'sources',
    'tls-rotations', 'used-approvals',
)
SCOPE = 'RUNTIME_PLACEMENT_ONLY'


class NativeFiles(C.NativeFiles):
    def directory(self, path, uid, gid, modes):
        path = Path(path)
        before = path.lstat()
        C.require(path.is_absolute() and path.resolve(strict=True) == path)
        C.require(stat.S_ISDIR(before.st_mode) and before.st_uid == uid and before.st_gid == gid and stat.S_IMODE(before.st_mode) in modes)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self.compare_opened(before, self.descriptor(fd))
            C.require(C.identity(path.lstat()) == C.identity(before))
        finally:
            os.close(fd)
        return before

    def names(self, path, maximum):
        before = path.lstat()
        C.require(path.resolve(strict=True) == path and stat.S_ISDIR(before.st_mode))
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened = self.descriptor(fd); self.compare_opened(before, opened)
            result = []
            with os.scandir(fd) as entries:
                for entry in entries:
                    result.append(entry.name); C.require(len(result) <= maximum)
            C.require(C.identity(self.descriptor(fd)) == C.identity(opened))
            C.require(C.identity(path.lstat()) == C.identity(before))
            return result
        finally:
            os.close(fd)

    def permission(self, path, expected, uid, gid, mode):
        C.require(C.identity(path.lstat()) == C.identity(expected))
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self.compare_opened(expected, self.descriptor(fd))
            os.fchown(fd, uid, gid); os.fchmod(fd, mode); os.fsync(fd)
            actual = self.descriptor(fd)
            self.compare_opened(path.lstat(), actual)
            C.require((actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino))
        finally:
            os.close(fd)
        self.sync_directory(path.parent)
        return self.directory(path, uid, gid, {mode})


def builds_proof(path, command=Q.output):
    """Retain the existing dedicated 2GiB nosuid/nodev UID10001 tmpfs boundary."""
    fields = command(['/usr/bin/findmnt', '-n', '-o', 'TARGET,FSTYPE,OPTIONS,SIZE', '--bytes', '--target', str(path)]).strip().split()
    C.require(len(fields) == 4 and fields[0] == str(path) and fields[1] == 'tmpfs')
    options = set(fields[2].split(','))
    C.require({'rw', 'nosuid', 'nodev', 'uid=10001', 'gid=10001'} <= options)
    keys = [value.split('=', 1)[0] for value in fields[2].split(',')]
    C.require(len(keys) == len(set(keys)) and 'ro' not in options)
    C.require(bool({'mode=700', 'mode=0700'} & options))
    C.require(fields[3].isascii() and fields[3].isdecimal() and 0 < int(fields[3]) <= 2147483648)
    return dict(target=str(path), filesystem='tmpfs', maximumBytes=2147483648, uid=10001, gid=10001, mode=0o700, nosuid=True, nodev=True)


def validate_build_mount(value):
    types = {'target': str, 'filesystem': str, 'maximumBytes': int, 'uid': int,
             'gid': int, 'mode': int, 'nosuid': bool, 'nodev': bool}
    C.fields(value, types)
    C.require(all(type(value[name]) is expected for name, expected in types.items()),
              'Build mount evidence has an invalid field type')
    return value


def prepare(data, *, files=None, build_mount=builds_proof):
    """Fresh finite placement or exact read-only rerun; ambiguous state is retained.

    No populated storage, admission/allocator evidence or legacy layout is adopted.
    Interrupted placement is intentionally not repaired by render.
    """
    files = files or NativeFiles(); files.require_root()
    data = Path(data); root_hash = files.root(data)
    config, runtime = data / 'config', data / 'runtime'
    files.protected(config, directory=True, private=True)
    C.require(config.stat().st_dev == data.stat().st_dev)
    C.require(os.path.lexists(runtime)) # Foundation creates the protected parent.
    original_runtime = files.directory(runtime, 0, 0, {0o700, 0o755})
    C.require(runtime.stat().st_dev == data.stat().st_dev)
    allowed = set(BROKER_DIRECTORIES) | {'storage'}
    names = set(files.names(runtime, len(allowed)))
    C.require(names <= allowed, 'Unexpected runtime child requires company review')
    for name in ('projects.json', 'allocation', 'checkpoint-admission'):
        C.require(not os.path.lexists(data / 'quota' / name), 'Existing or partial quota/admission state requires separately reviewed startup wiring')
    storage = runtime / 'storage'
    if os.path.lexists(storage):
        files.directory(storage, 0, 0, {0o700})
        C.require(storage.stat().st_dev == data.stat().st_dev and files.names(storage, 0) == [])
    mount = validate_build_mount(build_mount(runtime / 'builds'))
    C.require(mount == dict(target=str(runtime / 'builds'), filesystem='tmpfs', maximumBytes=2147483648, uid=10001, gid=10001, mode=0o700, nosuid=True, nodev=True))
    files.directory(runtime / 'builds', 10001, 10001, {0o700})
    base = config / 'runtime-layout'
    if os.path.lexists(base):
        files.protected(base, directory=True, private=True)
        C.require(set(files.names(base, 3)) == {'intent.json', 'layout.json', 'confirmed.json'}, 'Partial layout is retained without automatic repair')
        initial = C.fields(files.read(base / 'intent.json'), {'schemaVersion', 'scope', 'dataRootSha256', 'directories', 'controls'})
        C.require(type(initial['schemaVersion']) is int, 'Layout schema version must be an exact integer')
        controls = _controls(files, data, base, root_hash)
        C.require(initial == dict(schemaVersion=1, scope=SCOPE, dataRootSha256=root_hash, directories=list(BROKER_DIRECTORIES), controls=controls))
        bound = C.fields(files.read(base / 'layout.json'), {'intentSha256', 'directories', 'buildMount'})
        validate_build_mount(bound['buildMount'])
        C.require(bound['intentSha256'] == C.digest(initial) and bound['buildMount'] == mount)
        confirmed = C.fields(files.read(base / 'confirmed.json'), {'layoutSha256'})
        C.require(confirmed['layoutSha256'] == C.digest(bound))
        C.require(names == allowed)
        _verify(files, data, bound['directories'], initial)
        return {'scope': SCOPE, 'status': 'verified', 'changed': False, 'backupReady': False}
    # Only fresh, empty known directories may receive an initial owner/mode.
    old = {}
    for name in names - {'storage'}:
        path = runtime / name
        info = path.lstat()
        uid = 10001 if name == 'builds' else info.st_uid
        C.require(uid in (0, 10001))
        old[name] = files.directory(path, uid, uid, {0o700})
        C.require(name == 'builds' or old[name].st_dev == data.stat().st_dev)
        C.require(files.names(path, 0) == [], 'Populated broker storage cannot be adopted by fresh placement')
    files.mkdir(base)
    initial = dict(schemaVersion=1, scope=SCOPE, dataRootSha256=root_hash, directories=list(BROKER_DIRECTORIES),
                   controls=_controls(files, data, base, root_hash))
    files.write(base / 'intent.json', initial) # Durable intent precedes owner/mode changes.
    before = files.directory(runtime, 0, 0, {0o700, 0o755})
    C.require(C.directory_binding(before) == C.directory_binding(original_runtime))
    if stat.S_IMODE(before.st_mode) != 0o755: files.permission(runtime, before, 0, 0, 0o755)
    if not os.path.lexists(storage): files.mkdir(storage)
    for name in BROKER_DIRECTORIES:
        path = runtime / name
        if name == 'builds': continue
        if not os.path.lexists(path): files.mkdir(path)
        before = files.directory(path, path.lstat().st_uid, path.lstat().st_gid, {0o700})
        C.require(before.st_uid == before.st_gid and before.st_uid in (0, 10001))
        if name in old: C.require(C.directory_binding(before) == C.directory_binding(old[name]))
        if before.st_uid != 10001: files.permission(path, before, 10001, 10001, 0o700)
    bound = dict(intentSha256=C.digest(initial), directories=_bindings(files, data), buildMount=mount)
    _verify(files, data, bound['directories'], initial)
    files.write(base / 'layout.json', bound)
    files.write(base / 'confirmed.json', {'layoutSha256': C.digest(bound)})
    C.require(files.read(base / 'layout.json') == bound and files.read(base / 'confirmed.json') == {'layoutSha256': C.digest(bound)})
    _verify(files, data, bound['directories'], initial)
    return {'scope': SCOPE, 'status': 'verified', 'changed': True, 'backupReady': False}


def _bindings(files, data):
    runtime = data / 'runtime'
    result = {'runtime': C.directory_binding(files.directory(runtime, 0, 0, {0o755})),
              'storage': C.directory_binding(files.directory(runtime / 'storage', 0, 0, {0o700}))}
    result.update({name: C.directory_binding(files.directory(runtime / name, 10001, 10001, {0o700})) for name in BROKER_DIRECTORIES})
    return result


def _controls(files, data, base, root_hash):
    C.require(files.root(data) == root_hash, 'Encrypted data root identity changed')
    controls = {name: C.directory_binding(files.protected(path, directory=True, private=True))
                for name, path in (('config', data / 'config'), ('base', base))}
    C.require(all(info['st_dev'] == str(data.stat().st_dev) for info in controls.values()))
    return controls


def _verify(files, data, bound, initial):
    C.require(_controls(files, data, data / 'config/runtime-layout', initial['dataRootSha256']) == initial['controls'])
    C.require(type(bound) is dict and set(bound) == {'runtime', 'storage'} | set(BROKER_DIRECTORIES))
    C.require(_bindings(files, data) == bound, 'Runtime directory identity or permissions changed')
    C.require(set(files.names(data / 'runtime', len(BROKER_DIRECTORIES) + 1)) == set(BROKER_DIRECTORIES) | {'storage'})
    C.require(all(info['st_dev'] == bound['runtime']['st_dev'] for name, info in bound.items() if name != 'builds'))


def _readonly_directory_guard(files, paths):
    """Hold finite read-only directory FDs; permit contents, never identity drift."""
    from contextlib import contextmanager
    import sys

    @contextmanager
    def held():
        handles = []
        errors = []
        try:
            C.require(type(paths) is dict and 0 < len(paths) <= 64)
            for path, (uid, gid, modes) in paths.items():
                before = files.directory(path, uid, gid, modes)
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
                handles.append((path, fd, before, uid, gid, modes))
                files.compare_opened(before, files.descriptor(fd))
            yield {path: C.directory_binding(before) for path, _, before, _, _, _ in handles}
            for path, fd, before, uid, gid, modes in handles:
                current = files.directory(path, uid, gid, modes)
                opened = files.descriptor(fd)
                files.compare_opened(current, opened)
                C.require(C.directory_binding(opened) == C.directory_binding(before),
                          'Directory identity or permissions changed during verification')
        finally:
            for _, fd, _, _, _, _ in reversed(handles):
                try: os.close(fd)
                except BaseException as failure: errors.append(failure)
            if errors and sys.exc_info()[1] is None: raise errors[0]
    return held()


def verify(data, *, files=None, build_mount=builds_proof):
    """Read-only placement verification, including already initialized storage.

    Build tmpfs may have a new device/inode after reboot. Its historical owner,
    mode and closed mount semantics stay exact; current identity stays held for
    this invocation. Permanent directory identities are never relaxed.
    """
    files = files or NativeFiles(); files.require_root()
    data = Path(data); root_hash = files.root(data)
    config, runtime = data / 'config', data / 'runtime'
    base = config / 'runtime-layout'
    paths = {}
    for path in (*reversed(data.parents), data):
        info = files.protected(path, directory=True)
        paths[path] = (info.st_uid, info.st_gid, {stat.S_IMODE(info.st_mode)})
    paths.update({config: (0, 0, {0o700}), base: (0, 0, {0o700}),
                  runtime: (0, 0, {0o755}), runtime / 'storage': (0, 0, {0o700})})
    paths.update({runtime / name: (10001, 10001, {0o700}) for name in BROKER_DIRECTORIES})
    with _readonly_directory_guard(files, paths) as held:
        C.require(set(files.names(base, 3)) == {'intent.json', 'layout.json', 'confirmed.json'},
                  'Partial layout is retained without automatic repair')
        initial = C.fields(files.read(base / 'intent.json'), {'schemaVersion', 'scope', 'dataRootSha256', 'directories', 'controls'})
        C.require(type(initial['schemaVersion']) is int and initial['schemaVersion'] == 1,
                  'Layout schema version must be an exact integer')
        controls = _controls(files, data, base, root_hash)
        C.require(initial == dict(schemaVersion=1, scope=SCOPE, dataRootSha256=root_hash,
                                  directories=list(BROKER_DIRECTORIES), controls=controls))
        bound = C.fields(files.read(base / 'layout.json'), {'intentSha256', 'directories', 'buildMount'})
        confirmed = C.fields(files.read(base / 'confirmed.json'), {'layoutSha256'})
        C.require(type(bound['intentSha256']) is str and bound['intentSha256'] == C.digest(initial))
        C.require(type(confirmed['layoutSha256']) is str and confirmed['layoutSha256'] == C.digest(bound))
        saved_mount = validate_build_mount(bound['buildMount'])
        mount = validate_build_mount(build_mount(runtime / 'builds'))
        expected_mount = dict(target=str(runtime / 'builds'), filesystem='tmpfs', maximumBytes=2147483648,
                              uid=10001, gid=10001, mode=0o700, nosuid=True, nodev=True)
        C.require(saved_mount == expected_mount and mount == expected_mount)
        saved = C.fields(bound['directories'], {'runtime', 'storage'} | set(BROKER_DIRECTORIES))
        expected_fields = {'st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid'}
        for name, binding in saved.items():
            C.fields(binding, expected_fields)
            C.require(all(type(value) is str and value.isascii() and value.isdecimal()
                          and str(int(value)) == value for value in binding.values()),
                      'Directory binding fields must be canonical decimal strings')
            path = runtime if name == 'runtime' else runtime / name
            if name == 'builds':
                C.require(binding['st_mode'] == str(stat.S_IFDIR | 0o700)
                          and binding['st_uid'] == binding['st_gid'] == '10001')
            else:
                C.require(binding == held[path], 'Permanent runtime directory binding changed')
                C.require(binding['st_dev'] == held[runtime]['st_dev'])
        C.require(set(files.names(runtime, len(BROKER_DIRECTORIES) + 1)) == set(BROKER_DIRECTORIES) | {'storage'})
        C.require(held[config]['st_dev'] == held[base]['st_dev'] == held[data]['st_dev'] == held[runtime]['st_dev'])
        # Compare current observations twice while all directory FDs remain held.
        C.require(validate_build_mount(build_mount(runtime / 'builds')) == mount,
                  'Build mount semantics changed during verification')
        C.require(_controls(files, data, base, root_hash) == controls)
        C.require(C.digest(files.read(base / 'intent.json')) == C.digest(initial)
                  and C.digest(files.read(base / 'layout.json')) == C.digest(bound)
                  and C.digest(files.read(base / 'confirmed.json')) == C.digest(confirmed),
                  'Layout records changed during verification')
        C.require(set(files.names(base, 3)) == {'intent.json', 'layout.json', 'confirmed.json'})
        C.require(set(files.names(runtime, len(BROKER_DIRECTORIES) + 1)) == set(BROKER_DIRECTORIES) | {'storage'})
    return {'scope': SCOPE, 'status': 'verified', 'changed': False, 'backupReady': False}


# gVisor archive admission and fresh placement. The company worker performs
# its own independent installed-file measurement after the preparation phase.
RUNTIME_ARCHIVE_PRIMARY = ('runsc', 'containerd-shim-runsc-v1')
RUNTIME_ARCHIVE_SIDECARS = ('gvisor-bin/checkpointgofer', 'gvisor-bin/gvisor-sentry-prewarmer',
    'gvisor-bin/gvisor_sentry', 'gvisor-bin/runsc-fd-parking', 'gvisor-bin/runsc-metric-server')
RUNTIME_ARCHIVE_CURRENT = RUNTIME_ARCHIVE_SIDECARS + ('gvisor-bin/gvisor-proc-umounter',)
RUNTIME_ARCHIVE_NETGOFER = RUNTIME_ARCHIVE_CURRENT + ('gvisor-bin/runsc-netgofer',)
RUNTIME_ARCHIVE_LAYOUTS = tuple(frozenset(RUNTIME_ARCHIVE_PRIMARY + sidecars)
                              for sidecars in ((), RUNTIME_ARCHIVE_SIDECARS,
                                               RUNTIME_ARCHIVE_CURRENT, RUNTIME_ARCHIVE_NETGOFER))
RUNTIME_ARCHIVE_COMPRESSED_LIMIT = 128 * 1024**2
RUNTIME_ARCHIVE_FILE_LIMIT = 256 * 1024**2
RUNTIME_ARCHIVE_PAYLOAD_LIMIT = 512 * 1024**2
RUNTIME_ARCHIVE_STREAM_LIMIT = RUNTIME_ARCHIVE_PAYLOAD_LIMIT + 128 * 1024
RUNTIME_ARCHIVE_SECONDS = 60


def _runtime_archive_stream(read, payloads=None):
    """Check every raw tar header before extraction, including metadata headers.

    TarFile's iterator hides PAX and GNU extension records. Read raw blocks so an
    extension cannot rewrite a path, mode or size before the exact member check.
    The caller supplies bounded, deadline-aware reads from the decompressor.
    """
    seen, files = set(), set()
    total = consumed = 0

    def chunk(size):
        nonlocal consumed
        raw = read(min(size, 65536, RUNTIME_ARCHIVE_STREAM_LIMIT - consumed + 1))
        if not isinstance(raw, bytes) or len(raw) > size:
            raise ValueError('Invalid runtime archive stream')
        consumed += len(raw)
        if consumed > RUNTIME_ARCHIVE_STREAM_LIMIT:
            raise ValueError('Runtime archive expansion exceeds limit')
        return raw

    def exact(size):
        raw = bytearray()
        while len(raw) < size:
            part = chunk(size - len(raw))
            if not part:
                raise ValueError('Truncated runtime archive')
            raw.extend(part)
        return bytes(raw)

    while True:
        header = exact(512)
        if header == bytes(512):
            if exact(512) != bytes(512):
                raise ValueError('Invalid runtime archive terminator')
            while True:
                padding = chunk(65536)
                if not padding:
                    break
                if any(padding):
                    raise ValueError('Unexpected data after runtime archive')
            if consumed % 512:
                raise ValueError('Invalid runtime archive padding')
            break
        try:
            member = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
        except (tarfile.HeaderError, UnicodeError) as error:
            raise ValueError('Invalid runtime archive header') from error
        name = member.name.removeprefix('./')
        if (name in seen or len(seen) >= 10 or member.linkname or member.mode != 0o755
                or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE)):
            raise ValueError('Unexpected runtime archive member')
        seen.add(name)
        if member.type == tarfile.DIRTYPE:
            if name != 'gvisor-bin' or member.size != 0:
                raise ValueError('Unexpected runtime archive directory')
            continue
        if (name not in RUNTIME_ARCHIVE_LAYOUTS[-1]
                or not 0 < member.size <= RUNTIME_ARCHIVE_FILE_LIMIT
                or total + member.size > RUNTIME_ARCHIVE_PAYLOAD_LIMIT):
            raise ValueError('Unexpected runtime archive file or size')
        files.add(name)
        total += member.size
        remaining = member.size
        content = bytearray() if payloads is not None else None
        while remaining:
            block = exact(min(remaining, 65536))
            remaining -= len(block)
            if content is not None:
                content.extend(block)
        if content is not None:
            payloads[name] = bytes(content)
        if any(exact((-member.size) % 512)):
            raise ValueError('Invalid runtime archive file padding')
    expected_members = files | ({'gvisor-bin'} if files != set(RUNTIME_ARCHIVE_PRIMARY) else set())
    if frozenset(files) not in RUNTIME_ARCHIVE_LAYOUTS or seen != expected_members:
        raise ValueError('Incomplete or unsupported runtime archive layout')
    return sorted(files)


def _capture_runtime(archive, size, expected_sha512):
    """Keep the exact authorized bytes through decoding, independent of the pathname."""
    import fcntl
    if not re.fullmatch('[a-fA-F0-9]{128}', expected_sha512):
        raise ValueError('Invalid runtime archive checksum')
    captured = os.memfd_create('runtime-input', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    try:
        digest = hashlib.sha512()
        remaining = size
        while remaining:
            chunk = os.read(archive, min(65536, remaining))
            if not chunk or os.write(captured, chunk) != len(chunk):
                raise ValueError('Incomplete runtime archive capture')
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(archive, 1) or digest.hexdigest() != expected_sha512.lower():
            raise ValueError('Runtime archive checksum mismatch')
        seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
        fcntl.fcntl(captured, fcntl.F_ADD_SEALS, seals)
        if fcntl.fcntl(captured, fcntl.F_GET_SEALS) & seals != seals:
            raise ValueError('Runtime archive capture is not sealed')
        os.lseek(captured, 0, os.SEEK_SET)
        return captured
    except BaseException:
        os.close(captured)
        raise


def validate_runtime_archive(path, *, expected_sha512=None):
    """Inspect layout, or retain authenticated payloads in memory for fresh placement."""
    deadline = time.monotonic() + RUNTIME_ARCHIVE_SECONDS
    process = None
    selector = None
    captured = None
    payloads = None
    archive = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        selector = selectors.DefaultSelector()
        before = os.fstat(archive)
        identity = lambda info: tuple(getattr(info, field) for field in
            ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or not 0 < before.st_size <= RUNTIME_ARCHIVE_COMPRESSED_LIMIT):
            raise ValueError('Invalid runtime archive input')
        if expected_sha512 is not None:
            captured = _capture_runtime(archive, before.st_size, expected_sha512)
            payloads = {}
        process = subprocess.Popen(['/usr/bin/zstd', '-dc'], stdin=archive if captured is None else captured, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'LANG': 'C'},
            cwd='/', close_fds=True)
        selector.register(process.stdout, selectors.EVENT_READ)

        def remaining():
            value = deadline - time.monotonic()
            if value <= 0:
                raise TimeoutError('Runtime archive validation timed out')
            return value

        def read(size):
            if not selector.select(remaining()):
                raise TimeoutError('Runtime archive decompressor stalled')
            return os.read(process.stdout.fileno(), size)

        result = _runtime_archive_stream(read, payloads)
        if process.wait(timeout=remaining()) != 0:
            raise ValueError('Invalid zstd runtime archive')
        if identity(before) != identity(os.fstat(archive)) or identity(before) != identity(os.lstat(path)):
            raise ValueError('Runtime archive changed during verification')
        return result if payloads is None else payloads
    finally:
        try:
            if process is not None:
                try:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)
                finally:
                    if process.stdout is not None:
                        process.stdout.close()
        finally:
            try:
                if selector is not None:
                    selector.close()
            finally:
                try:
                    if captured is not None:
                        os.close(captured)
                finally:
                    os.close(archive)


def _runtime_directory(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError('Unexpected runtime installation directory')
    for parent in (path, *path.parents):
        s = parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_gid or s.st_mode & 0o022:
            raise ValueError('Unprotected runtime installation directory')


def _runtime_labels(paths):
    if Path('/sys/fs/selinux/enforce').exists():
        # The installed policy may give the shim a different context from runsc.
        for program, args in (('/usr/sbin/restorecon', []), ('/usr/sbin/matchpathcon', ['-V'])):
            subprocess.run([program, *args, *map(str, paths)], check=True, timeout=30,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


def _place_runtime_files(directory, payloads):
    """A fresh install never replaces files. Leave interruptions for IT review."""
    _runtime_directory(directory)
    if frozenset(payloads) not in RUNTIME_ARCHIVE_LAYOUTS:
        raise ValueError('Incomplete runtime input')
    sidecars = directory / 'gvisor-bin'
    if any(os.path.lexists(directory / name) for name in (*RUNTIME_ARCHIVE_PRIMARY, 'gvisor-bin')):
        raise ValueError('Runtime files already exist. Preserve them for IT review.')
    names = sorted(payloads)
    paths = []
    modern = len(names) > len(RUNTIME_ARCHIVE_PRIMARY)
    if modern:
        sidecars.mkdir(mode=0o755)
        sidecars.chmod(0o755)
        paths.append(sidecars)
    identities = {}
    for name in names:
        path = directory / name
        with path.open('xb') as f:
            if f.write(payloads[name]) != len(payloads[name]):
                raise ValueError('Incomplete runtime file')
            f.flush()
            os.fchmod(f.fileno(), 0o755)
            os.fsync(f.fileno())
            identities[name] = os.fstat(f.fileno())
        paths.append(path)
    _runtime_labels(paths)
    _runtime_directory(directory)
    if modern:
        _runtime_directory(sidecars)
        if (stat.S_IMODE(sidecars.stat().st_mode) != 0o755 or
                {p.name for p in sidecars.iterdir()} != {Path(n).name for n in names if '/' in n}):
            raise ValueError('Unexpected runtime companion directory')
    elif os.path.lexists(sidecars):
        raise ValueError('Unexpected runtime companions')

    def identity(info):
        # Reading the new executable can change atime.
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    for name in names:
        path = directory / name
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as f:
            before = os.fstat(fd)
            if (not os.path.samestat(identities[name], before) or not stat.S_ISREG(before.st_mode)
                    or before.st_uid != os.geteuid() or before.st_gid != os.getegid() or before.st_nlink != 1
                    or stat.S_IMODE(before.st_mode) != 0o755 or before.st_size != len(payloads[name])
                    or f.read(before.st_size + 1) != payloads[name]
                    or identity(before) != identity(os.fstat(fd)) or identity(before) != identity(path.lstat())):
                raise ValueError('Runtime file changed before registration')
    for folder in ((sidecars, directory) if modern else (directory,)):
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return names


def install_runtime_archive(path, checksum):
    if os.geteuid() != 0 or os.getegid() != 0:
        raise ValueError('Runtime installation requires root')
    files = validate_runtime_archive(path, expected_sha512=checksum)
    return _place_runtime_files(Path('/usr/local/bin'), files)
