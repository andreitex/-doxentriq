#!/usr/bin/env python3
"""Fresh owner-controlled LUKS2 storage only. Never resumes an interrupted write."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
from types import MappingProxyType, ModuleType

HOST = Path('/etc/autosoft')
MAPPER = Path('/dev/mapper/autosoft-data')
GIB = 1024**3
PLAN = 'owner-storage-plan.json'
DONE = 'owner-storage-complete.json'
RECEIPT = 'installation.storage-receipt.json'
ROOT = Path(__file__).absolute().parent
SOURCES = ('owner_storage.py', 'owner-prerequisites.sh', 'bootstrap.py', 'installation_identity.py',
           'checkpoint_admission.py', 'identity.py', 'registry_manifest.py', 'runtime_layout.py',
           'quota_runtime.py', 'quota_allocation.py')
ENV = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', LANG='C', HOME='/', TZ='UTC')


class Refused(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def source_bytes():
    def identity(info):
        # Access time can legitimately advance while reading a source.
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    for directory in (ROOT, *ROOT.parents):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
                'Use trusted root-owned tools in protected directories.')
    result = {}
    for name in SOURCES:
        path = ROOT / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
                and not info.st_mode & 0o022 and 0 < info.st_size <= 1024**2, 'Storage tool protection differs.')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            require(identity(os.fstat(fd)) == identity(info), 'Storage tool changed before reading.')
            raw = stream.read(1024**2 + 1)
            require(len(raw) == info.st_size and identity(os.fstat(fd)) == identity(path.lstat()) == identity(info),
                    'Storage tool changed during capture.')
            result[name] = raw
    return result


def source_pins():
    return {name: sha(raw) for name, raw in source_bytes().items()}


def helper():
    # -B only disables bytecode writes. Compile this complete local dependency
    # graph from the same protected bytes we bind to the operator's proposal.
    captured = source_bytes()
    graph = {
        'checkpoint_admission.py': (),
        'quota_allocation.py': ('checkpoint_admission.py',),
        'quota_runtime.py': ('quota_allocation.py',),
        'runtime_layout.py': ('quota_runtime.py',),
        'installation_identity.py': ('checkpoint_admission.py',),
        'registry_manifest.py': (),
        'identity.py': (),
        'bootstrap.py': ('registry_manifest.py', 'runtime_layout.py', 'installation_identity.py', 'identity.py'),
    }
    modules = {}
    for name, dependencies in graph.items():
        module = ModuleType('owner_storage_' + name[:-3])
        module.__file__ = str(ROOT / name)
        if dependencies:
            module.__company_captured_dependencies__ = MappingProxyType(
                {'scripts/' + dep: modules[dep] for dep in dependencies})
        exec(compile(captured[name], module.__file__, 'exec', dont_inherit=True), module.__dict__)
        modules[name] = module
    bootstrap = modules['bootstrap.py']
    bootstrap.owner_source_pins = MappingProxyType({name: sha(raw) for name, raw in captured.items()})
    return bootstrap


def geometry(data, storage, capacity):
    name = r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}'
    require(re.fullmatch('/srv/' + name, data), 'Choose a new mount directly below /srv.')
    require(len(storage) <= 512 and re.fullmatch(r'/(?:var/lib|srv|mnt|data)(?:/' + name + r'){1,10}\.luks2?', storage)
            and not storage.startswith(data + '/') and storage != data,
            'Choose a new external .luks or .luks2 file under /var/lib, /srv, /data or /mnt.')
    require(type(capacity) is int and 32 <= capacity <= 4096, 'Request 32 through 4096 GiB.')
    return dict(data_dir=data, install_root=data + '/owner/source', storage_file=storage, capacity_gib=capacity)


def command(*args, fds=(), timeout=60):
    return subprocess.check_output(args, pass_fds=fds, stdin=subprocess.DEVNULL, env=ENV, text=True,
                                   timeout=timeout, stderr=subprocess.DEVNULL).strip()


def parents(path, files):
    observed = {}
    for directory in reversed(path.parents):
        info = files.protected(directory, directory=True)
        require(info.st_gid == 0, 'Use root-owned protected directories.')
        observed[str(directory)] = [info.st_dev, info.st_ino, info.st_mode]
    return observed


def tables(b, request, files):
    data, storage = request['data_dir'], request['storage_file']
    b._boot_tables(data, storage, HOST.parent, files)
    lines = {
        'crypttab': 'autosoft-data ' + storage + ' /etc/autosoft/storage.key luks,nofail,headless=yes,tries=1',
        'fstab': '/dev/mapper/autosoft-data ' + data +
                 ' xfs defaults,prjquota,nosuid,nodev,nofail,x-systemd.device-timeout=60s 0 0',
    }
    result = {}
    for name, line in lines.items():
        before, raw = b._read_boot_table(HOST.parent / name, files)
        require(line.encode() not in raw.splitlines(), 'A storage boot record already exists.')
        append = ('' if not raw or raw.endswith(b'\n') else '\n') + line + '\n'
        result[name] = dict(beforeSha256=sha(raw), beforeIdentity=list(b._identity.C.identity(before)) if before else None,
                            append=append, afterSha256=sha(raw + append.encode()))
    return result


def preflight(b, request, files):
    try:
        command('/bin/bash', '-p', str(ROOT / 'owner-prerequisites.sh'), '--status', timeout=180)
    except subprocess.SubprocessError:
        raise Refused('Run owner-prerequisites.sh --status and resolve missing packages or existing host state.') from None
    data, storage = Path(request['data_dir']), Path(request['storage_file'])
    for item in (data, storage, HOST, MAPPER, Path('/etc/autosoft-install-admission'), Path('/opt/autosoft-company')):
        require(not os.path.lexists(item), 'Storage, a mount, or installer evidence already exists. Preserve it for review.')
    bindings = {**parents(HOST, files), **parents(data, files), **parents(storage, files)}
    mount = command('findmnt', '-n', '-o', 'TARGET,FSTYPE', '--target', str(storage.parent)).split()
    require(len(mount) == 2 and mount[0] == '/' and mount[1] in ('ext4', 'xfs'),
            'Choose an existing directory on the ext4 or XFS root filesystem for early boot unlocking.')
    filesystem = mount[1]
    require(shutil.disk_usage(storage.parent).free >= (request['capacity_gib'] + 4)*GIB,
            'Leave at least 4 GiB free in addition to the requested preallocation.')
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    require(re.fullmatch('[a-f0-9-]{36}', boot), 'The current boot identity is unavailable.')
    return dict(bootSha256=sha(boot.encode()), directories=bindings, filesystem=filesystem,
                bootTables=tables(b, request, files))


def plan(b, request, issued, files):
    require(type(issued) is int and 0 <= time.time() - issued <= 3600, 'Plan expired. Review a new plan.')
    pins = source_pins()
    require(pins == b.owner_source_pins, 'Storage tools changed during planning.')
    document = dict(schemaVersion=1, scope='OWNER_FRESH_STORAGE_ONLY', issuedAt=issued, expiresAt=issued+3600,
                    proposal=request, scripts=pins, host=preflight(b, request, files),
                    effects=dict(newBackingBytes=request['capacity_gib']*GIB, format='LUKS2 and XFS on the new file only',
                                 mapping=str(MAPPER), key='/etc/autosoft/storage.key (64 random bytes, mode 0600)',
                                 createHostDirectory=str(HOST),
                                 records=['installation.intent.json', PLAN, 'installation.pending.json',
                                          'installation.json', RECEIPT, DONE],
                                 retire='Only the new pending record after verified receipt retention',
                                 mount=request['data_dir'], marker=request['data_dir'] + '/.autosoft-encrypted',
                                 mountOptions='prjquota,nosuid,nodev', startsServices=False, reboot=False))
    return dict(document, approvalSha256=b._identity.C.digest(document))


def fresh_file(path, files):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_RDWR, 0o600)
    try:
        files.compare_opened(files.protected(path, private=True), os.fstat(fd))
        files.sync_directory(path.parent)
        return fd
    except BaseException:
        os.close(fd)
        raise


def volume(storage, size, files):
    info = files.protected(storage, private=True)
    require(info.st_size == size and info.st_blocks * 512 >= size, 'Backing file lacks complete preallocation.')
    return info


def new_file_identities(storage, size, files, identity):
    return (identity(volume(storage, size, files)),
            identity(files.protected(HOST / 'storage.key', private=True)))


def new_luks(storage, size, files):
    key = HOST / 'storage.key'
    backing_fd = fresh_file(storage, files)
    try:
        os.posix_fallocate(backing_fd, 0, size)
        os.fsync(backing_fd)
        files.compare_opened(volume(storage, size, files), os.fstat(backing_fd))
        key_fd = fresh_file(key, files)
        try:
            require(os.write(key_fd, os.urandom(64)) == 64, 'Incomplete key write.')
            os.fsync(key_fd)
            os.lseek(key_fd, 0, os.SEEK_SET)
            files.compare_opened(files.protected(key, private=True), os.fstat(key_fd))
            files.compare_opened(volume(storage, size, files), os.fstat(backing_fd))
            # The only format target is the held, exclusively created file.
            command('cryptsetup', 'luksFormat', '--batch-mode', '--type', 'luks2',
                    '--key-file', '/proc/self/fd/' + str(key_fd), '/proc/self/fd/' + str(backing_fd),
                    fds=(key_fd, backing_fd), timeout=600)
            os.fsync(backing_fd)
            files.compare_opened(files.protected(key, private=True), os.fstat(key_fd))
            files.compare_opened(volume(storage, size, files), os.fstat(backing_fd))
            return os.fstat(backing_fd), os.fstat(key_fd)
        finally:
            os.close(key_fd)
    finally:
        os.close(backing_fd)


def record(b, name, files):
    value = files.read(HOST / name)
    b.storage_record_bytes(HOST / name, value, files=files)
    return value


def measure(b, approved, files):
    request = approved['proposal']
    data, storage = Path(request['data_dir']), Path(request['storage_file'])
    identity = b._identity
    intent = identity.read_intent(HOST, files=files)
    installation = identity.verify_proposal(intent, **request)
    final = identity.verify_host_record(HOST, files=files)
    receipt = record(b, RECEIPT, files)
    require(receipt == dict(final, creation_stage='new-luks-created', luks_uuid=identity.installation_id(receipt['luks_uuid']))
            and b.verify_storage_final(receipt, host_directory=HOST, files=files)
            and not os.path.lexists(HOST / 'installation.pending.json'), 'Storage checkpoints are incomplete.')
    info = volume(storage, request['capacity_gib'] * GIB, files)
    key = files.protected(HOST / 'storage.key', private=True)
    require(key.st_size == 64, 'The saved unlock key has the wrong length.')
    require(command('cryptsetup', 'luksUUID', str(storage)) == receipt['luks_uuid'], 'LUKS UUID differs.')
    for table in ('crypttab', 'fstab'):
        _, raw = b._read_boot_table(HOST.parent / table, files)
        require(sha(raw) == approved['host']['bootTables'][table]['afterSha256'], 'A boot table differs from the plan.')
    result = dict(installationId=installation, luksUuid=receipt['luks_uuid'], approvalSha256=approved['approvalSha256'],
                  backing=identity.C.lock_binding(info), keyIdentity=list(identity.C.identity(key)))
    if not os.path.lexists(MAPPER):
        require(not os.path.ismount(data) and not files.inventory(data, 0), 'Unexpected mount or files while locked.')
        return result, 'locked'
    status = command('cryptsetup', 'status', 'autosoft-data')
    fields = {k.strip(): v.strip() for k, sep, v in (line.partition(':') for line in status.splitlines()) if sep}
    device = fields.get('device', '')
    require(fields.get('type') == 'LUKS2' and re.fullmatch(r'/dev/loop[0-9]+', device)
            and command('losetup', '--noheadings', '--output', 'BACK-FILE', '--', device) == str(storage),
            'The mapping is not the expected LUKS2 backing file.')
    mount = command('findmnt', '-n', '-o', 'TARGET,SOURCE,FSTYPE,OPTIONS', '--target', str(data)).split()
    require(len(mount) == 4 and mount[:3] == [str(data), str(MAPPER), 'xfs']
            and {'rw', 'nodev', 'nosuid'} <= set(mount[3].split(','))
            and {'prjquota', 'pquota'} & set(mount[3].split(',')), 'The XFS mount or its options differ.')
    files.protected(data, directory=True, private=True)
    files.protected(data / '.autosoft-encrypted', private=True)
    return result, 'ready'


def status(b, files):
    if not os.path.lexists(HOST):
        require(not os.path.lexists(MAPPER), 'Unexpected encrypted mapping without storage records.')
        return dict(state='unprepared')
    files.protected(HOST, directory=True, private=True)
    approved = record(b, PLAN, files)
    original = dict(approved)
    approval = original.pop('approvalSha256')
    require(approved['scope'] == 'OWNER_FRESH_STORAGE_ONLY' and b._identity.C.digest(original) == approval,
            'Retained storage approval differs.')
    proposal = approved['proposal']
    require(geometry(proposal['data_dir'], proposal['storage_file'], proposal['capacity_gib']) == proposal,
            'The retained storage geometry is invalid.')
    done = record(b, DONE, files)
    observed, state = measure(b, approved, files)
    require(done == observed, 'The volume or its retained evidence differs.')
    return dict(state=state, proposal=proposal, issuedAt=approved['issuedAt'], approvalSha256=approval,
                installationId=observed['installationId'], servicesStarted=False)


def inspect_status(b, files):
    # Marker names are hints only. Do not return an approval or a continuation
    # command from partial evidence. In particular never read the unlock key.
    try:
        return status(b, files)
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError, StopIteration):
        names = ('installation.intent.json', PLAN, 'storage.key', 'installation.pending.json',
                 'installation.json', RECEIPT, DONE)
        try:
            retained = set(files.inventory(HOST, 128))
            markers = [name for name in names if name in retained]
        except (OSError, ValueError):
            markers = None
        return dict(state='inspection-required', retainedMarkers=markers,
                    nextStep='Preserve the volume, key and records. IT must reconcile the previous operation.')


def prepare(b, request, issued, approval, files):
    if os.path.lexists(HOST):
        prior = status(b, files)
        require(prior.get('proposal') == request and prior.get('approvalSha256') == approval
                and prior.get('issuedAt') == issued, 'Existing storage belongs to another request.')
        return dict(prior, changed=False)
    approved = plan(b, request, issued, files)
    require(approval == approved['approvalSha256'], 'The host or request changed. Review a new plan.')
    data, storage = Path(request['data_dir']), Path(request['storage_file'])
    args = (data, Path(request['install_root']), storage, request['capacity_gib'])
    require(approved['issuedAt'] <= time.time() <= approved['expiresAt'],
            'The plan expired or the clock changed during preflight. Review a new plan.')
    files.mkdir(HOST)
    b.create_storage_identity(*args, host_directory=HOST, files=files)
    files.write(HOST / PLAN, approved)
    size = request['capacity_gib'] * GIB
    identity = b._identity.C.identity
    created = tuple(identity(row) for row in new_luks(storage, size, files))
    require(not os.path.lexists(MAPPER) and not os.path.lexists(data)
            and created == new_file_identities(storage, size, files, identity)
            and approved['host']['bootTables'] == tables(b, request, files),
            'The new files, mount, mapping or boot tables changed. Stop for inspection.')
    b.record_storage_pending(*args, host_directory=HOST, files=files)
    require(not os.path.lexists(MAPPER) and not os.path.lexists(data)
            and created == new_file_identities(storage, size, files, identity)
            and record(b, PLAN, files) == approved,
            'The recorded new volume changed before initialization.')
    b.initialize_storage(HOST, HOST, host_directory=HOST, files=files,
                         approved_baseline=approved['host']['bootTables'])
    observed, state = measure(b, approved, files)
    require(state == 'ready', 'The expected volume did not mount.')
    files.write(HOST / DONE, observed)
    return dict(status(b, files), changed=True)


@contextmanager
def separate_output():
    # Keep native mkfs and helper messages out of the JSON result.
    saved = os.dup(1)
    try:
        os.dup2(2, 1)
        yield
    finally:
        sys.stdout.flush()
        os.dup2(saved, 1)
        os.close(saved)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest='operation', required=True)
    for name in ('plan', 'prepare', 'status'):
        action = actions.add_parser(name, allow_abbrev=False)
        if name != 'status':
            action.add_argument('--data-dir', required=True)
            action.add_argument('--backing-file', required=True)
            action.add_argument('--capacity-gib', type=int, required=True)
        if name == 'prepare':
            action.add_argument('--issued-at', type=int, required=True)
            action.add_argument('--approve', required=True)
    args = parser.parse_args()
    try:
        require(sys.platform == 'linux' and os.geteuid() == os.getegid() == 0 and sys.flags.isolated
                and sys.dont_write_bytecode and sys.version_info >= (3, 11),
                'Use Linux root and a trusted Python 3.11+ interpreter with -I -B.')
        os.environ.clear()
        os.environ.update(ENV)
        os.umask(0o077)
        b = helper()
        files = b._identity.C.NativeFiles()
        if args.operation == 'status':
            result = inspect_status(b, files)
        else:
            request = geometry(args.data_dir, args.backing_file, args.capacity_gib)
            if args.operation == 'plan':
                result = plan(b, request, int(time.time()), files)
            else:
                with separate_output():
                    result = prepare(b, request, args.issued_at, args.approve, files)
        print(json.dumps(result, sort_keys=True))
        return {'locked': 3, 'inspection-required': 1}.get(result.get('state'), 0)
    except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError, StopIteration) as error:
        reason = str(error) if isinstance(error, Refused) else 'Protected inputs or an operation could not be verified.'
        print('Storage stopped. ' + reason + ' Preserve any files and inspect the checkpoints before proceeding.',
              file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
