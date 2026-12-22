#!/usr/bin/env python3
"""Read-only evidence for owner-managed storage. Capture in guest, compare off guest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
from types import ModuleType
import uuid

SCOPE = 'OWNER_STORAGE_BOOT_CHECK'
BASE = Path(__file__).absolute().parent
DIGESTS = ('bootSha256', 'installationSha256', 'luksSha256', 'approvalSha256',
           'storageRecordsSha256', 'crypttabSha256', 'fstabSha256', 'toolsSha256')
POLICIES = {'debian12': 'apparmor-active', 'debian13': 'apparmor-active',
            'rocky9': 'selinux-enforcing', 'rocky10': 'selinux-enforcing'}


class Refused(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def uuid_digest(value):
    require(str(uuid.UUID(value)) == value and uuid.UUID(value).int != 0, 'Invalid identity.')
    return sha(value.encode('ascii'))


def policy(system):
    active = Path('/sys/kernel/security/lsm').read_text('ascii').strip().split(',')
    if system.startswith('rocky'):
        require('selinux' in active and Path('/sys/fs/selinux/enforce').read_text().strip() == '1',
                'SELinux enforcement is unconfirmed.')
    else:
        require('apparmor' in active and Path('/sys/module/apparmor/parameters/enabled').read_text().strip() == 'Y',
                'AppArmor activation is unconfirmed.')
    return POLICIES[system]


def module(name):
    path = BASE / (name + '.py')
    for item in (path, *path.parents):
        info = item.lstat()
        regular = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
        require((regular if item == path else stat.S_ISDIR(info.st_mode))
                and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022,
                'Use trusted root-owned scripts in protected directories.')
    # -B suppresses cache writes, but an import loader can still use a
    # previously compiled helper. Always load the reviewed source itself.
    result = ModuleType(name)
    result.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec'), result.__dict__)
    return result


def capture(expect, probe):
    require(sys.platform == 'linux' and os.geteuid() == os.getegid() == 0 and sys.flags.isolated
            and sys.dont_write_bytecode and sys.version_info >= (3, 11),
            'Capture requires Linux root and Python 3.11+ with -I -B.')
    require(not probe or expect == 'ready', 'A locked volume cannot expose a probe.')
    owner = module('owner_storage')
    os.environ.clear()
    os.environ.update(owner.ENV)
    pins = owner.source_pins()
    pins['owner_storage_report.py'] = sha(Path(__file__).read_bytes())
    b = owner.helper()
    files = b._identity.C.NativeFiles()
    release = platform.freedesktop_os_release()
    system = release['ID'] + release['VERSION_ID'].split('.')[0]
    require(system in POLICIES, 'Unsupported operating system.')
    boot = Path('/proc/sys/kernel/random/boot_id')
    first = uuid_digest(boot.read_text('ascii').strip())
    status = owner.status(b, files)
    require(status.get('state') == expect, 'Storage state differs from the requested check.')
    done = owner.record(b, owner.DONE, files)
    records = {name: files.read(owner.HOST / name) for name in (
        'installation.intent.json', 'installation.json', owner.PLAN, owner.RECEIPT, owner.DONE)}
    report = dict(schemaVersion=1, scope=SCOPE, system=system, lsm=policy(system), state=expect,
                  bootSha256=first, installationSha256=uuid_digest(status['installationId']),
                  luksSha256=uuid_digest(done['luksUuid']), approvalSha256=status['approvalSha256'],
                  toolsSha256=b._identity.C.digest(pins), storageRecordsSha256=b._identity.C.digest(records),
                  projectQuota='locked', xfsSha256=None, probeSha256=None)
    for name in ('crypttab', 'fstab'):
        _, raw = b._read_boot_table(owner.HOST.parent / name, files)
        report[name + 'Sha256'] = sha(raw)
    if expect == 'ready':
        data = Path(status['proposal']['data_dir'])
        quota = b._layout.Q
        quota.mount_proof(data, command=lambda args: owner.command(*args, timeout=15))
        report['projectQuota'] = 'accounting-and-enforcement-on'
        filesystem = owner.command('blkid', '-p', '-s', 'UUID', '-o', 'value', str(owner.MAPPER))
        report['xfsSha256'] = uuid_digest(filesystem)
        if probe:
            witness = data / '.doxentriq-reboot-probe'
            require(witness.lstat().st_dev == data.stat().st_dev, 'Probe must reside on the encrypted volume.')
            raw = quota.read_protected(witness, 1024**2)
            require(raw, 'An empty probe is insufficient.')
            report['probeSha256'] = sha(raw)
    require(status == owner.status(b, files) and first == uuid_digest(boot.read_text('ascii').strip()),
            'Storage changed during capture.')
    return validate(report)


def validate(value):
    keys = {'schemaVersion', 'scope', 'system', 'lsm', 'state', 'projectQuota', 'xfsSha256', 'probeSha256', *DIGESTS}
    require(type(value) is dict and set(value) == keys and type(value['schemaVersion']) is int
            and value['schemaVersion'] == 1 and value['scope'] == SCOPE, 'Invalid storage report.')
    require(value['system'] in POLICIES and value['lsm'] == POLICIES[value['system']], 'Invalid security policy.')
    ready = value['state'] == 'ready'
    require(value['state'] in ('ready', 'locked') and
            value['projectQuota'] == ('accounting-and-enforcement-on' if ready else 'locked'), 'Invalid quota state.')
    for key in (*DIGESTS, 'xfsSha256', 'probeSha256'):
        field = value[key]
        if not ready and key in ('xfsSha256', 'probeSha256'):
            require(field is None, 'Locked storage cannot provide filesystem evidence.')
        elif key != 'probeSha256' or field is not None:
            require(type(field) is str and re.fullmatch('[a-f0-9]{64}', field), 'Invalid evidence digest.')
    return value


def compare(reports):
    states = [validate(item)['state'] for item in reports]
    require(states in (['ready', 'ready'], ['ready', 'locked', 'ready'], ['ready', 'ready', 'locked', 'ready']),
            'Expected a ready baseline, a reboot or a locked boot, and a ready result.')
    boots = [item['bootSha256'] for item in reports]
    if 'locked' in states and boots[-1] == boots[-2]:
        boots.pop()  # In-place recovery after a failed unlock.
    require(len(set(boots)) == len(boots), 'A distinct boot was not established.')
    for item in reports[1:]:
        for key in ('system', 'lsm', *DIGESTS[1:]):
            require(item[key] == reports[0][key], 'Changed evidence: ' + key)
        if item['state'] == 'ready':
            for key in ('xfsSha256', 'probeSha256'):
                require(item[key] == reports[0][key], 'Changed evidence: ' + key)
    return dict(scope=SCOPE, system=reports[0]['system'], states=states, distinctBoots=len(boots),
                matched=True, probeCompared=reports[0]['probeSha256'] is not None)


def load(path):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), 'Duplicate evidence field.')
        return dict(pairs)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 8192, 'Expected a small regular report file.')
    with path.open('rb') as stream:
        raw = stream.read(8193)
    require(len(raw) == info.st_size, 'Unstable report file.')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest='operation', required=True)
    guest = actions.add_parser('capture', allow_abbrev=False)
    guest.add_argument('--expect', choices=('ready', 'locked'), required=True)
    guest.add_argument('--probe', action='store_true', help='Hash an existing private synthetic reboot probe.')
    actions.add_parser('compare', allow_abbrev=False).add_argument('reports', type=Path, nargs='+')
    args = parser.parse_args()
    try:
        if args.operation == 'capture':
            result = capture(args.expect, args.probe)
        else:
            require(2 <= len(args.reports) <= 4, 'Provide two through four reports.')
            result = compare([load(path) for path in args.reports])
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        # Never pass through helper output, file contents, arguments or exception details.
        message = str(error) if isinstance(error, Refused) else 'Protected evidence could not be verified.'
        print('Storage evidence refused. ' + message, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
