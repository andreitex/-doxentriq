#!/usr/bin/env python3
"""Review, install or verify one offline engine on a prepared Doxentriq lab VM."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
from types import ModuleType

ROOT = Path(__file__).absolute().parent
HOST = Path('/etc/autosoft')
TRIAL = Path('/run/doxentriq-engine-trial')
ENABLED = 'owner-engine-enabled'
EXTRA = ('owner_engine_install.py', 'owner_engine.py', 'owner_engine_files.py', 'owner-engine-activate.sh',
         'lib.sh', 'storage-guard.sh', 'install-runtime-gate.sh')
ADMISSION = 'deploy/installer/company_infrastructure_host.py'
SYSLOG = Path('/usr/lib/systemd/journald.conf.d/syslog.conf')
VENDOR_SHA = 'ee200674b7f89baf8f543ec2a6df954395577b8724a99ab6a99acf3c11ddc344'
SCOPE = 'OWNER_LAB_ENGINE_ONLY'
STAGES = ('approved', 'gated', 'placed', 'activated', 'complete')
RECOVERY = ('recovery-approved', 'recovery-complete')
RECOVERY_SCOPE = 'OWNER_LAB_ENGINE_RECOVERY'
LIFETIME = 3600
ENV = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME='/', LANG='C', LC_ALL='C', TZ='UTC')
SELINUX = Path('/sys/fs/selinux/enforce')
RUNSC = '/usr/local/bin/runsc'
FEATURE_LIMIT = 65536
ROCKY_RUNSC = '41da35eff8b782895896ac3175dffa6bb413d3e3a58d4094f541b2ae1387533d'
SCOPED_REASON = 'scoped-runsc-label-exception'
SCOPED_NOTICE = ('Host and Docker SELinux stay enforcing. Only approved gVisor data containers omit SELinux labels. '
                 'MySQL, Redis and RabbitMQ lose per-container SELinux confinement. '
                 'The gVisor sandbox and other container restrictions remain required.')
LABEL_ADVICE = ('This VM can be used for engine preparation and recovery only. '
                'For workload testing use a separate Debian 12 or 13 lab VM with its standard security policy. '
                'Keep SELinux enforcing on this host. A newer runtime needs independent label testing.')
LABEL_LIMIT = ('Stop after preparation. The current gVisor runtime rejects Docker SELinux process labels. '
               'Keep SELinux enforcing and preserve the labels. Do not switch runtimes.')


class Halt(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Halt(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def capture(path):
    for directory in path.parents:
        item = directory.lstat()
        require(stat.S_ISDIR(item.st_mode) and item.st_uid == item.st_gid == 0 and not item.st_mode & 0o022,
                'Use root-owned installer directories without other writers.')
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022
            and info.st_nlink == 1 and 0 < info.st_size <= 1024**2, 'Check installer file ownership and permissions.')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        raw = stream.read(1024**2 + 1)
        for current in (os.fstat(fd), path.lstat()):
            require(os.path.samestat(info, current) and info.st_ctime_ns == current.st_ctime_ns
                    and len(raw) == info.st_size, 'Installer changed during inspection.')
    return raw


def module(name, raw):
    result = ModuleType(name[:-3])
    result.__file__ = str(ROOT / name)
    exec(compile(raw, result.__file__, 'exec', dont_inherit=True), result.__dict__)
    return result


@contextmanager
def locked():
    # The existing private storage directory provides a lock even before the first receipt.
    fd = os.open(HOST, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Halt('Another engine operation is running. Wait for it to finish.') from None
        yield fd
    finally:
        os.close(fd)


def system_target():
    release = platform.freedesktop_os_release()
    require(os.uname().machine == 'x86_64', 'Only x86_64 VMs are supported.')
    return dict(osId=release['ID'], versionId=release['VERSION_ID'], architecture='x86_64')


def machine(engine):
    target = system_target()
    return engine.target(target['osId'] + ':' + target['versionId'])


def label_limit():
    return dict(status='blocked', reason='selinux-process-labels', message=LABEL_LIMIT,
                requiredFeature='linux.selinux.enabled', nextStep=LABEL_ADVICE)


def service_runtime(target):
    """Report the host policy without starting Docker or running workloads."""
    if target.get('osId') == 'rocky':
        if (target.get('architecture') != 'x86_64' or
                not re.fullmatch(r'9\.(?:[4-9]|[1-9][0-9])|10\.[1-9][0-9]?', str(target.get('versionId')))):
            return dict(status='blocked', reason='unknown-platform', message='Check the installed Rocky target.')
        try:
            if stat.S_ISREG(SELINUX.lstat().st_mode) and SELINUX.read_bytes() in (b'1', b'1\n'):
                return dict(status='unqualified', reason=SCOPED_REASON, message=SCOPED_NOTICE,
                            runtime='runsc', runscSha256=ROCKY_RUNSC, requiresDockerSELinux=True)
        except OSError:
            pass
        return label_limit()
    if (target.get('osId') != 'debian' or target.get('versionId') not in ('12', '13')
            or target.get('architecture') != 'x86_64'):
        return dict(status='blocked', reason='unknown-platform', message='Check the installed OS and engine target.')
    try:
        SELINUX.lstat()
    except FileNotFoundError:
        return dict(status='unqualified', reason='workload-check-required',
                    message='Keep platform services stopped until security and sandbox checks pass.')
    except OSError:
        return dict(status='blocked', reason='host-policy-unavailable',
                    message='Keep services stopped. IT must verify the host security policy.')
    return label_limit()


def compatibility_notice(target):
    policy = service_runtime(target)
    if policy['status'] == 'blocked':
        print('Workload startup blocked.', policy['message'], policy.get('nextStep', ''), file=sys.stderr)
    elif policy['reason'] == SCOPED_REASON:
        print(policy['message'], file=sys.stderr)


def declared_selinux(raw):
    def unique(items):
        obj = dict(items)
        if len(obj) != len(items):
            raise ValueError()
        return obj

    def reject(_):
        raise ValueError()

    if type(raw) is not bytes or not 0 < len(raw) <= FEATURE_LIMIT:
        raise ValueError()
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=reject, parse_float=reject)
    flag = obj['linux']['selinux']['enabled']
    if type(flag) is not bool:
        raise ValueError()
    return flag


def feature_output(fd):
    # A finite, anonymous output buffer. The process receives no installation
    # lock, daemon socket, caller environment or service configuration.
    flags = os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING
    with os.fdopen(os.memfd_create('runtime-features', flags), 'wb', buffering=0) as output:
        buf = output.fileno()
        os.ftruncate(buf, FEATURE_LIMIT + 1)
        fcntl.fcntl(buf, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
        subprocess.run([RUNSC, 'features'], executable=f'/proc/self/fd/{fd}', pass_fds=(fd,),
                       stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                       env=ENV, cwd='/', timeout=10, check=True, umask=0o077,
                       user=65534, group=65534, extra_groups=())
        size = os.lseek(buf, 0, os.SEEK_CUR)
        if not 0 < size <= FEATURE_LIMIT:
            raise ValueError()
        raw = os.pread(buf, size, 0)
        if len(raw) != size:
            raise ValueError()
        return raw


def feature_report(engine, manifest):
    # Call only after installed engine verification, under the installer lock.
    # Measure the exact approved executable again and execute that descriptor.
    try:
        row, = (r for r in manifest['gvisor']['files'] if r['path'] == 'runsc')
        with engine.held(RUNSC, 256 * 1024**2) as (stream, size):
            fd = stream.fileno()
            info = os.fstat(fd)
            if not (info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == row['mode'] == 0o755
                    and size == row['bytes'] and hashlib.file_digest(stream, 'sha256').hexdigest() == row['sha256']):
                raise ValueError()
            enabled = declared_selinux(feature_output(fd))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError,
            subprocess.SubprocessError):
        raise Halt('Cannot verify the installed runtime feature declaration. Keep services stopped. '
                   'Check the engine and runtime with IT.') from None
    return dict(runscSha256=row['sha256'], selinuxEnabled=enabled, activationAuthorized=False,
                message=('This build reports SELinux support. Process and mount labels still require qualification.'
                         if enabled else 'No native SELinux label support. A scoped runtime policy is required on Rocky.'))


def impact(data, os_id, syslog):
    return dict(
        engineRoot='/usr', runtimeRoot='/usr/local/bin', dockerGroup='create empty system group',
        configuration=['/etc/docker/daemon.json', '/etc/containerd/config.toml', '/etc/autosoft/engine',
                       '/etc/systemd/system', '/etc/systemd/journald.conf.d/autosoft.conf'],
        startup=['docker.socket', 'containerd.service', 'docker.service'],
        encryptedRoot=data, archives=data + '/engine-bundle', journal='/var/log/journal',
        buildWorkspace=data + '/runtime/builds', swap='must stay disabled',
        selinux=('Install the engine policy, label encrypted data directories and enable Docker SELinux isolation.'
                 if os_id == 'rocky' else 'Keep AppArmor and enable Docker SELinux isolation if SELinux is active.'),
        serviceLimit=(SCOPED_NOTICE if os_id == 'rocky' else
                      'Stop after preparation if SELinux is active. The current gVisor runtime rejects Docker SELinux process labels.'),
        journalOverride=('/etc/systemd/journald.conf.d/syslog.conf' if syslog else None),
        effects=['Copy the current journal to encrypted storage. Leave the old files under the mount.',
                 'Disable journal forwarding to syslog. Restart journald and any active rsyslog service.',
                 'If /etc/rsyslog.d exists, add 00-autosoft.conf to stop duplicate platform logs.',
                 'Enable and start containerd and Docker. Docker can change host networking and firewall rules.'],
        applicationsStarted=False, deleteData=False, reboot=False, productionAuthorized=False, activationAuthorized=False,
        signatureVerified=False, vulnerabilityScanPerformed=False)


def proposal(storage, manifest, pins, boot, issued):
    return dict(schemaVersion=1, scope=SCOPE, issuedAt=issued, expiresAt=issued + LIFETIME,
                installationId=storage['installationId'], storageApproval=storage['approvalSha256'],
                bootSha256=boot, tools=pins, manifest=manifest, manifestSha256=sha(encode(manifest)),
                changes=impact(storage['proposal']['data_dir'], manifest['platform']['osId'], str(SYSLOG) in pins))


def record(stage):
    return HOST / ('owner-engine-' + stage + '.json')


def marker(stage, approval):
    return dict(scope=SCOPE, schemaVersion=1, stage=stage, approvalSha256=approval)


def boot_identity():
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    require(re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', boot),
            'Cannot establish the boot identity.')
    return sha(boot.encode())


def recovery_proposal(receipt, stage, boot, issued):
    prior = receipt['plan']
    require(stage in ('activated', 'complete') and type(issued) is int and issued > 0
            and re.fullmatch('[0-9a-f]{64}', boot) and boot != prior['bootSha256'],
            'Recovery requires a different boot after successful activation.')
    return dict(schemaVersion=1, scope=RECOVERY_SCOPE, issuedAt=issued, expiresAt=issued + LIFETIME,
                bootSha256=boot, priorApprovalSha256=receipt['approvalSha256'], confirmedStage=stage,
                installationId=prior['installationId'], storageApproval=prior['storageApproval'],
                manifestSha256=prior['manifestSha256'], platform=prior['manifest']['platform'],
                encryptedRoot=prior['changes']['encryptedRoot'], productionAuthorized=False,
                serviceLimit=prior['changes']['serviceLimit'], activationAuthorized=False,
                effects=['Start the existing containerd and Docker services and Docker socket for a trial.',
                         'Docker can change host networking and firewall rules.',
                         'After verification, record completion and permit startup on future boots.'],
                installFiles=False, deleteData=False, reboot=False, applicationsStarted=False)


def installation_records(files):
    files.protected(HOST, private=True, directory=True)
    allowed = {record(stage).name for stage in STAGES + RECOVERY} | {ENABLED}
    require(all(path.name in allowed for path in HOST.glob('owner-engine-*')),
            'Unexpected engine records. Preserve the VM for inspection.')
    seen = tuple(name for name in STAGES if os.path.lexists(record(name)))
    require(not os.path.lexists(TRIAL), 'Unfinished engine trial. Keep the VM intact for inspection.')
    if not seen:
        require(not os.path.lexists(HOST / ENABLED) and not any(os.path.lexists(record(k)) for k in RECOVERY),
                'Unexpected engine startup permission or recovery records.')
        return None, seen
    require(seen == STAGES[:len(seen)], 'Engine records are out of sequence. Preserve the VM for inspection.')
    receipt = files.read(record('approved'))
    plan = receipt['plan']
    approval = sha(encode(plan))
    require(encode(receipt) == encode(dict(plan=plan, approvalSha256=approval)), 'Engine approval record differs.')
    for stage in seen[1:]:
        require(encode(files.read(record(stage))) == encode(marker(stage, approval)), 'Engine checkpoint differs.')
    return receipt, seen


def verify_recovery_receipts(files, receipt):
    require(all(os.path.lexists(record(k)) for k in RECOVERY),
            'An interrupted recovery needs IT inspection. Do not retry it.')
    approved = files.read(record(RECOVERY[0]))
    plan = approved['plan']
    expected = recovery_proposal(receipt, plan['confirmedStage'], plan['bootSha256'], plan['issuedAt'])
    digest = sha(encode(expected))
    require(encode(approved) == encode(dict(plan=expected, approvalSha256=digest))
            and encode(files.read(record(RECOVERY[1]))) == encode(marker(RECOVERY[1], digest)),
            'Engine recovery evidence differs. Preserve the VM for inspection.')
    return digest


def history(files):
    receipt, seen = installation_records(files)
    if not receipt:
        return None
    recovered = any(os.path.lexists(record(k)) for k in RECOVERY)
    if recovered:
        verify_recovery_receipts(files, receipt)
    hint = (' After a controlled reboot, IT can review --engine recover with the original manifest digest.'
            if not recovered and 'activated' in seen else
            ' Keep the files and startup gates intact for IT inspection. Do not repeat activation.')
    require(len(seen) == len(STAGES),
            'Interrupted engine installation. Last confirmed step was ' + seen[-1] + '.' + hint)
    enabled = HOST / ENABLED
    require(os.path.lexists(enabled), 'Engine startup permission is incomplete.' + hint)
    files.protected(enabled, private=True, directory=True)
    require(not any(enabled.iterdir()), 'Unexpected engine startup permission contents.')
    return receipt


def approve(plan, digest, now):
    require(type(plan['issuedAt']) is int and plan['issuedAt'] <= now < plan['expiresAt'],
            'Review a new proposal. This time window is invalid or has expired.')
    require(digest == sha(encode(plan)), 'The approval does not match this boot, installation, tools or payload.')


def supervised(command, lock_fd, timeout=600):
    with subprocess.Popen(command, env=ENV, cwd='/', stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          start_new_session=True, pass_fds=(lock_fd,)) as process:
        try:
            rc = process.wait(timeout=timeout)
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
        if rc:
            raise subprocess.CalledProcessError(rc, command)


def verify_stopped():
    for unit in ('docker.service', 'docker.socket', 'containerd.service'):
        values = subprocess.check_output(['/usr/bin/systemctl', 'show', '-p', 'ActiveState', '-p', 'Job',
                                          '-p', 'LoadState', '--', unit], timeout=20, text=True, env=ENV)
        props = dict(line.split('=', 1) for line in values.splitlines())
        require(props.get('LoadState') in ('loaded', 'not-found') and props.get('ActiveState') == 'inactive'
                and not props.get('Job'), 'An engine unit may still be active while storage is locked.')
    require(not any(os.path.lexists(p) for p in ('/run/docker.sock', '/run/containerd/containerd.sock')),
            'Engine sockets exist while storage is locked.')


class Installer:
    def __init__(self, lock_fd):
        self.lock_fd = lock_fd
        storage_raw = capture(ROOT / 'owner_storage.py')
        self.storage = module('owner_storage.py', storage_raw)
        self.bootstrap = self.storage.helper()
        self.files = self.bootstrap._identity.C.NativeFiles()
        self.pins = dict(self.bootstrap.owner_source_pins)
        require(self.pins['owner_storage.py'] == sha(storage_raw), 'Storage helper changed.')
        tools = {name: capture(ROOT / name) for name in EXTRA}
        self.pins.update({k: sha(v) for k, v in tools.items()})
        self.pins[ADMISSION] = sha(capture(ROOT.parent / ADMISSION))
        self.engine = module('owner_engine.py', tools['owner_engine.py'])
        self.payload = module('owner_engine_files.py', tools['owner_engine_files.py'])
        self.platform = machine(self.engine)
        if os.path.lexists(SYSLOG):
            require(self.platform == self.engine.target('debian:13') and sha(capture(SYSLOG)) == VENDOR_SHA,
                    'Unrecognized journal forwarding configuration. Stop for IT review.')
            self.pins[str(SYSLOG)] = VENDOR_SHA

    def recheck(self):
        require(os.path.lexists(SYSLOG) == (str(SYSLOG) in self.pins), 'Journal policy changed during review.')
        for name, pin in self.pins.items():
            path = ROOT.parent / name if name == ADMISSION else ROOT / name
            require(sha(capture(path)) == pin, 'Installer changed. Stop and inspect the source tree.')
        require(self.storage.status(self.bootstrap, self.files) == self.state, 'Encrypted storage changed.')

    def run(self, action, *args):
        self.recheck()
        try:
            supervised(['/bin/bash', '-p', str(ROOT / 'owner-engine-activate.sh'), action, *args], self.lock_fd)
        except subprocess.SubprocessError:
            raise Halt('Engine ' + action + ' failed. Keep the records and inspect the local system journal.') from None

    def inspect(self, args):
        try:
            self.engine.verify(args.bundle, self.platform, args.manifest, args.manifest_sha256)
        except self.engine.Refused as error:
            raise Halt(str(error)) from None
        with self.engine.held(args.manifest, self.engine.MANIFEST_LIMIT) as (stream, size):
            raw = stream.read(size)
        require(sha(raw) == args.manifest_sha256, 'Manifest changed. Recheck the approved digest.')
        return json.loads(raw)

    def verify(self, manifest):
        self.recheck()
        self.payload.installed(manifest, self.directory)
        self.run('verify', manifest['gvisor']['sha512'])

    def stop_after_failure(self):
        # Never rely on the encrypted mount, the source checkout or a working Docker API for this.
        supervised(['/usr/bin/systemctl', 'stop', 'docker.socket', 'docker.service', 'containerd.service'],
                   self.lock_fd, 180)

    def recovery_review(self, pin, issued):
        receipt, seen = installation_records(self.files)
        require('activated' in seen,
                'Successful activation is unconfirmed. Keep the VM intact for IT. Never repeat activation.')
        require(not os.path.lexists(HOST / ENABLED), 'Startup is already permitted. Use --engine status.')
        require(not any(os.path.lexists(record(k)) for k in RECOVERY),
                'An earlier recovery attempt requires IT inspection. Do not retry it.')
        prior = receipt['plan']
        manifest = prior['manifest']
        self.engine.check_library(manifest['files'], error=Halt)
        require(re.fullmatch('[0-9a-f]{64}', pin) and pin == prior['manifestSha256']
                and re.fullmatch('[0-9a-f]{64}', prior['bootSha256'])
                and type(prior['issuedAt']) is int and prior['issuedAt'] > 0
                and manifest['platform'] == self.platform
                and encode(proposal(self.state, manifest, self.pins, prior['bootSha256'], prior['issuedAt'])) == encode(prior),
                'Check the original manifest digest, installation, storage, platform and exact installer version.')
        review = recovery_proposal(receipt, seen[-1], boot_identity(), issued)
        self.recheck()
        verify_stopped()
        self.payload.installed(manifest, self.directory)
        self.run('verify-stopped', manifest['gvisor']['sha512'])
        verify_stopped()
        return receipt, review

    def recover(self, pin, result):
        issued = int(time.time())
        receipt, review = self.recovery_review(pin, issued)
        digest = sha(encode(review))
        if not confirm_recovery(review, digest):
            return dict(result, state='cancelled'), 2
        current, checked = self.recovery_review(pin, issued)
        require(encode(receipt) == encode(current) and encode(review) == encode(checked),
                'Recovery inputs changed during review.')
        approval = dict(plan=review, approvalSha256=digest)

        def recheck(expected_stage):
            self.recheck()
            prior, seen = installation_records(self.files)
            require(encode(prior) == encode(receipt) and seen[-1] == expected_stage
                    and not os.path.lexists(HOST / ENABLED) and boot_identity() == review['bootSha256'],
                    'Recovery evidence changed. Keep the startup gate closed.')
            approve(review, digest, int(time.time()))

        stage = review['confirmedStage']
        recheck(stage)
        # A durable, exclusive attempt precedes the volatile startup permission.
        # A second interruption is ambiguous and cannot trigger automatic retries.
        self.files.write(record(RECOVERY[0]), approval)
        require(encode(self.files.read(record(RECOVERY[0]))) == encode(approval)
                and not os.path.lexists(record(RECOVERY[1])), 'Recovery attempt evidence differs.')
        verify_stopped()
        recheck(stage)
        self.files.mkdir(TRIAL)
        try:
            try:
                # The verified installation already enabled its units. Do not
                # rerun setup, enable a unit, rewrite settings or open a gate.
                supervised(['/usr/bin/systemctl', 'start', 'containerd.service', 'docker.service'],
                           self.lock_fd, 180)
                self.verify(receipt['plan']['manifest'])
            finally:
                TRIAL.rmdir()
            recheck(stage)
            if stage != 'complete':
                self.files.write(record('complete'), marker('complete', receipt['approvalSha256']))
            self.files.write(record(RECOVERY[1]), marker(RECOVERY[1], digest))
            require(verify_recovery_receipts(self.files, receipt) == digest, 'Recovery receipt changed.')
            recheck('complete')
            self.files.mkdir(HOST / ENABLED)
            history(self.files)
        except BaseException:
            self.stop_after_failure()
            raise
        return dict(result, state='running', changed=True, approvalSha256=receipt['approvalSha256'],
                    recoveryApprovalSha256=digest), 0

    def prepare(self, manifest, issued):
        require(not os.path.lexists(self.directory), 'Existing engine archives need inspection.')
        require(shutil.disk_usage('/usr').free >= 2*1024**3 and
                shutil.disk_usage(self.directory.parent).free >= 4*1024**3, 'Free space is too low for the engine.')
        self.payload.preflight(manifest)
        self.run('preflight')
        return proposal(self.state, manifest, self.pins, boot_identity(), issued)

    def apply(self, args, plan, approval):
        self.recheck()
        approve(plan, approval, int(time.time()))
        self.files.write(record('approved'), dict(plan=plan, approvalSha256=approval))
        self.run('close-gate')
        self.files.write(record('gated'), marker('gated', approval))
        self.recheck()
        manifest = plan['manifest']
        self.payload.install(args.bundle, manifest, self.directory)
        self.files.write(record('placed'), marker('placed', approval))
        self.recheck()
        self.payload.installed(manifest, self.directory)
        # The startup condition accepts a volatile trial during the first boot.
        # Only a fully verified, synced receipt permits starting on the next boot.
        self.files.mkdir(TRIAL)
        try:
            try:
                self.run('activate', manifest['gvisor']['sha512'])
                self.files.write(record('activated'), marker('activated', approval))
                self.verify(manifest)
            finally:
                TRIAL.rmdir()
            self.files.write(record('complete'), marker('complete', approval))
            self.files.mkdir(HOST / ENABLED)
            history(self.files)
        except BaseException:
            self.stop_after_failure()
            raise

    def execute(self, args):
        self.state = self.storage.status(self.bootstrap, self.files)
        name = self.state['state']
        result = dict(scope=SCOPE, changed=False, productionAuthorized=False, applicationsStarted=False,
                      activationAuthorized=False, serviceRuntime=service_runtime(self.platform))
        if name != 'ready':
            if name == 'locked':
                verify_stopped()
            return dict(result, state=name, nextStep='Verify and unlock encrypted storage first.'), 3
        self.directory = Path(self.state['proposal']['data_dir']) / 'engine-bundle'
        if args.action == 'recover':
            return self.recover(args.manifest_sha256, result)
        previous = history(self.files)
        if previous:
            old = previous['plan']
            manifest = old['manifest']
            self.engine.check_library(manifest['files'], error=Halt)
            expected = proposal(self.state, manifest, self.pins, old['bootSha256'], old['issuedAt'])
            require(encode(expected) == encode(old) and manifest['platform'] == self.platform,
                    'Installation, tools or platform differ from the approved engine.')
            if args.action != 'status':
                require(args.manifest_sha256 == old['manifestSha256'] and
                        encode(self.inspect(args)) == encode(manifest), 'A different engine is already installed.')
            if args.action == 'install':
                require((args.approve, args.issued_at) == (previous['approvalSha256'], old['issuedAt']),
                        'This installation has a different approval.')
            self.verify(manifest)
            if args.action == 'status' and getattr(args, 'runtime_features', False) is True:
                result['runtimeFeatures'] = feature_report(self.engine, manifest)
                self.recheck()
                require(service_runtime(self.platform) == result['serviceRuntime']
                        and self.platform == machine(self.engine), 'Host policy changed during the feature check.')
            return dict(result, state='running', approvalSha256=previous['approvalSha256']), 0
        if args.action == 'status':
            return dict(result, state='uninstalled'), 3
        manifest = self.inspect(args)
        issued = args.issued_at if args.action == 'install' else int(time.time())
        plan = self.prepare(manifest, issued)
        approval = sha(encode(plan))
        if args.action == 'plan':
            return dict(result, state='review', plan=plan, approvalSha256=approval), 0
        if args.action == 'guided':
            if not confirm(plan, approval):
                return dict(result, state='cancelled'), 2
            require(encode(self.prepare(manifest, issued)) == encode(plan), 'The host changed during review.')
        else:
            approval = args.approve
        self.apply(args, plan, approval)
        return dict(result, state='running', changed=True, approvalSha256=approval), 0


def runsc_security_options(host):
    """Only for the verified private data service runtime. Never a daemon default."""
    require(type(host) is Installer and host.platform == machine(host.engine), 'Verify the installed OS target.')
    policy = service_runtime(host.platform)
    require(policy['status'] == 'unqualified', policy['message'])
    if policy['reason'] != SCOPED_REASON:
        return ()
    # history() requires complete, matching engine approvals and installation
    # records. A future runsc build needs an independent compatibility test.
    receipt = history(host.files)
    require(receipt is not None, 'Verify the installed sandbox approval.')
    manifest = receipt['plan']['manifest']
    require(manifest['platform'] == host.platform and
            [row['sha256'] for row in manifest['gvisor']['files'] if row['path'] == 'runsc'] == [ROCKY_RUNSC],
            'The Rocky gVisor exception requires the tested runsc build.')
    return ('label=disable',)


def require_service_runtime(host):
    """Negative compatibility gate for a trusted activation caller holding locked().

    Never trust a saved status report. Only query Docker after live engine
    verification. A successful return grants no permission to start services.
    """
    require(type(host) is Installer, 'Use the trusted engine installer for the service check.')
    try:
        status, code = host.execute(argparse.Namespace(action='status'))
        require(code == 0 and status.get('state') == 'running' and status.get('scope') == SCOPE
                and status.get('activationAuthorized') is False, 'Verify the running engine before service startup.')
        policy = service_runtime(host.platform)
        require(policy['status'] == 'unqualified', policy['message'])
        require(status.get('serviceRuntime') == policy and host.platform == machine(host.engine),
                'The OS or security policy changed. Preserve the installation for IT.')
        raw = subprocess.run(['/usr/bin/docker', '--host=unix:///run/docker.sock',
                              '--config=/etc/autosoft/engine/client', 'info', '--format', '{{json .SecurityOptions}}'],
                             cwd='/', env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, check=True, timeout=15, pass_fds=(host.lock_fd,)).stdout
        require(type(raw) is bytes and 0 < len(raw) <= 4096, 'Check Docker security settings with IT.')
        options = json.loads(raw.decode('ascii'))
        require(type(options) is list and 0 < len(options) <= 32 and all(type(v) is str for v in options),
                'Docker security settings could not be verified.')
        scoped = policy['reason'] == SCOPED_REASON
        if scoped:
            require(options.count('name=selinux') == 1 and runsc_security_options(host) == ('label=disable',),
                    'Keep Docker SELinux enabled on Rocky. Workload startup is blocked.')
        else:
            require(not any('selinux' in v.casefold() for v in options), LABEL_LIMIT)
        seccomp = 'name=seccomp,profile=builtin'
        # Engine releases identify the default AppArmor policy with either
        # the name alone or an explicit profile. Never accept two policies.
        kinds = {option.partition(',')[0] for option in options}
        allowed = {seccomp, 'name=cgroupns'}
        allowed.update({'name=selinux'} if scoped else {'name=apparmor', 'name=apparmor,profile=default'})
        require(seccomp in options and len(options) == len(kinds) and set(options) <= allowed,
                'Verify the built-in seccomp profile and Docker security settings. Keep platform services stopped.')
        host.recheck()
        require(service_runtime(host.platform) == policy and host.platform == machine(host.engine),
                'The OS or security policy changed during the service check.')
    except Halt:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError,
            subprocess.SubprocessError, tarfile.TarError):
        raise Halt('Service runtime verification failed. Preserve the installation for IT.') from None


def confirm_recovery(plan, approval):
    require(sys.stdin.isatty() and sys.stderr.isatty(), 'Run engine recovery in an interactive terminal.')
    print('Engine recovery for a dedicated lab VM\n'
          'The installation completed activation but startup permission is missing.\n'
          'Review the prior approval, original manifest digest and recovery effects below.\n'
          'This starts privileged services. Docker can change host networking and firewall rules.\n'
          'An interrupted or unsuccessful recovery requires IT inspection.',
          file=sys.stderr)
    print(json.dumps(plan, sort_keys=True, indent=2), file=sys.stderr)
    print('Recovery approval SHA-256 ' + approval + '\nType RECOVER ENGINE to proceed, or press Enter to cancel. ',
          end='', file=sys.stderr, flush=True)
    return sys.stdin.readline(64).rstrip('\n') == 'RECOVER ENGINE'


def confirm(plan, approval):
    require(sys.stdin.isatty() and sys.stderr.isatty(), 'Run guided mode in an interactive terminal.')
    compatibility_notice(plan['manifest']['platform'])
    print('Doxentriq engine preview for a dedicated lab VM\n'
          'This starts privileged Docker and containerd services and changes host networking, startup and logging.\n'
          'No application is deployed. The bundle must already be reviewed. No security scan runs here.\n'
          'Review the complete list of files and changes below.', file=sys.stderr)
    print(json.dumps(plan, sort_keys=True, indent=2), file=sys.stderr)
    print('Approval SHA-256 ' + approval + '\nType INSTALL ENGINE to proceed, or press Enter to cancel. ',
          end='', file=sys.stderr, flush=True)
    return sys.stdin.readline(64).rstrip('\n') == 'INSTALL ENGINE'


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest='action', required=True)
    status = actions.add_parser('status', allow_abbrev=False)
    status.add_argument('--runtime-features', action='store_true',
                        help='Read the verified installed runsc SELinux declaration. No workload is started.')
    recovery = actions.add_parser('recover', allow_abbrev=False,
        help='Review an interrupted receipt after verified activation and a reboot.',
        description='Recover a missing startup permit after a controlled reboot. Requires a recorded successful '
                    'activation. Earlier interruptions require IT inspection. Do not repeat installation or activation.')
    recovery.add_argument('--manifest-sha256', required=True, action=Once,
                          help='Original independently reviewed manifest digest.')
    for name in ('plan', 'guided', 'install'):
        command = actions.add_parser(name, allow_abbrev=False)
        for option in ('bundle', 'manifest', 'manifest-sha256'):
            command.add_argument('--' + option, required=True, action=Once)
        if name == 'install':
            command.add_argument('--issued-at', required=True, action=Once, type=int)
            command.add_argument('--approve', required=True, action=Once)
    args = parser.parse_args()
    try:
        require(sys.platform == 'linux' and sys.version_info >= (3, 11) and sys.flags.isolated and
                sys.dont_write_bytecode and os.geteuid() == 0, 'Use root and trusted Linux Python 3.11+ with -I -B.')
        os.environ.clear()
        os.environ.update(ENV)
        os.umask(0o077)
        if not os.path.lexists(HOST):
            require(args.action == 'status', 'Prepare encrypted storage first.')
            result, rc = dict(state='unprepared', productionAuthorized=False, activationAuthorized=False,
                              serviceRuntime=service_runtime(system_target())), 3
        else:
            with locked() as lock_fd:
                result, rc = Installer(lock_fd).execute(args)
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError, OverflowError, TypeError, KeyError,
            RecursionError, MemoryError, AttributeError, StopIteration) as error:
        print(str(error) if isinstance(error, Halt) else
              'Could not verify the protected tools, storage, engine inputs or records. Preserve them for IT.',
              file=sys.stderr)
        result, rc = dict(state='inspection-required', productionAuthorized=False, activationAuthorized=False), 1
    sys.stdout.buffer.write(encode(result))
    return rc


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error('Supply each option only once.')
        setattr(namespace, self.dest, values)


if __name__ == '__main__':
    sys.exit(main())
