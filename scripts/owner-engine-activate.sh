#!/bin/bash -p
# Internal host phase. The caller owns authorization, bundle pins and the installation lock.
set -Eeuo pipefail
set +x +v
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C HOME=/ TZ=UTC
case "${1:-}:$#" in
  preflight:1|close-gate:1) ;;
  activate:2|verify:2|verify-stopped:2) [[ $2 =~ ^[0-9a-f]{128}$ && ! $2 =~ ^0+$ ]] || exit 64 ;;
  *) printf '%s\n' 'Expected preflight, close-gate, activate SHA512, verify-stopped SHA512 or verify SHA512.' >&2; exit 64 ;;
esac
[[ $EUID = 0 && $- == *p* ]] || { echo 'A privileged trusted installer is required.' >&2; exit 1; }
tools=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
[[ -f "$tools/lib.sh" && $(stat -c %h "$tools/lib.sh") == 1 ]] || exit 1
p="$tools/lib.sh"
while :; do
  [[ ! -L "$p" && $(stat -c '%u:%g:%a' -- "$p") =~ ^0:0:([0-7]{3,4})$ ]] &&
    (( (8#${BASH_REMATCH[1]} & 8#022) == 0 )) || exit 1
  [[ $p != / ]] || break
  p=${p%/*}; p=${p:-/}
done
source "$tools/lib.sh"
engine_python -I -B -S - "$tools" "$@" <<'OWNER_ENGINE'
import json
import hashlib
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tomllib
import traceback

CONFIG = Path('/etc/autosoft')
ROOT = CONFIG/'engine'
UNITS = Path('/etc/systemd/system')
VENDOR = Path('/usr/lib/systemd/system')
ENGINES = ('docker.service', 'docker.socket', 'containerd.service')
GATE = CONFIG/'runtime-bootstrap.ready'
MARKER = CONFIG/'runtime-storage.configured'
DAEMON = Path('/etc/docker/daemon.json')
CONTAINERD = Path('/etc/containerd/config.toml')
LOCAL = Path('/usr/local/bin')
GUARD = ROOT/'scripts/storage-guard.sh'
POLICIES = ('docker-af-alg-deny', 'docker-af-vsock-deny')
RUNTIME = {'path': '/usr/local/bin/runsc', 'runtimeArgs': ['--platform=systrap']}
DEBIAN_SYSLOG = Path('/usr/lib/systemd/journald.conf.d/syslog.conf')
DEBIAN_PIN = 'ee200674b7f89baf8f543ec2a6df954395577b8724a99ab6a99acf3c11ddc344'
LOCAL_SYSLOG = Path('/etc/systemd/journald.conf.d/syslog.conf')
NO_FORWARD = b'[Journal]\nForwardToSyslog=no\n'
REVIEW_GATE = (b'[Unit]\nConditionPathIsDirectory=|/run/doxentriq-engine-trial\n'
               b'ConditionPathIsDirectory=|/etc/autosoft/owner-engine-enabled\n')


class Refused(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Refused(message)


def command(*args, timeout=120, quiet_errors=False):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    require(result.returncode == 0 and not (quiet_errors and result.stderr),
            f'{Path(args[0]).name} failed during the engine phase.')
    return result.stdout


def protected(path, directory=False):
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and not info.st_uid and not info.st_mode & 0o022,
                f'Unprotected directory {parent}.')
    info = path.lstat()
    kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    require(kind and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o7022,
            f'Unprotected engine input {path}.')
    return info


def absent(path):
    require(not os.path.lexists(path), f'Preserve existing path {path} for IT review.')
    for parent in path.parents:
        if os.path.lexists(parent):
            protected(parent, True)
            break


def read(path, maximum=1024**2):
    info = protected(path)
    require(info.st_size <= maximum, f'Excessive engine input {path}.')
    return path.read_bytes()


def exclusive(path, value, mode=0o600):
    absent(path)
    if not path.parent.exists():
        path.parent.mkdir(mode=0o755)
    protected(path.parent, True)
    with path.open('xb') as stream:
        stream.write(value.encode() if isinstance(value, str) else value)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())
    files.sync_directory(path.parent)


def module(path):
    protected(path)
    return runpy.run_path(str(path))


def shell(program, *, check_storage=True):
    # Fixed functions only, with the verified checkout passed as a positional argument.
    prefix = ('set -Eeuo pipefail; umask 077; source "$1/lib.sh"; '
              'source "$1/install-runtime-gate.sh"; ')
    if check_storage:
        prefix += 'load_installation; export DOCKER_CONFIG=/etc/autosoft/engine/client; '
    return command('/bin/bash', '-p', '-c', prefix + program, 'engine', str(tools))


def docker_group(fresh):
    result = subprocess.run(['getent', 'group', 'docker'], capture_output=True, timeout=10)
    if fresh:
        require(result.returncode == 2 and not result.stdout, 'A preexisting Docker group requires review.')
        return
    row = re.fullmatch(rb'docker:[^:\n]*:([1-9][0-9]*):\n', result.stdout)
    require(not result.returncode and row, 'The Docker group must have no members.')
    require(not any(line.split(b':')[3] == row[1] for line in command('getent', 'passwd').splitlines()),
            'The Docker group must not be a primary account group.')
    require(re.fullmatch(rb'docker:[!*][^:\n]*::\n', command('getent', 'gshadow', 'docker')),
            'The Docker group must be locked and have no administrators.')


def unit_property(unit, name):
    return command('systemctl', 'show', '--property=' + name, '--value', '--', unit).decode().strip()


def check_gate(unit, *, ready):
    directory = UNITS/(unit + '.d')
    protected(directory, True)
    names = {'autosoft-bootstrap.conf'}
    if ready:
        names.add('autosoft-storage.conf')
        names.add('owner-engine.conf')
        if unit == 'docker.service':
            names.add('autosoft-builds.conf')
    require({p.name for p in directory.iterdir()} == names, f'Unexpected overrides for {unit}.')
    require(read(directory/'autosoft-bootstrap.conf') ==
            b'[Unit]\nConditionPathExists=/etc/autosoft/runtime-bootstrap.ready\n',
            f'Missing startup gate for {unit}.')


def exclusive_inputs(gated):
    for path in (GATE, MARKER, ROOT, CONFIG/'runtime-installed.json', DAEMON.parent, CONTAINERD.parent,
                 CONFIG/'owner-engine-enabled',
                 LOCAL/'runsc', LOCAL/'containerd-shim-runsc-v1', LOCAL/'gvisor-bin',
                 data/'docker', data/'containerd', data/'journal', data/'runtime',
                 Path('/var/lib/docker'), Path('/var/lib/containerd'), Path('/run/docker'),
                 Path('/run/docker.sock'), Path('/run/docker.pid'), Path('/run/containerd'),
                 Path('/run/containerd.pid'), Path('/etc/rsyslog.d/00-autosoft.conf')):
        absent(path)
    require(not list(CONFIG.glob('runtime-bootstrap.closed.*')), 'A prior runtime closure needs inspection.')
    for path in expected:
        if not path.name.startswith('autosoft-storage.'):
            absent(path)
    for unit in (*ENGINES, builds_unit, 'var-log-journal.mount'):
        for base in (UNITS, VENDOR, Path('/run/systemd/system'), Path('/usr/local/lib/systemd/system')):
            installed = gated and unit in ENGINES
            if not (installed and base == VENDOR):
                absent(base/unit)
            if installed and base == UNITS:
                check_gate(unit, ready=False)
            else:
                absent(base/(unit+'.d'))
        require(unit_property(unit, 'ActiveState') == 'inactive', f'{unit} is already in use.')
        if unit in ENGINES and not gated:
            require(unit_property(unit, 'LoadState') == 'not-found', f'{unit} is already configured.')
    for name in engine['SUPPORT'] | engine['EXECUTABLES']:
        path = Path('/')/name
        if gated:
            mode = 0o755 if name in engine['EXECUTABLES'] else 0o644
            require(stat.S_IMODE(protected(path).st_mode) == mode, f'Engine payload mode differs at {path}.')
        else:
            absent(path)
    protected(LOCAL, True)
    journal = Path('/var/log/journal')
    if os.path.lexists(journal):
        info = journal.lstat()
        require(stat.S_ISDIR(info.st_mode) and not info.st_uid and not info.st_mode & 0o022
                and not journal.is_mount(), 'Existing journal mount or permissions require review.')
    docker_group(True)
    if selinux:
        current = command('semodule', '-lfull').decode().splitlines()
        require(not any(set(row.split()) & set(POLICIES) for row in current), 'Engine SELinux policy already exists.')
        labels = command('semanage', 'fcontext', '-l', '-C').decode()
        require(not any(str(data/name) in labels for name in ('docker','containerd','journal')),
                'Existing engine security contexts require review.')


def engine_labels(install):
    if not selinux:
        return
    policies = [Path('/usr/share/doxentriq-engine/selinux')/(name+'.cil') for name in POLICIES]
    paths = [Path('/')/name for name in sorted(engine['EXECUTABLES'] | {engine['LIBRARY']})]
    paths.extend([VENDOR/name for name in ENGINES] + policies)
    if install:
        command('semodule', '-i', policies[0], '-i', policies[1])
        command('restorecon', *paths)
        for name in ('docker', 'containerd'):
            command('semanage', 'fcontext', '-a', '-e', '/var/lib/'+name, data/name)
        command('restorecon', '-R', data/'docker', data/'containerd')
    command('matchpathcon', '-V', *paths, data/'docker', data/'containerd')
    rows = [line.split() for line in command('semodule', '-lfull').decode().splitlines()]
    require(all(rows.count(['400', name, 'cil']) == 1 for name in POLICIES),
            'Required SELinux deny policies are unavailable.')


def check_runc():
    # The installer has authenticated the bytes at this fixed system path.
    # An ELF header alone cannot prove the guest loader can resolve its libraries.
    path = '/usr/bin/runc'
    require(stat.S_IMODE(protected(Path(path)).st_mode) == 0o755, 'Installed runc permissions differ.')
    try:
        raw = command(path, '--version', timeout=10, quiet_errors=True)
    except (Refused, OSError, subprocess.SubprocessError):
        raise Refused('Installed runc failed its version check. Check the engine build against '
                      'this OS, glibc and libseccomp.') from None
    require(0 < len(raw) <= 4096 and re.fullmatch(rb'[ -~\n]+', raw), 'Invalid runc version output.')
    lines = raw.splitlines()
    require(re.fullmatch(rb'runc version [!-~][ -~]*', lines[0]), 'Missing installed runc version.')
    seccomp = [line for line in lines if line.lstrip().startswith(b'libseccomp')]
    require(len(seccomp) == 1 and re.fullmatch(rb'libseccomp: [1-9][0-9]*\.[0-9]+\.[0-9]+', seccomp[0]),
            'Installed runc must report a usable libseccomp version.')


def containerd_config(data, version):
    require(type(version) is int and version in (3, 4), 'Unsupported containerd configuration version.')
    return (f'version = {version}\nroot = "{data}/containerd"\nstate = "/run/containerd"\n'
            'imports = []\n[grpc]\naddress = "/run/containerd/containerd.sock"\n').encode()


def configure_daemons():
    raw = command('/usr/bin/containerd', 'config', 'default', quiet_errors=True)
    desired = containerd_config(data, tomllib.loads(raw.decode()).get('version'))
    exclusive(CONTAINERD, desired)
    dumped = command('/usr/bin/containerd', '--config', CONTAINERD, 'config', 'dump', quiet_errors=True)
    actual = tomllib.loads(dumped.decode())
    target = tomllib.loads(desired.decode())
    require(all(actual.get(key) == target[key] for key in ('version', 'root', 'state'))
            and actual.get('grpc', {}).get('address') == target['grpc']['address']
            and actual.get('imports', []) in ([], ['/etc/containerd/conf.d/*.toml'])
            and read(CONTAINERD) == desired, 'Containerd configuration readback differs.')
    exclusive(DAEMON, json.dumps(daemon))
    command('/usr/local/bin/runsc', 'install', '--runtime=runsc', '--', '--platform=systrap')
    command('/usr/bin/dockerd', '--validate', '--config-file=/etc/docker/daemon.json')
    command('/usr/bin/docker', 'compose', 'version')
    exclusive(MARKER, b'')


def engine_config(data, selinux):
    result = {'data-root': str(data/'docker'), 'live-restore': False, 'log-driver': 'journald',
              'log-opts': {'tag': 'autosoft/{{.Name}}'}}
    if selinux:
        result['selinux-enabled'] = True
    return result


def check_engine_security():
    if selinux:
        options = json.loads(command('/usr/bin/docker', 'info', '--format', '{{json .SecurityOptions}}'))
        require(type(options) is list and all(type(value) is str for value in options)
                and options.count('name=selinux') == 1, 'Docker must report active SELinux isolation.')


def check_configs():
    require({p.name for p in CONTAINERD.parent.iterdir()} == {'config.toml'},
            'Unreviewed containerd configuration directory contents.')
    raw = read(CONTAINERD)
    require(raw == containerd_config(data, tomllib.loads(raw.decode()).get('version')),
            'Containerd configuration differs.')
    current = host['json_object'](read(DAEMON))
    require(current == dict(daemon, runtimes={'runsc': RUNTIME})
            and ('selinux-enabled' not in daemon or current['selinux-enabled'] is True),
            'Docker settings or runtime registration differ.')
    require(read(MARKER) == b'', 'The engine configuration checkpoint differs.')
    for path, content in expected.items():
        require(read(path) == content, f'System configuration differs at {path}.')
    for unit in ENGINES:
        check_gate(unit, ready=True)
    for name in ('storage-guard.sh', 'lib.sh'):
        require(read(ROOT/'scripts'/name) == read(tools/name), 'Persistent engine guard differs.')
    require(not any((ROOT/'client').iterdir()), 'Unexpected Docker client settings.')
    b._layout.builds_proof(builds, command=lambda args: command(*args).decode())
    command('/bin/bash', '-p', GUARD)


def check_journal_settings(mode):
    # Debian 13's specific vendor drop-in sorts after autosoft.conf. Shadow
    # that one filename locally, preserving the original package-owned file.
    override = os.path.lexists(DEBIAN_SYSLOG)
    if override:
        require(hashlib.sha256(read(DEBIAN_SYSLOG, 65536)).hexdigest() == DEBIAN_PIN,
                'Unexpected vendor syslog settings. Preserve the journal configuration for IT.')
        if mode in ('verify', 'verify-stopped'):
            require(read(LOCAL_SYSLOG) == NO_FORWARD, 'The Debian syslog override differs.')
        else:
            absent(LOCAL_SYSLOG)
    else:
        absent(LOCAL_SYSLOG)
    for path in [Path(name) for name in host['JOURNAL_MAIN']] + [
            file for name in host['JOURNAL_DIRS'] for file in Path(name).glob('*.conf')]:
        if os.path.lexists(path) and path != DEBIAN_SYSLOG:
            require(path.name != 'syslog.conf' or path == LOCAL_SYSLOG, 'Unexpected syslog override.')
            try:
                host['journal_assignments'](read(path, 65536))
            except ValueError:
                raise Refused('A journal setting conflicts with encrypted seven-day logging.') from None
    if override:
        expected[LOCAL_SYSLOG] = NO_FORWARD


def check_units(live):
    flush = 'systemd-journal-flush.service'
    vendor = VENDOR/'service.d/10-timeout-abort.conf'

    def dependencies(value):
        names = value.split()
        quoted = json.dumps(builds_unit)
        require(names.count(builds_unit) + names.count(quoted) <= 1, 'Duplicate build mount dependency.')
        return {builds_unit if name == quoted else name for name in names}

    for unit in (*ENGINES, flush):
        fields = host['UNITS'][unit]
        raw = command('systemctl', 'show', *['--property='+name for name in fields], '--', unit)
        state = host['unit_value'](unit, raw)
        required = dependencies(state['Requires'])
        after = dependencies(state['After'])
        dropins = state['DropInPaths'].split()
        directory = UNITS/(unit+'.d')
        expected = {str(directory/'autosoft.conf')} if unit == flush else {str(p) for p in directory.iterdir()}
        if unit.endswith('.service') and str(vendor) in dropins:
            lines = [line.strip() for line in read(vendor, 16384).decode().splitlines()]
            require([line for line in lines if line and not line.startswith(('#', ';'))]
                    == ['[Service]', 'TimeoutStopFailureMode=abort'], 'Unrecognized global service policy.')
            expected.add(str(vendor))
        require(state['LoadState'] == 'loaded' and state['NeedDaemonReload'] == 'no'
                and len(dropins) == len(expected) and set(dropins) == expected
                and 'var-log-journal.mount' in required & after,
                f'Effective systemd storage dependencies differ for {unit}.')
        if unit == flush:
            continue
        require(state['ActiveState'] == ('active' if live else 'inactive')
                and r'systemd-cryptsetup@autosoft\x2ddata.service' in after
                and str(data) in state['RequiresMountsFor'].split(),
                f'Effective encrypted mount or activity differs for {unit}.')
        if unit == 'docker.socket':
            if live:
                host['validate_socket'](str(data), state)
            continue
        pre = state['ExecStartPre']
        records = re.findall(r'\{ [^{}]+ \}', pre)
        expected_commands = [('/bin/bash', '/bin/bash '+str(GUARD), 'no')]
        if unit == 'containerd.service':
            expected_commands.insert(0, ('/sbin/modprobe', '/sbin/modprobe overlay', 'yes'))
        require(' '.join(records) == pre and len(records) == len(expected_commands),
                f'Unexpected pre-start commands for {unit}.')
        for record, approved in zip(records, expected_commands):
            pairs = [part.strip().split('=', 1) for part in record[2:-2].split(' ; ')]
            require(all(len(row) == 2 for row in pairs) and len({row[0] for row in pairs}) == len(pairs),
                    f'Ambiguous pre-start command for {unit}.')
            fields = dict(pairs)
            require((fields.get('path'), fields.get('argv[]'), fields.get('ignore_errors')) == approved,
                    f'Unconfirmed pre-start command for {unit}.')
        if unit == 'docker.service':
            require(builds_unit in required & after, 'Docker must wait for the bounded build mount.')
        if live:
            pid = int(state['MainPID'])
            require(state['SubState'] == 'running' and pid > 1 and state['ControlPID'] == '0',
                    f'Engine service {unit} is unavailable.')
            host['daemon_arguments'](unit, Path(f'/proc/{pid}/cmdline').read_bytes())
            program = '/usr/bin/dockerd' if unit == 'docker.service' else '/usr/bin/containerd'
            require(Path(f'/proc/{pid}/exe').samefile(program), 'Unexpected running engine executable.')
            require(unit_property(unit, 'UnitFileState') == 'enabled', f'{unit} will not start on reboot.')
    for unit in (builds_unit, 'var-log-journal.mount'):
        require(unit_property(unit, 'ActiveState') == 'active' and unit_property(unit, 'UnitFileState') == 'enabled',
                f'Encrypted runtime dependency {unit} must be active and enabled.')


def check_stopped_installation():
    # This path must never query Docker, which could wake a stopped service.
    absent(CONFIG/'owner-engine-enabled')
    absent(Path('/run/doxentriq-engine-trial'))
    require(not list(CONFIG.glob('runtime-bootstrap.closed.*')), 'A prior gate closure needs IT inspection.')
    containers = data/'docker/containers'
    require(protected(containers, True).st_dev == data.stat().st_dev and not any(containers.iterdir()),
            'Unexpected container inventory. Recovery must not restart workloads.')
    for unit in ENGINES:
        timestamp = 'ActiveEnterTimestampMonotonic' if unit == 'docker.socket' else 'ExecMainStartTimestampMonotonic'
        fragment = Path(unit_property(unit, 'FragmentPath'))
        require(fragment.is_absolute() and fragment.resolve(strict=True) == VENDOR/unit
                and unit_property(unit, timestamp) == '0' and not unit_property(unit, 'Job'),
                f'Unexpected unit source or prior activity for {unit}.')
        if unit != 'docker.socket':
            require(unit_property(unit, 'UnitFileState') == 'enabled', f'Incomplete enablement for {unit}.')


def verify(*, live=True):
    require(read(GATE) == b'encrypted-runtime-bootstrap-v1\n', 'Runtime readiness marker differs.')
    docker_group(False)
    engine_labels(False)
    scope = LOCAL/'gvisor-bin'
    names = {Path(name).name for name in payloads if '/' in name}
    if names:
        protected(scope, True)
        require({p.name for p in scope.iterdir()} == names, 'Unexpected gVisor companion files.')
    else:
        absent(scope)
    for name, blob in payloads.items():
        path = LOCAL/name
        require(stat.S_IMODE(protected(path).st_mode) == 0o755 and read(path, len(blob)) == blob,
                f'Installed runtime differs at {path}.')
    check_configs()
    # Do not contact a socket if verification would activate its service.
    check_units(live)
    check_runc()
    if not live:
        check_stopped_installation()
        return
    shell('verify_runtime_storage')
    require(command('/usr/bin/docker', 'info', '--format', '{{.CgroupDriver}}').strip() == b'systemd',
            'Docker must use systemd cgroups.')
    check_engine_security()


def activate():
    exclusive_inputs(True)
    check_runc()
    command('groupadd', '--system', 'docker')
    docker_group(False)
    for path in (ROOT, ROOT/'scripts', ROOT/'client', data/'docker', data/'containerd', data/'runtime', builds):
        files.mkdir(path)
    (data/'runtime').chmod(0o755)
    for name in ('storage-guard.sh', 'lib.sh'):
        exclusive(ROOT/'scripts'/name, read(tools/name))
    engine_labels(True)
    b._layout._place_runtime_files(LOCAL, payloads)
    configure_daemons()
    if LOCAL_SYSLOG in expected:
        exclusive(LOCAL_SYSLOG, NO_FORWARD, 0o644)
    # The existing journal/foundation renderers normally support updates.
    # This first-install phase admits only exclusive creations.
    b.write = exclusive
    b.journal(data, ROOT)
    b.foundation(data, ROOT)
    for unit in ('containerd.service', 'docker.socket'):
        path = UNITS/(unit+'.d')/'autosoft-storage.conf'
        exclusive(path, expected[path], 0o644)
    for unit in ENGINES:
        exclusive(UNITS/(unit+'.d')/'owner-engine.conf', REVIEW_GATE, 0o644)
    if selinux:
        command('restorecon', '-R', ROOT, CONTAINERD.parent, DAEMON.parent)
        command('restorecon', *expected)
    command('systemctl', 'daemon-reload')
    check_configs()
    check_units(False)
    try:
        shell('complete_runtime_gate /etc/autosoft /etc/systemd/system "$DATA_DIR" '
              '/etc/autosoft/engine/scripts/storage-guard.sh')
        command('systemctl', 'enable', '--now', 'containerd', 'docker')
        verify()
    except BaseException:
        # A lost mount can itself be the reason startup failed. Neither
        # containment action may depend on reopening that mount.
        try:
            shell('close_runtime_gate /etc/autosoft', check_storage=False)
        finally:
            shell('stop_gated_runtime_units', check_storage=False)
        raise


def initialize(directory, mode, pin=None):
    global tools, engine, host, b, files, data, builds, builds_unit, expected, daemon, selinux, payloads
    tools = Path(directory)
    owner = module(tools/'owner_storage.py')
    for name in ('lib.sh', 'storage-guard.sh', 'install-runtime-gate.sh'):
        protected(tools/name)
    host = module(tools.parent/'deploy/installer/company_infrastructure_host.py')
    engine = module(tools/'owner_engine.py')
    b = owner['helper']()
    files = b._identity.C.NativeFiles()
    observed = owner['status'](b, files)
    require(observed['state'] == 'ready', 'Prepare and unlock encrypted owner storage first.')
    data = Path(observed['proposal']['data_dir'])
    builds = data/'runtime/builds'
    builds_unit = command('systemd-escape', '--path', '--suffix=mount', builds).decode().strip()
    require(len(Path('/proc/swaps').read_text().splitlines()) == 1 and not any(
        len(row) >= 3 and row[2] == 'swap' for row in
        (line.partition('#')[0].split() for line in Path('/etc/fstab').read_text().splitlines())),
        'Disable swap and review boot configuration with IT before engine installation.')
    selinux = Path('/sys/fs/selinux/enforce').exists()
    if selinux or Path('/etc/rocky-release').exists():
        require(selinux and command('getenforce').strip() == b'Enforcing', 'SELinux must remain enforcing.')
    expected = {Path(path): value for path, value in host['expected_files'](str(data), str(ROOT)).items()}
    for unit in ENGINES:
        expected[UNITS/(unit+'.d')/'owner-engine.conf'] = REVIEW_GATE
    expected[UNITS/builds_unit] = (
        f'[Unit]\nDescription=Bounded ephemeral generated build workspace\nRequiresMountsFor={data}\n'
        f'Before=docker.service\n[Mount]\nWhat=tmpfs\nWhere={builds}\nType=tmpfs\n'
        'Options=size=2G,mode=0700,uid=10001,gid=10001,nosuid,nodev\n[Install]\nWantedBy=multi-user.target\n').encode()
    expected[UNITS/'docker.service.d/autosoft-builds.conf'] = (
        f'[Unit]\nRequires={builds_unit}\nAfter={builds_unit}\n').encode()
    daemon = engine_config(data, selinux)
    check_journal_settings(mode)
    if mode in ('activate', 'verify', 'verify-stopped'):
        archive = data/'engine-bundle/gvisor.tar.zstd'
        require(protected(archive).st_dev == data.stat().st_dev, 'Runtime archive outside encrypted storage.')
        payloads = b._layout.validate_runtime_archive(archive, expected_sha512=pin)


def main(directory, mode, pin=None):
    require(os.geteuid() == os.getegid() == 0 and sys.flags.isolated and sys.dont_write_bytecode,
            'Use the trusted installer from a root session.')
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', LANG='C', TZ='UTC', HOME='/',
                      DOCKER_CONFIG=str(ROOT/'client'), DOCKER_HOST='unix:///run/docker.sock')
    initialize(directory, mode, pin)
    if mode in ('preflight', 'close-gate'):
        exclusive_inputs(False)
        if mode == 'close-gate':
            shell('prepare_runtime_gate /etc/autosoft /etc/systemd/system')
            for unit in ENGINES:
                check_gate(unit, ready=False)
    elif mode == 'activate':
        activate()
    elif mode in ('verify', 'verify-stopped'):
        verify(live=mode == 'verify')
    else:
        raise Refused('Unknown engine phase.')
    print('Owner engine phase complete:', mode)


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        frame = traceback.extract_tb(error.__traceback__)[-1]
        issue = str(error) if isinstance(error, Refused) else f'{type(error).__name__} in {frame.name} at line {frame.lineno}.'
        sys.exit(f'Engine phase stopped. {issue} Preserve all files for IT inspection.')
OWNER_ENGINE
