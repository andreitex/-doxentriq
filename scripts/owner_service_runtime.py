"""Fixed private database containers for the trusted installation runner.

The caller supplies a protected Docker client, exact approved manifest IDs
and existing, exclusive internal networks. No application or model input.
The caller owns release verification, the installation lock and health checks.
Persist the checked ID after create() and before any start() or resume().
Only use after the runtime preflight. There is no fallback to another runtime.
"""
from collections.abc import Mapping
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import time
from types import SimpleNamespace


_NETWORKS = {'mysql': 'database', 'redis': 'cache', 'rabbitmq': 'queue'}
_MEMORY = {'mysql': 2048, 'redis': 768, 'rabbitmq': 1024}
# Do not invoke the image's module-discovery loop. Keep its restrictive
# file creation mask for AOF files and ACL SAVE. No user arguments.
_REDIS_START = 'umask 077 && exec /usr/local/bin/redis-server /etc/autosoft/redis/redis.conf'
_MOUNTS = {
    'mysql': {
        'mysql': '/var/lib/mysql', 'mysql-keyring': '/var/lib/mysql-keyring',
        'config/mysql.cnf': '/etc/mysql/conf.d/autosoft.cnf',
        'config/mysqld.my': '/usr/sbin/mysqld.my',
        'config/component_keyring_file.cnf': '/usr/lib64/mysql/plugin/component_keyring_file.cnf',
        'config/mysql-init.sql': '/docker-entrypoint-initdb.d/01-autosoft.sql',
        'secrets/mysql': '/run/secrets',
    },
    'redis': {'redis': '/data', 'config/redis': '/etc/autosoft/redis'},
    'rabbitmq': {
        'rabbitmq': '/var/lib/rabbitmq',
        'config/rabbitmq.conf': '/etc/rabbitmq/rabbitmq.conf',
        'config/rabbitmq-definitions.json': '/etc/rabbitmq/definitions.json',
    },
}
_WRITE = {'mysql', 'mysql-keyring', 'redis', 'rabbitmq'}
_LABEL = 'io.doxentriq.data-service'
_ID = re.compile('[a-f0-9]{64}')


def _require(ok):
    if not ok:
        raise ValueError('Private service configuration changed. Keep service data for IT review.')


def _reply_id(raw):
    _require(type(raw) is bytes and len(raw) in (64, 65))
    value = raw.decode('ascii').removesuffix('\n')
    _require(_ID.fullmatch(value) and value != '0'*64)
    return value


class Runtime:
    def __init__(self, data, images, networks, docker, guard):
        self.data = Path(data)
        _require(self.data.is_absolute() and self.data.resolve(strict=True) == self.data
                 and not any(c in str(self.data) for c in ',:\r\n'))
        _require(set(images) == set(_NETWORKS) and len(set(images.values())) == 3
                 and all(re.fullmatch('sha256:[a-f0-9]{64}', v) and v != 'sha256:' + '0'*64
                         for v in images.values()))
        _require(set(networks) == set(_NETWORKS.values()) and len(set(networks.values())) == 3
                 and all(_ID.fullmatch(value) and value != '0'*64 for value in networks.values()))
        self.images, self.networks = dict(images), dict(networks)
        self.docker, self.guard = docker, guard
        # Only the verified local factory may select the Rocky runsc policy.
        self._rocky_runsc = False

    def _inspect(self, kind, value):
        raw = self.docker(kind, 'inspect', value)
        _require(type(raw) is bytes and 0 < len(raw) <= 1 << 20)
        rows = json.loads(raw)
        _require(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict)
        return rows[0]

    def _container(self, role, cid):
        _require(type(role) is str and role in _NETWORKS and type(cid) is str
                 and _ID.fullmatch(cid) and cid != '0'*64)
        row = self._inspect('container', cid)
        _require(row.get('Id') == cid and row.get('Name') == '/' + role
                 and type(row.get('Config')) is dict and type(row['Config'].get('Labels')) is dict
                 and row['Config']['Labels'].get(_LABEL) == role
                 and type(row.get('State')) is dict and type(row['State'].get('Running')) is bool)
        return row

    def _network_row(self, role):
        nid = self.networks[_NETWORKS[role]]
        net = self._inspect('network', nid)
        _require(net['Id'] == nid and net['Internal'] is True and net['Driver'] == 'bridge'
                 and not net.get('Ingress') and not net.get('EnableIPv6'))
        _require(re.fullmatch('[a-z][a-z0-9_-]{1,61}', net['Name']))
        return net

    def _network(self, role):
        return self._network_row(role)['Name']

    def verify_networks(self, active):
        """Check exclusive network membership during the private data phase."""
        _require(isinstance(active, Mapping))
        active = dict(active)
        _require(active.keys() <= _NETWORKS.keys() and all(
            type(cid) is str and _ID.fullmatch(cid) and cid != '0'*64 for cid in active.values())
            and len(set(active.values())) == len(active))
        names = set()
        for role in _NETWORKS:
            net = self._network_row(role)
            _require(net['Scope'] == 'local' and net['EnableIPv4'] is True
                     and net['EnableIPv6'] is False and net['Ingress'] is False and net['Name'] not in names)
            names.add(net['Name'])
            members = net['Containers']
            expected = {active[role]} if role in active else set()
            _require((members is None and not expected) or (type(members) is dict and members.keys() == expected))

    def _mounts(self, role):
        mounts = {}
        for rel, target in {**_MOUNTS[role], 'tls/' + role: '/etc/autosoft/tls'}.items():
            src = self.data / rel
            _require(src.resolve(strict=True) == src)
            info = src.lstat()
            directory = not rel.startswith('config/') or rel == 'config/redis'
            _require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
            _require(info.st_dev == self.data.stat().st_dev and not info.st_mode & 0o022)
            mounts[str(src)] = (target, rel in _WRITE)
        return mounts

    @staticmethod
    def _temporary(role):
        limits = {'/tmp': 128 if role == 'mysql' else 64}
        if role == 'mysql':
            limits['/run/mysqld'] = 16
        if role == 'rabbitmq':
            limits['/var/log/rabbitmq'] = 64
        return {key: f'rw,noexec,nosuid,nodev,size={value}m,uid=999,gid=999,mode=0700'
                for key, value in limits.items()}

    def check(self, role, cid, *, running):
        row = self._container(role, cid)
        network = self._network(role)
        h, cfg = row['HostConfig'], row['Config']
        _require(row['Image'] == self.images[role] and cfg['Hostname'] == role and cfg['User'] == '999:999')
        if role == 'redis':
            _require(cfg.get('Entrypoint') == ['/bin/sh'] and cfg.get('Cmd') == ['-ec', _REDIS_START]
                     and row.get('Path') == '/bin/sh' and row.get('Args') == ['-ec', _REDIS_START])
        extra = ['label=disable'] if self._rocky_runsc else []
        if self._rocky_runsc:
            # Docker removes the process label but reserves its highest category
            # pair on the mount. Do not accept an empty or arbitrary mount label.
            _require(row.get('ProcessLabel') == '' and
                     row.get('MountLabel') == 'system_u:object_r:container_file_t:s0:c1022,c1023')
        _require(h['Runtime'] == 'runsc' and h['NetworkMode'] == network and not h['PortBindings']
                 and not h['PublishAllPorts'] and not h['Privileged'] and h['ReadonlyRootfs']
                 and h['CapDrop'] == ['ALL'] and not h['CapAdd'] and not h['Devices'] and not h['VolumesFrom']
                 and h['SecurityOpt'] in (['no-new-privileges', *extra], ['no-new-privileges:true', *extra])
                 and h['IpcMode'] == 'private' and not h['PidMode'] and not h['UTSMode']
                 and h['RestartPolicy']['Name'] == 'no' and h['PidsLimit'] == 512
                 and h['Memory'] == _MEMORY[role] << 20 and h['NanoCpus'] == 2 * 10**9
                 and h['Tmpfs'] == self._temporary(role))
        _require(h['LogConfig'] == {'Type': 'journald', 'Config': {'tag': 'doxentriq/' + role}})
        _require(all(x['Destination'] in h['Tmpfs'] for x in row['Mounts'] if x['Type'] == 'tmpfs'))
        binds = [x for x in row['Mounts'] if x['Type'] == 'bind']
        expected = self._mounts(role)
        _require(len(binds) == len(expected) and all(x['Type'] in ('bind','tmpfs') for x in row['Mounts'])
                 and {x['Source']: (x['Destination'], x['RW']) for x in binds} == expected)
        _require(row['State']['Running'] is running)
        _require(all(row['State'].get(key) is False for key in ('Paused', 'Restarting', 'Dead')))
        endpoints = row['NetworkSettings']['Networks']
        _require(set(endpoints) == {network})
        endpoint = endpoints[network]
        _require(not endpoint.get('NetworkID') or endpoint['NetworkID'] == self.networks[_NETWORKS[role]])
        if running:
            _require(endpoint['NetworkID'] == self.networks[_NETWORKS[role]] and endpoint['IPAddress'])
            return endpoint['IPAddress']

    def create(self, role):
        """Return the inspected ID without starting the new service."""
        _require(type(role) is str and role in _NETWORKS and self.guard() is None)
        network = self._network(role)
        args = ['create', '--pull=never', '--runtime=runsc', '--name=' + role, '--hostname=' + role,
                '--label=' + _LABEL + '=' + role, '--network=' + network, '--user=999:999',
                '--read-only', '--restart=no', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                '--cpus=2', '--ipc=private', '--pids-limit=512', '--memory=' + str(_MEMORY[role]) + 'm',
                '--log-driver=journald', '--log-opt=tag=doxentriq/' + role]
        if self._rocky_runsc:
            args.append('--security-opt=label=disable')
        for target, options in self._temporary(role).items():
            args.extend(['--tmpfs', target + ':' + options])
        for src, (target, writable) in self._mounts(role).items():
            args.extend(['--mount', f'type=bind,src={src},dst={target}' + ('' if writable else ',readonly')])
        if role == 'mysql':
            args.extend(['--env', 'MYSQL_ROOT_PASSWORD_FILE=/run/secrets/mysql-root',
                         '--env', 'MYSQL_ROOT_HOST=localhost'])
        if role == 'redis':
            args.extend(['--entrypoint', '/bin/sh', self.images[role], '-ec', _REDIS_START])
        else:
            args.append(self.images[role])
        cid = _reply_id(self.docker(*args))
        self.check(role, cid, running=False)
        return cid

    def start(self, role, cid):
        _require(self.guard() is None)
        self.check(role, cid, running=False)
        _require(_reply_id(self.docker('start', cid)) == cid)
        self.check(role, cid, running=True)

    def resume(self, role, cid):
        self.start(role, cid)

    def stop(self, role, cid):
        """Contain the recorded service even when its launch checks no longer pass."""
        if not self._container(role, cid)['State']['Running']:
            return
        # The trusted client bounds the wait. Do not have Docker force-kill a database.
        raw = self.docker('stop', '--timeout=-1', cid)
        _require(self._container(role, cid)['State']['Running'] is False)
        _require(_reply_id(raw) == cid)


_DOCKER = ('/usr/bin/docker', '--host=unix:///run/docker.sock', '--config=/etc/autosoft/engine/client')
_FAILURE = ('Private service verification or command failed. Preserve the data and inspect the service '
            'state before any further action.')


def _output(process, limit, deadline):
    raw = bytearray()
    try:
        with process.stdout as stream, selectors.DefaultSelector() as selector:
            selector.register(stream, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                _require(left > 0 and selector.select(left))
                chunk = os.read(stream.fileno(), min(65536, limit + 1 - len(raw)))
                if not chunk:
                    break
                raw.extend(chunk)
                _require(len(raw) <= limit)
        left = deadline - time.monotonic()
        _require(left > 0 and process.wait(timeout=left) == 0)
        return bytes(raw)
    finally:
        if process.poll() is None:
            # Terminate only our client. Docker's graceful stop retains --timeout=-1.
            process.kill()
            process.wait(timeout=5)


def local_runtime(data, images, networks, host, engine, inventory, guard):
    """Bind the checked service operations to the verified local daemon under the installer lock."""
    def unchanged():
        _require(host.lock_fd == fd and os.path.samestat(os.fstat(fd), engine.HOST.lstat())
                 and inventory.daemon() == proof)

    def verify_engine():
        unchanged()
        _require(engine.require_service_runtime(host) is None)
        options = engine.runsc_security_options(host)
        os_id = host.platform['osId']
        _require(os_id in ('debian', 'rocky') and type(options) is tuple
                 and options == (('label=disable',) if os_id == 'rocky' else ()))
        unchanged()
        return options

    def docker(*args):
        # Only Runtime builds argv. Never expose a raw command callback to the caller.
        read = args[:2] in (('container', 'inspect'), ('network', 'inspect'))
        if read:
            unchanged()
        else:
            _require(args[0] in ('create', 'start', 'stop'))
            if args[0] != 'stop':
                _require(guard() is None)
            _require(verify_engine() == selected)
        deadline = time.monotonic() + (20 if read else 120)
        process = subprocess.Popen([*_DOCKER, *args], cwd='/', env=engine.ENV, shell=False,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   pass_fds=(fd,), start_new_session=True, bufsize=0)
        raw = _output(process, (1 << 20) if read else 65, deadline)
        unchanged()
        return raw

    def checked(method):
        def invoke(*args, **kwargs):
            try:
                _require(verify_engine() == selected)
                return method(*args, **kwargs)
            except Exception:
                # Neither command output, raw inspect JSON nor guard errors belong in logs.
                raise ValueError(_FAILURE) from None
        return invoke

    try:
        _require(type(host) is engine.Installer and callable(guard))
        fd = host.lock_fd
        _require(type(fd) is int and fd > 2 and stat.S_ISDIR(os.fstat(fd).st_mode))
        proof = inventory.daemon()
        _require(type(proof) is tuple and len(proof) == 2 and type(proof[0]) is int and proof[0] > 1
                 and type(proof[1]) is dict and proof[1])
        proof = proof[0], proof[1].copy()
        selected = verify_engine()
        runtime = Runtime(data, images, networks, docker, guard)
        runtime._rocky_runsc = selected == ('label=disable',)
        return SimpleNamespace(create=checked(runtime.create), start=checked(runtime.start),
                               resume=checked(runtime.resume), stop=checked(runtime.stop),
                               check=checked(runtime.check), verify_networks=checked(runtime.verify_networks))
    except Exception:
        raise ValueError(_FAILURE) from None
