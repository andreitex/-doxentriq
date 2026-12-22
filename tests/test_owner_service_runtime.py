"""Verify fixed service creation, startup, restart and containment against an in-memory Docker client."""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('owner_service_runtime', ROOT/'scripts/owner_service_runtime.py')
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)

NETWORK = {'mysql':'database', 'redis':'cache', 'rabbitmq':'queue'}
NETWORKS = {name:str(i)*64 for i, name in enumerate(NETWORK.values(), 1)}
IMAGES = {role:'sha256:'+letter*64 for role, letter in zip(NETWORK, 'abc')}
MEMORY = {'mysql':2048, 'redis':768, 'rabbitmq':1024}
LABEL = 'io.doxentriq.data-service'
MOUNTS = {
    'mysql': {
        'mysql':'/var/lib/mysql', 'mysql-keyring':'/var/lib/mysql-keyring',
        'config/mysql.cnf':'/etc/mysql/conf.d/autosoft.cnf',
        'config/mysqld.my':'/usr/sbin/mysqld.my',
        'config/component_keyring_file.cnf':'/usr/lib64/mysql/plugin/component_keyring_file.cnf',
        'config/mysql-init.sql':'/docker-entrypoint-initdb.d/01-autosoft.sql',
        'secrets/mysql':'/run/secrets',
    },
    'redis': {'redis':'/data', 'config/redis':'/etc/autosoft/redis'},
    'rabbitmq': {
        'rabbitmq':'/var/lib/rabbitmq',
        'config/rabbitmq.conf':'/etc/rabbitmq/rabbitmq.conf',
        'config/rabbitmq-definitions.json':'/etc/rabbitmq/definitions.json',
    },
}
TMPFS = {'mysql':{'/tmp':128, '/run/mysqld':16}, 'redis':{'/tmp':64},
         'rabbitmq':{'/tmp':64, '/var/log/rabbitmq':64}}
CID = 'd'*64
IP = '10.82.0.4'


def response(row):
    return json.dumps([row]).encode()


class Docker:
    """Only permit the checked commands for one approved service."""
    def __init__(self, data, role):
        self.calls = []
        self.network = 'private_'+NETWORK[role]
        self.nid = NETWORKS[NETWORK[role]]
        self.net = dict(Id=self.nid, Name=self.network, Internal=True, Driver='bridge', Ingress=False,
                        EnableIPv6=False, Containers={})
        self.endpoint = dict(NetworkID='', IPAddress='')
        mounts = {**MOUNTS[role], 'tls/'+role:'/etc/autosoft/tls'}
        self.binds = [dict(Type='bind', Source=str(data/source), Destination=target,
                           RW=source in ('mysql', 'mysql-keyring', 'redis', 'rabbitmq'))
                      for source, target in mounts.items()]
        tmpfs = {dst:f'rw,noexec,nosuid,nodev,size={size}m,uid=999,gid=999,mode=0700'
                 for dst, size in TMPFS[role].items()}
        self.host = dict(Runtime='runsc', NetworkMode=self.network, PortBindings={}, PublishAllPorts=False,
                         Privileged=False, ReadonlyRootfs=True, CapDrop=['ALL'], CapAdd=None, Devices=[],
                         VolumesFrom=None, SecurityOpt=['no-new-privileges'], IpcMode='private', PidMode='',
                         UTSMode='', RestartPolicy={'Name':'no'}, PidsLimit=512, Memory=MEMORY[role] << 20,
                         NanoCpus=2_000_000_000, Tmpfs=tmpfs,
                         LogConfig=dict(Type='journald', Config={'tag':'doxentriq/'+role}))
        self.config = dict(Hostname=role, User='999:999', Labels={LABEL:role}, Image=IMAGES[role])
        self.row = dict(Id=CID, Image=IMAGES[role], Name='/'+role,
                        State=dict(Running=False, Paused=False, Restarting=False, Dead=False),
                        NetworkSettings=dict(Networks={self.network:self.endpoint}), Mounts=self.binds,
                        HostConfig=self.host, Config=self.config)
        self.after_start = lambda: None
        if role == 'redis':
            entry = 'umask 077 && exec /usr/local/bin/redis-server /etc/autosoft/redis/redis.conf'
            self.config.update(Entrypoint=['/bin/sh'], Cmd=['-ec', entry])
            self.row.update(Path='/bin/sh', Args=['-ec', entry])
        self.after_stop = lambda: None
        self.stop_reply = (CID+'\n').encode()

    def __call__(self, *args):
        self.calls.append(args)
        if args == ('network', 'inspect', self.nid):
            return response(self.net)
        if args == ('container', 'inspect', CID):
            return response(self.row)
        if args[0] == 'create':
            return (CID+'\n').encode()
        if args == ('start', CID):
            self.row['State']['Running'] = True
            self.endpoint.update(NetworkID=self.nid, IPAddress=IP)
            self.after_start()
            return (CID+'\n').encode()
        if args == ('stop', '--timeout=-1', CID):
            self.row['State']['Running'] = False
            self.endpoint.update(NetworkID='', IPAddress='')
            self.after_stop()
            return self.stop_reply
        raise AssertionError('Unexpected Docker operation')

    def operations(self):
        return [args[0] for args in self.calls if args[0] in ('create', 'start', 'stop')]


@unittest.skipUnless(sys.platform == 'linux', 'Linux bind mount paths and modes')
class Runtime(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT')))).resolve()
        for role, mounts in MOUNTS.items():
            (self.root/'tls'/role).mkdir(mode=0o700, parents=True)
            for name in mounts:
                path = self.root/name
                if name.startswith('config/') and name != 'config/redis':
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'fixture\n')
                    path.chmod(0o600)
                else:
                    path.mkdir(mode=0o700, parents=True)

    def runtime(self, role='mysql'):
        self.docker = Docker(self.root, role)
        self.guard = Mock(return_value=None)
        return S.Runtime(self.root, IMAGES, NETWORKS, self.docker, self.guard)

    def pipe(self, raw):
        read, write = os.pipe()
        proc = Mock(stdout=os.fdopen(read, 'rb', buffering=0))
        self.addCleanup(proc.stdout.close)
        proc.wait.return_value = 0
        proc.poll.return_value = None
        if raw is not None:
            self.assertLessEqual(len(raw), 4096)
            self.assertEqual(os.write(write, raw), len(raw))
            os.close(write)
            proc.poll.return_value = 0
        else:
            self.addCleanup(os.close, write)
        return proc

    def local(self, role='mysql', os_id='debian', options=()):
        self.runtime(role)
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        self.host = SimpleNamespace(lock_fd=fd, platform={'osId':os_id})
        self.engine = SimpleNamespace(Installer=SimpleNamespace, ENV={'LANG':'C'}, HOST=self.root,
                                      require_service_runtime=Mock(return_value=None),
                                      runsc_security_options=Mock(return_value=options))
        self.inventory = SimpleNamespace(daemon=Mock(return_value=(123, dict(device=3, inode=5))))
        self.nets = {}
        for key in NETWORK:
            net = self.docker.net if key == role else Docker(self.root, key).net
            net.update(Scope='local', EnableIPv4=True)
            self.nets[net['Id']] = net

        def command(argv, **kwargs):
            args = tuple(argv[3:])
            if args[:2] == ('network', 'inspect') and args[2] != self.docker.nid:
                return self.pipe(response(self.nets[args[2]]))
            return self.pipe(self.docker(*args))

        self.popen = self.enterContext(patch.object(S.subprocess, 'Popen', side_effect=command))
        result = S.local_runtime(self.root, IMAGES, NETWORKS, self.host, self.engine, self.inventory, self.guard)
        self.guard.assert_not_called()
        self.engine.require_service_runtime.assert_called_once_with(self.host)
        self.engine.runsc_security_options.assert_called_once_with(self.host)
        self.popen.assert_not_called()
        return result

    def rocky(self, role='mysql'):
        client = self.local(role, 'rocky', ('label=disable',))
        self.docker.row.update(ProcessLabel='', MountLabel='system_u:object_r:container_file_t:s0:c1022,c1023')
        self.docker.host['SecurityOpt'].append('label=disable')
        return client

    def test_only_verified_rocky_service_containers_get_the_label_exception(self):
        for role in NETWORK:
            for rocky in (False, True):
                with self.subTest(role=role, rocky=rocky):
                    client = self.rocky(role) if rocky else self.local(role)
                    self.assertEqual(client.create(role), CID)
                    command, = (c for c in self.docker.calls if c[0] == 'create')
                    self.assertEqual([x for x in command if x.startswith('--runtime=')], ['--runtime=runsc'])
                    expected = ['--security-opt=no-new-privileges']
                    if rocky:
                        expected.append('--security-opt=label=disable')
                    self.assertEqual([x for x in command if x.startswith('--security-opt=')], expected)
                    self.docker.host['SecurityOpt'][0] = 'no-new-privileges:true'
                    client.start(role, CID)
                    self.assertEqual(client.check(role, CID, running=True), IP)
                    client.stop(role, CID)
                    client.resume(role, CID)
                    self.assertEqual(self.docker.operations(), ['create', 'start', 'stop', 'start'])

    def test_label_exception_requires_exact_engine_decision_and_platform(self):
        for os_id, options in [('debian', ('label=disable',)), ('unknown', ()), ('rocky', ()),
                               ('rocky', ['label=disable']), ('rocky', ('label:disable',)),
                               ('rocky', ('label=disable', 'label=disable')),
                               ('rocky', ('label=disable', 'seccomp=unconfined'))]:
            with self.subTest(os_id=os_id, options=options):
                with self.assertRaises(ValueError):
                    self.local(os_id=os_id, options=options)
                self.popen.assert_not_called()
        client = self.rocky()
        self.engine.runsc_security_options.reset_mock()
        self.engine.require_service_runtime.side_effect = ValueError('host policy changed')
        with self.assertRaises(ValueError):
            client.create('mysql')
        self.engine.runsc_security_options.assert_not_called()
        self.popen.assert_not_called()

    def test_verified_runsc_policy_cannot_change_before_a_mutation(self):
        client = self.rocky()
        def changed():
            self.host.platform['osId'] = 'debian'
            self.engine.runsc_security_options.return_value = ()
        self.guard.side_effect = changed
        with self.assertRaises(ValueError):
            client.create('mysql')
        self.assertEqual(self.docker.operations(), [])

    def test_rocky_rejects_missing_or_alternate_security_labels(self):
        client = self.rocky()
        for key in ('ProcessLabel', 'MountLabel'):
            for value in (None, '', 'system_u:system_r:container_t:s0'):
                with self.subTest(key=key, value=value), patch.dict(self.docker.row):
                    if value == '':
                        del self.docker.row[key]
                    else:
                        self.docker.row[key] = value
                    self.rejected(client)
        for mount in ('', 'system_u:object_r:container_file_t:s0', 'system_u:object_r:container_file_t:s0:c1,c2'):
            with self.subTest(mount=mount), patch.dict(self.docker.row, MountLabel=mount):
                self.rejected(client)
        good = ['no-new-privileges', 'label=disable']
        for options in ([], good[:1], good[1:], good[::-1], ['no-new-privileges', 'label:disable'],
                        good + ['label=disable'], good + ['seccomp=unconfined']):
            with self.subTest(options=options), patch.dict(self.docker.host, SecurityOpt=options):
                self.rejected(client)
        with patch.dict(self.docker.host, Runtime='runc'):
            self.rejected(client)
        self.docker.after_start = lambda: self.docker.row.update(ProcessLabel='unexpected')
        with self.assertRaises(ValueError):
            client.start('mysql', CID)
        self.assertEqual(self.docker.operations(), ['start'])

    def test_direct_runtime_and_debian_cannot_resume_a_label_disabled_container(self):
        for client in (self.runtime, self.local):
            instance = client()
            self.docker.row.update(ProcessLabel='', MountLabel='')
            self.docker.host['SecurityOpt'].append('label=disable')
            self.rejected(instance)

    def test_local_client_fixed_argv_engine_lock_and_containment_without_release(self):
        client = self.local()
        self.assertFalse(hasattr(client, 'docker'))
        self.guard.side_effect = lambda: client.verify_networks({})
        self.assertEqual(client.create('mysql'), CID)
        client.resume('mysql', CID)
        self.assertEqual(client.check('mysql', CID, running=True), IP)
        self.guard.side_effect = ValueError('synthetic-private')
        client.stop('mysql', CID)
        self.assertEqual(self.docker.operations(), ['create', 'start', 'stop'])
        self.assertIn(('stop', '--timeout=-1', CID), self.docker.calls)
        for call in self.popen.call_args_list:
            self.assertEqual(call.args[0][:3], ['/usr/bin/docker', '--host=unix:///run/docker.sock',
                                                '--config=/etc/autosoft/engine/client'])
            self.assertEqual(call.kwargs, dict(env=self.engine.ENV, cwd='/', shell=False,
                stdin=S.subprocess.DEVNULL, stdout=S.subprocess.PIPE, stderr=S.subprocess.DEVNULL,
                start_new_session=True, pass_fds=(self.host.lock_fd,), bufsize=0))
        self.popen.reset_mock()
        for value in ('--all', CID+'; id', CID[:12]):
            with self.assertRaises(ValueError):
                client.stop('mysql', value)
        self.popen.assert_not_called()

    def test_active_network_membership_and_exclusivity(self):
        client = self.local()
        self.nets[NETWORKS['cache']]['Containers'] = None
        client.verify_networks({})
        net = self.docker.net
        net['Containers'] = {CID:{}}
        client.verify_networks({'mysql':CID})
        for active in ({}, {'redis':CID}, {'mysql':CID,'rabbitmq':CID}, {'other':CID}, {'mysql':CID[:12]}):
            with self.assertRaises(ValueError):
                client.verify_networks(active)
        for key, bad in [('Scope','swarm'), ('Driver','overlay'), ('EnableIPv4',False), ('EnableIPv6',True),
                         ('Internal',False), ('Ingress',True), ('Id',NETWORKS['queue']),
                         ('Name',self.nets[NETWORKS['queue']]['Name']), ('Containers',None),
                         ('Containers',{CID:{}, '9'*64:{}}), ('Containers',[CID])]:
            with self.subTest(key=key), patch.dict(net,{key:bad}), self.assertRaises(ValueError):
                client.verify_networks({'mysql':CID})
        self.assertEqual(self.docker.operations(), [])

    def test_engine_drift_before_mutation_stops_even_containment(self):
        for action in ('create', 'stop'):
            client = self.local()
            self.docker.row['State']['Running'] = True
            self.engine.require_service_runtime.side_effect = [None, ValueError('synthetic-private')]
            with self.assertRaisesRegex(ValueError, 'Private service') as err:
                client.create('mysql') if action == 'create' else client.stop('mysql', CID)
            self.assertNotIn('synthetic-private', str(err.exception))
            self.assertEqual(self.docker.operations(), [])

    def test_changed_daemon_or_lock_invalidates_client(self):
        client = self.local()
        for proof in ((124,dict(device=3,inode=5)), (123,dict(device=3,inode=6))):
            self.inventory.daemon.return_value = proof
            with self.assertRaises(ValueError):
                client.create('mysql')
        self.inventory.daemon.return_value = (123,dict(device=3,inode=5))
        self.host.lock_fd += 1
        with self.assertRaises(ValueError):
            client.stop('mysql', CID)
        self.popen.assert_not_called()

    def test_socket_change_during_inspection_stops_before_mutation(self):
        client = self.local()
        def changed(*args, **kwargs):
            self.inventory.daemon.return_value = (123,dict(device=3,inode=6))
            return self.pipe(response(self.docker.net))
        self.popen.side_effect = changed
        with self.assertRaises(ValueError):
            client.create('mysql')
        self.assertEqual(self.popen.call_count, 1)

    def test_pipe_deadline_without_output_kills_only_local_client(self):
        proc = self.pipe(None)
        with self.assertRaises(ValueError):
            S._output(proc, 65, S.time.monotonic() + 0.02)
        proc.kill.assert_called_once_with()
        proc.wait.assert_called_once_with(timeout=5)

    def test_timeout_or_bad_output_never_retries_or_reveals_inspect_bytes(self):
        for mode in ('timeout', 'oversize', 'nonzero', 'invalid'):
            client = self.local()
            self.docker.row['State']['Running'] = True
            result = self.pipe(b'synthetic-private' * (5 if mode == 'oversize' else 1))
            if mode == 'timeout':
                result.wait.side_effect = [S.subprocess.TimeoutExpired('synthetic-private', 1), -9]
                result.poll.return_value = None
            if mode == 'nonzero':
                result.wait.return_value = 1
            self.popen.side_effect = [self.pipe(response(self.docker.row)), result,
                                      self.pipe(response(dict(self.docker.row, State=dict(Running=False))))]
            with self.assertRaisesRegex(ValueError, 'Private service') as err:
                client.stop('mysql', CID)
            self.assertNotIn('synthetic', str(err.exception))
            self.assertEqual([c.args[0][3:] for c in self.popen.call_args_list if c.args[0][3] != 'container'],
                             [['stop', '--timeout=-1', CID]])
            self.assertEqual(self.popen.call_count, 3 if mode == 'invalid' else 2)
            self.assertEqual(result.kill.call_count, int(mode == 'timeout'))

    def rejected(self, runtime):
        with self.assertRaises((ValueError, OSError)):
            runtime.resume('mysql', CID)
        self.assertEqual(self.docker.operations(), [])

    def test_exact_creation_arguments_and_inspection_before_and_after_start(self):
        for role in NETWORK:
            with self.subTest(role=role):
                runtime = self.runtime(role)
                docker = self.docker
                cid = runtime.create(role)
                self.assertEqual(cid, CID)
                self.assertEqual(docker.operations(), ['create'])
                self.assertFalse(docker.row['State']['Running'])
                split = len(docker.calls)
                self.assertIsNone(runtime.start(role, cid))
                self.assertEqual(docker.operations(), ['create', 'start'])
                self.assertGreaterEqual(self.guard.call_count, 2)
                command, = [c for c in docker.calls if c[0] == 'create']
                flags = ['--pull=never', '--runtime=runsc', '--name='+role, '--hostname='+role,
                         '--label='+LABEL+'='+role, '--network='+docker.network, '--user=999:999',
                         '--read-only', '--restart=no', '--cap-drop=ALL', '--security-opt=no-new-privileges',
                         '--cpus=2', '--ipc=private', '--pids-limit=512', '--memory='+str(MEMORY[role])+'m',
                         '--log-driver=journald', '--log-opt=tag=doxentriq/'+role]
                self.assertCountEqual(command[1:1+len(flags)], flags)
                end = command.index(IMAGES[role])
                options = command[1+len(flags):end]
                pairs = [('--tmpfs', k+':'+v) for k,v in docker.host['Tmpfs'].items()]
                for bind in docker.binds:
                    value = 'type=bind,src='+bind['Source']+',dst='+bind['Destination']
                    pairs.append(('--mount', value+('' if bind['RW'] else ',readonly')))
                if role == 'mysql':
                    pairs.extend([('--env', 'MYSQL_ROOT_PASSWORD_FILE=/run/secrets/mysql-root'),
                                  ('--env', 'MYSQL_ROOT_HOST=localhost')])
                if role == 'redis':
                    pairs.append(('--entrypoint', '/bin/sh'))
                self.assertEqual(len(options), 2*len(pairs))
                self.assertCountEqual(zip(options[::2], options[1::2]), pairs)
                tail = ('-ec','umask 077 && exec /usr/local/bin/redis-server /etc/autosoft/redis/redis.conf') if role == 'redis' else ()
                self.assertEqual(command[end+1:], tail)
                start = docker.calls.index(('start',CID))
                for inspect in (('container','inspect',CID), ('network','inspect',docker.nid)):
                    self.assertIn(inspect, docker.calls[docker.calls.index(command)+1:split])
                    self.assertIn(inspect, docker.calls[split:start])
                    self.assertIn(inspect, docker.calls[start+1:])
                self.assertEqual(runtime.check(role, CID, running=True), IP)

    def test_create_checks_stopped_container_before_returning_id(self):
        for change in ('running', 'privileged', 'id', 'label'):
            with self.subTest(change=change):
                runtime = self.runtime()
                if change == 'running':
                    self.docker.row['State']['Running'] = True
                elif change == 'privileged':
                    self.docker.host['Privileged'] = True
                elif change == 'id':
                    self.docker.row['Id'] = 'f'*64
                else:
                    self.docker.config['Labels'] = {}
                with self.assertRaises(ValueError):
                    runtime.create('mysql')
                self.assertEqual(self.docker.operations(), ['create'])

    def test_each_start_rechecks_the_stopped_container_and_does_not_replace_it(self):
        for action in ('start', 'resume'):
            with self.subTest(action=action):
                runtime = self.runtime()
                cid = runtime.create('mysql')
                self.docker.host['Runtime'] = 'runc'
                with self.assertRaises(ValueError):
                    getattr(runtime, action)('mysql', cid)
                self.assertEqual(self.docker.operations(), ['create'])
                self.assertEqual(self.guard.call_count, 2)

    def test_stop_contains_only_the_recorded_container_despite_launch_drift(self):
        for role in NETWORK:
            with self.subTest(role=role):
                runtime = self.runtime(role)
                docker = self.docker
                cid = runtime.create(role)
                runtime.start(role, cid)
                self.guard.side_effect = ValueError('launch blocked')
                docker.host['Runtime'] = 'runc'
                docker.row['Image'] = 'sha256:'+'f'*64
                docker.net['Internal'] = False
                docker.binds.clear()
                inspect = ('container', 'inspect', CID)
                before = len(docker.calls)
                self.assertIsNone(runtime.stop(role, cid))
                self.assertEqual(docker.calls[before:], [inspect, ('stop', '--timeout=-1', CID), inspect])
                self.assertIsNone(runtime.stop(role, cid))
                self.assertEqual(docker.operations(), ['create', 'start', 'stop'])
                self.assertEqual(docker.calls[before+3:], [inspect])

    def test_stop_requires_exact_id_name_label_role_and_state(self):
        for cid in (None, '', CID[:12], CID.upper(), '0'*64, '--all'):
            with self.subTest(cid=cid):
                runtime = self.runtime()
                with self.assertRaises(ValueError):
                    runtime.stop('mysql', cid)
                self.assertEqual(self.docker.calls, [])
        for role in ('other', 'redis'):
            with self.subTest(role=role):
                runtime = self.runtime()
                self.docker.row['State']['Running'] = True
                with self.assertRaises(ValueError):
                    runtime.stop(role, CID)
                self.assertFalse(self.docker.operations())
        for field, value in (('Id', 'f'*64), ('Name', '/redis'), ('Config', {}), ('Config', {'Labels': None}),
                             ('Config', {'Labels': {LABEL:'redis'}}), ('State', {}), ('State', {'Running':1})):
            with self.subTest(field=field, value=value):
                runtime = self.runtime()
                self.docker.row['State']['Running'] = True
                self.docker.row[field] = value
                with self.assertRaises(ValueError):
                    runtime.stop('mysql', CID)
                self.assertFalse(self.docker.operations())

    def test_uncertain_stop_never_retries_or_recreates_a_container(self):
        for change in ('running', 'id', 'label', 'response', 'timeout'):
            with self.subTest(change=change):
                runtime = self.runtime()
                docker = self.docker
                docker.row['State']['Running'] = True
                if change == 'running':
                    docker.after_stop = lambda: docker.row['State'].update(Running=True)
                elif change == 'id':
                    docker.after_stop = lambda: docker.row.update(Id='f'*64)
                elif change == 'label':
                    docker.after_stop = lambda: docker.config.update(Labels={})
                elif change == 'response':
                    docker.stop_reply = b'other-id'
                else:
                    docker.after_stop = Mock(side_effect=TimeoutError())
                with self.assertRaises((ValueError, TimeoutError)):
                    runtime.stop('mysql', CID)
                self.assertEqual(docker.operations(), ['stop'])

    def test_resume_uses_only_recorded_id_and_handles_stopped_endpoint_variants(self):
        for role in NETWORK:
            for endpoint in ({}, {'NetworkID':''}, {'NetworkID':NETWORKS[NETWORK[role]]}):
                with self.subTest(role=role, endpoint=endpoint):
                    runtime = self.runtime(role)
                    self.docker.endpoint.clear()
                    self.docker.endpoint.update(endpoint)
                    self.docker.host['SecurityOpt'] = ['no-new-privileges:true']
                    self.assertIsNone(runtime.resume(role, CID))
                    self.assertEqual(self.docker.operations(), ['start'])
                    self.guard.assert_called_with()

    def test_rejects_malformed_or_ambiguous_pins_and_unknown_roles(self):
        runtime = self.runtime()
        for bad in ('sha256:'+'0'*64, 'mysql:latest', IMAGES['redis']):
            with self.assertRaises(ValueError):
                S.Runtime(self.root, dict(IMAGES, mysql=bad), NETWORKS, self.docker, self.guard)
        for bad in ('0'*64, 'bridge', NETWORKS['cache']):
            with self.assertRaises(ValueError):
                S.Runtime(self.root, IMAGES, dict(NETWORKS, database=bad), self.docker, self.guard)
        for cid in ('0'*64, 'id', 'a'*63, 'A'*64):
            with self.assertRaises(ValueError):
                runtime.resume('mysql', cid)
        with self.assertRaises(ValueError):
            runtime.create('other')
        self.assertFalse(self.docker.calls)

    def test_network_identity_and_internal_bridge_checked_before_creation(self):
        for key, value in (('Id','f'*64), ('Internal',False), ('Driver','host'), ('EnableIPv6',True),
                           ('Ingress',True), ('Name','host,other'), ('Name','--network=host')):
            with self.subTest(key=key):
                runtime = self.runtime()
                self.docker.net[key] = value
                with self.assertRaises(ValueError):
                    runtime.create('mysql')
                self.assertEqual(self.docker.operations(), [])

    def test_redis_requires_the_fixed_private_launcher_before_resume(self):
        for field, value in [('Path','docker-entrypoint.sh'), ('Args',['redis-server']),
                             ('Cmd',['-ec','exec redis-server']), ('Entrypoint',['docker-entrypoint.sh'])]:
            with self.subTest(field=field):
                runtime = self.runtime('redis')
                row = self.docker.row
                (row if field in ('Path','Args') else row['Config'])[field] = value
                with self.assertRaises(ValueError):
                    runtime.resume('redis', CID)
                self.assertEqual(self.docker.operations(), [])

    def test_running_flag_alone_never_confirms_readiness(self):
        for key in ('Paused', 'Restarting', 'Dead'):
            with self.subTest(key=key):
                runtime = self.runtime('mysql')
                runtime.start('mysql', CID)
                state = self.docker.row['State']
                state[key] = True
                with self.assertRaises(ValueError):
                    runtime.check('mysql', CID, running=True)
                del state[key]
                with self.assertRaises(ValueError):
                    runtime.check('mysql', CID, running=True)

    def test_stopped_container_mismatches_cannot_start(self):
        fields = {
            'row':dict(Id='f'*64, Image=IMAGES['rabbitmq'], Name='/redis', State=dict(Running=True)),
            'config':dict(User='0', Hostname='other', Labels={LABEL:'redis'}),
            'endpoint':dict(NetworkID=NETWORKS['cache']),
            'host':dict(Runtime='runc', NetworkMode='host', PortBindings={'1/tcp':[{}]}, PublishAllPorts=True,
                        Privileged=True, ReadonlyRootfs=False, CapDrop=[], CapAdd=['SYS_ADMIN'], Devices=[{}],
                        VolumesFrom=['other'], SecurityOpt=['seccomp=unconfined'], IpcMode='host', PidMode='host',
                        UTSMode='host', RestartPolicy={'Name':'always'}, PidsLimit=-1, Memory=0, NanoCpus=0,
                        Tmpfs={}, LogConfig=dict(Type='json-file',Config={'tag':'doxentriq/mysql'})),
        }
        for area, values in fields.items():
            for field, value in values.items():
                with self.subTest(area=area, field=field):
                    runtime = self.runtime()
                    getattr(self.docker, area)[field] = value
                    self.rejected(runtime)
        runtime = self.runtime()
        self.docker.host['LogConfig']['Config']['tag'] = 'other'
        self.rejected(runtime)
        runtime = self.runtime()
        self.docker.row['NetworkSettings']['Networks']['unexpected'] = {}
        self.rejected(runtime)

    def test_missing_duplicated_unapproved_or_shadowing_mount_blocks_start(self):
        for change in ('missing','duplicate','other-source','other-destination','writable','volume','shadow'):
            with self.subTest(change=change):
                runtime = self.runtime()
                mounts = self.docker.binds
                if change == 'missing':
                    mounts.pop()
                elif change == 'duplicate':
                    mounts.append(deepcopy(mounts[0]))
                elif change == 'other-source':
                    mounts[0]['Source'] = '/unapproved'
                elif change == 'other-destination':
                    mounts[0]['Destination'] = '/other'
                elif change == 'writable':
                    mounts[-1]['RW'] = True
                else:
                    mounts.append(dict(Type='volume' if change == 'volume' else 'tmpfs',
                                       Source='', Destination='/run/secrets', RW=True))
                self.rejected(runtime)

    def test_unprotected_or_linked_sources_block_before_create(self):
        path = self.root/'config/mysql-init.sql'
        alias = self.root/'held'
        for change in ('mode','hardlink','symlink'):
            with self.subTest(change=change):
                runtime = self.runtime()
                if change == 'mode':
                    path.chmod(0o666)
                elif change == 'hardlink':
                    os.link(path, alias)
                else:
                    path.rename(alias)
                    path.symlink_to(alias)
                with self.assertRaises(ValueError):
                    runtime.create('mysql')
                self.assertEqual(self.docker.operations(), [])
                if change == 'mode':
                    path.chmod(0o600)
                elif change == 'hardlink':
                    alias.unlink()
                else:
                    path.unlink()
                    alias.rename(path)

    def test_guard_can_stop_creation_or_start_without_retry(self):
        for answers, calls in (([False], []), ([None, ValueError('policy changed')], ['create'])):
            with self.subTest(calls=calls):
                runtime = self.runtime()
                self.guard.side_effect = answers
                with self.assertRaises(ValueError):
                    cid = runtime.create('mysql')
                    runtime.start('mysql', cid)
                self.assertEqual(self.docker.operations(), calls)

    def test_client_failure_or_uncertain_response_has_no_fallback(self):
        for failed, error in (('create', OSError()), ('create', b'invalid'), ('start', OSError()),
                              ('start', b'other-id'), ('network', b'[]'), ('network', b'x'*(1 << 20)+b'x')):
            with self.subTest(failed=failed, response=type(error).__name__):
                self.runtime()
                calls = []
                def client(*args):
                    calls.append(args[0])
                    if args[0] == failed:
                        if isinstance(error, Exception):
                            raise error
                        return error
                    return self.docker(*args)
                runtime = S.Runtime(self.root, IMAGES, NETWORKS, client, self.guard)
                with self.assertRaises((OSError, ValueError)):
                    cid = runtime.create('mysql')
                    runtime.start('mysql', cid)
                self.assertEqual(calls.count(failed), 1)
                self.assertNotIn('pull', calls)
                self.assertEqual(calls.count('start'), int(failed == 'start'))

    def test_post_start_drift_or_missing_ip_blocks_success(self):
        for key, bad in (('NetworkID',NETWORKS['queue']), ('IPAddress','')):
            with self.subTest(key=key):
                runtime = self.runtime()
                self.docker.after_start = lambda: self.docker.endpoint.update({key:bad})
                with self.assertRaises(ValueError):
                    cid = runtime.create('mysql')
                    runtime.start('mysql', cid)
                self.assertEqual(self.docker.operations(), ['create','start'])


if __name__ == '__main__':
    unittest.main()
