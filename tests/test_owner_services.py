"""First start and reboot of synthetic service data. No daemon, sockets, mounts or host keys."""
import base64
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, call, patch


ROOT = Path(__file__).resolve().parents[1]
ROLES = ('mysql', 'redis', 'rabbitmq')
DATA_FILES = ('mysql/auto.cnf', 'mysql/ibdata1', 'mysql/mysql.ibd',
              'mysql-keyring/keyring', 'rabbitmq/.erlang.cookie')
DATA_DIRS = ('mysql/mysql', 'redis/appendonlydir', 'rabbitmq/mnesia')


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if sys.platform == 'linux':
    S, V, P, E = (load('owner_'+name) for name in ('services', 'vault', 'projection', 'engine_install'))


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
class FirstStart(unittest.TestCase):
    def directory(self, name, uid=999):
        path = self.root/name
        path.mkdir(mode=0o700)
        os.chown(path, uid, uid)
        path.chmod(0o700)
        return path

    def write(self, name, raw, uid=999):
        path = self.root/name
        with path.open('xb') as f:
            f.write(raw)
        os.chown(path, uid, uid)
        path.chmod(0o600)
        return path

    def fixture(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run'))))
        # Syntactically valid synthetic envelope, never decrypted.
        self.path = self.write(V.FILENAME, base64.b64encode(V._HOST_KEY + bytes(range(150))), 0)
        for name in (*ROLES, 'mysql-keyring'):
            self.directory(name)
        self.directory('config', 0)
        self.acl = self.write('redis/users.acl', b'user default reset off\n')
        self.sql = self.write('config/mysql-init.sql', b'-- synthetic initialization only\n')
        for step in ('inputs', 'data', 'broker', 'seed'):
            self.write('owner-'+step+'.ready', b'c'*64+b'\n', 0)
            self.write('owner-'+step+'.intent.json', b'{}\n', 0)
        self.images = {role:'sha256:'+E.sha(role.encode()) for role in ROLES}
        self.ids = {role:E.sha(('container-'+role).encode()) for role in ROLES}
        self.networks = {key:E.sha(key.encode()) for key in ('database', 'cache', 'queue')}
        self.args = (self.path, V, P, E, self.images, self.networks)
        self.intent, self.ready = self.root/S.INTENT, self.root/S.READY
        # The caller binds the envelope independently of service receipts.
        sealed = V.read(self.path)
        def verify_envelope():
            if V.read(self.path) != sealed:
                raise ValueError('settings changed')
        self.guard = Mock(side_effect=verify_envelope)
        self.create = Mock(side_effect=self.create_stopped)
        self.start = Mock(side_effect=self.initialize)
        self.stop = Mock(return_value=None)
        self.probe = Mock(return_value=None)
        self.resume = Mock(return_value=None)
        before = self.snapshot()
        self.plan = S.review(*self.args)
        self.raw = E.encode(self.plan)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.intent.exists())
        self.assertFalse(self.ready.exists())

    def created(self, role):
        return self.root/('owner-services.'+role+'.created')

    def creation_record(self, role, /, **changes):
        record = dict(approval=E.sha(self.raw), role=role, container=self.ids[role])
        return E.encode({**record, **changes})

    def create_stopped(self, role):
        self.assertIn(role, ROLES)
        self.assertTrue(self.guard.called)
        self.assertTrue(self.intent.is_file())
        self.assertFalse(self.ready.exists())
        self.assertFalse(self.created(role).exists())
        return self.ids[role]

    def initialize(self, role, cid):
        self.assertEqual(cid, self.ids[role])
        self.assertEqual(self.created(role).read_bytes(), self.creation_record(role))
        info = self.created(role).lstat()
        self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 0, 0o600))
        self.assertFalse(self.ready.exists())
        for name in DATA_FILES + DATA_DIRS:
            if name.split('/')[0] in ({'mysql', 'mysql-keyring'} if role == 'mysql' else {role}):
                if name in DATA_DIRS:
                    self.directory(name)
                else:
                    self.write(name, b'synthetic persistent data\n')
        if role == 'redis':
            prefix = 'redis/appendonlydir/appendonly.aof.'
            self.write(prefix+'manifest', b'file appendonly.aof.1.base.rdb seq 1 type b\n'
                       b'file appendonly.aof.1.incr.aof seq 1 type i startoffset 1\n')
            self.write(prefix+'1.base.rdb', b'synthetic base')
            self.write(prefix+'1.incr.aof', b'')
        if role == 'rabbitmq':
            self.directory('rabbitmq/mnesia/rabbit@rabbitmq')
            self.write('rabbitmq/mnesia/rabbit@rabbitmq/store', b'synthetic queue')

    def snapshot(self):
        return {p:(p.lstat().st_ino, p.lstat().st_ctime_ns) for p in self.root.rglob('*')}

    def activate(self):
        return S.activate(*self.args, self.raw, self.guard, self.create, self.start, self.probe, self.stop)

    def recover(self, boot='restart'):
        with patch.object(E, 'boot_identity', return_value=E.sha(boot.encode())):
            return S.recover(*self.args, self.guard, self.resume, self.probe, self.stop)

    def blocked_before_start(self):
        before = self.snapshot()
        with self.assertRaises((ValueError, OSError)):
            self.activate()
        self.create.assert_not_called()
        self.start.assert_not_called()
        self.stop.assert_not_called()
        self.probe.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def blocked_before_resume(self):
        before = self.snapshot()
        self.probe.reset_mock()
        stops = self.stop.call_count
        with self.assertRaises((ValueError, OSError)):
            self.recover()
        self.resume.assert_not_called()
        self.assertEqual(self.stop.call_count, stops)
        self.probe.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def test_explicit_first_start_and_resume_once_per_new_boot(self):
        self.fixture()
        self.assertEqual(self.plan['expiresAt'] - self.plan['issuedAt'], 900)
        for path in (self.path, self.acl, self.sql):
            self.assertNotIn(path.read_bytes().strip(), self.raw)
        result = self.activate()
        self.assertEqual(result['servicesVerified'], 3)
        self.assertFalse(result['productionAuthorized'])
        self.assertEqual(self.create.call_args_list, [call(r) for r in ROLES])
        expected = [call(r, self.ids[r]) for r in ROLES]
        self.assertEqual(self.probe.call_args_list, expected)
        self.assertEqual(self.start.call_args_list, expected)
        for marker in (self.intent, self.ready):
            info = marker.lstat()
            self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 0, 0o600))
        protected = (self.path, self.intent, self.ready, self.acl, self.sql, *(self.root/p for p in DATA_FILES))
        protected += tuple(self.created(r) for r in ROLES)
        original = {p:p.read_bytes() for p in protected}
        with self.assertRaises(ValueError):
            S.recover(*self.args, self.guard, self.resume, self.probe, self.stop)
        self.resume.assert_not_called()
        for boot in ('restart', 'another-restart'):
            self.guard.reset_mock()
            self.probe.reset_mock()
            self.resume.reset_mock()
            self.assertEqual(self.recover(boot)['servicesVerified'], 3)
            self.guard.assert_called_with()
            self.assertEqual(self.resume.call_args_list, expected)
            self.assertEqual(self.probe.call_args_list, expected)
            with self.assertRaises(ValueError):
                self.recover(boot)
            self.assertEqual(self.resume.call_count, 3)
            self.assertEqual(self.probe.call_count, 3)
        with self.assertRaises(ValueError):
            self.activate()
        self.assertEqual(self.create.call_count, 3)
        self.stop.assert_not_called()
        self.assertEqual(original, {p:p.read_bytes() for p in protected})

    def test_stale_noncanonical_or_wrong_boot_approval_cannot_write(self):
        self.fixture()
        for now in (self.plan['issuedAt']-1, self.plan['expiresAt']):
            with patch('time.time', return_value=now):
                self.blocked_before_start()
        with patch.object(E, 'boot_identity', return_value='e'*64):
            self.blocked_before_start()
        self.raw += b' '
        self.blocked_before_start()
        self.raw = E.encode(dict(self.plan, action='different'))
        self.blocked_before_start()

    def test_guard_rejection_and_changed_inputs_prevent_launch(self):
        for change in ('guard', 'image', 'receipt', 'directory', 'acl', 'init', 'settings'):
            with self.subTest(change=change):
                self.fixture()
                if change == 'guard':
                    self.guard.side_effect = None
                    self.guard.return_value = False
                elif change == 'image':
                    self.images['redis'] = 'sha256:'+'1'*64
                elif change == 'receipt':
                    (self.root/'owner-seed.ready').write_bytes(b'd'*64+b'\n')
                elif change == 'directory':
                    (self.root/'rabbitmq').rename(self.root/'old')
                    self.directory('rabbitmq')
                elif change == 'settings':
                    self.path.write_bytes(base64.b64encode(V._HOST_KEY + bytes(range(100))))
                else:
                    (self.sql if change == 'init' else self.acl).write_bytes(b'changed\n')
                self.blocked_before_start()

    def test_exact_independent_image_pins_required(self):
        self.fixture()
        for bad in ('mysql:latest', 'sha256:bad', 'sha256:'+'0'*64, self.images['redis']):
            with self.subTest(value=bad), patch.dict(self.images, mysql=bad):
                with self.assertRaises(ValueError):
                    S.review(*self.args)
                self.blocked_before_start()

    def test_receipt_change_after_first_probe_stops_remaining_services(self):
        self.fixture()
        def change(role, cid):
            (self.root/'owner-inputs.ready').write_bytes(b'f'*64+b'\n')
        self.probe.side_effect = change
        with self.assertRaises(ValueError):
            self.activate()
        self.create.assert_called_once_with('mysql')
        self.stop.assert_called_once_with('mysql', self.ids['mysql'])
        self.probe.assert_called_once_with('mysql', self.ids['mysql'])
        self.assertTrue(self.intent.is_file())
        self.assertFalse(self.ready.exists())
        self.blocked_before_resume()

    def test_review_never_adopts_populated_directories_or_follows_links(self):
        for name in (*ROLES, 'mysql-keyring', 'symlink', 'hardlink'):
            with self.subTest(name=name):
                self.fixture()
                if name == 'symlink':
                    (self.root/'mysql').rename(self.root/'other')
                    (self.root/'mysql').symlink_to(self.root/'other')
                elif name == 'hardlink':
                    os.link(self.acl, self.root/'alias')
                else:
                    self.write(name+'/existing', b'preserve')
                with self.assertRaises((ValueError, OSError)):
                    S.review(*self.args)
                self.blocked_before_start()

    def test_interruption_invalid_id_or_failed_probe_cannot_retry_or_recover(self):
        for change in ('interrupted', 'invalid-id', 'zero-id', 'duplicate-id', 'probe'):
            with self.subTest(change=change):
                self.fixture()
                if change == 'interrupted':
                    self.create.side_effect = ValueError('interrupted before storage writes')
                elif change == 'invalid-id':
                    self.ids = dict.fromkeys(ROLES, 'bad-id')
                elif change == 'zero-id':
                    self.ids['mysql'] = '0'*64
                elif change == 'duplicate-id':
                    self.ids = dict.fromkeys(ROLES, 'd'*64)
                else:
                    self.probe.return_value = False
                with self.assertRaises(ValueError):
                    self.activate()
                self.assertTrue(self.intent.is_file())
                self.assertFalse(self.ready.exists())
                self.assertTrue(self.create.called)
                if change in ('interrupted', 'invalid-id', 'zero-id'):
                    self.start.assert_not_called()
                    self.stop.assert_not_called()
                    self.probe.assert_not_called()
                else:
                    self.stop.assert_called_once_with('mysql', self.ids['mysql'])
                count = self.create.call_count
                self.probe.return_value = None
                with self.assertRaises(ValueError):
                    self.activate()
                self.assertEqual(self.create.call_count, count)
                self.blocked_before_resume()

    def test_replaced_or_empty_queue_and_missing_append_segments_stop_all_resumes(self):
        for target in ('redis/appendonlydir/appendonly.aof.manifest',
                       'redis/appendonlydir/appendonly.aof.1.base.rdb',
                       'redis/appendonlydir/appendonly.aof.1.incr.aof',
                       'rabbitmq/mnesia/rabbit@rabbitmq/store'):
            with self.subTest(target=target):
                self.fixture()
                self.activate()
                (self.root/target).rename(self.root/'retained')
                self.blocked_before_resume()
        for name in ('redis/appendonlydir', 'rabbitmq/mnesia', 'rabbitmq/mnesia/rabbit@rabbitmq'):
            with self.subTest(name=name):
                self.fixture()
                self.activate()
                (self.root/name).rename(self.root/'retained')
                dest = self.directory(name)
                for child in (self.root/'retained').iterdir():
                    child.rename(dest/child.name)
                self.blocked_before_resume()

    def test_resume_requires_original_markers_images_and_service_data(self):
        for change in ('intent', 'ready', 'changed-ready', 'receipt', 'image',
                       'guard', 'linked-cookie', 'linked-dir', 'cookie', 'uuid', *DATA_FILES, *DATA_DIRS):
            with self.subTest(change=change):
                self.fixture()
                self.activate()
                if change == 'image':
                    self.images['mysql'] = 'sha256:'+'a'*64
                elif change == 'receipt':
                    (self.root/'owner-broker.ready').write_bytes(b'd'*64+b'\n')
                elif change == 'guard':
                    self.guard.side_effect = ValueError('policy changed')
                elif change == 'changed-ready':
                    self.ready.write_bytes(b'e'*64+b'\n')
                elif change in ('cookie', 'uuid'):
                    anchor = 'rabbitmq/.erlang.cookie' if change == 'cookie' else 'mysql/auto.cnf'
                    (self.root/anchor).write_bytes(b'different identity\n')
                else:
                    targets = {'intent':self.intent, 'ready':self.ready,
                               'linked-cookie':self.root/'rabbitmq/.erlang.cookie',
                               'linked-dir':self.root/'redis/appendonlydir'}
                    target = targets.get(change, self.root/change)
                    target.rename(self.root/'saved')
                    if change.startswith('linked-'):
                        target.symlink_to(self.root/'saved')
                self.blocked_before_resume()

    def test_recovery_intent_rechecked_between_services_and_before_success(self):
        for role in (ROLES[0], ROLES[-1]):
            with self.subTest(role=role):
                self.fixture()
                self.activate()
                token = E.sha(b'restart')
                intent = self.root/(S.RECOVERY + token + '.intent')
                ready = self.root/(S.RECOVERY + token + '.ready')
                def tamper(current, cid):
                    if current == role:
                        self.assertTrue(intent.is_file())
                        intent.write_bytes(b'f'*64+b'\n')
                self.probe.side_effect = tamper
                with self.assertRaises((ValueError, OSError)):
                    self.recover()
                self.assertEqual(self.resume.call_count, ROLES.index(role)+1)
                self.assertEqual(intent.read_bytes(), b'f'*64+b'\n')
                self.assertFalse(ready.exists())

    def test_interrupted_recovery_never_creates_or_restarts_again(self):
        for failure in ('resume', 'probe'):
            with self.subTest(failure=failure):
                self.fixture()
                self.activate()
                self.probe.reset_mock()
                callback = self.resume if failure == 'resume' else self.probe
                callback.side_effect = ValueError('uncertain service state')
                with self.assertRaises(ValueError):
                    self.recover()
                self.resume.assert_called_once()
                self.stop.assert_called_once_with('mysql', self.ids['mysql'])
                callback.side_effect = None
                counts = self.resume.call_count, self.probe.call_count
                for boot in ('restart', 'another-restart'):
                    with self.assertRaises(ValueError):
                        self.recover(boot)
                self.assertEqual((self.resume.call_count, self.probe.call_count), counts)
                self.assertEqual(self.create.call_count, 3)

    def test_exact_network_inventory_is_required_for_review_start_and_reboot(self):
        self.fixture()
        for value in ('0'*64, 'bridge', 'sha256:'+'1'*64, self.networks['cache']):
            with self.subTest(value=value), patch.dict(self.networks, database=value):
                with self.assertRaises(ValueError):
                    S.review(*self.args)
                self.blocked_before_start()
        with patch.dict(self.networks, extra='a'*64):
            with self.assertRaises(ValueError):
                S.review(*self.args)
        with patch.dict(self.networks, database='b'*64):
            self.blocked_before_start()
        self.activate()
        self.networks['queue'] = 'f'*64
        self.blocked_before_resume()
        self.stop.assert_not_called()

    def test_network_change_after_create_cannot_start_the_container(self):
        self.fixture()
        def replace(role):
            cid = self.create_stopped(role)
            self.networks['database'] = 'e'*64
            return cid
        self.create.side_effect = replace
        with self.assertRaises(ValueError):
            self.activate()
        self.create.assert_called_once_with('mysql')
        self.start.assert_not_called()
        self.stop.assert_not_called()
        self.assertTrue(self.intent.exists())
        self.assertFalse(self.ready.exists())

    def test_recovery_requires_all_original_private_creation_records(self):
        for change in ('missing', 'mode', 'linked', 'container', 'role', 'approval', 'noncanonical'):
            with self.subTest(change=change):
                self.fixture()
                self.activate()
                marker = self.created('rabbitmq')
                if change in ('missing', 'linked'):
                    held = self.root/'saved'
                    marker.rename(held)
                    if change == 'linked':
                        marker.symlink_to(held)
                elif change == 'mode':
                    marker.chmod(0o644)
                elif change == 'noncanonical':
                    marker.write_bytes(marker.read_bytes()+b' ')
                else:
                    values = dict(container=self.ids['redis'], role='redis', approval='b'*64)
                    marker.write_bytes(self.creation_record('rabbitmq', **{change:values[change]}))
                self.blocked_before_resume()
                self.stop.assert_not_called()

    def test_failed_creation_quarantines_only_previously_started_services(self):
        self.fixture()
        def create(role):
            if role == 'redis':
                raise ValueError('no confirmed container id')
            return self.create_stopped(role)
        self.create.side_effect = create
        with self.assertRaises(ValueError):
            self.activate()
        self.start.assert_called_once_with('mysql', self.ids['mysql'])
        self.stop.assert_called_once_with('mysql', self.ids['mysql'])
        self.assertFalse(self.created('redis').exists())
        self.assertFalse(self.ready.exists())
        self.assertTrue(self.created('mysql').is_file())

    def test_uncertain_start_stops_attempted_ids_in_reverse_order_and_preserves_receipts(self):
        self.fixture()
        def uncertain(role, cid):
            if role == 'redis':
                self.assertEqual(self.created(role).read_bytes(), self.creation_record(role))
                raise ValueError('uncertain start')
            self.initialize(role, cid)
        self.start.side_effect = uncertain
        self.stop.side_effect = [OSError('first stop failed'), None]
        with self.assertRaises((ValueError, OSError)):
            self.activate()
        attempted = [call(r, self.ids[r]) for r in ROLES[:2]]
        self.assertEqual(self.start.call_args_list, attempted)
        self.assertEqual(self.stop.call_args_list, attempted[::-1])
        self.probe.assert_called_once_with('mysql', self.ids['mysql'])
        self.assertFalse(self.created('rabbitmq').exists())
        self.assertFalse(self.ready.exists())
        for role in ROLES[:2]:
            self.assertEqual(self.created(role).read_bytes(), self.creation_record(role))
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.activate()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.create.call_count, 2)
        self.assertEqual(self.stop.call_count, 2)

    def test_failed_last_probe_attempts_every_stop_even_if_one_fails(self):
        for reboot in (False, True):
            with self.subTest(reboot=reboot):
                self.fixture()
                if reboot:
                    self.activate()
                self.probe.side_effect = [None, None, ValueError('probe failed')]
                self.stop.side_effect = [None, ValueError('uncertain stop'), None]
                with self.assertRaises(ValueError):
                    (self.recover if reboot else self.activate)()
                self.assertEqual(self.stop.call_args_list, [call(r, self.ids[r]) for r in reversed(ROLES)])
                self.assertEqual(self.create.call_count, 3)
                self.assertEqual(self.ready.exists(), reboot)
                self.assertTrue(all((self.root/name).is_file() for name in DATA_FILES))
                if reboot:
                    self.assertFalse((self.root/(S.RECOVERY+E.sha(b'restart')+'.ready')).exists())

    def provision(self):
        self.fixture()
        spec = importlib.util.spec_from_file_location('acl_fixture', ROOT/'tests/test_owner_redis_acl.py')
        fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fixture)
        self.fixture = fixture
        self.acl.write_bytes(fixture.SEED)
        self.directory('config/redis')
        self.seed = self.write('config/redis/users.acl', fixture.SEED)
        self.plan = S.review(*self.args)
        self.raw = E.encode(self.plan)
        self.activate()
        self.original = self.ready.read_bytes()
        self.grants = dict(fixture.APP)
        self.ledger = load('owner_redis_acl').Ledger(self.grants.copy)
        self.acl.write_bytes(fixture.saved(self.grants))
        self.probe.reset_mock()

    def record_grant(self):
        with V._directory(self.path) as (_, fd):
            return self.ledger.record(fd, V, P, E.sha(self.fixture.SEED), self.original)

    def resume_grants(self, boot='grant-boot'):
        with patch.object(E, 'boot_identity', return_value=E.sha(boot.encode())):
            return S.recover(*self.args, self.guard, self.resume, self.probe, self.stop, ledger=self.ledger)

    def test_grant_additions_preserve_seed_and_prior_recovery_receipts(self):
        self.provision()
        self.acl.write_bytes(self.fixture.SEED)
        self.recover('before')
        self.acl.write_bytes(self.fixture.saved(self.grants))
        self.assertEqual(self.record_grant(), E.sha(self.acl.read_bytes()))
        self.resume_grants()
        self.grants['preview'] = E.sha(b'synthetic-preview')
        self.acl.write_bytes(self.fixture.saved(self.grants))
        self.record_grant()
        self.resume_grants('second')
        self.assertEqual(self.resume.call_count, 9)
        self.assertEqual(self.ready.read_bytes(), self.original)
        self.assertEqual(self.seed.read_bytes(), self.fixture.SEED)
        self.assertEqual(self.intent.read_bytes(), self.raw)
        with self.assertRaises(ValueError):
            self.record_grant()
        with self.assertRaises(ValueError):
            self.resume_grants('second')
        self.stop.assert_not_called()

    def test_acl_requires_current_broker_inventory_and_root_receipt(self):
        self.provision()
        with self.assertRaises(ValueError):
            self.resume_grants()
        self.record_grant()
        self.blocked_before_resume()
        self.acl.write_bytes(self.fixture.SEED)
        self.blocked_before_resume()
        self.acl.write_bytes(self.fixture.saved(self.grants))
        self.grants.update({next(iter(self.grants)): E.sha(b'changed')})
        self.acl.write_bytes(self.fixture.saved(self.grants))
        with self.assertRaises(ValueError):
            self.resume_grants()
        with self.assertRaises(ValueError):
            self.record_grant()
        self.resume.assert_not_called()

    def test_acl_rejects_replayed_or_damaged_records(self):
        self.provision()
        self.record_grant()
        first = self.acl.read_bytes()
        self.grants['preview'] = E.sha(b'synthetic-preview')
        self.acl.write_bytes(self.fixture.saved(self.grants))
        self.record_grant()
        self.acl.write_bytes(first)
        self.grants.pop('preview')
        with self.assertRaises(ValueError):
            self.resume_grants()
        self.grants['preview'] = E.sha(b'synthetic-preview')
        self.acl.write_bytes(self.fixture.saved(self.grants))
        record = self.root/'owner-services.redis-acl-1'
        record.chmod(0o644)
        with self.assertRaises(ValueError):
            self.resume_grants()
        record.chmod(0o600)
        record.write_bytes((self.root/'owner-services.redis-acl-2').read_bytes())
        with self.assertRaises(ValueError):
            self.resume_grants()
        self.resume.assert_not_called()

    def test_acl_revalidated_after_each_service_probe(self):
        self.provision()
        self.record_grant()
        def tamper(role, cid):
            if role == 'mysql':
                self.acl.write_bytes(self.acl.read_bytes().replace(b' +get', b' +scan'))
        self.probe.side_effect = tamper
        with self.assertRaises(ValueError):
            self.resume_grants()
        self.resume.assert_called_once_with('mysql', self.ids['mysql'])
        self.stop.assert_called_once_with('mysql', self.ids['mysql'])
        self.assertEqual(self.ready.read_bytes(), self.original)


    def local_fixture(self):
        self.fixture()
        self.inventory = Mock()
        self.inventory.daemon.return_value = (891, 'private-socket')
        self.inventory.resolve.return_value = self.images
        self.client = Mock(create=self.create, start=self.start, stop=self.stop, resume=self.resume)
        self.client.check.return_value = '10.82.0.4'
        self.client.verify_networks.return_value = None
        self.runtime = Mock()
        self.runtime.local_runtime.return_value = self.client
        self.host = Mock(state={'proposal':{'data_dir':str(self.root)}})
        self.records = {role:dict(reference='example/'+role+'@'+digest, configDigest=digest,
                                  platform='linux/amd64') for role,digest in self.images.items()}
        def authorize():
            self.guard()
            return self.records
        self.local_args = (self.path, V, P, E, self.runtime, self.inventory, self.host, self.networks, authorize)
        self.preflight = self.enterContext(patch.object(E, 'require_service_runtime', return_value=None))

    def local_start(self):
        return S.local_services('initialize', *self.local_args, approved=self.raw, probe=self.probe)

    def checked_fixture(self):
        self.local_fixture()
        (self.root/'owner').mkdir(mode=0o700)
        m = self.inventory
        m.LOCK = 'images.lock.json'
        m.O.check.return_value.release = {m.LOCK:b'locked'}
        m.O.profile.return_value = 'core'
        locked = {role:self.records[role]['reference'] for role in ROLES}
        m.V.decode.return_value = locked
        release = E.sha(b'release')
        def recheck():
            self.guard()
            return release
        self.options = dict(release_sha256=release, evidence=self.root/'reports',
                            evidence_sha256=E.sha(b'reports'), security=Mock(), health=Mock(), gate=Mock())
        self.options['security'].verify.return_value = self.records
        self.options['health'].bind.return_value = self.probe
        self.trusted = (*self.local_args[:-1], Mock(side_effect=recheck))

    def test_checked_services_binds_approval_and_rechecks_after_reboot(self):
        self.checked_fixture()
        plan = S.checked_services('review', *self.trusted, **self.options)
        self.inventory.I.validate.assert_called_with(self.inventory.V.decode.return_value, profile='core')
        self.assertEqual(plan['releaseSha256'], self.options['release_sha256'])
        self.assertEqual(plan['evidenceSha256'], self.options['evidence_sha256'])
        self.raw = E.encode(plan)
        S.checked_services('initialize', *self.trusted, approved=self.raw, **self.options)
        self.assertEqual(self.intent.read_bytes(), self.raw)
        original = self.ready.read_bytes()
        self.assertEqual(json.loads(original)['approval'], E.sha(self.raw))
        for role in ROLES:
            self.assertEqual(self.created(role).read_bytes(), self.creation_record(role))
        security = self.options['security']
        security.verify.reset_mock()
        self.options['evidence_sha256'] = E.sha(b'new scan')
        with patch.object(E, 'boot_identity', return_value=E.sha(b'new boot')):
            S.checked_services('recover', *self.trusted, **self.options)
        self.assertEqual(security.verify.call_args.args[1], E.sha(b'new scan'))
        self.assertEqual(self.probe.call_count, 6)
        self.assertEqual(self.create.call_count, 3)
        security.verify_packages.assert_not_called()
        self.assertEqual(self.intent.read_bytes(), self.raw)
        self.assertEqual(self.ready.read_bytes(), original)

    def test_checked_recovery_rejects_an_older_unbound_intent(self):
        self.checked_fixture()
        self.local_start()
        before = self.snapshot()
        with patch.object(E, 'boot_identity', return_value=E.sha(b'new boot')), self.assertRaises(ValueError):
            S.checked_services('recover', *self.trusted, **self.options)
        self.assertEqual(self.snapshot(), before)
        self.resume.assert_not_called()

    def test_checked_recovery_requires_original_release_and_reviewed_bytes(self):
        self.checked_fixture()
        review = S.checked_services('review', *self.trusted, **self.options)
        self.raw = E.encode(review)
        S.checked_services('initialize', *self.trusted, approved=self.raw, **self.options)
        replacement = E.sha(b'replacement with the same image IDs')
        with patch.object(E, 'boot_identity', return_value=E.sha(b'new boot')):
            before = self.snapshot()
            with self.assertRaises(ValueError):
                S.checked_services('recover', *self.trusted[:-1], Mock(return_value=replacement),
                                   **{**self.options, 'release_sha256':replacement})
            with self.assertRaises(ValueError):
                self.recover()
            self.assertEqual(self.snapshot(), before)
            for raw in (E.encode(review['plan']), self.raw + b' ',
                        E.encode(dict(review, evidenceSha256='0'*64)),
                        E.encode(dict(review, evidenceSha256=E.sha(b'spliced scan')))):
                self.intent.write_bytes(raw)
                before = self.snapshot()
                with self.assertRaises(ValueError):
                    S.checked_services('recover', *self.trusted, **self.options)
                self.assertEqual(self.snapshot(), before)
        self.resume.assert_not_called()

    def test_checked_services_refuses_missing_coverage_and_changed_review(self):
        self.checked_fixture()
        raw = E.encode(S.checked_services('review', *self.trusted, **self.options))
        for key in ('evidence_sha256', 'release_sha256'):
            with self.assertRaises(ValueError):
                S.checked_services('initialize', *self.trusted, approved=raw,
                                   **{**self.options, key:E.sha(b'changed')})
        self.options['security'].verify.side_effect = ValueError('incomplete')
        with self.assertRaises(ValueError):
            S.checked_services('initialize', *self.trusted, approved=raw, **self.options)
        self.options['security'].verify_packages.assert_not_called()
        self.create.assert_not_called()
        self.assertFalse(self.intent.exists())

    def test_authenticated_health_uses_current_guard_and_client_on_each_boot(self):
        self.local_fixture()
        health = Mock()
        health.bind.return_value = self.probe
        S.local_services('initialize', *self.local_args, approved=self.raw, health=health)
        with patch.object(E, 'boot_identity', return_value=E.sha(b'new-boot')):
            S.local_services('recover', *self.local_args, health=health)
        self.assertEqual(self.probe.call_args_list, [call(r,self.ids[r]) for r in ROLES] * 2)
        self.assertEqual(health.bind.call_count, 2)
        for binding, factory in zip(health.bind.call_args_list, self.runtime.local_runtime.call_args_list):
            self.assertEqual(binding, call(self.path, V, P, self.client, self.host, E, self.inventory,
                                           factory.args[-1], runtime=self.runtime))

    def test_invalid_or_ambiguous_health_binding_cannot_start(self):
        self.local_fixture()
        health = Mock()
        health.bind.return_value = None
        for opts in [dict(health=object()), dict(health=health, probe=self.probe), dict(health=health)]:
            with self.assertRaises(ValueError):
                S.local_services('initialize', *self.local_args, approved=self.raw, **opts)
        health.bind.assert_called_once()
        self.create.assert_not_called()
        self.start.assert_not_called()

    def test_local_review_checks_but_never_creates(self):
        self.local_fixture()
        before = self.snapshot()
        plan = S.local_services('review', *self.local_args)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(plan['images'], self.images)
        self.assertEqual(plan['networks'], self.networks)
        self.preflight.assert_called_with(self.host)
        self.inventory.resolve.assert_called_with(self.root, self.records)
        self.client.verify_networks.assert_called_with({})
        self.create.assert_not_called()
        self.start.assert_not_called()

    def test_local_first_start_and_checked_reboot(self):
        self.local_fixture()
        self.local_start()
        self.assertTrue(self.ready.is_file())
        self.client.verify_networks.assert_called_with(self.ids)
        self.client.check.assert_called_with('rabbitmq', self.ids['rabbitmq'], running=True)
        self.client.verify_networks.reset_mock()
        with patch.object(E, 'boot_identity', return_value=E.sha(b'new-boot')):
            S.local_services('recover', *self.local_args, probe=self.probe)
        self.assertEqual(self.client.verify_networks.call_args_list[0], call({}))
        self.client.verify_networks.assert_called_with(self.ids)
        self.assertEqual(self.resume.call_args_list, [call(r,self.ids[r]) for r in ROLES])
        self.assertEqual(self.create.call_count, 3)
        self.assertEqual(self.probe.call_count, 6)
        self.stop.assert_not_called()

    def test_local_rejects_unreviewed_or_incomplete_inputs_before_mutation(self):
        self.local_fixture()
        before = self.snapshot()
        for action, opts in [('initialize', {'probe':self.probe}), ('initialize', {'approved':self.raw}),
                             ('recover', {'approved':self.raw, 'probe':self.probe}), ('review', {'probe':self.probe}),
                             ('publish', {})]:
            with self.assertRaises(ValueError):
                S.local_services(action, *self.local_args, **opts)
        self.runtime.local_runtime.assert_not_called()
        self.records.pop('redis')
        with self.assertRaises(ValueError):
            self.local_start()
        self.inventory.resolve.assert_not_called()
        self.assertEqual(before, self.snapshot())

    def test_local_blocks_runtime_or_engine_change_before_intent(self):
        self.local_fixture()
        self.preflight.side_effect = ValueError('blocked')
        with self.assertRaises(ValueError):
            self.local_start()
        self.inventory.daemon.assert_not_called()
        self.preflight.side_effect = None
        self.inventory.daemon.side_effect = ['first','first','second']
        with self.assertRaises(ValueError):
            self.local_start()
        self.assertFalse(self.intent.exists())
        self.create.assert_not_called()

    def test_local_guard_detects_changed_policy_even_if_image_id_matches(self):
        self.local_fixture()
        def tamper(role, cid):
            self.records[role]['configDigest'] = 'sha256:'+'1'*64
        self.probe.side_effect = tamper
        with self.assertRaises(ValueError):
            self.local_start()
        self.stop.assert_called_once_with('mysql', self.ids['mysql'])
        self.assertTrue(self.intent.is_file())
        self.assertFalse(self.ready.exists())

    def test_local_network_mismatch_contains_all_attempted_services(self):
        self.local_fixture()
        def network(active):
            if 'redis' in active:
                raise ValueError('foreign endpoint')
        self.client.verify_networks.side_effect = network
        with self.assertRaises(ValueError):
            self.local_start()
        self.assertEqual(self.stop.call_args_list, [call(r,self.ids[r]) for r in ('redis','mysql')])
        self.probe.assert_called_once_with('mysql', self.ids['mysql'])
        self.assertFalse(self.ready.exists())


if __name__ == '__main__':
    unittest.main()
