"""Post-seed checks using synthetic service files, no daemon, credentials or network."""
import base64
import importlib.util
import os
from pathlib import Path
import shutil
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]


def load(name, folder='scripts'):
    spec = importlib.util.spec_from_file_location(name, ROOT/folder/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if sys.platform == 'linux':
    I, V, P, E, D, B, R, S = (load('owner_'+name) for name in (
        'service_installation', 'vault', 'projection', 'engine_install', 'data', 'broker',
        'registry_storage', 'services'))
    L = load('runtime_layout')
    mirror = load('test_owner_registry_storage', 'tests')
    fixtures = load('test_owner_services', 'tests')


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
class Installation(unittest.TestCase):
    def fixture(self, profile='core'):
        self.root = root = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run'))))
        self.path = root/V.FILENAME
        self.path.write_bytes(base64.b64encode(V._HOST_KEY + bytes(range(150))))
        self.path.chmod(0o600)
        self.boot = self.enterContext(patch.object(E, 'boot_identity', return_value='b'*64))
        self.assets = mirror.RegistryStorage()
        self.addCleanup(self.assets.doCleanups)
        self.assets.setUp()
        expected = self.assets.expected
        runtime = root/'runtime'
        runtime.mkdir()
        runtime.chmod(0o755)
        builds = runtime/'builds'
        builds.mkdir(mode=0o700)
        os.chown(builds, 10001, 10001)
        original, info = os.fstatvfs, builds.lstat()

        def proof(path):
            return L.builds_proof(path, command=lambda args:
                f'{path} tmpfs rw,nosuid,nodev,uid=10001,gid=10001,mode=700 2147483648')

        def space(fd):
            if os.path.samestat(info, os.fstat(fd)):
                return SimpleNamespace(f_blocks=B.LIMIT // 4096, f_frsize=4096)
            return original(fd)

        self.enterContext(patch.object(os, 'fstatvfs', side_effect=space))
        vault = SimpleNamespace(FILENAME=V.FILENAME, _directory=V._directory, _current=V._current, read=V.read,
                                _mount=lambda fd: b'builds' if os.path.samestat(info, os.fstat(fd)) else V._mount(fd))
        layout = SimpleNamespace(BROKER_DIRECTORIES=L.BROKER_DIRECTORIES, builds_proof=proof,
                                 validate_build_mount=L.validate_build_mount,
                                 prepare=lambda root: L.prepare(root, build_mount=proof),
                                 verify=lambda root: L.verify(root, build_mount=proof))
        self.release = 'a'*64
        self.binding = dict(installationId='synthetic', releaseSha256=self.release, encryptedRoot=str(root),
                            monitoringProfile=profile, installerSha256='c'*64, engineApproval='d'*64,
                            storageApproval='e'*64)
        names = sorted([*S.ROLES, 'grafana'] if profile == 'full' else S.ROLES)
        service_plan = dict(monitoringProfile=profile, modelSha256='f'*64, services=names)
        directories = {**dict.fromkeys(P.ROOTS, 0), 'config/redis':999}
        acl = b'user default reset off\n'
        files = {'config/redis/users.acl': (acl, 999, 0o600),
                 'config/mysql-init.sql': (b'-- synthetic\n', 999, 0o600),
                 'config/models.json': (b'{}', 0, 0o644),
                 'config/images.lock.json': (b'{}', 0, 0o644),
                 'config/runtime-manifest.json': (b'{}', 0, 0o644),
                 'config/approved-mirrors.json': (E.encode([dict(targetImage=k) for k in expected]), 0, 0o600)}
        self.guard = Mock(return_value=None)
        self.args = (self.path, vault, P, E, D, B, R, S)
        self.options = dict(layout=layout, binding=self.binding, service_plan=service_plan, directories=directories,
                            files=files, expected=expected, guard=self.guard)
        common = dict(schemaVersion=1, **self.binding, issuedAt=10, expiresAt=910, bootSha256='b'*64,
                      credentialEnvelopeSha256=E.sha(V.read(self.path)), startsServices=False, deletesData=False)
        inputs = dict(common, scope='OWNER_STAGE_INPUTS', action='stage-inputs',
                      modelCatalogSha256=E.sha(b'{}'), writesPlaintextInsideEncryptedVolume=True,
                      layout=P.inventory(directories, files))
        P.stage(self.path, vault, directories, files, E.encode(inputs), self.guard)
        common['servicePlanSha256'] = E.sha(E.encode(service_plan))
        data = dict(common, scope='OWNER_DATA_PREPARATION', action='prepare-data', layout=D.inventory(profile))
        D.stage(self.path, vault, P, profile, acl, E.encode(data), self.guard)
        broker = dict(common, scope='OWNER_BROKER_PREPARATION', action='prepare-broker', layout=B.inventory(layout))
        B.stage(self.path, vault, P, layout, profile, E.encode(broker), lambda _: None)
        self.seed_args = (self.path, vault, P, D, E, profile, acl, lambda t, b: data, expected)
        seed = R.prepare_seed(*self.seed_args)

        def transfer():
            shutil.copytree(self.assets.docker/'registry', root/D.REGISTRY/'registry')

        R.seed(*self.seed_args, E.encode(seed), self.guard, transfer)
        self.worker = fixtures.FirstStart()
        self.worker.root, self.worker.ready = root, root/S.READY
        self.worker.ids = {role:E.sha(role.encode()) for role in S.ROLES}
        self.images = {role:'sha256:'+E.sha(role.encode()) for role in S.ROLES}
        self.networks = {k:E.sha(k.encode()) for k in S.NETWORKS}
        self.local = (self.path, vault, P, E, self.images, self.networks)
        self.raw = self.worker.raw = E.encode(S._envelope(S.review(*self.local), self.release, E.sha(b'scan')))

    def bind(self, action='review', approved=None):
        return I.bind(*self.args, action=action, approved=approved, **self.options)

    def checked_fixture(self, profile='core'):
        self.fixture(profile)
        self.enterContext(patch.object(E, 'require_service_runtime', return_value=None))
        (self.root/'owner').mkdir(mode=0o700)
        plan = self.options['service_plan']
        source = SimpleNamespace(files={'models/catalog.json':b'{}'}, release={
            name:self.options['files']['config/'+name][0] for name in
            ('images.lock.json', 'runtime-manifest.json', 'approved-mirrors.json')})
        host = SimpleNamespace(bootstrap=SimpleNamespace(_layout=self.options['layout']),
                               state=dict(proposal={'data_dir':str(self.root)},
                                          installationId=self.binding['installationId'],
                                          approvalSha256=self.binding['storageApproval']))
        inventory = Mock(LOCK='images.lock.json')
        inventory.O.check.return_value = source
        inventory.O.profile.return_value = profile
        inventory.O.services.return_value = plan['services']
        inventory.V.decode.return_value = self.images
        inventory.resolve.return_value = self.images
        inventory.daemon.return_value = (891, 'test-daemon')
        self.client = Mock()
        self.client.check.return_value = '10.82.0.4'
        self.client.verify_networks.return_value = None
        self.client.create.side_effect = self.worker.ids.get
        self.client.start.side_effect = self.worker.initialize
        self.client.resume.return_value = self.client.stop.return_value = None
        runtime, security, health = Mock(), Mock(), Mock()
        runtime.local_runtime.return_value = self.client
        security.verify.return_value = {name:{'reference':name} for name in S.ROLES}
        health.bind.return_value = Mock(return_value=None)
        self.checked = dict(**self.options, host=host, inventory=inventory, runtime=runtime, health=health,
                            networks=self.networks, evidence=self.root/'reports', evidence_sha256=E.sha(b'scan'),
                            security=security, gate=Mock())

    def activate(self):
        read = self.bind('initialize', self.raw)

        def guard():
            self.assertEqual(read(), self.release)

        def start(role, cid):
            guard()  # Container recorded, still empty.
            self.worker.initialize(role, cid)
            guard()  # Native storage written, readiness pending.

        result = S.activate(*self.local, self.raw, guard, self.worker.ids.get, start,
                            lambda r, c: guard(), Mock(return_value=None), checked_release=self.release)
        self.assertEqual(result['servicesVerified'], 3)
        self.assertEqual(read(), self.release)
        self.boot.return_value = 'c'*64

    def test_seed_start_and_checked_reboot(self):
        for profile in ('core', 'full'):
            with self.subTest(profile=profile):
                self.fixture(profile)
                before = self.worker.snapshot()
                self.assertEqual(self.bind()(), self.release)
                self.assertEqual(before, self.worker.snapshot())
                self.activate()
                with self.assertRaises(ValueError):
                    R.verify_seed(*self.seed_args, self.guard)
                before = self.worker.snapshot()
                read = self.bind('recover')
                self.assertEqual(read(), self.release)
                self.assertEqual(before, self.worker.snapshot())
                resume = Mock(return_value=None)
                S.recover(*self.local, lambda: self.assertEqual(read(), self.release), resume,
                          Mock(return_value=None), Mock(return_value=None), checked_release=self.release)
                self.assertEqual(resume.call_count, 3)
                with self.assertRaises(ValueError):
                    self.bind('recover')
                self.boot.return_value = 'd'*64
                self.assertEqual(self.bind('recover')(), self.release)

    def test_stop_before_adopting_partial_or_unbound_start(self):
        self.fixture()
        for raw in (b'{}', E.encode(S.review(*self.local)), self.raw + b' '):
            with self.assertRaises(ValueError):
                self.bind('initialize', raw)
        self.worker.write(S.INTENT, self.raw, 0)
        before = self.worker.snapshot()
        for args in ((), ('initialize', self.raw), ('recover',)):
            with self.assertRaises(ValueError):
                self.bind(*args)
        self.assertEqual(before, self.worker.snapshot())

    def test_rejects_replaced_storage_acl_and_registry(self):
        for changed in ('mysql', 'redis/users.acl', 'registry', 'unused', 'receipt', 'inputs', 'broker'):
            with self.subTest(changed=changed):
                self.fixture()
                self.activate()
                check = self.bind('recover')
                if changed == 'mysql':
                    (self.root/'mysql').rename(self.root/'former')
                    self.worker.directory('mysql')
                elif changed == 'redis/users.acl':
                    self.worker.acl = self.root/changed
                    self.worker.acl.write_bytes(self.worker.acl.read_bytes())
                elif changed == 'registry':
                    (self.root/'registry'/self.assets.node.data[1].relative_to(self.assets.root)).write_bytes(b'bad')
                elif changed == 'unused':
                    self.worker.write('logs/extra', b'unexpected', 10001)
                elif changed == 'receipt':
                    (self.root/R.READY).write_bytes(b'f'*64 + b'\n')
                elif changed == 'broker':
                    (self.root/B.BASE/'confirmed.json').write_bytes(b'{}')
                else:
                    (self.root/'config/models.json').write_bytes(b'synthetic-private')
                before = self.worker.snapshot()
                with self.assertRaisesRegex(ValueError, '^The private service installation'):
                    check()
                self.assertEqual(before, self.worker.snapshot())

    def test_mirror_targets_sealed_release_and_guard_are_mandatory(self):
        self.fixture()
        with patch.dict(self.options['expected'], {}, clear=True), self.assertRaises(ValueError):
            self.bind()
        with patch.dict(self.binding, releaseSha256='e'*64), self.assertRaises(ValueError):
            self.bind()
        check = self.bind()
        self.guard.side_effect = ValueError('synthetic-private')
        with self.assertRaises(ValueError) as error:
            check()
        self.assertNotIn('synthetic-private', str(error.exception))
        self.guard.side_effect = None
        self.path.write_bytes(base64.b64encode(V._HOST_KEY + b'z'*128))
        with self.assertRaises(ValueError):
            check()

    def test_checked_actions_keep_the_same_trusted_arguments_and_strict_scan(self):
        self.checked_fixture('full')
        opts = self.checked
        with patch.object(S, 'checked_services', wraps=S.checked_services) as target:
            review = I.checked_action('review', *self.args, **opts)
            self.client.create.assert_not_called()
            self.worker.raw = E.encode(review)
            I.checked_action('initialize', *self.args, approved=self.worker.raw, **opts)
            self.assertEqual((self.root/S.INTENT).read_bytes(), self.worker.raw)
            self.boot.return_value = 'c'*64
            fresh = E.sha(b'refreshed scan')
            I.checked_action('recover', *self.args, **{**opts, 'evidence_sha256':fresh})
            self.assertEqual(self.client.resume.call_count, 3)
            self.assertEqual(target.call_count, 3)
            for record, action, pin in zip(target.call_args_list, ('review', 'initialize', 'recover'),
                                           (opts['evidence_sha256'], opts['evidence_sha256'], fresh), strict=True):
                self.assertEqual(record.args[:-1], (action, self.path, self.args[1], P, E, opts['runtime'],
                                                    opts['inventory'], opts['host'], self.networks))
                self.assertTrue(callable(record.args[-1]))
                self.assertEqual(record.kwargs, dict(release_sha256=self.release, evidence=opts['evidence'],
                                                     evidence_sha256=pin, security=opts['security'],
                                                     health=opts['health'], gate=opts['gate'],
                                                     approved=self.worker.raw if action == 'initialize' else None))
        opts['inventory'].O.services.assert_called_with('full')
        opts['inventory'].I.validate.assert_called_with(self.images, profile='full')
        self.assertEqual(opts['security'].verify.call_args.args[1], fresh)
        opts['security'].verify_packages.assert_not_called()

    def test_tampering_blocks_before_authorization_and_no_alternative_probe_or_grants(self):
        self.checked_fixture()
        opts = self.checked
        source = opts['inventory'].O.check.return_value
        with patch.object(S, 'checked_services') as target:
            for mapping, changes in (
                    (source.release, {'images.lock.json':b'bad'}),
                    (source.files, {'models/catalog.json':b'bad'}),
                    (opts['host'].state, {'installationId':'other'}),
                    (opts, {'evidence_sha256':E.sha(b'other')})):
                with patch.dict(mapping, changes), self.assertRaises(ValueError):
                    I.checked_action('initialize', *self.args, approved=self.raw, **opts)
            with patch.object(opts['inventory'].O, 'profile', return_value='full'), self.assertRaises(ValueError):
                I.checked_action('review', *self.args, **opts)
            for key in ('authorize', 'probe', 'ledger'):
                with self.assertRaises(TypeError):
                    I.checked_action('review', *self.args, **opts, **{key:Mock()})
            (self.root/R.READY).write_bytes(b'f'*64 + b'\n')
            with self.assertRaises(ValueError):
                I.checked_action('review', *self.args, **opts)
            target.assert_not_called()
        opts['security'].verify.assert_not_called()
        self.client.create.assert_not_called()

    def test_insufficient_coverage_cannot_record_start(self):
        self.checked_fixture()
        self.checked['security'].verify.side_effect = ValueError('incomplete')
        with self.assertRaises(ValueError):
            I.checked_action('initialize', *self.args, approved=self.raw, **self.checked)
        self.checked['security'].verify.assert_called_once()
        self.checked['security'].verify_packages.assert_not_called()
        self.client.create.assert_not_called()
        self.assertFalse((self.root/S.INTENT).exists())


if __name__ == '__main__':
    unittest.main()
