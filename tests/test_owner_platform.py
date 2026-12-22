"""Exercise the platform step with a real schema-4 archive and simulated engine. No daemon or network."""
import argparse
from contextlib import contextmanager
import importlib.util
import io
import json
import os
from pathlib import Path
import py_compile
import socket
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


M = load('platform_step', 'scripts/owner_platform.py')
C = load('service_inputs', 'scripts/owner_service_inputs.py')
PROJECTION = load('projection_step', 'scripts/owner_projection.py')
DATA = load('data_step', 'scripts/owner_data.py')
S = load('platform_step_stack', 'scripts/owner_stack.py')
PUBLIC = b'-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n'
if sys.platform == 'linux':
    F = load('platform_source_fixture', 'tests/test_owner_source.py')
    I = load('platform_step_images', 'scripts/owner_images.py')
    E = load('platform_step_engine', 'scripts/owner_engine_install.py')


class Commands(unittest.TestCase):
    def test_only_local_isolated_digest_pull_with_held_lock_and_no_retries(self):
        ref = 'example.invalid/images/test@sha256:' + 'b'*64
        with patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired([], 600)) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                M.pull(ref, 77)
            run.assert_called_once_with(
                ['/usr/bin/docker', '--host=unix:///run/docker.sock', '--config=/etc/autosoft/engine/client',
                 'image', 'pull', '--quiet', '--platform=linux/amd64', '--', ref],
                cwd='/', env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': '/'},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                pass_fds=(77,), check=True, timeout=600)

    def test_cli_rejects_ambiguous_or_inapplicable_inputs_before_probing_host(self):
        pin = ['--release-sha256', 'e'*64]
        for argv in (['guided'], ['guided', *pin, '--release-sha256=' + 'd'*64],
                     ['guided', *pin, '--release=/first', '--release', '/second'],
                     ['status', *pin, '--release=/unused'], ['export-ca', *pin, '--release=/unused'],
                     ['scan-status', *pin], ['status', *pin, '--evidence=/unused'],
                     ['scan-status', *pin, '--evidence=relative', '--evidence-sha256=' + 'f'*64],
                     ['scan-status', *pin, '--evidence=/a', '--evidence=/b', '--evidence-sha256=' + 'f'*64],
                     ['guided', '--release-sha', 'f'*64]):
            with self.subTest(argv=argv), patch.object(sys, 'argv', ['platform', *argv]), \
                    patch.object(sys, 'stderr', io.StringIO()), patch.object(M, 'local', side_effect=AssertionError), \
                    patch.object(os, 'geteuid', create=True, side_effect=AssertionError):
                with self.assertRaises(SystemExit) as exc:
                    M.main()
                self.assertEqual(exc.exception.code, 2)

    def test_redirected_export_emits_only_the_certificate_after_unlocking(self):
        helper = M.ROOT / 'owner_engine_install.py'
        def protected(path):
            return SimpleNamespace(st_uid=0, st_gid=0, st_nlink=1, st_mode=0o100600 if path == helper else 0o40700)
        engine = Mock()
        flags = SimpleNamespace(**{key:getattr(sys.flags, key) for key in dir(sys.flags) if not key.startswith('_')})
        flags.isolated = 1
        self.enterContext(patch.object(M, 'os', SimpleNamespace(geteuid=lambda:0, environ={}, umask=Mock())))
        self.enterContext(patch.object(sys, 'flags', flags))
        self.enterContext(patch.object(sys, 'platform', 'linux'))
        self.enterContext(patch.object(sys, 'dont_write_bytecode', True))
        self.enterContext(patch.object(sys, 'pycache_prefix', None))
        self.enterContext(patch.dict(sys.modules, resource=Mock()))
        self.enterContext(patch.object(Path, 'lstat', protected))
        self.enterContext(patch.object(M, 'local', return_value=engine))
        self.enterContext(patch.object(sys, 'argv', ['platform', 'export-ca', '--release-sha256', 'd'*64]))
        for outcome, expected in (('success', 0), ('missing', 3), ('verification', 1), ('unlock', 1)):
            result = SimpleNamespace(buffer=io.BytesIO())
            errors = io.StringIO()
            @contextmanager
            def locked():
                yield 77
                self.assertEqual(result.buffer.getvalue(), b'')
                if outcome == 'unlock':
                    raise OSError('private diagnostic')
            def export(args, *unused):
                self.assertEqual(args.action, 'export-ca')
                print('incidental output')
                if outcome == 'verification':
                    raise ValueError('private diagnostic')
                return ({'state':'settings-missing'}, 3) if outcome == 'missing' else (PUBLIC, 0)
            engine.locked.side_effect = locked
            with self.subTest(outcome=outcome), patch.object(sys, 'stdout', result), \
                    patch.object(sys, 'stderr', errors), patch.object(M, 'settings', export):
                self.assertEqual(M.main(), expected)
                self.assertEqual(result.buffer.getvalue(), PUBLIC if expected == 0 else b'')
                self.assertNotIn('private diagnostic', errors.getvalue())


@unittest.skipUnless(sys.platform == 'linux', 'Linux protected filesystem required')
class Platform(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = F.P.REQUIRED_ANCHORS.union(F.V.COMPANY_SOURCES, F.V.COMPANY_DEPLOYMENT, {I.COMPOSE})
        files = {path: b'inert\n' for path in paths}
        files.update({prefix + '/fixture.txt': b'' for prefix in F.P.SOURCE_ROOTS})
        files['scripts/bootstrap.py'] = b'raise AssertionError("bundle was executed")\n'
        modes = {name: '100644' for name in files}
        modes['scripts/install.sh'] = '100755'
        cls.payload = F.platform_fixture(files, modes)
        cls.core = F.platform_fixture(files, modes, profile='core')
        cls.refs = sorted(F.reference(key) for key in I.I.KEYS | {'base-node', 'base-python'})

    def setUp(self):
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected process')))
        self.enterContext(patch.object(socket.socket, 'connect', side_effect=AssertionError('unexpected connection')))
        default = '/run' if os.geteuid() == 0 else str(Path.home())
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            prefix='owner-platform-', dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', default))))
        self.addCleanup(F.writable, self.root)
        self.bundle, self.data = self.root / 'bundle', self.root / 'volume'
        for directory in (self.bundle, self.data):
            directory.mkdir(mode=0o700)
        self.dest = self.data / 'owner'
        self.pin = F.emit(self.bundle, self.payload)
        self.args = argparse.Namespace(action='guided', release=str(self.bundle), release_sha256=self.pin)
        self.state = dict(installationId='one', approvalSha256='a'*64, state='ready',
                          proposal=dict(data_dir=str(self.data), install_root=str(self.dest / 'source')))
        self.record = dict(approvalSha256='b'*64, plan={'manifest': {}})
        self.host = Mock(state=self.state, files=object(), lock_fd=77, directory=self.data / 'engine-bundle')
        self.host.execute.return_value = (dict(state='running', approvalSha256=self.record['approvalSha256']), 0)
        self.engine = SimpleNamespace(sha=E.sha, encode=E.encode, approve=E.approve,
                                      history=Mock(return_value=self.record), boot_identity=Mock(return_value='c'*64),
                                      capture=Mock(return_value=b'inert\n'))
        self.pins = {name: E.sha(b'inert\n') for name in M.GUARDS}
        self.missing = set(self.refs[:2])
        self.images = SimpleNamespace(O=I.O, V=I.V, I=I.I, COMPOSE=I.COMPOSE, LOCK=I.LOCK, pin=I.pin,
                                      daemon=Mock(return_value=(123, 'socket')), live=Mock(side_effect=self.live))
        self.pull = self.enterContext(patch.object(M, 'pull', side_effect=self.download))
        self.clock = Mock(return_value=200)
        self.enterContext(patch.object(M, 'time', SimpleNamespace(time=self.clock)))
        self.disk = self.enterContext(patch.object(M.shutil, 'disk_usage', return_value=SimpleNamespace(free=8 << 30)))
        self.review = self.enterContext(patch.object(M, 'decision', wraps=M.decision))

    def download(self, ref, lock):
        self.assertEqual(lock, self.host.lock_fd)
        self.missing.remove(ref)

    def live(self, mapping):
        self.assertEqual(mapping, {ref: ref for ref in mapping})
        return {ref: 'missing' if ref in self.missing else 'matched' for ref in mapping}

    def prepare(self, answers='', tty=True):
        incoming, outgoing = io.StringIO(answers), io.StringIO()
        incoming.isatty = outgoing.isatty = lambda: tty
        with patch.object(sys, 'stdin', incoming), patch.object(sys, 'stderr', outgoing):
            report, rc = M.prepare(self.args, self.host, self.engine, self.images, self.pins)
        for key in ('securityVerified', 'productionAuthorized', 'activationAuthorized', 'servicesStarted'):
            self.assertIs(report[key], False)
        return report, rc

    def stage(self):
        I.O.stage(self.bundle, self.dest, self.pin)
        self.args.release = None

    def scan_fixture(self):
        self.stage()
        self.missing.clear()
        self.images.resolve = Mock()
        self.security = Mock()
        self.security.verify_packages.return_value = dict(packages={}, uncovered={}, comparisonGaps={},
            reviewed={'mysql':'test'}, expiresAtNs=555)
        self.args = argparse.Namespace(action='scan-status', release_sha256=self.pin,
                                       evidence='/private/scan', evidence_sha256='e'*64)
        M.time.time_ns = lambda: 550
        self.diagnostic = self.enterContext(patch.object(sys, 'stderr', io.StringIO()))

    def scan(self):
        return M.scan_status(self.args, self.host, self.engine, self.images, self.pins, self.security, Mock())

    def test_scan_status_inventory_never_grants_startup(self):
        self.scan_fixture()
        state, rc = self.scan()
        self.assertEqual((rc, state['state']), (0,'packages-checked'))
        self.assertFalse(any(state[k] for k in ('servicesStarted','activationAuthorized',
                                                'securityVerified','productionAuthorized')))
        self.images.resolve.assert_called_once_with(self.data, {'mysql':'test'})
        self.security.verify_packages.return_value.update(uncovered={'redis':['redis']},
            comparisonGaps={'mysql':['partial-package-comparison']})
        state, rc = self.scan()
        self.assertEqual((rc, state['state']), (3,'coverage-incomplete'))
        self.assertIn('redis needs separate coverage', self.diagnostic.getvalue())
        self.assertIn('omitted from advisory matching', self.diagnostic.getvalue())
        self.pull.assert_not_called()

    def test_bad_evidence_or_changed_image_never_passes_scan(self):
        self.scan_fixture()
        self.images.resolve.side_effect = ValueError('sensitive')
        with self.assertRaises(M.Stopped) as blocked:
            self.scan()
        self.assertNotIn('sensitive', str(blocked.exception))
        self.images.resolve.side_effect = None
        M.time.time_ns = lambda: 555
        with self.assertRaises(M.Stopped):
            self.scan()
        self.security.verify_packages.reset_mock()
        self.missing.add(self.refs[0])
        with self.assertRaises(M.Stopped):
            self.scan()
        self.security.verify_packages.assert_not_called()
        self.pull.assert_not_called()

    def config_fixture(self):
        self.verifier = 'platform:$2y$12$' + 'x'*53 + '\n'
        self.hashing = self.enterContext(patch.object(C, 'registry_verifier', return_value=self.verifier))
        self.registry_check = self.enterContext(patch.object(C, 'registry_check'))
        self.stage()
        self.missing.clear()
        self.creds = {'openai_key': os.urandom(18).hex(), 'anthropic_key': ''}
        self.public = {'app_network_pool':'10.212.0.0/19', 'backup_directory':'', 'certificate_mode':'selfsigned'}
        self.inputs = Mock()
        self.inputs.collect.return_value = (self.public, self.creds)
        self.quota = self.host.bootstrap._layout.Q
        self.vault = Mock()
        self.stack = Mock(spec=S)
        self.stack.ListenerError = S.ListenerError
        self.certificates = Mock()
        self.certificates.policy.return_value = dict(createPrivateCA=True)
        self.certificates.issue.return_value = dict(identity=os.urandom(18).hex())
        self.certificates.verify.return_value = dict(verifiedPairs=15)
        self.certificates.public_ca.return_value = PUBLIC
        self.stack.plan.return_value = dict(monitoringProfile='full', services=sorted(I.O.SERVICES))
        self.path = self.data / 'owner-configuration.cred'
        self.vault.seal.return_value = b'opaque'
        self.vault.publish.side_effect = lambda path, raw: path.write_bytes(raw)
        self.vault.read.side_effect = lambda path: path.read_bytes()
        def unseal(name, data):
            self.assertEqual(self.vault.seal.call_args.args[0], name)
            self.assertEqual(data, b'opaque')
            return self.vault.seal.call_args.args[1]
        self.vault.unseal.side_effect = unseal

    def settings(self, action='configure', approval='SAVE SETTINGS\n', tty=True, tools=()):
        self.args.action = action
        incoming, outgoing, status = io.StringIO(approval), io.StringIO(), io.StringIO()
        incoming.isatty = outgoing.isatty = status.isatty = lambda: tty
        with patch.object(sys, 'stdin', incoming), patch.object(sys, 'stderr', outgoing), \
                patch.object(sys, 'stdout', status):
            try:
                result, rc = M.settings(self.args, self.host, self.engine, self.images, self.pins,
                                        self.inputs, self.vault, self.stack, self.certificates, C, *tools)
            finally:
                self.assertNotIn(self.creds['openai_key'], outgoing.getvalue())
                self.assertEqual(status.getvalue(), '')
                self.last_console = outgoing.getvalue()
        if action == 'export-ca' and rc == 0:
            self.assertTrue(result == PUBLIC)
            self.pull.assert_not_called()
            return rc, result
        self.assertNotIn(self.creds['openai_key'], json.dumps(result))
        self.assertFalse(any(result[k] for k in ('activationAuthorized','productionAuthorized',
                                                 'securityVerified','servicesStarted')))
        self.pull.assert_not_called()
        return rc, result

    def test_export_rechecks_sealed_record_without_regenerating_or_republishing(self):
        self.config_fixture()
        self.assertEqual(self.settings('export-ca', tty=False)[0], 3)
        self.inputs.collect.assert_not_called()
        self.settings()
        before = self.path.stat().st_ctime_ns
        self.certificates.verify.reset_mock()
        self.assertEqual(self.settings('export-ca', tty=False), (0, PUBLIC))
        self.certificates.verify.assert_called_once()
        self.certificates.public_ca.assert_called_once_with(self.certificates.issue.return_value,
                                                             self.certificates.verify.return_value)
        self.certificates.verify.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.settings('export-ca', tty=False)
        self.certificates.public_ca.assert_called_once()
        self.certificates.issue.assert_called_once()
        self.inputs.collect.assert_called_once()
        self.vault.publish.assert_called_once()
        self.assertEqual(self.path.stat().st_ctime_ns, before)

    def test_service_files_require_a_separate_exact_and_current_decision(self):
        self.config_fixture()
        mapping, projection = Mock(), Mock(wraps=PROJECTION)
        mapping.catalog_status.return_value = dict(current=True, strongProviderConfigured=True)
        projection.READY = PROJECTION.READY
        mapping.directories.return_value = dict.fromkeys(PROJECTION.ROOTS, 0)
        mapping.files.return_value = {'secrets/value': (self.creds['openai_key'].encode(), 0, 0o600)}
        tools = mapping, projection
        self.assertEqual(self.settings('stage-inputs', tools=tools)[0], 3)
        self.assertEqual(self.settings(tools=tools)[0], 0)
        mapping.catalog_status.return_value['current'] = False
        with self.assertRaisesRegex(M.Stopped, 'price review'):
            self.settings('stage-inputs', 'STAGE INPUTS\n', tools=tools)
        mapping.catalog_status.return_value['current'] = True
        rc, cancelled = self.settings('stage-inputs', 'SAVE SETTINGS\n', tools=tools)
        self.assertEqual((rc, cancelled['state'], cancelled['scope']), (2, 'cancelled', 'OWNER_SETTINGS_ONLY'))
        self.assertNotIn('serviceInputsVerified', cancelled)
        self.assertIn('writesPlaintextInsideEncryptedVolume', self.last_console)
        self.assertIn('secrets/value', self.last_console)
        projection.stage.assert_not_called()
        with self.assertRaises(M.Stopped):
            self.settings('stage-inputs', 'STAGE INPUTS\n', tty=False, tools=tools)
        self.review.side_effect = lambda *a: self.engine.boot_identity.configure_mock(return_value='f'*64) or True
        with self.assertRaisesRegex(M.Stopped, 'changed during review'):
            self.settings('stage-inputs', 'STAGE INPUTS\n', tools=tools)
        projection.stage.assert_not_called()
        self.vault.publish.assert_called_once()

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
    def test_verified_files_report_staged_scope_without_changing_the_settings_review(self):
        self.config_fixture()
        vault = load('platform_step_vault', 'scripts/owner_vault.py')
        self.vault._directory, self.vault._mount, self.vault._current = vault._directory, vault._mount, vault._current
        mapping = Mock()
        mapping.catalog_status.return_value = dict(current=True, strongProviderConfigured=True)
        mapping.directories.return_value = dict.fromkeys(PROJECTION.ROOTS, 0)
        mapping.files.return_value = {'secrets/value': (b'fixture', 0, 0o600)}
        tools = mapping, PROJECTION
        self.assertEqual(self.settings(tools=tools)[1]['scope'], 'OWNER_SETTINGS_ONLY')
        for action, state, changed in (('stage-inputs', 'inputs-staged', True),
                                       ('stage-inputs', 'inputs-staged', False),
                                       ('settings-status', 'settings-saved', False)):
            rc, report = self.settings(action, 'STAGE INPUTS\n', tty=changed, tools=tools)
            self.assertEqual((rc, report['scope'], report['state']), (0, 'OWNER_STAGE_INPUTS', state))
            self.assertTrue(report['serviceInputsVerified'])
            self.assertIs(report['serviceInputsChanged'], changed)
        self.assertEqual(json.loads(self.vault.seal.call_args.args[1])['review']['scope'], 'OWNER_SETTINGS_ONLY')
        self.vault.publish.assert_called_once()

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
    def test_broker_approval_follows_verified_data_and_is_separate_from_staging(self):
        self.config_fixture()
        vault = load('data_step_vault', 'scripts/owner_vault.py')
        self.vault._directory, self.vault._mount, self.vault._current = vault._directory, vault._mount, vault._current
        mapping = Mock()
        mapping.catalog_status.return_value = dict(current=True, strongProviderConfigured=True)
        mapping.directories.return_value = {**dict.fromkeys(PROJECTION.ROOTS, 0), 'config/redis': 999}
        mapping.files.return_value = {'config/redis/users.acl': (b'user default reset off\n', 999, 0o600)}
        broker = Mock()
        broker.presence.return_value = False
        layout = self.host.bootstrap._layout
        layout.BROKER_DIRECTORIES = ('builds','repository','artifacts')
        broker.inventory.return_value = {'runtime/artifacts': {'uid':10001, 'gid':10001, 'mode':'0700'}}
        tools = mapping, PROJECTION, DATA, broker
        self.assertEqual(self.settings('prepare-broker', tools=tools)[0], 3)
        self.assertEqual(self.settings(tools=tools)[0], 0)
        self.assertEqual(self.settings('prepare-broker', tools=tools)[0], 3)
        self.assertEqual(self.settings('stage-inputs','STAGE INPUTS\n',tools=tools)[0], 0)
        self.assertEqual(self.settings('prepare-broker', tools=tools)[0], 3)
        self.assertEqual(self.settings('prepare-data','PREPARE DATA\n',tools=tools)[0], 0)
        self.assertEqual(self.settings('prepare-broker','PREPARE DATA\n',tools=tools)[0], 2)
        broker.stage.assert_not_called()
        records = {f'config/runtime-layout/{k}.json': (b'{}\n', 0, 0o600) for k in ('intent','layout','confirmed')}
        def place(path, vault, projection, checked, profile, approved, guard):
            self.assertIs(checked, layout)
            self.assertEqual(json.loads(approved)['scope'], 'OWNER_BROKER_PREPARATION')
            self.assertEqual(json.loads(approved)['layout'], broker.inventory.return_value)
            guard({})
            (self.data/'config/runtime-layout').mkdir(mode=0o700)
            for name,(raw,uid,mode) in records.items():
                target = self.data/name
                target.write_bytes(raw)
                target.chmod(mode)
            guard(records)
            broker.presence.return_value = True
            return records
        broker.stage.side_effect = place
        broker.verify.return_value = records
        rc, initial = self.settings('prepare-broker','PREPARE BROKER\n',tools=tools)
        self.assertEqual((rc, initial['state'], initial['brokerDirectories']), (0,'broker-prepared',3))
        self.assertTrue(initial['brokerStorageChanged'])
        for action in ('settings-status','configure','stage-inputs','prepare-data','prepare-broker'):
            rc, checked = self.settings(action, tty=False, tools=tools)
            self.assertEqual((rc,checked['brokerStorageVerified'],checked['brokerStorageChanged']), (0,True,False))
            self.assertFalse(checked['serviceDataChanged'])
        self.engine.Halt = E.Halt
        self.engine.require_service_runtime = Mock(return_value=None)
        rc, check = self.settings('service-check', tty=False, tools=tools)
        self.assertEqual((rc,check['state'],check['runtimePreflight']), (0,'service-preflight',True))
        self.engine.require_service_runtime.assert_called_once_with(self.host)
        self.engine.require_service_runtime.side_effect = E.Halt('private diagnostic')
        self.engine.service_runtime = Mock(return_value=dict(status='blocked', message='Host incompatible'))
        self.host.platform = dict(osId='rocky')
        with self.assertRaisesRegex(M.Stopped, '^Host incompatible$'):
            self.settings('service-check', tty=False, tools=tools)
        broker.stage.assert_called_once()
        (self.data/'config/runtime-layout/confirmed.json').write_bytes(b'changed')
        for action in ('settings-status','prepare-broker','export-ca'):
            with self.assertRaises(M.Stopped):
                self.settings(action,tty=False,tools=tools)
        self.assertEqual((self.data/'config/runtime-layout/confirmed.json').read_bytes(),b'changed')

    def prepare_data_fixture(self):
        self.config_fixture()
        vault = load('data_step_vault', 'scripts/owner_vault.py')
        self.vault._directory, self.vault._mount, self.vault._current = vault._directory, vault._mount, vault._current
        mapping = Mock()
        mapping.catalog_status.return_value = dict(current=True, strongProviderConfigured=True)
        mapping.directories.return_value = {**dict.fromkeys(PROJECTION.ROOTS, 0), 'config/redis': 999}
        mapping.files.return_value = {'config/redis/users.acl': (b'user default reset off\n', 999, 0o600)}
        tools = mapping, PROJECTION, DATA
        self.assertEqual(self.settings('prepare-data', tools=tools)[0], 3)
        self.assertEqual(self.settings(tools=tools)[0], 0)
        self.assertEqual(self.settings('prepare-data', tools=tools)[0], 3)
        self.assertEqual(self.settings('stage-inputs','STAGE INPUTS\n',tools=tools)[0], 0)
        self.assertEqual(self.settings('prepare-data','STAGE INPUTS\n',tools=tools)[0], 2)
        self.assertFalse(DATA.presence(self.data, 'full'))
        self.assertFalse((self.data/DATA.REGISTRY).exists())
        rc, initial = self.settings('prepare-data','PREPARE DATA\n',tools=tools)
        self.assertEqual((rc, initial['state'], initial['serviceDirectories']), (0, 'data-prepared', 20))
        self.assertTrue(initial['serviceDataChanged'])
        self.assertEqual(list((self.data/DATA.REGISTRY).iterdir()), [])
        return tools

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
    def test_service_check_requires_broker_and_initial_setup_refuses_service_records(self):
        tools = self.prepare_data_fixture()
        with self.assertRaisesRegex(M.Stopped, 'seven preparation steps'):
            self.settings('service-check', tty=False, tools=tools)
        for marker in ('owner-services.intent.json', 'owner-services.ready', 'owner-services.reboot-partial'):
            p = self.data/marker
            p.symlink_to(self.data/'missing')
            with self.assertRaisesRegex(M.Stopped, 'Private service startup records'):
                self.settings('prepare-data', tools=tools)
            self.assertTrue(p.is_symlink())
            p.unlink()

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
    def test_first_setup_refuses_any_transfer_record_before_reading_it(self):
        tools = self.prepare_data_fixture()
        for name in ('owner-seed.intent.json', 'owner-seed.ready'):
            path = self.data/name
            path.symlink_to(self.data/'missing')
            with self.assertRaisesRegex(M.Stopped, 'Registry transfer records exist'):
                self.settings(tools=tools)
            self.assertTrue(path.is_symlink())
            path.unlink()

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
    def test_initial_data_requires_separate_approval_and_never_resets_redis(self):
        tools = self.prepare_data_fixture()
        seed = self.data/DATA.SEED
        before = seed.stat()
        registry = self.data/DATA.REGISTRY
        initial = registry.stat()
        for action in ('settings-status', 'stage-inputs', 'prepare-data'):
            rc, result = self.settings(action, tty=False, tools=tools)
            self.assertEqual((rc,result['serviceDataVerified'],result['serviceDataChanged']), (0,True,False))
            self.assertEqual(seed.stat().st_ctime_ns, before.st_ctime_ns)
            self.assertTrue(os.path.samestat(initial, registry.stat()))
            self.assertEqual(initial.st_ctime_ns, registry.stat().st_ctime_ns)
        seed.write_bytes(b'changed\n')
        for action in ('prepare-data','settings-status','configure','export-ca'):
            with self.assertRaisesRegex(M.Stopped, 'Service storage differs'):
                self.settings(action, tools=tools)
        self.assertEqual(seed.read_bytes(), b'changed\n')
        self.vault.publish.assert_called_once()

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
    def test_unapproved_registry_population_blocks_reruns_and_preserves_receipts(self):
        tools = self.prepare_data_fixture()
        canary = self.data/DATA.REGISTRY/'registry/v2/existing'
        canary.parent.mkdir(parents=True)
        canary.write_bytes(b'preserve')
        protected = (self.path, self.data/DATA.INTENT, self.data/DATA.READY, self.data/DATA.SEED, canary)
        before = {p:(p.stat().st_ctime_ns, p.read_bytes()) for p in protected}
        for action in ('prepare-data','settings-status','configure','stage-inputs','prepare-broker','export-ca'):
            with self.subTest(action=action), self.assertRaisesRegex(M.Stopped, 'Service storage differs'):
                self.settings(action, tty=False, tools=tools)
        self.assertEqual(before, {p:(p.stat().st_ctime_ns, p.read_bytes()) for p in protected})
        self.vault.publish.assert_called_once()
        self.certificates.public_ca.assert_not_called()

    def test_partial_or_fabricated_completion_blocks_status_and_export(self):
        self.config_fixture()
        self.settings()
        for marker in (PROJECTION.INTENT, PROJECTION.READY):
            (self.data/marker).write_bytes(b'incomplete')
            for action in ('configure', 'settings-status', 'stage-inputs', 'export-ca'):
                with self.subTest(marker=marker, action=action), self.assertRaises(M.Stopped):
                    self.settings(action, tools=(Mock(), PROJECTION))
            self.assertEqual((self.data/marker).read_bytes(), b'incomplete')
        self.certificates.public_ca.assert_not_called()
        self.vault.publish.assert_called_once()

    def test_dns_mode_never_exports_an_internal_ca_for_clients(self):
        self.config_fixture()
        self.public['certificate_mode'] = 'route53'
        self.settings()
        with self.assertRaisesRegex(M.Stopped, 'private HTTPS'):
            self.settings('export-ca', tty=False)
        self.certificates.public_ca.assert_not_called()
        self.vault.publish.assert_called_once()

    def test_listener_conflicts_block_plan_save_status_and_export(self):
        self.config_fixture()
        conflict = S.ListenerError('TCP port 443 is in use.')
        self.stack.plan.side_effect = conflict
        with self.assertRaisesRegex(M.Stopped, 'TCP port 443'):
            self.settings()
        self.review.assert_not_called()
        self.stack.plan.side_effect = None
        self.stack.check_listeners.side_effect = [None, conflict]
        with self.assertRaisesRegex(M.Stopped, 'TCP port 443'):
            self.settings()
        self.certificates.issue.assert_not_called()
        self.vault.publish.assert_not_called()
        self.stack.check_listeners.side_effect = None
        self.settings()
        self.stack.check_listeners.side_effect = conflict
        for action in ('configure', 'settings-status', 'export-ca'):
            with self.assertRaisesRegex(M.Stopped, 'TCP port 443'):
                self.settings(action, tty=False)
        self.vault.publish.assert_called_once()
        self.certificates.public_ca.assert_not_called()

    def test_settings_missing_cancel_and_repeat_without_secret_or_service_effects(self):
        self.config_fixture()
        self.assertEqual(self.settings('settings-status', tty=False)[0], 3)
        self.inputs.collect.assert_not_called()
        self.assertEqual(self.settings(approval='\n')[0], 2)
        self.assertFalse(self.path.exists())
        self.vault.seal.assert_not_called()
        self.certificates.issue.assert_not_called()
        self.review.reset_mock()
        rc, result = self.settings()
        self.assertEqual((rc, result['settingsChanged']), (0, True))
        plan = self.review.call_args.args[0]
        self.assertNotIn(self.creds['openai_key'], json.dumps(plan))
        self.assertNotIn('nonce', plan)
        self.assertEqual(plan['configuredSecrets'], ['openai_key'])
        self.assertEqual(plan['releaseSha256'], self.pin)
        self.assertEqual(self.path.read_bytes(), b'opaque')
        before = self.path.stat().st_ctime_ns
        for action in ('configure', 'settings-status'):
            rc, result = self.settings(action)
            self.assertEqual((rc, result['settingsChanged'], result['state']), (0, False, 'settings-saved'))
        self.assertEqual(self.path.stat().st_ctime_ns, before)
        self.assertEqual(self.inputs.collect.call_count, 2)
        self.certificates.issue.assert_called_once()
        self.assertNotIn(self.certificates.issue.return_value['identity'], json.dumps(plan))
        self.vault.publish.assert_called_once()
        self.review.assert_called_once()

    def test_service_credentials_generated_once_after_review_and_never_reported(self):
        self.config_fixture()
        with patch.object(C, 'make', wraps=C.make) as generate:
            self.assertEqual(self.settings(approval='\n')[0], 2)
            generate.assert_not_called()
            rc, result = self.settings()
            self.assertEqual((rc, result['sealedServiceCredentials']), (0, 25))
            saved = json.loads(self.vault.seal.call_args.args[1])
            self.assertEqual(saved['version'], 4)
            self.assertTrue(saved['registryVerifier'] == self.verifier)
            self.assertEqual(saved['review']['credentialPlan'], C.plan('full'))
            reports = [result, self.last_console, saved['review']]
            for action in ('configure', 'settings-status'):
                rc, status = self.settings(action)
                self.assertEqual((rc, status['sealedServiceCredentials']), (0, 25))
                reports.extend((status, self.last_console))
            generate.assert_called_once_with('full')
        public = json.dumps(reports)
        self.assertFalse(any(value in public for value in saved['serviceCredentials'].values()))
        self.assertNotIn(self.verifier.strip(), public)
        self.hashing.assert_called_once()
        self.vault.publish.assert_called_once()

    def test_registry_verifier_error_stops_before_publish(self):
        self.config_fixture()
        self.hashing.side_effect = ValueError('private diagnostic')
        with self.assertRaisesRegex(M.Stopped, 'installed htpasswd') as error:
            self.settings()
        self.assertNotIn('private diagnostic', str(error.exception))
        self.vault.publish.assert_not_called()
        self.vault.seal.assert_not_called()

    def test_missing_malformed_or_wrong_profile_credentials_never_replaced(self):
        self.config_fixture()
        self.settings()
        saved = json.loads(self.vault.seal.call_args.args[1])
        with patch.object(C, 'make') as generate:
            for value in (None, {}, dict(saved['serviceCredentials'], unexpected='x'),
                          {k:v for k,v in saved['serviceCredentials'].items() if 'grafana' not in k}):
                self.vault.unseal.side_effect = None
                self.vault.unseal.return_value = self.engine.encode(dict(saved, serviceCredentials=value))
                with self.assertRaises(ValueError):
                    self.settings()
            older = dict(saved, version=3)
            del older['registryVerifier']
            self.vault.unseal.return_value = self.engine.encode(older)
            with self.assertRaises(M.Stopped):
                self.settings('settings-status')
            previous = dict(saved, version=2)
            del previous['serviceCredentials']
            self.vault.unseal.return_value = self.engine.encode(previous)
            with self.assertRaises(M.Stopped):
                self.settings('settings-status')
            generate.assert_not_called()
        self.vault.unseal.return_value = self.engine.encode(saved)
        self.registry_check.side_effect = ValueError()
        with self.assertRaisesRegex(M.Stopped, 'Registry authentication'):
            self.settings('settings-status')
        self.hashing.assert_called_once()
        self.vault.publish.assert_called_once()

    def test_core_profile_survives_staging_review_and_recheck(self):
        self.bundle = self.root / 'core'
        self.bundle.mkdir(mode=0o700)
        self.args.release = str(self.bundle)
        self.pin = self.args.release_sha256 = F.emit(self.bundle, self.core)
        result, rc = self.prepare('STAGE SOURCE\nFETCH IMAGES\n')
        self.assertEqual((rc, result['monitoringProfile'], result['lockedImages']), (0, 'core', 18))
        self.assertEqual([x.args[0]['monitoringProfile'] for x in self.review.call_args_list], ['core', 'core'])
        self.pull.reset_mock()
        self.config_fixture()
        with self.assertRaisesRegex(M.Stopped, 'profile changed'):
            self.settings()
        self.vault.seal.assert_not_called()
        graph = dict(monitoringProfile='core', services=sorted(I.O.services('core')), modelSha256='a'*64)
        self.stack.plan.return_value = graph
        rc, result = self.settings()
        self.assertEqual((rc, result['monitoringProfile'], result['servicePlan']), (0, 'core', graph))
        self.assertNotIn('grafana', self.review.call_args.args[0]['servicePlan']['services'])
        self.assertEqual(result['sealedServiceCredentials'], 24)
        self.assertNotIn('secrets/grafana/grafana-password',
                         json.loads(self.vault.seal.call_args.args[1])['serviceCredentials'])
        self.stack.plan.return_value = dict(graph, modelSha256='b'*64)
        with self.assertRaisesRegex(M.Stopped, 'configuration changed'):
            self.settings('settings-status', tty=False)
        self.vault.publish.assert_called_once()

    def test_invalid_certificates_never_publish_or_regenerate_existing_identities(self):
        self.config_fixture()
        self.certificates.verify.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.settings()
        self.vault.seal.assert_not_called()
        self.vault.publish.assert_not_called()
        self.certificates.verify.side_effect = None
        self.settings()
        self.certificates.issue.reset_mock()
        self.certificates.verify.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.settings()
        self.certificates.issue.assert_not_called()
        self.vault.publish.assert_called_once()

    def test_settings_require_complete_inventory_and_tty_before_prompt(self):
        self.config_fixture()
        self.missing.update(self.refs)
        with self.assertRaises(M.Stopped):
            self.settings()
        self.missing.clear()
        with self.assertRaises(M.Stopped):
            self.settings(tty=False)
        self.inputs.collect.assert_not_called()
        self.vault.seal.assert_not_called()
        self.pull.assert_not_called()

    def test_settings_expired_or_changed_during_seal_never_published(self):
        self.config_fixture()
        def pause(*args):
            self.clock.return_value += M.LIFETIME
            return b'opaque'
        self.vault.seal.side_effect = pause
        with self.assertRaises(E.Halt):
            self.settings()
        self.vault.seal.side_effect = lambda *a: self.missing.update(self.refs)
        with self.assertRaises(M.Stopped):
            self.settings()
        self.vault.publish.assert_not_called()

    def test_settings_changed_after_approval_or_existing_service_directory_preserved(self):
        self.config_fixture()
        self.review.side_effect = lambda *a: self.creds.update(anthropic_key='changed') or True
        with self.assertRaises(M.Stopped):
            self.settings()
        (self.data/'secrets').mkdir()
        with self.assertRaises(M.Stopped):
            self.settings()
        self.vault.seal.assert_not_called()

    def test_orphaned_enrollment_or_existing_tls_blocks_before_prompt_and_on_status(self):
        self.config_fixture()
        for saved in (False, True):
            if saved:
                self.settings()
            self.inputs.collect.reset_mock()
            self.certificates.issue.reset_mock()
            for name in ('.enrollment-interrupted', 'tls', 'public-tls'):
                pending = self.data/name
                pending.mkdir()
                marker = pending/'keep'
                marker.write_bytes(b'preserve')
                for action in ('configure', 'settings-status'):
                    with self.assertRaisesRegex(M.Stopped, 'enrollment'):
                        self.settings(action)
                    self.assertEqual(marker.read_bytes(), b'preserve')
                pending.rename(self.root/(str(saved)+name))
            self.inputs.collect.assert_not_called()
            self.certificates.issue.assert_not_called()
        self.vault.publish.assert_called_once()

    def test_enrollment_appearing_during_review_stops_before_generation(self):
        self.config_fixture()
        self.review.side_effect = lambda *a: (self.data/'.enrollment-stale').mkdir() or True
        with self.assertRaisesRegex(M.Stopped, 'enrollment'):
            self.settings()
        self.certificates.issue.assert_not_called()
        self.vault.publish.assert_not_called()

    def test_settings_do_not_overwrite_unreadable_or_foreign_records(self):
        self.config_fixture()
        self.settings()
        self.vault.unseal.side_effect = ValueError('bad ciphertext')
        with self.assertRaises(ValueError):
            self.settings()
        self.vault.unseal.side_effect = None
        record = json.loads(self.vault.seal.call_args.args[1])
        for path, key in [('binding','releaseSha256'), ('review','bootSha256'), ('review','scope'),
                          ('secrets','openai_key')]:
            changed = json.loads(json.dumps(record))
            changed[path][key] = 'invalid'
            self.vault.unseal.return_value = E.encode(changed)
            with self.assertRaises(M.Stopped):
                self.settings()
        self.vault.publish.assert_called_once()
        self.inputs.collect.assert_called_once()
        self.assertEqual(self.path.read_bytes(), b'opaque')

    def test_settings_recheck_host_network_and_separate_backup_mount(self):
        self.config_fixture()
        self.public['backup_directory'] = str(self.data/'backup')
        with self.assertRaises(M.Stopped):
            self.settings()
        self.public['backup_directory'] = ''
        self.quota.validate_fresh_network_pool.side_effect = [None, ValueError('route overlap')]
        with self.assertRaises(ValueError):
            self.settings()
        self.vault.seal.assert_not_called()
        self.quota.validate_fresh_network_pool.side_effect = None
        self.settings()
        self.quota.validate_fresh_network_pool.side_effect = ValueError('host route with private diagnostic')
        with self.assertRaises(M.Stopped) as refusal:
            self.settings('settings-status')
        self.assertNotIn('private diagnostic', str(refusal.exception))
        self.vault.publish.assert_called_once()

    def test_isolated_main_ignores_stale_helper_bytecode_and_redacts_errors(self):
        helper = self.root / 'owner_engine_install.py'
        (self.root / 'owner_platform.py').touch()
        self.enterContext(patch.object(sys, 'pycache_prefix', None))
        helper.write_text('raise AssertionError("ran stale helper")\n')
        cached = py_compile.compile(str(helper), doraise=True,
                                    invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        self.assertTrue(Path(cached).is_file())
        helper.write_text('raise ValueError("private diagnostic")\n')
        result = SimpleNamespace(buffer=io.BytesIO())
        errors = io.StringIO()
        flags = SimpleNamespace(**{key: getattr(sys.flags, key) for key in dir(sys.flags) if not key.startswith('_')})
        flags.isolated = 1
        os_stub = SimpleNamespace(geteuid=lambda: 0, environ={}, umask=Mock())
        self.enterContext(patch.object(M, 'os', os_stub))
        self.enterContext(patch.object(M, 'ROOT', self.root))
        self.enterContext(patch.object(sys, 'argv', ['platform', 'status', '--release-sha256', self.pin]))
        self.enterContext(patch.object(sys, 'stdout', result))
        self.enterContext(patch.object(sys, 'stderr', errors))
        self.enterContext(patch.object(sys, 'flags', flags))
        self.enterContext(patch.object(sys, 'dont_write_bytecode', True))

        def protected(path):
            return SimpleNamespace(st_uid=0, st_gid=0, st_nlink=1, st_mode=0o100600 if path == helper else 0o40700)

        with patch.object(Path, 'lstat', protected):
            self.assertEqual(M.main(), 1)
        self.assertEqual(json.loads(result.buffer.getvalue()),
                         dict(state='blocked', productionAuthorized=False, activationAuthorized=False))
        self.assertNotIn('private diagnostic', errors.getvalue())
        self.assertEqual(os_stub.environ.get('HOME'), '/')
        os_stub.umask.assert_called_once_with(0o077)

    def test_guided_two_bound_reviews_then_idempotent_without_original_bundle(self):
        report, rc = self.prepare('STAGE SOURCE\nFETCH IMAGES\n')
        self.assertEqual((rc, report['state'], report['imagesFetched']), (0, 'inventory-verified', 2))
        self.assertTrue(report['sourceVerified'] and report['sourceChanged'])
        self.assertEqual(report['lockedImages'], len(self.refs))
        self.assertEqual(self.pull.call_args_list, [call(ref, 77) for ref in self.refs[:2]])
        first, second = [entry.args[0] for entry in self.review.call_args_list]
        self.assertEqual((first['action'], first['destination']), ('stage-source', str(self.dest)))
        self.assertEqual((second['action'], second['downloads']), ('fetch-images', self.refs[:2]))
        for plan in (first, second):
            self.assertEqual(plan['releaseSha256'], self.pin)
            self.assertEqual(plan['engineApproval'], self.record['approvalSha256'])
            self.assertEqual(plan['storageApproval'], self.state['approvalSha256'])
            self.assertFalse(plan['startsServices'] or plan['deletesData'])
        self.bundle.rename(self.root / 'away')
        self.args.release = None
        before = F.snapshot(self.dest)
        for self.args.action in ('guided', 'status'):
            report, rc = self.prepare(tty=False)
            self.assertEqual((rc, report['sourceChanged'], report['imagesFetched']), (0, False, 0))
            self.assertEqual(before, F.snapshot(self.dest))
        self.assertEqual((self.review.call_count, self.pull.call_count), (2, 2))

    def test_status_never_creates_or_fetches(self):
        self.args.action, self.args.release = 'status', None
        report, rc = self.prepare(tty=False)
        self.assertEqual((rc, report['state'], self.dest.exists()), (3, 'no-source', False))
        self.stage()
        report, rc = self.prepare(tty=False)
        self.assertEqual((rc, report['state'], report['missingImages']), (3, 'missing-images', 2))
        self.review.assert_not_called()
        self.pull.assert_not_called()

    def test_cancellation_at_each_action_preserves_previous_work(self):
        with self.assertRaisesRegex(M.Stopped, 'terminal'):
            self.prepare('STAGE SOURCE\n', tty=False)
        report, rc = self.prepare('FETCH IMAGES\n')
        self.assertEqual((rc, report['state'], self.dest.exists()), (2, 'cancelled', False))
        report, rc = self.prepare('STAGE SOURCE\n\n')
        self.assertEqual((rc, report['state'], report['sourceChanged']), (2, 'cancelled', True))
        I.O.check(self.dest, self.pin)
        self.pull.assert_not_called()

    def test_staged_and_fresh_digest_mismatch_block_all_actions(self):
        self.args.release_sha256 = 'f'*64
        with self.assertRaisesRegex(I.O.Refused, 'independent digest'):
            self.prepare('STAGE SOURCE\n')
        self.assertFalse(self.dest.exists())
        self.stage()
        with self.assertRaisesRegex(I.O.Refused, 'independent digest'):
            self.prepare('FETCH IMAGES\n')
        self.review.assert_not_called()
        self.images.live.assert_not_called()
        self.pull.assert_not_called()

    def test_wrong_compose_locked_storage_or_low_space_prevent_writes(self):
        self.host.execute.return_value = (dict(state='locked'), 3)
        with self.assertRaisesRegex(M.Stopped, 'storage'):
            self.prepare()
        self.host.execute.return_value = (dict(state='running', approvalSha256='b'*64), 0)
        self.engine.capture.return_value = b'other\n'
        with self.assertRaisesRegex(M.Stopped, 'Compose'):
            self.prepare()
        self.engine.capture.return_value = b'inert\n'
        self.disk.return_value.free = 1 << 30
        with self.assertRaisesRegex(M.Stopped, 'space'):
            self.prepare()
        self.assertFalse(self.dest.exists())
        self.review.assert_not_called()
        self.pull.assert_not_called()

    def test_approval_expires_or_destination_appears_during_review(self):
        self.clock.side_effect = [200, 200 + M.LIFETIME]
        with self.assertRaisesRegex(E.Halt, 'expired'):
            self.prepare('STAGE SOURCE\n')
        self.assertFalse(self.dest.exists())
        self.clock.side_effect = None
        self.host.recheck.side_effect = lambda: self.dest.mkdir()
        with self.assertRaisesRegex(M.Stopped, 'Destination'):
            self.prepare('STAGE SOURCE\n')
        self.assertFalse(list(self.dest.iterdir()))
        self.pull.assert_not_called()

    def test_prewrite_rechecks_lifetime_and_free_space_after_guard(self):
        def expire():
            self.clock.return_value += M.LIFETIME

        self.host.recheck.side_effect = expire
        with self.assertRaisesRegex(E.Halt, 'expired'):
            self.prepare('STAGE SOURCE\n')
        self.host.recheck.side_effect = lambda: setattr(self.disk.return_value, 'free', 0)
        with self.assertRaisesRegex(M.Stopped, 'space'):
            self.prepare('STAGE SOURCE\n')
        self.assertFalse(self.dest.exists())

    def test_changes_at_the_guard_block_staging(self):
        for target, value, reason in (
                (self.engine.boot_identity, 'x'*64, 'boot'),
                (self.images.daemon, (123, 'different-socket'), 'Engine'),
                (self.engine.capture, b'new', 'installer'),
                (self.engine.history, {'approvalSha256': 'x'*64}, 'approval')):
            with self.subTest(reason=reason):
                original = target.return_value
                self.host.recheck.side_effect = lambda: setattr(target, 'return_value', value)
                try:
                    with self.assertRaisesRegex(M.Stopped, reason):
                        self.prepare('STAGE SOURCE\n')
                finally:
                    target.return_value = original
                self.assertFalse(self.dest.exists())
        self.pull.assert_not_called()

    def test_partial_conflicting_and_changed_inventory_never_pull(self):
        self.stage()
        initial = self.live({ref: ref for ref in self.refs})
        for states in ({}, {**initial, 'other': 'matched'},
                       *({**initial, self.refs[0]: value} for value in ('changed', 'blocked', 'unknown'))):
            self.images.live.side_effect = [states]
            with self.subTest(states=states), self.assertRaisesRegex(M.Stopped, 'unverifiable'):
                self.prepare('FETCH IMAGES\n')
        self.review.assert_not_called()
        self.images.live.side_effect = [initial, dict.fromkeys(self.refs, 'matched')]
        with self.assertRaisesRegex(M.Stopped, 'inventory changed'):
            self.prepare('FETCH IMAGES\n')
        self.pull.assert_not_called()

    def test_verify_installed_engine_again_before_every_pull(self):
        self.stage()
        original = self.host.execute.return_value
        self.host.execute.side_effect = [original, original, (dict(state='locked'), 3)]
        with self.assertRaisesRegex(M.Stopped, 'installed engine changed'):
            self.prepare('FETCH IMAGES\n')
        self.pull.assert_called_once_with(self.refs[0], 77)
        self.assertTrue(all(entry.args[0].action == 'status' for entry in self.host.execute.call_args_list))

    def test_successful_command_does_not_substitute_for_digest_and_platform_verification(self):
        self.stage()
        self.pull.side_effect = None
        with self.assertRaisesRegex(M.Stopped, 'digest or platform'):
            self.prepare('FETCH IMAGES\n')
        self.pull.assert_called_once_with(self.refs[0], 77)

    def test_after_interruption_review_only_remaining_downloads(self):
        def partial(ref, lock):
            if ref == self.refs[1]:
                raise subprocess.CalledProcessError(1, ['mock'])
            self.download(ref, lock)

        self.stage()
        before = F.snapshot(self.dest)
        self.pull.side_effect = partial
        with self.assertRaisesRegex(M.Stopped, 'Download 2 .*Run status before retrying'):
            self.prepare('FETCH IMAGES\n')
        self.assertEqual(self.pull.call_count, 2)
        self.pull.side_effect = self.download
        report, rc = self.prepare('FETCH IMAGES\n')
        self.assertEqual((rc, report['imagesFetched'], report['missingImages']), (0, 1, 0))
        self.assertEqual([entry.args[0]['downloads'] for entry in self.review.call_args_list],
                         [self.refs[:2], self.refs[1:2]])
        self.assertEqual(before, F.snapshot(self.dest))


if __name__ == '__main__':
    unittest.main()
