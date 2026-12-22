"""Exercise the owner engine coordinator without host privileges or services."""
from contextlib import nullcontext
import importlib.util
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

src = Path(__file__).absolute().parents[1] / 'scripts/owner_engine_install.py'
spec = importlib.util.spec_from_file_location('owner_install', src)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
E = m.module('owner_engine.py', src.with_name('owner_engine.py').read_bytes())
LIBRARY_SHA = m.sha(b'synthetic library')


class Records:
    def protected(self, path, **options):
        if not path.is_dir() or path.is_symlink():
            raise ValueError()

    def mkdir(self, path):
        path.mkdir(mode=0o700)

    def write(self, path, value):
        with path.open('xb') as f:
            f.write(m.encode(value))

    def read(self, path):
        return json.loads(path.read_bytes())


class Cases(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.enterContext(patch.object(m, 'HOST', Path(folder.name)))
        self.enterContext(patch.object(m, 'TRIAL', Path(folder.name) / 'trial'))
        self.enterContext(patch.object(m, 'SELINUX', Path(folder.name) / 'selinux-enforce'))
        self.enterContext(patch.object(m.time, 'time', return_value=200))
        self.enterContext(patch.object(m.shutil, 'disk_usage', return_value=SimpleNamespace(free=8 << 30)))
        self.ops = []
        self.i = i = object.__new__(m.Installer)
        i.files = Records()
        i.bootstrap = object()
        i.state = dict(state='ready', installationId='id1', approvalSha256='3'*64,
                       proposal=dict(data_dir=str(m.HOST)))
        i.platform = dict(osId='debian', versionId='12', architecture='x86_64')
        i.storage = SimpleNamespace(status=lambda *_: i.state)
        i.pins = {'installer': '5'*64}
        i.run = lambda action, *args: self.ops.append(action)
        i.recheck = Mock()
        i.stop_after_failure = Mock()
        i.payload = SimpleNamespace(preflight=Mock(), install=lambda *_: self.ops.append('install'),
                                    installed=lambda *_: self.ops.append('readback'))
        i.engine = E
        self.manifest = dict(platform=i.platform, gvisor=dict(sha512='7'*128),
                             files=[dict(path='/' + E.LIBRARY, sha256=LIBRARY_SHA)])
        i.inspect = Mock(return_value=self.manifest)
        self.args = SimpleNamespace(action='plan', bundle='/absent',
                                    manifest_sha256=m.sha(m.encode(self.manifest)))

    def review(self):
        result, rc = self.i.execute(self.args)
        self.assertEqual((rc, result['state'], result['changed']), (0, 'review', False))
        self.assertEqual([], list(m.HOST.iterdir()))
        self.args.action = 'install'
        self.args.issued_at = result['plan']['issuedAt']
        self.args.approve = result['approvalSha256']
        self.ops.clear()
        return result

    def install(self):
        self.review()
        result, rc = self.i.execute(self.args)
        self.assertEqual((rc, result['state'], result['changed']), (0, 'running', True))
        self.assertEqual(self.ops, ['preflight', 'close-gate', 'install', 'readback', 'activate', 'readback', 'verify'])
        self.ops.clear()

    def interrupt(self, stage='activated'):
        self.review()
        write = self.i.files.write
        def crash(path, value):
            write(path, value)
            if path == m.record(stage):
                raise InterruptedError()
        with patch.object(self.i.files, 'write', crash), self.assertRaises(InterruptedError):
            self.i.execute(self.args)
        self.i.lock_fd = 91
        self.i.stop_after_failure.reset_mock()
        self.i.inspect = Mock(side_effect=AssertionError('unexpected input archive'))
        self.args = SimpleNamespace(action='recover', manifest_sha256=self.args.manifest_sha256)
        self.ops.clear()
        self.boot = self.enterContext(patch.object(m, 'boot_identity', return_value='e'*64))
        self.stopped = self.enterContext(patch.object(m, 'verify_stopped'))
        self.confirm = self.enterContext(patch.object(m, 'confirm_recovery', return_value=True))
        self.start = self.enterContext(patch.object(m, 'supervised'))

    def target(self, name, version):
        self.i.platform.update(osId=name, versionId=version)
        self.args.manifest_sha256 = m.sha(m.encode(self.manifest))

    def service_host(self):
        self.install()
        self.i.lock_fd = 91
        self.machine = self.enterContext(patch.object(m, 'machine', return_value=self.i.platform.copy()))
        cli = self.enterContext(patch.object(m.subprocess, 'run'))
        cli.return_value.stdout = m.encode(['name=apparmor', 'name=seccomp,profile=builtin', 'name=cgroupns'])
        return cli

    def test_rocky_missing_enforcement_leaves_service_start_blocked(self):
        self.target('rocky', '9.9')
        with patch.object(m.subprocess, 'run') as cli:
            proposal = self.review()
            self.assertIn('SELinux', proposal['plan']['changes']['serviceLimit'])
            self.assertIs(proposal['plan']['changes']['activationAuthorized'], False)
            result, rc = self.i.execute(self.args)
            status, code = self.i.execute(SimpleNamespace(action='status'))
            self.assertEqual((rc, code, result['state'], status['state']), (0, 0, 'running', 'running'))
            for value in (proposal, result, status):
                self.assertIs(value['activationAuthorized'], False)
                self.assertEqual(value['serviceRuntime']['status'], 'blocked')
                self.assertEqual(value['serviceRuntime']['reason'], 'selinux-process-labels')
            self.ops.clear()
            with self.assertRaisesRegex(m.Halt, 'SELinux'):
                m.require_service_runtime(self.i)
            self.assertEqual(self.ops, ['readback', 'verify'])
            cli.assert_not_called()

    def rocky_service_host(self, digest=m.ROCKY_RUNSC):
        sysfs = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(m, 'SELINUX', sysfs/'enforce'))
        m.SELINUX.write_bytes(b'1')
        self.manifest['gvisor']['files'] = [dict(path='runsc', sha256=digest)]
        self.target('rocky', '9.9')
        cli = self.service_host()
        cli.return_value.stdout = m.encode(['name=selinux','name=seccomp,profile=builtin','name=cgroupns'])
        return cli

    def test_only_the_approved_rocky_build_can_use_the_scoped_exception(self):
        cli = self.rocky_service_host()
        status, code = self.i.execute(SimpleNamespace(action='status'))
        self.assertEqual((code, status['serviceRuntime']['reason']), (0,'scoped-runsc-label-exception'))
        self.assertFalse(status['activationAuthorized'])
        self.assertIn('lose per-container SELinux confinement', status['serviceRuntime']['message'])
        self.assertIsNone(m.require_service_runtime(self.i))
        self.assertEqual(m.runsc_security_options(self.i), ('label=disable',))
        for bad in (['name=seccomp,profile=builtin'], ['name=selinux'],
                    ['name=seccomp,profile=builtin','name=selinux','name=selinux'],
                    ['name=selinux','name=seccomp,profile=custom'],
                    ['name=selinux','name=seccomp,profile=builtin','name=apparmor']):
            cli.return_value.stdout = m.encode(bad)
            with self.assertRaises(m.Halt):
                m.require_service_runtime(self.i)

    def test_unqualified_rocky_binary_cannot_inherit_the_exception(self):
        self.rocky_service_host('f'*64)
        with self.assertRaisesRegex(m.Halt, 'tested runsc'):
            m.require_service_runtime(self.i)

    def test_rocky_policy_drift_blocks_the_runtime(self):
        cli = self.rocky_service_host()
        def changed(*args, **kwargs):
            m.SELINUX.write_bytes(b'0')
            return cli.return_value
        cli.side_effect = changed
        with self.assertRaises(m.Halt):
            m.require_service_runtime(self.i)
        for value in (b'0', b'10', b'', b'1\n0'):
            m.SELINUX.write_bytes(value)
            with self.assertRaises(m.Halt):
                m.runsc_security_options(self.i)
        with self.assertRaises(m.Halt):
            m.runsc_security_options(SimpleNamespace(platform=self.i.platform))

    def test_rocky_clean_host_status_before_storage_and_preapproval_notice(self):
        target = dict(ID='rocky', VERSION_ID='9.9')
        report = io.BytesIO()
        runtime = SimpleNamespace(platform='linux', version_info=(3, 12), flags=SimpleNamespace(isolated=1),
                                  dont_write_bytecode=True, stdout=SimpleNamespace(buffer=report))
        with patch.object(m.sys, 'argv', ['installer', 'status']), patch.object(m, 'sys', runtime), \
                patch.object(m.os, 'geteuid', return_value=0), patch.object(m.os, 'umask'), \
                patch.dict(m.os.environ), patch.object(m, 'HOST', m.HOST/'absent'), \
                patch.object(m.os, 'uname', return_value=SimpleNamespace(machine='x86_64')), \
                patch.object(m.platform, 'freedesktop_os_release', return_value=target), \
                patch.object(m, 'Installer', side_effect=AssertionError), \
                patch.object(m.subprocess, 'run', side_effect=AssertionError):
            self.assertEqual(m.main(), 3)
        state = json.loads(report.getvalue())
        self.assertEqual((state['state'], state['activationAuthorized']), ('unprepared', False))
        self.assertEqual(state['serviceRuntime']['requiredFeature'], 'linux.selinux.enabled')
        self.assertIn('Keep SELinux enforcing', state['serviceRuntime']['nextStep'])
        self.target('rocky', '9.9')
        approval = self.review()
        answer, display = io.StringIO('\n'), io.StringIO()
        answer.isatty = display.isatty = lambda: True
        with patch.object(m.sys, 'stdin', answer), patch.object(m.sys, 'stderr', display):
            self.assertFalse(m.confirm(approval['plan'], approval['approvalSha256']))
        self.assertTrue(display.getvalue().startswith('Workload startup blocked.'))
        self.assertIn('Debian 12 or 13', display.getvalue())

    def feature_case(self):
        self.target('rocky', '10.3')
        row = dict(path='runsc', bytes=3, mode=0o755, sha256=m.sha(b'abc'))
        self.manifest['gvisor']['files'] = [row]
        self.args.manifest_sha256 = m.sha(m.encode(self.manifest))
        self.install()
        self.enterContext(patch.object(m, 'machine', return_value=self.i.platform.copy()))
        source = io.BytesIO(b'abc')
        source.fileno = lambda: 87
        self.enterContext(patch.object(E, 'held', side_effect=lambda *_: nullcontext((source, 3))))
        original = m.os.fstat
        self.enterContext(patch.object(m.os, 'fstat', side_effect=lambda fd: (
            SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100755) if fd == 87 else original(fd))))
        self.probe = SimpleNamespace(action='status', runtime_features=True)
        return source

    def test_declared_features_cannot_grant_startup_even_when_reported_true(self):
        self.feature_case()
        with patch.object(m.subprocess, 'run') as cli:
            for enabled in (False, True):
                def respond(argv, **kwargs):
                    self.assertEqual(self.ops, ['readback', 'verify'])
                    self.assertEqual(argv, ['/usr/local/bin/runsc', 'features'])
                    self.assertEqual(kwargs['executable'], '/proc/self/fd/87')
                    self.assertEqual(kwargs['pass_fds'], (87,))
                    self.assertEqual((kwargs['user'], kwargs['group'], kwargs['extra_groups']), (65534, 65534, ()))
                    self.assertEqual(kwargs['env'], m.ENV)
                    self.assertTrue(kwargs['check'])
                    self.assertLessEqual(kwargs['timeout'], 10)
                    kwargs['stdout'].write(m.encode(dict(linux=dict(selinux=dict(enabled=enabled)), extra='PRIVATE')))
                cli.side_effect = respond
                self.ops.clear()
                status, code = self.i.execute(self.probe)
                self.assertEqual((code, status['serviceRuntime']['status']), (0, 'blocked'))
                evidence = status['runtimeFeatures']
                self.assertIs(evidence['selinuxEnabled'], enabled)
                self.assertIs(evidence['activationAuthorized'], False)
                self.assertEqual(evidence['runscSha256'], m.sha(b'abc'))
                self.assertNotIn('PRIVATE', str(status))
                with self.assertRaisesRegex(m.Halt, 'SELinux'):
                    m.require_service_runtime(self.i)
            self.assertEqual(cli.call_count, 2)

    def test_feature_probe_blocks_missing_ambiguous_malformed_or_oversized_evidence(self):
        self.feature_case()
        for raw in (b'', b'PRIVATE', b'{}', b'\xff', b'x'*(m.FEATURE_LIMIT + 1),
                    b'{"linux":{"selinux":{"enabled":1}}}', b'{"linux":{"selinux":{"enabled":"false"}}}',
                    b'{"linux":{"selinux":{"enabled":true,"enabled":false}}}',
                    b'{"linux":{"selinux":{"enabled":false}},"unknown":NaN}'):
            with self.subTest(raw=raw[:12]), patch.object(m.subprocess, 'run',
                    side_effect=lambda *a, **k: k['stdout'].write(raw)), self.assertRaises(m.Halt) as caught:
                self.i.execute(self.probe)
            self.assertNotIn('PRIVATE', str(caught.exception))
        with patch.object(m.subprocess, 'run', side_effect=m.subprocess.TimeoutExpired('PRIVATE', 10)), \
                self.assertRaises(m.Halt) as caught:
            self.i.execute(self.probe)
        self.assertNotIn('PRIVATE', str(caught.exception))

    def test_feature_probe_does_not_execute_on_changed_binary_or_unverified_engine(self):
        source = self.feature_case()
        with patch.object(m.subprocess, 'run', side_effect=AssertionError):
            source.write(b'bad')
            with self.assertRaisesRegex(m.Halt, 'runtime feature declaration'):
                self.i.execute(self.probe)
            with patch.dict(self.i.pins, installer='f'*64), self.assertRaisesRegex(m.Halt, 'approved engine'):
                self.i.execute(self.probe)
            with patch.dict(self.i.state, state='locked'), patch.object(m, 'verify_stopped'):
                result, rc = self.i.execute(self.probe)
                self.assertEqual((rc, result['state']), (3, 'locked'))
                self.assertNotIn('runtimeFeatures', result)

    def test_rocky_recovery_restores_only_the_engine(self):
        self.target('rocky', '10.3')
        self.interrupt()
        status, code = self.i.execute(self.args)
        self.assertEqual((code, status['state'], status['serviceRuntime']['status']), (0, 'running', 'blocked'))
        self.assertIs(status['activationAuthorized'], False)
        self.assertIn('SELinux', self.confirm.call_args.args[0]['serviceLimit'])
        self.start.assert_called_once()
        with self.assertRaisesRegex(m.Halt, 'SELinux'):
            m.require_service_runtime(self.i)

    def test_explicit_default_apparmor_profile_and_ambiguous_policy(self):
        cli = self.service_host()
        verified = ['name=apparmor,profile=default', 'name=seccomp,profile=builtin', 'name=cgroupns']
        cli.return_value.stdout = m.encode(verified)
        self.assertIsNone(m.require_service_runtime(self.i))
        for bad in (verified + ['name=apparmor'], verified + ['name=selinux'],
                    ['name=apparmor,profile=custom', *verified[1:]], [verified[0], verified[2]]):
            cli.return_value.stdout = m.encode(bad)
            with self.assertRaises(m.Halt):
                m.require_service_runtime(self.i)

    def test_service_check_requires_a_verified_engine_each_time(self):
        with patch.object(m.subprocess, 'run') as cli:
            with self.assertRaises(m.Halt):
                m.require_service_runtime(SimpleNamespace(platform=self.i.platform))
            with self.assertRaisesRegex(m.Halt, 'running engine'):
                m.require_service_runtime(self.i)
            self.install()
            with patch.dict(self.i.state, state='locked'), patch.object(m, 'verify_stopped') as stopped:
                with self.assertRaisesRegex(m.Halt, 'running engine'):
                    m.require_service_runtime(self.i)
                stopped.assert_called_once()
            with patch.dict(self.i.pins, installer='f'*64), self.assertRaisesRegex(m.Halt, 'approved engine'):
                m.require_service_runtime(self.i)
            cli.assert_not_called()

    def test_debian_service_check_reads_verified_local_daemon_without_authorizing_start(self):
        cli = self.service_host()
        self.assertEqual(m.runsc_security_options(self.i), ())
        status, code = self.i.execute(SimpleNamespace(action='status'))
        self.assertEqual((code, status['serviceRuntime']['status']), (0, 'unqualified'))
        self.assertIs(status['activationAuthorized'], False)
        cli.assert_not_called()
        self.ops.clear()
        self.assertIsNone(m.require_service_runtime(self.i))
        self.assertEqual(self.ops, ['readback', 'verify'])
        cli.assert_called_once_with(['/usr/bin/docker', '--host=unix:///run/docker.sock',
                                     '--config=/etc/autosoft/engine/client', 'info', '--format', '{{json .SecurityOptions}}'],
                                    cwd='/', env=m.ENV, stdin=m.subprocess.DEVNULL, stdout=m.subprocess.PIPE,
                                    stderr=m.subprocess.DEVNULL, check=True, timeout=15, pass_fds=(91,))

    def test_debian_selinux_or_unknown_policy_also_blocks_services(self):
        self.target('debian', '13')
        cli = self.service_host()
        cli.return_value.stdout = m.encode(['name=seccomp,profile=builtin', 'name=cgroupns'])
        self.assertIsNone(m.require_service_runtime(self.i))
        cli.reset_mock()
        for error, reason in ((None, 'selinux-process-labels'), (PermissionError(), 'host-policy-unavailable')):
            with self.subTest(reason=reason), patch.object(m, 'SELINUX') as flag:
                flag.lstat.side_effect = error
                status, code = self.i.execute(SimpleNamespace(action='status'))
                self.assertEqual((code, status['state'], status['serviceRuntime']['reason']), (0, 'running', reason))
                with self.assertRaises(m.Halt):
                    m.require_service_runtime(self.i)
        cli.assert_not_called()
        self.assertEqual(m.service_runtime(dict(self.i.platform, versionId='14'))['status'], 'blocked')

    def test_service_check_rejects_missing_ambiguous_or_incompatible_live_security_evidence(self):
        cli = self.service_host()
        seccomp = 'name=seccomp,profile=builtin'
        for raw in (b'', b'x' * 4097, b'\xff', b'not-json', b'{}', b'[]', b'[1]', m.encode(['name=cgroupns']),
                    m.encode([seccomp, 'name=selinux']), m.encode(['name=seccomp,profile=custom']),
                    m.encode([seccomp, seccomp]), m.encode([seccomp, 'name=unknown'])):
            with self.subTest(raw=raw[:64]), self.assertRaises(m.Halt):
                cli.return_value.stdout = raw
                m.require_service_runtime(self.i)
        cli.side_effect = m.subprocess.TimeoutExpired('private-error', 15)
        with self.assertRaisesRegex(m.Halt, '^Service runtime verification failed') as failure:
            m.require_service_runtime(self.i)
        self.assertNotIn('private-error', str(failure.exception))

    def test_service_check_refuses_changes_during_readback(self):
        cli = self.service_host()
        self.machine.side_effect = [self.i.platform.copy(), dict(self.i.platform, versionId='13')]
        with self.assertRaisesRegex(m.Halt, 'changed during'):
            m.require_service_runtime(self.i)
        self.machine.side_effect = None
        def policy_change(*args, **kwargs):
            m.SELINUX.touch()
            return cli.return_value
        cli.side_effect = policy_change
        with self.assertRaisesRegex(m.Halt, 'changed during'):
            m.require_service_runtime(self.i)

    def test_recover_after_activation_has_one_reviewed_trial_and_persistent_receipts(self):
        self.interrupt()
        def trial(command, lock_fd, timeout):
            self.assertEqual(command, ['/usr/bin/systemctl', 'start', 'containerd.service', 'docker.service'])
            self.assertEqual(lock_fd, 91)
            self.assertTrue(m.record('recovery-approved').is_file())
            self.assertTrue(m.TRIAL.is_dir())
            self.assertFalse((m.HOST/m.ENABLED).exists())
            self.assertFalse(m.record('complete').exists())
            self.ops.append('start')
        self.start.side_effect = trial
        result, rc = self.i.execute(self.args)
        self.assertEqual((rc, result['state'], result['changed']), (0, 'running', True))
        self.assertEqual(self.ops, ['readback','verify-stopped']*2 + ['start','readback','verify'])
        self.assertEqual(result['recoveryApprovalSha256'], self.confirm.call_args.args[1])
        self.assertEqual(self.confirm.call_args.args[0]['confirmedStage'], 'activated')
        self.assertTrue((m.HOST/m.ENABLED).is_dir())
        self.assertFalse(m.TRIAL.exists())
        self.ops.clear()
        with self.assertRaisesRegex(m.Halt, 'already permitted'):
            self.i.execute(self.args)
        self.start.assert_called_once()
        self.assertEqual(self.ops, [])
        status, code = self.i.execute(SimpleNamespace(action='status'))
        self.assertEqual((code, status['changed'], self.ops), (0, False, ['readback','verify']))
        m.record('recovery-complete').write_bytes(m.encode(m.marker('recovery-complete', '1'*64)))
        with self.assertRaisesRegex(m.Halt, 'evidence differs'):
            self.i.execute(SimpleNamespace(action='status'))

    def test_affected_receipt_remains_readable_but_stops_before_docker(self):
        cli = self.service_host()
        prior = m.history(self.i.files)
        with patch.object(E, 'BLOCKED_LIBSECCOMP_SHA256', LIBRARY_SHA):
            with self.assertRaisesRegex(m.Halt, 'libseccomp.*reviewed engine rebuild'):
                m.require_service_runtime(self.i)
            self.assertEqual(m.history(self.i.files), prior)
        self.assertEqual(self.ops, [])
        cli.assert_not_called()

    def test_affected_interrupted_installation_preserved_without_recovery_attempt(self):
        self.interrupt()
        prior = m.installation_records(self.i.files)
        with patch.object(E, 'BLOCKED_LIBSECCOMP_SHA256', LIBRARY_SHA):
            with self.assertRaisesRegex(m.Halt, 'libseccomp'):
                self.i.execute(self.args)
        self.assertEqual(m.installation_records(self.i.files), prior)
        self.assertFalse(m.record('recovery-approved').exists())
        self.confirm.assert_not_called()
        self.start.assert_not_called()

    def test_recover_after_complete_does_not_replace_original_receipt(self):
        self.interrupt('complete')
        before = m.record('complete').stat()
        self.assertEqual(self.i.execute(self.args)[1], 0)
        self.assertEqual(m.record('complete').stat().st_ino, before.st_ino)
        self.assertEqual(self.confirm.call_args.args[0]['confirmedStage'], 'complete')
        self.start.assert_called_once()

    def test_recovery_never_starts_an_unconfirmed_activation(self):
        self.interrupt('placed')
        with self.assertRaisesRegex(m.Halt, 'activation is unconfirmed'):
            self.i.execute(self.args)
        self.assertEqual(self.ops, [])
        self.confirm.assert_not_called()
        self.start.assert_not_called()

    def test_recovery_requires_new_boot_same_digest_platform_tools_and_clean_records(self):
        self.interrupt()
        plan = self.i.files.read(m.record('approved'))['plan']
        for change in (patch.object(self.boot, 'return_value', plan['bootSha256']),
                       patch.object(self.args, 'manifest_sha256', 'a'*64),
                       patch.object(self.i, 'platform', {'osId':'rocky'}),
                       patch.object(self.i, 'pins', {'changed':'b'*64}),
                       patch.dict(self.i.state, installationId='other'),
                       patch.dict(self.i.state, approvalSha256='9'*64)):
            with change, self.assertRaises(m.Halt):
                self.i.execute(self.args)
        for path in (m.TRIAL, m.HOST/m.ENABLED, m.record('unknown'), m.record('recovery-approved')):
            path.mkdir()
            with self.subTest(path=path), self.assertRaises(m.Halt):
                self.i.execute(self.args)
            path.rmdir()
        self.assertEqual(self.ops, [])
        self.confirm.assert_not_called()
        self.start.assert_not_called()

    def test_locked_or_active_or_changed_payload_never_prompts(self):
        self.interrupt()
        with patch.dict(self.i.state, state='locked'):
            status, code = self.i.execute(self.args)
            self.assertEqual((status['state'], code), ('locked', 3))
        self.stopped.assert_called_once()
        self.stopped.side_effect = m.Halt('socket active')
        with self.assertRaisesRegex(m.Halt, 'socket active'):
            self.i.execute(self.args)
        self.stopped.side_effect = None
        self.i.payload.installed = Mock(side_effect=ValueError('payload changed'))
        with self.assertRaisesRegex(ValueError, 'payload changed'):
            self.i.execute(self.args)
        self.confirm.assert_not_called()
        self.start.assert_not_called()

    def test_declined_recovery_leaves_original_receipts_and_no_trial(self):
        self.interrupt()
        before = {p:p.read_bytes() for p in m.HOST.iterdir()}
        self.confirm.return_value = False
        result, rc = self.i.execute(self.args)
        self.assertEqual((rc, result['state'], result['changed']), (2, 'cancelled', False))
        self.assertEqual(before, {p:p.read_bytes() for p in m.HOST.iterdir()})
        self.start.assert_not_called()

    def test_recovery_rechecks_after_review_and_expires_before_trial(self):
        self.interrupt()
        self.i.payload.installed = Mock(side_effect=[None, ValueError('replaced payload')])
        with self.assertRaisesRegex(ValueError, 'replaced payload'):
            self.i.execute(self.args)
        self.i.payload.installed = Mock()
        def expire(*args):
            m.time.time.return_value += m.LIFETIME
            return True
        self.confirm.side_effect = expire
        with self.assertRaisesRegex(m.Halt, 'expired'):
            self.i.execute(self.args)
        self.assertFalse(m.record('recovery-approved').exists())
        self.start.assert_not_called()

    def test_failed_live_trial_stops_units_with_no_permit_or_retry(self):
        self.interrupt()
        self.i.verify = Mock(side_effect=ValueError('verification failed'))
        with self.assertRaisesRegex(ValueError, 'verification failed'):
            self.i.execute(self.args)
        self.i.stop_after_failure.assert_called_once_with()
        self.assertFalse(m.TRIAL.exists())
        self.assertFalse((m.HOST/m.ENABLED).exists())
        self.assertFalse(m.record('complete').exists())
        self.assertTrue(m.record('recovery-approved').exists())
        with self.assertRaisesRegex(m.Halt, 'earlier recovery'):
            self.i.execute(self.args)
        self.start.assert_called_once()

    def test_interruption_after_recovery_receipt_never_grants_startup(self):
        self.interrupt('complete')
        original = self.i.files.write
        def fail(path, value):
            original(path, value)
            if path == m.record('recovery-complete'):
                raise OSError('flush uncertain')
        with patch.object(self.i.files,'write',fail), self.assertRaisesRegex(OSError, 'flush'):
            self.i.execute(self.args)
        self.i.stop_after_failure.assert_called_once_with()
        self.assertFalse((m.HOST/m.ENABLED).exists())
        with self.assertRaisesRegex(m.Halt, 'earlier recovery'):
            self.i.execute(self.args)
        self.start.assert_called_once()

    def test_recovery_confirmation_requires_interactive_exact_words(self):
        for text, accepted in [('INSTALL ENGINE', False), ('', False), ('recover engine', False), ('RECOVER ENGINE', True)]:
            answer, display = io.StringIO(text+'\n'), io.StringIO()
            with patch.object(m.sys,'stdin',answer), patch.object(m.sys,'stderr',display):
                with self.assertRaisesRegex(m.Halt, 'interactive'):
                    m.confirm_recovery({}, 'a'*64)
                answer.isatty = display.isatty = lambda: True
                self.assertEqual(m.confirm_recovery({}, 'a'*64), accepted)
                self.assertIn('Type RECOVER ENGINE to proceed', display.getvalue())

    def test_exact_approval_replays_only_readback_after_expiry(self):
        self.install()
        with patch.object(m.time, 'time', return_value=10000):
            result, rc = self.i.execute(self.args)
        self.assertEqual((rc, result['changed']), (0, False))
        self.assertEqual(self.ops, ['readback', 'verify'])

    def test_post_reboot_status_requires_no_original_archive(self):
        self.install()
        self.i.inspect.side_effect = AssertionError
        with patch.object(m, 'approve', side_effect=AssertionError):
            result, rc = self.i.execute(SimpleNamespace(action='status'))
        self.assertEqual((rc, result['productionAuthorized']), (0, False))
        self.assertEqual(self.ops, ['readback', 'verify'])

    def test_locked_stops_before_readback(self):
        self.install()
        self.i.state = dict(state='locked')
        with patch.object(m, 'verify_stopped') as stopped:
            result, rc = self.i.execute(self.args)
        stopped.assert_called_once_with()
        self.assertEqual((rc, result['state'], self.ops), (3, 'locked', []))

    def test_locked_with_unexpected_activity(self):
        self.i.state = dict(state='locked')
        for state in ('active', 'unknown', 'activating'):
            with self.subTest(state=state), patch.object(m.subprocess, 'check_output',
                    return_value='LoadState=loaded\nActiveState='+state), self.assertRaises(m.Halt):
                self.i.execute(self.args)

    def test_trial_never_grants_startup_on_failed_verification(self):
        self.review()
        self.i.verify = Mock(side_effect=ValueError)
        with self.assertRaises(ValueError):
            self.i.execute(self.args)
        self.i.stop_after_failure.assert_called_once_with()
        self.assertFalse(m.TRIAL.exists())
        self.assertFalse((m.HOST/m.ENABLED).exists())
        with self.assertRaisesRegex(m.Halt, 'confirmed step was activated'):
            self.i.execute(self.args)

    def test_failure_after_writing_receipt_does_not_authorize_startup(self):
        self.review()
        write = self.i.files.write
        def injected(path, value):
            write(path, value)
            if path == m.record('complete'):
                raise InterruptedError()
        with patch.object(self.i.files, 'write', injected), self.assertRaises(InterruptedError):
            self.i.execute(self.args)
        self.i.stop_after_failure.assert_called_once_with()
        self.assertFalse(m.TRIAL.exists())
        with self.assertRaisesRegex(m.Halt, 'incomplete'):
            self.i.execute(self.args)

    def test_timeout_terminates_the_process_group(self):
        with patch.object(m.subprocess, 'Popen') as start, patch.object(m.os, 'killpg') as terminate:
            child = start.return_value.__enter__.return_value
            child.wait.side_effect = [m.subprocess.TimeoutExpired('fixture', 5), 1]
            with self.assertRaises(m.subprocess.TimeoutExpired):
                m.supervised(['fixture'], 101, 5)
            self.assertTrue(start.call_args.kwargs['start_new_session'])
            self.assertEqual(start.call_args.kwargs['pass_fds'], (101,))
            terminate.assert_called_once_with(child.pid, m.signal.SIGKILL)

    def test_no_repair_if_installed_files_differ(self):
        self.install()
        self.i.payload.installed = Mock(side_effect=ValueError)
        with self.assertRaises(ValueError):
            self.i.execute(self.args)
        self.assertEqual(self.ops, [])

    def test_tool_change_blocks_before_gate(self):
        self.review()
        self.i.pins['installer'] = '8'*64
        with self.assertRaises(m.Halt):
            self.i.execute(self.args)
        self.assertEqual([], list(m.HOST.iterdir()))

    def test_approval_scope(self):
        result = self.review()
        original = result['plan']
        self.assertFalse(original['changes']['productionAuthorized'])
        for key in ('bootSha256', 'installationId', 'storageApproval', 'manifest', 'changes', 'tools'):
            with self.subTest(key=key), self.assertRaises(m.Halt):
                m.approve({**original, key: 'other'}, result['approvalSha256'], 201)

    def test_time_bounds(self):
        result = self.review()
        for when in (199, 3800, 5000):
            with self.subTest(when=when), self.assertRaises(m.Halt):
                m.approve(result['plan'], result['approvalSha256'], when)

    def test_decline_leaves_nothing(self):
        self.args.action = 'guided'
        with patch.object(m, 'confirm', return_value=False):
            result, rc = self.i.execute(self.args)
        self.assertEqual((rc, result['changed'], list(m.HOST.iterdir())), (2, False, []))

    def test_refuse_lost_checkpoint(self):
        self.install()
        m.record('gated').unlink()
        with self.assertRaisesRegex(m.Halt, 'out of sequence'):
            self.i.execute(self.args)
        self.assertEqual([], self.ops)

    def test_refuse_replaced_checkpoint(self):
        self.install()
        m.record('placed').write_bytes(m.encode(m.marker('placed', '0'*64)))
        with self.assertRaisesRegex(m.Halt, 'checkpoint differs'):
            self.i.execute(self.args)
        self.assertEqual([], self.ops)

    def test_concurrent_writer_refused(self):
        with m.locked(), self.assertRaisesRegex(m.Halt, 'running'):
            with m.locked():
                self.fail('unexpected second admission')

    def test_interruption_after_each_write_blocks_reexecution(self):
        self.review()
        original = self.i.files.write
        for stage in m.STAGES[:-1]:
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as tmp, patch.object(m, 'HOST', Path(tmp)):
                def crash(path, record):
                    original(path, record)
                    if path == m.record(stage):
                        raise InterruptedError()
                with patch.object(self.i.files, 'write', crash), self.assertRaises(InterruptedError):
                    self.i.execute(self.args)
                self.ops.clear()
                with self.assertRaisesRegex(m.Halt, 'confirmed step was ' + stage):
                    self.i.execute(self.args)
                self.assertEqual(self.ops, [])

    def test_insufficient_space_before_first_write(self):
        m.shutil.disk_usage.return_value.free = 128
        with self.assertRaisesRegex(m.Halt, 'space'):
            self.i.execute(self.args)
        self.assertEqual(self.ops, [])


if __name__ == '__main__':
    unittest.main()
