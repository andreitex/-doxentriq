"""Exercise engine activation with fixture paths and simulated host commands only."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT/'scripts/owner-engine-activate.sh'
HOST = ROOT/'deploy/installer/company_infrastructure_host.py'


class InstalledRunc(unittest.TestCase):
    BANNER = b'runc version 1.3.4+doxentriq.1\ncommit: example\nspec: 1.2.1\ngo: go1.25.0\n'

    def setUp(self):
        body = SCRIPT.read_text().split("<<'OWNER_ENGINE'\n")[1].split('\nOWNER_ENGINE')[0]
        self.a = {'__name__': 'test'}
        exec(compile(body, str(SCRIPT), 'exec'), self.a)
        self.a.update(protected=Mock(return_value=SimpleNamespace(st_mode=0o100755)))
        self.run = self.enterContext(patch.object(subprocess, 'run'))
        self.run.return_value = SimpleNamespace(returncode=0, stdout=self.BANNER + b'libseccomp: 2.6.0\n', stderr=b'')

    def test_selinux_host_requests_engine_enforcement(self):
        build = self.a['engine_config']
        basic = build(Path('/srv/fixture'), False)
        self.assertNotIn('selinux-enabled', basic)
        guarded = build(Path('/srv/fixture'), True)
        self.assertIs(guarded.pop('selinux-enabled'), True)
        self.assertEqual(guarded, basic)

    def test_engine_must_report_exact_active_security_option(self):
        call = Mock()
        self.a.update(command=call, selinux=False)
        self.a['check_engine_security']()
        call.assert_not_called()
        self.a.update(selinux=True)
        for value in (b'[]', b'{}', b'"name=selinux"', b'["name=selinux-disabled"]', b'[false]',
                      b'["name=selinux","name=selinux"]', b'invalid'):
            call.return_value = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.a['check_engine_security']()
        call.return_value = b'["name=seccomp,profile=builtin","name=selinux"]'
        self.a['check_engine_security']()
        call.assert_called_with('/usr/bin/docker', 'info', '--format', '{{json .SecurityOptions}}')

    def test_stopped_verification_never_queries_live_security_state(self):
        self.a.update(read=Mock(return_value=b'encrypted-runtime-bootstrap-v1\n'), docker_group=Mock(),
                      payloads={}, absent=Mock(), check_configs=Mock(), engine_labels=Mock(),
                      check_units=Mock(), check_runc=Mock(), shell=Mock(), check_stopped_installation=Mock(),
                      command=Mock(return_value=b'systemd'), check_engine_security=Mock())
        self.a['verify'](live=False)
        self.a['check_engine_security'].assert_not_called()
        self.a['command'].assert_not_called()
        self.a['verify'](live=True)
        self.a['check_engine_security'].assert_called_once()

    def test_only_the_fixed_installed_binary_is_probed(self):
        self.a['check_runc']()
        self.a['protected'].assert_called_once_with(Path('/usr/bin/runc'))
        self.run.assert_called_once_with(('/usr/bin/runc', '--version'), timeout=10,
                                         stdin=subprocess.DEVNULL, capture_output=True)

    def test_permissions_checked_before_execution(self):
        self.a['protected'].return_value.st_mode = 0o100775
        with self.assertRaisesRegex(ValueError, 'permissions'):
            self.a['check_runc']()
        self.run.assert_not_called()

    def test_absent_disabled_ambiguous_or_malformed_seccomp_rejected(self):
        good = b'libseccomp: 2.6.0\n'
        for raw in (b'', good, self.BANNER, self.BANNER+b'libseccomp: disabled\n',
                    self.BANNER+b'libseccomp: 0.0.0\n', self.BANNER+b'libseccomp: 2.5\n',
                    self.BANNER+good*2, self.BANNER+good+b'libseccomp: unknown\n',
                    self.BANNER+good+b'\x00', self.BANNER+good+b'x'*4096):
            self.run.return_value.stdout = raw
            with self.assertRaises(ValueError):
                self.a['check_runc']()

    def test_loader_failure_stops_before_group_or_service_changes(self):
        self.a.update(exclusive_inputs=Mock(), shell=Mock())
        self.run.return_value = SimpleNamespace(returncode=127, stdout=b'', stderr=b'GLIBC_2.38 private detail')
        with self.assertRaisesRegex(ValueError, 'glibc') as refusal:
            self.a['activate']()
        self.assertNotIn('private detail', str(refusal.exception))
        self.a['exclusive_inputs'].assert_called_once_with(True)
        self.a['shell'].assert_not_called()
        self.run.assert_called_once()

    def test_live_and_stopped_verification_require_a_working_runtime(self):
        self.a.update(read=Mock(return_value=b'encrypted-runtime-bootstrap-v1\n'), docker_group=Mock(),
                      payloads={}, absent=Mock(), check_configs=Mock(), engine_labels=Mock(),
                      check_units=Mock(), shell=Mock())
        for live in (False, True):
            self.run.side_effect = subprocess.TimeoutExpired(['runc'], 10)
            with self.assertRaisesRegex(ValueError, 'runc'):
                self.a['verify'](live=live)
            self.a['check_units'].assert_called_with(live)
        self.assertEqual(self.run.call_count, 2)
        self.a['shell'].assert_not_called()


@unittest.skipUnless(sys.platform == 'linux', 'Engine activation requires Linux')
class Activation(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.script = SCRIPT.read_text()
        body, end, tail = self.script.split("<<'OWNER_ENGINE'\n")[1].partition('\nOWNER_ENGINE')
        self.assertTrue(end and not tail.strip())
        self.a = {'__name__': 'test'}
        exec(compile(body, str(SCRIPT), 'exec'), self.a)
        self.shell = self.a['shell']
        self.host = runpy.run_path(str(HOST))
        self.data = self.work/'data'
        self.data.mkdir()
        self.a.update(host=self.host, data=self.data, selinux=False, tools=ROOT/'scripts',
                      builds=self.data/'runtime/builds', builds_unit='srv-doxentriq-runtime-builds.mount',
                      command=Mock(side_effect=AssertionError('unexpected host command')),
                      files=SimpleNamespace(sync_directory=Mock()), shell=Mock())
        self.block_subprocess = patch.object(subprocess, 'run', side_effect=AssertionError('host operation'))
        self.block_subprocess.start()
        self.addCleanup(self.block_subprocess.stop)

    def test_bad_arguments_refuse_before_host_inspection(self):
        self.block_subprocess.stop()
        for args in ([], ['--activate'], ['verify'], ['preflight','extra'], ['close-gate','extra'],
                     ['activate','0'*128], ['verify','1'*127], ['verify','F'*128]):
            with self.subTest(args=args):
                result = subprocess.run(['/bin/bash', '-p', SCRIPT, *args], env={}, capture_output=True)
                self.assertEqual(result.returncode, 64)

    def test_versioned_configs_preserve_encrypted_roots_and_refuse_unknown_layouts(self):
        for version in (3, 4):
            value = self.a['containerd_config'](self.data, version)
            config = self.a['tomllib'].loads(value.decode())
            self.assertEqual(config, dict(version=version, root=str(self.data/'containerd'), imports=[],
                                           state='/run/containerd', grpc={'address':'/run/containerd/containerd.sock'}))
        for version in (True, 2, '4', None):
            with self.assertRaises(ValueError):
                self.a['containerd_config'](self.data, version)

    def test_exclusive_publication_never_replaces_files_or_links(self):
        self.a['protected'] = Mock()
        path = self.work/'guard'
        self.a['exclusive'](path, 'guard')
        self.a['files'].sync_directory.assert_called_once_with(path.parent)
        linked = self.work/'alias'
        linked.symlink_to(path)
        dangling = self.work/'dangling'
        dangling.symlink_to('absent')
        for existing in (path, linked, dangling):
            with self.assertRaisesRegex(ValueError, 'Preserve existing'):
                self.a['exclusive'](existing, 'changed')
        self.assertEqual(path.read_bytes(), b'guard')
        self.assertFalse((self.work/'absent').exists())

    def test_preexisting_configuration_blocks_before_host_changes(self):
        self.a.update(GATE=self.work/'gate', MARKER=self.work/'marker', ROOT=self.work/'guard',
                      DAEMON=self.work/'docker/daemon.json', protected=Mock())
        self.a['DAEMON'].parent.mkdir()
        with self.assertRaisesRegex(ValueError, 'Preserve existing'):
            self.a['activate']()
        self.a['shell'].assert_not_called()
        self.a['command'].assert_not_called()

    def test_gate_requires_exact_dropins_at_each_phase(self):
        self.a.update(UNITS=self.work, read=Path.read_bytes, protected=Mock())
        folder = self.work/'docker.service.d'
        folder.mkdir()
        gate = folder/'autosoft-bootstrap.conf'
        gate.write_text('[Unit]\nConditionPathExists=/etc/autosoft/runtime-bootstrap.ready\n')
        self.a['check_gate']('docker.service', ready=False)
        with self.assertRaises(ValueError):
            self.a['check_gate']('docker.service', ready=True)
        for name in ('autosoft-storage.conf', 'autosoft-builds.conf', 'owner-engine.conf'):
            (folder/name).touch()
        self.a['check_gate']('docker.service', ready=True)
        gate.write_text('[Unit]\nConditionPathExists=/\n')
        with self.assertRaises(ValueError):
            self.a['check_gate']('docker.service', ready=True)

    def test_containerd_dump_conflict_stops_before_docker_registration(self):
        config = self.work/'config.toml'
        self.a.update(CONTAINERD=config, protected=Mock(), read=Path.read_bytes)
        self.a['command'] = Mock(side_effect=[b'version=4', b'version=4\nroot="/var/lib/containerd"'])
        with self.assertRaisesRegex(ValueError, 'readback differs'):
            self.a['configure_daemons']()
        self.assertEqual(self.a['command'].call_count, 2)
        self.assertEqual(config.read_bytes(), self.a['containerd_config'](self.data, 4))

    def test_docker_group_members_and_unlocked_shadow_are_refused(self):
        self.block_subprocess.stop()
        for result, passwd, shadow in (
            (b'docker:x:970:someone\n', b'', b'docker:!::\n'),
            (b'docker:x:970:\n', b'other:x:500:970::/home/other:/bin/bash\n', b'docker:!::\n'),
            (b'docker:x:970:\n', b'', b'docker:::\n'),
        ):
            self.a['command'] = Mock(side_effect=[passwd,shadow])
            with patch.object(subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=result)):
                with self.assertRaises(ValueError):
                    self.a['docker_group'](False)

    def test_offline_service_is_not_started_by_verify(self):
        self.a.update(read=Mock(return_value=b'encrypted-runtime-bootstrap-v1\n'), docker_group=Mock(),
                      payloads={}, absent=Mock(), check_configs=Mock(),
                      check_units=Mock(side_effect=ValueError('inactive')))
        with self.assertRaisesRegex(ValueError, 'inactive'):
            self.a['verify']()
        self.a['shell'].assert_not_called()
        self.a['command'].assert_not_called()

    def test_selinux_verification_never_relabels_or_installs_policy(self):
        labels = b'400 docker-af-alg-deny cil\n400 docker-af-vsock-deny cil\n'
        self.a.update(selinux=True, engine=runpy.run_path(str(ROOT/'scripts/owner_engine.py')),
                      command=Mock(side_effect=[b'', labels, b'', labels.splitlines()[0]]))
        self.a['engine_labels'](False)
        with self.assertRaisesRegex(ValueError, 'deny policies'):
            self.a['engine_labels'](False)
        self.assertEqual([call.args[:2] for call in self.a['command'].call_args_list],
                         [('matchpathcon','-V'), ('semodule','-lfull')]*2)

    def test_startup_containment_actions_do_not_require_the_missing_mount(self):
        self.a.update(command=Mock())
        self.shell('close_runtime_gate /etc/autosoft', check_storage=False)
        self.shell('stop_gated_runtime_units', check_storage=False)
        self.shell('verify_runtime_storage')
        close, stop, verify = [call.args[3] for call in self.a['command'].call_args_list]
        self.assertNotIn('load_installation', close)
        self.assertNotIn('load_installation', stop)
        self.assertIn('load_installation', verify)
        self.assertIn('install-runtime-gate.sh', close)
        self.assertIn('install-runtime-gate.sh', stop)

    def effective_units(self):
        state = {}
        self.a.update(UNITS=self.work, VENDOR=self.work/'vendor', read=lambda path, limit: path.read_bytes(),
                      unit_property=lambda unit,name: 'active' if name == 'ActiveState' else 'enabled',
                      builds_unit=r'srv-doxentriq\x2dlab-runtime-builds.mount')
        self.a['command'] = lambda *args: '\n'.join(f'{k}={v}' for k,v in state[args[-1]].items()).encode()
        flush = 'systemd-journal-flush.service'
        state[flush] = dict(LoadState='loaded', NeedDaemonReload='no', Requires='var-log-journal.mount',
                            After='var-log-journal.mount', DropInPaths=str(self.work/(flush+'.d')/'autosoft.conf'))
        guard = '{ path=/bin/bash ; argv[]=/bin/bash '+str(self.a['GUARD'])+' ; ignore_errors=no ; pid=0 }'
        for unit in self.a['ENGINES']:
            folder = self.work/(unit+'.d')
            folder.mkdir()
            for name in ('autosoft-bootstrap.conf', 'owner-engine.conf', 'autosoft-storage.conf'):
                (folder/name).touch()
            required = 'var-log-journal.mount'
            if unit == 'docker.service':
                (folder/'autosoft-builds.conf').touch()
                required += ' '+json.dumps(self.a['builds_unit'])
            state[unit] = dict(ActiveState='inactive', SubState='dead', LoadState='loaded',
                               Requires=required, After=required+' '+json.dumps(r'systemd-cryptsetup@autosoft\x2ddata.service'),
                               RequiresMountsFor=str(self.data), DropInPaths=' '.join(map(str, folder.iterdir())),
                               NeedDaemonReload='no')
            if unit.endswith('.service'):
                state[unit].update(MainPID='0', ControlPID='0', ExecStartPre=guard)
            if unit == 'containerd.service':
                state[unit]['ExecStartPre'] = ('{ path=/sbin/modprobe ; argv[]=/sbin/modprobe overlay ; '
                                               'ignore_errors=yes ; pid=0 }\nExecStartPre='+guard)
        return state

    def test_effective_unit_dependencies_guard_and_build_mount_required(self):
        states = self.effective_units()
        self.a['check_units'](False)
        docker = states['docker.service']
        mount = self.a['builds_unit']
        for key in ('Requires', 'After'):
            value = docker[key]
            for replacement in ('', json.dumps(mount)+' '+mount, mount+'-other'):
                with self.subTest(key=key, replacement=replacement), self.assertRaises(ValueError):
                    with patch.dict(docker, {key:value.replace(json.dumps(mount), replacement)}):
                        self.a['check_units'](False)
            docker[key] = value.replace(json.dumps(mount), mount)
        self.a['check_units'](False)
        for unit, values in states.items():
            for key in ('Requires', 'After', 'DropInPaths', 'RequiresMountsFor', 'NeedDaemonReload'):
                if key in values:
                    with self.subTest(unit=unit,key=key), self.assertRaises(ValueError):
                        with patch.dict(values, {key:''}):
                            self.a['check_units'](False)

    def test_exact_pre_start_program_order_arguments_and_failure_policy(self):
        states = self.effective_units()
        for unit in ('docker.service', 'containerd.service'):
            row = states[unit]
            pre = row['ExecStartPre']
            for altered in (pre.replace('ignore_errors=no','ignore_errors=yes'),
                            pre.replace('pid=0','ignore_errors=no'), pre.replace('/bin/bash','/bin/sh',1),
                            pre.replace('guard.sh','guard.sh extra'), pre+' { path=/bin/true }', ''):
                with self.subTest(unit=unit, altered=altered), self.assertRaises(ValueError):
                    with patch.dict(row, ExecStartPre=altered):
                        self.a['check_units'](False)
        row = states['containerd.service']
        pre = row['ExecStartPre']
        for altered in (pre.replace('overlay','other'), pre.replace('ignore_errors=yes','ignore_errors=no'),
                        ' '.join(reversed(pre.split('\nExecStartPre='))), states['docker.service']['ExecStartPre']):
            with self.assertRaises(ValueError), patch.dict(row, ExecStartPre=altered):
                self.a['check_units'](False)

    def test_only_effective_vendor_timeout_policy_is_accepted(self):
        states = self.effective_units()
        vendor = self.a['VENDOR']/'service.d/10-timeout-abort.conf'
        vendor.parent.mkdir(parents=True)
        vendor.write_text('# vendor timeout policy\n[Service]\nTimeoutStopFailureMode=abort\n')
        for unit, row in states.items():
            current = row['DropInPaths']
            for extra in (' /run/systemd/system/service.d/extra.conf', ' '+current, ' '+str(vendor)):
                if unit.endswith('.service') and extra == ' '+str(vendor):
                    continue
                with self.subTest(unit=unit, extra=extra), self.assertRaises(ValueError):
                    with patch.dict(row, DropInPaths=current+extra):
                        self.a['check_units'](False)
            if unit.endswith('.service'):
                row['DropInPaths'] += ' '+str(vendor)
        self.a['check_units'](False)
        vendor.write_text('[Service]\nTimeoutStopFailureMode=abort\nExecStartPre=/bin/true\n')
        with self.assertRaisesRegex(ValueError, 'global service policy'):
            self.a['check_units'](False)

    def test_local_journal_override_only_for_pinned_vendor_file(self):
        vendor = self.work/'usr/syslog.conf'
        local = self.work/'etc/syslog.conf'
        vendor.parent.mkdir()
        local.parent.mkdir()
        vendor.write_bytes(b'[Journal]\nForwardToSyslog=yes\n')
        self.host.update(JOURNAL_MAIN=[], JOURNAL_DIRS=[str(vendor.parent),str(local.parent)])
        self.a.update(DEBIAN_SYSLOG=vendor, LOCAL_SYSLOG=local, expected={},
                      read=lambda path, *args: path.read_bytes(), absent=lambda p: self.assertFalse(p.exists()))
        check = self.a['check_journal_settings']
        with self.assertRaisesRegex(ValueError, 'vendor syslog'):
            check('preflight')
        self.a['DEBIAN_PIN'] = self.a['hashlib'].sha256(vendor.read_bytes()).hexdigest()
        check('preflight')
        self.assertEqual(self.a['expected'][local], b'[Journal]\nForwardToSyslog=no\n')
        local.write_bytes(self.a['NO_FORWARD'])
        check('verify')
        (local.parent/'unexpected.conf').write_bytes(vendor.read_bytes())
        with self.assertRaisesRegex(ValueError, 'journal setting'):
            check('verify')
        local.write_bytes(vendor.read_bytes())
        with self.assertRaisesRegex(ValueError, 'override differs'):
            check('verify')

    def test_failed_live_verification_preserves_and_closes_gate_and_stops_units(self):
        calls = []
        root = self.work/'engine'
        self.a.update(ROOT=root, exclusive_inputs=Mock(), check_runc=Mock(), docker_group=Mock(), b=Mock(), payloads={},
                      configure_daemons=Mock(), command=lambda *args: calls.append(args), exclusive=Mock(),
                      read=Mock(), check_configs=Mock(), check_units=Mock(),
                      shell=lambda text, **opts: calls.append((text, opts)), verify=Mock(side_effect=ValueError('live drift')),
                      expected={Path(p):v for p,v in self.host['expected_files'](str(self.data),str(root)).items()})
        self.a['files'].mkdir = lambda path: path.mkdir()
        with self.assertRaisesRegex(ValueError, 'live drift'):
            self.a['activate']()
        self.a['exclusive_inputs'].assert_called_once_with(True)
        self.a['check_runc'].assert_called_once_with()
        self.a['check_units'].assert_called_once_with(False)
        self.assertTrue(calls[-4][0].startswith('complete_runtime_gate '))
        self.assertEqual(calls[-3], ('systemctl','enable','--now','containerd','docker'))
        self.assertEqual(calls[-2], ('close_runtime_gate /etc/autosoft', {'check_storage': False}))
        self.assertEqual(calls[-1], ('stop_gated_runtime_units', {'check_storage': False}))

    def test_failed_guard_never_opens_gate(self):
        self.a.update(ROOT=self.work/'engine', exclusive_inputs=Mock(), check_runc=Mock(), docker_group=Mock(), b=Mock(),
                      payloads={}, configure_daemons=Mock(), command=Mock(), exclusive=Mock(), read=Mock(),
                      check_configs=Mock(side_effect=ValueError('incorrect mount')),
                      expected={Path(p):v for p,v in self.host['expected_files'](str(self.data),'root').items()})
        self.a['files'].mkdir = lambda path: path.mkdir()
        with self.assertRaisesRegex(ValueError, 'incorrect mount'):
            self.a['activate']()
        self.a['shell'].assert_not_called()


if __name__ == '__main__':
    unittest.main()
