"""Exercise the inactive engine probe without systemd, Docker or host mutations."""
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).absolute().parents[1] / 'scripts/owner-engine-activate.sh'


@unittest.skipUnless(sys.platform == 'linux', 'Linux startup checks')
class OfflineEngine(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.enterContext(patch.object(subprocess, 'run', side_effect=AssertionError('unexpected command')))
        body = SCRIPT.read_text().split("<<'OWNER_ENGINE'\n")[1].split('\nOWNER_ENGINE')[0]
        self.a = {'__name__': 'test'}
        exec(compile(body, str(SCRIPT), 'exec'), self.a)
        vendor = root/'vendor'
        vendor.mkdir()
        self.containers = root/'docker/containers'
        self.containers.mkdir(parents=True)
        self.props = {}
        for unit in self.a['ENGINES']:
            (vendor/unit).touch()
            self.props[unit] = {'FragmentPath':str(vendor/unit), 'Job':'', 'UnitFileState':'enabled',
                                'ActiveEnterTimestampMonotonic':'0', 'ExecMainStartTimestampMonotonic':'0'}
        self.a.update(CONFIG=root, data=root, VENDOR=vendor, payloads={}, absent=Mock(),
                      read=Mock(return_value=b'encrypted-runtime-bootstrap-v1\n'), docker_group=Mock(),
                      engine_labels=Mock(), check_configs=Mock(), check_units=Mock(), check_runc=Mock(),
                      shell=Mock(side_effect=AssertionError('Docker access')),
                      command=Mock(side_effect=AssertionError('unexpected native command')),
                      protected=lambda path, directory: SimpleNamespace(st_dev=root.stat().st_dev),
                      unit_property=lambda unit,name: self.props[unit][name])

    def verify(self):
        self.a['verify'](live=False)

    def test_check_mount_guards_conditions_and_runtime_without_waking_services(self):
        self.verify()
        self.a['check_configs'].assert_called_once_with()
        self.a['check_units'].assert_called_once_with(False)
        self.a['check_runc'].assert_called_once_with()
        self.a['absent'].assert_any_call(self.a['CONFIG']/'owner-engine-enabled')
        self.a['absent'].assert_any_call(Path('/run/doxentriq-engine-trial'))
        self.a['command'].assert_not_called()
        self.a['shell'].assert_not_called()

    def test_prior_activity_jobs_missing_enablement_and_wrong_fragments_block(self):
        for unit, values in self.props.items():
            timestamp = 'ActiveEnterTimestampMonotonic' if unit == 'docker.socket' else 'ExecMainStartTimestampMonotonic'
            changes = {'Job':'queued', timestamp:'5421', 'FragmentPath':str(self.a['VENDOR'])}
            if unit != 'docker.socket':
                changes['UnitFileState'] = 'disabled'
            for key, value in changes.items():
                with self.subTest(unit=unit,key=key), patch.dict(values, {key:value}), self.assertRaises(ValueError):
                    self.verify()

    def test_retained_containers_or_previous_gate_closure_block(self):
        (self.containers/'workload').mkdir()
        with self.assertRaisesRegex(ValueError, 'container inventory'):
            self.verify()
        (self.a['CONFIG']/'runtime-bootstrap.closed.earlier').mkdir()
        with self.assertRaisesRegex(ValueError, 'gate closure'):
            self.verify()

    def test_missing_runtime_ready_marker_blocks_before_live_checks(self):
        self.a['read'].return_value = b''
        with self.assertRaisesRegex(ValueError, 'readiness marker'):
            self.verify()
        self.a['check_units'].assert_not_called()


if __name__ == '__main__':
    unittest.main()
