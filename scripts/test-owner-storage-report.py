"""Synthetic tests only. Never invoke privileged host operations."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location('report', Path(__file__).with_name('owner_storage_report.py'))
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)
UUID = 'c3d5eb5e-1e51-46e7-9e90-0ddc177b0411'


def guest(expect='ready', probe=False, *, quota_error=None, drift=False):
    data = '/srv/synthetic-example'
    before = dict(state=expect, proposal={'data_dir': data}, installationId=UUID, approvalSha256='a'*64)
    checkpoints = []

    def read(path):
        checkpoints.append(path.name)
        return {'payload': 'PRIVATE'}

    storage = SimpleNamespace(
        HOST=Path('/etc/fixture'), MAPPER=Path('/dev/mapper/autosoft-data'),
        ENV={}, PLAN='plan', RECEIPT='receipt', DONE='done',
        source_pins=lambda: {'test': 'b'*64}, status=Mock(side_effect=[before, {} if drift else before]),
        record=Mock(return_value={'luksUuid': UUID}), command=Mock(return_value=UUID))
    references = SimpleNamespace(NativeFiles=lambda: SimpleNamespace(read=read),
                                 digest=lambda obj: report.sha(json.dumps(obj, sort_keys=True).encode()))
    bootstrap = SimpleNamespace(_identity=SimpleNamespace(C=references), _read_boot_table=lambda *a: (0, b'PRIVATE'))
    storage.helper = lambda: bootstrap
    quota = SimpleNamespace(mount_proof=Mock(side_effect=quota_error), read_protected=Mock(return_value=b'PROBE'))
    bootstrap._layout = SimpleNamespace(Q=quota)
    with contextlib.ExitStack() as stack:
        for obj, name, value in [
            (report, 'sys', SimpleNamespace(platform='linux', flags=SimpleNamespace(isolated=True),
                                            dont_write_bytecode=True, version_info=(3, 11))),
            (report.os, 'geteuid', lambda: 0), (report.os, 'getegid', lambda: 0),
            (report.platform, 'freedesktop_os_release', lambda: {'ID': 'debian', 'VERSION_ID': '13'}),
            (report, 'module', {'owner_storage': storage}.__getitem__),
            (Path, 'read_text', lambda path, *a: {
                '/proc/sys/kernel/random/boot_id': UUID, '/sys/kernel/security/lsm': 'capability,apparmor',
                '/sys/module/apparmor/parameters/enabled': 'Y'}[path.as_posix().lower()]),
            (Path, 'stat', lambda *args, **kwargs: SimpleNamespace(st_dev=1)),
        ]:
            stack.enter_context(patch.object(obj, name, value, create=True))
        stack.enter_context(patch.dict(report.os.environ, clear=True))
        value = report.capture(expect, probe)
    return value, storage, quota, checkpoints


def snapshots():
    ready, *_ = guest(probe=True)
    locked, *_ = guest('locked')
    return [dict(ready, bootSha256='a'*64), dict(ready, bootSha256='b'*64),
            dict(locked, bootSha256='c'*64), dict(ready, bootSha256='c'*64)]


class StorageReport(unittest.TestCase):
    def test_guest_discloses_only_approved_fields(self):
        value, storage, quota, checkpoints = guest(probe=True)
        for hidden in ('PRIVATE', 'PROBE', UUID, '/srv', '/etc', 'storage.key'):
            self.assertNotIn(hidden, json.dumps(value))
        self.assertEqual(value['probeSha256'], hashlib.sha256(b'PROBE').hexdigest())
        self.assertEqual(value['bootSha256'], hashlib.sha256(UUID.encode()).hexdigest())
        self.assertEqual(value['lsm'], 'apparmor-active')
        self.assertEqual(checkpoints, ['installation.intent.json', 'installation.json', 'plan', 'receipt', 'done'])
        self.assertEqual(storage.status.call_count, 2)
        storage.command.assert_called_once_with('blkid', '-p', '-s', 'UUID', '-o', 'value', str(storage.MAPPER))
        quota.mount_proof.assert_called_once()
        quota.read_protected.assert_called_once_with(Path('/srv/synthetic-example/.doxentriq-reboot-probe'), 1024**2)

    def test_locked_guest_does_not_read_mounted_data(self):
        value, storage, quota, _ = guest('locked')
        self.assertIsNone(value['xfsSha256'])
        self.assertIsNone(value['probeSha256'])
        storage.command.assert_not_called()
        quota.mount_proof.assert_not_called()
        quota.read_protected.assert_not_called()
        with self.assertRaises(report.Refused):
            guest('locked', probe=True)

    def test_unstable_storage_or_missing_quota_fails(self):
        with self.assertRaises(report.Refused):
            guest(drift=True)
        with self.assertRaises(ValueError):
            guest(quota_error=ValueError())

    def test_security_module_must_be_active(self):
        for system, lsm, flag in [('rocky9', 'selinux', '1'), ('rocky10', 'selinux', '1'),
                                  ('debian12', 'apparmor', 'Y'), ('debian13', 'apparmor', 'Y')]:
            for active, state in [('capability,'+lsm, flag), ('capability', flag), (lsm, '0')]:
                with patch.object(Path, 'read_text', side_effect=[active, state]):
                    if state == flag and lsm in active:
                        self.assertEqual(report.policy(system), report.POLICIES[system])
                    else:
                        with self.assertRaises(report.Refused):
                            report.policy(system)

    def test_off_guest_reboot_and_recovery(self):
        first, second, locked, restored = snapshots()
        self.assertEqual(report.compare([first, second])['distinctBoots'], 2)
        self.assertEqual(report.compare([first, locked, restored])['distinctBoots'], 2)
        self.assertEqual(report.compare([first, second, locked, restored])['distinctBoots'], 3)
        self.assertEqual(report.compare([first, second, locked, dict(restored, bootSha256='d'*64)])['distinctBoots'], 4)
        self.assertFalse(report.compare([dict(x, probeSha256=None) for x in (first, second)])['probeCompared'])

    def test_repeated_boot_or_wrong_order_fails(self):
        a, b, locked, c = snapshots()
        for sequence in ([a], [a, a], [locked, b], [a, locked, a], [a, c, locked, c], [a, b, locked]):
            with self.assertRaises(report.Refused):
                report.compare(sequence)

    def test_changed_evidence_partial_data_and_unexpected_fields_fail(self):
        a, b, locked, c = snapshots()
        for key in (*report.DIGESTS[1:], 'xfsSha256', 'probeSha256'):
            with self.assertRaises(report.Refused):
                report.compare([a, b, locked, dict(c, **{key: 'e'*64})])
        for change in (dict(schemaVersion=True), dict(extra='PRIVATE'), dict(lsm='unconfirmed'), dict(projectQuota='off'),
                       dict(system='debian12'), dict(probeSha256=None), dict(bootSha256='malformed')):
            with self.assertRaises(report.Refused):
                report.compare([a, dict(b, **change)])
        with self.assertRaises(report.Refused):
            report.compare([a, dict(locked, xfsSha256='a'*64), c])

    def test_reports_are_bounded_and_duplicate_fields_rejected(self):
        for raw in (b'{"state":"ready","state":"locked"}', b' ' * 8193, b''):
            path = Mock()
            path.lstat.return_value = SimpleNamespace(st_size=len(raw), st_mode=stat.S_IFREG)
            path.open.return_value = io.BytesIO(raw)
            with self.assertRaises(report.Refused):
                report.load(path)

    def test_cli_suppresses_private_diagnostics(self):
        err = io.StringIO()
        out = io.StringIO()
        with patch.object(report.sys, 'argv', ['check', 'capture', '--expect', 'ready']), \
             patch.object(report, 'capture', side_effect=ValueError('PRIVATE')), \
             contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            self.assertEqual(report.main(), 1)
        self.assertEqual(out.getvalue(), '')
        self.assertNotIn('PRIVATE', err.getvalue())

    def test_compare_cli_never_accesses_guest(self):
        baseline, reboot, _, _ = snapshots()
        files = {'baseline': json.dumps(baseline).encode(), 'reboot': json.dumps(reboot).encode()}
        out = io.StringIO()
        with patch.object(report.sys, 'argv', ['check', 'compare', *files]), \
             patch.object(report, 'module', side_effect=AssertionError), \
             patch.object(Path, 'lstat', lambda p: SimpleNamespace(st_mode=stat.S_IFREG, st_size=len(files[p.name]))), \
             patch.object(Path, 'open', lambda p, mode: io.BytesIO(files[p.name])), \
             contextlib.redirect_stdout(out):
            self.assertEqual(report.main(), 0)
        self.assertEqual(json.loads(out.getvalue()), dict(scope=report.SCOPE, system='debian13',
                         states=['ready', 'ready'], distinctBoots=2, matched=True, probeCompared=True))


if __name__ == '__main__':
    unittest.main()
