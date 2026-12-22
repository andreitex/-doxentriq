"""Legacy rendering cannot overwrite retained boot authority.

Temporary files are real; subprocesses and writes are forbidden when refusal is
expected. These checks do not establish native installation or reboot acceptance.
"""
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('bootstrap_systemd_preservation', ROOT/'scripts/bootstrap.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


class Journal(unittest.TestCase):
    """Model rsync and bind mounting without host service, mount or ownership changes."""
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.destination = self.folder/'journal'
        self.existing = self.folder/'var/log/journal'
        self.destination.mkdir()
        self.original = self.directory(21)
        self.source = self.directory(37)
        self.current = self.original
        self.mounted = None
        self.commands = []
        self.writes = Mock()

    @staticmethod
    def directory(inode, group=0, mode=0o700):
        return os.stat_result((stat.S_IFDIR | mode, inode, 7, 2, 0, group, 0, 0, 0, 0))

    def install(self, fault=None):
        def redirected(path):
            return self.existing if path == '/var/log/journal' else self.folder/path.lstrip('/')

        def lstat(path):
            if path == self.destination:
                return self.current
            self.assertEqual(path, self.existing)
            return self.mounted or self.source

        def chown(fd, uid, gid):
            self.assertEqual((fd, uid, gid), (42, 0, 190))
            self.current = self.directory(21, gid, stat.S_IMODE(self.current.st_mode) & ~stat.S_ISGID)

        def chmod(fd, mode):
            self.assertEqual((fd, mode), (42, 0o2755))
            if fault != 'mode':
                self.current = self.directory(21, self.current.st_gid, mode)

        def run(argv, **kwargs):
            self.commands.append(argv)
            if argv[0] == 'mountpoint':
                self.assertEqual(argv[2], str(self.existing))
                return SimpleNamespace(returncode=0 if self.mounted else 32)
            if argv[0] == 'rsync':
                self.assertEqual(argv[1:], ['-a', '--safe-links', str(self.existing)+'/', str(self.destination)+'/'])
                self.current = self.directory(21, self.source.st_gid, stat.S_IMODE(self.source.st_mode))
            if argv == ['systemctl', 'enable', '--now', 'var-log-journal.mount']:
                self.mounted = self.current
                if fault == 'foreign bind':
                    self.mounted = self.directory(53, 190, 0o2755)
                if fault == 'changed destination':
                    self.current = self.directory(21, 0, 0o700)
            return SimpleNamespace(returncode=0)

        host = SimpleNamespace(O_RDONLY=0, O_DIRECTORY=1, O_NOFOLLOW=2, O_CLOEXEC=4, path=os.path,
                               open=Mock(return_value=42), close=Mock(), lstat=lstat, fstat=lambda fd:self.original,
                               fchown=chown, fchmod=chmod)
        group = SimpleNamespace(getgrnam=Mock(return_value=SimpleNamespace(gr_gid=190)))
        with patch.dict(sys.modules, {'grp':group}), patch.object(B, 'os', host), \
             patch.object(B, 'Path', side_effect=redirected), patch.object(B, 'write', self.writes), \
             patch.object(B.shutil, 'which', return_value=None), patch.object(B.subprocess, 'run', side_effect=run):
            try:
                B.journal(self.folder, self.folder/'source')
            finally:
                host.open.assert_called_once_with(self.destination, 7)
                host.close.assert_called_once_with(42)
                group.getgrnam.assert_called_once_with('systemd-journal')

    def test_archive_copy_cannot_replace_required_group_or_setgid_mode(self):
        self.install()
        self.assertEqual(self.current, self.directory(21, 190, 0o2755))
        self.assertEqual(self.mounted, self.current)
        self.assertEqual(sum(cmd[0] == 'rsync' for cmd in self.commands), 1)
        self.assertIn(['journalctl', '--flush'], self.commands)

    def test_already_bound_destination_is_not_copied_onto_itself(self):
        self.mounted = self.current = self.original = self.directory(21, 190, 0o2755)
        self.install()
        self.assertFalse(any(cmd[0] == 'rsync' for cmd in self.commands))

    def test_foreign_mount_or_failed_permission_change_stops_before_unit_writes(self):
        self.mounted = self.directory(53, 190, 0o2755)
        with self.assertRaisesRegex(ValueError, 'unrelated filesystem'):
            self.install()
        self.mounted = None
        with self.assertRaisesRegex(ValueError, 'identity or permissions'):
            self.install('mode')
        self.writes.assert_not_called()

    def test_both_bind_paths_are_rechecked_before_journald_restart(self):
        for fault in ('foreign bind', 'changed destination'):
            with self.subTest(fault=fault):
                self.mounted = None
                with self.assertRaisesRegex(ValueError, 'identity or permissions'):
                    self.install(fault)
        self.assertNotIn(['systemctl', 'restart', 'systemd-journald.service'], self.commands)
        self.assertNotIn(['journalctl', '--flush'], self.commands)


class CompanyLayout(unittest.TestCase):
    def test_company_layout_never_renders_legacy_units(self):
        for recorded, layout in ((True, False), (False, True), (True, True)):
            for existing in (None, b'[Unit]\nDescription=Doxentriq platform\n'):
                with self.subTest(recorded=recorded, layout=layout, existing=existing), \
                     tempfile.TemporaryDirectory() as name:
                    system = Path(name)
                    unit = system/'autosoft.service'
                    data = system/'data'
                    releases = data/'company/host-releases'
                    root = releases/('install-'+'a'*32) if recorded else system/'old-root'
                    if layout:
                        releases.mkdir(parents=True)
                    if existing:
                        unit.write_bytes(existing)
                    with patch.object(B, 'SYSTEMD_UNITS', system), \
                         patch.object(B.subprocess, 'check_output', side_effect=AssertionError('unexpected command')), \
                         patch.object(B, 'write', side_effect=AssertionError('unexpected write')):
                        with self.assertRaisesRegex(ValueError, 'guarded boot service'):
                            B.systemd(data, root)
                    self.assertEqual(unit.read_bytes() if unit.exists() else None, existing)


@unittest.skipUnless(os.name == 'posix', 'Installer file-identity checks require a POSIX fixture')
class Preservation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.system = Path(self.temp.name)
        self.unit = self.system/'autosoft.service'

    def refused_without_effect(self):
        with patch.object(B, 'SYSTEMD_UNITS', self.system), \
             patch.object(B.subprocess, 'check_output', side_effect=AssertionError('unexpected command')), \
             patch.object(B, 'write', side_effect=AssertionError('unexpected write')):
            # Missing configuration also proves the guard precedes configuration IO.
            with self.assertRaises(ValueError):
                B.systemd(self.system/'missing-data', self.system/'missing-source')

    def test_retained_unit_and_other_files_preserved(self):
        original = b'# DOXENTRIQ_BOOT_BINDING=retained-authority\n[Service]\nExecStart=/fixed/boot-start\n'
        self.unit.write_bytes(original)
        other = self.system/'autosoft-quota.service'
        other.write_bytes(b'original quota unit\n')
        self.refused_without_effect()
        self.assertEqual(self.unit.read_bytes(), original)
        self.assertEqual(other.read_bytes(), b'original quota unit\n')

    def test_marker_after_comments_or_whitespace_also_blocks(self):
        self.unit.write_bytes(b'# copied header\n  # DOXENTRIQ_BOOT_BINDING=retained\n')
        self.refused_without_effect()

    def test_unknown_oversized_unit_is_preserved(self):
        raw = b'x'*131073
        self.unit.write_bytes(raw)
        self.refused_without_effect()
        self.assertEqual(self.unit.read_bytes(), raw)

    def test_directory_is_not_adopted(self):
        self.unit.mkdir()
        self.refused_without_effect()
        self.assertTrue(self.unit.is_dir())

    def test_hardlinked_unit_is_not_overwritten(self):
        target = self.system/'other-unit'
        target.write_bytes(b'[Unit]\nDescription=other\n')
        os.link(target, self.unit)
        self.refused_without_effect()
        self.assertEqual(target.read_bytes(), b'[Unit]\nDescription=other\n')

    def test_file_replacement_during_read_is_refused(self):
        self.unit.write_bytes(b'[Unit]\nDescription=legacy\n')
        original = B.os.read
        changed = False
        def read(descriptor, size):
            nonlocal changed
            raw = original(descriptor, size)
            if not changed:
                changed = True
                self.unit.write_bytes(b'# DOXENTRIQ_BOOT_BINDING=replaced\n')
            return raw
        with patch.object(B.os, 'read', side_effect=read):
            self.refused_without_effect()
        self.assertTrue(self.unit.read_bytes().startswith(b'# DOXENTRIQ_BOOT_BINDING='))

    def test_absent_and_ordinary_legacy_unit_keep_existing_render_path(self):
        data = self.system/'data'
        (data/'config').mkdir(parents=True)
        (data/'config/installation.json').write_text(json.dumps({'timezone': 'UTC'}))
        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    self.unit.write_bytes(b'[Unit]\nDescription=Doxentriq platform\n')
                writes = []
                with patch.object(B, 'SYSTEMD_UNITS', self.system), \
                     patch.object(B.subprocess, 'check_output', return_value='fixture-builds.mount\n'), \
                     patch.object(B, 'quota_service_unit', return_value='[Unit]\nDescription=quota fixture\n'), \
                     patch.object(B, 'write', side_effect=lambda *args: writes.append(args)):
                    B.systemd(data, self.system/'source')
                self.assertEqual(writes[0][0], self.unit)
                self.assertIn('scripts/autosoft.sh start', writes[0][1])
                self.assertGreater(len(writes), 10)

    @unittest.skipUnless(os.name == 'posix', 'native symlink fixture runs on Linux')
    def test_symlink_never_follows_ordinary_target(self):
        target = self.system/'other-unit'
        target.write_bytes(b'[Unit]\nDescription=other\n')
        self.unit.symlink_to(target)
        self.refused_without_effect()
        self.assertTrue(self.unit.is_symlink())
        self.assertEqual(target.read_bytes(), b'[Unit]\nDescription=other\n')


if __name__ == '__main__':
    unittest.main(verbosity=2)
