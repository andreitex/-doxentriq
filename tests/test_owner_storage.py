"""Storage owner tests. All native storage, package and mount commands are simulated."""
from contextlib import ExitStack, redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/owner_storage.py'
SPEC = importlib.util.spec_from_file_location('owner_storage_test', SCRIPT)
O = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(O)


class Inputs(unittest.TestCase):
    def test_external_file_and_fixed_install_root(self):
        value = O.geometry('/srv/apps', '/var/lib/apps.luks', 32)
        self.assertEqual(value['install_root'], '/srv/apps/owner/source')
        O.geometry('/srv/apps', '/mnt/disk/secure.luks2', 4096)

    def test_refuse_ambiguous_intersecting_or_unbounded_geometry(self):
        for data, storage, size in [
                ('/etc', '/var/lib/apps.luks', 32), ('/srv/x', '/dev/vda', 32),
                ('/srv/x', '/srv/x/data.luks', 32), ('/srv/x', '/srv/../data.luks', 32),
                ('/srv/x', '/mnt//data.luks', 32), ('/srv/../x', '/srv/file.luks', 32),
                ('/srv/x', '/srv/x.luks', 31), ('/srv/x', '/srv/x.luks', 4097),
                ('/srv/x', '/srv/x.luks', True)]:
            with self.subTest(data=data, storage=storage, size=size), self.assertRaises(O.Refused):
                O.geometry(data, storage, size)

    def test_expired_or_future_plan_never_runs_preflight(self):
        with patch.object(O, 'preflight', side_effect=AssertionError('unexpected host read')):
            for issued in [int(time.time()) - 3602, int(time.time()) + 3600]:
                with self.assertRaisesRegex(O.Refused, 'expired'):
                    O.plan(None, {}, issued, None)


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == os.getegid() == 0,
                     'Real root-owned Linux checkpoint files required')
class NativeFiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='owner-storage-', dir='/run')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self.root / 'mount'
        self.backing = self.root / 'new.luks'
        self.host = self.root / 'autosoft'
        self.mapper = self.root / 'mapper'
        self.request = dict(data_dir=str(self.data), install_root=str(self.data / 'owner/source'),
                            storage_file=str(self.backing), capacity_gib=32)
        (self.root / 'fstab').write_bytes(b'# preserve')
        self.uuid = '1c323280-37a2-4c9f-b2d1-6ba62c178e5c'
        self.native = []
        self.backing_mount = '/ xfs'
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        tools = self.root / 'trusted'
        tools.mkdir(mode=0o700)
        for name in O.SOURCES:
            path = tools / name
            path.write_bytes((SCRIPT.parent / name).read_bytes())
            path.chmod(0o600)
        self.stack.enter_context(patch.object(O, 'ROOT', tools))
        self.b = O.helper()
        self.files = self.b._identity.C.NativeFiles()
        self.issued = int(time.time())
        self.addCleanup(os.umask, os.umask(0o077))
        self.stack.enter_context(redirect_stdout(io.StringIO()))
        self.stack.enter_context(patch.multiple(O, HOST=self.host, MAPPER=self.mapper, GIB=4096,
            command=self.fake_command, geometry=lambda *a: self.request))
        self.stack.enter_context(patch.object(self.b, 'subprocess', SimpleNamespace(
            run=self.fake_run, check_output=self.fake_read, PIPE=-1, DEVNULL=-3)))
        original = self.b.record_storage_pending
        self.stack.enter_context(patch.object(self.b, 'record_storage_pending',
            lambda *a, **k: original(*a, **k, command=self.fake_read)))
        self.stack.enter_context(patch.object(subprocess, 'Popen', side_effect=AssertionError('live child')))
        self.stack.enter_context(patch.object(O.shutil, 'disk_usage', return_value=SimpleNamespace(free=2**40)))

    def fake_command(self, *args, fds=(), timeout=None):
        self.native.append(args)
        if args[0] == '/bin/bash' and args[-1] == '--status':
            return 'ready'
        if args[0] == 'findmnt' and args[3] == 'TARGET,FSTYPE':
            return self.backing_mount
        if args[:2] == ('cryptsetup', 'luksFormat'):
            self.assertEqual(len(fds), 2)
            for path, number, name in zip(args[-2:], fds, [self.host / 'storage.key', self.backing]):
                self.assertEqual(path, '/proc/self/fd/' + str(number))
                self.assertEqual(os.fstat(number).st_ino, name.stat().st_ino)
            self.assertIn('luks2', args)
            self.assertTrue((self.host / 'installation.intent.json').exists())
            self.assertTrue((self.host / O.PLAN).exists())
            self.assertFalse((self.host / 'installation.pending.json').exists())
            return ''
        if args[0] == 'findmnt':
            return f'{self.data} {self.mapper} xfs rw,nosuid,nodev,prjquota'
        return self.fake_read(args, text=True)

    def fake_read(self, args, *, text):
        if args[0] == 'cryptsetup':
            if args[1] == 'luksUUID':
                return self.uuid
            if args[1] == 'status':
                return 'type: LUKS2\ndevice: /dev/loop17\n'
        if args[0] == 'losetup':
            return str(self.backing)
        if args[0] == 'findmnt':
            return '/dev/mapper/autosoft-data'
        raise AssertionError(args)

    def fake_run(self, args, **kwargs):
        self.native.append(tuple(args))
        if args[0] == 'cryptsetup' and args[1] == 'open':
            self.mapper.touch(exist_ok=False)
        elif args[0] == 'mkfs.xfs':
            self.assertNotIn('-f', args)
            self.assertTrue((self.host / 'installation.pending.json').exists())
        elif args[0] not in ('cryptsetup', 'blkid', 'mountpoint', 'mount'):
            raise AssertionError(args)
        return SimpleNamespace(returncode=2 if args[0] == 'blkid' else int(args[0] in ('mountpoint', 'cryptsetup')),
                               stdout='')

    def plan(self):
        return O.plan(self.b, self.request, self.issued, self.files)

    def apply(self, plan):
        return O.prepare(self.b, self.request, self.issued, plan['approvalSha256'], self.files)

    def snapshot(self):
        return {p: self.b._identity.C.identity(p.lstat()) for p in self.root.rglob('*')}

    def test_plan_is_read_only_and_names_exact_effects(self):
        before = self.snapshot()
        result = self.plan()
        self.assertEqual(result['effects']['newBackingBytes'], 32*4096)
        self.assertIn(self.backing.name, result['host']['bootTables']['crypttab']['append'])
        self.assertIn('nofail', result['host']['bootTables']['fstab']['append'])
        self.assertEqual(before, self.snapshot())
        self.assertEqual(O.status(self.b, self.files)['state'], 'unprepared')

    def test_require_the_root_mount_for_unattended_backing_file_access(self):
        before = self.snapshot()
        self.backing_mount = '/ ext4'
        plan = self.plan()
        for mount in ('/mnt ext4', '/var/lib xfs', '/ overlay', '/ xfs\n/mnt xfs', ''):
            self.backing_mount = mount
            with self.subTest(mount=mount), self.assertRaisesRegex(O.Refused, 'root filesystem'):
                self.apply(plan)
            self.assertEqual(before, self.snapshot())

    def test_mountpoint_and_marker_durable_before_the_boot_tables(self):
        plan = self.plan()
        marker = self.data / '.autosoft-encrypted'
        sync = os.fsync
        order = []

        def watch(fd):
            path = Path(os.readlink(f'/proc/self/fd/{fd}'))
            if self.data.exists() and not (self.root / 'crypttab').exists():
                order.append(path)
            sync(fd)

        with patch.object(os, 'fsync', watch):
            self.apply(plan)
        self.assertEqual(order[:3], [self.data.parent, marker, self.data])

    def test_failed_marker_flush_blocks_boot_changes_and_finalization(self):
        plan = self.plan()
        sync = os.fsync

        def interrupted(fd):
            if Path(os.readlink(f'/proc/self/fd/{fd}')) == self.data / '.autosoft-encrypted':
                raise OSError('marker writeback failed')
            sync(fd)

        with patch.object(os, 'fsync', interrupted), self.assertRaisesRegex(OSError, 'marker writeback'):
            self.apply(plan)
        self.assertTrue((self.host / 'installation.pending.json').exists())
        self.assertFalse((self.host / 'installation.json').exists())
        self.assertFalse((self.host / O.DONE).exists())
        self.assertFalse((self.root / 'crypttab').exists())
        self.assertEqual((self.root / 'fstab').read_bytes(), b'# preserve')

    def test_helper_compiles_pinned_sources_despite_stale_direct_and_transitive_caches(self):
        pins = O.source_pins()
        for name in ('bootstrap.py', 'checkpoint_admission.py', 'quota_runtime.py'):
            path = O.ROOT / name
            raw = path.read_bytes()
            path.write_text('STALE_CACHE = True\n')
            py_compile.compile(str(path), doraise=True, invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
            path.write_bytes(raw)
            # Confirm a normal file loader accepts this benign stale fixture.
            spec = importlib.util.spec_from_file_location('cache_control', path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            self.assertTrue(module.STALE_CACHE)
        b = O.helper()
        self.assertEqual(pins, O.source_pins())
        self.assertEqual(b.owner_source_pins, pins)
        self.assertIs(b._layout.Q._allocation.C, b._identity.C)
        for module in (b, b._identity.C, b._layout.Q):
            self.assertFalse(hasattr(module, 'STALE_CACHE'))

    def test_source_pins_tolerate_first_read_after_old_access_time(self):
        source = O.ROOT / 'bootstrap.py'
        os.utime(source, ns=(1, source.stat().st_mtime_ns))
        self.assertEqual(O.source_pins(), self.b.owner_source_pins)

    def test_clock_change_during_preflight_cannot_reach_first_write(self):
        plan = self.plan()
        before = self.snapshot()
        for jump in (-1, 3601):
            ticks = iter([self.issued, self.issued + jump])
            with self.subTest(jump=jump), patch.object(O, 'time', SimpleNamespace(time=lambda: next(ticks))):
                with self.assertRaisesRegex(O.Refused, 'clock changed'):
                    self.apply(plan)
            self.assertEqual(before, self.snapshot())
            self.assertFalse(self.host.exists())

    def changed_during_mkfs(self, change):
        plan = self.plan()
        def native(args, **kwargs):
            if args[0] == 'mkfs.xfs':
                change()
            return self.fake_run(args, **kwargs)
        with patch.object(self.b.subprocess, 'run', native), self.assertRaisesRegex(ValueError, 'approved storage plan'):
            self.apply(plan)
        self.assertTrue((self.host / 'installation.pending.json').exists())
        self.assertFalse((self.host / 'installation.json').exists())
        self.assertFalse((self.host / O.DONE).exists())

    def test_unrelated_fstab_edit_during_mkfs_blocks_both_appends(self):
        fstab = self.root / 'fstab'
        self.changed_during_mkfs(lambda: fstab.write_bytes(b'# a valid unrelated edit\n'))
        self.assertEqual(fstab.read_bytes(), b'# a valid unrelated edit\n')
        self.assertFalse((self.root / 'crypttab').exists())

    def test_same_bytes_replacement_during_mkfs_blocks_both_appends(self):
        fstab = self.root / 'fstab'
        def replace():
            saved = fstab.rename(self.root / 'original')
            fstab.write_bytes(saved.read_bytes())
        self.changed_during_mkfs(replace)
        self.assertEqual(fstab.read_bytes(), b'# preserve')
        self.assertFalse((self.root / 'crypttab').exists())

    def test_empty_crypttab_created_during_mkfs_is_not_adopted(self):
        table = self.root / 'crypttab'
        self.changed_during_mkfs(lambda: table.touch(exist_ok=False))
        self.assertEqual(table.read_bytes(), b'')
        self.assertEqual((self.root / 'fstab').read_bytes(), b'# preserve')

    def test_mismatched_append_bytes_rejected_before_first_write(self):
        baseline = self.plan()['host']['bootTables']
        baseline['fstab']['append'] += '\n'
        before = self.snapshot()
        with self.assertRaisesRegex(ValueError, 'approved storage plan'):
            self.b._boot_tables(self.data, self.backing, self.root, self.files, apply=True, approved_baseline=baseline)
        self.assertEqual(before, self.snapshot())

    def test_first_table_changed_after_append_stops_second_write(self):
        baseline = self.plan()['host']['bootTables']
        original = self.b._read_boot_table
        def intervene(path, files):
            if path.name == 'crypttab' and path.exists():
                with path.open('ab') as stream:
                    stream.write(b'# unexpected change\n')
            return original(path, files)
        with patch.object(self.b, '_read_boot_table', intervene), self.assertRaisesRegex(ValueError, 'before append'):
            self.b._boot_tables(self.data, self.backing, self.root, self.files, apply=True, approved_baseline=baseline)
        self.assertTrue((self.root / 'crypttab').read_bytes().endswith(b'# unexpected change\n'))
        self.assertEqual((self.root / 'fstab').read_bytes(), b'# preserve')

    def test_real_checkpoint_helpers_retain_evidence_and_safe_rerun(self):
        plan = self.plan()
        result = self.apply(plan)
        self.assertTrue(result['changed'])
        self.assertEqual(result['state'], 'ready')
        self.assertEqual((self.host / 'storage.key').stat().st_size, 64)
        self.assertEqual(self.backing.stat().st_size, 32*4096)
        self.assertTrue((self.host / O.RECEIPT).is_file())
        self.assertFalse((self.host / 'installation.pending.json').exists())
        self.assertTrue((self.root / 'fstab').read_bytes().startswith(b'# preserve\n'))
        before = self.snapshot()
        self.assertEqual(O.status(self.b, self.files)['state'], 'ready')
        self.assertEqual(self.apply(plan), {**result, 'changed': False})
        self.assertEqual(before, self.snapshot())
        self.assertEqual(sum(cmd[:2] == ('cryptsetup', 'luksFormat') for cmd in self.native), 1)
        self.assertEqual(sum(cmd[0] == 'mkfs.xfs' for cmd in self.native), 1)

    def test_changed_boot_table_invalidates_plan_before_any_write(self):
        plan = self.plan()
        (self.root / 'fstab').write_bytes(b'# another plan')
        before = self.snapshot()
        with self.assertRaisesRegex(O.Refused, 'changed'):
            self.apply(plan)
        self.assertEqual(before, self.snapshot())

    def test_changed_source_invalidates_plan(self):
        plan = self.plan()
        with patch.object(O, 'source_pins', return_value={'test': 'b'*64}), self.assertRaises(O.Refused):
            self.apply(plan)
        self.assertFalse(self.host.exists())

    def test_incorrect_approval_cannot_create_storage_or_adopt_prior_work(self):
        plan = self.plan()
        bad = dict(plan, approvalSha256='0'*64)
        with self.assertRaises(O.Refused):
            self.apply(bad)
        self.assertFalse(self.host.exists())
        self.apply(plan)
        before = self.snapshot()
        with self.assertRaises(O.Refused):
            self.apply(bad)
        self.assertEqual(before, self.snapshot())

    def test_boot_table_changed_after_completion_is_preserved(self):
        plan = self.plan()
        self.apply(plan)
        (self.root / 'crypttab').write_bytes(b'# preserve an external change\n')
        before = self.snapshot()
        self.assertEqual(O.inspect_status(self.b, self.files)['state'], 'inspection-required')
        with self.assertRaises(O.Refused):
            self.apply(plan)
        self.assertEqual(before, self.snapshot())

    def test_insufficient_preallocation_space(self):
        with patch.object(O.shutil, 'disk_usage', return_value=SimpleNamespace(free=36*4096-1)), \
                self.assertRaisesRegex(O.Refused, 'free'):
            self.plan()

    def test_short_allocation_stops_before_key_or_format(self):
        plan = self.plan()
        with patch.object(O.os, 'posix_fallocate', return_value=None), self.assertRaisesRegex(O.Refused, 'preallocation'):
            self.apply(plan)
        self.assertTrue(self.backing.exists())
        self.assertFalse((self.host / 'storage.key').exists())
        self.assertFalse(any(cmd[:2] == ('cryptsetup', 'luksFormat') for cmd in self.native))

    def test_missing_packages_refuse_before_allocation(self):
        with patch.object(O, 'command', side_effect=subprocess.CalledProcessError(3, 'status')), \
                self.assertRaisesRegex(O.Refused, 'prerequisites'):
            self.plan()
        self.assertFalse(self.host.exists())

    def test_existing_backing_file_cannot_be_formatted(self):
        plan = self.plan()
        self.backing.write_bytes(b'data')
        with self.assertRaises(O.Refused):
            self.apply(plan)
        with self.assertRaises(FileExistsError):
            O.new_luks(self.backing, 4096, self.files)
        self.assertEqual(self.backing.read_bytes(), b'data')
        self.assertFalse(self.host.exists())

    def test_existing_boot_line_is_never_adopted(self):
        result = self.plan()
        (self.root / 'crypttab').write_text(result['host']['bootTables']['crypttab']['append'])
        with self.assertRaisesRegex(O.Refused, 'already exists'):
            self.plan()

    def test_dangling_data_link_refused(self):
        self.data.symlink_to(self.root / 'missing')
        with self.assertRaises(O.Refused):
            self.plan()

    def test_partial_key_or_backing_never_replayed(self):
        plan = self.plan()
        original = os.urandom
        def partial(length):
            if length == 64:
                raise OSError('interrupted')
            return original(length)
        with patch.object(O.os, 'urandom', partial), self.assertRaises(OSError):
            self.apply(plan)
        before = self.snapshot()
        self.assertEqual(self.backing.stat().st_size, 32*4096)
        self.assertEqual((self.host / 'storage.key').stat().st_size, 0)
        self.assertEqual(O.inspect_status(self.b, self.files)['state'], 'inspection-required')
        with self.assertRaises((ValueError, OSError)):
            self.apply(plan)
        self.assertEqual(before, self.snapshot())

    def test_pending_transaction_preserved_after_lost_acknowledgment(self):
        plan = self.plan()
        with patch.object(self.b, 'initialize_storage', side_effect=OSError('interrupted')), self.assertRaises(OSError):
            self.apply(plan)
        before = self.snapshot()
        with self.assertRaises((ValueError, OSError)):
            self.apply(plan)
        status = O.inspect_status(self.b, self.files)
        self.assertEqual(status['state'], 'inspection-required')
        self.assertIn('installation.pending.json', status['retainedMarkers'])
        self.assertNotIn('approvalSha256', status)
        self.assertEqual(before, self.snapshot())
        self.assertTrue((self.host / 'installation.pending.json').exists())

    def test_substituted_key_after_pending_cannot_reach_initialization(self):
        plan = self.plan()
        original = self.b.record_storage_pending
        def replace(*args, **kwargs):
            original(*args, **kwargs)
            key = self.host / 'storage.key'
            key.rename(self.host / 'retained-test-key')
            key.write_bytes(b'y'*64)
        with patch.object(self.b, 'record_storage_pending', replace), self.assertRaisesRegex(O.Refused, 'before initialization'):
            self.apply(plan)
        self.assertFalse(any(cmd[0] == 'mkfs.xfs' for cmd in self.native))

    def test_wrong_volume_on_rerun_stays_untouched(self):
        plan = self.plan()
        self.apply(plan)
        self.uuid = 'c8d20a47-b143-4947-b648-017df0b37142'
        before = self.snapshot()
        with self.assertRaisesRegex(O.Refused, 'UUID'):
            self.apply(plan)
        self.assertEqual(before, self.snapshot())

    def test_replaced_key_fails_status(self):
        self.apply(self.plan())
        (self.host / 'storage.key').write_bytes(b'x'*64)
        with self.assertRaises(O.Refused):
            O.status(self.b, self.files)

    def test_locked_volume_status_cannot_trigger_unlock(self):
        plan = self.plan()
        self.apply(plan)
        self.mapper.rename(self.root / 'old-mapper')
        self.data.rename(self.root / 'retained-volume')
        self.data.mkdir(mode=0o700)
        before = self.snapshot()
        self.assertEqual(self.apply(plan)['state'], 'locked')
        self.assertEqual(before, self.snapshot())
        self.assertEqual(sum(cmd[:2] == ('cryptsetup', 'open') for cmd in self.native), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
