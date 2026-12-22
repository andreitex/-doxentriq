"""Exercise file placement in isolated root-owned scratch directories, never the host /usr."""
from contextlib import ExitStack
import importlib.util
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PRIVILEGED = sys.platform == 'linux' and os.geteuid() == os.getegid() == 0


def load(path):
    spec = importlib.util.spec_from_file_location('fixture_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(PRIVILEGED, 'Needs root-owned Linux scratch paths under /run')
class Placement(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        old = os.umask(0o077)
        stack.callback(os.umask, old)
        self.temp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='owner-files-', dir='/run')))
        self.root = self.temp/'guest'
        self.root.mkdir()
        (self.root/'usr').mkdir()
        self.folder = '/srv/doxentriq/engine-bundle'
        self.archives = self.root/self.folder[1:]
        self.archives.parent.mkdir(parents=True)
        for script in ('owner_engine.py', 'owner_engine_files.py'):
            shutil.copyfile(ROOT/'scripts'/script, self.temp/script)
        self.files = load(self.temp/'owner_engine_files.py')
        self.files.ROOT = self.root
        self.f = load(ROOT/'tests/test_owner_engine.py')
        self.engine = self.files._engine()
        self.rows = [(path, self.f.elf(), 0o755) for path in sorted(self.engine.EXECUTABLES)]
        self.rows += [(path, self.f.elf() if path == self.engine.LIBRARY else b'data', 0o644)
                      for path in sorted(self.engine.SUPPORT)]
        self.rows += [(self.engine.PROBE, self.f.pack(self.f.probe()), 0o600),
                      (self.engine.RUNTIMES[1], self.f.compress(self.f.pack(self.f.runtime())), 0o600)]
        self.bundle = self.temp/'engine.tar'
        self.manifest = self.proposal()
        self.real_mount = self.files._mount
        self.mount = stack.enter_context(patch.object(self.files, '_mount', side_effect=self.fake_mount))

    def fake_mount(self, tree, folder):
        self.assertEqual(self.files.ROOT, self.root)
        self.assertTrue(os.path.samestat(os.fstat(tree.directory(folder.parent)), self.archives.parent.stat()))

    def proposal(self, platform='rocky:10.3'):
        self.bundle.write_bytes(self.f.pack(self.rows))
        return self.engine.plan(str(self.bundle), self.engine.target(platform))

    def install(self):
        self.files.install(self.bundle, self.manifest, self.folder)

    def verify(self):
        self.files.installed(self.manifest, self.folder)

    def snapshot(self):
        return {p.relative_to(self.root): self.files._identity(p.lstat()) for p in self.root.rglob('*')}

    def test_exact_fresh_placement_and_unchanged_readback(self):
        before = self.snapshot()
        self.files.preflight(self.manifest)
        self.assertEqual(before, self.snapshot())
        self.install()
        self.assertEqual(0o700, stat.S_IMODE(self.archives.stat().st_mode))
        self.assertEqual({'gvisor.tar.zstd', 'health.tar'}, set(os.listdir(self.archives)))
        for key, raw, mode in self.rows:
            path = self.root/key if key.startswith('usr/') else self.archives/Path(key).name
            self.assertEqual(raw, path.read_bytes())
            self.assertEqual(mode, stat.S_IMODE(path.stat().st_mode))
            self.assertEqual((0, 0, 1), (path.stat().st_uid, path.stat().st_gid, path.stat().st_nlink))
        after = self.snapshot()
        self.verify()
        with self.assertRaises(ValueError):
            self.files.preflight(self.manifest)
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(after, self.snapshot())

    def test_affected_library_stops_preflight_and_installed_checks_without_modifying_data(self):
        digest = self.f.sha(self.f.elf())
        before = self.snapshot()
        with patch.object(self.files, '_engine', return_value=self.engine), \
                patch.object(self.engine, 'BLOCKED_LIBSECCOMP_SHA256', digest):
            for check in (lambda: self.files.preflight(self.manifest), self.install):
                with self.assertRaisesRegex(self.files.Refused, 'libseccomp'):
                    check()
        self.assertEqual(self.snapshot(), before)
        self.install()
        after = self.snapshot()
        with patch.object(self.files, '_engine', return_value=self.engine), \
                patch.object(self.engine, 'BLOCKED_LIBSECCOMP_SHA256', digest):
            with self.assertRaisesRegex(self.files.Refused, 'libseccomp'):
                self.verify()
            row = next(r for r in self.manifest['files'] if r['path'] == '/' + self.engine.LIBRARY)
            row['sha256'] = self.f.sha(b'claimed replacement')
            with self.assertRaisesRegex(self.files.Refused, 'digest differs'):
                self.verify()
        self.assertEqual(self.snapshot(), after)

    def test_public_layout_omits_health_archive(self):
        self.rows = self.rows[:-2] + [(self.engine.RUNTIMES[0], self.rows[-1][1], 0o600)]
        self.manifest = self.proposal('debian:12')
        self.install()
        self.verify()
        self.assertEqual(['gvisor.tar.zstd'], os.listdir(self.archives))


    def test_existing_late_system_target_blocks_all_writes(self):
        target = self.root/self.manifest['files'][-1]['path'][1:]
        target.parent.mkdir(parents=True)
        target.write_bytes(b'preexisting')
        before = self.snapshot()
        for attempt in (lambda: self.files.preflight(self.manifest), self.install):
            with self.assertRaises(ValueError):
                attempt()
        self.assertEqual(before, self.snapshot())
        self.assertEqual(target.read_bytes(), b'preexisting')

    def test_dangling_and_linked_targets_are_not_followed(self):
        surprise = self.temp/'unexpected'
        surprise.mkdir()
        (self.root/'usr/bin').symlink_to(surprise, target_is_directory=True)
        with self.assertRaises(OSError):
            self.install()
        self.assertEqual([], os.listdir(surprise))
        (self.root/'usr/bin').unlink()
        (self.root/'usr/bin').mkdir()
        (self.root/'usr/bin/docker').symlink_to(surprise/'absent')
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.archives.exists())
        self.assertEqual([], os.listdir(surprise))

    def test_unprotected_parent_paths_refuse_without_repair(self):
        (self.root/'usr/bin').mkdir()
        (self.root/'usr/bin').chmod(0o777)
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(before, self.snapshot())

    def test_existing_archive_directory_refuses_without_adoption(self):
        self.archives.mkdir()
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(before, self.snapshot())

    def test_only_a_dedicated_directory_under_the_mount_is_allowed(self):
        before = self.snapshot()
        for folder in ['/srv/doxentriq', '/tmp/engine-bundle', '/srv/x//engine-bundle', '/srv/../engine-bundle',
                       '/srv/x/owner', '/srv/x/owner/engine-bundle', 'engine-bundle']:
            with self.assertRaises(ValueError):
                self.files.install(self.bundle, self.manifest, folder)
        self.assertEqual(before, self.snapshot())

    def test_same_filesystem_as_srv_fails_the_real_mount_check(self):
        before = self.snapshot()
        self.mount.side_effect = self.real_mount
        with self.assertRaisesRegex(ValueError, 'data volume'):
            self.install()
        self.assertEqual(before, self.snapshot())

    def test_malformed_destinations_or_mismatched_review_are_rejected_before_creation(self):
        import copy
        changed = copy.deepcopy(self.manifest)
        before = self.snapshot()
        for row, key, value in [(changed['files'][0], 'path', '/usr/bin/../../outside'),
                                (changed['files'][0], 'mode', 0o4755), (changed['gvisor'], 'path', '../runtime'),
                                (changed['health'], 'path', '/other'), (changed['gvisor'], 'sha512', 'f'*128),
                                (changed['gvisor']['files'][0], 'sha256', 'f'*64),
                                (changed['files'][-1], 'sha256', 'a'*64)]:
            old = row[key]
            row[key] = value
            with self.assertRaises(ValueError):
                self.files.install(self.bundle, changed, self.folder)
            row[key] = old
        self.assertEqual(before, self.snapshot())

    def test_changed_input_or_late_replacement_do_not_write(self):
        before = self.snapshot()
        data = bytearray(self.bundle.read_bytes())
        data[555] ^= 1
        self.bundle.write_bytes(data)
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.install()
        self.manifest = self.proposal()
        inspect = self.engine.inspect_bundle

        def replaced(stream, *args):
            self.assertTrue(os.path.samestat(self.bundle.stat(), os.fstat(stream.fileno())))
            result = inspect(stream, *args)
            self.bundle.rename(self.temp/'retained')
            self.bundle.write_bytes(self.f.pack(self.rows))
            return result

        with patch.object(self.files, '_engine', return_value=self.engine), \
                patch.object(self.engine, 'inspect_bundle', side_effect=replaced), self.assertRaisesRegex(ValueError, 'changed'):
            self.install()
        self.assertEqual(before, self.snapshot())

    def test_partial_install_preserves_outputs_and_never_replays(self):
        write = self.files._write

        def collision(tree, path, row, data):
            if str(path) == '/usr/bin/docker':
                other = self.root/'usr/bin/docker'
                other.parent.mkdir(parents=True, exist_ok=True)
                other.write_bytes(b'not ours')
            return write(tree, path, row, data)

        with patch.object(self.files, '_write', side_effect=collision), self.assertRaises(FileExistsError):
            self.install()
        self.assertEqual(b'not ours', (self.root/'usr/bin/docker').read_bytes())
        self.assertTrue((self.archives/'gvisor.tar.zstd').is_file())
        self.assertFalse((self.root/'usr/lib/systemd/system/docker.socket').exists())
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(before, self.snapshot())

    def test_sync_failure_is_not_reported_as_success(self):
        with patch.object(os, 'fsync', side_effect=OSError('sync failed')), self.assertRaises(OSError):
            self.install()
        self.assertTrue(self.archives.is_dir())
        with self.assertRaises(ValueError):
            self.install()

    def test_installed_rejects_hash_length_ownership_permissions_and_links(self):
        self.install()
        target = self.root/'usr/bin/docker'
        raw = target.read_bytes()
        for bad in [raw + b'x', b'x' + raw[1:]]:
            target.write_bytes(bad)
            with self.assertRaises(ValueError):
                self.verify()
        target.write_bytes(raw)
        target.chmod(0o4755)
        with self.assertRaises(ValueError):
            self.verify()
        target.chmod(0o755)
        os.chown(target, 65534, 65534)
        with self.assertRaises(ValueError):
            self.verify()
        os.chown(target, 0, 0)
        self.verify()
        (self.temp/'hardlink').hardlink_to(target)
        with self.assertRaises(ValueError):
            self.verify()

    def test_installed_rejects_extra_files_and_wrong_privacy_or_archives(self):
        self.install()
        self.archives.chmod(0o755)
        with self.assertRaises(ValueError):
            self.verify()
        self.archives.chmod(0o700)
        extra = self.archives/'unexpected'
        extra.touch()
        with self.assertRaises(ValueError):
            self.verify()
        extra.unlink()
        (self.archives/'health.tar').write_bytes(b'tampered')
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
