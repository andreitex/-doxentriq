"""Exercise the actual ExecStartPre predicate with an in-memory Linux host."""
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/storage-guard.sh'
SOURCE = SCRIPT.read_text(encoding='utf-8')
CODE = SOURCE.split("<<'DOXENTRIQ_ENGINE_STORAGE'\n", 1)[1].split('\nDOXENTRIQ_ENGINE_STORAGE\n', 1)[0]
DATA = '/srv/fixture'
DOCKER = '/etc/docker/daemon.json'
CONTAINERD = '/etc/containerd/config.toml'
JOURNAL = '/var/log/journal'


def directory(inode, mode=0o700, gid=0):
    return types.SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_ino=inode, st_dev=42, st_uid=0, st_gid=gid)


class StorageGuardTests(unittest.TestCase):
    def setUp(self):
        guard = self.guard = types.ModuleType('prestart')
        exec(compile(CODE, str(SCRIPT), 'exec'), guard.__dict__)
        self.files = {
            DOCKER: (b'{"data-root":"/srv/fixture/docker","log-driver":"journald","live-restore":false,'
                     b'"runtimes":{"runsc":{"path":"/usr/local/bin/runsc","runtimeArgs":["--platform=systrap"]}}}'),
            CONTAINERD: (b'version = 3\nroot = "/srv/fixture/containerd"\nstate = "/run/containerd"\n'
                         b'imports = []\n[grpc]\naddress = "/run/containerd/containerd.sock"\n'),
        }
        self.entries = {path: directory(i) for i, path in enumerate((
            '/', '/etc', '/etc/docker', '/etc/containerd', '/var', '/var/log', '/srv',
            DATA, DATA + '/docker', DATA + '/containerd'))}
        self.entries[JOURNAL] = directory(20, 0o2755, 190)
        self.entries[DATA + '/journal'] = directory(20, 0o2755, 190)
        self.mounts = (b'21 1 253:7 / /srv/fixture rw,nosuid,nodev - xfs /dev/mapper/autosoft-data rw,prjquota\n'
                       b'22 1 253:7 /journal /var/log/journal rw,nosuid,nodev - xfs /dev/mapper/autosoft-data rw,prjquota\n')
        self.mapper = types.SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=42)
        self.held = set()
        guard.os = types.SimpleNamespace(
            lstat=self.lstat, stat=lambda path: {'/dev/mapper/autosoft-data': self.mapper}[path],
            O_RDONLY=0, O_CLOEXEC=1, O_NOFOLLOW=2, O_NONBLOCK=4, open=self.open_config,
            read=lambda fd, size: self.files[fd][:size], fstat=self.lstat, close=self.held.remove,
            fsdecode=os.fsdecode)
        guard.open = lambda path, mode: io.BytesIO({('/proc/self/mountinfo', 'rb'): self.mounts}[path, mode])

    def lstat(self, path):
        if path in self.entries:
            return self.entries[path]
        if path not in self.files:
            raise FileNotFoundError(path)
        return types.SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_gid=0, st_nlink=1,
                                     st_dev=1, st_ino=30, st_size=len(self.files[path]), st_mtime_ns=1, st_ctime_ns=1)

    def open_config(self, path, flags):
        self.assertEqual(flags, 7)
        self.held.add(path)
        return path

    def tearDown(self):
        self.assertFalse(self.held)

    def refuse(self, *args):
        with self.assertRaisesRegex(SystemExit, 'Engine startup refused') as result:
            self.guard.main(DATA, *args)
        self.assertNotIn('private-value', str(result.exception))

    def test_owner_selinux_prestart_requires_boolean_and_kernel_enforcement(self):
        self.entries['/etc/autosoft/engine'] = directory(90)
        self.files['/etc/rocky-release'] = b'Rocky Linux'
        original = self.files[DOCKER]
        self.refuse()
        for changed in (b'"selinux-enabled":false', b'"selinux-enabled":"true"', b'"selinux-enabled":1',
                        b'"selinux-enabled":true,"SELinux-enabled":true'):
            with self.subTest(setting=changed):
                self.files[DOCKER] = original[:-1]+b','+changed+b'}'
                self.refuse()
        self.files[DOCKER] = original[:-1]+b',"selinux-enabled":true}'
        def contents(path, mode):
            if path == '/proc/self/mountinfo':
                return io.BytesIO(self.mounts)
            self.assertEqual((path, mode), ('/sys/fs/selinux/enforce', 'rb'))
            return io.BytesIO(state)
        self.guard.open = contents
        for state in (b'0', b'', b'1x'):
            self.refuse()
        state = b'1'
        self.guard.main(DATA)
        del self.files['/etc/rocky-release']
        self.files['/sys/fs/selinux/enforce'] = state
        self.files[DOCKER] = original
        self.refuse()

    def test_separately_managed_profile_is_independent(self):
        self.files['/etc/rocky-release'] = b'Rocky Linux'
        self.guard.main(DATA)

    def test_prestart_runs_after_installation_mount_guard_with_no_sidecar(self):
        self.assertLess(SOURCE.index('\nload_installation\n'), SOURCE.index('engine_python -I -B -S - "$DATA_DIR" "$@"'))
        self.assertTrue(SOURCE.rstrip().endswith('\nDOXENTRIQ_ENGINE_STORAGE'))
        self.guard.main(DATA)
        self.files[CONTAINERD] = b"root = '/srv/fixture/containerd'\n"
        self.guard.main(DATA)

    @unittest.skipUnless(sys.platform == 'linux', 'Bash interpreter path checks require Linux')
    def test_exact_engine_interpreter_selection_and_no_fallback(self):
        helper = (ROOT / 'scripts/lib.sh').read_text(encoding='utf-8')
        install = (ROOT / 'scripts/install.sh').read_text(encoding='utf-8')
        self.assertIn('engine_python -I -B -S - "$DATA_DIR" <<\'DOXENTRIQ_CONTAINERD\'', install)
        self.assertLess(install.index('engine_python -I -B -S -c'), install.index('company_engine_fresh_check initial'))
        self.assertEqual(helper.count('done < /usr/lib/os-release'), 1)
        helper = helper.replace('done < /usr/lib/os-release', 'done <<< "$OS_FIXTURE"')
        call = '\nengine_python -I -B -S -c \'import sys,tomllib; print(sys.executable)\'\n'
        def run(release, *, source=helper):
            return subprocess.run(['/bin/bash','--noprofile','--norc','-c',source+call],
                                  env={'PATH':'/nonexistent', 'OS_FIXTURE':release}, timeout=5, capture_output=True)
        for release in ('ID=rocky\nVERSION_ID="10.3"', "ID='debian'\nVERSION_ID=12", 'ID=debian\nVERSION_ID=13'):
            result = run(release)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'/usr/bin/python3\n')
        rocky9 = 'ID="rocky"\nVERSION_ID="9.9"'
        selected = Path('/usr/bin/python3.12')
        if selected.is_file() and not selected.is_symlink():
            result = run(rocky9)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'/usr/bin/python3.12\n')
        missing = run(rocky9, source=helper.replace('/usr/bin/python3.12','/nonexistent/python3.12'))
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn(b'missing', missing.stderr)
        for release in ('ID=rocky\nVERSION_ID=9.3', 'ID=rocky\nVERSION_ID=9.04', 'ID=rocky\nVERSION_ID=9.9.1',
                        'ID=rocky\nVERSION_ID=90', 'ID=rocky\nVERSION_ID="10.3', 'ID=debian\nVERSION_ID=11',
                        'ID=debian\nVERSION_ID=12\nID=rocky', 'ID=$(echo debian)\nVERSION_ID=12'):
            with self.subTest(release=release):
                result = run(release)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')

    def test_docker_config_cannot_revert_to_plaintext_or_change_logging(self):
        original = self.files[DOCKER]
        for raw in (b'{}', original.replace(b'/srv/fixture', b'/var/lib'),
                    original.replace(b'journald', b'json-file'), original[:-1] + b',"containerd":"/other"}',
                    b'{"data-root":"/var/lib/docker",' + original[1:], original[:-1] + b',"bad":NaN}',
                    original[:-1] + b',"Data-Root":"/var/lib/docker"}',
                    b'{"private-value":', b' ' * 65537):
            with self.subTest(raw=raw[:64]):
                self.files[DOCKER] = raw
                self.refuse()

    def test_registered_name_cannot_mask_another_sandbox_or_live_restore(self):
        raw = self.files[DOCKER]
        for replacement in (raw.replace(b'/usr/local/bin/runsc', b'/usr/bin/runc'),
                            raw.replace(b'--platform=systrap', b'--platform=kvm'),
                            raw.replace(b'--platform=systrap', b'--platform=systrap","--debug'),
                            raw.replace(b'"path":', b'"path":"other","path":'),
                            raw.replace(b'false', b'true'), raw.replace(b'false', b'0'),
                            raw.replace(b'"runtimes":', b'"Runtimes":{},"runtimes":')):
            with self.subTest(case=replacement):
                self.files[DOCKER] = replacement
                self.refuse()

    @unittest.skipUnless(sys.platform == 'linux', 'Docker runtime registration check requires Bash')
    def test_running_daemon_needs_the_expected_program_and_platform(self):
        helper = (ROOT / 'scripts/lib.sh').read_text(encoding='utf-8')
        source = helper + """
docker() {
  [[ $* == 'info --format {{json .Runtimes}}' ]] || return 5
  /usr/bin/cat
  return "${DAEMON_EXIT:-0}"
}
verify_effective_sandbox
"""
        raw = (b'{"runc":{"path":"runc"},"runsc":{"path":"/usr/local/bin/runsc",'
               b'"runtimeArgs":["--platform=systrap"],"status":{"org.opencontainers.runtime-spec.features":"{}"}}}')
        def verify(body, code=0):
            return subprocess.run(['/bin/bash','--noprofile','--norc','-c', source],
                                  env={'PATH':'/usr/bin:/bin', 'DAEMON_EXIT':str(code)},
                                  input=body, timeout=8, capture_output=True)
        self.assertEqual(verify(raw).returncode, 0)
        self.assertNotEqual(verify(raw, 7).returncode, 0)
        for body in (b'', b'{"runsc":{}}', b'[]', raw.replace(b'/usr/local/bin/runsc',b'/usr/bin/runc'),
                     raw.replace(b'systrap',b'other'), raw.replace(b'"status":',b'"status":{},"status":'),
                     raw.replace(b'"status":',b'"options":'), raw + b' ' * 1048576):
            with self.subTest(case=body[:90]):
                result = verify(body)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'Check Docker runtime registration', result.stderr)

    def test_containerd_cannot_redirect_via_import_or_commented_root(self):
        original = self.files[CONTAINERD]
        for raw in (original.replace(b'imports = []', b'imports = ["/etc/other.toml"]'),
                    original.replace(b'root = ', b'root = "/var/lib/containerd"\n#root = '),
                    original.replace(b'/run/containerd', b'/other', 1),
                    original.replace(b'containerd.sock', b'foreign.sock'),
                    b'root = "/other"\n' + original, b'Root = "/other"\n' + original,
                    b'Imports = ["/other"]\n' + original, b'[private-value'):
            with self.subTest(raw=raw):
                self.files[CONTAINERD] = raw
                self.refuse()

    def test_no_fallback_when_toml_decoder_unavailable(self):
        with patch.dict(sys.modules, {'tomllib': None}):
            with self.assertRaisesRegex(SystemExit, 'approved Python 3.11'):
                self.guard.main(DATA)

    def test_unprotected_symlinked_or_missing_configuration_is_rejected(self):
        for path in (DOCKER, CONTAINERD):
            for key, value in (('st_uid', 1000), ('st_mode', stat.S_IFLNK | 0o600),
                               ('st_nlink', 2), ('st_mode', stat.S_IFREG | 0o666)):
                info = self.lstat(path)
                setattr(info, key, value)
                with self.subTest(path=path, field=key), patch.dict(self.entries, {path: info}):
                    self.refuse()
            with patch.dict(self.files):
                del self.files[path]
                self.refuse()

    def test_config_changed_during_read_is_rejected(self):
        def changed(path):
            info = self.lstat(path)
            info.st_ctime_ns += 1
            return info
        self.guard.os.fstat = changed
        self.refuse()

    def test_wrong_device_or_unprotected_directory_is_rejected(self):
        for path in (DATA + '/docker', DATA + '/containerd', DATA + '/journal', JOURNAL, DATA):
            for key, value in (('st_dev', 43), ('st_uid', 1), ('st_mode', stat.S_IFDIR | 0o777),
                               ('st_mode', stat.S_IFLNK | 0o700)):
                with self.subTest(path=path, field=key), patch.object(self.entries[path], key, value):
                    self.refuse()
        for path in ('/srv', '/etc/docker', '/etc/containerd', '/var/log'):
            with patch.object(self.entries[path], 'st_mode', stat.S_IFLNK | 0o700):
                self.refuse()

    def test_same_device_different_journal_inode_or_wrong_mapper_is_rejected(self):
        with patch.object(self.entries[JOURNAL], 'st_ino', 5):
            self.refuse()
        self.mapper.st_rdev = 77
        self.refuse()

    def test_same_device_bind_over_storage_roots_is_rejected(self):
        for name in ('docker', 'containerd', 'journal'):
            row = f'23 21 253:7 /other {DATA}/{name} rw - xfs /dev/mapper/autosoft-data rw\n'.encode()
            with self.subTest(name=name), patch.object(self, 'mounts', self.mounts + row):
                self.refuse()
        self.mounts = b''
        self.refuse()

    def test_missing_duplicate_or_unprotected_mount_is_rejected(self):
        for inventory in (self.mounts.splitlines(keepends=True)[0], self.mounts * 2,
                          self.mounts.replace(b'/journal ', b'/wrong ', 1),
                          self.mounts.replace(b'nosuid,', b''), self.mounts.replace(b'rw,', b'ro,')):
            with self.subTest(inventory=inventory), patch.object(self, 'mounts', inventory):
                self.refuse()

    def quota_view(self):
        self.entries.update({'/run': directory(30), '/run/autosoft': directory(31, 0o750),
                             DATA + '/runtime': directory(32), DATA + '/runtime/storage': directory(33),
                             DATA + '/quota': directory(34)})
        self.guard.os.ST_RDONLY = 1
        self.guard.os.statvfs = lambda path: {'/run/autosoft': types.SimpleNamespace(f_flag=0)}[path]
        # The mount flags are read-only even when the XFS superblock is writable.
        self.mounts = self.mounts.replace(b' rw,nosuid', b' ro,nosuid') + (
            b'23 21 253:7 /quota /srv/fixture/quota rw,nosuid,nodev shared:4 - xfs /dev/mapper/autosoft-data rw,prjquota\n'
            b'24 21 253:7 /runtime/storage /srv/fixture/runtime/storage rw,nosuid,nodev - xfs /dev/mapper/autosoft-data rw,prjquota\n')

    def test_explicit_quota_profile_only_accepts_protected_service_view(self):
        self.refuse('--quota-service')
        self.quota_view()
        self.guard.main(DATA, '--quota-service')
        self.refuse()
        self.refuse('--quota')
        self.refuse('--quota-service', '--quota-service')
        self.files[DOCKER] = b'{}'
        self.refuse('--quota-service')

    def test_quota_profile_rejects_missing_misdirected_or_wrong_access_mounts(self):
        self.quota_view()
        rows = self.mounts.splitlines(keepends=True)
        for i, row in enumerate(rows):
            current, wrong = (b'ro', b'rw') if i < 2 else (b'rw', b'ro')
            for bad in (b'', row * 2, row.replace(current + b',nosuid', wrong + b',nosuid'),
                        row.replace(b',nodev', b''), row.replace(b'253:7 /', b'253:7 /wrong')):
                with self.subTest(i=i, bad=bad), patch.object(self, 'mounts', self.mounts.replace(row, bad)):
                    self.refuse('--quota-service')

    def test_quota_profile_requires_private_writable_directories(self):
        self.quota_view()
        for path in (DATA + '/runtime/storage', DATA + '/quota'):
            for key, value in (('st_dev', 43), ('st_gid', 10001), ('st_mode', stat.S_IFDIR | 0o750)):
                with self.subTest(path=path, field=key), patch.object(self.entries[path], key, value):
                    self.refuse('--quota-service')
        with patch.object(self.entries['/run/autosoft'], 'st_gid', 10001):
            self.guard.main(DATA, '--quota-service')
        with patch.object(self.entries['/run/autosoft'], 'st_mode', stat.S_IFDIR | 0o777):
            self.refuse('--quota-service')
        self.guard.os.statvfs = lambda path: types.SimpleNamespace(f_flag=1)
        self.refuse('--quota-service')


if __name__ == '__main__':
    unittest.main()
