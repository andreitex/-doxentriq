"""No-op admission with a deterministic filesystem/authority collaborator.

No test accesses the host RPMDB or supplies a qualified company profile.
"""
from contextlib import contextmanager
import copy
import importlib.util
from pathlib import Path, PurePosixPath
import stat
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('prerequisite_fixture', ROOT / 'tests/test_company_prerequisites.py')
P = F.P
R = load('prerequisite_runtime', ROOT / 'deploy/installer/company_prerequisite_runtime.py')
FIELDS = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
          'st_size', 'st_mtime_ns', 'st_ctime_ns')


class Filesystem:
    def __init__(self):
        self.nodes, self.fds, self.next_fd = {}, {}, 10
        self.after_read = None
        self.after_readlink = None
        for path in ('/', '/usr', '/usr/bin', '/usr/lib', '/usr/lib/sysimage', R.DATABASE):
            self.add(path, b'', stat.S_IFDIR | 0o755)

    def add(self, path, data, mode):
        self.nodes[path] = dict(data=data, info=types.SimpleNamespace(st_dev=1,
            st_ino=len(self.nodes) + 100, st_mode=mode, st_uid=0, st_gid=0,
            st_nlink=1, st_size=len(data), st_mtime_ns=1, st_ctime_ns=1))

    def path(self, name, parent=None):
        return str(PurePosixPath(self.fds[parent]) / name) if parent is not None else name

    def stat(self, name, *, dir_fd=None, follow_symlinks=False):
        assert not follow_symlinks
        return copy.copy(self.nodes[self.path(name, dir_fd)]['info'])

    def pread(self, fd, amount, offset):
        path = self.fds[fd]
        value = self.nodes[path]['data'][offset:offset + amount]
        if self.after_read:
            self.after_read(path)
        return value

    def readlink(self, name, *, dir_fd):
        path = self.path(name, dir_fd)
        result = self.nodes[path]['data'].decode('ascii')
        if self.after_readlink:
            self.after_readlink(path)
        return result

    def listdir(self, fd):
        root = self.fds[fd]
        return [PurePosixPath(path).name for path in self.nodes
                if path != root and str(PurePosixPath(path).parent) == root]


class FileLedger:
    def __init__(self, fs):
        self.fs, self.owned = fs, set()

    def open(self, parent, name, directory):
        path = self.fs.path(name, parent)
        if path not in self.fs.nodes:
            raise FileNotFoundError(path)
        self.fs.next_fd += 1
        fd = self.fs.next_fd
        self.fs.fds[fd] = path
        self.owned.add(fd)
        return fd

    def fstat(self, fd):
        return self.fs.stat(self.fs.fds[fd])

    def close(self, fd):
        self.owned.remove(fd)
        del self.fs.fds[fd]

    def require_released(self):
        if self.owned:
            raise ValueError('unknown descriptors')


class Station:
    def __init__(self, fs):
        self.fs = fs

    @staticmethod
    def metadata(info):
        return {key: getattr(info, key) for key in FIELDS}

    def SourceFiles(self):
        return FileLedger(self.fs)

    def baseline(self):
        pass

    @contextmanager
    def held_file(self, path, maximum, executable=False):
        files = self.SourceFiles()
        fd = files.open(None, path, False)
        before = self.metadata(files.fstat(fd))
        try:
            if not stat.S_ISREG(before['st_mode']) or not 0 < before['st_size'] <= maximum:
                raise ValueError('fixture regular file required')
            def check():
                if before != self.metadata(files.fstat(fd)):
                    raise ValueError('fixture file changed')
            yield fd, before, check
            check()
        finally:
            files.close(fd)
            files.require_released()


class Tests(unittest.TestCase):
    def setUp(self):
        self.fs = Filesystem()
        self.value = F.alias_fixture()
        self.value['changes'] = []
        self.value['artifacts'] = []
        self.value['baseline']['packages'] = copy.deepcopy(self.value['finalPackages'])
        self.fs.add('/usr/lib/os-release', b'ID=rocky\nVERSION_ID="10.3"\n', stat.S_IFREG | 0o644)
        self.value['baseline']['osReleaseSha256'] = P.sha(self.fs.nodes['/usr/lib/os-release']['data'])
        for row in self.value['finalTools']:
            data = ('synthetic executable ' + row['path']).encode()
            row.update(bytes=len(data), sha256=P.sha(data))
            self.fs.add(row['path'], data, stat.S_IFREG | 0o755)
        self.value['baseline']['tools'] = copy.deepcopy(self.value['finalTools'])
        self.fs.add('/usr/bin/python3', b'python3.12', stat.S_IFLNK | 0o777)
        database = b'synthetic complete database including one auxiliary key row'
        self.fs.add(R.DATABASE + '/rpmdb.sqlite', database, stat.S_IFREG | 0o644)
        self.fs.add(R.DATABASE + '/rpmdb.sqlite-wal', b'', stat.S_IFREG | 0o644)
        self.fs.add(R.DATABASE + '/.rpm.lock', b'', stat.S_IFREG | 0o644)
        self.value['baseline']['rpmDatabaseSha256'] = P.sha(database)
        self.profile = F.bound(self.value)
        self.snapshot = dict(schemaVersion=1, scope='COMPANY_PREREQUISITE_RPMDB_BASELINE',
            profileSha256=self.profile['profileSha256'],
            packagesSha256=P.sha(P.canonical(self.value['baseline']['packages'])),
            databasePath=R.DATABASE, files=[dict(name=name,
                bytes=len(self.fs.nodes[R.DATABASE + '/' + name]['data']),
                sha256=P.sha(self.fs.nodes[R.DATABASE + '/' + name]['data']))
                for name in ('.rpm.lock', 'rpmdb.sqlite', 'rpmdb.sqlite-wal')])
        self.station = Station(self.fs)
        self.authority_calls = 0

    def binding(self, snapshot=None):
        raw = P.canonical(self.snapshot if snapshot is None else snapshot)
        return R.bind_noop(self.profile, raw, expected_snapshot_sha256=P.sha(raw),
                           expected_backend_sha256=self.value['backendSha256'], prerequisites=P)

    def authority(self):
        self.authority_calls += 1

    @contextmanager
    def platform(self, station):
        yield dict(F.PLATFORM), lambda: None

    def run_readback(self, **kwargs):
        with patch.object(R, 'os', self.fs):
            return R.readback(self.binding(), prerequisites=P, station=self.station,
                platform_observer=self.platform, check_authority=kwargs.get('authority', self.authority),
                clock=kwargs.get('clock', lambda: F.NOW))

    def tearDown(self):
        self.assertEqual(self.fs.fds, {})

    def test_complete_noop_readback_keeps_all_authority_false(self):
        result = self.run_readback()
        self.assertEqual(result['aliasCount'], 1)
        self.assertEqual(result['softwareCount'], len(self.value['finalPackages']))
        self.assertFalse(result['rpmDatabaseQueried'])
        self.assertFalse(result['packageActionsPerformed'])
        self.assertFalse(result['qualificationEvidenceVerified'])
        self.assertFalse(result['completionRecorded'])
        self.assertGreater(self.authority_calls, 10)
        self.assertEqual(R.verify_evidence(result, current=copy.deepcopy(result), binding=self.binding()), result)

    def mount_profile(self):
        self.value['schemaVersion'] = 3
        for rows in (self.value['baseline']['packages'], self.value['finalPackages']):
            rows.append(F.identity('util-linux-core')); rows.sort(key=P.package_identity)
        for path in ('/usr/bin/mount', '/usr/bin/umount'):
            data = ('synthetic exact vendor tool ' + path).encode()
            self.value['finalTools'].append(dict(F.tool(path, F.identity('util-linux-core')),
                bytes=len(data), sha256=P.sha(data), mode=0o4755))
            self.fs.add(path, data, stat.S_IFREG | 0o4755)
        self.value['finalTools'].sort(key=lambda row: row['path'])
        self.value['baseline']['tools'] = copy.deepcopy(self.value['finalTools'])
        self.profile = F.bound(self.value); self.snapshot['profileSha256'] = self.profile['profileSha256']
        self.snapshot['packagesSha256'] = P.sha(P.canonical(self.value['baseline']['packages']))

    def rocky9_profile(self):
        self.mount_profile()
        f, value = self.fs, self.value
        value['platform']['versionId'] = '9.9'
        os_release = b'ID=rocky\nVERSION_ID="9.9"\n'
        f.add('/usr/lib/os-release', os_release, stat.S_IFREG | 0o644)
        value['baseline']['osReleaseSha256'] = P.sha(os_release)
        for path in ('/var', '/var/lib', R.ROCKY9_DATABASE):
            f.add(path, b'', stat.S_IFDIR | 0o755)
        for row in self.snapshot['files']:
            suffix = '/' + row['name']
            f.nodes[R.ROCKY9_DATABASE + suffix] = f.nodes.pop(R.DATABASE + suffix)
        self.snapshot['databasePath'] = R.ROCKY9_DATABASE
        system = F.identity('python3', '3.9.25')
        parallel = [F.identity(name, '3.12.16') for name in ('python3.12', 'python3.12-libs')]
        for rows in (value['finalPackages'], value['roots']):
            for package in rows:
                if package['name'] in P.RELEASE_PACKAGES:
                    package['version'] = '9.9'
                elif package['name'] == 'python3':
                    package.update(system)
            rows.extend(copy.deepcopy(parallel))
        value['finalPackages'].sort(key=P.package_identity)
        value['baseline']['packages'] = copy.deepcopy(value['finalPackages'])
        next(t for t in value['finalTools'] if t['path'] == '/usr/bin/python3.12')['package'] = parallel[0]
        data = b'synthetic Rocky 9 system executable'
        f.add('/usr/bin/python3.9', data, stat.S_IFREG | 0o755)
        f.add('/usr/bin/python3', b'python3.9', stat.S_IFLNK | 0o777)
        value['finalTools'].append(dict(F.tool('/usr/bin/python3.9', system), bytes=len(data), sha256=P.sha(data)))
        value['finalTools'].sort(key=lambda row: row['path'])
        value['finalToolAliases'] = [dict(path='/usr/bin/python3', target='python3.9', package=system)]
        value['baseline']['tools'] = copy.deepcopy(value['finalTools'])
        value['baseline']['toolAliases'] = copy.deepcopy(value['finalToolAliases'])
        self.profile = self.bind_rocky9(value)
        self.snapshot['profileSha256'] = self.profile['profileSha256']
        self.snapshot['packagesSha256'] = P.sha(P.canonical(value['baseline']['packages']))

    def bind_rocky9(self, value, now=F.NOW):
        raw = P.canonical(value)
        return P.bind(raw, expected_profile_sha256=P.sha(raw), expected_platform=dict(F.PLATFORM, versionId='9.9'),
                      now=now, compare_evr=F.compare)

    def read_rocky9(self):
        @contextmanager
        def observer(station):
            yield dict(F.PLATFORM, versionId='9.9'), lambda: None
        with patch.object(self, 'platform', observer):
            return self.run_readback()

    def test_rocky9_parallel_interpreter_exact_noop(self):
        self.rocky9_profile()
        result = self.read_rocky9()
        self.assertEqual(result['platform']['versionId'], '9.9')
        self.assertEqual(result['toolCount'], 5)
        self.assertFalse(any(result[k] for k in ('applyAuthorized','qualificationEvidenceVerified','completionRecorded')))
        for path in ('/usr/bin/python3.9', '/usr/bin/python3.12', '/var/lib/rpm/rpmdb.sqlite'):
            data = self.fs.nodes[path]['data']
            self.fs.nodes[path]['data'] = b'!' + data[1:]
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.read_rocky9()
            self.fs.nodes[path]['data'] = data
        self.fs.add('/usr/bin/python3', b'python3.12', stat.S_IFLNK | 0o777)
        with self.assertRaises(ValueError):
            self.read_rocky9()

    def test_rocky9_database_cannot_be_chosen_by_companion_or_follow_aliases(self):
        self.rocky9_profile()
        for path in (R.DATABASE, '/tmp/rpm', '/var/lib/../lib/rpm'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.binding(dict(self.snapshot, databasePath=path))
        self.fs.nodes['/var/lib/rpm']['info'].st_mode = stat.S_IFLNK | 0o777
        with self.assertRaises(ValueError):
            self.read_rocky9()

    def test_rocky9_rejects_retargeting_incomplete_or_expired_runtime(self):
        self.rocky9_profile()
        for change in ('default', 'owner', 'library', 'sidecar', 'roots', 'schema', 'changes', 'version'):
            value = copy.deepcopy(self.value)
            if change == 'default':
                value['finalToolAliases'][0]['target'] = 'python3.12'
            elif change == 'owner':
                row = next(r for r in value['finalTools'] if r['path'] == '/usr/bin/python3.12')
                row['package'] = value['finalToolAliases'][0]['package']
            elif change == 'library':
                for rows in (value['finalPackages'], value['roots']):
                    next(r for r in rows if r['name'] == 'python3.12-libs')['release'] = '2'
            elif change == 'sidecar':
                value['finalTools'] = [r for r in value['finalTools'] if r['path'] != '/usr/bin/python3.12']
            elif change == 'roots':
                value['roots'].pop()
            elif change == 'schema':
                value['schemaVersion'] = 2
            elif change == 'changes':
                value['changes'] = [{}]
            else:
                value['platform']['versionId'] = '9.3'
            for key, source in [('tools', 'finalTools'), ('toolAliases', 'finalToolAliases'), ('packages', 'finalPackages')]:
                value['baseline'][key] = copy.deepcopy(value[source])
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.bind_rocky9(value)
        with self.assertRaisesRegex(ValueError, 'expired'):
            self.bind_rocky9(self.value, now=F.NOW + 90000)

    def test_schema3_noop_reads_exact_setuid_tool_mode_without_execution(self):
        self.mount_profile(); result = self.run_readback()
        self.assertEqual(result['toolCount'], 4); self.assertEqual(result['aliasCount'], 1)
        self.assertFalse(result['packageActionsPerformed']); self.assertFalse(result['qualificationEvidenceVerified'])

    def test_schema3_native_readback_refuses_removed_setuid_mode(self):
        self.mount_profile(); self.fs.nodes['/usr/bin/mount']['info'].st_mode = stat.S_IFREG | 0o755
        with self.assertRaisesRegex(ValueError, 'permissions differ'): self.run_readback()

    def test_unknown_companion_or_backend_pin_refused(self):
        raw = P.canonical(self.snapshot)
        for snapshot_pin, backend_pin in ((P.sha(b'wrong'), self.value['backendSha256']),
                                          (P.sha(raw), P.sha(b'wrong'))):
            with self.assertRaises(ValueError):
                R.bind_noop(self.profile, raw, expected_snapshot_sha256=snapshot_pin,
                    expected_backend_sha256=backend_pin, prerequisites=P)

    def test_nonempty_transaction_refused(self):
        self.profile = F.bound(F.alias_fixture())
        with self.assertRaisesRegex(ValueError, 'package transaction'):
            self.binding()

    def test_nonempty_wal_and_wrong_inventory_companion_refused(self):
        bad = copy.deepcopy(self.snapshot)
        bad['files'][-1].update(bytes=1, sha256=P.sha(b'x'))
        with self.assertRaisesRegex(ValueError, 'Nonempty WAL'):
            self.binding(bad)
        bad = copy.deepcopy(self.snapshot)
        bad['packagesSha256'] = P.sha(b'omitted auxiliary software')
        with self.assertRaisesRegex(ValueError, 'exact profile inventory'):
            self.binding(bad)

    def test_unexpected_database_sidecar_refused(self):
        self.fs.add(R.DATABASE + '/rpmdb.sqlite-journal', b'journal', stat.S_IFREG | 0o600)
        with self.assertRaisesRegex(ValueError, 'membership'):
            self.run_readback()

    def test_database_change_during_read_refused(self):
        def mutate(path):
            if path.endswith('rpmdb.sqlite'):
                self.fs.nodes[path]['info'].st_ctime_ns += 1
        self.fs.after_read = mutate
        with self.assertRaisesRegex(ValueError, 'RPMDB file changed'):
            self.run_readback()

    def test_changed_tool_bytes_refused(self):
        self.fs.nodes['/usr/bin/openssl']['data'] = b'x' * self.fs.nodes['/usr/bin/openssl']['info'].st_size
        with self.assertRaisesRegex(ValueError, 'content differs'):
            self.run_readback()

    def test_alias_swap_during_observation_refused(self):
        def mutate(path):
            self.fs.nodes[path]['data'] = b'python3.13'
        self.fs.after_readlink = mutate
        with self.assertRaisesRegex(ValueError, 'alias changed'):
            self.run_readback()

    def test_nonroot_alias_refused(self):
        self.fs.nodes['/usr/bin/python3']['info'].st_uid = 1000
        with self.assertRaisesRegex(ValueError, 'literal symlink'):
            self.run_readback()

    def test_lost_parent_authority_refused(self):
        def expired():
            self.authority_calls += 1
            if self.authority_calls == 7:
                raise ValueError('parent lost')
        with self.assertRaisesRegex(ValueError, 'parent lost'):
            self.run_readback(authority=expired)

    def test_evidence_expiring_during_read_refused(self):
        values = iter((F.NOW, F.NOW, F.NOW + 9999))
        with self.assertRaisesRegex(ValueError, 'expired prerequisite evidence'):
            self.run_readback(clock=lambda: next(values))

    def test_close_failure_does_not_skip_remaining_closes(self):
        calls = []
        class Broken:
            def close(self, fd):
                calls.append(fd)
                if fd == 2:
                    raise OSError('unknown close')
            def require_released(self):
                raise ValueError('ledger retains unknown')
        with self.assertRaisesRegex(OSError, 'unknown close'):
            R.close_all(Broken(), [1, 2, 3])
        self.assertEqual(calls, [3, 2, 1])


if __name__ == '__main__':
    unittest.main()
