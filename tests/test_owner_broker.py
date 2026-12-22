"""First-use placement with real descriptor guards and simulated build mount observations."""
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


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B, D, P, V, L = map(load, ('owner_broker', 'owner_data', 'owner_projection', 'owner_vault', 'runtime_layout'))
ENGINE = SimpleNamespace(encode=lambda x: (json.dumps(x, sort_keys=True, separators=(',', ':')) + '\n').encode())
ACL = b'user default reset off\n'


def proposal(profile, issued=1, boot='b'*64):
    return dict(schemaVersion=1, action='prepare-broker', scope='OWNER_BROKER_PREPARATION',
                monitoringProfile=profile, layout=B.inventory(L), startsServices=False, deletesData=False,
                issuedAt=issued, bootSha256=boot, releaseSha256='a'*64)


class Policy(unittest.TestCase):
    def test_inventory_matches_the_existing_layout(self):
        layout = B.inventory(L)
        self.assertEqual(len(L.BROKER_DIRECTORIES), 28)
        for name in L.BROKER_DIRECTORIES:
            self.assertEqual(layout.pop('runtime/' + name), dict(uid=10001, gid=10001, mode='0700'))
        for name in ('runtime/storage', 'config/runtime-layout'):
            self.assertEqual(layout.pop(name), dict(uid=0, gid=0, mode='0700'))
        for name in ('intent.json', 'layout.json', 'confirmed.json'):
            self.assertEqual(layout.pop('config/runtime-layout/' + name), dict(uid=0, gid=0, mode='0600'))
        self.assertFalse(layout)
        for value in ('storage', 'builds', '../other', 'config/name'):
            with self.assertRaises(ValueError):
                B.inventory(SimpleNamespace(BROKER_DIRECTORIES=L.BROKER_DIRECTORIES + (value,)))

    def test_wrong_approval_never_reaches_storage(self):
        plan = proposal('core')
        bad = dict(plan['layout'])
        bad['runtime/storage'] = dict(uid=False, gid=0, mode='0700')
        vault = Mock()
        for changes in (dict(action='prepare-data'), dict(scope='OWNER_DATA_PREPARATION'),
                        dict(monitoringProfile='full'), dict(layout=bad), dict(layout={}),
                        dict(issuedAt=True), dict(bootSha256='x'), dict(startsServices=1), dict(deletesData=0)):
            with self.assertRaises(ValueError):
                B.stage(None, vault, P, L, 'core', ENGINE.encode(dict(plan, **changes)), Mock())
        with self.assertRaises(ValueError):
            B.stage(None, vault, P, L, 'core', ENGINE.encode(plan) + b' ', Mock())
        vault._directory.assert_not_called()

    def test_empty_directory_scan_never_enumerates_payloads(self):
        def unexpected():
            yield SimpleNamespace(name='first')
            self.fail('unexpected continued enumeration')
        with patch.object(os, 'scandir') as scan:
            scan.return_value.__enter__.return_value = unexpected()
            with self.assertRaises(ValueError):
                B._names(None, ())


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
class Storage(unittest.TestCase):
    def setUp(self):
        original = os.fstatvfs
        self.blocks = B.LIMIT // 4096
        self.build_info = None

        def space(fd):
            if self.build_info and os.path.samestat(self.build_info, os.fstat(fd)):
                return SimpleNamespace(f_blocks=self.blocks, f_frsize=4096)
            return original(fd)

        self.enterContext(patch.object(os, 'fstatvfs', side_effect=space))

    def mount(self, fd):
        if self.build_info and os.path.samestat(self.build_info, os.fstat(fd)):
            return b'fixture-builds'
        return V._mount(fd)

    def workspace(self):
        self.builds.mkdir(mode=0o700)
        os.chown(self.builds, 10001, 10001)
        self.build_info = self.builds.lstat()

    def fixture(self, profile='core'):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run'))))
        self.path = self.root / V.FILENAME
        self.path.write_bytes(b'protected-fixture')
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir(mode=0o755)
        self.runtime.chmod(0o755)
        self.builds = self.runtime / 'builds'
        self.workspace()
        self.profile = profile
        self.approved = ENGINE.encode(proposal(profile))
        self.guard = Mock()
        self.vault = SimpleNamespace(_directory=V._directory, _current=V._current, _mount=self.mount)
        self.directories = {**dict.fromkeys(P.ROOTS, 0), 'config/redis':999}
        self.files = {'config/redis/users.acl': (ACL, 999, 0o600)}
        inputs = dict(scope='OWNER_STAGE_INPUTS', action='stage-inputs', monitoringProfile=profile)
        P.stage(self.path, V, self.directories, self.files, ENGINE.encode(inputs), Mock())
        data = dict(scope='OWNER_DATA_PREPARATION', action='prepare-data', monitoringProfile=profile,
                    startsServices=False, deletesData=False, issuedAt=1, bootSha256='b'*64, layout=D.inventory(profile))
        D.stage(self.path, V, P, profile, ACL, ENGINE.encode(data), Mock())
        self.data = data

        def proof(path):
            return L.builds_proof(path, command=lambda args:
                f'{path} tmpfs rw,nosuid,nodev,uid=10001,gid=10001,mode=700 2147483648')
        self.layout = SimpleNamespace(BROKER_DIRECTORIES=L.BROKER_DIRECTORIES,
            validate_build_mount=L.validate_build_mount, builds_proof=proof,
            prepare=Mock(side_effect=lambda root: L.prepare(root, build_mount=proof)),
            verify=Mock(side_effect=lambda root: L.verify(root, build_mount=proof)))

    def stage(self):
        return B.stage(self.path, self.vault, P, self.layout, self.profile, self.approved, self.guard)

    def verify(self):
        return B.verify(self.path, self.vault, P, ENGINE, self.layout, self.profile,
                        lambda issued, boot: proposal(self.profile, issued, boot))

    def test_both_profiles_protected_record_readback_and_no_replay(self):
        for profile in ('core', 'full'):
            self.fixture(profile)
            self.assertFalse(B.presence(self.root))
            files = self.stage()
            self.assertTrue(B.presence(self.root))
            self.assertEqual([x.args for x in self.guard.call_args_list], [({},), (files,)])
            for name, row in B.inventory(L).items():
                info = (self.root/name).lstat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)),
                                 (row['uid'], row['gid'], int(row['mode'], 8)))
            self.assertEqual(files, {B.BASE+'/'+name: ((self.root/B.BASE/name).read_bytes(), 0, 0o600)
                                     for name in B.RECORDS})
            with V._directory(self.path) as (_, fd):
                P._tree(fd, {**self.directories, B.BASE:0}, {**self.files, **files}, V._mount)
            D.verify(self.path, V, P, ENGINE, profile, ACL, lambda issued, boot: self.data)
            before = {p:p.stat().st_ctime_ns for p in self.root.rglob('*')}
            self.assertEqual(self.verify(), files)
            self.assertEqual(self.verify(), files)
            with self.assertRaises(ValueError):
                self.stage()
            self.layout.prepare.assert_called_once_with(self.root)
            self.assertEqual(before, {p:p.stat().st_ctime_ns for p in self.root.rglob('*')})
            for marker in (B.INTENT, B.READY):
                self.assertNotIn(ACL, (self.root/marker).read_bytes())

    def test_only_empty_initial_build_mount_on_verified_data_is_accepted(self):
        for change in ('link', 'different', 'extra', 'populated', 'short', 'same', 'data', 'partial', 'config'):
            with self.subTest(change=change):
                self.fixture()
                self.blocks = B.LIMIT // 4096
                if change == 'link':
                    self.builds.rename(self.root/'old')
                    self.builds.symlink_to(self.root/'old')
                elif change == 'different':
                    self.layout.builds_proof = lambda path: {}
                elif change == 'extra':
                    (self.runtime/'artifacts').mkdir(mode=0o700)
                elif change == 'populated':
                    (self.builds/'existing').write_bytes(b'preserve')
                elif change == 'short':
                    self.blocks -= 1
                elif change == 'same':
                    self.vault._mount = V._mount
                elif change == 'data':
                    (self.root/B.DATA).write_bytes(b'invalid')
                elif change == 'partial':
                    (self.root/B.BASE).mkdir(mode=0o700)
                else:
                    (self.root/'config').rename(self.root/'old')
                    (self.root/'config').symlink_to(self.root/'old')
                if change in ('link', 'extra', 'partial', 'config'):
                    with self.assertRaises(ValueError):
                        B.presence(self.root)
                with self.assertRaises((ValueError, OSError)):
                    self.stage()
                self.layout.prepare.assert_not_called()
                self.assertFalse((self.root/B.INTENT).exists())

    def test_receipt_alone_or_replaced_layout_cannot_justify_presence(self):
        self.fixture()
        (self.root/B.READY).write_bytes(P._completion(b'not-approved'))
        (self.root/B.READY).chmod(0o600)
        with self.assertRaises(ValueError):
            B.presence(self.root)
        self.fixture()
        self.stage()
        (self.root/B.BASE).rename(self.root/'other')
        (self.root/B.BASE).symlink_to(self.root/'other')
        with self.assertRaises(ValueError):
            B.presence(self.root)
        with self.assertRaises(ValueError):
            self.verify()

    def test_interruptions_and_expired_approval_never_authorize_adoption(self):
        for point in ('first', 'during', 'last', 'changed'):
            with self.subTest(point=point):
                self.fixture()
                if point == 'during':
                    self.layout.prepare.side_effect = ValueError()
                elif point == 'changed':
                    self.guard.side_effect = lambda records: (self.runtime/'storage/other').touch() if records else None
                else:
                    self.guard.side_effect = [ValueError()] if point == 'first' else [None, ValueError()]
                with self.assertRaises(ValueError):
                    self.stage()
                self.assertEqual((self.root/B.INTENT).is_file(), point != 'first')
                self.assertFalse((self.root/B.READY).exists())
                if point != 'first':
                    with self.assertRaises(ValueError):
                        B.presence(self.root)
                    with self.assertRaises(ValueError):
                        self.stage()

    def test_nonempty_or_replaced_directories_and_changed_records_are_refused(self):
        for change in ('storage', 'builds', 'broker', 'mode', 'linked', 'data', 'bytes', 'approval', 'extra', 'receipt'):
            with self.subTest(change=change):
                self.fixture()
                self.stage()
                record = self.root/B.BASE/'confirmed.json'
                if change in ('storage', 'builds', 'broker'):
                    (self.runtime/('artifacts' if change=='broker' else change)/'keep').touch()
                elif change == 'mode':
                    record.chmod(0o400)
                elif change == 'linked':
                    os.link(record, self.root/'alias')
                elif change == 'data':
                    (self.root/B.DATA).write_bytes(P._completion(b'other'))
                elif change == 'bytes':
                    record.write_bytes(record.read_bytes()+b' ')
                elif change == 'approval':
                    (self.root/B.INTENT).write_bytes(ENGINE.encode(dict(proposal('core'), releaseSha256='1'*64)))
                elif change == 'extra':
                    (self.root/B.BASE/'extra').touch()
                else:
                    (self.root/B.READY).write_bytes(P._completion(self.approved))
                with self.assertRaises((ValueError, OSError)):
                    self.verify()
                with self.assertRaises((ValueError, OSError)):
                    self.stage()
                self.layout.prepare.assert_called_once()

    def test_build_mount_identity_can_change_only_between_checks(self):
        self.fixture()
        files = self.stage()
        self.builds.rename(self.root/'old-build')
        self.workspace()
        self.assertEqual(self.verify(), files)
        (self.runtime/'artifacts').rename(self.root/'old-dir')
        (self.runtime/'artifacts').mkdir(mode=0o700)
        os.chown(self.runtime/'artifacts', 10001, 10001)
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
