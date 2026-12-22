"""Use only synthetic values under a private test root. No services or network."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


def load(name):
    script = Path(__file__).resolve().parents[1] / 'scripts' / (name+'.py')
    spec = importlib.util.spec_from_file_location(name, script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


P, V = load('owner_projection'), load('owner_vault')
DIRS = dict.fromkeys(('secrets', 'tls', 'config', 'public-tls'), 0)
DIRS['secrets/platform'] = 10001
CATALOG = 'config/filesystem-sources.json'
EMPTY = b'{"schemaVersion":1,"sources":[]}\n'
FILES = {'secrets/platform/key': (b'private-fixture', 10001, 0o600),
         'secrets/platform/unused': (b'', 10001, 0o600), 'tls/ca.crt': (b'fixture', 0, 0o644),
         CATALOG: (EMPTY, 0, 0o640)}


class Policy(unittest.TestCase):
    def test_inventory_exposes_only_ownership_and_mode(self):
        layout = P.inventory(DIRS, FILES)
        self.assertEqual(layout['secrets/platform/key'], dict(mode='0600', uid=10001, gid=10001))
        self.assertNotIn('private-fixture', json.dumps(layout))
        self.assertEqual(layout['secrets/platform/unused'], layout['secrets/platform/key'])

    def test_paths_and_metadata(self):
        for key in ('/secret', 'config/../outside', 'config//test', 'secrets/.hidden',
                    'config/link/key', 'tls', 'secrets/name\n', 'unexpected/key'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                P.inventory(DIRS, {key: (b'', 0, 0o600)})
        for value in ((b'', 1, 0o600), (b'', 0, 0o644), (b'', 0, 0o755), ('fixture', 0, 0o600)):
            with self.assertRaises(ValueError):
                P.inventory(DIRS, {'secrets/key': value})

    def test_group_read_is_exclusive_to_the_empty_root_owned_import_catalog(self):
        layout = P.inventory(DIRS, {CATALOG: (EMPTY, 0, 0o640)})
        self.assertEqual(layout[CATALOG], dict(uid=0, gid=10001, mode='0640'))
        for value in ((EMPTY, 10001, 0o640), (EMPTY, 0, 0o644), (EMPTY, 0, 0o600), (b'{}', 0, 0o640)):
            with self.assertRaises(ValueError):
                P.inventory(DIRS, {CATALOG: value})
        for path in ('secrets/owner-password', 'config/other.json', 'tls/ca.key'):
            with self.assertRaises(ValueError):
                P.inventory(DIRS, {path: (EMPTY, 0, 0o640)})


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
class Storage(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run'))))
        self.path = self.root/V.FILENAME
        self.path.write_bytes(b'unchanged')
        self.engine = Mock(encode=lambda obj: (json.dumps(obj, sort_keys=True)+'\n').encode())
        self.plan = lambda t, boot: dict(issuedAt=t, bootSha256=boot, files=P.inventory(DIRS, FILES))
        self.raw = self.engine.encode(self.plan(1, 'a'*64))
        self.secret = self.root/'secrets/platform/key'
        self.guard = Mock()

    def stage(self):
        P.stage(self.path, V, DIRS, FILES, self.raw, self.guard)

    def verify(self):
        P.verify(self.path, V, self.engine, DIRS, FILES, self.plan)

    def test_exact_readback_and_write_once(self):
        self.assertFalse(P.presence(self.root))
        self.stage()
        self.assertTrue(P.presence(self.root))
        self.assertEqual(self.guard.call_count, 2)
        before = {p: p.stat().st_ctime_ns for p in self.root.rglob('*')}
        self.verify()
        self.verify()
        self.assertEqual(self.secret.read_bytes(), b'private-fixture')
        self.assertEqual(self.secret.stat().st_uid, 10001)
        self.assertEqual(stat.S_IMODE(self.secret.stat().st_mode), 0o600)
        self.assertEqual(self.path.read_bytes(), b'unchanged')
        self.assertNotIn(b'private-fixture', (self.root/P.INTENT).read_bytes())
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(before, {p: p.stat().st_ctime_ns for p in self.root.rglob('*')})

    def test_expired_review_and_interrupted_completion(self):
        self.guard.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse(P.presence(self.root))
        self.guard.side_effect = [None, ValueError()]
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.root/P.READY).exists())
        self.assertTrue((self.root/P.INTENT).is_file())
        with self.assertRaises(ValueError):
            P.presence(self.root)
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual(self.secret.read_bytes(), b'private-fixture')

    def test_broker_catalog_group_verified_on_disk(self):
        self.stage()
        self.verify()
        path = self.root/CATALOG
        info = path.stat()
        self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 10001, 0o640))
        os.chown(path, 0, 0)
        with self.assertRaises(ValueError):
            self.verify()
        self.assertEqual(path.read_bytes(), EMPTY)

    def test_capacity_checked_before_first_write(self):
        for blocks, inodes in ((0, 1000), (100000, 1)):
            with patch.object(os, 'fstatvfs', return_value=Mock(
                    f_bavail=blocks, f_favail=inodes, f_frsize=4096, f_bsize=4096)):
                with self.assertRaises(ValueError):
                    self.stage()
            self.assertFalse(P.presence(self.root))

    def test_final_guard_drift_does_not_receive_a_completion_record(self):
        def recheck():
            if self.secret.exists():
                self.secret.chmod(0o644)
        self.guard.side_effect = recheck
        with self.assertRaises(ValueError):
            self.stage()
        self.assertTrue((self.root/P.INTENT).is_file())
        self.assertFalse((self.root/P.READY).exists())
        self.assertEqual(self.secret.read_bytes(), b'private-fixture')

    def test_no_read_through_links_or_changed_mount(self):
        self.stage()
        with patch.object(V, '_mount', side_effect=lambda fd: os.fstat(fd).st_ino):
            with self.assertRaises(ValueError):
                self.verify()
        other = self.root/'unrelated'
        os.link(self.secret, other)
        with self.assertRaises(ValueError):
            self.verify()
        self.secret.unlink()
        self.secret.symlink_to(other)
        with self.assertRaises(ValueError):
            self.verify()
        self.assertEqual(other.read_bytes(), b'private-fixture')

    def test_existing_link_never_followed(self):
        (self.root/'config').symlink_to(self.root)
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.root/P.INTENT).exists())

    def test_drift_refused_and_preserved(self):
        self.stage()
        extra = self.root/'tls/extra'
        extra.touch()
        with self.assertRaises(ValueError):
            self.verify()
        extra.unlink()
        self.secret.chmod(0o644)
        with self.assertRaises(ValueError):
            self.verify()
        self.secret.chmod(0o600)
        self.secret.write_bytes(b'altered-fixture')
        with self.assertRaises(ValueError):
            self.verify()
        self.assertEqual(self.secret.read_bytes(), b'altered-fixture')

    def test_forged_receipt_does_not_replace_the_binding(self):
        self.stage()
        raw = self.engine.encode(dict(self.plan(1, 'a'*64), other=True))
        (self.root/P.INTENT).write_bytes(raw)
        (self.root/P.READY).write_bytes(P._completion(raw))
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
