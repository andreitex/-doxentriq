#!/usr/bin/env python3
"""Exercise recovery staging with an in-process GPG stand-in and real tar files."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import maintenance
import recovery_chain


@unittest.skipUnless(sys.platform == 'linux', 'Checks Linux anonymous file descriptors')
class RecoveryArchive(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.host = maintenance.Maintenance.__new__(maintenance.Maintenance)
        self.host.data = root
        (root/'secrets').mkdir()
        (root/'secrets/backup-key').write_bytes(b'fixture')
        self.archive = root/'backup.gpg'
        self.archive.write_bytes(b'fixture')
        self.work = root/'restores'
        self.work.mkdir(mode=0o700)
        self.destination = self.work/'candidate'
        self.adjacent = self.work/'candidate.tar'
        self.uid = os.geteuid() or 999
        self.gid = os.getegid() or 999
        self.payload = self.checkpoint()

    def checkpoint(self, *, link=None, bad_hash=False):
        content = b'fixture data'
        digest = hashlib.sha256(content).hexdigest()
        self.manifest = {'files': {'mysql/table': '0'*64 if bad_hash else digest}}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w') as archive:
            for name, data in [('manifest.json', json.dumps(self.manifest).encode()), ('mysql/table', content)]:
                item = tarfile.TarInfo(name)
                item.size, item.uid, item.gid = len(data), self.uid, self.gid
                archive.addfile(item, io.BytesIO(data))
            if link:
                item = tarfile.TarInfo('alias')
                item.linkname, item.type = 'mysql/table', link
                archive.addfile(item)
        return buf.getvalue()

    def extract(self, *, fail=False, free=2**34):
        def decrypt(args, *, check, pass_fds, stdout, stderr):
            self.assertTrue(check)
            self.assertEqual(args, ['gpg', '--no-options', '--batch', '--no-symkey-cache',
                                    '--pinentry-mode', 'loopback', '--passphrase-fd', str(pass_fds[0]),
                                    '--decrypt', '--output', '-', str(self.archive)])
            self.assertEqual(stderr, subprocess.DEVNULL)
            self.assertEqual(os.read(pass_fds[0], 32), b'fixture')
            self.assertEqual(os.fstat(stdout.fileno()).st_nlink, 0)
            self.assertEqual(Path(os.readlink(f'/proc/self/fd/{stdout.fileno()}')).parent, self.work)
            os.write(stdout.fileno(), self.payload)
            if fail:
                raise subprocess.CalledProcessError(2, args)

        with patch.object(subprocess, 'run', side_effect=decrypt) as child, \
                patch.object(maintenance.shutil, 'disk_usage', return_value=SimpleNamespace(free=free)):
            try:
                return self.host.extract_recovery_archive(self.archive, self.destination)
            finally:
                child.assert_called_once()
                self.assertTrue(child.call_args.kwargs['stdout'].closed)

    def test_decrypt_failure_after_complete_output_never_parses_or_leaves_plaintext(self):
        with patch.object(tarfile, 'open', side_effect=AssertionError('premature parse')):
            with self.assertRaises(subprocess.CalledProcessError):
                self.extract(fail=True)
        self.assertEqual(list(self.work.rglob('*')), [self.destination])

    def test_valid_checkpoint_preserves_numeric_ownership_and_adjacent_file(self):
        self.adjacent.write_bytes(b'preserve this file')
        self.assertEqual(self.extract(), self.manifest)
        table = self.destination/'mysql/table'
        self.assertEqual(table.read_bytes(), b'fixture data')
        self.assertEqual((table.stat().st_uid, table.stat().st_gid), (self.uid, self.gid))
        self.assertEqual(self.adjacent.read_bytes(), b'preserve this file')

    def test_malformed_tar_is_closed_without_extracting(self):
        self.payload = b'invalid tar'
        with self.assertRaises(tarfile.ReadError):
            self.extract()
        self.assertEqual(list(self.work.rglob('*')), [self.destination])

    def test_links_rejected_before_extraction(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
            self.destination = self.work/('candidate-' + kind.decode())
            self.payload = self.checkpoint(link=kind)
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'unsafe'):
                self.extract()
            self.assertFalse(any(self.destination.iterdir()))

    def test_free_space_reserve_checked_before_extraction(self):
        with self.assertRaisesRegex(ValueError, 'bounded encrypted storage'):
            self.extract(free=1024**3)
        self.assertFalse(any(self.destination.iterdir()))

    def test_manifest_digest_still_enforced(self):
        self.payload = self.checkpoint(bad_hash=True)
        with self.assertRaisesRegex(ValueError, 'integrity validation failed'):
            self.extract()
        self.assertFalse(self.adjacent.exists())


@unittest.skipUnless(sys.platform == 'linux', 'Checks Linux recovery ownership and durability')
class RecoveryIncrement(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.delta, self.base = self.root/'delta', self.root/'candidate'
        self.delta.mkdir()
        self.base.mkdir()
        self.document = 'runtime/storage/app1/documents/new/blob'
        self.log = 'mysql/mysql-bin.000002'
        self.body = b'updated data'
        self.digest = hashlib.sha256(self.body).hexdigest()

    def source(self, name, uid=999, gid=999, mode=0o600):
        source = self.delta/name
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(self.body)
        if os.geteuid() == 0:
            os.chown(source, uid, gid)
        source.chmod(mode)
        return source

    def copy(self, name, digest=None):
        recovery_chain.copy_recovery_file(self.base, self.delta, name, digest or self.digest)

    def test_new_document_tree_scopes_ownership_and_preserves_safe_permissions(self):
        source = self.source(self.document, 10001, 10002, 0o6755)
        files = {self.document: self.digest}
        recovery_chain.apply_document_increment(self.base, self.delta, dict(
            deletedDocuments=[], files=files, documents=files))
        target = self.base/self.document
        self.assertEqual(target.read_bytes(), self.body)
        for item, mode in [(target, 0o640), (target.parent, 0o700), (target.parents[1], 0o700)]:
            info = item.stat()
            self.assertEqual((info.st_uid, info.st_gid), (source.stat().st_uid, source.stat().st_gid))
            self.assertEqual(info.st_mode & 0o7777, mode)
        for item, mode in [(target.parents[2], 0o755), (target.parents[3], 0o700)]:
            self.assertEqual((item.stat().st_uid, item.stat().st_mode & 0o777), (os.geteuid(), mode))

    def test_replace_existing_keyring_quota_and_document_without_reusing_old_metadata(self):
        for name, owner in [('mysql-keyring/keyring', 999), ('quota/projects.json', 0), (self.document, 10001)]:
            source = self.source(name, owner, owner, 0o640)
            target = self.base/name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b'old')
            old_inode = target.stat().st_ino
            with self.subTest(name=name):
                self.copy(name)
                self.assertNotEqual(target.stat().st_ino, old_inode)
                self.assertEqual(target.read_bytes(), self.body)
                self.assertEqual(target.stat().st_uid, source.stat().st_uid)
                self.assertEqual(target.stat().st_gid, source.stat().st_gid)
                self.assertEqual(target.stat().st_mode & 0o7777, 0o640)

    def test_binlog_exclusive_even_if_destination_appears_while_copying(self):
        source = self.source(self.log)
        (self.base/'mysql').mkdir()
        target = self.base/self.log
        link = os.link

        def late_arrival(*args, **kwargs):
            target.write_bytes(b'competing log')
            return link(*args, **kwargs)

        with patch.object(os, 'link', late_arrival), self.assertRaises(FileExistsError):
            self.copy(self.log)
        self.assertEqual(target.read_bytes(), b'competing log')
        target.unlink()
        self.copy(self.log)
        self.assertEqual(target.stat().st_uid, source.stat().st_uid)
        self.assertEqual(target.stat().st_mode & 0o7777, 0o600)
        with self.assertRaisesRegex(ValueError, 'overwrite'):
            self.copy(self.log)
        self.assertEqual(list(target.parent.iterdir()), [target])

    def test_bad_digest_or_fsync_failure_keeps_original_and_cleans_stage(self):
        name = 'mysql-keyring/keyring'
        self.source(name)
        target = self.base/name
        target.parent.mkdir()
        target.write_bytes(b'original')
        with self.assertRaisesRegex(ValueError, 'digest'):
            self.copy(name, '0'*64)
        with patch.object(os, 'fsync', side_effect=OSError('flush failed')), self.assertRaises(OSError):
            self.copy(name)
        self.assertEqual(target.read_bytes(), b'original')
        self.assertEqual(list(target.parent.iterdir()), [target])

    def test_links_on_either_side_and_unauthorized_paths_refused(self):
        external = self.root/'production'
        external.write_bytes(b'preserved')
        source = self.source(self.document)
        target = self.base/self.document
        target.parent.mkdir(parents=True)
        for path in (target, source):
            path.unlink(missing_ok=True)
            for link in (os.link, os.symlink):
                link(external, path)
                with self.subTest(path=path, link=link), self.assertRaises(ValueError):
                    self.copy(self.document)
                path.unlink()
            path.parent.rmdir()
            path.parent.symlink_to(self.root, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'directory'):
                self.copy(self.document)
            path.parent.unlink()
            path.parent.mkdir()
        self.assertEqual(external.read_bytes(), b'preserved')
        self.assertFalse((self.root/'blob').exists())
        for name in ('mysql/mysql-bin.index', 'mysql/../production', 'config/settings',
                     'runtime/storage/app1/file', 'quota/other'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.copy(name)
        with self.assertRaises(ValueError):
            recovery_chain.apply_document_increment(self.base, self.delta, dict(
                deletedDocuments=['mysql-keyring/keyring'], files={}, documents={}))


if __name__ == '__main__':
    unittest.main()
