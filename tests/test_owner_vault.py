"""Synthetic ciphertext only. Never invoke systemd-creds or generate a host key."""
import base64
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/owner_vault.py'
SPEC = importlib.util.spec_from_file_location('owner_vault_test', SCRIPT)
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)
NAME = 'doxentriq-' + 'a'*64
PLAIN = b'fixture-contents\n\x00'
HOST = bytes.fromhex('5a1c6a86df9d4096b1d5a65e0862f19a')


def envelope(prefix=HOST):
    raw = base64.b64encode(prefix + bytes(range(150)))
    return raw[:79] + b'\n' + raw[79:] + b'\n'


def result(output, code=0):
    return subprocess.CompletedProcess([], code, stdout=output)


class Isolated(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected process')))
        self.run = self.enterContext(patch.object(subprocess, 'run', side_effect=AssertionError('unexpected call')))


class Transport(Isolated):
    def test_roundtrip_with_exact_pipes_name_and_clean_environment(self):
        self.run.side_effect = [result(envelope()), result(PLAIN)]
        with patch.dict(os.environ, {'SYSTEMD_CREDENTIAL_VALIDATE_NAME': '0', 'LD_PRELOAD': 'invalid'}):
            self.assertEqual(V.seal(NAME, PLAIN), envelope())
        self.assertEqual(self.run.call_count, 2)
        for entry, action, option, data in zip(self.run.call_args_list, ('encrypt','decrypt'),
                                               ('--with-key=host','--newline=no'), (PLAIN, envelope()), strict=True):
            self.assertEqual(entry.args, (['/usr/bin/systemd-creds', action, option, '--name='+NAME, '-', '-'],))
            self.assertEqual(entry.kwargs, dict(input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                               cwd='/', timeout=30, close_fds=True, check=False,
                                               env={'HOME':'/', 'LC_ALL':'C', 'PATH':'/usr/bin:/bin',
                                                    'SYSTEMD_CREDENTIAL_VALIDATE_NAME':'1'}))

    def test_input_and_name_bounds_before_process(self):
        for name in (NAME.upper(), NAME[:-1], NAME+'\n', '--help', NAME+'/x', 1):
            with self.assertRaises(ValueError): V.seal(name, PLAIN)
            with self.assertRaises(ValueError): V.unseal(name, envelope())
        for data in (b'', 'text', bytearray(PLAIN), b'x'*(V.PLAIN_LIMIT+1)):
            with self.assertRaises(ValueError): V.seal(NAME, data)
        self.run.assert_not_called()

    def test_foreign_null_key_and_malformed_formats_rejected_before_decrypt_or_write(self):
        for data in (b'', PLAIN, b'x'*(V.SEALED_LIMIT+1), envelope(b'?'*16),
                     envelope(bytes.fromhex('058469daf6f54324800549da0f8ea2fb')),
                     base64.b64encode(HOST), envelope()+b'!', envelope()+b'\x00'):
            with self.assertRaises(ValueError): V.unseal(NAME, data)
            with self.assertRaises(ValueError): V.publish(None, data)
        self.run.assert_not_called()

    def test_fail_closed_on_unverified_encryption_or_wrong_plaintext(self):
        for outcome in ([result(PLAIN)], [result(envelope()), result(b'other')],
                        [result(envelope()), result(PLAIN, 1)], [result(envelope(), 1)]):
            self.run.side_effect = outcome
            with self.assertRaises(ValueError): V.seal(NAME, PLAIN)
        for raw in (b'', b'x'*(V.PLAIN_LIMIT+1)):
            self.run.side_effect = [result(raw)]
            with self.assertRaises(ValueError): V.unseal(NAME, envelope())

    def test_diagnostics_and_partial_output_are_not_propagated(self):
        for error in (subprocess.TimeoutExpired(['test'], 1, output=PLAIN),
                      subprocess.CalledProcessError(1, ['test'], stderr=PLAIN), OSError(PLAIN)):
            self.run.side_effect = error
            with self.assertRaises(ValueError) as caught: V.unseal(NAME, envelope())
            self.assertIsNone(caught.exception.__context__)
            self.assertNotIn('fixture-contents', str(caught.exception))


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux root fixture required')
class Publication(Isolated):
    def setUp(self):
        super().setUp()
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT','/run'), prefix='vault-')))
        self.data = self.root / 'data'
        self.data.mkdir(mode=0o700)
        self.path = self.data / 'owner-configuration.cred'

    def test_exact_identity_and_no_overwrite(self):
        V.publish(self.path, envelope())
        self.assertEqual(V.read(self.path), envelope())
        info = self.path.lstat()
        self.assertEqual((info.st_uid, info.st_gid, info.st_nlink, stat.S_IMODE(info.st_mode)), (0,0,1,0o600))
        with self.assertRaises(FileExistsError): V.publish(self.path, envelope())
        self.assertEqual(info.st_ino, self.path.lstat().st_ino)
        self.assertEqual(list(self.data.iterdir()), [self.path])
        self.assertEqual(V.read(self.path), envelope())

    def test_invalid_parent_links_and_filename(self):
        alias = self.root / 'alias'
        alias.symlink_to(self.data)
        for path in (alias/self.path.name, self.data/'other', Path(self.path.name),
                     self.data/'..'/'data'/self.path.name):
            with self.assertRaises((ValueError,OSError)): V.publish(path, envelope())
        for directory in (self.root,self.data):
            directory.chmod(0o777)
            with self.assertRaises(ValueError): V.publish(self.path,envelope())
            directory.chmod(0o700)
        self.assertEqual(list(self.data.iterdir()), [])

    def test_read_refuses_corruption_permissions_links_and_special_files(self):
        secret = self.root / 'other'
        secret.write_bytes(envelope())
        secret.chmod(0o600)
        self.path.symlink_to(secret)
        with self.assertRaises(ValueError): V.read(self.path)
        with self.assertRaises(FileExistsError): V.publish(self.path,envelope())
        self.path.unlink()
        self.path.hardlink_to(secret)
        with self.assertRaises(ValueError): V.read(self.path)
        self.path.unlink()
        os.mkfifo(self.path,0o600)
        with self.assertRaises(ValueError): V.read(self.path)
        self.path.unlink()
        self.assertEqual(secret.read_bytes(), envelope())
        self.path.write_bytes(PLAIN)
        self.path.chmod(0o600)
        with self.assertRaises(ValueError): V.read(self.path)
        self.path.write_bytes(envelope())
        self.path.chmod(0o640)
        with self.assertRaises(ValueError): V.read(self.path)
        self.path.chmod(0o600)
        os.chown(self.path, 65534, 65534)
        with self.assertRaises(ValueError): V.read(self.path)

    def test_partial_failures_and_publish_race(self):
        with patch.object(V.os, 'fsync', side_effect=OSError('before link')):
            with self.assertRaises(OSError): V.publish(self.path, envelope())
        self.assertEqual(list(self.data.iterdir()), [])
        link = os.link
        def race(*args, **kwargs):
            self.path.write_bytes(b'concurrent')
            return link(*args, **kwargs)
        with patch.object(V.os, 'link', side_effect=race):
            with self.assertRaises(FileExistsError): V.publish(self.path, envelope())
        self.assertEqual(self.path.read_bytes(), b'concurrent')
        self.assertEqual(list(self.data.iterdir()), [self.path])

    def test_postcommit_failure_retains_complete_ciphertext(self):
        with patch.object(V.os,'fsync',side_effect=[None, OSError('directory')]):
            with self.assertRaises(OSError): V.publish(self.path, envelope())
        self.assertEqual(V.read(self.path), envelope())

    def test_same_device_submount_and_parent_replacement_rejected(self):
        with patch.object(V,'_mount',side_effect=[b'1',b'2']):
            with self.assertRaises(ValueError): V.publish(self.path, envelope())
        self.assertEqual(list(self.data.iterdir()), [])
        check = V._current
        def swap(parent, fd):
            parent.rename(self.root/'before')
            parent.mkdir(mode=0o700)
            check(parent, fd)
        with patch.object(V,'_current',side_effect=swap):
            with self.assertRaises(ValueError): V.publish(self.path, envelope())
        self.assertEqual(list(self.data.iterdir()), [])
        self.assertEqual(list((self.root/'before').iterdir()), [])


if __name__ == '__main__':
    unittest.main()
