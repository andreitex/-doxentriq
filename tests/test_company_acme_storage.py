"""Pure loop/mount readback boundaries; no filesystem creation or native tools."""
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('acme_storage',ROOT/'deploy/installer/company_acme_storage.py');S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)


def loop(**kw):
    row=dict(device=10,inode=20,rdevice=0,offset=0,size=S.SIZE,number=7,encryption=0,keysize=0,flags=0);row.update(kw)
    return struct.pack('=QQQQQIIII',*row.values())+bytes(176)


class Storage(unittest.TestCase):
    def test_exact_loop_file_identity_and_finite_capacity(self):
        self.assertEqual(S.loop_status(loop(),(10,20),7),dict(device=10,inode=20,bytes=S.SIZE,loop=7))
    def test_wrong_backing_offset_capacity_flags_or_device_refused(self):
        for kw in(dict(inode=21),dict(device=11),dict(offset=4096),dict(size=0),dict(size=S.SIZE*2),dict(number=8),dict(flags=1),dict(encryption=1)):
            with self.assertRaises(ValueError):S.loop_status(loop(**kw),(10,20),7)
    def test_truncated_loop_receipt_refused(self):
        with self.assertRaises(ValueError):S.loop_status(loop()[:-1],(10,20),7)
    def mount(self,raw):
        with mock.patch.object(S.os,'major',lambda _:7,create=True),mock.patch.object(S.os,'minor',lambda _:7,create=True):
            return S.mount_record(raw,'/srv/data/acme/op/mount','/dev/loop7',123)
    def test_exact_daemon_visible_mount_requires_full_flags(self):
        raw=b'90 1 7:7 / /srv/data/acme/op/mount rw,nosuid,nodev,noexec - xfs /dev/loop7 rw,attr2,inode64\n'
        self.assertEqual(self.mount(raw)['mountId'],90)
        for bad in(raw.replace(b',noexec',b''),raw.replace(b'/dev/loop7',b'/dev/loop8'),raw.replace(b'7:7',b'7:8'),raw.replace(b' - xfs ',b' - tmpfs '),raw+raw):
            with self.assertRaises(ValueError):self.mount(bad)
    def test_ancestor_mount_is_not_proof_of_selected_mountpoint(self):
        with self.assertRaises(ValueError):self.mount(b'90 1 7:7 / /srv/data rw,nosuid,nodev,noexec - xfs /dev/loop7 rw\n')
    def test_state_paths_refuse_escape_and_absolute_names(self):
        for name in('/etc/key','../key','accounts/../../key','accounts//key','accounts/./key','accounts/secret\\key'):
            with self.assertRaises(ValueError):S.relative(name)
        self.assertEqual(S.relative('accounts/server/account.key'),['accounts','server','account.key'])


if __name__=='__main__':unittest.main(verbosity=2)
