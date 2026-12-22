"""Owned file-copy/export fixtures only; no loop, mount, XFS or daemon effects."""
import importlib.util
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('acme_storage_native',ROOT/'deploy/installer/company_acme_storage.py');S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)

@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'protected Linux root fixture required')
class Copies(unittest.TestCase):
    def setUp(self):
        base=Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT']);assert base.is_absolute()and base.resolve()==base
        for path in(base,*base.parents):
            value=path.lstat();assert stat.S_ISDIR(value.st_mode)and value.st_uid==value.st_gid==0 and not value.st_mode&0o022
        self.temp=tempfile.TemporaryDirectory(prefix='acme-owned-copy-',dir=base);self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name);(root/'acme').mkdir(mode=0o700)
        self.w=S.Workspace(str(root),'a'*32,native=None,authority=lambda:None,record=lambda *a:None)
        path=Path(self.w.path);path.mkdir(mode=0o700)
        self.w.directory=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        self.w.dirid=S.ident(os.fstat(self.w.directory));self.addCleanup(self.w.release)
    def test_exact_input_copy_is_private_readonly_and_held(self):
        self.w.install_inputs({'dns.env':b'fixture-secret\n','gcloud.json':b'{"fixture":true}'},selinux=False)
        path=Path(self.w.path)/'inputs/dns.env';s=path.lstat()
        self.assertEqual((s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)),(10001,10001,0o400))
        self.assertEqual(path.read_bytes(),b'fixture-secret\n');self.w.check()
        path.write_bytes(b'changed source')
        with self.assertRaises(ValueError):self.w.check()
    def test_exported_state_uses_root_owned_readonly_files_and_exact_hashes(self):
        files={'accounts/fixed/account.key':b'account key','certificates/admin.example.com.crt':b'certificate'}
        self.w.exported={name:dict(bytes=len(raw),sha256=S.sha(raw))for name,raw in files.items()}
        observed=self.w.export_state(files);self.assertEqual(observed,self.w.exported)
        for name,raw in files.items():
            path=Path(self.w.path)/'export'/name;s=path.lstat()
            self.assertEqual((s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode)),(0,0,0o400));self.assertEqual(path.read_bytes(),raw)
        self.w.check()
    def test_existing_input_child_is_never_adopted(self):
        (Path(self.w.path)/'inputs').mkdir(mode=0o700);self.w._refresh()
        with self.assertRaises(FileExistsError):self.w.install_inputs({'dns.env':b'fixture'},selinux=False)
        self.assertFalse(self.w.inputs_ready)
    def test_export_requires_exact_captured_content(self):
        self.w.exported={'certificates/leaf.crt':dict(bytes=3,sha256=S.sha(b'one'))}
        with self.assertRaises(ValueError):self.w.export_state({'certificates/leaf.crt':b'two'})
        self.assertFalse((Path(self.w.path)/'export').exists())

if __name__=='__main__':unittest.main(verbosity=2)
