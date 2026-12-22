"""Real nofollow descriptors/socket identities in an isolated Linux fixture.

No Docker, package manager, host service, host socket, mount or network call.
Only the two fixed module-level host locations are redirected into the fixture.
"""
from contextlib import contextmanager
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name):
    spec=importlib.util.spec_from_file_location('public_native_'+name,ROOT/'deploy/installer'/(name+'.py'))
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
IO=load('company_infrastructure_io');P=load('company_infrastructure_policy');U=load('company_public_policy')
N=load('company_public_io');PublicIO=N.public_io(IO,P,U)


def snapshot(path):
    rows={}
    # This fixture has no pre-existing business data; production reads no
    # children of the already-running private services' mutable roots.
    for selected in [path,path/'config',path/'config/control',path/'platform']:
        info=selected.lstat();directory=stat.S_ISDIR(info.st_mode)
        attrs={k:hashlib.sha256(os.getxattr(selected,k)).hexdigest()for k in os.listxattr(selected)}
        name=''if selected==path else selected.relative_to(path).as_posix()
        rows[name]=dict(identity=list(IO.identity(info)),directory=directory,
            sha256=None if directory else hashlib.sha256(selected.read_bytes()).hexdigest(),
            children=sorted(os.listdir(selected))if directory else None,xattrs=attrs)
    return {'after':rows}


@contextmanager
def fixture():
    supplied=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT')
    if supplied:
        base=Path(supplied);assert base.is_absolute()and base.resolve()==base
        for path in(base,*base.parents):
            s=path.lstat();assert stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and not s.st_mode&0o022
    else:base=Path('/root')
    with tempfile.TemporaryDirectory(prefix='public-inputs-',dir=base)as name:
        top=Path(name);data=top/'data';data.mkdir(mode=0o700)
        for relative in('config','platform','runtime','runtime/artifacts','runtime/storage','runtime/builds','security-cache'):
            (data/relative).mkdir(mode=0o700)
        os.chown(data/'runtime/builds',10001,10001)
        (data/'config/control').write_bytes(b'protected rendered input\n');os.chmod(data/'config/control',0o400)
        (data/'runtime/storage/control').write_bytes(b'original initialized control\n');os.chmod(data/'runtime/storage/control',0o400)
        run=top/'run';run.mkdir(mode=0o750);os.chmod(run,0o750);os.chown(run,0,10001)
        alias=top/'run-alias';alias.symlink_to('/run')
        server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);server.bind(str(run/'quota.sock'))
        os.chmod(run/'quota.sock',0o660);os.chown(run/'quota.sock',0,10001)
        effects=top/'effects';effects.mkdir(mode=0o700)
        @contextmanager
        def records():
            fd=os.open(effects,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            try:yield fd,lambda:None
            finally:os.close(fd)
        baseline=snapshot(data);checks=[]
        with patch.object(N,'RUN_DIRECTORY',str(run)),patch.object(N,'RUN_ALIAS',str(alias)):
            row=SimpleNamespace(data=data,run=run,effects=effects,baseline=baseline,records=records,server=server,checks=checks)
            row.open=lambda **kw:PublicIO(str(data),baseline,{'fixture':'not company authority'},
                check_authority=lambda:checks.append(1),record_directory=records,**kw)
            try:yield row
            finally:server.close()


@unittest.skipUnless(os.name=='posix'and hasattr(os,'geteuid')and os.geteuid()==0,'Linux root descriptor fixture required')
class HeldInputs(unittest.TestCase):
    def test_external_xattr_failure_closes_newly_opened_descriptor(self):
        with fixture()as f:
            before=set(os.listdir('/proc/self/fd'));original=os.listxattr
            def failing(path,*args,**kwargs):
                if path==str(f.run):raise OSError('synthetic xattr read failure')
                return original(path,*args,**kwargs)
            with patch.object(N.os,'listxattr',failing),self.assertRaises(OSError):f.open()
            self.assertEqual(set(os.listdir('/proc/self/fd')),before)
    def test_disabled_label_transition_rejects_external_selinux_drift(self):
        with fixture()as f:
            io=f.open()
            try:
                io.begin_labels(False,{'services':{n:{'volumes':[]}for n in U.SERVICES}})
                original_names=os.listxattr;original_value=os.getxattr
                def names(path,*args,**kwargs):
                    result=original_names(path,*args,**kwargs)
                    return sorted(set(result)|{'security.selinux'})if path==str(f.run)else result
                def value(path,name,*args,**kwargs):
                    if path==str(f.run)and name=='security.selinux':return b'synthetic_changed_label'
                    return original_value(path,name,*args,**kwargs)
                with patch.object(N.os,'listxattr',names),patch.object(N.os,'getxattr',value),self.assertRaises(ValueError):io.check()
            finally:io.close(check=False)
    def test_real_held_read_and_close(self):
        previous=os.umask(0o077)
        try:
            with fixture()as f:
                self.assertEqual(stat.S_IMODE(f.run.lstat().st_mode),0o750)
                io=f.open()
                try:
                    self.assertEqual(io.read('config/control'),b'protected rendered input\n')
                    self.assertIn('runtime/artifacts',io.nodes);self.assertGreater(len(f.checks),0)
                finally:io.close()
                self.assertTrue(io.closed)
        finally:os.umask(previous)
    def test_changed_immutable_render_input_refuses(self):
        with fixture()as f:
            io=f.open()
            try:
                (f.data/'config/control').write_bytes(b'changed\n')
                with self.assertRaises(ValueError):io.check()
            finally:io.close(check=False)
    def test_immutable_replacement_cannot_be_adopted(self):
        with fixture()as f:
            io=f.open()
            try:
                old=f.data/'config/control';new=f.data/'config/replacement';new.write_bytes(old.read_bytes());os.chmod(new,0o400);new.replace(old)
                with self.assertRaises(ValueError):io.read('config/control')
            finally:io.close(check=False)
    def test_runtime_symlink_refused_without_following(self):
        with fixture()as f:
            secret=f.data/'runtime/link';secret.symlink_to('/etc/shadow')
            with self.assertRaises(ValueError):f.open()
    def test_unannounced_service_write_is_not_allowed(self):
        with fixture()as f:
            io=f.open()
            try:
                (f.data/'platform/created').write_bytes(b'not started')
                with self.assertRaises(ValueError):io.check()
            finally:io.close(check=False)
    def test_start_intent_precedes_mutable_service_writes(self):
        with fixture()as f:
            io=f.open()
            try:
                plan={'services':{n:{'volumes':[]}for n in U.SERVICES}}
                io.begin_labels(False,plan);io.finish_labels({})
                io.start_intent('control','a'*64)
                event=(f.effects/'003-start-intent.json').read_bytes();self.assertIn(b'control',event)
                (f.data/'platform/created').write_bytes(b'owned service data');io.check()
                with self.assertRaises(ValueError):io.start_intent('control','a'*64)
            finally:io.close()
    def test_quota_socket_replacement_is_detected(self):
        with fixture()as f:
            io=f.open();replacement=None
            try:
                (f.run/'quota.sock').unlink();replacement=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);replacement.bind(str(f.run/'quota.sock'))
                os.chmod(f.run/'quota.sock',0o660);os.chown(f.run/'quota.sock',0,10001)
                with self.assertRaises(ValueError):io.check()
            finally:
                if replacement:replacement.close()
                io.close(check=False)
    def test_closed_snapshot_readback_preserves_exact_external_identity(self):
        with fixture()as f:
            first=f.open()
            try:
                first.begin_labels(False,{'services':{n:{'volumes':[]}for n in U.SERVICES}});first.finish_labels({})
                saved=first.sealed_inputs
            finally:first.close()
            second=f.open(observed=saved)
            try:self.assertEqual(second.external_inventory(),saved['external']);second.check()
            finally:second.close()
            saved['external'][str(f.run/'quota.sock')]['identity'][1]+=1
            with self.assertRaises(ValueError):f.open(observed=saved)


if __name__=='__main__':unittest.main(verbosity=2)
