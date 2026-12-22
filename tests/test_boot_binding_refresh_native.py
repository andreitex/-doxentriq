"""Protected fixture files and local TLS only; never use host systemd or Docker."""
from contextlib import contextmanager, ExitStack
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def complete_record(directory,operation):
    for name in('original-unit.txt','intent.json','verification.json','replacement-intent.json'):
        path=directory/name;path.write_bytes(b'protected fixture evidence\n');os.chmod(path,0o600)
    path=directory/'complete.json';path.write_bytes(R.canonical(dict(operation=operation,status='CERTIFICATE_BOOT_BINDING_REFRESH_CONFIRMED')));os.chmod(path,0o600)
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
if sys.platform=='linux':
    R=load('native_boot_refresh',ROOT/'scripts/boot_binding_refresh.py')
    T=load('native_boot_refresh_fixture',ROOT/'tests/test_company_boot_runtime.py');B=T.B


@contextmanager
def fixture():
    base=Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT']);assert base.is_absolute()and base.resolve()==base
    for path in(base,*base.parents):
        info=path.lstat();assert stat.S_ISDIR(info.st_mode)and info.st_uid==info.st_gid==0 and not info.st_mode&0o022
    with tempfile.TemporaryDirectory(prefix='certificate-refresh-',dir=base)as name:
        root=Path(name);data=root/'data';data.mkdir(mode=0o700)
        unit=root/'autosoft.service';value,_=T.fixture();value['dataDir']=str(data)
        value['installRoot']=str(data)+'/company/host-releases/install-'+'a'*32
        unit.write_bytes(B.unit(value));os.chmod(unit,0o644)
        with patch.object(R,'UNIT',str(unit)):yield root,data,unit,value


@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'protected Linux root fixture required')
class Protected(unittest.TestCase):
    def test_exact_service_owner_and_literal_no_follow_paths(self):
        with fixture()as(_,data,_,_):
            folder=data/'public-tls';folder.mkdir(mode=0o700);os.chmod(folder,0o700);os.chown(folder,10001,10001)
            path=folder/'server.crt';path.write_bytes(b'certificate');os.chmod(path,0o600);os.chown(path,10001,10001)
            reader=R.Held(data)
            try:self.assertEqual(reader.read(path,1024),b'certificate');reader.check()
            finally:reader.close()
            os.chown(path,999,999)
            reader=R.Held(data)
            try:
                with self.assertRaises(ValueError):reader.read(path,1024)
            finally:reader.close()
            path.unlink();path.symlink_to('/etc/passwd');reader=R.Held(data)
            try:
                with self.assertRaises(OSError):reader.read(path,1024)
            finally:reader.close()
    def test_boot_commands_and_refresh_cannot_overlap(self):
        import fcntl
        command = (ROOT/'scripts/autosoft.sh').read_text()
        self.assertIn('fcntl.flock(held[-1][0],fcntl.LOCK_EX|fcntl.LOCK_NB);check()', command)
        with fixture()as(root,_,_,_):
            first=os.open(root,os.O_RDONLY|os.O_DIRECTORY);second=os.open(root,os.O_RDONLY|os.O_DIRECTORY)
            try:
                fcntl.flock(first,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):fcntl.flock(second,fcntl.LOCK_SH|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):fcntl.flock(second,fcntl.LOCK_EX|fcntl.LOCK_NB)
                fcntl.flock(first,fcntl.LOCK_UN);fcntl.flock(second,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):fcntl.flock(first,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:os.close(second);os.close(first)
    def test_interrupted_unit_replace_preserves_pending_and_existing_authority(self):
        with fixture()as(root,data,unit,value):
            renewal=R.Renewal.__new__(R.Renewal);renewal.held=R.Held(data);renewal.held.read(unit,32768)
            renewal.system=renewal.held.files[str(unit)][0];renewal.locked=True;renewal.changed=False
            renewal.operation='operation-'+'b'*32;renewal.check=renewal.held.check
            new=B.unit(R.candidate(B,value,b'new certificate'))
            try:
                with patch.object(R.os,'replace',side_effect=OSError('synthetic interruption')):
                    with self.assertRaises(OSError):renewal.replace_unit(new)
                self.assertEqual(unit.read_bytes(),B.unit(value));self.assertTrue(renewal.changed)
                with self.assertRaises(ValueError):renewal.replace_unit(new)
            finally:renewal.held.close()
    def test_atomic_unit_replacement_keeps_exact_template_and_readback(self):
        with fixture()as(_,data,unit,value):
            renewal=R.Renewal.__new__(R.Renewal);renewal.held=R.Held(data);renewal.held.read(unit,32768)
            renewal.system=renewal.held.files[str(unit)][0];renewal.locked=True;renewal.changed=False
            renewal.operation='operation-'+'b'*32;renewal.check=renewal.held.check
            # replace_unit uses the fixed service basename even in a fixture.
            new=B.unit(R.candidate(B,value,b'new certificate'))
            try:renewal.replace_unit(new);renewal.held.check();self.assertEqual(unit.read_bytes(),new)
            finally:renewal.held.close()
            self.assertEqual(stat.S_IMODE(unit.stat().st_mode),0o644)
    def test_status_distinguishes_absent_pending_complete_and_malformed_without_write(self):
        with fixture()as(_,data,unit,value):
            self.assertEqual(R.status(data,value['installRoot'])['status'],'NO_REFRESH_RECORD')
            ledger=data/'company/boot-certificate-refresh';ledger.mkdir(parents=True,mode=0o700);os.chmod(ledger,0o700)
            operation='operation-'+'b'*32;folder=ledger/operation;folder.mkdir(mode=0o700)
            pending=ledger/'pending.json';pending.write_bytes(R.canonical(dict(operation=operation,oldUnitSha256=R.sha(unit.read_bytes()))));os.chmod(pending,0o600)
            before=pending.read_bytes();self.assertEqual(R.status(data,value['installRoot'])['status'],'RECONCILIATION_REQUIRED');self.assertEqual(pending.read_bytes(),before)
            pending.unlink();complete_record(folder,operation);complete=folder/'complete.json'
            self.assertEqual(R.status(data,value['installRoot'])['status'],'CONFIRMED_RECORDS')
            complete.write_bytes(b'{broken');self.assertEqual(R.status(data,value['installRoot'])['status'],'UNKNOWN')
            self.assertFalse(R.status(data,value['installRoot'])['resumeAuthorized'])
    def test_sealed_input_cannot_change_and_key_never_written_to_record(self):
        import fcntl
        fd=R.sealed(b'private fixture bytes','refresh-fixture')
        try:
            with self.assertRaises(OSError):os.pwrite(fd,b'changed',0)
            self.assertEqual(os.pread(fd,99,0),b'private fixture bytes')
            self.assertTrue(fcntl.fcntl(fd,fcntl.F_GET_SEALS)&fcntl.F_SEAL_WRITE)
        finally:os.close(fd)
    def test_status_handles_more_than_sixty_four_completed_operations(self):
        with fixture()as(_,data,_,value):
            ledger=data/'company/boot-certificate-refresh';ledger.mkdir(parents=True,mode=0o700);os.chmod(ledger,0o700)
            for number in range(80):
                name='operation-'+format(number,'032x');directory=ledger/name;directory.mkdir(mode=0o700)
                complete_record(directory,name)
            result=R.status(data,value['installRoot']);self.assertEqual(result['status'],'CONFIRMED_RECORDS');self.assertEqual(result['completedOperations'],80)
    def test_completion_cannot_override_failed_or_unknown_uncertainty_marker(self):
        with fixture()as(_,data,_,value):
            ledger=data/'company/boot-certificate-refresh';ledger.mkdir(parents=True,mode=0o700);os.chmod(ledger,0o700)
            name='operation-'+'d'*32;directory=ledger/name;directory.mkdir(mode=0o700);complete_record(directory,name)
            self.assertEqual(R.status(data,value['installRoot'])['status'],'CONFIRMED_RECORDS')
            for name in('failed.json','unknown.json'):
                marker=directory/name;marker.write_bytes(b'uncertain final fsync\n');os.chmod(marker,0o600)
                self.assertEqual(R.status(data,value['installRoot'])['status'],'UNKNOWN')
                with self.assertRaises(ValueError):B.renewal_records_clear(str(data))
                reader=R.Held(data)
                try:
                    with self.assertRaises(ValueError):R.completed_record(reader,directory,directory.name)
                finally:reader.close()
                self.assertTrue(marker.exists());marker.unlink() # Only this owned fixture is reset for the second case.
            B.renewal_records_clear(str(data))


@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'protected Linux root fixture required')
class Certificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context=fixture();cls.root,cls.data,_,cls.value=cls.context.__enter__()
        def openssl(args):
            result=subprocess.run(['/usr/bin/openssl',*args],cwd=cls.root,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            if result.returncode or len(result.stdout)+len(result.stderr)>65536:raise AssertionError('bounded fixture OpenSSL failed')
        cls.openssl=staticmethod(openssl)
        openssl(['req','-x509','-newkey','rsa:2048','-nodes','-days','3','-subj','/CN=Fixture CA','-addext','basicConstraints=critical,CA:TRUE',
            '-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout','ca.key','-out','ca.crt'])
        openssl(['req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=admin.example','-keyout','leaf.key','-out','leaf.csr'])
        for name,days,wildcard in(('valid',2,True),('short',1,True),('narrow',2,False)):
            text='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:admin.example,DNS:auth.example,DNS:apps.example'+(',DNS:*.apps.example'if wildcard else'')+'\n'
            (cls.root/(name+'.cnf')).write_text(text)
            openssl(['x509','-req','-in','leaf.csr','-CA','ca.crt','-CAkey','ca.key','-set_serial',str({'valid':11,'short':12,'narrow':13}[name]),
                '-days',str(days),'-extfile',name+'.cnf','-out',name+'.crt'])
        cls.key=(cls.root/'leaf.key').read_bytes();cls.ca=(cls.root/'ca.crt').read_bytes()
    @classmethod
    def tearDownClass(cls):cls.context.__exit__(None,None,None)
    @contextmanager
    def server(self,name,*,certificate=None,key=None):
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(str(certificate or self.root/(name+'.crt')),str(key or self.root/'leaf.key'))
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(4);listener.settimeout(.1)
        port=listener.getsockname()[1];stop=threading.Event();errors=[]
        def serve():
            deadline=time.monotonic()+15
            try:
                while not stop.is_set()and time.monotonic()<deadline:
                    try:client,_=listener.accept()
                    except socket.timeout:continue
                    with client:
                        client.settimeout(3)
                        try:
                            with context.wrap_socket(client,server_side=True):pass
                        except ssl.SSLError:pass # Expected negative client verification.
            except BaseException as e:errors.append(type(e).__name__)
        thread=threading.Thread(target=serve);thread.start()
        def connect(address,timeout):
            self.assertEqual(address,('127.0.0.1',443));return socket.create_connection(('127.0.0.1',port),timeout)
        try:yield connect
        finally:
            stop.set();thread.join(4);listener.close();self.assertFalse(thread.is_alive());self.assertEqual(errors,[])
    def test_real_key_match_san_trust_and_live_exact_certificate(self):
        cert=(self.root/'valid.crt').read_bytes()
        with self.server('valid')as connect:result=R.verify_certificate(cert,self.key,self.ca,self.value['configuration'],connect=connect)
        self.assertTrue(result['keyMatches']);self.assertTrue(result['configuredNamesVerified']);self.assertEqual(result['certificateSha256'],R.sha(cert))
    def test_wrong_private_key_refused_before_any_socket(self):
        with self.assertRaises(ssl.SSLError):R.verify_certificate((self.root/'valid.crt').read_bytes(),(self.root/'ca.key').read_bytes(),self.ca,self.value['configuration'],connect=lambda *a,**kw:self.fail('network opened'))
    def test_short_expiry_and_missing_wildcard_refuse(self):
        for name in('short','narrow'):
            with self.server(name)as connect,self.assertRaises((ValueError,ssl.SSLError)):
                R.verify_certificate((self.root/(name+'.crt')).read_bytes(),self.key,self.ca,self.value['configuration'],connect=connect)
    def test_different_live_certificate_refuses_even_under_same_trusted_ca(self):
        with self.server('short')as connect,self.assertRaises(ValueError):
            R.verify_certificate((self.root/'valid.crt').read_bytes(),self.key,self.ca,self.value['configuration'],connect=connect)
    def test_untrusted_certificate_is_not_accepted_as_its_own_ca(self):
        certificate=(self.root/'valid.crt').read_bytes()
        with self.server('valid')as connect,self.assertRaises(ssl.SSLError):
            R.verify_certificate(certificate,self.key,certificate,self.value['configuration'],connect=connect)
    def test_changed_input_path_cannot_change_sealed_child_input(self):
        path=self.root/'changed-input.crt';captured=(self.root/'valid.crt').read_bytes();path.write_bytes(captured)
        value=path.read_bytes();path.write_bytes(b'changed after capture')
        renewal=R.Renewal.__new__(R.Renewal);renewal.held=R.Held(self.data);renewal.check=renewal.held.check
        try:result=renewal.openssl(['x509','-noout','-serial','-in','@certificate'],inputs={'certificate':value})
        finally:renewal.held.close()
        self.assertEqual(result.returncode,0);self.assertEqual(result.stdout.strip(),b'serial=0B');self.assertEqual(result.stderr,b'')
    def public_renewal(self,*,real):
        with fixture()as(_,data,_,value):
            public=data/'public-tls';public.mkdir(mode=0o700);os.chmod(public,0o700);os.chown(public,10001,10001)
            old=(self.root/'short.crt').read_bytes();new=(self.root/'valid.crt').read_bytes()
            for name,raw in(('server.crt',old),('server.key',self.key)):
                path=public/name;path.write_bytes(raw);os.chmod(path,0o600);os.chown(path,10001,10001)
            tls=data/'tls';tls.mkdir(mode=0o700)
            for name,raw in(('ca.crt',self.ca),('ca.key',(self.root/'ca.key').read_bytes())):
                path=tls/name;path.write_bytes(raw);os.chmod(path,0o600)
            operation='operation-'+'c'*32;directory=data/'company/boot-certificate-refresh'/operation;directory.mkdir(parents=True,mode=0o700)
            renewal=R.Renewal.__new__(R.Renewal);renewal.data=str(data);renewal.operation=operation;renewal.cfg={'certificate_mode':'selfsigned'}
            renewal.old=value;value['inputs'][R.PUBLIC]={'bytes':len(old),'sha256':R.sha(old)}
            renewal.directory=os.open(directory,os.O_RDONLY|os.O_DIRECTORY);renewal.held=R.Held(data);renewal.check=renewal.held.check
            captured=[]
            def openssl(args,*,inputs):
                captured.append((args,inputs))
                if '-out'in args:Path(args[args.index('-out')+1]).write_bytes(b'bounded fixture CSR'if args[0]=='req'else new)
                return SimpleNamespace(returncode=0,stdout=b'',stderr=b'')
            if not real:renewal.openssl=openssl
            try:renewal.renew_public_selfsigned()
            finally:renewal.held.close();os.close(renewal.directory)
            self.assertEqual((directory/'public-previous.crt').read_bytes(),old)
            self.assertEqual((public/'server.key').read_bytes(),self.key)
            if real:
                certificate=(public/'server.crt').read_bytes();self.assertNotEqual(certificate,old)
                with self.server('generated',certificate=public/'server.crt',key=public/'server.key')as connect:
                    result=R.verify_certificate(certificate,self.key,self.ca,value['configuration'],connect=connect)
                self.assertTrue(result['keyMatches']);self.assertTrue(result['configuredNamesVerified'])
            else:
                self.assertEqual((public/'server.crt').read_bytes(),new)
                self.assertTrue(all(not any(str(public)in arg for arg in args)for args,_ in captured))
            self.assertTrue(all(b'PRIVATE KEY'not in p.read_bytes()for p in directory.iterdir()))
    def test_public_replacement_preserves_old_certificate_and_key(self):self.public_renewal(real=False)
    def test_real_openssl_renewal_and_generated_local_tls_peer(self):self.public_renewal(real=True)


if __name__=='__main__':unittest.main(verbosity=2)
