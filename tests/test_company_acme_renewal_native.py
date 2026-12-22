"""Protected fixture state and shutdown conflicts only; no Docker, DNS or mounts."""
from contextlib import contextmanager
import copy
import importlib.util
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
F=load('native_retained_contract','tests/test_company_acme_renewal.py');N,L,B,R=F.N,F.L,F.B,F.R
if sys.platform=='linux':
    P=load('retained_protected_fixture','tests/test_boot_binding_refresh_native.py')
    S=load('retained_state_station','deploy/installer/company_native_station.py')
    IO=load('retained_state_io','deploy/installer/company_acme_io.py')
    CF=load('retained_composed_fixture','tests/test_company_acme_io.py')

def write(path,raw,mode=0o400):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700);path.write_bytes(raw);os.chmod(path,mode)

@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'protected Linux root fixture required')
class Protected(unittest.TestCase):
    @contextmanager
    def state(self,count=3):
        with P.fixture()as(root,data,unit,_):
            boot,_=F.fixture(self);boot['dataDir']=str(data);boot['installRoot']=str(data)+'/company/host-releases/install-'+'a'*32
            op='3'*32;name='operation-'+op;contract=boot['acme']['contract'];primary=contract['configuration']['domains'][0]
            files={'certificates/'+primary+'.key':b'key','certificates/'+primary+'.crt':b'certificate','certificates/'+primary+'.json':b'{}'}
            for number in range(count-3):files[f'accounts/item{number:03d}.json']=b'{}'
            census,_,_=L.state(files,dict(contract,phase='renewal'),prior_key=b'key')
            proof=dict(certificateSha256=N.sha(b'certificate'),keySha256=N.sha(b'key'),notAfterEpoch=2000000000)
            result=dict(status='ACME_OUTPUT_VERIFIED',nativeResourcesClosed=True,phase='renewal',actionSha256='6'*64,
                stateSha256=census['sha256'],certificate=proof)
            state=N.result_cursor(op,result);boot['acme']['cursor']=state;boot['inputs'][N.PUBLIC]=N.pin(b'certificate')
            # pathlib applies mode only to the leaf when parents=True.
            # The protected ledger must also be private under a normal 022 umask.
            ledger=data/'company/boot-certificate-refresh'
            ledger.mkdir(parents=True,mode=0o700)
            directory=ledger/name;directory.mkdir(mode=0o700)
            child=directory/'acme';child.mkdir(mode=0o700)
            for member in IO.RECORDS-{'uncertain.json'}:write(child/member,b'{}\n')
            write(child/'complete.json',N.canonical(result));write(child/'verified-output.json',N.canonical(dict(state=census,certificate=proof)))
            write(child/'storage-closed.json',N.canonical(dict(stateExported=True,backingRemoved=True)))
            complete=dict(status='CERTIFICATE_BOOT_BINDING_REFRESH_CONFIRMED',operation=name,acmeCursor=state)
            for member in ('intent.json','verification.json','replacement-intent.json'):write(directory/member,b'{}\n',0o600)
            write(directory/'complete.json',N.canonical(complete),0o600);write(directory/'original-unit.txt',B.unit(boot),0o600)
            source=data/'company/source-releases'/boot['releaseSha256']/'source'/N.MODULES['acme_renewal']
            write(source,(ROOT/N.MODULES['acme_renewal']).read_bytes());write(unit,B.unit(boot),0o644)
            export=data/'acme'/('op-'+op)/'export'
            for member,raw in files.items():write(export/member,raw)
            # The imported portable fixture and P.fixture own distinct module
            # instances. Bind the exact instance used by status/completion too.
            with patch.object(R,'UNIT',str(unit)):
                self.assertEqual(R.UNIT,P.R.UNIT)
                yield SimpleNamespace(root=root,data=data,unit=unit,boot=boot,state=state,contract=contract,files=files,
                    export=export,child=child,directory=directory,complete=complete)
    def capture(self,f):return N.state_capture(S,L,data=str(f.data),state=f.state,contract=f.contract,key=b'key',certificate=b'certificate')
    def test_exact_export_capture_closes_each_descriptor_over_sixty_four_files(self):
        with self.state(80)as f:
            self.assertEqual(self.capture(f),f.files);self.assertEqual(S.UNRELEASED,[])
    def test_changed_export_cannot_be_adopted_as_current_state(self):
        with self.state()as f:
            path=f.export/next(iter(f.files));write(path,b'drift')
            with self.assertRaises(ValueError):self.capture(f)
    def test_missing_cursor_is_not_replaced_by_a_newer_operation_directory(self):
        with self.state()as f:
            f.state=dict(f.state,operation='8'*32)
            with self.assertRaises((ValueError,OSError)):self.capture(f)
    def test_export_symlink_and_unclosed_backing_file_are_refused(self):
        with self.state()as f:
            file=f.export/next(iter(f.files));file.unlink();file.symlink_to(f.unit)
            with self.assertRaises((ValueError,OSError)):self.capture(f)
        with self.state()as f:
            write(f.export.parent/'state.xfs',b'incomplete')
            with self.assertRaises(ValueError):self.capture(f)
    def test_extra_or_insecure_child_record_refuses_completion(self):
        with self.state()as f:
            os.chmod(f.child/'intent.json',0o600)
            with self.assertRaises(ValueError):N.child_records(f.child,f.complete,read=lambda p,n:S.read_protected(p,n))
        with self.state()as f:
            write(f.child/'unexpected.json',b'{}')
            with self.assertRaises(ValueError):N.child_records(f.child,f.complete,read=lambda p,n:S.read_protected(p,n))
    def test_complete_then_uncertain_blocks_status_begin_validation_and_boot_start(self):
        with self.state()as f:
            self.assertEqual(R.status(str(f.data),f.boot['installRoot'])['status'],'CONFIRMED_RECORDS')
            B.renewal_records_clear(str(f.data),child_check=N.child_records)
            write(f.child/'uncertain.json',b'{}')
            self.assertEqual(R.status(str(f.data),f.boot['installRoot'])['status'],'UNKNOWN')
            reader=R.Held(str(f.data))
            try:
                with self.assertRaises(ValueError):R.completed_record(reader,f.directory,f.complete['operation'])
            finally:reader.close()
            with self.assertRaises(ValueError):B.renewal_records_clear(str(f.data),child_check=N.child_records)
    def test_complete_result_tamper_refuses_even_when_outer_record_exists(self):
        with self.state()as f:
            raw=(f.child/'complete.json').read_bytes().replace(b'ACME_OUTPUT_VERIFIED',b'ACME_OUTPUT_CHANGED');write(f.child/'complete.json',raw)
            with self.assertRaises(ValueError):B.renewal_records_clear(str(f.data),child_check=N.child_records)
    def test_confirm_reopens_export_instead_of_trusting_prior_memory(self):
        with self.state()as f:
            adapter=N.Retained.__new__(N.Retained);adapter.state=f.state;adapter.modules={'station':S,'acme_lifecycle':L}
            adapter.key=b'key';adapter.capsule={'contract':f.contract};reader=R.Held(str(f.data))
            adapter.refresh=SimpleNamespace(data=str(f.data),operation=f.complete['operation'],held=reader,check=reader.check)
            try:
                adapter.confirm(b'certificate');write(f.export/next(iter(f.files)),b'drift')
                with self.assertRaises(ValueError):adapter.confirm(b'certificate')
            finally:reader.close()
    def test_real_shutdown_lock_prevents_public_certificate_mutation(self):
        import fcntl
        with self.state()as f:
            shutdown=os.open(f.root,os.O_RDONLY|os.O_DIRECTORY);exclusive=os.open(f.root,os.O_RDONLY|os.O_DIRECTORY)
            r=R.Renewal.__new__(R.Renewal);r.system=exclusive;r.locked=False;r.held=R.Held(str(f.data));r.acme=SimpleNamespace(key=b'key')
            proof=dict(keyRetained=True,certificateSha256=N.sha(b'certificate'),keySha256=N.sha(b'key'))
            try:
                fcntl.flock(shutdown,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):r.publish_public_acme(b'certificate',b'key',proof)
                self.assertFalse(r.locked)
            finally:r.held.close();os.close(exclusive);os.close(shutdown)
    def test_publication_preserves_previous_certificate_and_never_replaces_key(self):
        with P.fixture()as(root,data,_,old):
            public=data/'public-tls';public.mkdir(mode=0o700);os.chmod(public,0o700);os.chown(public,10001,10001)
            for name,raw in (('server.crt',b'old certificate'),('server.key',b'key')):
                write(public/name,raw,0o600);os.chown(public/name,10001,10001)
            evidence=root/'evidence';evidence.mkdir(mode=0o700);old['inputs'][N.PUBLIC]=N.pin(b'old certificate')
            r=R.Renewal.__new__(R.Renewal);r.old=old;r.data=str(data);r.operation='operation-'+'3'*32
            r.acme=SimpleNamespace(key=b'key',certificate=b'old certificate');r.held=R.Held(str(data));r.system=os.open(root,os.O_RDONLY|os.O_DIRECTORY);r.locked=False
            r.check=r.held.check;r.write=lambda name,value,raw=False:write(evidence/name,value if raw else R.canonical(value),0o600)
            @contextmanager
            def environment(*a,**k):yield None,None,None
            r.runtime=SimpleNamespace(environment=environment,observe=lambda *a,**k:{n:{'State':{'Status':'running'}}for n in B.ORDER})
            proof=dict(keyRetained=True,certificateSha256=N.sha(b'new certificate'),keySha256=N.sha(b'key'))
            try:r.publish_public_acme(b'new certificate',b'key',proof)
            finally:r.held.close();os.close(r.system)
            self.assertEqual((evidence/'public-previous.crt').read_bytes(),b'old certificate')
            self.assertEqual((public/'server.crt').read_bytes(),b'new certificate');self.assertEqual((public/'server.key').read_bytes(),b'key')
    def test_composed_retained_consumer_passes_captured_seed_and_records_cursor(self):self.composed()
    def test_composed_lost_publication_retains_uncertain_child_without_cursor_or_retry(self):self.composed(fail=True)
    def test_changed_retained_network_refuses_before_operation_storage(self):self.composed(network_drift=True)
    def composed(self,fail=False,network_drift=False):
        with P.fixture()as(root,data,_,_):
            boot,_=F.fixture(self);args=F.AF.fixture();args['dns_records'][0].update(bytes=len(CF.DNS),sha256=N.sha(CF.DNS))
            contract=F.A.derive(**args);op='7'*32;directory=data/'company/boot-certificate-refresh'/('operation-'+op)
            directory.mkdir(parents=True,mode=0o700);fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
            events=[];published=[];oldseed={'certificates/admin.example.com.key':b'key','certificates/admin.example.com.crt':b'old','certificates/admin.example.com.json':b'{}'}
            adapter=N.Retained.__new__(N.Retained);adapter.due=True;adapter.state=None;adapter.key=b'key';adapter.seed=oldseed
            adapter.boot=boot;adapter.capsule={'contract':contract};adapter.compose=args['signed_files']['deploy/compose.yaml']
            adapter.images=args['signed_configs']['images.lock.json'];adapter.installation=args['installation_raw'];adapter.dns={'secrets/dns.env':CF.DNS}
            def publish(crt,key,proof):
                events.append('publish');published.append((crt,key))
                if fail:raise OSError('uncertain publication')
            adapter.refresh=SimpleNamespace(operation='operation-'+op,directory=fd,data=str(data),old_raw=B.unit(boot),check=lambda:None,publish_public_acme=publish)
            network=copy.deepcopy(args['network_observation']);network.update(Id=boot['networkIds']['outbound'],Name='autosoft_outbound',Options={},Labels={'com.docker.compose.project':'autosoft','com.docker.compose.network':'outbound'})
            if network_drift:network['Id']='9'*64
            class Transport:
                selinux=False
                def run(self,tool,argv,timeout):return SimpleNamespace(returncode=0,stdout=N.canonical([args['image_observation']if argv[2]=='image'else network]))
            @contextmanager
            def environment():yield Transport(),None,None,b'captured trust'
            adapter.environment=environment
            class Commands(CF.F.Commands):
                def __init__(self,**kw):
                    super().__init__(events);self.transport=kw['transport'];self.test=kw
                    assert kw['network']['Id']==boot['networkIds']['outbound']and '--reuse-key'in kw['argv']
            class Workspace(CF.Workspace):
                def open(self,seed):
                    self.test_seed=copy.deepcopy(seed);events.append('seed');assert seed==oldseed
                    return super().open(seed)
            storage=SimpleNamespace(SIZE=CF.S.SIZE,MAX_FILES=CF.S.MAX_FILES,MAX_BYTES=CF.S.MAX_BYTES,Workspace=Workspace)
            adapter.modules={'acme_authority':F.A,'acme_io':IO,'acme_lifecycle':L,'acme_storage':storage,
                'acme_commands':SimpleNamespace(Commands=Commands),'acme_profile':None,'acme_certificates':SimpleNamespace(verify=CF.F.verifier)}
            try:
                with patch.object(N,'require_native_qualification',return_value=None):
                    if network_drift:
                        with self.assertRaises(ValueError):adapter.renew()
                        self.assertFalse((directory/'acme').exists());self.assertEqual(events,[])
                    elif fail:
                        with self.assertRaises(OSError):adapter.renew()
                        self.assertIsNone(adapter.state);self.assertTrue((directory/'acme/uncertain.json').exists())
                        self.assertFalse((directory/'acme/complete.json').exists())
                        with self.assertRaises(ValueError):adapter.renew()
                        self.assertEqual(events.count('start'),1);self.assertEqual(len(published),1)
                    else:
                        self.assertTrue(adapter.renew());self.assertEqual(adapter.state['phase'],'renewal')
                        self.assertEqual(published,[(b'crt',b'key')]);self.assertEqual(events.count('start'),1)
                        self.assertLess(events.index('remove'),events.index('publish'))
                        self.assertEqual(adapter.state,N.result_cursor(op,N.decode((directory/'acme/complete.json').read_bytes())))
            finally:os.close(fd)

if __name__=='__main__':unittest.main(verbosity=2)
