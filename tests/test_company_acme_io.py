"""Captured state/export and no-replay sequencing, using inert adapters only."""
import copy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
F=load('acme_io_fixture','tests/test_company_acme_lifecycle.py')
I=load('acme_io','deploy/installer/company_acme_io.py')
S=load('acme_io_storage','deploy/installer/company_acme_storage.py')

DNS=b"AWS_ACCESS_KEY_ID='fixture-access'\nAWS_SECRET_ACCESS_KEY='fixture-secret'\nAWS_REGION='eu-central-1'\nAWS_HOSTED_ZONE_ID='fixture-zone'\n"

class Workspace:
    def __init__(self,*args,**kwargs):self.events=[];self.closed=False;self.fail=None
    def open(self,seed):self.events.append('open');return {'path':'owned-storage'}
    def check(self):pass
    def install_inputs(self,values,selinux):self.inputs=values;self.events.append('inputs')
    def capture(self):self.events.append('capture');return {'certificates/admin.example.com.key':b'key','certificates/admin.example.com.crt':b'crt','certificates/admin.example.com.json':b'{}'}
    def export_state(self,files):self.events.append('export-readback');return {'exact':'census'}
    def close_success(self,exported):
        if self.fail=='close':raise ValueError('unknown storage close')
        self.events.append('storage-closed');self.closed=True
    def release(self):
        self.events.append('release')
        if self.fail=='release':raise ValueError('unconfirmed descriptor close')

class Captured(unittest.TestCase):
    def setup_case(self,writer=None,publisher=None):
        contract=F.A.derive(**F.F.fixture());contract['dnsInputs'][0].update(bytes=len(DNS),sha256=I.sha(DNS))
        records={};published=[];storage=SimpleNamespace(SIZE=S.SIZE,MAX_FILES=S.MAX_FILES,MAX_BYTES=S.MAX_BYTES,Workspace=Workspace)
        io=I.CapturedIO(contract=contract,lifecycle=F.L,storage=storage,commands=SimpleNamespace(transport=SimpleNamespace(selinux=False)),
            data='/srv/autosoft',operation='3'*32,check_authority=lambda:None,dns_inputs={'secrets/dns.env':DNS},trust_bytes=b'captured trust',
            record=writer or(lambda name,raw:records.__setitem__(name,raw)),assert_unused=lambda:None,
            publish=publisher or(lambda *args:published.append(args)),clock=lambda:100)
        return io,contract,records,published
    def prepare(self):
        io,c,records,published=self.setup_case();io.admit(c,'a'*64);io.record('intent.json',{});storage=io.prepare_storage(S.SIZE)
        return io,c,records,published,storage
    def test_exact_captured_dns_only_is_written_to_owned_inputs(self):
        io,c,records,published,storage=self.prepare()
        self.assertEqual(io.workspace.inputs,{'dns.env':DNS});self.assertEqual(io.workspace.events,['open','inputs'])
        self.assertNotIn(b'fixture-secret',b''.join(records.values()))
    def test_changed_credentials_fail_before_workspace_creation(self):
        io,c,records,published=self.setup_case()
        c['dnsInputs'][0]['sha256']='a'*64
        with self.assertRaises(ValueError):
            I.CapturedIO(contract=c,lifecycle=F.L,storage=S,commands=None,data='/srv/autosoft',operation='3'*32,
                check_authority=lambda:None,dns_inputs={'secrets/dns.env':DNS},trust_bytes=b'trust',record=lambda *a:None,
                assert_unused=lambda:None,publish=lambda *a:None,clock=lambda:100)
    def test_failed_intent_write_spends_operation_without_storage(self):
        def fail(*args):raise OSError('durability failure')
        io,c,records,published=self.setup_case(writer=fail);io.admit(c,'a'*64)
        with self.assertRaises(OSError):io.record('intent.json',{})
        with self.assertRaises(ValueError):io.admit(c,'a'*64)
        with self.assertRaises(ValueError):io.record('intent.json',{})
        self.assertIsNone(io.workspace)
    def test_export_is_reread_before_storage_close_and_publication(self):
        io,c,records,published,storage=self.prepare();io.capture_state(S.MAX_FILES,S.MAX_BYTES)
        workspace=io.workspace;io.close_storage(storage)
        self.assertEqual(workspace.events[-2:],['export-readback','storage-closed'])
        proof={'certificateSha256':I.sha(b'crt'),'keySha256':I.sha(b'key'),'trustSha256':I.sha(b'captured trust')}
        io.publish(b'crt',b'key',proof,c);io.record('complete.json',{})
        self.assertEqual(len(published),1);self.assertEqual(workspace.events[-1],'release');self.assertIn('complete.json',records)
    def test_failed_storage_close_cannot_publish(self):
        io,c,records,published,storage=self.prepare();io.capture_state(S.MAX_FILES,S.MAX_BYTES);io.workspace.fail='close'
        with self.assertRaises(ValueError):io.close_storage(storage)
        with self.assertRaises(ValueError):io.publish(b'crt',b'key',{},c)
        self.assertFalse(published)
    def test_lost_publisher_outcome_cannot_replay(self):
        def fail(*args):raise OSError('lost publication')
        io,c,records,published=self.setup_case(publisher=fail);io.admit(c,'a'*64);io.record('intent.json',{})
        storage=io.prepare_storage(S.SIZE);io.capture_state(S.MAX_FILES,S.MAX_BYTES);io.close_storage(storage)
        proof={'certificateSha256':I.sha(b'crt'),'keySha256':I.sha(b'key'),'trustSha256':I.sha(b'captured trust')}
        with self.assertRaises(OSError):io.publish(b'crt',b'key',proof,c)
        with self.assertRaises(ValueError):io.publish(b'crt',b'key',proof,c)
        self.assertNotIn('complete.json',records)
    def test_descriptor_close_failure_prevents_completed_record(self):
        io,c,records,published,storage=self.prepare();io.workspace.fail='release'
        with self.assertRaises(ValueError):io.record('complete.json',{})
        self.assertNotIn('complete.json',records)
    def test_unlisted_duplicate_and_oversized_records_refused(self):
        io,c,records,published=self.setup_case()
        for name,value in (('secret.json',{}),('intent.json',{'tooLarge':'x'*131072})):
            with self.assertRaises(ValueError):io.record(name,value)
        io.record('intent.json',{})
        with self.assertRaises(ValueError):io.record('intent.json',{})

if __name__=='__main__':unittest.main(verbosity=2)
