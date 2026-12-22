"""Real producer metadata and render-output contracts; no native ACME effects."""
import ast
import base64
import importlib.util
import json
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
T=load('acme_render_tool_fixture','tests/test_company_acme_tools.py')
B=load('acme_native_producer','deploy/installer/build-native-retention-package.py')
W=load('acme_render_consumer','deploy/installer/company_render_worker.py')
N=load('acme_render_output_io','deploy/installer/company_render_io.py')
A=load('acme_render_authority','deploy/installer/company_acme_authority.py')
R=load('acme_render_adapters','deploy/installer/company_acme_render.py')
PACK=load('acme_packaged_program_decoder','deploy/installer/company_native_retention.py')
CF=load('acme_render_io_fixture','tests/test_company_acme_io.py')

def assignments(raw):
    return {n.targets[0].id:ast.literal_eval(n.value)for n in ast.parse(raw).body
        if isinstance(n,ast.Assign)and len(n.targets)==1 and isinstance(n.targets[0],ast.Name)
        and n.targets[0].id in('PACKAGE','ACME_TOOL_INPUTS')}

class Render(unittest.TestCase):
    def setUp(self):
        before=set(sys.modules)
        def cleanup():
            for name in set(sys.modules)-before:
                if name.startswith(('native_retention_','acme_producer_'))or name=='acme_tool_projection':sys.modules.pop(name,None)
        self.addCleanup(cleanup)
    def test_existing_profile_is_embedded_by_actual_native_producer(self):
        f=T.Tools();f.setUp();self.addCleanup(f.doCleanups);inputs=f.inputs()
        raw=B.assemble(ROOT,'a'*64,reader=lambda path,maximum:path.read_bytes(),prerequisite_inputs=inputs,now=T.F.F.NOW)
        values=assignments(raw);projection=values['ACME_TOOL_INPUTS']
        self.assertEqual(projection,f.project(inputs));self.assertLessEqual(len(raw),B.MAX_WORKER)
        self.assertFalse(projection['nativeProfileQualified'])
        for name,path in B.PROGRAMS.items():
            if name.startswith('acme_'):
                self.assertEqual(PACK.decode_program(values['PACKAGE']['programs'][name],compressed_allowed=True),(ROOT/path).read_bytes())
    def test_absent_independent_profile_does_not_infer_tool_authority(self):
        raw=B.assemble(ROOT,'a'*64,reader=lambda path,maximum:path.read_bytes())
        self.assertIsNone(assignments(raw)['ACME_TOOL_INPUTS'])
    def test_real_producer_refuses_substituted_independent_snapshot_pin(self):
        f=T.Tools();f.setUp();self.addCleanup(f.doCleanups);inputs=f.inputs();inputs['expected_snapshot_sha256']='a'*64
        with self.assertRaises(ValueError):
            B.assemble(ROOT,'a'*64,reader=lambda path,maximum:path.read_bytes(),prerequisite_inputs=inputs,now=T.F.F.NOW)
    def test_acme_pair_and_receipt_are_required_manifest_outputs(self):
        for mode in A.PROVIDERS:
            spec=N.plan(dict(certificate_mode=mode,sso='none'))
            self.assertEqual(spec['outputs']['public-tls/server.key'],(0o600,10001,10001))
            self.assertEqual(spec['outputs']['public-tls/server.crt'],(0o600,10001,10001))
            self.assertEqual(spec['outputs'][R.RECEIPT],(0o400,0,0))
            self.assertNotIn('public-tls/request.csr',spec['temporary'])
    def test_selfsigned_manifest_does_not_gain_acme_records(self):
        spec=N.plan(dict(certificate_mode='selfsigned',sso='none'))
        self.assertNotIn(R.RECEIPT,spec['outputs']);self.assertIn('public-tls/request.csr',spec['temporary'])
    def test_data_projection_cannot_open_native_readiness_gate(self):
        cfg=A.canonical({'certificate_mode':'route53'});calls=[]
        modules={'station':SimpleNamespace(read_protected=lambda *a:cfg),
            'acme_tools':SimpleNamespace(validate=lambda value,**k:calls.append(value))}
        with self.assertRaisesRegex(ValueError,'no qualified guarded ACME'):
            W.require_native_acme_readiness(modules,{'dataDir':'/srv/autosoft'},acme_tool_inputs={'synthetic':'data'})
        self.assertEqual(calls,[{'synthetic':'data'}])
    def test_readiness_returns_exact_configuration_to_bind_later_scope(self):
        raw=A.canonical({'certificate_mode':'selfsigned'})
        modules={'station':SimpleNamespace(read_protected=lambda *a:raw)}
        self.assertEqual(W.require_native_acme_readiness(modules,{'dataDir':'/srv/autosoft'}),raw)
        raw=A.canonical({'certificate_mode':'unknown'})
        with self.assertRaises(ValueError):W.require_native_acme_readiness(modules,{'dataDir':'/srv/autosoft'})
    def test_network_normalization_and_repository_canonicalization_are_finite(self):
        F=load('acme_network_fixture','tests/test_company_acme_authority.py');value=F.fixture()['network_observation']
        value['Labels']=None;projected=A.network_projection(value)
        self.assertEqual(projected['Labels'],{});self.assertIsNone(value['Labels']);A.network('initial-issuance',projected)
        self.assertEqual(A.reference('goacme/lego@sha256:'+'a'*64),'docker.io/goacme/lego@sha256:'+'a'*64)
        self.assertNotEqual(A.reference('goacme/lego@sha256:'+'a'*64),A.reference('other/lego@sha256:'+'a'*64))
    def test_composed_initial_consumer_binds_original_action_and_publishes_last(self):
        self.composed_case()
    def test_composed_unknown_start_retains_state_and_never_publishes(self):
        self.composed_case(fail=True)
    def composed_case(self,fail=False):
        from pathlib import PurePosixPath
        F=CF.F;args=F.F.fixture();cfg=json.loads(args['installation_raw']);request=dict(operationId='3'*32,releaseSha256='d'*64,dataDir='/srv/autosoft')
        files={'config/installation.json':args['installation_raw'],'secrets/dns.env':CF.DNS};events=[];written={};seen={}
        class RenderIO:
            readonly=False;data=PurePosixPath('/srv/autosoft');root='/srv/autosoft'
            def __init__(self):self.cfg=cfg
            def name(self,p):return str(p).removeprefix(self.root+'/')
            def read(self,p):return files[self.name(p)]
            def stat(self,p):return SimpleNamespace(st_mode=0o100600,st_uid=0,st_gid=0)
            def check(self):pass
            def exists(self,p):return self.name(p)in files
            def write_bytes(self,p,raw):
                self.assert_bytes(raw);events.append('publish');files[self.name(p)]=raw
            def assert_bytes(self,raw):assert type(raw)is bytes
            def chmod(self,*args):pass
            def chown(self,*args):pass
            def write(self,p,value,mode):files[self.name(p)]=A.canonical(value)
        class Commands(F.Commands):
            def __init__(self,**kw):
                super().__init__(events,'start'if fail else None);self.transport=kw['transport'];seen.update(kw)
        @contextmanager
        def environment(*a,**kw):
            yield SimpleNamespace(selinux=False),None,None,b'captured trust',lambda:None,{'fixture':'binding'}
        @contextmanager
        def directory(path):yield 123,lambda:None
        class Owned(CF.Workspace):
            def release(self):super().release();events.append('release')
        storage=SimpleNamespace(SIZE=CF.S.SIZE,MAX_FILES=CF.S.MAX_FILES,MAX_BYTES=CF.S.MAX_BYTES,Workspace=Owned)
        modules=dict(acme_authority=A,acme_lifecycle=F.L,acme_storage=storage,acme_commands=SimpleNamespace(Commands=Commands),
            acme_profile=object(),acme_certificates=SimpleNamespace(verify=F.verifier),acme_io=CF.I,
            records=SimpleNamespace(directory=directory),infrastructure_policy=SimpleNamespace(tool_context=lambda _: {'fixture':'context'}))
        io=RenderIO();held=SimpleNamespace(files=args['signed_files'],configs=args['signed_configs'])
        with mock.patch.object(R,'environment',environment),mock.patch.object(R,'observations',return_value=(args['image_observation'],args['network_observation'])),\
             mock.patch.object(R,'write_effect',lambda records,path,name,raw,allowed:written.__setitem__(name,raw)),\
             mock.patch.object(R.os,'listdir',return_value=[]),mock.patch.object(R.os.path,'lexists',return_value=False):
            def issue():return R.issue(modules,io=io,held=held,request=request,proof={},authority=lambda:None,
                host_tool_binding=lambda:None,tool_inputs={'fixture':'data'},parent_action='2'*64,
                records_path='/opt/autosoft-company/evidence/'+'3'*32+'/company-render/acme')
            if fail:
                with self.assertRaises(TimeoutError):issue()
            else:receipt=issue()
        self.assertEqual(seen['argv'],F.L.arguments(seen['contract']))
        if fail:
            self.assertNotIn('public-tls/server.key',files);self.assertNotIn('complete.json',written)
            self.assertIn('uncertain.json',written);self.assertNotIn(R.RECEIPT,files)
        else:
            self.assertEqual(files['public-tls/server.key'],b'key');self.assertEqual(files['public-tls/server.crt'],b'crt')
            self.assertEqual(receipt['result']['actionSha256'],F.L.action(receipt['contract'],parent_action='2'*64,operation='3'*32))
            self.assertIn('complete.json',written);self.assertIn(R.RECEIPT,files);self.assertEqual(events[-1],'release')

if __name__=='__main__':unittest.main(verbosity=2)
