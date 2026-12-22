"""Retained authority, compatibility and interrupted publication; no ACME effects."""
import base64
from contextlib import contextmanager
import copy
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
N=load('retained_acme','deploy/installer/company_acme_renewal.py')
AF=load('retained_authority_fixture','tests/test_company_acme_authority.py');A=AF.A
TF=load('retained_tools_fixture','tests/test_company_acme_tools.py')
BF=load('retained_boot_fixture','tests/test_company_boot_runtime.py');B=BF.B
RF=load('retained_refresh_fixture','tests/test_boot_binding_refresh.py');R=RF.R
L=load('retained_lifecycle','deploy/installer/company_acme_lifecycle.py')
W=load('retained_packaged','deploy/installer/company_native_retention.py')
BU=load('retained_builder','deploy/installer/build-native-retention-package.py')

def fixture(test):
    f=TF.Tools();f.setUp();test.addCleanup(f.doCleanups);tools=f.project(f.inputs())
    contract=A.derive(**AF.fixture());boot,_=BF.fixture();boot['releaseSha256']=contract['source']['releaseSha256']
    boot['configuration']=contract['configuration']['origins'].copy()
    value=dict(schemaVersion=1,scope=N.SCOPE,initialReceiptSha256='1'*64,contract=contract,toolInputs=tools,
        modules={n:N.pin((ROOT/p).read_bytes())for n,p in N.MODULES.items()},mountSource='/dev/mapper/autosoft-data',
        cursor=dict(operation='2'*32,phase='initial-issuance',resultSha256='3'*64,stateSha256='4'*64,actionSha256='5'*64),keySha256=N.sha(b'key'))
    boot.update(schemaVersion=2,acme=value);return boot,{'acme_authority':A,'acme_tools':TF.T,'acme_lifecycle':L}

class Contract(unittest.TestCase):
    def test_exact_capsule_and_whole_unit_roundtrip_with_expired_history(self):
        boot,m=fixture(self);value=boot['acme'];self.assertLess(value['toolInputs']['evidence']['validUntil'],2000000000)
        self.assertEqual(N.validate(value,m,boot=boot),value)
        with self.assertRaises(ValueError):TF.T.validate(value['toolInputs'],now=2000000000)
        self.assertEqual(R.parse_unit(B.unit(boot),boot['dataDir'],boot['installRoot']),boot)
        self.assertLessEqual(len(N.canonical(value)),8192);self.assertLessEqual(len(B.unit(boot)),32768)
    def test_initial_contract_cannot_be_substituted_by_a_renewal_profile(self):
        boot,m=fixture(self);boot['acme']['contract']['phase']='renewal'
        with self.assertRaises(ValueError):N.validate(boot['acme'],m)
    def test_capsule_cannot_adopt_different_release_origins_or_storage(self):
        boot,m=fixture(self)
        for field in ('release','origins','storage'):
            bad=copy.deepcopy(boot)
            if field=='release':bad['releaseSha256']='a'*64
            elif field=='origins':bad['configuration']['admin_origin']='https://other.example.com'
            else:bad['acme']['mountSource']='/dev/mapper/other'
            with self.subTest(field=field),self.assertRaises(ValueError):N.validate(bad['acme'],m,boot=bad)
    def test_unknown_or_missing_module_and_truncated_pin_refused(self):
        boot,m=fixture(self)
        for kind in ('missing','extra','pin'):
            value=copy.deepcopy(boot['acme'])
            if kind=='missing':value['modules'].pop('acme_io')
            elif kind=='extra':value['modules']['caller']=value['modules']['acme_io']
            else:value['modules']['acme_io']['sha256']='bad'
            with self.subTest(kind=kind),self.assertRaises(ValueError):N.validate(value,m)
    def test_all_module_bytes_authenticate_before_any_execution(self):
        boot,_=fixture(self);captures={p:(ROOT/p).read_bytes()for p in N.MODULES.values()}
        captures[N.MODULES['storage_guard']]+=b'changed'
        with patch.object(N,'ModuleType',side_effect=AssertionError('execution before all pins')):
            with self.assertRaises(ValueError):N.load(boot,lambda path,maximum:captures[next(p for p in captures if path.endswith('/'+p))])
    def test_cursor_advance_changes_only_public_certificate_and_exact_cursor(self):
        boot,_=fixture(self);old=copy.deepcopy(boot);state=dict(boot['acme']['cursor'],operation='7'*32,phase='renewal')
        new=N.advance(boot,state=state,certificate=b'new certificate');B.validate(new)
        self.assertEqual(boot,old);self.assertEqual(new['acme']['cursor'],state)
        new['acme']['cursor']=old['acme']['cursor'];new['inputs'][N.PUBLIC]=old['inputs'][N.PUBLIC];self.assertEqual(new,old)
    def test_replay_or_initial_cursor_cannot_advance_unit(self):
        boot,_=fixture(self)
        for state in (boot['acme']['cursor'],dict(boot['acme']['cursor'],phase='renewal')):
            with self.assertRaises(ValueError):N.advance(boot,state=state,certificate=b'certificate')
    def test_live_gate_refuses_even_a_well_formed_capsule(self):
        boot,m=fixture(self);N.validate(boot['acme'],m)
        with self.assertRaisesRegex(ValueError,'no certificate changes'):N.require_native_qualification()
    def test_not_due_returns_before_workspace_or_daemon_admission(self):
        value=N.Retained.__new__(N.Retained);value.refresh=SimpleNamespace(operation='operation-'+'3'*32)
        value.state=None;value.due=False;value.environment=lambda:(_ for _ in()).throw(AssertionError('allocation'))
        self.assertFalse(value.renew())
    def test_due_still_refuses_before_workspace_or_daemon_admission(self):
        value=N.Retained.__new__(N.Retained);value.refresh=SimpleNamespace(operation='operation-'+'3'*32)
        value.state=None;value.due=True;value.environment=lambda:(_ for _ in()).throw(AssertionError('allocation'))
        with self.assertRaisesRegex(ValueError,'no certificate changes'):value.renew()
    def test_legacy_selfsigned_unit_and_candidate_do_not_gain_authority(self):
        old,_=BF.fixture();new=R.candidate(B,old,b'certificate')
        self.assertEqual(new['schemaVersion'],1);self.assertNotIn('acme',new)
        self.assertEqual(R.parse_unit(B.unit(old),old['dataDir'],old['installRoot']),old)
    def test_source_pinned_gate_runs_before_pending_or_private_leaf_edits(self):
        boot,_=fixture(self);renewal=R.Renewal.__new__(R.Renewal);renewal.cfg={'certificate_mode':'route53'}
        renewal.old=boot;renewal.held=SimpleNamespace(read=lambda *a:b'');events=[]
        helper=SimpleNamespace(Retained=lambda r:events.append('capture'),require_native_qualification=N.require_native_qualification)
        renewal.lock=lambda:events.append('lock')
        with patch.object(R,'renewal_module',return_value=helper),self.assertRaises(ValueError):renewal.begin()
        self.assertEqual(events,[])
    def test_shutdown_between_order_and_publish_cannot_replace_or_restart(self):
        r=R.Renewal.__new__(R.Renewal);r.acme=SimpleNamespace(key=b'key');r.old={};r.held=SimpleNamespace(read=None)
        r.check=lambda:None;events=[];r.lock=lambda:events.append('lock');r.unlock=lambda:events.append('unlock')
        @contextmanager
        def environment(*a,**k):yield None,None,None
        r.runtime=SimpleNamespace(environment=environment,observe=lambda *a,**k:{'caddy':{'State':{'Status':'exited'}}})
        proof=dict(keyRetained=True,certificateSha256=N.sha(b'crt'),keySha256=N.sha(b'key'))
        with patch.object(R,'Held',side_effect=AssertionError('publication must not open inputs')),self.assertRaises(ValueError):r.publish_public_acme(b'crt',b'key',proof)
        self.assertEqual(events,['lock','unlock'])
    def test_boot_stop_never_reads_acme_ledger_or_readiness(self):
        boot,_=fixture(self);events=[]
        @contextmanager
        def environment(*a,**k):events.append(k['readiness']);yield None,None,None
        with patch.object(B,'environment',environment),patch.object(B,'operate',return_value='stopped'),patch.object(B,'renewal_records_clear',side_effect=AssertionError('ledger read')):
            self.assertEqual(B.entry('boot-stop',boot,lambda *a:None,lambda:None),'stopped')
        self.assertEqual(events,[False])
    def test_fresh_state_readback_failure_prevents_unit_cursor_commit(self):
        boot,_=fixture(self);r=R.Renewal.__new__(R.Renewal);r.locked=True;r.old=boot;r.data=boot['dataDir'];r.runtime=B
        r.check=lambda:None;r.held=SimpleNamespace(read=lambda p,n:b'crt'if p.endswith('.crt')else b'key')
        r.acme=SimpleNamespace(state={'present':True},confirm=lambda crt:(_ for _ in()).throw(ValueError('state drift')))
        with patch.object(R,'renewal_module',return_value=N),patch.object(R,'verify_certificate',side_effect=AssertionError('commit before readback')):
            with self.assertRaisesRegex(ValueError,'state drift'):r.finish_locked()
    def test_same_parent_producer_binds_initial_action_and_current_export(self):self.producer()
    def test_other_parent_render_action_cannot_issue_retained_binding(self):self.producer(wrong_action=True)
    def producer(self,wrong_action=False):
        boot,m=fixture(self);contract=boot['acme']['contract'];op='2'*32;parent='7'*64
        result=dict(status='ACME_OUTPUT_VERIFIED',nativeResourcesClosed=True,phase='initial-issuance',
            actionSha256=L.action(contract,parent_action=parent,operation=op),inputSha256=N.sha(A.canonical(contract)),stateSha256='8'*64)
        receipt=N.canonical(dict(scope='COMPANY_INITIAL_ACME_RENDER_V1',contract=contract,result=result,
            toolInputsSha256=N.sha(TF.T.canonical(boot['acme']['toolInputs'])),engineToolContext={}))
        m['station']=object();sources={p:(ROOT/p).read_bytes()for p in N.MODULES.values()}
        with patch.object(N.time,'time',return_value=TF.F.F.NOW),patch.object(N,'state_capture',return_value={})as capture:
            kwargs=dict(source_files=sources,data=boot['dataDir'],operation_id=op,parent_action='9'*64 if wrong_action else parent,
                receipt_raw=receipt,tool_inputs=boot['acme']['toolInputs'],mount_source=boot['acme']['mountSource'],key=b'key',certificate=b'crt')
            if wrong_action:
                with self.assertRaises(ValueError):N.produce(m,**kwargs)
                capture.assert_not_called()
            else:
                value=N.produce(m,**kwargs);self.assertEqual(value['cursor'],N.result_cursor(op,result));capture.assert_called_once()
                self.assertEqual(value['initialReceiptSha256'],N.sha(receipt));self.assertEqual(value['keySha256'],N.sha(b'key'))

class Package(unittest.TestCase):
    def setUp(self):
        self.before=set(sys.modules)
        self.addCleanup(lambda:[sys.modules.pop(n,None)for n in set(sys.modules)-self.before if n.startswith('company_native_')])
    def package(self,names):
        raw=b'CAPTURED = True\n';delivery=b'inert authenticated delivery'
        return dict(programs={n:BU.encoded(raw)for n in names},delivery=base64.b64encode(delivery).decode(),
            authentication=dict(delivery_pin=BU.pin(delivery),bootstrap_records={}))
    def test_no_acme_prior_nine_and_new_ten_exact_sets_remain_supported(self):
        base={n for n in BU.PROGRAMS if not n.startswith('acme_')};prior={n for n in BU.PROGRAMS if n!='acme_renewal'}
        for names in (base,prior,set(BU.PROGRAMS)):
            with self.subTest(count=len(names)):
                modules,_,_=W.load_package(self.package(names));self.assertEqual(set(modules),names)
                for n in names:sys.modules.pop('company_native_'+n,None)
    def test_partial_and_unknown_sets_refuse_before_decode(self):
        names=set(BU.PROGRAMS)
        for changed in (names-{'acme_io'},names|{'caller'},names-{'acme_render'}):
            with patch.object(W,'decode_program',side_effect=AssertionError('partial set decoded')),self.assertRaises(ValueError):W.load_package(self.package(changed))
    def test_late_capture_tamper_prevents_all_module_execution(self):
        package=self.package(BU.PROGRAMS);package['programs']['acme_renewal']['sha256']='0'*64
        with patch.object(W,'ModuleType',side_effect=AssertionError('partially executed')),self.assertRaises(ValueError):W.load_package(package)

if __name__=='__main__':unittest.main()
