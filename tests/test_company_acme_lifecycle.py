"""Finite effect sequencing and refusals, using no DNS/daemon/native tools."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
F=load('acme_fixture','tests/test_company_acme_authority.py');A=F.A
L=load('acme_lifecycle','deploy/installer/company_acme_lifecycle.py')
W=load('acme_render_actions','deploy/installer/company_render_worker.py')
Q=SimpleNamespace(sha=lambda raw:hashlib.sha256(raw).hexdigest(),require=A.require)


class IO:
    def __init__(self,contract,events,fail=None):
        self.contract=contract;self.events=events;self.fail=fail;self.spent=False;self.records={};self.published=False
    def admit(self,contract,effect):
        if self.spent:raise ValueError('spent')
        self.events.append('admit')
    def record(self,name,value):
        if name in self.records:raise ValueError('duplicate-record')
        self.records[name]=copy.deepcopy(value);self.events.append(name)
        if name=='intent.json':self.spent=True
        if self.fail==name:raise ValueError('journal-fault')
    def prepare_storage(self,size):self.events.append(('storage',size));return {'path':'owned-bounded-fixture'}
    def check(self):pass
    def capture_state(self,count,size):
        self.events.append('capture');base='certificates/'+self.contract['configuration']['domains'][0]
        return {base+'.key':b'captured key',base+'.crt':b'captured certificate',base+'.json':b'{}'}
    def trust_bytes(self):return b'captured trust'
    def close_storage(self,storage):self.events.append('storage-closed')
    def publish(self,crt,key,proof,contract):self.events.append('publish');self.published=True


class Commands:
    def __init__(self,events,fail=None):self.events=events;self.fail=fail;self.starts=0;self.creates=0
    def admit(self,contract,effect):self.events.append('native-admission')
    def check(self):pass
    def create(self,*args):self.creates+=1;self.events.append('create');return '1'*64
    def inspect(self,*args,state):
        self.events.append(state)
        if self.fail==state:raise ValueError('profile-changed')
    def start_once(self,*args,**kw):
        self.starts+=1;self.events.append('start')
        if self.fail=='start':raise TimeoutError('lost-cli-result')
    def remove_stopped(self,*args):
        self.events.append('remove')
        if self.fail=='remove':raise ValueError('remove-outcome-unknown')
    def stop_owned_on_failure(self,*args):self.events.append('stop-exact-owned');return True


def verifier(crt,key,trust,domains,**kwargs):
    return dict(offlineChainVerified=True,keyMatches=True,liveEndpointVerified=False,
        certificateSha256=L.sha(crt),keySha256=L.sha(key),trustSha256=L.sha(trust),domains=list(domains),
        keyRetained=kwargs.get('existing_key')is not None)


class Lifecycle(unittest.TestCase):
    def setup_case(self,fail=None):
        contract=A.derive(**F.fixture());events=[];io=IO(contract,events);commands=Commands(events,fail)
        return contract,events,io,commands
    def run_case(self,contract,io,commands,verify=verifier,prior_key=None):
        return L.run(contract,authority=A,io=io,commands=commands,verify_certificate=verify,
            parent_action='2'*64,operation='3'*32,prior_key=prior_key)
    def test_exact_intent_before_storage_and_start_before_effect(self):
        contract,events,io,commands=self.setup_case();result=self.run_case(contract,io,commands)
        self.assertLess(events.index('intent.json'),events.index(('storage',L.BACKING_BYTES)))
        self.assertLess(events.index('start-intent.json'),events.index('start'))
        self.assertLess(events.index('remove'),events.index('storage-closed'))
        self.assertLess(events.index('storage-closed'),events.index('publish'))
        self.assertEqual((commands.creates,commands.starts),(1,1));self.assertTrue(result['nativeResourcesClosed'])
        self.assertFalse(result['liveEndpointVerified'])
    def test_ambiguous_start_is_not_replayed_or_removed(self):
        contract,events,io,commands=self.setup_case('start')
        with self.assertRaises(TimeoutError):self.run_case(contract,io,commands)
        self.assertEqual(commands.starts,1);self.assertNotIn('remove',events);self.assertFalse(io.published)
        self.assertTrue(io.records['uncertain.json']['externalActionMayHaveOccurred'])
        self.assertIn('stop-exact-owned',events)
        with self.assertRaises(ValueError):self.run_case(contract,io,commands)
        self.assertEqual(commands.starts,1)
    def test_changed_created_profile_never_starts(self):
        contract,events,io,commands=self.setup_case('created')
        with self.assertRaises(ValueError):self.run_case(contract,io,commands)
        self.assertEqual(commands.starts,0);self.assertFalse(io.records['uncertain.json']['externalActionMayHaveOccurred'])
    def test_changed_terminal_profile_never_captures_or_publishes(self):
        contract,events,io,commands=self.setup_case('exited-successfully')
        with self.assertRaises(ValueError):self.run_case(contract,io,commands)
        self.assertNotIn('capture',events);self.assertNotIn('remove',events);self.assertFalse(io.published)
    def test_invalid_key_trust_or_san_never_changes_public_pair(self):
        for reason in('key-mismatch','untrusted-chain','missing-san','expired'):
            contract,events,io,commands=self.setup_case()
            def refuse(*a,**kw):raise ValueError(reason)
            with self.assertRaises(ValueError):self.run_case(contract,io,commands,refuse)
            self.assertFalse(io.published);self.assertNotIn('storage-closed',events)
    def test_uncertain_cleanup_preserves_storage_and_prevents_publication(self):
        contract,events,io,commands=self.setup_case('remove')
        with self.assertRaises(ValueError):self.run_case(contract,io,commands)
        self.assertNotIn('storage-closed',events);self.assertFalse(io.published)
    def test_verifier_proof_cannot_describe_other_captured_inputs(self):
        for field in ('certificateSha256','keySha256','trustSha256','domains','keyRetained'):
            contract,events,io,commands=self.setup_case()
            def other(*args,**kwargs):
                value=verifier(*args,**kwargs);value[field]=[]if field=='domains'else True if field=='keyRetained'else'0'*64
                return value
            with self.subTest(field=field),self.assertRaises(ValueError):self.run_case(contract,io,commands,other)
            self.assertFalse(io.published);self.assertNotIn('storage-closed',events)
    def test_journal_failure_before_start_prevents_dns_effect(self):
        contract,events,io,commands=self.setup_case();io.fail='start-intent.json'
        with self.assertRaises(ValueError):self.run_case(contract,io,commands)
        self.assertEqual(commands.starts,0);self.assertFalse(io.published)
    def test_phase_changes_action_and_key_retention_is_mandatory(self):
        contract,events,io,commands=self.setup_case();first=L.action(contract,parent_action='2'*64,operation='3'*32)
        contract['phase']='renewal';contract['network']['name']='autosoft_outbound'
        self.assertNotEqual(first,L.action(contract,parent_action='2'*64,operation='3'*32))
        with self.assertRaises(ValueError):self.run_case(contract,io,commands,prior_key=b'other leaf key')
        self.assertFalse(io.published)
    def test_cli_is_command_scoped_fixed_ca_and_only_renewal_reuses_key(self):
        contract=A.derive(**F.fixture());argv=L.arguments(contract)
        self.assertEqual(argv[0],'run');self.assertEqual(argv[argv.index('--server')+1],L.SERVER)
        self.assertNotIn('--reuse-key',argv);contract['phase']='renewal'
        self.assertIn('--reuse-key',L.arguments(contract));self.assertIn('--no-random-sleep',L.arguments(contract))
    def test_provider_credentials_cannot_select_hooks_or_alternate_files(self):
        raw=b"GCE_PROJECT='fixture-project'\nGCE_SERVICE_ACCOUNT_FILE='/run/secrets/gcloud.json'\n"
        self.assertEqual(set(L.credentials('gcloud',raw)),L.ENV_KEYS['gcloud'])
        for modified in(raw+b"LEGO_DEPLOY_HOOK='command'\n",raw.replace(b'/run/secrets/gcloud.json',b'/etc/passwd'),
                raw.replace(b'fixture-project',b'$(command)'),raw+raw,raw.replace(b"'fixture-project'",b'fixture-project')):
            with self.assertRaises(ValueError):L.credentials('gcloud',modified)
    def test_output_census_rejects_traversal_and_extra_execution_material(self):
        contract,events,io,commands=self.setup_case();files=io.capture_state(256,L.MAX_STATE_BYTES)
        for name in('../outside','certificates/../../outside','hooks/run','/accounts/key','accounts//key'):
            changed=dict(files);changed[name]=b'bad'
            with self.assertRaises(ValueError):L.state(changed,contract)
    def test_output_census_enforces_individual_and_count_bounds(self):
        contract,events,io,commands=self.setup_case();files=io.capture_state(256,L.MAX_STATE_BYTES)
        files['accounts/oversized']=b'x'*(1048576+1)
        with self.assertRaises(ValueError):L.state(files,contract)
        files=io.capture_state(256,L.MAX_STATE_BYTES)
        files.update({'accounts/'+str(i):b'x'for i in range(256)})
        with self.assertRaises(ValueError):L.state(files,contract)


class RenderActions(unittest.TestCase):
    def test_selfsigned_digest_stays_byte_exact(self):
        raw=b'{"request":"fixture"}\n';worker='a'*64
        expected=Q.sha(b'company-render-v1:'+Q.sha(raw).encode()+b':'+worker.encode())
        self.assertEqual(W.action(Q,raw,worker),expected)
    def test_acme_action_binds_configuration_without_changing_record_format(self):
        raw=b'fixture';worker='a'*64
        first=W.action(Q,raw,worker,acme_inputs=b'{"certificate_mode":"route53"}')
        self.assertNotEqual(first,W.action(Q,raw,worker))
        self.assertNotEqual(first,W.action(Q,raw,worker,acme_inputs=b'{"certificate_mode":"gcloud"}'))
    def test_protected_configuration_selects_only_known_modes(self):
        args=F.fixture();cfg=json.loads(args['installation_raw']);request={'dataDir':'/srv/autosoft'}
        modules={'configuration':Q,'station':SimpleNamespace(read_protected=lambda path,maximum:A.canonical(cfg)),'acme_authority':A}
        actual=W.action_for_request(modules,request,b'fixture','a'*64)
        self.assertEqual(actual,W.action(Q,b'fixture','a'*64,acme_inputs=A.canonical(cfg)))
        cfg['certificate_mode']='arbitrary'
        with self.assertRaises(ValueError):W.action_for_request(modules,request,b'fixture','a'*64)
    def test_unqualified_initial_acme_is_refused_before_render_effects(self):
        request={'dataDir':'/srv/autosoft'};cfg={'certificate_mode':'route53'}
        modules={'station':SimpleNamespace(read_protected=lambda path,maximum:A.canonical(cfg))}
        with self.assertRaisesRegex(ValueError,'no qualified guarded ACME'):W.require_native_acme_readiness(modules,request)
        cfg['certificate_mode']='selfsigned';W.require_native_acme_readiness(modules,request)


if __name__=='__main__':unittest.main(verbosity=2)
