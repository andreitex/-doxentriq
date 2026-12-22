"""Company-v2 current prerequisite binding; all package effects are synthetic."""
from contextlib import contextmanager, ExitStack
import importlib.util
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import types
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);mod=importlib.util.module_from_spec(spec)
    sys.modules[name]=mod;spec.loader.exec_module(mod);return mod

T=load('phase_prerequisite_inputs',ROOT/'tests/test_company_prerequisite_inputs.py')
F=load('phase_foundation_fixture',ROOT/'tests/test_company_foundation.py')
N=load('phase_parent_records',ROOT/'scripts/installer_parent.py')
I,P,R=T.I,T.P,T.R

class HeldParent:
    def __init__(self,arguments,files):
        self.arguments,self.files=arguments,files;self.checks=0;self.failed=False
    def check(self):
        self.checks+=1
        if self.failed:raise ValueError('lost original held parent')

class Tests(unittest.TestCase):
    def setUp(self):
        self.case=T.Tests();self.case.setUp();self.addCleanup(self.case.tearDown)
        self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.stack.enter_context(self.case.filesystem())
        self.previous=I.readback(**self.case.readback_args())
        self.outcome=P.sha(P.canonical(self.previous))
        self.arguments=types.SimpleNamespace(session='s-ABCDEFGHIJKL',stage='foundation',request=self.case.request_sha,
            action=P.sha(('foundation-v1:'+self.case.request_sha+':'+self.case.worker_sha).encode()),validate=lambda:None)
        self.parent_module=types.SimpleNamespace(HeldParent=HeldParent,BASE=N.BASE,record=N.record)
        self.root=N.BASE+'/sessions/'+self.arguments.session
        action=self.case.parent.action
        def row(title,**fields):return (title+'\n'+''.join(key+'='+value+'\n'for key,value in fields.items())).encode()
        self.parent=HeldParent(self.arguments,{
            self.root+'/prerequisites.intent':(1,None,row('install-stage-v1',session=self.arguments.session,stage='prerequisites',action=action,closed='true')),
            self.root+'/prerequisites.confirmed':(2,None,row('install-stage-confirmed-v1',session=self.arguments.session,stage='prerequisites',action=action,outcome=self.outcome,independently_confirmed='true'))})

    def args(self):
        return dict(**self.case.action_args(),parent_input=self.arguments,parent=self.parent,parent_module=self.parent_module)

    def current(self,**overrides):
        arguments=dict(**self.args(),runtime=R,station=self.case.fixture.station,
            platform_observer=self.case.fixture.platform,clock=lambda:T.F.NOW)
        arguments.update(overrides)
        return I.confirmed_current(self.case.metadata,**arguments)

    def alter(self,name,old,new):
        path=self.root+'/'+name;fd,info,raw=self.parent.files[path]
        self.parent.files[path]=fd,info,raw.replace(old.encode(),new.encode())

    def test_prior_confirmation_requires_a_fresh_equal_measurement(self):
        prior=I.confirmed_record(self.case.metadata,**self.args())
        self.assertFalse(prior['freshReadbackMatched'])
        current=self.current()
        self.assertTrue(current['freshReadbackMatched']);self.assertFalse(current['applyAuthorized'])
        self.assertEqual(current['observationSha256'],self.outcome)
        self.assertGreater(self.parent.checks,10)
        with self.assertRaises(TypeError):current['freshReadbackMatched']=False

    def test_current_database_or_executable_drift_cannot_reuse_confirmation(self):
        for path in (R.DATABASE+'/rpmdb.sqlite','/usr/bin/python3.12'):
            with self.subTest(path=path):
                node=self.case.fixture.fs.nodes[path];old=node['data'];node['data']=b'different current bytes'
                try:
                    with self.assertRaises(ValueError):self.current()
                finally:node['data']=old

    def test_expired_profile_or_lost_original_parent_fails(self):
        with self.assertRaises(ValueError):self.current(clock=lambda:T.F.NOW+90000)
        self.parent.failed=True
        with self.assertRaises(ValueError):self.current()

    def test_missing_and_v1_records_fail_before_measurement(self):
        missing=self.parent.files.pop(self.root+'/prerequisites.confirmed')
        with self.assertRaises(ValueError):self.current()
        self.parent.files[self.root+'/prerequisites.confirmed']=missing
        legacy=P.sha(('prerequisites-v1:'+self.case.request_sha).encode())
        for name in ('prerequisites.intent','prerequisites.confirmed'):
            self.alter(name,self.case.parent.action,legacy)
        with self.assertRaises(ValueError):self.current()

    def test_wrong_outcome_or_record_session_is_not_reinterpreted(self):
        self.alter('prerequisites.confirmed',self.outcome,'d'*64)
        with self.assertRaises(ValueError):self.current()
        self.alter('prerequisites.confirmed','d'*64,self.outcome)
        self.alter('prerequisites.intent',self.arguments.session,'s-MNOPQRSTUVWX')
        with self.assertRaises(ValueError):self.current()

    def test_original_foundation_parent_identity_and_exact_action_required(self):
        with self.assertRaises(ValueError):self.current(parent=types.SimpleNamespace(**self.parent.__dict__))
        self.arguments.action='a'*64
        with self.assertRaises(ValueError):self.current()

    def test_phase_constants_only_accept_current_proof_and_exact_command(self):
        command=['/bin/bash','--noprofile','--norc','-c','signed-body\ncompany_packages_v2_phase "$@"\n','company-foundation']+['fixed']*7
        current=self.current();bound=I.bind_phase(command,current,prerequisites=P)
        self.assertTrue(bound[4].startswith("DOXENTRIQ_NOOP_PREREQUISITE_ACTION='"+self.case.parent.action+"'\n"))
        self.assertIn("DOXENTRIQ_NOOP_PREREQUISITE_OBSERVATION='"+self.outcome+"'\n",bound[4])
        self.assertEqual(command[4],'signed-body\ncompany_packages_v2_phase "$@"\n')
        for proof in (dict(current),I.confirmed_record(self.case.metadata,**self.args())):
            with self.assertRaises(ValueError):I.bind_phase(command,proof,prerequisites=P)
        command[4]=command[4].replace('packages_v2','packages')
        with self.assertRaises(ValueError):I.bind_phase(command,current,prerequisites=P)

    def harness(self,metadata=True):
        h=F.Harness();worker=F.W
        for name,value in (('Path',PurePosixPath),('BASE',PurePosixPath('/opt/autosoft-company')),('COMPANY_FINGERPRINT','a'*64),
            ('PREREQUISITE_INPUTS',self.case.metadata if metadata else None),
            ('TRUSTED_CODE',{'company_prerequisite_runtime.py':{'sha256':self.case.backend}})):
            self.stack.enter_context(patch.object(worker,name,value))
        self.stack.enter_context(patch.object(worker,'host_bindings',return_value=({'scope':'COMPANY_ENGINE_EXECUTION_INPUTS_V2_ONLY'},{})))
        @contextmanager
        def hold(arguments):
            self.assertIs(arguments,self.arguments);yield self.parent;self.parent.check()
        self.parent_module.hold_parent=hold
        h.modules.update({'installer_parent.py':self.parent_module,'company_prerequisites.py':P,'company_prerequisite_runtime.py':R,
            'company_prerequisite_inputs.py':types.SimpleNamespace(confirmed_record=I.confirmed_record,bind_phase=I.bind_phase,
                confirmed_current=lambda *a,**kw:I.confirmed_current(*a,**kw,clock=lambda:T.F.NOW)),
            'company_native_station.py':self.case.fixture.station})
        self.case.fixture.station.UNRELEASED=[]
        h.modules['company_host_package_runtime.py'].held_platform=self.case.fixture.platform
        @contextmanager
        def inputs(*args):yield 'packages_v2',lambda command:command,lambda:None
        self.stack.enter_context(patch.object(worker,'package_inputs',inputs))
        return h,worker.Worker(h.modules,h.state,h.runner,output_guard=h.output_guard)

    def test_missing_profile_blocks_worker_before_any_evidence_or_runner_write(self):
        h,worker=self.harness(metadata=False)
        with self.assertRaises(F.W.FoundationUnavailable):worker.run(self.case.request,self.arguments,worker_sha256=self.case.worker_sha)
        self.assertFalse(h.state.events);self.assertFalse(any(type(e)is tuple and e[0]=='phase'for e in h.events))

    def test_stale_current_measurement_blocks_worker_before_effects(self):
        h,worker=self.harness();self.case.fixture.fs.nodes[R.DATABASE+'/rpmdb.sqlite']['data']=b'changed'
        with self.assertRaises(ValueError):worker.run(self.case.request,self.arguments,worker_sha256=self.case.worker_sha)
        self.assertFalse(h.state.events)

    def test_worker_binds_live_proof_into_signed_phase_before_runner(self):
        h,worker=self.harness();calls=[]
        class StopBeforeEffects(Exception):pass
        def run(command,timeout):calls.append(command);raise StopBeforeEffects()
        worker.runner=types.SimpleNamespace(run=run)
        with self.assertRaises(StopBeforeEffects):worker.run(self.case.request,self.arguments,worker_sha256=self.case.worker_sha)
        self.assertEqual(len(calls),1)
        self.assertIn("DOXENTRIQ_NOOP_PREREQUISITE_OBSERVATION='"+self.outcome+"'",calls[0][4])
        self.assertTrue(calls[0][4].endswith('\ncompany_packages_v2_phase "$@"\n'))

    def test_post_install_verification_requires_prior_record_without_stale_baseline_readback(self):
        h,worker=self.harness();self.case.fixture.fs.nodes[R.DATABASE+'/rpmdb.sqlite']['data']=b'legitimate post-install database'
        worker.verified_measurement=lambda *args:{'actualEngineReadback':'synthetic verified final host'}
        result=worker.run(self.case.request,self.arguments,worker_sha256=self.case.worker_sha,verify=True)
        self.assertEqual(result['actualEngineReadback'],'synthetic verified final host')


@unittest.skipUnless(os.name=='posix','Native Bash helper behavior requires Linux; no package manager is executed')
class NativeShellTests(unittest.TestCase):
    def run_shell(self,body,authenticated=True):
        source=(ROOT/'scripts/install.sh').read_text()
        helpers=source[source.index('company_noop_prerequisites_check() {'):source.index('company_packages_v2_phase() {')]
        script='set -euo pipefail\ndie() { printf "%s\\n" "$*" >&2; exit 74; }\n'
        script+='dnf() { printf "ARG=%s\\n" "$@"; }\n'+helpers
        if authenticated:script+="DOXENTRIQ_NOOP_PREREQUISITE_ACTION='"+'a'*64+"'\nDOXENTRIQ_NOOP_PREREQUISITE_OBSERVATION='"+'b'*64+"'\n"
        return subprocess.run(['/bin/bash','--noprofile','--norc','-c',script+body],env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},capture_output=True,text=True,timeout=10)

    def test_no_proof_or_wrong_count_never_calls_package_manager(self):
        for body,proof in [('company_engine_offline_install a b c d',False),('company_engine_offline_install a b c',True)]:
            result=self.run_shell(body,proof);self.assertEqual(result.returncode,74);self.assertNotIn('ARG=',result.stdout)

    def test_local_four_archives_disable_all_repositories_and_preserve_paths(self):
        result=self.run_shell("company_engine_offline_install '/fixed/one.rpm' '/fixed/two.rpm' '/fixed/three.rpm' '/fixed/four.rpm'")
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout.splitlines(),['ARG='+arg for arg in ['--noplugins','--disablerepo=*','--setopt=cacheonly=True','install','-y',
            '--setopt=install_weak_deps=False','--setopt=localpkg_gpgcheck=True','/fixed/one.rpm','/fixed/two.rpm','/fixed/three.rpm','/fixed/four.rpm']])

if __name__=='__main__':unittest.main()
