"""Versioned prerequisite parent flow; native cases use a private /etc namespace.

No RPMDB, package manager, real prerequisites, foundation or services are used.
"""
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);mod=importlib.util.module_from_spec(spec)
    sys.modules[name]=mod;spec.loader.exec_module(mod);return mod


T=load('parent_input_fixture',ROOT/'tests/test_company_prerequisite_inputs.py')
H=load('prerequisite_handoff_fixture',ROOT/'tests/test_company_foundation_handoff.py')


class PortableTests(unittest.TestCase):
    def setUp(self):
        self.case=T.Tests();self.case.setUp();self.stack=ExitStack();self.addCleanup(self.stack.close)
        self.addCleanup(self.case.tearDown)
        H.W.UNKNOWN.clear()
        for module in (H.W,H.F.W):
            for name,value in (('Path',PurePosixPath),('BASE',PurePosixPath('/opt/autosoft-company')),('COMPANY_FINGERPRINT','a'*64)):
                self.stack.enter_context(patch.object(module,name,value))

    def authenticated(self):
        self.stack.enter_context(patch.object(H.W,'PREREQUISITE_INPUTS',self.case.metadata))
        self.stack.enter_context(patch.object(H.W,'TRUSTED_CODE',{'company_prerequisite_runtime.py':{'sha256':self.case.backend}}))
        self.stack.enter_context(patch.object(H.W,'load_trusted',lambda:{'company_prerequisite_inputs.py':T.I,'company_prerequisites.py':T.P}))

    def test_legacy_metadata_absent_still_recognizes_only_legacy_prerequisite_action(self):
        f=H.Fixture(True);self.assertTrue(f.binding())
        old=f.state.records[f.old+'/prerequisites.intent']
        f.put(f.old+'/prerequisites.intent',old.replace(b'action=',b'action=0'))
        with self.assertRaises(H.W.FoundationUnavailable):f.binding()

    def test_profile_worker_refuses_old_v1_and_absent_prerequisite_stage(self):
        self.authenticated()
        for stages in (False,True):
            with self.assertRaises(H.W.FoundationUnavailable):H.Fixture(stages).binding()

    def test_profile_worker_accepts_exact_v2_action_without_relabeling_v1(self):
        self.authenticated();f=H.Fixture(True)
        request_sha=H.W.sha(H.W.canonical(f.request))
        action=T.I.action(self.case.metadata,request_sha256=request_sha,worker_sha256=H.WORKER,
            expected_backend_sha256=self.case.backend,prerequisites=T.P)
        old=H.W.sha(('prerequisites-v1:'+request_sha).encode())
        for name in ('prerequisites.intent','prerequisites.confirmed'):
            f.put(f.old+'/'+name,f.state.records[f.old+'/'+name].replace(old.encode(),action.encode()))
        confirmations=f.state.records[f.old+'/foundation.confirmed']+f.state.records[f.old+'/prerequisites.confirmed']
        complete=f.state.records[f.old+'/complete'].decode().splitlines()
        complete=[('manifest='+H.W.sha(confirmations)) if line.startswith('manifest=') else line for line in complete]
        f.put(f.old+'/complete',('\n'.join(complete)+'\n').encode())
        self.assertTrue(f.binding())

    def test_producer_selects_v2_only_when_authenticated_inputs_are_present(self):
        absent=T.B.assemble(ROOT,'a'*64,reader=lambda p:p.read_bytes())['company-install.sh']
        present=T.B.assemble(ROOT,'a'*64,reader=lambda p:p.read_bytes(),prerequisite_inputs=self.case.inputs,now=T.F.NOW)['company-install.sh']
        self.assertIn(b"local prerequisite_inputs='false'",absent)
        self.assertIn(b"local prerequisite_inputs='true'",present)
        self.assertIn(b'if [[ "$prerequisite_inputs" = true ]]; then\n    company_prerequisites_v2',present)
        self.assertLessEqual(len(present),32768)


CHILD=r'''import argparse,importlib.util,json,os,sys
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--prerequisite-action',action='store_true');p.add_argument('--prerequisite-readback',action='store_true');p.add_argument('--prerequisite-digest',action='store_true');p.add_argument('--request');p.add_argument('--worker-sha');p.add_argument('--parent',nargs=7);a=p.parse_args()
root=Path(__file__).parent;mode=(root/'mode').read_text()
if a.prerequisite_action:print('a'*64);raise SystemExit(0)
assert a.prerequisite_readback and a.prerequisite_digest
source=Path((root/'parent-source').read_text());spec=importlib.util.spec_from_file_location('exact_parent',source);P=importlib.util.module_from_spec(spec);sys.modules['exact_parent']=P;spec.loader.exec_module(P)
arguments=P.ParentInput.from_argv(a.parent)
with P.hold_parent(arguments) as held:
 held.check();assert not Path(P.BASE+'/sessions/'+arguments.session+'/prerequisites.confirmed').exists()
 count=len((root/'calls').read_text().splitlines()) if (root/'calls').exists() else 0
 with (root/'calls').open('a') as f:f.write(str(os.getppid())+'\n');f.flush();os.fsync(f.fileno())
 held.check()
if mode=='first-failure' or (mode=='second-failure' and count==1):raise SystemExit(73)
if mode=='malformed':print('not a digest')
elif mode=='mismatch' and count==1:print('c'*64)
else:print('b'*64)
'''


def namespace_case(directory,mode):
    root=Path(directory)
    assert sys.platform=='linux' and os.geteuid()==os.getegid()==0
    assert os.stat('/proc/self/ns/mnt').st_ino!=os.stat('/proc/1/ns/mnt').st_ino
    assert root.is_dir() and not root.is_symlink() and root.lstat().st_mode&0o777==0o700
    private_etc=root/'etc';private_etc.mkdir(mode=0o700)
    subprocess.run(['/usr/bin/mount','--bind',str(private_etc),'/etc'],check=True,timeout=10)
    inputs=root/'inputs';inputs.mkdir(mode=0o700)
    worker=root/'worker.py';worker.write_text(CHILD);worker.chmod(0o400)
    (root/'mode').write_text(mode);(root/'parent-source').write_text(str(ROOT/'scripts/installer_parent.py'))
    request=root/'request.json';request.write_text('{}\n');request.chmod(0o600)
    # The source functions are unchanged except their fixed observation root,
    # redirected into this protected synthetic case; company_entry is not run.
    source=(ROOT/'deploy/installer/company-install.sh').read_text()
    source=source.replace('# @EMBED_INSTALL_LOCK@',(ROOT/'scripts/install-lock.sh').read_text())
    assert source.endswith('company_entry "$@"\n')
    source=source.removesuffix('company_entry "$@"\n')
    source=source.replace('/opt/autosoft-company/bootstrap/prerequisites/observations-',str(inputs)+'/observations-')
    if mode=='missing-python':
        source+='\neval "$(declare -f _il_tool | sed \'1s/_il_tool/_original_il_tool/\')"\n_il_tool() { if [[ "$*" = "test -x /usr/bin/python3" ]]; then return 1; fi; _original_il_tool "$@"; }\n'
    source+='\ninstall_lock_initialize /etc/autosoft-install-admission\ninstall_lock_acquire /etc/autosoft-install-admission '+('d'*64)+' 10\n'
    source+='trap \'status=$?; trap - EXIT; install_lock_release || status=74; exit "$status"\' EXIT\n'
    if mode=='legacy-confirmed':
        source+='install_lock_stage "$IL_SESSION" prerequisites '+('e'*64)+' /usr/bin/true\ninstall_lock_confirm_stage "$IL_SESSION" prerequisites '+('e'*64)+' '+('f'*64)+'\n'
    source+='company_prerequisites_v2 "'+str(worker)+'" '+hashlib.sha256(worker.read_bytes()).hexdigest()+' "'+str(request)+'" '+('d'*64)+'\n'
    script=root/'case.sh';script.write_text(source);script.chmod(0o400)
    result=subprocess.run(['/bin/bash','--noprofile','--norc',str(script)],capture_output=True,timeout=30,
        env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',LANG='C',HOME='/',TZ='UTC'))
    assert len(result.stdout)<4096 and len(result.stderr)<65536
    sessions=list((private_etc/'autosoft-install-admission/sessions').iterdir());assert len(sessions)==1
    session=sessions[0]
    report=dict(exitCode=result.returncode,stderr=result.stderr.decode(),session=session.name,
        records={p.name:p.read_text() for p in session.iterdir()},
        calls=(root/'calls').read_text().splitlines() if (root/'calls').exists() else [],
        observations={str(p.relative_to(inputs)):dict(text=p.read_text(),mode=p.lstat().st_mode&0o777)
            for d in inputs.iterdir() for p in d.iterdir()})
    (root/'report.json').write_text(json.dumps(report))


NATIVE=sys.platform=='linux' and getattr(os,'geteuid',lambda:-1)()==0 and bool(os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT'))


@unittest.skipUnless(NATIVE,'requires protected root Linux test namespace')
class NativeTests(unittest.TestCase):
    def run_case(self,mode):
        base=Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT']).resolve(strict=True)
        self.assertEqual(base.lstat().st_uid,0);self.assertEqual(base.lstat().st_mode&0o777,0o700)
        with tempfile.TemporaryDirectory(prefix='prerequisite-parent-',dir=base) as directory:
            result=subprocess.run(['/usr/bin/unshare','--mount','--propagation','private','--',
                '/usr/bin/python3.12','-I','-B',str(Path(__file__).resolve()),'--namespace-case',directory,mode],
                capture_output=True,timeout=45)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            return json.loads((Path(directory)/'report.json').read_bytes())

    def test_two_real_parent_readbacks_precede_confirmation(self):
        r=self.run_case('matching');self.assertEqual(r['exitCode'],0,r['stderr'])
        self.assertEqual(len(r['calls']),2);self.assertEqual(r['calls'][0],r['calls'][1])
        self.assertIn('action='+'a'*64+'\n',r['records']['prerequisites.confirmed'])
        self.assertIn('outcome='+'b'*64+'\n',r['records']['prerequisites.confirmed'])
        self.assertNotIn('complete',r['records']);self.assertEqual(len(r['observations']),2)
        self.assertTrue(all(row==dict(text='b'*64+'\n',mode=0o600) for row in r['observations'].values()))

    def test_mismatched_fresh_readback_retains_unconfirmed_intent(self):
        r=self.run_case('mismatch');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual(len(r['calls']),2);self.assertNotIn('prerequisites.confirmed',r['records'])
        self.assertIn('prerequisite_readbacks_differ',r['stderr'])

    def test_second_failure_does_not_confirm_first_success(self):
        r=self.run_case('second-failure');self.assertEqual(r['exitCode'],73)
        self.assertEqual(len(r['calls']),2);self.assertNotIn('prerequisites.confirmed',r['records'])

    def test_first_failure_does_not_run_verification(self):
        r=self.run_case('first-failure');self.assertEqual(r['exitCode'],73)
        self.assertEqual(len(r['calls']),1);self.assertNotIn('prerequisites.confirmed',r['records'])
        self.assertEqual(len(r['observations']),1)

    def test_malformed_first_output_does_not_confirm(self):
        r=self.run_case('malformed');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual(len(r['calls']),1);self.assertNotIn('prerequisites.confirmed',r['records'])

    def test_missing_python_is_explicitly_blocked_without_package_fallback(self):
        r=self.run_case('missing-python');self.assertNotEqual(r['exitCode'],0)
        self.assertIn('supported_prerequisite_bootstrap_required',r['stderr'])
        self.assertEqual(r['calls'],[]);self.assertEqual(r['observations'],{})
        self.assertEqual(set(r['records']),{'intent'})

    def test_existing_v1_confirmation_cannot_be_reused_as_v2(self):
        r=self.run_case('legacy-confirmed');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual(r['calls'],[])
        self.assertIn('action='+'e'*64+'\n',r['records']['prerequisites.confirmed'])
        self.assertNotIn('action='+'a'*64+'\n',r['records']['prerequisites.confirmed'])


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--namespace-case':namespace_case(sys.argv[2],sys.argv[3])
    else:unittest.main()
