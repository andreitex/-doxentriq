"""Actual eight-stage Bash parent with explicit synthetic service effects.

Each fixture privately mounts its own /etc and /opt. No Docker or host service
is started; the original parent parser/locks/confirmations are exercised.
"""
import importlib.util,json,os,stat,subprocess,sys,unittest,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('public_quota_entry_fixture',ROOT/'tests/test_company_quota_entry_native.py')
Q=importlib.util.module_from_spec(spec);spec.loader.exec_module(Q)
def worker(mode):
    raw=Q.worker(mode).decode()
    replacements={
        "'company-private-quota':'8'*64}":"'company-private-quota':'8'*64,'company-public-services':'1'*64}",
        "'company-private-quota':'9'*64}":"'company-private-quota':'9'*64,'company-public-services':'0'*64}",
        'stage=a.stage or (':"stage=a.stage or ('company-public-services' if 'public-services' in a.command else ",
        "'quota-action'):":"'quota-action','public-services-action'):",
        "'activate-private-quota'):":"'activate-private-quota','activate-public-services'):",
        "'company-private-quota'):":"'company-private-quota','company-public-services'):",
        " if MODE=='quota-child-failure'":" if MODE=='public-child-failure' and stage=='company-public-services':raise SystemExit(25)\n if MODE=='quota-child-failure'",
        " if MODE=='quota-verifier-failure'":" if MODE=='public-verifier-failure' and stage=='company-public-services':raise SystemExit(26)\n if MODE=='quota-verifier-failure'",
        " session='s-XXXXXXXXXXXX'":" session='s-XXXXXXXXXXXX' if MODE=='stale-public-confirmation' and stage=='company-public-services' else 's-XXXXXXXXXXXX'",
        " magic='private-quota-verified-v1'":" magic='public-services-verified-v1' if stage=='company-public-services' else 'private-quota-verified-v1'",
    }
    for before,after in replacements.items():
        assert before in raw,before;raw=raw.replace(before,after)
    raw='PUBLIC_SERVICES_ENABLED = True\n'+raw
    compile(raw,'<explicit synthetic public effect worker>','exec');return raw.encode()

@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'actual Linux root required')
class PublicEntry(unittest.TestCase):
    def run_case(self,mode):
        base=Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT']);assert base.is_absolute()and base.resolve()==base
        for path in(base,*base.parents):
            s=path.lstat();assert stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and not s.st_mode&0o022
        case=base/uuid.uuid4().hex;case.mkdir(mode=0o700)
        result=subprocess.run(['/usr/bin/unshare','--mount','--propagation','private','/usr/bin/python3','-I','-B',__file__,'--fixture',mode,str(case)],stdin=subprocess.DEVNULL,capture_output=True,timeout=210)
        self.assertEqual(result.returncode,0,result.stderr.decode());return json.loads((case/'report.json').read_text())
    def test_eight_confirmations_share_original_live_parent(self):
        r=self.run_case('success');self.assertEqual(r['exitCode'],0,r['stderr'])
        self.assertEqual((r['sessions'],r['confirmed'],r['completed'],r['executed']),(1,8,1,8))
        self.assertEqual(len(r['effectSessions']),1);self.assertIn('Local services and HTTPS verified',r['stdout'])
        self.assertIn('Client access, operational timers',r['stdout'])
    def test_unconfirmed_quota_never_starts_public_services(self):
        r=self.run_case('quota-verifier-failure');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual((r['confirmed'],r['completed'],r['executed']),(6,0,7))
    def test_uncertain_public_start_is_preserved_and_not_replayed(self):
        r=self.run_case('public-child-failure');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual((r['confirmed'],r['completed'],r['executed']),(7,0,8))
        self.assertNotEqual(r['retryExit'],0);self.assertEqual((r['retrySessions'],r['retryEffects']),(1,8))
    def test_public_readback_failure_cannot_complete(self):
        r=self.run_case('public-verifier-failure');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual((r['confirmed'],r['completed'],r['executed']),(7,0,8))
    def test_stale_public_confirmation_cannot_complete(self):
        r=self.run_case('stale-public-confirmation');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual((r['confirmed'],r['completed'],r['executed']),(7,0,8))
if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--fixture':Q.O.fixture(sys.argv[2],sys.argv[3],worker_factory=worker,public_services=True)
    else:unittest.main(verbosity=2)
