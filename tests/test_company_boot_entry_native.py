"""Nine original-parent stages; all service and unit effects are synthetic.

Each case uses its own private /etc and /opt mount namespace. No host service
or real package is started, stopped, enabled, installed or rebooted.
"""
import importlib.util,json,os,stat,subprocess,sys,unittest,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('boot_public_parent_fixture',ROOT/'tests/test_company_public_entry_native.py')
P=importlib.util.module_from_spec(s);s.loader.exec_module(P)

def worker(mode):
    raw=P.worker(mode).decode()
    replacements={
        "'company-public-services':'1'*64}":"'company-public-services':'1'*64,'company-boot-persistence':'2'*64}",
        "'company-public-services':'0'*64}":"'company-public-services':'0'*64,'company-boot-persistence':'3'*64}",
        'stage=a.stage or (':"stage=a.stage or ('company-boot-persistence' if 'boot-persistence' in a.command else ",
        "'public-services-action'):":"'public-services-action','boot-persistence-action'):",
        "'activate-public-services'):":"'activate-public-services','enable-boot-persistence'):",
        "'company-public-services'):":"'company-public-services','company-boot-persistence'):",
        " if MODE=='public-child-failure'":" if MODE=='boot-child-failure' and stage=='company-boot-persistence':raise SystemExit(27)\n if MODE=='public-child-failure'",
        " if MODE=='public-verifier-failure'":" if MODE=='boot-verifier-failure' and stage=='company-boot-persistence':raise SystemExit(28)\n if MODE=='public-verifier-failure'",
        " session='s-XXXXXXXXXXXX'":" session='s-XXXXXXXXXXXX' if MODE=='stale-boot-confirmation' and stage=='company-boot-persistence' else 's-XXXXXXXXXXXX'",
        " magic='public-services-verified-v1'":" magic='boot-persistence-verified-v1' if stage=='company-boot-persistence' else 'public-services-verified-v1'",
    }
    for before,after in replacements.items():
        assert before in raw,before;raw=raw.replace(before,after)
    raw='BOOT_PERSISTENCE_ENABLED = True\n'+raw
    compile(raw,'<explicit synthetic boot effect worker>','exec');return raw.encode()

@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'actual Linux root required')
class BootEntry(unittest.TestCase):
    def run_case(self,mode):
        base=Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT']);assert base.is_absolute()and base.resolve()==base
        for path in(base,*base.parents):
            s=path.lstat();assert stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and not s.st_mode&0o022
        case=base/uuid.uuid4().hex;case.mkdir(mode=0o700)
        result=subprocess.run(['/usr/bin/unshare','--mount','--propagation','private','/usr/bin/python3','-I','-B',__file__,'--fixture',mode,str(case)],stdin=subprocess.DEVNULL,capture_output=True,timeout=210)
        self.assertEqual(result.returncode,0,result.stderr.decode());return json.loads((case/'report.json').read_text())
    def test_nine_confirmations_share_original_live_parent(self):
        r=self.run_case('success');self.assertEqual(r['exitCode'],0,r['stderr'])
        self.assertEqual((r['sessions'],r['confirmed'],r['completed'],r['executed']),(1,9,1,9))
        self.assertEqual(len(r['effectSessions']),1);self.assertIn('Guarded boot persistence verified',r['stdout'])
        self.assertIn('Reboot acceptance, operational timers',r['stdout'])
    def test_unconfirmed_public_readback_cannot_enable_boot(self):
        r=self.run_case('public-verifier-failure');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual((r['confirmed'],r['completed'],r['executed']),(7,0,8))
    def test_uncertain_boot_enablement_is_preserved_and_not_replayed(self):
        r=self.run_case('boot-child-failure');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual((r['confirmed'],r['completed'],r['executed']),(8,0,9))
        self.assertNotEqual(r['retryExit'],0);self.assertEqual((r['retrySessions'],r['retryEffects']),(1,9))
    def test_boot_readback_failure_cannot_complete(self):
        r=self.run_case('boot-verifier-failure');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual((r['confirmed'],r['completed'],r['executed']),(8,0,9))
    def test_stale_boot_confirmation_cannot_complete(self):
        r=self.run_case('stale-boot-confirmation');self.assertNotEqual(r['exitCode'],0)
        self.assertEqual((r['confirmed'],r['completed'],r['executed']),(8,0,9))

if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--fixture':P.Q.O.fixture(sys.argv[2],sys.argv[3],worker_factory=worker,public_services=True,boot_persistence=True)
    else:unittest.main(verbosity=2)
