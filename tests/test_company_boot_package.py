"""Producer and pre-execution boot bindings; synthetic catalogs only."""
import ast,base64,copy,hashlib,importlib.util,json,re,sys,textwrap,unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,ROOT/path);m=importlib.util.module_from_spec(s);sys.modules[name]=m;s.loader.exec_module(m);return m
T=load('boot_runtime_fixture','tests/test_company_boot_runtime.py');B=T.B
G=load('boot_guided_fixture','tests/test_company_guided_package.py')
E=load('boot_parent_fixture','tests/test_company_boot_entry_native.py')

def parsed_unit(raw,value):
    # Execute the actual entry's inert parser/template check, before it reads
    # or executes any source. Filesystem admission is tested separately.
    shell=(ROOT/'scripts/autosoft.sh').read_text()
    snippet=shell.split("    prefix=b'# DOXENTRIQ_BOOT_BINDING='",1)[1].split("    pin=value['modules']['runtime']",1)[0]
    snippet="    prefix=b'# DOXENTRIQ_BOOT_BINDING='"+snippet
    scope=dict(unit=raw,data=value['dataDir'],root=value['installRoot'],base64=base64,json=json,re=re,
        canonical=B.canonical,require=B.require)
    def pairs(rows):
        result={}
        for key,v in rows:B.require(key not in result);result[key]=v
        return result
    scope['pairs']=pairs
    exec(compile(textwrap.dedent(snippet),'<actual inert boot parser>','exec'),scope)
    return B.validate(scope['value'])

class Binding(unittest.TestCase):
    def test_exact_unit_parser_agrees_with_producer_and_escaped_mount(self):
        for path in('/srv/data','/srv/doxentriq-data'):
            value,_=T.fixture();value['dataDir']=path;value['installRoot']=path+'/company/host-releases/install-'+'a'*32
            self.assertEqual(parsed_unit(B.unit(value),value),value)
    def test_valid_comment_cannot_hide_modified_command_or_extra_directive(self):
        value,_=T.fixture();raw=B.unit(value)
        for changed in(raw.replace(b' boot-start\n',b' status\n'),raw+b'ExecStart=/bin/false\n',raw.replace(b'Type=oneshot',b'Type=simple')):
            with self.assertRaises(ValueError):parsed_unit(changed,value)
    def test_duplicate_or_unknown_binding_fields_refused(self):
        value,_=T.fixture();raw=B.unit(value);tail=raw.split(b'\n',1)[1]
        duplicate=B.canonical(value).replace(b'{',b'{"schemaVersion":1,',1)
        with self.assertRaises(ValueError):parsed_unit(B.MARKER+base64.b64encode(duplicate)+b'\n'+tail,value)
        unknown=copy.deepcopy(value);unknown['unexpected']='caller command'
        with self.assertRaises(ValueError):parsed_unit(B.MARKER+base64.b64encode(B.canonical(unknown))+b'\n'+tail,value)
    def test_rotated_certificate_or_credential_refuses_before_native_transport(self):
        for changed in B.READS:
            value,_=T.fixture();files={};source=value['dataDir']+'/company/source-releases/'+value['releaseSha256']+'/source'
            for name,file in B.MODULES.items():
                raw=b'# trusted fixture helper; no native operations\n';files[source+'/deploy/installer/'+file]=raw
                value['modules'][name]=dict(bytes=len(raw),sha256=B.sha(raw))
            for name in B.READS:
                raw=b'protected-fixture-value';files[value['dataDir']+'/'+name]=raw
                value['inputs'][name]=dict(bytes=len(raw),sha256=B.sha(raw))
            files[value['dataDir']+'/'+changed]=b'changed-protected-fixture-value'
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                B.entry('boot-start',value,lambda p,m:files[p],lambda:None)

class Producer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with G.clean_modules():cls.records=G.B.assemble(ROOT,'a'*64,reader=G.reader,host_catalogs={'engine':G.catalog()},public_services=True,boot_persistence=True)
    def test_exact_worker_and_original_parent_delivery_with_existing_caps(self):
        worker=self.records['company-native-retention.py'];companion=self.records['company-private-quota.sh'];guided=self.records['company-guided-private.sh']
        self.assertIn(b'BOOT_PERSISTENCE_ENABLED = True\n',worker)
        self.assertIn(b'--retain-render-initialize-start-and-enable-boot',companion)
        self.assertIn(b'--recover-boot-persistence',guided);self.assertIn(b'stages=9\\n',guided)
        self.assertEqual(companion.count(b'install_lock_complete "$session"'),1)
        self.assertLess(companion.index(b'_ci_step company-public-services'),companion.index(b'_ci_step company-boot-persistence'))
        self.assertLessEqual(len(worker),2*1024**2);self.assertLessEqual(len(companion),32768)
        self.assertIn(hashlib.sha256(worker).hexdigest().encode(),companion)
        self.assertNotIn(b'installation.complete',companion);self.assertNotIn(b'systemctl restart',companion)
        tree=ast.parse(worker);package=next(ast.literal_eval(n.value)for n in tree.body if isinstance(n,ast.Assign)and isinstance(n.targets[0],ast.Name)and n.targets[0].id=='PACKAGE')
        for name in('boot_runtime','boot_worker'):
            self.assertEqual(base64.b64decode(package['programs'][name]['base64']),G.reader(ROOT/('deploy/installer/company_'+name+'.py'),131072))
    def test_boot_cannot_be_enabled_without_public_predecessor(self):
        with G.clean_modules(),self.assertRaises(ValueError):G.B.assemble(ROOT,'a'*64,reader=G.reader,host_catalogs={'engine':G.catalog()},boot_persistence=True)
    def test_nine_stage_synthetic_worker_is_executable_and_all_modes_bind(self):
        for mode in('success','public-verifier-failure','boot-child-failure','boot-verifier-failure','stale-boot-confirmation'):
            raw=E.worker(mode);compile(raw,'<synthetic nine-stage worker>','exec')
            self.assertIn(b"'company-boot-persistence'",raw)

if __name__=='__main__':unittest.main(verbosity=2)
