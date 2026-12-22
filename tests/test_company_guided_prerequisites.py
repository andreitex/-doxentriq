"""Versioned guided prerequisite delivery; synthetic profiles, never host admission."""
from contextlib import ExitStack, redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
ENV=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME='/',LANG='C',LC_ALL='C',TZ='UTC')

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec)
    sys.modules[name]=m;spec.loader.exec_module(m);return m

T=load('guided_prerequisite_fixture',ROOT/'tests/test_company_prerequisite_inputs.py')
G=load('guided_prerequisite_catalog_fixture',ROOT/'tests/test_company_guided_package.py')
I=load('guided_prerequisite_intake',ROOT/'deploy/installer/company_request_intake.py')

def catalog():
    value=json.loads(G.catalog());value['profiles'][0]['platform']=dict(T.F.PLATFORM)
    return G.C.canonical(value)

def records(fixture,*,defaults=None,key=None,fingerprint='a'*64):
    with G.clean_modules():
        return G.B.assemble(ROOT,fingerprint,reader=G.reader,host_catalogs={'engine':catalog()},
            prerequisite_inputs=fixture.inputs,now=T.F.NOW,intake_defaults=defaults,public_key=key)

class PortableTests(unittest.TestCase):
    def setUp(self):
        self.f=T.Tests();self.f.setUp();self.addCleanup(self.f.tearDown)
        self.records=records(self.f)
        self.foundation=I.foundation_delivery_data(self.records['company_install.py'])
        self.extra=I.prerequisite_files(self.foundation)

    def synthetic_intake(self):
        # These three synthetic bytes are never executed. Native cases below
        # compose the real intake/defaults/key and exercise its read-only entry.
        value=dict(self.records)
        for name in set(I.FILES)-set(value):value[name]=('synthetic '+name).encode()
        value['guided-delivery.txt']=I.delivery_receipt(value,foundation=self.foundation)
        return value

    def test_actual_guided_producer_preserves_original_metadata_and_two_data_files(self):
        self.assertEqual(self.foundation.PREREQUISITE_INPUTS,self.f.metadata)
        self.assertEqual(len(self.extra),2)
        for name,row in self.extra.items():
            self.assertEqual(G.B.pin(self.records[name]),row)
            self.assertIn(('  _gp_file '+name+' '+row['sha256']+' '+str(row['bytes'])).encode(),self.records['company-guided-private.sh'])
        self.assertIn(b"local prerequisite_inputs='true'",self.records['company-install.sh'])
        self.assertIn(b'if [[ "$prerequisite_inputs" = true ]]; then\n    company_prerequisites_v2',self.records['company-install.sh'])
        self.assertIn(I.sha(self.records['company_install.py']).encode(),self.records['company-install.sh'])
        self.assertIn(b'planning=("$GP_PACKAGE/company_install.py" --handoff-action)',self.records['company-guided-private.sh'])

    def test_catalog_must_include_exact_prerequisite_platform(self):
        with G.clean_modules(),self.assertRaisesRegex(ValueError,'engine profile matches the prerequisite platform'):
            G.B.assemble(ROOT,'a'*64,reader=G.reader,host_catalogs={'engine':G.catalog()},
                prerequisite_inputs=self.f.inputs,now=T.F.NOW)

    def test_rocky9_emits_fixed_versioned_worker_paths_before_hashing(self):
        fixture = self.f.fixture
        fixture.rocky9_profile()
        profile, companion = I.canonical(fixture.value), I.canonical(fixture.snapshot)
        target = fixture.value['platform']
        inputs = dict(profile=profile, snapshot=companion, expected_profile_sha256=I.sha(profile),
                      expected_snapshot_sha256=I.sha(companion), expected_platform=target)
        engine = json.loads(catalog())
        engine['profiles'][0]['platform'] = target
        for package in engine['profiles'][0]['packages']:
            package['version'] = package['version'].replace('.el10', '.el9')
        intake = load('rocky9_intake_fixture', ROOT/'tests/test_company_request_intake.py')
        runtime = load('rocky9_artifact_fixture', ROOT/'tests/test_company_runtime_artifact.py')
        descriptor = dict(runtime.descriptor(), platform=target, issuedAt=T.F.NOW-1, expiresAt=T.F.NOW+600)
        raw = runtime.A.canonical(descriptor)
        defaults = dict(json.loads(intake.DEFAULTS), **runtime.request())
        with G.clean_modules():
            records = G.B.assemble(ROOT, intake.FINGERPRINT, reader=G.reader,
                host_catalogs={'engine': G.C.canonical(engine)}, prerequisite_inputs=inputs, now=T.F.NOW,
                intake_defaults=I.canonical(defaults), public_key=intake.PUBLIC,
                runtime_artifact=dict(raw=raw, expected_sha256=I.sha(raw)), public_services=True, boot_persistence=True)
        parent = records['company-guided-private.sh']
        for name in ('company-install.sh','company-prepare.sh','company-private-quota.sh','company-guided-private.sh'):
            with self.subTest(entry=name):
                shell = records[name]
                self.assertIn(b'/usr/bin/python3.12 -I -B ', shell)
                self.assertNotIn(b'/usr/bin/python3', shell.replace(b'/usr/bin/python3.12', b''))
                self.assertNotIn(b'/usr/bin/python3.12', self.records[name])
                if shell != parent:
                    self.assertIn(I.sha(shell).encode(), parent)
                if sys.platform == 'linux':
                    subprocess.run(['/bin/bash','--noprofile','--norc','-n'], input=shell,
                                   env=ENV, timeout=5, check=True)
        self.assertIn(b'BP_FILE_COUNT=13', G.B.placement(ROOT, records, reader=G.reader)['doxentriq-place-guided.sh'])
        self.assertIn(I.sha(parent).encode(), records['guided-delivery.txt'])
        with self.assertRaisesRegex(ValueError, 'exact company engine'):
            T.B.assemble(ROOT, intake.FINGERPRINT, reader=lambda p:p.read_bytes(),
                         prerequisite_inputs=inputs, now=T.F.NOW)

    def test_interpreter_rendering_keeps_size_and_template_guards(self):
        metadata = {'platform': dict(T.F.PLATFORM, versionId='9.9')}
        shell = b'/usr/bin/python3 -I -B worker\n'
        with self.assertRaisesRegex(ValueError, 'target-entry-package-limit'):
            T.B.target_entry(shell, metadata, len(shell))
        for changed in (b'/usr/bin/python -I -B worker\n', shell + b'/usr/bin/python3.11 -I -B worker\n'):
            with self.assertRaisesRegex(ValueError, 'unsupported-worker-interpreter-reference'):
                T.B.target_entry(changed, metadata, 32768)

    def test_local_archive_must_match_the_same_target_and_both_guided_request_fields(self):
        intake=load('guided_runtime_intake_fixture',ROOT/'tests/test_company_request_intake.py')
        runtime=load('guided_runtime_artifact_fixture',ROOT/'tests/test_company_runtime_artifact.py')
        descriptor=dict(runtime.descriptor(),issuedAt=T.F.NOW-1,expiresAt=T.F.NOW+600)
        defaults=dict(json.loads(intake.DEFAULTS),**runtime.request())
        def assemble(value,answers,**options):
            raw=runtime.A.canonical(value)
            with G.clean_modules():
                return G.B.assemble(ROOT,intake.FINGERPRINT,reader=G.reader,host_catalogs={'engine':catalog()},
                    prerequisite_inputs=self.f.inputs,now=T.F.NOW,intake_defaults=I.canonical(answers),
                    public_key=intake.PUBLIC,runtime_artifact=dict(raw=raw,expected_sha256=I.sha(raw)),**options)
        delivery=assemble(descriptor,defaults)
        self.assertIn(b'company-guided-delivery-v2',delivery['guided-delivery.txt'])
        services=assemble(descriptor,defaults,public_services=True,boot_persistence=True)
        self.assertIn(b'BOOT_PERSISTENCE_ENABLED = True',services['company-native-retention.py'])
        self.assertIn(b'Starts public HTTPS',services['company-guided-private.sh'])
        self.assertNotIn(b'Guided private setup',services['company-guided-private.sh'])
        self.assertIn(b'BP_FILE_COUNT=13',G.B.placement(ROOT,services,reader=G.reader)['doxentriq-place-guided.sh'])
        for records,command in ((delivery,'--install-private'),(services,'--install-services')):
            with self.subTest(command=command),G.clean_modules():
                wizard=I.module('intake_mode',records['company-request-intake.py'])
                output=io.StringIO()
                with redirect_stdout(output):
                    wizard.show_next(('foundation.json','full.json'))
                self.assertIn('company-guided-private.sh '+command+' foundation.json full.json',output.getvalue())
                self.assertEqual('public website disabled' in output.getvalue(),command=='--install-private')
                self.assertEqual('starts public HTTPS services' in output.getvalue(),command=='--install-services')
        other=dict(descriptor,platform=dict(descriptor['platform'],versionId='10.2'))
        with self.assertRaisesRegex(ValueError,'different platforms'):
            assemble(other,defaults)
        for field,value in (('runscVersion','20261120.1'),('runscSha512','d'*128)):
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,'gVisor version or archive checksum'):
                assemble(descriptor,dict(defaults,**{field:value}))

    def test_v2_receipt_binds_exact_data_and_v1_does_not_accept_it(self):
        value=self.synthetic_intake();delivered={n:r for n,r in value.items()if n!='guided-delivery.txt'}
        self.assertTrue(value['guided-delivery.txt'].startswith(b'company-guided-delivery-v2\n'))
        with self.assertRaises(ValueError):I.delivery_receipt(delivered)
        for change in ('missing','extra','modified'):
            changed=dict(delivered);name=next(iter(self.extra))
            if change=='missing':del changed[name]
            elif change=='extra':changed['prerequisites/untrusted.json']=b'{}'
            else:changed[name]=b'x'+changed[name][1:]
            with self.subTest(change=change),self.assertRaises(ValueError):I.delivery_receipt(changed,foundation=self.foundation)

    def test_placement_binds_subdirectory_members_and_v2_completion(self):
        value=self.synthetic_intake();output=G.B.placement(ROOT,value,reader=G.reader)['doxentriq-place-guided.sh']
        self.assertIn(b'BP_FILE_COUNT=13\n',output);self.assertIn(b'BP_HAS_PREREQUISITES=true\n',output)
        self.assertIn(b'BP_VERSION=2\n',output)
        for name,row in self.extra.items():
            self.assertIn(('  "$1" '+name+' '+str(row['bytes'])+' '+row['sha256']).encode(),output)
        self.assertLessEqual(len(output),40*1024)
        self.assertLessEqual(sum(map(len,value.values())),4*1024**2)

    def test_missing_both_data_files_cannot_downgrade_existing_v2_receipt(self):
        value=self.synthetic_intake()
        for name in self.extra:del value[name]
        with self.assertRaisesRegex(ValueError,'receipt-binding'):G.B.placement(ROOT,value,reader=G.reader)

    def test_arbitrary_or_traversing_members_fail_before_foundation_code_load(self):
        for bad in ('extra.sh','prerequisites/../escape','prerequisites/'+'f'*64+'.profile.json'):
            value=self.synthetic_intake();value[bad]=b'not executable'
            with self.assertRaises(ValueError):G.B.placement(ROOT,value,reader=G.reader)

    def test_metadata_cannot_change_member_path_or_backend_source_capture(self):
        self.foundation.PREREQUISITE_INPUTS=copy.deepcopy(self.f.metadata)
        self.foundation.PREREQUISITE_INPUTS['profile']['sha256']='../escape'
        with self.assertRaises(ValueError):I.prerequisite_files(self.foundation)
        self.foundation.PREREQUISITE_INPUTS=self.f.metadata
        self.foundation.TRUSTED_CODE['company_prerequisite_runtime.py']['sha256']='f'*64
        with self.assertRaises(ValueError):I.prerequisite_files(self.foundation)

    def test_legacy_template_cannot_place_v2_data(self):
        old=(ROOT/'tests/fixtures/company_guided_placement_before_completion_recheck.source.txt').read_bytes()
        def read(path,maximum=131072):
            return old if Path(path).name=='company-place-guided.sh'else G.reader(path,maximum)
        with self.assertRaisesRegex(ValueError,'template-marker'):G.B.placement(ROOT,self.synthetic_intake(),reader=read)

    def test_delivery_literal_reader_never_executes_worker_or_embedded_sources(self):
        raw=self.records['company_install.py']+b'\nraise AssertionError("delivered worker must not execute during placement")\n'
        observed=I.foundation_delivery_data(raw)
        self.assertEqual(I.prerequisite_files(observed),self.extra)
        with self.assertRaises(ValueError):I.foundation_delivery_data(raw+b'\nPREREQUISITE_INPUTS = None\n')


def snapshot(root):
    result={}
    for path in sorted(root.rglob('*')):
        info=path.lstat();row=[info.st_ino,info.st_mode,info.st_mtime_ns,info.st_ctime_ns]
        if stat.S_ISREG(info.st_mode):row.append(hashlib.sha256(path.read_bytes()).hexdigest())
        result[str(path.relative_to(root))]=row
    return result

def native_fixture(mode,directory):
    case=Path(directory);assert sys.platform=='linux'and os.geteuid()==os.getegid()==0
    assert case.parent==Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT'])and case.resolve()==case
    assert str(os.stat('/proc/self/ns/mnt').st_ino)!=os.environ['DOXENTRIQ_PARENT_MOUNT_NAMESPACE']
    replacement=case/'opt';replacement.mkdir(mode=0o700)
    subprocess.run(['/usr/bin/mount','--bind',str(replacement),'/opt'],check=True,timeout=10)
    A=load('guided_prerequisite_actual_intake',ROOT/'tests/test_company_request_intake.py')
    defaults=json.loads(A.DEFAULTS);release={name:I.canonical(dict(fixture=name))for name in('foundation','platform')}
    for name,raw in release.items():defaults[name]['releaseSha256']=I.sha(raw)
    f=T.Tests();f.setUp()
    try:value=records(f,defaults=I.canonical(defaults),key=A.PUBLIC,fingerprint=A.FINGERPRINT)
    finally:f.tearDown()
    delivery=case/'delivery';delivery.mkdir(mode=0o700)
    G.B.emit(delivery/'package',value);delivery=delivery/'package'
    extra=sorted(name for name in value if name.startswith('prerequisites/'))
    entry=case/'place.sh';entry.write_bytes(G.B.placement(ROOT,value,reader=G.reader)['doxentriq-place-guided.sh']);entry.chmod(0o400)
    digest=I.sha(value['guided-delivery.txt']);command=['/bin/bash','--noprofile','--norc',str(entry)]
    if mode=='source-data-tamper':
        path=delivery/extra[0];path.write_bytes(b'x'+path.read_bytes()[1:])
    if mode=='source-subdirectory-link':
        (delivery/'prerequisites').rename(case/'retained-data');(delivery/'prerequisites').symlink_to(case/'retained-data',target_is_directory=True)
    before=snapshot(delivery)
    if mode=='replace-prerequisite-directory':
        script=r'''set -Eeuo pipefail
source "$1" --help >/dev/null
definition=$(declare -f _bp_inventory)
eval "_fixture_inventory${definition#_bp_inventory}"
_fixture_done=false
_bp_inventory() {
 _fixture_inventory "$@"
 if [[ $_fixture_done = false && "$BP_PHASE" = copy && "$1" = /opt/autosoft-company/bootstrap ]]; then
  _fixture_done=true
  /usr/bin/mv /opt/autosoft-company/bootstrap/prerequisites /opt/autosoft-company/retained-prerequisites
  /usr/bin/mkdir -m 0700 /opt/autosoft-company/bootstrap/prerequisites
 fi
}
company_place_guided_entry --place "$2" "$3"
'''
        done=subprocess.run(['/bin/bash','--noprofile','--norc','-c',script,'fixture',str(entry),str(delivery),digest],env=ENV,capture_output=True,text=True,timeout=120)
    else:done=subprocess.run(command+['--place',str(delivery),digest],env=ENV,capture_output=True,text=True,timeout=120)
    base=Path('/opt/autosoft-company');intake=None;collect=None
    if mode in ('success','target-data-tamper'):
        assert done.returncode==0,(done.stdout,done.stderr)
        for name,raw in release.items():
            source=Path(defaults[name]['sourceRoot']);source.mkdir(mode=0o700)
            bundle=Path(defaults[name]['bundleRoot']);bundle.mkdir(mode=0o700)
            path=bundle/'release.json';path.write_bytes(raw);path.chmod(0o400)
        if mode=='target-data-tamper':
            path=base/'bootstrap'/extra[0];path.write_bytes(b'x'+path.read_bytes()[1:])
        intake=subprocess.run(['/bin/bash','--noprofile','--norc',str(base/'bootstrap/company-guided-private.sh'),'--request-status',digest],env=ENV,capture_output=True,text=True,timeout=30)
        if mode=='success':
            collect=subprocess.run(['/bin/bash','--noprofile','--norc',str(base/'bootstrap/company-guided-private.sh'),'--prepare-requests',digest],
                input='/srv/doxentriq-intake-fixture\n/var/lib/doxentriq-intake-fixture.luks\n32\n',env=ENV,capture_output=True,text=True,timeout=30)
    baseline=snapshot(base)
    status=subprocess.run(command+['--status',str(delivery),digest],env=ENV,capture_output=True,text=True,timeout=120)
    retry=subprocess.run(command+['--place',str(delivery),digest],env=ENV,capture_output=True,text=True,timeout=120)
    result=dict(code=done.returncode,error=done.stderr,complete=(base/'bootstrap-placement.complete').exists(),
        completion=(base/'bootstrap-placement.complete').read_text()if(base/'bootstrap-placement.complete').exists()else None,
        statusCode=status.returncode,retryCode=retry.returncode,statusError=status.stderr,intakeCode=intake.returncode if intake else None,
        collectCode=collect.returncode if collect else None,collectOutput=collect.stdout+collect.stderr if collect else None,
        requestFiles=sorted(p.name for p in (base/'requests').glob('*.json'))if(base/'requests').exists()else[],
        intakeOutput=intake.stdout+intake.stderr if intake else None,
        destinationUnchanged=baseline==snapshot(base),deliveryUnchanged=before==snapshot(delivery),
        data={name:dict(mode=stat.S_IMODE((base/'bootstrap'/name).stat().st_mode),sha256=I.sha((base/'bootstrap'/name).read_bytes()))
            for name in extra if(base/'bootstrap'/name).is_file()},
        directoryMode=stat.S_IMODE((base/'bootstrap/prerequisites').stat().st_mode)if(base/'bootstrap/prerequisites').is_dir()else None)
    (case/'result.json').write_text(json.dumps(result,sort_keys=True))

class NativeTests(unittest.TestCase):
    def case(self,mode):
        if sys.platform!='linux'or os.geteuid()!=0:self.skipTest('Linux root private mount namespace required')
        root=Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT'])
        with tempfile.TemporaryDirectory(prefix='guided-v2-',dir=root)as directory:
            done=subprocess.run(['/usr/bin/unshare','--mount','--propagation','private','/usr/bin/python3','-I','-B',str(Path(__file__).resolve()),'--fixture',mode,directory],
                env={**ENV,'DOXENTRIQ_NATIVE_TEST_ROOT':str(root),'DOXENTRIQ_PARENT_MOUNT_NAMESPACE':str(os.stat('/proc/self/ns/mnt').st_ino)},capture_output=True,text=True,timeout=400)
            self.assertEqual(done.returncode,0,done.stdout+done.stderr)
            result=json.loads((Path(directory)/'result.json').read_bytes())
            self.assertTrue(result['destinationUnchanged']);self.assertTrue(result['deliveryUnchanged']);return result

    def test_actual_v2_placement_rerun_and_guided_intake_read_same_data(self):
        row=self.case('success');self.assertEqual(row['code'],0,row)
        self.assertEqual(row['statusCode'],0,row);self.assertEqual(row['retryCode'],0,row);self.assertEqual(row['intakeCode'],0,row)
        self.assertEqual(row['collectCode'],0,row);self.assertEqual(len(row['requestFiles']),2)
        self.assertTrue(row['completion'].startswith('company-guided-placement-complete-v2\n'));self.assertIn('files=13\n',row['completion'])
        self.assertEqual(len(row['data']),2);self.assertEqual({r['mode']for r in row['data'].values()},{0o400});self.assertEqual(row['directoryMode'],0o700)

    def test_changed_source_data_refuses_before_completion(self):
        row=self.case('source-data-tamper');self.assertEqual(row['code'],74,row);self.assertFalse(row['complete'])

    def test_source_subdirectory_symlink_is_never_followed(self):
        row=self.case('source-subdirectory-link');self.assertEqual(row['code'],74,row);self.assertFalse(row['complete'])

    def test_replaced_subdirectory_refuses_before_completion(self):
        row=self.case('replace-prerequisite-directory');self.assertEqual(row['code'],74,row)
        self.assertIn('bootstrap_prerequisite_directory_replaced',row['error']);self.assertFalse(row['complete'])
        self.assertEqual(row['statusCode'],74);self.assertEqual(row['retryCode'],74)

    def test_changed_placed_data_blocks_status_and_guided_intake(self):
        row=self.case('target-data-tamper');self.assertEqual(row['code'],0,row);self.assertTrue(row['complete'])
        self.assertEqual(row['statusCode'],74);self.assertEqual(row['retryCode'],74);self.assertNotEqual(row['intakeCode'],0)

if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--fixture':native_fixture(sys.argv[2],sys.argv[3])
    else:unittest.main()
