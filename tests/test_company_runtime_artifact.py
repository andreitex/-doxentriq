"""Independent descriptor and held input boundaries; no artifact qualification."""
from contextlib import contextmanager
import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('runtime_artifact_tests', ROOT/'deploy/installer/company_runtime_artifact.py')
A = importlib.util.module_from_spec(spec); spec.loader.exec_module(A)
BODY = b'inert compressed archive test fixture; never extracted'
PLATFORM = dict(osId='rocky',versionId='10.3',architecture='x86_64')
BUILD = '0.0.0-doxentriq-patched-de7dc4736c29-e40f248ef58d43e9'
VERSION = ('runsc version '+BUILD+'\nspec: 1.2.1\n').encode()


def descriptor():
    return dict(schemaVersion=1,scope=A.SCOPE,platform=dict(PLATFORM),runscVersion='20261120.0',
        buildVersion=BUILD,versionOutputSha256=hashlib.sha256(VERSION).hexdigest(),
        archive=dict(bytes=len(BODY),sha256=hashlib.sha256(BODY).hexdigest(),sha512=hashlib.sha512(BODY).hexdigest()),
        qualificationReportSha256='a'*64,issuedAt=1000,expiresAt=2000)


def metadata(value=None):
    raw=A.canonical(descriptor() if value is None else value)
    return A.prepare(raw,expected_sha256=hashlib.sha256(raw).hexdigest(),now=1500)


def request():
    return dict(runscVersion='20261120.0',runscSha512=hashlib.sha512(BODY).hexdigest())


class Station:
    def __init__(self):
        self.body=BODY;self.mode=stat.S_IFREG|0o400;self.closed=False;self.calls=[];self.checks=0
    def baseline(self):pass
    @contextmanager
    def held_file(self,path,maximum):
        self.calls.append((path,maximum))
        try:yield 1,dict(st_mode=self.mode,st_size=len(self.body)),self.recheck
        finally:self.closed=True
    def recheck(self):self.checks+=1
    def read(self,fd,size,offset):
        assert fd==1
        return self.body[offset:offset+size]


class ContractTests(unittest.TestCase):
    def setUp(self):
        @contextmanager
        def capture(archive,reader,recheck):
            recheck();raw=reader(archive['bytes'],0)
            A.require(len(raw)==archive['bytes'] and hashlib.sha256(raw).hexdigest()==archive['sha256']
                and hashlib.sha512(raw).hexdigest()==archive['sha512'],'Runtime artifact bytes differ')
            yield 7,recheck
        self.capture=mock.patch.object(A,'sealed_capture',capture);self.capture.start();self.addCleanup(self.capture.stop)
    def test_exact_company_metadata_derives_fixed_path(self):
        bound=A.bind(metadata(),request(),observed_platform=PLATFORM,now=1500)
        self.assertEqual(bound['path'],A.PREFIX+hashlib.sha256(BODY).hexdigest()+'/gvisor.tar.zstd')
        self.assertFalse(bound['qualificationEvidenceVerified']);self.assertFalse(bound['installationPerformed'])
        with self.assertRaises(TypeError):bound['path']='/tmp/arbitrary'

    def test_independent_digest_and_canonical_bytes_required(self):
        raw=A.canonical(descriptor())
        for data,pin in ((raw,'b'*64),(raw+b' ',hashlib.sha256(raw+b' ').hexdigest())):
            with self.assertRaises(ValueError):A.prepare(data,expected_sha256=pin,now=1500)

    def test_duplicate_keys_or_paths_cannot_enter_descriptor(self):
        raw=A.canonical(descriptor()).replace(b'"schemaVersion":1',b'"schemaVersion":1,"schemaVersion":1')
        with self.assertRaises(ValueError):A.prepare(raw,expected_sha256=hashlib.sha256(raw).hexdigest(),now=1500)
        value=descriptor();value['path']='/tmp/customer-selected'
        with self.assertRaises(ValueError):metadata(value)

    def test_descriptor_sizes_and_digest_types_are_strict(self):
        for key,value in (('bytes',True),('bytes',0),('bytes',A.MAX_ARCHIVE+1),('sha256','0'*64),('sha512','b'*64)):
            obj=descriptor();obj['archive'][key]=value
            with self.subTest(key=key,value=value),self.assertRaises(ValueError):metadata(obj)

    def test_expired_future_and_overlong_authority_are_refused(self):
        for issued,expires in ((1501,2000),(1000,1500),(1,100000)):
            obj=descriptor();obj.update(issuedAt=issued,expiresAt=expires)
            with self.assertRaises(ValueError):metadata(obj)

    def test_request_or_observed_platform_mismatch_is_refused(self):
        for req,platform in ((dict(request(),runscVersion='20261120.1'),PLATFORM),
                             (dict(request(),runscSha512='c'*128),PLATFORM),
                             (request(),dict(PLATFORM,versionId='10.2'))):
            with self.assertRaises(ValueError):A.bind(metadata(),req,observed_platform=platform,now=1500)

    def test_request_cannot_supply_a_transport_path(self):
        bound=A.bind(metadata(),dict(request(),path='/tmp/attacker'),observed_platform=PLATFORM,now=1500)
        self.assertTrue(bound['path'].startswith(A.PREFIX))
        self.assertNotIn('attacker',bound['path'])

    def test_mutated_embedded_descriptor_fails_its_independent_digest(self):
        value=metadata();value['descriptor']['qualificationReportSha256']='b'*64
        with self.assertRaises(ValueError):A.bind(value,request(),observed_platform=PLATFORM,now=1500)

    def held(self,station,*,clock=lambda:1500,authority=lambda:None):
        return A.held_archive(metadata(),request(),observed_platform=PLATFORM,station=station,
            check_authority=authority,clock=clock)

    def test_complete_input_is_hashed_before_and_after_caller(self):
        station=Station()
        with mock.patch.object(A,'read_at',side_effect=station.read):
            with self.held(station) as (bound,recheck):
                self.assertEqual(station.calls,[(bound['path'],len(BODY))]);recheck()
        self.assertTrue(station.closed);self.assertGreaterEqual(station.checks,5)

    def test_content_mismatch_never_reaches_effect(self):
        station=Station();station.body=b'x'*len(BODY)
        with mock.patch.object(A,'read_at',side_effect=station.read),self.assertRaises(ValueError):
            with self.held(station):self.fail('mismatched bytes reached caller')
        self.assertTrue(station.closed)

    def test_content_change_after_effect_is_not_confirmed(self):
        station=Station()
        with mock.patch.object(A,'read_at',side_effect=station.read),self.assertRaises(ValueError):
            with self.held(station):station.body=b'x'*len(BODY)
        self.assertTrue(station.closed)

    def test_protection_or_expiry_change_fails_with_owned_close(self):
        station=Station();station.mode=stat.S_IFREG|0o644
        with mock.patch.object(A,'read_at',side_effect=station.read),self.assertRaises(ValueError):
            with self.held(station):self.fail('wrong mode reached caller')
        self.assertTrue(station.closed)
        station=Station();now=[1500]
        with mock.patch.object(A,'read_at',side_effect=station.read),self.assertRaises(ValueError):
            with self.held(station,clock=lambda:now[0]) as (_,recheck):now[0]=2000;recheck()
        self.assertTrue(station.closed)

    def test_parent_refusal_and_caller_failure_do_not_leak_input(self):
        station=Station();checks=[0]
        def authority():
            checks[0]+=1
            if checks[0]>1:raise ValueError('parent lost')
        with mock.patch.object(A,'read_at',side_effect=station.read),self.assertRaisesRegex(ValueError,'parent lost'):
            with self.held(station,authority=authority):self.fail('lost parent')
        self.assertTrue(station.closed)
        station=Station()
        with mock.patch.object(A,'read_at',side_effect=station.read),self.assertRaisesRegex(RuntimeError,'effect failed'):
            with self.held(station):raise RuntimeError('effect failed')
        self.assertTrue(station.closed)

    def command(self):
        return ['/bin/bash','--noprofile','--norc','-c','signed phase\ncompany_prepare_phase "$@"\n',
                'company-foundation','/stage','/final','/srv/data','/storage','32',request()['runscVersion'],request()['runscSha512']]

    def test_only_exact_prepare_phase_receives_safe_constants(self):
        binding=A.freeze(dict(A.bind(metadata(),request(),observed_platform=PLATFORM,now=1500),sealedFd=7,sealedPath='/proc/self/fd/7'));original=self.command()
        command=A.bind_phase(original,binding)
        self.assertEqual(command[:4],original[:4]);self.assertEqual(command[5:],original[5:])
        self.assertTrue(command[4].endswith(original[4]));self.assertIn(binding['sealedPath'],command[4]);self.assertNotIn(binding['path'],command[4])
        self.assertNotIn('DOXENTRIQ_RUNTIME',original[4])
        for index,value in ((0,'/bin/sh'),(4,'company_packages_phase "$@"\n'),(-1,'d'*128)):
            changed=self.command();changed[index]=value
            with self.assertRaises(ValueError):A.bind_phase(changed,binding)

    def test_company_build_is_separate_from_upstream_release(self):
        self.assertEqual(A.verify_version(metadata(),request(),observed_platform=PLATFORM,output=VERSION,now=1500),hashlib.sha256(VERSION).hexdigest())
        for value in (VERSION.replace(BUILD.encode(),b'20261120.0'),VERSION+b'extra\n'):
            with self.assertRaises(ValueError):A.verify_version(metadata(),request(),observed_platform=PLATFORM,output=value,now=1500)
        value=descriptor();value['buildVersion']='20261120.0'
        with self.assertRaises(ValueError):A.verify_version(metadata(value),request(),observed_platform=PLATFORM,output=VERSION,now=1500)
        # Historical readback neither expires the installed identity nor permits
        # another installation under the expired descriptor.
        A.verify_version(metadata(),request(),observed_platform=PLATFORM,output=VERSION,now=3000)
        with self.assertRaises(ValueError):A.bind(metadata(),request(),observed_platform=PLATFORM,now=3000)

    def test_uncaptured_path_cannot_bind_prepare(self):
        bound=A.bind(metadata(),request(),observed_platform=PLATFORM,now=1500)
        with self.assertRaises(ValueError):A.bind_phase(self.command(),bound)


class ProducerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def load(name,path):
            s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
        cls.B=load('artifact_builder',ROOT/'deploy/installer/build-package.py')
        cls.G=load('artifact_guided',ROOT/'deploy/installer/build-guided-private-package.py')
    def options(self):
        raw=A.canonical(descriptor());return dict(raw=raw,expected_sha256=hashlib.sha256(raw).hexdigest())
    def test_embedded_metadata_is_bound_by_worker_and_original_entry_hash(self):
        import ast
        reader=lambda path,maximum=131072:path.read_bytes()
        plain=self.B.assemble(ROOT,'a'*64,reader=reader,now=1500)
        rows=self.B.assemble(ROOT,'a'*64,reader=reader,runtime_artifact=self.options(),now=1500)
        values={n.targets[0].id:ast.literal_eval(n.value)for n in ast.parse(rows['company_install.py']).body
                if isinstance(n,ast.Assign)and isinstance(n.targets[0],ast.Name)and n.targets[0].id in ('RUNTIME_ARTIFACT','TRUSTED_CODE')}
        self.assertEqual(values['RUNTIME_ARTIFACT'],metadata());self.assertIn('company_runtime_artifact.py',values['TRUSTED_CODE'])
        self.assertIn(hashlib.sha256(rows['company_install.py']).hexdigest().encode(),rows['company-install.sh'])
        self.assertNotEqual(rows['company-install.sh'],plain['company-install.sh']);self.assertLessEqual(len(rows['company_install.py']),524288)
        bad=self.options();bad['expected_sha256']='b'*64
        with self.assertRaises(ValueError):self.B.assemble(ROOT,'a'*64,reader=reader,runtime_artifact=bad,now=1500)
    def test_external_descriptor_requires_independent_path_and_digest(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d)/'source';root.mkdir();p=Path(d)/'descriptor.json';raw=A.canonical(descriptor());p.write_bytes(raw)
            reader=lambda path,maximum:path.read_bytes();pin=hashlib.sha256(raw).hexdigest()
            self.assertEqual(self.B.read_runtime_artifact(root,p,pin,reader=reader),self.options())
            with self.assertRaises(ValueError):self.B.read_runtime_artifact(root,p,'b'*64,reader=reader)
            inside=root/'descriptor.json';inside.write_bytes(raw)
            with self.assertRaises(ValueError):self.B.read_runtime_artifact(root,inside,pin,reader=reader)


@unittest.skipUnless(sys.platform=='linux','Linux sealed memfd and shell fixtures')
class NativeCaptureTests(unittest.TestCase):
    def worker(self):
        spec=importlib.util.spec_from_file_location('artifact_runner',ROOT/'deploy/installer/company_install.py')
        value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
    def test_exact_native_runner_inherits_only_the_sealed_prepare_input(self):
        worker=self.worker()
        with A.sealed_capture(descriptor()['archive'],lambda size,off:BODY[off:off+size],lambda:None)as(fd,verify):
            binding=A.freeze(dict(A.bind(metadata(),request(),observed_platform=PLATFORM,now=1500),sealedFd=fd,sealedPath='/proc/self/fd/'+str(fd)))
            body='company_prepare_phase(){ /usr/bin/python3 -I -B -c \'import sys;sys.stdout.buffer.write(open(sys.argv[1],"rb").read())\' "$DOXENTRIQ_RUNTIME_ARTIFACT_PATH"; }\ncompany_prepare_phase "$@"\n'
            command=['/bin/bash','--noprofile','--norc','-c',body,'company-foundation','/stage','/final','/srv/data','/storage','32',request()['runscVersion'],request()['runscSha512']]
            self.assertEqual(worker.NativeRunner().run(A.bind_phase(command,binding),10,sealed_input=fd),BODY);verify()
    def test_native_runner_rejects_descriptor_on_other_command_before_spawn(self):
        worker=self.worker()
        with A.sealed_capture(descriptor()['archive'],lambda size,off:BODY[off:off+size],lambda:None)as(fd,_),mock.patch.object(worker.subprocess,'Popen')as spawn:
            with self.assertRaises(ValueError):worker.NativeRunner().run(['/bin/bash','-c','true'],10,sealed_input=fd)
            spawn.assert_not_called()
    def test_sealed_bytes_survive_external_mutation_and_cross_child_boundary(self):
        import fcntl
        body=[BODY]
        with A.sealed_capture(descriptor()['archive'],lambda size,off:body[0][off:off+size],lambda:None)as(fd,verify):
            body[0]=b'x'*len(BODY);verify();path='/proc/self/fd/'+str(fd)
            for operation in (lambda:os.write(fd,b'x'),lambda:os.ftruncate(fd,0)):
                with self.assertRaises(OSError):operation()
            self.assertTrue(fcntl.fcntl(fd,fcntl.F_GET_SEALS)&fcntl.F_SEAL_WRITE)
            result=subprocess.run([sys.executable,'-I','-B','-c','import sys;sys.stdout.buffer.write(open(sys.argv[1],"rb").read())',path],
                capture_output=True,timeout=10,check=True,env={'PATH':'/usr/bin:/bin'},close_fds=True,pass_fds=(fd,))
            self.assertEqual(result.stdout,BODY)
        with self.assertRaises(OSError):os.fstat(fd)

    def test_bad_capture_closes_owned_fd(self):
        before=set(os.listdir('/proc/self/fd'))
        with self.assertRaises(ValueError):
            with A.sealed_capture(descriptor()['archive'],lambda size,off:b'x'*size,lambda:None):self.fail('invalid input admitted')
        self.assertEqual(set(os.listdir('/proc/self/fd')),before)

    def test_child_keeps_sealed_input_after_worker_descriptor_is_closed(self):
        child=None
        try:
            with A.sealed_capture(descriptor()['archive'],lambda size,off:BODY[off:off+size],lambda:None)as(fd,verify):
                child=subprocess.Popen([sys.executable,'-I','-B','-c',
                    'import sys;sys.stdin.buffer.read(1);sys.stdout.buffer.write(open(sys.argv[1],"rb").read())',
                    '/proc/self/fd/'+str(fd)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                    env={'PATH':'/usr/bin:/bin'},close_fds=True,pass_fds=(fd,))
            with self.assertRaises(OSError):os.fstat(fd)
            stdout,stderr=child.communicate(b'1',timeout=10)
            self.assertEqual(child.returncode,0,stderr);self.assertEqual(stdout,BODY)
        finally:
            if child is not None and child.poll()is None:child.kill();child.wait(timeout=5)


@unittest.skipUnless(sys.platform=='linux','Linux installer source integration fixtures')
class NativeIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ProducerTests.setUpClass();cls.B=ProducerTests.B;cls.G=ProducerTests.G
        s=importlib.util.spec_from_file_location('artifact_package_fixtures',ROOT/'tests/test_company_foundation_packages.py')
        cls.F=importlib.util.module_from_spec(s);s.loader.exec_module(cls.F)
    def options(self):return ProducerTests.options(self)
    def test_guided_handoff_embeds_descriptor_without_new_external_member(self):
        reader=lambda path,maximum=131072:path.read_bytes();catalogs=self.F.fixture().raw
        # These represent two separate producer invocations. Its production
        # module registry deliberately rejects reuse in one interpreter.
        def assemble(**options):
            before=dict(sys.modules)
            try:return self.G.assemble(ROOT,'a'*64,reader=reader,host_catalogs=catalogs,now=1500,**options)
            finally:
                for name in set(sys.modules)-set(before):sys.modules.pop(name)
                self.assertTrue(all(sys.modules.get(name)is value for name,value in before.items()))
        plain=assemble()
        rows=assemble(runtime_artifact=self.options())
        self.assertEqual(set(rows),set(plain));self.assertNotEqual(rows['company-guided-private.sh'],plain['company-guided-private.sh'])
        self.assertIn(b'COMPANY_LOCAL_GVISOR_ARCHIVE',rows['company_install.py'])

    def test_worker_holds_capture_before_packages_and_only_binds_prepare(self):
        fixture=self.F.WorkerTests();fixture.setUp()
        try:
            with fixture.harness()as(f,h,_,_):
                events=h.events
                @contextmanager
                def held(*args,**kw):
                    kw['check_authority']();events.append('sealed-enter')
                    binding=A.freeze(dict(A.bind(metadata(),request(),observed_platform=PLATFORM,now=1500),sealedFd=7,sealedPath='/proc/self/fd/7'))
                    try:yield binding,kw['check_authority']
                    finally:events.append('sealed-close')
                h.modules['company_runtime_artifact.py']=A
                req=dict(self.F.F.request(),**request())
                def measured(*args,**kw):
                    self.assertIn('version_validator',kw);kw['version_validator'](VERSION)
                    return h.measure(*args,**kw)
                def run(argv,timeout,**kw):
                    if 'DOXENTRIQ_RUNTIME_ARTIFACT_PATH='in argv[4]:self.assertEqual(kw,{'sealed_input':7})
                    else:self.assertEqual(kw,{})
                    return h.run(argv,timeout)
                h.runner.run=run
                with (mock.patch.object(A,'held_archive',held),mock.patch.object(A,'verify_version',return_value=hashlib.sha256(VERSION).hexdigest())as version,
                        mock.patch.object(self.F.W,'measure',measured)):
                    worker=self.F.W.Worker(h.modules,h.state,h.runner,output_guard=h.output_guard,host_catalogs=f.catalogs,runtime_artifact=metadata())
                    worker.run(req,object())
                phases=[x for x in events if isinstance(x,tuple)and x[0]=='phase']
                self.assertLess(events.index('sealed-enter'),events.index(phases[0]));self.assertLess(events.index('sealed-close'),events.index('auth-close'))
                self.assertEqual([x[1]for x in phases if 'DOXENTRIQ_RUNTIME_ARTIFACT_PATH='in x[2][4]],['prepare'])
                version.assert_called_once()
        finally:fixture.tearDown()

    def test_bad_descriptor_refuses_before_any_package_or_storage_effect(self):
        fixture=self.F.WorkerTests();fixture.setUp()
        try:
            with fixture.harness()as(f,h,_,_):
                h.modules['company_runtime_artifact.py']=A
                with mock.patch.object(A,'held_archive',side_effect=ValueError('descriptor mismatch')):
                    worker=self.F.W.Worker(h.modules,h.state,h.runner,output_guard=h.output_guard,host_catalogs=f.catalogs,runtime_artifact=metadata())
                    with self.assertRaisesRegex(ValueError,'descriptor mismatch'):worker.run(dict(self.F.F.request(),**request()),object())
                self.assertFalse(any(isinstance(x,tuple)and x[0]=='phase'for x in h.events));self.assertEqual(h.state.records,{})
        finally:fixture.tearDown()


@unittest.skipUnless(sys.platform=='linux','Linux signed phase fragment fixtures')
class NativePhaseTests(unittest.TestCase):
    def phase(self,directory,*,captured=None,sha256=None):
        source=(ROOT/'scripts/install.sh').read_text();start=source.index('RUNSC_ARCHIVE="$DATA_DIR/company/work/gvisor.tar.zstd"')
        end=source.index('python3 -I -B "$SCRIPT_DIR/bootstrap.py" validate-runtime-archive',start)
        body=source[start:end]
        with tempfile.TemporaryDirectory(dir=directory)as d:
            root=Path(d);(root/'company/work').mkdir(parents=True);(root/'bin').mkdir()
            (root/'bin/curl').write_text('#!/bin/sh\nset -eu\nprintf called > "$DATA_DIR/curl-called"\nfor last; do :; done\nprintf %s "inert compressed archive test fixture; never extracted" > "$last"\n')
            (root/'bin/curl').chmod(0o700)
            code='set -euo pipefail\ndie(){ printf "%s\\n" "$*" >&2; exit 1; }\n'+body
            env=dict(PATH=str(root/'bin')+':/usr/bin:/bin',DATA_DIR=str(root),RUNSC_VERSION=request()['runscVersion'],RUNSC_SHA512=request()['runscSha512'])
            if captured is not None:env.update(DOXENTRIQ_RUNTIME_ARTIFACT_PATH='/proc/self/fd/'+str(captured),
                DOXENTRIQ_RUNTIME_ARTIFACT_SHA256=sha256 or descriptor()['archive']['sha256'],DOXENTRIQ_RUNTIME_ARTIFACT_BYTES=str(len(BODY)))
            result=subprocess.run(['/bin/bash','--noprofile','--norc','-c',code],env=env,capture_output=True,timeout=10,pass_fds=()if captured is None else(captured,))
            archive=root/'company/work/gvisor.tar.zstd'
            return result,archive.read_bytes()if archive.exists()else None,(root/'curl-called').exists()
    def test_company_phase_copies_actual_sealed_bytes_without_fetch(self):
        with tempfile.TemporaryDirectory()as d,A.sealed_capture(descriptor()['archive'],lambda size,off:BODY[off:off+size],lambda:None)as(fd,verify):
            result,body,fetched=self.phase(d,captured=fd);verify()
            self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(body,BODY);self.assertFalse(fetched)
    def test_absent_metadata_preserves_upstream_fetch_branch(self):
        with tempfile.TemporaryDirectory()as d:
            result,body,fetched=self.phase(d)
            self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(body,BODY);self.assertTrue(fetched)
    def test_bad_company_hash_fails_without_fallback_fetch(self):
        with tempfile.TemporaryDirectory()as d,A.sealed_capture(descriptor()['archive'],lambda size,off:BODY[off:off+size],lambda:None)as(fd,verify):
            result,_,fetched=self.phase(d,captured=fd,sha256='b'*64);verify()
            self.assertNotEqual(result.returncode,0);self.assertFalse(fetched)


if __name__=='__main__':unittest.main()
