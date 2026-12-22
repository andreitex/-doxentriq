"""Offline control tests. No Docker endpoint, candidate process or network."""
from contextlib import nullcontext, redirect_stderr
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1]/'scripts/owner_tool_check.py'
SPEC = importlib.util.spec_from_file_location('owner_tool_check', SCRIPT)
C = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(C)
S = C.S
encode = S.canonical
Refused = S.ScannerUnavailable


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def candidate(tool):
    return dict(tool=tool, manifest='sha256:'+sha(tool.encode()), config='sha256:'+sha(b'config'),
                layer='sha256:'+sha(b'layer'), descriptor={'digest': 'sha256:'+sha(tool.encode())},
                entry='/usr/local/bin/'+tool)


def report(case):
    value = dict(SchemaVersion=2, Trivy={'Version':'1.2.3'})
    if case in C.VERSIONS:
        version = C.VERSIONS[case]
        pkg = dict(Name='libcurl4', SrcName='curl', SrcVersion=version, Version='7.88.1', Release=version.split('-')[1])
        vulnerability = dict(PkgName='libcurl4', InstalledVersion=version, FixedVersion=C.VERSIONS['fixed'],
                             Severity='HIGH', VulnerabilityID='CVE-2023-38545')
        row = dict(Type='debian', Packages=[pkg], Vulnerabilities=[vulnerability] if case == 'vulnerable' else [])
        return dict(value, ArtifactType='filesystem', Metadata={'OS': {'Family':'debian'}}, Results=[row])
    row = dict(Type='gobinary', Target='usr/local/bin/lego', Packages=[dict(Name='go', Version='1.2.3')],
               Vulnerabilities=[dict(Severity='LOW')])
    return dict(value, ArtifactType='container_image', Metadata={'ImageID':candidate('lego')['config']}, Results=[row])


def readback(ident, token, tool, profile):
    config = dict(Image=tool['manifest'], User=C.USER, Labels={C.LABEL:token}, Env=C.ENV,
                  Entrypoint=[tool['entry']], Cmd=profile['command'], WorkingDir='/')
    host = dict(Runtime='runsc', NetworkMode='none', IpcMode='private', ReadonlyRootfs=True, Privileged=False,
                CapDrop=['ALL'], LogConfig={'Type':'none'}, SecurityOpt=['no-new-privileges:true'],
                RestartPolicy={'Name':'no', 'MaximumRetryCount':0}, Memory=profile['memory'],
                NanoCpus=profile['cpus']*10**9, PidsLimit=profile['pids'], Tmpfs=profile['tmpfs'], OomKillDisable=None,
                Binds=[src+':'+dst+':ro,z' for dst, src in profile['binds'].items()])
    mounts = [dict(Source=src, Destination=dst, Type='bind', RW=False) for dst, src in profile['binds'].items()]
    state = dict(Status='created', Pid=0, Running=False, ExitCode=0, Error='', OOMKilled=False, Paused=False,
                 Restarting=False, Dead=False, StartedAt='0001-01-01T00:00:00Z', FinishedAt='0001-01-01T00:00:00Z')
    return dict(Id=ident, Name='/doxentriq-check-'+token, Platform='linux', Image=tool['manifest'],
                ImageManifestDescriptor=tool['descriptor'], Config=config, HostConfig=host, State=state, Mounts=mounts)


class Protocol(unittest.TestCase):
    def setUp(self):
        self.trivy = candidate('trivy')
        self.lego = candidate('lego')
        self.work = Path('/srv/example/compat')

    def test_explicit_run_and_independent_digest_only_pins(self):
        args = ['program', '--work', str(self.work), '--trivy-manifest', self.trivy['manifest'],
                '--lego-manifest', self.lego['manifest'], '--lego-archive', '/srv/example/lego.tar',
                '--archive-sha256', 'a'*64, '--db-dir', '/srv/example/feed/db',
                '--db-sha256', 'b'*64, '--metadata-sha256', 'c'*64]
        for extra in ([], ['--run-offline', '--work', '/srv/example/two']):
            with patch.object(sys, 'argv', args+extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                C.parse()
        with patch.object(sys, 'argv', args+['--run-offline']):
            parsed = C.parse()
        self.assertEqual(self.work.parent, C.inputs(parsed))
        for name, value in [('trivy_manifest','local/trivy:latest'), ('trivy_manifest', self.lego['manifest']),
                            ('lego_manifest','sha256:'+'0'*64), ('db_sha256','a'*64), ('db_sha256','D'*64),
                            ('db_dir','/srv/other/feed'), ('work','/srv/example/../root'),
                            ('work','/srv/example/feed/db/child'), ('work','/srv/example/security-cache/test'),
                            ('work','/srv/example/a:b'), ('work','/srv/example//here'), ('lego_version','--help')]:
            with self.subTest(field=name), self.assertRaises(Refused):
                C.inputs(SimpleNamespace(**(vars(parsed) | {name:value})))

    def test_exact_offline_profiles(self):
        for case, command in (('image', S.IMAGE), ('fixed', S.ROOTFS), ('vulnerable', S.ROOTFS),
                              ('inventory', S.IMAGE+('--list-all-pkgs',))):
            profile = C.profile(self.trivy, self.work, case)
            self.assertEqual(command, tuple(profile['command']))
            self.assertEqual('/srv/example/compat/cache', profile['binds']['/cache'])
            self.assertTrue({'--offline-scan', '--skip-db-update', '--skip-java-db-update'} <= set(command))
            args = C.create(self.trivy, profile, 'a'*32)
            self.assertTrue({'--pull=never', '--user=65534:65534', '--runtime=runsc', '--network=none',
                             '--cap-drop=ALL', '--read-only', '--memory=1073741824'} <= set(args))
            self.assertEqual(2, sum(a.endswith(':ro,z') for a in args))
        for case in (*C.PROVIDERS, 'flags', 'accounts'):
            profile = C.profile(self.lego, self.work, case)
            self.assertFalse(profile['binds'])
            self.assertEqual('/acme' in profile['tmpfs'], case == 'accounts')
            self.assertEqual(profile['command'], {'flags':['run','--help'],
                'accounts':['accounts','list','--path','/acme']}.get(case, ['dnshelp','-c',case]))
        for tool, case in ((self.trivy,'db'), (self.trivy,'flags'), (self.lego,'run'), (self.lego,'renew')):
            with self.assertRaises(Refused):
                C.profile(tool, self.work, case)

    def test_prestart_readback_rejects_identity_capability_and_mount_drift(self):
        policy = C.profile(self.trivy, self.work, 'fixed')
        original = readback('a'*64, 'b'*32, self.trivy, policy)
        def verify(row):
            C.inspect(row, self.trivy, policy, 'b'*32, 'a'*64)
        verify(original)
        for name, value in [('NetworkMode','bridge'), ('Runtime','runc'), ('Privileged',True), ('CapAdd',['SYS_ADMIN']),
                            ('Memory',0), ('PidsLimit',-1), ('PidMode','host'), ('Devices',[{}]),
                            ('Tmpfs',{}), ('Binds',[]), ('SecurityOpt',['seccomp=unconfined'])]:
            row = deepcopy(original)
            row['HostConfig'][name] = value
            with self.subTest(field=name), self.assertRaises(Refused):
                verify(row)
        for name, value in [('Env',['HOME=/']), ('User','0:0'), ('Entrypoint',['/bin/sh']), ('Cmd',['db']),
                            ('Volumes',{'/extra':{}}), ('Labels',{})]:
            row = deepcopy(original)
            row['Config'][name] = value
            with self.subTest(field=name), self.assertRaises(Refused):
                verify(row)
        for change in ({'RW':True}, {'Source':'/etc'}, {'Destination':'/run/docker.sock'}):
            row = deepcopy(original)
            row['Mounts'][0].update(change)
            with self.assertRaises(Refused):
                verify(row)

    def test_boundary_and_fixed_record_require_recognized_version_and_advisory(self):
        for case in C.VERSIONS:
            good = report(case)
            def validate(value):
                return C.scan_result(case, encode(value), '1.2.3', self.lego)
            self.assertEqual(validate(good)['detected'], case == 'vulnerable')
            for change in ({'Results':[]}, {'SuppressedFindings':[{}]}, {'Trivy':{'Version':'other'}}):
                with self.assertRaises(Refused):
                    validate(good | change)
            for change in ({'Packages':[]}, {'SuppressedFindings':[{}]},
                           {'Vulnerabilities':[] if case == 'vulnerable' else report('vulnerable')['Results'][0]['Vulnerabilities']}):
                bad = deepcopy(good)
                bad['Results'][0].update(change)
                with self.assertRaises(Refused):
                    validate(bad)
        for change in ({'Severity':'LOW'}, {'FixedVersion':'7.0'}, {'PkgName':'unrelated'}):
            bad = report('vulnerable')
            bad['Results'][0]['Vulnerabilities'][0].update(change)
            with self.assertRaises(Refused):
                C.scan_result('vulnerable', encode(bad), '1.2.3', self.lego)

    def test_exact_image_and_inventory_no_medium_unknown_or_suppression(self):
        def validate(value):
            return C.scan_result('inventory', encode(value), '1.2.3', self.lego)
        self.assertEqual(1, validate(report('inventory'))['packages'])
        for severity in ('MEDIUM','HIGH','CRITICAL','UNKNOWN','invalid'):
            bad = report('inventory')
            bad['Results'][0]['Vulnerabilities'][0]['Severity'] = severity
            with self.assertRaises(Refused):
                validate(bad)
        for change in ({'Target':'usr/local/bin/trivy'}, {'Packages':[]}, {'SuppressedFindings':[{}]}):
            bad = report('inventory')
            bad['Results'][0].update(change)
            with self.assertRaises(Refused):
                validate(bad)
        with self.assertRaises(Refused):
            validate(report('inventory') | {'Metadata':{'ImageID':'different'}})
        with self.assertRaises(Refused):
            C.scan_result('image', b'{"a":1,"a":2}', '1.2.3', self.lego)

    def test_cli_version_renewal_providers_and_empty_account_output(self):
        flags = ('\n'.join('  --'+name for name in C.FLAGS)).encode()
        C.cli_result('flags', flags, '')
        C.cli_result('accounts', b'No accounts were found.\n', '')
        C.cli_result('lego-version', b'lego version v5.10.3 linux/amd64\n', '5.10.3')
        C.cli_result('trivy-version', b'Version: 0.76.2-doxentriq.3\n', '0.76.2-doxentriq.3')
        for name in C.PROVIDERS:
            C.cli_result(name, ('code '+name.upper()).encode(), '')
        for case, raw in (('flags',flags.replace(b'--dns',b'--dns-other')), ('route53',b'route530'),
                          ('accounts',b'not empty'), ('lego-version',b'lego version 5.10.30')):
            with self.assertRaises(Refused):
                C.cli_result(case, raw, '5.10.3')


@unittest.skipUnless(sys.platform == 'linux', 'Linux file protection required')
class LocalInputs(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name)
        self.work = self.data/'check'
        self.db = self.data/'db'
        self.db.mkdir()
        self.bundle = self.data/'lego.tar'
        self.bundle.write_bytes(b'archive')
        (self.db/'trivy.db').write_bytes(b'database')
        now = datetime.now(timezone.utc)
        def instant(hours):
            return (now+timedelta(hours=hours)).isoformat().replace('+00:00','Z')
        self.metadata = dict(Version=2, UpdatedAt=instant(-1), NextUpdate=instant(5), DownloadedAt=instant(0))
        (self.db/'metadata.json').write_bytes(encode(self.metadata))
        self.args = SimpleNamespace(lego_archive=str(self.bundle), db_dir=str(self.db), work=str(self.work),
                                    archive_sha256=sha(b'archive'), db_sha256=sha(b'database'),
                                    metadata_sha256=sha(encode(self.metadata)), lego_version='1.2.3', trivy_version='1.2.3')
        # Substitute a private user-owned test tree for production's root-only
        # ancestors. Leave the reader, identities, digest and feed checks live.
        def local(p, *, directory=False, maximum=2*1024**3):
            p = Path(p)
            info = p.lstat()
            C.require(p.is_relative_to(self.data) and p.resolve() == p and info.st_uid == os.geteuid()
                      and not info.st_mode & 0o022 and (stat.S_ISDIR(info.st_mode) if directory else
                      stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= maximum), 'unsafe')
            return p
        self.enterContext(patch.object(S, 'protected', local))
        self.enterContext(patch.object(S, 'docker', side_effect=AssertionError('unexpected daemon call')))

    def tearDown(self):
        # Restore test-only directory write access for TemporaryDirectory.
        if self.work.is_dir():
            for path in self.work.rglob('*'):
                if path.is_dir() and not path.is_symlink():
                    path.chmod(0o700)

    def test_pinned_private_copies_reject_replacement_and_no_reuse(self):
        expected = C.stage(self.args, self.data, self.work)
        self.assertEqual(self.metadata, C.preserved(self.work, expected, *expected))
        self.assertEqual(0o700, stat.S_IMODE(self.work.stat().st_mode))
        copied = self.work/'cache/trivy/db/trivy.db'
        self.assertFalse(os.path.samefile(copied, self.db/'trivy.db'))
        self.assertEqual(0o444, stat.S_IMODE(copied.stat().st_mode))
        with self.assertRaises(FileExistsError):
            C.stage(self.args, self.data, self.work)
        copied.chmod(0o600)
        copied.write_bytes(b'changed')
        with self.assertRaises(Refused):
            C.preserved(self.work, expected, 'cache')
        self.assertEqual(b'database', (self.db/'trivy.db').read_bytes())

    def test_stale_feed_never_passes_even_with_matching_hashes(self):
        raw = encode(self.metadata | {'NextUpdate':self.metadata['DownloadedAt']})
        (self.db/'metadata.json').write_bytes(raw)
        self.args.metadata_sha256 = sha(raw)
        expected = C.stage(self.args, self.data, self.work)
        with self.assertRaisesRegex(Refused, 'stale-or-expired'):
            C.preserved(self.work, expected, *expected)

    def test_linked_source_or_wrong_pin_stops(self):
        with self.assertRaises(Refused):
            C.snapshot(self.bundle, 'a'*64, 1024)
        alias = self.data/'link'
        alias.symlink_to(self.bundle)
        with self.assertRaises(Refused):
            C.snapshot(alias, self.args.archive_sha256, 1024)
        os.link(self.bundle, self.data/'alias')
        with self.assertRaises(Refused):
            C.snapshot(self.bundle, self.args.archive_sha256, 1024)

    def test_bound_oci_content_and_archive_reject_substitution(self):
        content = self.data/'containerd/io.containerd.content.v1.content/blobs/sha256'
        content.mkdir(parents=True)
        payloads = {}
        def blob(raw, media):
            pin = sha(raw)
            (content/pin).write_bytes(raw)
            payloads['blobs/sha256/'+pin] = raw
            return dict(size=len(raw), digest='sha256:'+pin, mediaType=C.OCI+media)
        layer = blob(b'inert layer hash test', 'layer.v1.tar')
        settings = dict(User=C.USER, Env=C.ENV, WorkingDir='/', Entrypoint=['/usr/local/bin/lego'])
        cfg = blob(encode(dict(**C.PLATFORM, config=settings, rootfs=dict(type='layers',diff_ids=[layer['digest']]))),
                   'config.v1+json')
        desc = blob(encode(dict(schemaVersion=2, mediaType=C.OCI+'manifest.v1+json', config=cfg, layers=[layer])),
                    'manifest.v1+json')
        row = dict(Id=desc['digest'], Descriptor=desc, Os='linux', Architecture='amd64', Config=settings,
                   RootFS={'Layers':[layer['digest']]})
        with patch.object(C, 'single', return_value=row):
            good = C.image(self.data, 'lego', desc['digest'])
            with self.assertRaises(Refused):
                C.image(self.data, 'trivy', desc['digest'])
            (content/layer['digest'][7:]).write_bytes(b'changed')
            with self.assertRaises(Refused):
                C.image(self.data, 'lego', desc['digest'])
        payloads['index.json'] = encode(dict(schemaVersion=2, mediaType=C.OCI+'index.v1+json',
                                             manifests=[dict(desc, platform=C.PLATFORM)]))
        payloads['oci-layout'] = encode({'imageLayoutVersion':'1.0.0'})
        payloads['manifest.json'] = encode([dict(Config='blobs/sha256/'+good['config'][7:],
                                                 Layers=['blobs/sha256/'+good['layer'][7:]])])
        def validate(rows):
            with tarfile.open(self.bundle, 'w', format=tarfile.USTAR_FORMAT) as tar:
                for name, raw in rows:
                    info = tarfile.TarInfo(name)
                    info.size = len(raw)
                    tar.addfile(info, io.BytesIO(raw))
            C.archive(self.bundle, good)
        validate(payloads.items())
        with self.bundle.open('ab') as stream:
            stream.write(b'hidden')
        with self.assertRaises(Refused):
            C.archive(self.bundle, good)
        with tarfile.open(self.bundle, 'w', format=tarfile.PAX_FORMAT) as tar:
            info = tarfile.TarInfo('index.json')
            info.pax_headers = {'comment':'hidden extension'}
            info.size = 2
            tar.addfile(info, io.BytesIO(b'{}'))
        with self.assertRaises(Refused):
            C.archive(self.bundle, good)
        for rows in ([*payloads.items(), ('../other', b'hidden')], [*payloads.items(), ('index.json', b'{}')],
                     (payloads | {'manifest.json':b'[]'}).items(),
                     (payloads | {'blobs/sha256/'+good['layer'][7:]:b'other'}).items()):
            with self.assertRaises(Refused):
                validate(rows)
        self.assertFalse((self.data/'other').exists())

    def test_only_confirmed_resources_are_cleaned_up_after_interrupted_start(self):
        self.work.mkdir()
        token, cid = 'a'*32, 'b'*64
        lego = candidate('lego')
        row = readback(cid, token, lego, C.profile(lego, self.work, 'accounts'))
        calls = []
        def engine(*argv, **kwargs):
            calls.append(argv[0])
            if argv[0] == 'inspect':
                return SimpleNamespace(stdout=encode([row]))
            if argv[0] == 'start':
                row['State'].update(Running=True, Status='running')
                raise Refused('timeout')
            if argv[0] == 'stop':
                row['State'].update(Running=False, Status='exited')
            if argv[0] == 'ps':
                self.assertIn('--filter=id='+cid, argv)
                return SimpleNamespace(stdout=b'')
            return SimpleNamespace(stdout=cid.encode())
        with patch.object(S, 'docker', side_effect=engine), patch.object(C.uuid, 'uuid4', return_value=SimpleNamespace(hex=token)):
            with self.assertRaisesRegex(Refused, 'timeout'):
                C.sandbox(self.work, lego, 'accounts')
            self.assertEqual(['create','inspect','start','inspect','stop','inspect','rm','ps'], calls)
            calls.clear()
            row['Config']['Labels'] = {}
            with self.assertRaises(Refused):
                C.sandbox(self.work, lego, 'flags')
            self.assertEqual(['create', 'inspect'], calls)

    def test_complete_receipt_never_grants_security_or_dns_approval(self):
        self.enterContext(patch.object(C, 'inputs', return_value=self.data))
        self.enterContext(patch.object(C, 'local_host', return_value='test'))
        self.enterContext(patch.object(S, 'local_docker_configuration', return_value=nullcontext()))
        self.enterContext(patch.object(C, 'archive'))
        self.enterContext(patch.object(C, 'image', side_effect=lambda data, name, pin: candidate(name)))
        self.args.trivy_manifest = candidate('trivy')['manifest']
        self.args.lego_manifest = candidate('lego')['manifest']
        def simulate(work, tool, case):
            if case in (*C.VERSIONS, 'inventory', 'image'):
                return encode(report(case))
            if case in C.PROVIDERS:
                return ('provider '+case).encode()
            return {'flags':(' '.join('--'+s for s in C.FLAGS)).encode(),
                    'accounts':b'No accounts were found.'}.get(case,b'Version: 1.2.3')
        with patch.object(C, 'sandbox', side_effect=simulate), redirect_stderr(io.StringIO()):
            receipt = C.check(self.args)
        self.assertEqual(11, len(receipt['results']))
        self.assertEqual(1, receipt['results']['inventory']['packages'])
        self.assertTrue(receipt['functionalChecksPassed'])
        self.assertFalse(any(receipt[k] for k in ('productionAuthorized','securityQualified','dnsTested','certificateIssued')))
        self.assertEqual(receipt, S.typed_json((self.work/'compatibility.json').read_bytes()))


if __name__ == '__main__':
    unittest.main()
