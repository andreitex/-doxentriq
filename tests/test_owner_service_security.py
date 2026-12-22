"""Synthetic package scan proofs. No scanner, Docker daemon or network use."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).absolute().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('owner_service_security')
IMAGES = load('owner_images')
GATE = load('release-manifest')
sha = S._sha


def encode(value):
    return json.dumps(value, sort_keys=True).encode()


def digest(name):
    return 'sha256:'+sha(name.encode())


def now(offset):
    instant = datetime.now(timezone.utc) + timedelta(seconds=offset)
    return instant.isoformat(timespec='seconds').replace('+00:00', 'Z')


def data_fixture(*, incomplete=False):
    lock = {role: 'lab.invalid/'+role+'@'+digest(role) for role in GATE.upstream_roles('core')}
    pack = {'upstream.lock.json': encode(lock)}
    context = dict(monitoringProfile='core', upstreamLockSha256=sha(pack['upstream.lock.json']))
    info = dict(checkedAt=now(-120), productionAuthorized=False, tool=S.TOOL, releaseGate=S.GATE,
                lock=context['upstreamLockSha256'], images=lock, profile='core', feeds={})
    meta = {}
    for key, (version, file, repo) in S._FEEDS.items():
        doc = dict(UpdatedAt=now(-1800), DownloadedAt=now(-300), NextUpdate=now(1800), Version=version)
        meta[version] = doc
        pack[key+'.metadata.json'] = encode(doc)
        fields = {file: sha(file.encode()), 'metadata.json': sha(encode(doc))}
        context.update({key+'/'+name: value for name, value in fields.items()})
        info['feeds'][key] = dict(schema=version, source='ghcr.io/aquasecurity/'+repo+'@'+digest(key),
                                  metadata=doc, files=fields, bytes=256 << 20)
    info['context'] = sha(encode(context))
    pack['refresh.json'] = encode(info)
    summary = dict(source=sha(pack['refresh.json']), profile='core', context=info['context'], scanner=S.TOOL,
                   gate=S.GATE, args=S._ARGUMENTS, results={}, checkedAt=now(-10), upstreamAccepted=sorted(lock),
                   upstreamRechecked=True, productionAuthorized=False, published=False)
    for role, names in [('mysql', ['mysql-community-server-minimal', 'libc']), ('redis', ['redis', 'zlib']),
                        ('rabbitmq', ['rabbitmq-server', 'erlang-erts'])]:
        if incomplete and role == 'redis':
            names = ['.redis-rundeps', 'zlib']
        if incomplete and role == 'rabbitmq':
            names = ['busybox', 'zlib']
        packages = [dict(ID=name+'-1', Name=name, Version='1.0', Arch='x86_64') for name in names]
        family, version, branch = ('oracle', '9.9', '9') if role == 'mysql' else ('alpine', '3.25.1', '3.25')
        config, diff = digest(role+'-config'), digest(role+'-diff')
        stamp = now(-60)
        image = dict(architecture='amd64', os='linux', rootfs=dict(type='layers', diff_ids=[diff]))
        metadata = dict(OS=dict(Family=family, Name=version), ImageID=config, ImageConfig=image,
                        Layers=[dict(DiffID=diff)], DiffIDs=[diff])
        report = dict(ArtifactID=config, ArtifactType='container_image', SchemaVersion=2, Trivy=dict(Version=S.VERSION),
                      Metadata=metadata, Results=[dict(Target=role, Class='os-pkgs', Type=family, Packages=packages)],
                      CreatedAt=stamp)
        lines = ['INFO\t[vex] Skipping VEX repository update', 'INFO\t[vuln] Vulnerability scanning is enabled',
                 f'INFO\tDetected OS\tfamily="{family}" version="{version}"']
        repo = '' if role == 'mysql' else f' repository="{branch}"'
        compared = len(names)
        if incomplete and role == 'mysql':
            compared -= 1
        if incomplete and role == 'rabbitmq':
            lines.append(f'WARN\tThis OS version is not on the EOL list\tfamily="{family}" version="{branch}"')
            repo = ' repository=""'
        lines.extend([f'INFO\t[{family}] Detecting vulnerabilities...\tos_version="{branch}"{repo} pkg_num={compared}',
                      'INFO\tNumber of language-specific files\tnum=0'])
        diagnostics = ''.join(stamp+'\t'+message+'\n' for message in lines).encode()
        stem = 'upstream-'+role
        raw = encode(report)
        receipt = GATE._scan_receipt(raw, (config, [diff]), meta, stem, lock[role], info['context'], profile='core')
        pack[stem+'.json'] = raw
        pack[stem+'.inventory.json'] = encode(receipt)
        pack[stem+'.stderr'] = diagnostics
        summary['results'][role] = dict(accepted=True, sameCoverageCounts=True, scannerExit=0, severity={}, findings=[],
                                        manifest=digest(role), archiveSha256=sha(role.encode()), reportSha256=sha(raw),
                                        receiptSha256=sha(encode(receipt)), stderrSha256=sha(diagnostics), config=config,
                                        diffIds=[diff], scanned=stamp, previousPackageCount=len(names),
                                        packages={family: len(names)})
    pack['summary.json'] = encode(summary)
    return pack, {role: lock[role] for role in S.ROLES}


def alter_report(pack, change):
    # Rebind both hashes so a negative test must still enforce the actual policy.
    stem = 'upstream-redis'
    report = json.loads(pack[stem+'.json'])
    change(report)
    pack[stem+'.json'] = encode(report)
    receipt = json.loads(pack[stem+'.inventory.json'])
    receipt['reportSha256'] = sha(pack[stem+'.json'])
    pack[stem+'.inventory.json'] = encode(receipt)
    summary = json.loads(pack['summary.json'])
    summary['results']['redis'].update(reportSha256=receipt['reportSha256'], receiptSha256=sha(encode(receipt)))
    pack['summary.json'] = encode(summary)


class Evidence(unittest.TestCase):
    def setUp(self):
        self.pack, self.lock = data_fixture()

    def check(self, *, method=S.verify_packages, guard=lambda: None, approved=None):
        @contextmanager
        def snapshot(path, images):
            yield self.pack
        with patch.object(S, '_protected', snapshot):
            return method(None, approved or S._pin(self.pack), self.lock, IMAGES, guard, GATE)

    def test_strict_check_returns_exact_resolver_inputs(self):
        result = self.check(method=S.verify)
        self.assertEqual(IMAGES._reviewed(result), {role: (ref, digest(role+'-config')) for role, ref in self.lock.items()})
        self.assertEqual(self.check()['scope'], 'package-inventory-only')
        self.assertFalse(self.check()['productionAuthorized'])

    def test_realistic_blind_spots_do_not_qualify(self):
        self.pack, self.lock = data_fixture(incomplete=True)
        proof = self.check()
        self.assertEqual(proof['uncovered'], dict(redis=['redis'], rabbitmq=['rabbitmq', 'erlang']))
        self.assertEqual(proof['comparisonGaps'], dict(mysql=['partial-package-comparison'],
                         rabbitmq=['unknown-os-lifecycle', 'unknown-advisory-repository']))
        self.assertEqual(proof['packages']['mysql']['compared'], 1)
        with self.assertRaises(ValueError):
            self.check(method=S.verify)

    def test_diagnostics_cannot_claim_coverage_or_introduce_warnings(self):
        for old, new in [(b'pkg_num=2', b'pkg_num=0'), (b'\tINFO\t', b'\tWARN\t'),
                         (b'num=0', b'num=1'), (b'alpine', b'unknown')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.pack, self.lock = data_fixture()
                key = 'upstream-redis.stderr'
                self.pack[key] = self.pack[key].replace(old, new)
                summary = json.loads(self.pack['summary.json'])
                summary['results']['redis']['stderrSha256'] = sha(self.pack[key])
                self.pack['summary.json'] = encode(summary)
                self.check()

    def test_findings_or_incomplete_scans_still_block_with_new_receipt_hashes(self):
        for change in (
            lambda v: v['Results'][0].update(Vulnerabilities=[dict(Severity='MEDIUM')]),
            lambda v: v['Results'][0].update(Vulnerabilities=[dict(Severity='UNKNOWN')]),
            lambda v: v.update(SuppressedFindings=[{}]),
            lambda v: v.update(Errors=['PRIVATE_SENTINEL']),
            lambda v: v['Metadata']['OS'].update(EOSL=True),
            lambda v: v['Metadata']['ImageConfig'].update(architecture='arm64'),
            lambda v: v['Metadata'].update(DiffIDs=[digest('foreign')]),
            lambda v: v.update(ArtifactID=digest('other')),
            lambda v: v['Results'][0].update(Packages=[]),
            lambda v: v['Results'][0]['Packages'][0].update(Version='unknown'),
            lambda v: v.update(CreatedAt=now(-86401)),
        ):
            with self.subTest(change=change):
                self.pack, self.lock = data_fixture()
                alter_report(self.pack, change)
                with self.assertRaises(ValueError) as caught:
                    self.check()
                self.assertNotIn('PRIVATE_SENTINEL', str(caught.exception))
                self.assertIsNone(caught.exception.__context__)

    def test_stale_feed_context_and_unreviewed_arguments_or_tools_refused(self):
        for change in (
            lambda v: v.update(args=v['args']+['--ignore-unfixed']),
            lambda v: v.update(scanner='a'*64),
            lambda v: v.update(gate='b'*64),
            lambda v: v.update(context='c'*64),
            lambda v: v.update(upstreamRechecked=False),
            lambda v: v.update(checkedAt=now(120)),
            lambda v: v['results']['mysql'].update(config=digest('other')),
            lambda v: v['results']['mysql'].update(previousPackageCount=True),
            lambda v: v['results']['mysql'].update(scannerExit=False),
            lambda v: v['results']['mysql'].update(scannerExit=1),
            lambda v: v['results']['mysql'].update(sameCoverageCounts=False),
            lambda v: v['results']['mysql'].update(findings=[{}]),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.pack, self.lock = data_fixture()
                summary = json.loads(self.pack['summary.json'])
                change(summary)
                self.pack['summary.json'] = encode(summary)
                self.check()

    def test_digest_replay_against_other_pack_or_service_lock_refused(self):
        with self.assertRaises(ValueError):
            self.check(approved='a'*64)
        self.lock['mysql'] = self.lock['redis']
        with self.assertRaises(ValueError):
            self.check()
        for key in ('db.metadata.json', 'java-db.metadata.json', 'upstream.lock.json',
                    'upstream-redis.inventory.json', 'refresh.json'):
            self.pack, self.lock = data_fixture()
            self.pack[key] = b'{"a":1,"a":2}'
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.check()

    def test_guard_rechecks_and_denies_mutations_or_clock_change(self):
        expiry = self.check()['expiresAtNs']
        for reason in ('expiry', 'clock', 'changed', 'denied', 'exception'):
            self.pack, self.lock = data_fixture()
            count = 0

            def guard():
                nonlocal count
                count += 1
                if count == 2:
                    if reason == 'changed':
                        self.lock.pop('mysql')
                    elif reason == 'denied':
                        return False
                    elif reason == 'exception':
                        raise RuntimeError('PRIVATE_SENTINEL')

            start = S.time.time_ns()
            finish = {'expiry': expiry+10**10, 'clock': start-1}.get(reason, start)
            with self.subTest(reason=reason), patch.object(S.time, 'time_ns', side_effect=[start, start, finish]):
                with self.assertRaises(ValueError) as caught:
                    self.check(guard=guard)
                self.assertEqual(count, 2)
                self.assertNotIn('PRIVATE_SENTINEL', str(caught.exception))

    def test_both_feeds_required_at_their_exact_expiry(self):
        for key in ('db.metadata.json', 'java-db.metadata.json'):
            cutoff = IMAGES.S.feed_timestamp(json.loads(self.pack[key])['NextUpdate'])
            with self.subTest(key=key), patch.object(S.time, 'time_ns', return_value=cutoff), self.assertRaises(ValueError):
                self.check()


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
class Protected(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run'))
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root/'evidence'
        self.path.mkdir(mode=0o700)
        pack, self.lock = data_fixture()
        for name, data in pack.items():
            src = self.root/S._FILES[name][0]
            src.parent.mkdir(mode=0o700, exist_ok=True, parents=True)
            src.write_bytes(data)
        files, self.pin = S.prepare(self.root, IMAGES, GATE)
        self.assertEqual(pack, files)
        self.assertEqual(self.pin, S._pin(pack))
        for name, data in files.items():
            p = self.path/name
            p.write_bytes(data)
            p.chmod(0o600)
        self.file = self.path/'upstream-mysql.json'

    def verify(self, guard=lambda: None):
        return S.verify(self.path, self.pin, self.lock, IMAGES, guard, GATE)

    def test_actual_protected_tree_and_permission_checks(self):
        self.assertEqual(set(self.verify()), set(S.ROLES))
        self.path.chmod(0o755)
        with self.assertRaises(ValueError):
            self.verify()
        self.path.chmod(0o700)
        self.file.chmod(0o640)
        with self.assertRaises(ValueError):
            self.verify()

    def test_links_mount_change_and_extra_file(self):
        extra = self.path/'extra'
        extra.touch()
        with self.assertRaises(ValueError):
            self.verify()
        extra.unlink()
        with patch.object(IMAGES, '_mount', side_effect=lambda fd: b'2' if os.path.samestat(
                os.fstat(fd), self.file.stat()) else b'1'), self.assertRaises(ValueError):
            self.verify()
        alias = self.root/'alias'
        alias.hardlink_to(self.file)
        with self.assertRaises(ValueError):
            self.verify()
        self.file.unlink()
        self.file.symlink_to(alias)
        with self.assertRaises(ValueError):
            self.verify()

    def test_byte_identical_replacement_during_guard_refuses(self):
        calls = 0

        def guard():
            nonlocal calls
            calls += 1
            if calls == 2:
                replacement = self.root/'copy'
                replacement.write_bytes(self.file.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(self.file)
        with self.assertRaises(ValueError):
            self.verify(guard)
        self.assertEqual(calls, 2)


if __name__ == '__main__':
    unittest.main()
