"""Verify the publication gate with synthetic images. No engine or network needed."""
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
import copy
import gzip
import hashlib
import io
import json
import os
import runpy
import tarfile
import tempfile
import unittest
from unittest.mock import patch

G = runpy.run_path(str(Path(__file__).resolve().parents[1]/'scripts/release-manifest.py'))
Blocked = G['Blocked']
NOW = datetime(2026, 8, 1, 11, 0, tzinfo=timezone.utc)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return json.dumps(obj).encode()


class Gate(unittest.TestCase):
    def setUp(self):
        self.clock = self.enterContext(patch.dict(G['recheck_upstream'].__globals__, _scan_time=lambda: NOW))
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/'image.tar'
        self.body = b'fixture'
        self.ids = ['sha256:'+sha(self.body)]
        self.config = dict(os='linux', architecture='amd64', rootfs=dict(type='layers', diff_ids=self.ids))
        self.cid = 'sha256:'+sha(encode(self.config))
        self.feeds = {v:dict(Version=v, UpdatedAt='2026-08-01T10:00:00Z', NextUpdate='2026-08-01T12:00:00Z')
                      for v in (1, 2)}
        self.report = dict(SchemaVersion=2, ArtifactType='container_image', CreatedAt='2026-08-01T10:30:00Z',
                           Trivy=dict(Version='test'), Metadata=dict(ImageID=self.cid, ImageConfig=self.config,
                           DiffIDs=self.ids, OS=dict(Family='alpine', Name='test')),
                           Results=[dict(Type='alpine', Packages=[dict(Name='fixture')])])

    def image(self, wrong_body=False, wrong_name=False, compressed=False, legacy=False, duplicate=False):
        blob = b'changed' if wrong_body else self.body
        if compressed:
            blob = gzip.compress(blob)
        prefix = 'blobs/sha256/'
        layer = 'a'*64+'/layer.tar' if legacy else prefix+('1'*64 if wrong_name else sha(blob))
        config = self.cid[7:]+'.json' if legacy else prefix+self.cid[7:]
        with tarfile.open(self.path, 'w') as archive:
            for name, raw in [('manifest.json',encode([dict(Config=config, Layers=[layer])])),
                              (config,encode(self.config)), (layer,blob)] + ([(layer,blob)] if duplicate else []):
                info = tarfile.TarInfo(name)
                info.size = len(raw)
                archive.addfile(info, io.BytesIO(raw))
        return G['saved_image'](self.path)

    def verify(self, report=None, role='upstream-redis', *, profile='full'):
        return G['evaluate'](report or self.report, (self.cid,self.ids), self.feeds, NOW, role, profile=profile)

    def test_archive_formats(self):
        for opts in ({}, dict(legacy=True), dict(compressed=True)):
            self.assertEqual(self.image(**opts), (self.cid,self.ids))

    def test_corrupt_layer_or_archive(self):
        for opts in (dict(wrong_body=True), dict(wrong_body=True, compressed=True),
                     dict(duplicate=True), dict(wrong_name=True)):
            with self.subTest(case=opts), self.assertRaises(Blocked):
                self.image(**opts)

    def test_wrong_config(self):
        self.config['architecture'] = 'arm64'
        with self.assertRaises(Blocked):
            self.image()

    def test_low_does_not_authorize_production(self):
        self.report['Results'][0]['Vulnerabilities'] = [dict(Severity='LOW')]
        receipt = self.verify()
        self.assertEqual(receipt['packages'], 1)
        self.assertEqual(receipt['role'], 'upstream-redis')
        self.assertFalse(receipt['productionAuthorized'])

    def test_advisories(self):
        for severity in ['MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN', '', None]:
            self.report['Results'][0]['Vulnerabilities'] = [dict(Severity=severity)]
            with self.subTest(severity=severity), self.assertRaises(Blocked):
                self.verify()

    def test_report_and_coverage(self):
        for patch in (dict(SuppressedFindings=[{}]), dict(Errors=['timeout']), dict(Results=[]),
                      dict(Results=[dict(Type='alpine', Packages=[])]), dict(SchemaVersion=1),
                      dict(CreatedAt='2026-08-01T11:03:00Z'), dict(CreatedAt='2026-08-01T09:59:59Z')):
            with self.subTest(patch=patch), self.assertRaises(Blocked):
                self.verify(dict(self.report, **patch))

    def test_report_binding(self):
        for patch in (dict(OS=dict(Family='alpine', Name='old', EOSL=True)), dict(ImageID='sha256:'+'1'*64),
                      dict(DiffIDs=[]), dict(ImageConfig=dict(self.config,architecture='arm64'))):
            with self.subTest(patch=patch), self.assertRaises(Blocked):
                self.verify(dict(self.report, Metadata=dict(self.report['Metadata'], **patch)))

    def test_role_coverage(self):
        for role in ['upstream-trivy','upstream-keycloak','upstream-grafana','typo','runtime']:
            with self.subTest(role=role), self.assertRaises(Blocked):
                self.verify(role=role)
        self.report['Results'].append(dict(Type='jar', Packages=[dict(Name='fixture')]))
        self.assertEqual(self.verify(role='upstream-keycloak')['packages'], 2)

    def test_promtool_is_not_the_server(self):
        packages = [dict(Name='fixture', Version='1.0')]
        self.report['Results'].append(dict(Type='gobinary', Target='bin/promtool', Packages=packages))
        with self.assertRaisesRegex(Blocked, 'service executable'):
            self.verify(role='upstream-prometheus')
        self.report['Results'].append(dict(Type='gobinary', Target='/bin/prometheus', Packages=packages))
        self.assertEqual(self.verify(role='upstream-prometheus')['packages'], 3)

    def stage_scans(self, profile='full'):
        base = self.path.parent
        refs = {name:'fixture.invalid/'+name+'@'+self.cid for name in G['upstream_roles'](profile)}
        lock = base/'upstream.lock.json'
        lock.write_bytes(encode(refs))
        pin = sha(lock.read_bytes())
        table = base/'scan-inputs.tsv'
        table.write_bytes(''.join(f'{k}\t{refs[k]}\n' for k in sorted(refs)).encode())
        for version, folder, name in [(2,'db','trivy.db'), (1,'java-db','trivy-java.db')]:
            parent = base/'scan-cache'/folder
            parent.mkdir(parents=True)
            (parent/'metadata.json').write_bytes(encode(self.feeds[version]))
            (parent/name).write_bytes(b'fixture')
        _, context = G['review_inputs'](base, pin, profile=profile)
        reports = base/'reports'
        reports.mkdir()
        for name, ref in [*refs.items(), ('platform', 'fixture.invalid/platform:1')]:
            role = 'upstream-'+name if name in refs else name
            report = copy.deepcopy(self.report)
            if name in G['GO_ENTRYPOINTS']:
                report['Results'].append(dict(Type='gobinary', Target='bin/'+G['GO_ENTRYPOINTS'][name],
                                              Packages=[dict(Name='fixture', Version='1.0')]))
            if name == 'keycloak':
                report['Results'].append(dict(Type='jar', Packages=[dict(Name='fixture', Version='1.0')]))
            (reports/(role+'.json')).write_bytes(encode(report))
            receipt = dict(self.verify(report, role, profile=profile), reference=ref,
                           contextSha256=context, reportSha256=sha(encode(report)))
            (reports/(role+'.inventory.json')).write_bytes(encode(receipt))
        return base, pin, context, refs

    def test_monitoring_contract_for_both_manifests(self):
        images = {name:name for name in G['UPSTREAM_ROLES'] | {'platform','runtime','dependency_proxy'}}
        full = G['monitoring_services'](images)
        self.assertEqual(set(full), {'serviceImages'})
        self.assertEqual(len(full['serviceImages']), 15)
        self.assertEqual(full['serviceImages']['grafana'], images['grafana'])
        with self.assertRaises(Blocked):
            G['monitoring_services'](images, profile='core')
        del images['grafana']
        with self.assertRaises(Blocked):
            G['monitoring_services'](images)
        del full['serviceImages']['grafana']
        self.assertEqual(G['monitoring_services'](images, profile='core'), dict(full, monitoringProfile='core'))
        self.assertIn('deploy/config/grafana-datasources.yml', G['COMPANY_DEPLOYMENT'])

    def test_core_only_for_unsigned_complete_production(self):
        args = ['bundle', 'fixture.invalid', 'v1', 'a'*64, 'b'*64]
        with patch.dict(os.environ, {}, clear=True), redirect_stderr(io.StringIO()):
            self.assertEqual(G['production_args'](args).profile, 'full')
            core = [*args, '--profile','core']
            with self.assertRaises(SystemExit):
                G['production_args'](core)
            os.environ['COMPLETE_PLATFORM_REVISION'] = 'a'*40
            self.assertEqual(G['production_args'](core).profile, 'core')
            for name in ['SIGNING_KEY', 'WITH_GRAFANA']:
                with patch.dict(os.environ,{name:'1'}), self.assertRaises(SystemExit):
                    G['production_args'](core)

    def test_core_recheck_is_explicit_and_all_included_roles_are_required(self):
        base, pin, context, refs = self.stage_scans('core')
        self.assertEqual(len(refs), 13)
        self.assertNotIn('grafana', refs)
        args = [str(base),pin]
        with self.assertRaises(Blocked):
            G['check_scan_inputs_cli'](args)
        with redirect_stdout(io.StringIO()) as out:
            G['check_scan_inputs_cli'](args+['--profile','core'])
        self.assertEqual(out.getvalue().strip(), context)
        with self.assertRaises(Blocked):
            G['check_scan_inputs_cli'](args+[context])
        G['check_scan_inputs_cli'](args+[context,'--profile','core'])
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            G['check_scan_inputs_cli'](args+['--profile','full','--profile','core'])
        row = dict(tag='fixture.invalid/platform:1', sourceConfigId=self.cid, filesystemDiffIds=self.ids)
        def recheck():
            return G['recheck_upstream'](base, pin, context, profile='core', published=[row])
        self.assertEqual(recheck(), refs)
        extra = base/'reports/upstream-grafana.json'
        extra.write_bytes(encode(self.report))
        with self.assertRaises(Blocked):
            recheck()
        extra.unlink()
        for name in ['upstream-loki', 'platform']:
            path = base/'reports'/(name+'.inventory.json')
            original = path.read_bytes()
            receipt = json.loads(original)
            self.assertEqual(receipt.pop('monitoringProfile'), 'core')
            path.write_bytes(encode(receipt))
            with self.assertRaises(Blocked):
                recheck()
            path.write_bytes(original)
        (base/'reports/upstream-trivy.inventory.json').unlink()
        with self.assertRaises(Blocked):
            recheck()

    def test_full_recheck_cannot_skip_included_grafana(self):
        base, pin, context, refs = self.stage_scans()
        with self.assertRaises(Blocked):
            G['recheck_upstream'](base, pin, context, profile='core')
        path = base/'reports/upstream-grafana.inventory.json'
        path.unlink()
        with self.assertRaises(Blocked):
            G['recheck_upstream'](base, pin, context)

    def test_core_scan_cli_preserves_coverage_and_refuses_grafana(self):
        base, pin, context, refs = self.stage_scans('core')
        self.image()
        args = ['--archive', str(self.path), '--report', str(base/'reports/upstream-redis.json'),
                '--cache', str(base/'scan-cache'), '--reference', refs['redis'], '--context', context,
                '--profile', 'core', '--role']
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            self.assertEqual(G['verify_scan_cli'](args+['upstream-redis']), 0)
            self.assertEqual(G['verify_scan_cli'](args+['upstream-loki']), 1)
            self.assertEqual(G['verify_scan_cli'](args+['upstream-grafana']), 1)
        self.assertEqual(json.loads(out.getvalue())['monitoringProfile'], 'core')
        self.report['Results'].append(dict(Type='gobinary',Target='bin/grafana',Packages=[dict(Name='fixture')]))
        self.assertEqual(self.verify(role='upstream-grafana')['packages'], 2)
        with self.assertRaises(Blocked):
            self.verify(role='upstream-grafana', profile='core')
        with self.assertRaises(Blocked):
            self.verify(profile='auto')

    def test_lock_feed_and_all_upstream_receipts_remain_bound(self):
        base, pin, context, refs = self.stage_scans()
        self.assertEqual(G['recheck_upstream'](base, pin, context), refs)
        lock, table, reports = base/'upstream.lock.json', base/'scan-inputs.tsv', base/'reports'
        parent = base/'scan-cache/java-db'
        for file in [lock, table, parent/'metadata.json', parent/'trivy-java.db',
                     base/'scan-cache/db/trivy.db', reports/'upstream-caddy.json',
                     reports/'upstream-grafana.inventory.json']:
            before = file.read_bytes()
            file.write_bytes(before+b'x')
            with self.subTest(file=file.name), self.assertRaises(ValueError):
                G['recheck_upstream'](base, pin, context)
            file.write_bytes(before)
        (reports/'upstream-keycloak.inventory.json').unlink()
        with self.assertRaises(Blocked):
            G['recheck_upstream'](base, pin, context)

    def test_cli_receipt_format_remains_compatible(self):
        base, _, context, refs = self.stage_scans()
        self.image()
        report = base/'reports/upstream-redis.json'
        with redirect_stdout(io.StringIO()) as out:
            rc = G['verify_scan_cli'](['--archive', str(self.path), '--report', str(report),
                                       '--cache', str(base/'scan-cache'), '--role', 'upstream-redis',
                                       '--context', context, '--reference', refs['redis']])
        self.assertEqual(rc, 0)
        expected = dict(role='upstream-redis', imageConfig=self.cid, packages=1, types=['alpine'],
                        scope='package-inventory-only', productionAuthorized=False, scannerVersion='test',
                        reference=refs['redis'], contextSha256=context, reportSha256=sha(report.read_bytes()))
        self.assertEqual(out.getvalue(), json.dumps(expected, sort_keys=True)+'\n')

    def test_exact_receipt_fields_and_types(self):
        base, pin, context, refs = self.stage_scans()
        path = base/'reports/upstream-redis.inventory.json'
        original = json.loads(path.read_bytes())
        for change in (dict(packages=True), dict(packages=1.0), dict(types=[]), dict(role='upstream-node'),
                       dict(reference=refs['node']), dict(productionAuthorized=0), dict(added=True),
                       dict(scope='all'), dict(scannerVersion='different'), dict(contextSha256='0'*64),
                       dict(imageConfig='sha256:'+'1'*64)):
            path.write_bytes(encode(dict(original, **change)))
            with self.subTest(change=change), self.assertRaises(Blocked):
                G['recheck_upstream'](base, pin, context)
        del original['productionAuthorized']
        path.write_bytes(encode(original))
        with self.assertRaises(Blocked):
            G['recheck_upstream'](base, pin, context)

    def test_rehashed_report_still_requires_coverage_health_and_valid_layers(self):
        base, pin, context, _ = self.stage_scans()
        report = base/'reports/upstream-prometheus.json'
        receipt = base/'reports/upstream-prometheus.inventory.json'
        original = json.loads(report.read_bytes())
        record = json.loads(receipt.read_bytes())
        def cases():
            for ids in ([], self.ids * 129, ['sha256:'+'0'*64], ['bad'], self.ids[0], None):
                trial = copy.deepcopy(original)
                trial['Metadata']['DiffIDs'] = trial['Metadata']['ImageConfig']['rootfs']['diff_ids'] = ids
                yield trial
            for edit in (dict(Target='bin/promtool'), dict(Errors=['timeout']),
                         dict(Vulnerabilities=[dict(Severity='HIGH')])):
                trial = copy.deepcopy(original)
                trial['Results'][-1].update(edit)
                yield trial
            yield dict(original, CreatedAt='2026-07-30T00:00:00Z')
        for index, trial in enumerate(cases()):
            report.write_bytes(encode(trial))
            receipt.write_bytes(encode(dict(record, reportSha256=sha(report.read_bytes()))))
            with self.subTest(case=index), self.assertRaises(Blocked):
                G['recheck_upstream'](base, pin, context)

    def test_final_registry_binding_and_deadline(self):
        base, pin, context, refs = self.stage_scans()
        row = dict(tag='fixture.invalid/platform:1', sourceConfigId=self.cid, filesystemDiffIds=self.ids)
        mirror = dict(row, tag='fixture.invalid/base-node:1')
        def check(*rows):
            return G['recheck_upstream'](base, pin, context, published=rows)
        self.assertEqual(check(row, mirror), refs)
        for change in (dict(tag='fixture.invalid/platform:2'), dict(sourceConfigId='sha256:'+'1'*64),
                       dict(tag='fixture.invalid/upstream-redis:1'), dict(tag=None),
                       dict(filesystemDiffIds=[]), dict(filesystemDiffIds=['sha256:'+'2'*64])):
            with self.subTest(change=change), self.assertRaises(Blocked):
                check(dict(row, **change))
        with self.assertRaises(Blocked):
            check(dict(mirror, filesystemDiffIds=None))
        self.clock['_scan_time'] = lambda: NOW + timedelta(hours=1)
        with self.assertRaisesRegex(Blocked, 'stale'):
            check(row)
        self.clock['_scan_time'] = lambda: NOW
        path = base/'reports/platform.json'
        altered = json.loads(path.read_bytes())
        altered['Results'][0]['Vulnerabilities'] = [dict(Severity='MEDIUM')]
        path.write_bytes(encode(altered))
        receipt = base/'reports/platform.inventory.json'
        receipt.write_bytes(encode(dict(json.loads(receipt.read_bytes()), reportSha256=sha(path.read_bytes()))))
        with self.assertRaisesRegex(Blocked, 'publication'):
            check(row)

    def test_database_date_schema_and_presence(self):
        for version in (1, 2):
            for patch in (dict(Version=3), dict(NextUpdate='2026-08-01T11:00:00Z'),
                          dict(UpdatedAt='2026-07-31T10:59:00Z'), dict(UpdatedAt='2026-08-01T10:45:00Z')):
                backup = copy.deepcopy(self.feeds)
                self.feeds[version].update(patch)
                with self.assertRaises(Blocked):
                    self.verify()
                self.feeds = backup
        self.feeds.pop(1)
        with self.assertRaises(Blocked):
            self.verify()

    def test_parser(self):
        for invalid in [b'{"x":{"y":1,"y":1}}', b'{"a":NaN}']:
            with self.assertRaises(Blocked):
                G['parse'](invalid)


if __name__ == '__main__':
    unittest.main()
