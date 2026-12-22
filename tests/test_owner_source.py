"""Owner-only schema-4 stage tests. No image, package or release is published."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/owner_source.py'
SPEC = importlib.util.spec_from_file_location('owner_staging_test', SCRIPT)
O = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(O)
P, V = O.PLATFORM, O.V


def reference(name):
    return 'example.invalid/images/' + name + '@sha256:' + O.sha(name.encode())


def fixture_configs(profile='full'):
    assert profile in ('full', 'core')
    keys = O.IMAGES.KEYS - {'grafana'} if profile == 'core' else O.IMAGES.KEYS
    images = {name: reference(name) for name in keys}
    runtime = dict(schemaVersion=1, registry='registry:5000', scannerImage=images['trivy'],
                   scannerCache='/data/security-cache', dependencyProxy='http://dependency-proxy:3128',
                   allowedPackageHosts=['registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org'],
                   serviceImages={key: images[name] for key, name in O.SERVICES.items()
                                  if profile == 'full' or key != 'grafana'}, templates={})
    if profile == 'core':
        runtime['monitoringProfile'] = profile
    mirrors = []
    for language, names, command in (
            ('node', ('node-web', 'node-api', 'node-mcp', 'node-worker'), ['node', '/app/server.mjs']),
            ('python', ('python-api',), ['python', '/app/server.py'])):
        base = reference('base-' + language)
        private = 'registry:5000/base/' + language + '@' + base.split('@')[1]
        mirrors.append(dict(sourceImage=base, targetImage=private))
        for name in names:
            runtime['templates'][name] = dict(toolchainImage=base, runtimeImage=private,
                                              entrypoint=command, port=8080)
    return {'images.lock.json': V.canonical(images), 'runtime-manifest.json': V.canonical(runtime),
            'approved-mirrors.json': V.canonical(mirrors)}


def platform_fixture(files, modes, profile='full'):
    tree = P._tree([(name, modes[name], P._blob(files[name])) for name in sorted(files)])
    archive = P._build('c'*40, tree, files, modes)

    def manifest(scope, names):
        return V.canonical(dict(schemaVersion=1, scope=scope, files=[
            dict(path=name, bytes=len(files[name]), sha256=O.sha(files[name])) for name in names]))

    return {
        'company-sources.json': manifest('COMPANY_SOURCE_BYTES_ONLY', V.COMPANY_SOURCES),
        'company-deployment.json': manifest('COMPANY_DEPLOYMENT_BYTES_ONLY', V.COMPANY_DEPLOYMENT),
        'platform-sources.json': archive.manifest_bytes, 'platform-sources.tar.gz': archive.archive_bytes,
        **fixture_configs(profile),
    }


def emit(bundle, data):
    rows = {}
    for name, raw in data.items():
        (bundle / name).write_bytes(raw)
        rows[name] = dict(bytes=len(raw), sha256=O.sha(raw))
    raw = V.canonical(dict(schemaVersion=4, version='source-test', architecture='x86_64',
                           createdAt='2026-10-13T01:00:00Z', files=rows))
    (bundle / 'release.json').write_bytes(raw)
    return O.sha(raw)


def snapshot(directory):
    return {path.relative_to(directory): O.identity(path.lstat()) for path in directory.rglob('*')}


def invoke(*args):
    return subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), *args],
                          stdin=subprocess.DEVNULL, capture_output=True, timeout=60)


def writable(directory):
    # Restore test-owned directory write permission for TemporaryDirectory.
    for root, _, _ in os.walk(directory, followlinks=False):
        os.chmod(root, 0o700)


@unittest.skipUnless(sys.platform == 'linux', 'Linux protected filesystem required')
class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        paths = P.REQUIRED_ANCHORS.union(V.COMPANY_SOURCES, V.COMPANY_DEPLOYMENT)
        files = {path: b'inert\n' for path in paths}
        files.update({prefix + '/fixture.txt': b'' for prefix in P.SOURCE_ROOTS})
        for name in ('scripts/platform_source.py', 'scripts/resolve-images.py', 'scripts/bootstrap.py'):
            files[name] = b'raise AssertionError("candidate code was executed")\n'
        modes = {name: '100644' for name in files}
        modes['scripts/install.sh'] = '100755'
        cls.payload = platform_fixture(files, modes)
        cls.files = files

    def setUp(self):
        default = '/run' if os.geteuid() == 0 else str(Path.home())
        temp = tempfile.TemporaryDirectory(prefix='owner-source-', dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', default))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.addCleanup(writable, self.root)
        self.bundle = self.root / 'bundle'
        self.bundle.mkdir(mode=0o700)
        self.destination = self.root / 'staged'
        self.pin = emit(self.bundle, self.payload)

    def stage(self):
        return O.stage(self.bundle, self.destination, self.pin)

    def test_cli_stage_recheck_and_retry_preserve_files(self):
        rest = ['--destination', self.destination, '--release-sha256', self.pin]
        first = invoke('stage', '--bundle', self.bundle, *rest)
        self.assertEqual(first.returncode, 0, first.stderr)
        result = json.loads(first.stdout)
        self.assertTrue(result['created'])
        self.assertFalse(result['signatureVerified'] or result['productionAuthorized'] or result['servicesStarted'])
        self.assertEqual(result['scope'], 'OWNER_SOURCE_ONLY')
        self.assertEqual(result['fileCount'], len(self.files))
        before = snapshot(self.destination)
        for command in [('stage', '--bundle', self.bundle), ('check',)]:
            answer = invoke(*command, *rest)
            self.assertEqual(answer.returncode, 0, answer.stderr)
            self.assertEqual(json.loads(answer.stdout), {**result, 'created': False})
            self.assertEqual(before, snapshot(self.destination))

    def test_downstream_bytes_are_immutable_and_separate_from_company_authority(self):
        first, _ = self.stage()
        self.assertEqual(O.profile(first.release), 'full')
        self.assertNotIn('monitoringProfile', json.loads(first.receipt))
        self.bundle.rename(self.root / 'retained')
        observed = O.check(self.destination, self.pin)
        self.assertEqual(first, observed)
        self.assertEqual(dict(observed.files), self.files)
        self.assertEqual(observed.git_modes['scripts/install.sh'], '100755')
        self.assertNotIn('release.sig', observed.release)
        self.assertEqual(set(observed.release), set(V.SIGNED_PLATFORM_FILES) | {'release.json'})
        with self.assertRaises(TypeError):
            observed.files['README.md'] = b'changed'
        with self.assertRaises(V.ReleaseUnavailable):
            V.require_platform_source(observed)
        for child in self.destination.rglob('*'):
            self.assertEqual(stat.S_IMODE(child.stat().st_mode), 0o500 if child.is_dir() else 0o400)

    def test_explicit_core_stage_preserves_archive_and_remains_owner_only(self):
        contents = {**self.payload, **fixture_configs('core')}
        core_pin = emit(self.bundle, contents)
        with self.assertRaises(O.Refused):
            self.stage()  # Original reviewed full digest still required.
        self.assertFalse(self.destination.exists())
        self.pin = core_pin
        first, created = self.stage()
        self.assertTrue(created)
        self.assertEqual(O.profile(first.release), 'core')
        self.assertEqual(json.loads(first.receipt)['monitoringProfile'], 'core')
        self.assertEqual(dict(first.files), self.files)
        self.assertEqual(O.check(self.destination, core_pin), first)
        with self.assertRaises(V.ReleaseUnavailable):
            V.require_platform_source(first)
        (self.bundle / 'release.sig').write_bytes(b'unverified fixture')
        with self.assertRaisesRegex(O.Refused, 'signature'):
            O.capture(self.bundle, core_pin)

    def test_missing_or_mixed_monitoring_components_cannot_infer_a_profile(self):
        core = fixture_configs('core')
        for data, item, mutate in (
                (core, 'runtime-manifest.json', lambda d: d.pop('monitoringProfile')),
                (core, 'runtime-manifest.json', lambda d: d['serviceImages'].update(grafana=reference('grafana'))),
                (core, 'runtime-manifest.json', lambda d: d['serviceImages'].pop('otel')),
                (core, 'runtime-manifest.json', lambda d: d['serviceImages'].update(loki=reference('grafana'))),
                (core, 'images.lock.json', lambda d: d.update(grafana=reference('grafana'))),
                (core, 'images.lock.json', lambda d: d.pop('prometheus')),
                (self.payload, 'images.lock.json', lambda d: d.pop('grafana')),
                (self.payload, 'runtime-manifest.json', lambda d: d['serviceImages'].pop('grafana')),
                (self.payload, 'runtime-manifest.json', lambda d: d.update(monitoringProfile='core'))):
            changed = json.loads(data[item])
            mutate(changed)
            self.pin = emit(self.bundle, {**self.payload, **data, item: V.canonical(changed)})
            with self.subTest(item=item, mutation=mutate), self.assertRaises(ValueError):
                self.stage()
        self.assertFalse(self.destination.exists())

    def test_only_absent_profile_or_explicit_core_is_supported(self):
        for label in ('full', '', 'CORE', True, None, 1, {}, []):
            runtime = json.loads(self.payload['runtime-manifest.json'])
            runtime['monitoringProfile'] = label
            data = {**self.payload, 'runtime-manifest.json': V.canonical(runtime)}
            with self.subTest(label=label), self.assertRaises(O.Refused):
                O.profile(data)
            with self.assertRaises(O.Refused):
                O.check_images(data)

    def test_proxy_hosts_are_a_closed_duplicate_free_list(self):
        for profile in ('full', 'core'):
            data = fixture_configs(profile)
            runtime = json.loads(data['runtime-manifest.json'])
            hosts = runtime.pop('allowedPackageHosts')
            with self.assertRaises(O.Refused):
                O.check_images({**data, 'runtime-manifest.json': V.canonical(runtime)})
            for value in (None, [], hosts[:-1], hosts + hosts[:1], hosts[:2] + hosts[:1],
                          hosts[:2] + [{}], dict.fromkeys(hosts)):
                runtime['allowedPackageHosts'] = value
                with self.subTest(value=value, profile=profile), self.assertRaises(O.Refused):
                    O.check_images({**data, 'runtime-manifest.json': V.canonical(runtime)})
            runtime['allowedPackageHosts'] = list(reversed(hosts))
            self.assertEqual(O.check_images({**data, 'runtime-manifest.json': V.canonical(runtime)}), profile)

    def test_bad_pin_precedes_manifest_parse(self):
        with patch.object(V, 'decode', side_effect=AssertionError('premature parser')):
            for pin in ('0'*64, 'x'*64, self.pin.upper(), 'e'*64):
                with self.assertRaises(O.Refused):
                    O.stage(self.bundle, self.destination, pin)
        self.assertFalse(self.destination.exists())

    def test_cli_rejects_ambiguous_pin_without_writing(self):
        result = invoke('stage', '--bundle', self.bundle, '--destination', self.destination,
                        '--release-sha256', 'd'*64, '--release-sha256', self.pin)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.destination.exists())

    def test_incomplete_or_incorrect_schema(self):
        for mutation in (dict(schemaVersion=3), dict(schemaVersion=True), dict(architecture='amd64')):
            path = self.bundle / 'release.json'
            raw = V.canonical({**json.loads(path.read_bytes()), **mutation})
            path.write_bytes(raw)
            with self.assertRaises(ValueError):
                O.stage(self.bundle, self.destination, O.sha(raw))
        self.assertFalse(self.destination.exists())

    def test_signed_bundle_never_falls_back_to_digest_mode(self):
        (self.bundle / 'release.sig').write_bytes(b'wrong')
        with self.assertRaisesRegex(O.Refused, 'signed release'):
            self.stage()

    def test_every_payload_is_bound(self):
        for name, raw in self.payload.items():
            file = self.bundle / name
            file.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.stage()
            file.write_bytes(raw)
        self.assertFalse(self.destination.exists())

    def test_updated_outer_pin_cannot_bypass_cross_catalog_matching(self):
        manifest = json.loads(self.payload['company-sources.json'])
        manifest['files'][0]['sha256'] = 'c'*64
        self.pin = emit(self.bundle, {**self.payload, 'company-sources.json': V.canonical(manifest)})
        with self.assertRaises(ValueError):
            self.stage()

    def test_rejects_traversal_before_materialization(self):
        manifest = json.loads(self.payload['platform-sources.json'])
        manifest['files'][0]['path'] = '../other'
        self.pin = emit(self.bundle, {**self.payload, 'platform-sources.json': V.canonical(manifest)})
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.root / 'other').exists())
        self.assertFalse(self.destination.exists())

    def test_tag_service_scanner_mirror_and_template_mismatches(self):
        for item, change in (
                ('images.lock.json', lambda d: d.update(platform='example.invalid/platform:latest')),
                ('runtime-manifest.json', lambda d: d['serviceImages'].update(worker=reference('other'))),
                ('runtime-manifest.json', lambda d: d.update(scannerImage=reference('other'))),
                ('runtime-manifest.json', lambda d: d['templates']['node-mcp'].update(runtimeImage=reference('other'))),
                ('runtime-manifest.json', lambda d: d['allowedPackageHosts'].append('example.invalid')),
                ('approved-mirrors.json', lambda d: d.clear()),
                ('approved-mirrors.json', lambda d: d.append(d[0]))):
            value = json.loads(self.payload[item])
            change(value)
            self.pin = emit(self.bundle, {**self.payload, item: V.canonical(value)})
            with self.subTest(item=item), self.assertRaises(ValueError):
                self.stage()
        self.assertFalse(self.destination.exists())

    def test_refuses_linked_bundle_members(self):
        path = self.bundle / 'platform-sources.tar.gz'
        other = path.rename(self.root / 'archive')
        path.symlink_to(other)
        with self.assertRaises(ValueError):
            self.stage()

    def test_refuses_unprotected_ancestors_and_intersecting_trees(self):
        for output in (self.bundle, self.bundle / 'nested', self.root):
            with self.assertRaises(O.Refused):
                O.stage(self.bundle, output, self.pin)
        self.root.chmod(0o770)
        with self.assertRaises(ValueError):
            self.stage()

    def test_no_overwrite_on_interrupted_writes(self):
        original = os.write
        count = 0

        def interrupted(fd, data):
            nonlocal count
            count += 1
            if count == 3:
                raise OSError('fixture interruption')
            return original(fd, data)

        with patch.object(os, 'write', interrupted), self.assertRaises(OSError):
            self.stage()
        before = snapshot(self.destination)
        self.assertTrue(before)
        with self.assertRaises(O.Refused):
            self.stage()
        self.assertEqual(before, snapshot(self.destination))

    def test_extra_staged_file_fails_check_and_retry(self):
        self.stage()
        self.destination.chmod(0o700)
        (self.destination / 'unknown').write_bytes(b'preserve this')
        self.destination.chmod(0o500)
        before = snapshot(self.destination)
        with self.assertRaises(O.Refused):
            O.check(self.destination, self.pin)
        with self.assertRaises(O.Refused):
            self.stage()
        self.assertEqual(before, snapshot(self.destination))

    def test_changed_staged_source_requires_independent_pin_and_readback(self):
        self.stage()
        path = self.destination / 'source/README.md'
        path.chmod(0o600)
        path.write_bytes(b'alter\n')
        path.chmod(0o400)
        with self.assertRaises(O.Refused):
            O.check(self.destination, self.pin)
        with self.assertRaises(O.Refused):
            self.stage()

    def test_status_never_recreates_missing_files(self):
        result = invoke('check', '--destination', self.destination, '--release-sha256', self.pin)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.destination.exists())

    def test_status_checks_staged_aggregate_pin_again(self):
        self.stage()
        with self.assertRaises(O.Refused):
            O.check(self.destination, 'd'*64)


if __name__ == '__main__':
    unittest.main(verbosity=2)
