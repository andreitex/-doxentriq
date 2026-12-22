"""Owner image preflight. All Docker responses are synthetic. No real daemon access."""
import argparse
from contextlib import nullcontext
from copy import deepcopy
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[1]
SCRIPT = ROOT / 'scripts/owner_images.py'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


M = module('owner_images_test', SCRIPT)
F = module('source_fixtures', ROOT / 'tests/test_owner_source.py')
V, O = M.V, M.O
IMAGES = {key: F.reference(key) for key in M.I.KEYS}
REFS = {key: M.pin(value) for key, value in IMAGES.items()}


def row(ref):
    return dict(Id='sha256:' + O.sha(ref.encode()), Os='linux', Architecture='amd64',
                RepoDigests=[ref], Config={'Env': ['PRIVATE_VALUE']})


def result(images, live=True, profile='full'):
    with patch.object(M, 'inputs', return_value=(images, {}, '1'*64, profile)):
        return M.report(argparse.Namespace(live=live, release_sha256=None))


class Inventory(unittest.TestCase):
    def test_exact_compose_mapping_including_shared_and_maintenance(self):
        services = (ROOT / M.COMPOSE).read_text().split('\nservices:\n')[1].split('\nnetworks:')[0]
        blocks = re.split(r'^  ([a-z0-9-]+):\s*$', services, flags=re.M)
        observed = {}
        for name, body in zip(blocks[1::2], blocks[2::2], strict=True):
            images = re.findall(r'^    image: \$\{([A-Z_]+)_IMAGE:\?[^}]*\}$', body, re.M)
            self.assertEqual(len(images), 1)
            self.assertNotIn(name, observed)
            self.assertEqual('profiles: [maintenance]' in body, name in ('lego', 'scanner'))
            observed[name] = images[0].lower()
        self.assertEqual(observed, {**M.SERVICES, 'lego': 'lego', 'scanner': 'trivy'})
        self.assertEqual(len(M.SERVICES), 15)
        self.assertEqual(set(observed.values()) | {'node', 'python'}, M.I.KEYS)

    def test_invalid_or_incomplete_pins_refuse_all_live_access(self):
        with patch.object(M, 'live', side_effect=AssertionError):
            for bad in ['bad:latest', 'x@sha256:' + '0'*64, 'x/../' + IMAGES['mysql'],
                        IMAGES['mysql'].replace('@', ':latest@'), 1]:
                report = result({**IMAGES, 'platform': bad})
                for service in ('control', 'worker'):
                    self.assertEqual(report['services'][service]['status'], 'blocked')
                self.assertFalse(report['lockVerified'])
            self.assertEqual(result({k: v for k, v in IMAGES.items() if k != 'trivy'})['images']['trivy']['status'], 'missing')
            report = result({**IMAGES, 'PRIVATE_VALUE': 'unknown'})
            self.assertEqual(report['status'], 'blocked')
            self.assertNotIn('PRIVATE_VALUE', str(report))
            optional = {name: F.reference(name) for name in M.I.OPTIONAL_KEYS}
            report = result(IMAGES | optional, live=False)
            self.assertEqual(report['status'], 'pinned')
            self.assertEqual(report['images'].keys(), IMAGES.keys() | optional.keys())

    def test_core_live_inventory_requires_every_remaining_pin_and_rejects_mixed_locks(self):
        core = {key: value for key, value in IMAGES.items() if key != 'grafana'}
        with patch.object(M, 'live', side_effect=AssertionError('premature daemon access')):
            for lock, profile in ((core, 'full'), (IMAGES, 'core'),
                                  ({k: v for k, v in core.items() if k != 'loki'}, 'core')):
                report = result(lock, profile=profile)
                self.assertEqual(report['status'], 'blocked')
                self.assertFalse(report['inventoryVerified'] or report['lockVerified'])
            extras = {name: F.reference(name) for name in M.I.OPTIONAL_KEYS}
            report = result(core | extras, live=False, profile='core')
            self.assertEqual(report['status'], 'pinned')
            self.assertEqual(report['images'].keys(), core.keys() | extras.keys())
        states = dict.fromkeys(core, 'matched')
        with patch.object(M, 'live', return_value=states) as live:
            report = result(core, profile='core')
            live.assert_called_once_with({key: M.pin(value) for key, value in core.items()})
            self.assertEqual(report['monitoringProfile'], 'core')
            self.assertTrue(report['inventoryVerified'])
            self.assertFalse(report['activationAuthorized'] or report['securityVerified'])
            self.assertEqual(report['services'].keys(), M.SERVICES.keys() - {'grafana'})
            self.assertEqual(report['images'].keys(), M.I.KEYS - {'grafana'})
            states['otel'] = 'missing'
            failed = result(core, profile='core')
            self.assertFalse(failed['inventoryVerified'])
            self.assertEqual(failed['services']['otel']['status'], 'missing')

    def test_shared_missing_changed_blocked_and_unrelated_lookalike(self):
        local = [row(ref) for k, ref in REFS.items() if k not in ('runtime', 'platform')]
        local.extend([row(REFS['runtime'].replace('/runtime@', '/other@')),
                      row(REFS['platform'].split('@')[0] + '@sha256:' + 'b'*64)])

        def get(suffix):
            if suffix == 'json?all=1':
                return local
            ref = suffix.removesuffix('/json')
            metadata = row(ref)
            if ref == REFS['mysql']:
                metadata['Architecture'] = 'arm64'
            if ref == REFS['caddy']:
                metadata['RepoDigests'] = [REFS['mysql']]
            if ref == REFS['loki']:
                metadata['Id'] = 'sha256:' + 'c'*64
            return metadata

        with patch.object(M, 'live', side_effect=lambda refs: M.inspect(get, refs)):
            report = result(IMAGES)
        self.assertFalse(report['inventoryVerified'])
        for name, status in dict(control='changed', worker='changed', broker='missing', packager='missing',
                                 mysql='blocked', caddy='blocked', loki='blocked', otel='matched').items():
            self.assertEqual(report['services'][name]['status'], status)
        self.assertNotIn('PRIVATE_VALUE', str(report))
        self.assertNotIn('example.invalid', str(report))

    def test_inventory_drift_failures_and_inactive_daemon_block(self):
        tagged = dict(row(REFS['mysql']), RepoDigests=[], RepoTags=['example.invalid/images/mysql:latest'])
        self.assertEqual(M.inspect(lambda _: [tagged], {'mysql': REFS['mysql']}), {'mysql': 'blocked'})
        with patch.object(M, 'daemon', side_effect=OSError('PRIVATE_VALUE')), patch.object(M.LocalDocker, 'open', side_effect=AssertionError):
            report = result(IMAGES)
            self.assertEqual(report['status'], 'blocked')
            self.assertNotIn('PRIVATE_VALUE', str(report))
        with patch.object(M.subprocess, 'run', return_value=argparse.Namespace(stdout=b'ActiveState=inactive\nMainPID=0\n')), \
                patch.object(M.LocalDocker, 'open', side_effect=AssertionError):
            self.assertFalse(result(IMAGES)['inventoryVerified'])
        for sequence in [iter([[row(REFS['mysql'])], row(REFS['mysql']), []]), iter([[{}]])]:
            with self.assertRaises(ValueError):
                M.inspect(lambda _: next(sequence), {'mysql': REFS['mysql']})

    def test_http_reads_only_local_images_and_redacts_metadata(self):
        # Exercise the actual HTTP request/response path in memory, including
        # familiar Docker Hub names and a registry with an explicit port.
        lock = {**IMAGES, 'mysql': 'mysql@' + IMAGES['mysql'].split('@')[1],
                'otel': 'registry.invalid:5443/team/otel@' + IMAGES['otel'].split('@')[1]}
        rows = [row(M.pin(ref)) for ref in lock.values()]
        rows[list(lock).index('mysql')]['RepoDigests'] = [lock['mysql']]
        requests = []

        def send(raw):
            method, uri, _ = raw.split(b'\r\n', 1)[0].decode().split()
            self.assertEqual(method, 'GET')
            self.assertTrue(uri.startswith('/v1.48/images/'))
            self.assertNotIn(b'Authorization', raw)
            requests.append(uri.removeprefix('/v1.48/images/'))

        def response(*_):
            path = requests[-1]
            obj = rows if path == 'json?all=1' else row(path.removesuffix('/json'))
            raw = V.canonical(obj)
            return io.BytesIO(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ' +
                              str(len(raw)).encode() + b'\r\n\r\n' + raw)

        with patch.object(M, 'daemon', return_value=(17, {})), patch.object(M.socket, 'socket') as sock, \
                patch.object(M.socket, 'AF_UNIX', 1, create=True):
            sock.return_value.sendall.side_effect = send
            sock.return_value.makefile.side_effect = response
            report = result(lock)
            sock.return_value.connect.assert_called_once_with('/run/docker.sock')
        self.assertEqual(report['status'], 'matched')
        self.assertTrue(report['inventoryVerified'])
        for field in ('productionAuthorized', 'activationAuthorized', 'securityVerified', 'servicesStarted'):
            self.assertFalse(report[field])
        self.assertNotIn('PRIVATE_VALUE', str(report))
        self.assertEqual(requests[0], requests[-1])
        self.assertEqual(len(requests), len(lock) + 2)
        self.assertEqual(set(requests[1:-1]), {M.pin(ref) + '/json' for ref in lock.values()})


class Concrete(unittest.TestCase):
    def setUp(self):
        self.payload = {}
        self.diff = 'sha256:' + '1'*64
        self.options = dict(Env=['PRIVATE_VALUE'], Entrypoint=['/synthetic'])
        self.settings = dict(os='linux', architecture='amd64', rootfs=dict(type='layers', diff_ids=[self.diff]),
                             config=self.options)
        self.config = self.blob('config.v1+json', self.settings)
        self.document = dict(schemaVersion=2, mediaType='application/vnd.oci.image.manifest.v1+json',
                             config=self.config, layers=[dict(digest=self.diff, size=1,
                                                             mediaType='application/vnd.oci.image.layer.v1.tar')])
        self.descriptor = self.blob('manifest.v1+json', self.document)
        self.build()

    def blob(self, kind, value):
        raw = V.canonical(value)
        digest = 'sha256:' + O.sha(raw)
        self.payload[digest] = raw
        return dict(mediaType='application/vnd.oci.image.' + kind, digest=digest, size=len(raw))

    def build(self):
        self.digest = self.descriptor['digest']
        self.ref = 'mysql@' + self.digest
        self.reviewed = dict(mysql=dict(reference=self.ref, platform='linux/amd64', configDigest=self.config['digest']))
        summary = dict(Id=self.digest, RepoDigests=[self.ref], Descriptor=self.descriptor)
        summary['Manifests'] = [dict(ID=self.digest, Descriptor=deepcopy(self.descriptor),
                                     Available=True, Kind='image', ImageData=dict(Platform=M._PLATFORM))]
        self.rows = [deepcopy(summary)]
        self.selected = dict(deepcopy(summary), Os='linux', Architecture='amd64', RootFS=dict(Type='layers', Layers=[self.diff]),
                             Config=deepcopy(self.options))
        self.selected['Descriptor']['platform'] = dict(os='linux', architecture='amd64')
        self.direct = deepcopy(self.selected)
        self.calls = []

    def get(self, suffix):
        self.calls.append(suffix)
        return {'json?all=1&manifests=1': self.rows, M.pin(self.ref)+M._QUERY: self.selected,
                self.digest+M._QUERY: self.direct}[suffix]

    def read(self, _, desc):
        raw = self.payload[desc['digest']]
        self.assertEqual(len(raw), desc['size'])
        return json.loads(raw), (1, 2, 3)

    def check(self, get=None, daemon=None):
        with patch.object(M, '_store', return_value=nullcontext(19)), \
                patch.object(M, '_blob', side_effect=self.read), \
                patch.object(M, 'daemon', side_effect=daemon or [(1, {}), (1, {})]), \
                patch.object(M._ConcreteDocker, 'open'), \
                patch.object(M._ConcreteDocker, 'get', side_effect=get or self.get):
            return M.resolve('/synthetic', self.reviewed)

    def refused(self, **args):
        with self.assertRaises(M.O.Refused) as exc:
            self.check(**args)
        self.assertIsNone(exc.exception.__context__)
        self.assertEqual(str(exc.exception), 'Local service image identity could not be verified. Keep services stopped.')

    def test_exact_concrete_id_and_explicit_shared_image(self):
        self.assertEqual(self.check(), {'mysql': self.digest})
        self.assertEqual(self.calls, ['json?all=1&manifests=1', M.pin(self.ref)+M._QUERY, self.digest+M._QUERY]*2)
        self.reviewed = dict.fromkeys(('control', 'worker'), self.reviewed['mysql'])
        self.assertEqual(self.check(), {'control': self.digest, 'worker': self.digest})

    def test_bad_review_never_touches_docker(self):
        valid = self.reviewed['mysql']
        for bad in ({}, {'unexpected': valid}, dict(mysql=valid, redis=valid),
                    dict(control=valid, worker=dict(valid, configDigest='sha256:'+'5'*64)),
                    *(dict(mysql=dict(valid, **change)) for change in (
                        dict(platform='linux/arm64'), dict(platform=None), dict(reference='mysql:latest'),
                        dict(reference='registry.invalid/a/../b@'+self.digest), dict(reference='--option@'+self.digest),
                        dict(reference='mysql@sha256:'+'0'*64), dict(configDigest='sha256:'+'0'*64),
                        dict(configDigest=self.digest), dict(configDigest=1), dict(extra=True)))):
            self.reviewed = bad
            self.refused(daemon=AssertionError('premature Docker access'))

    def test_missing_duplicate_classic_or_index_images_cannot_resolve(self):
        item = self.rows[0]
        for rows in ([], [item, item], [dict(item, RepoDigests=['other@'+self.digest])],
                     [dict(item, RepoDigests=[self.ref, M.pin(self.ref)])],
                     [item, dict(item, Id='sha256:'+'2'*64)],
                     [dict(item, Id=self.config['digest'], Descriptor=None)],
                     [dict(item, Descriptor=dict(self.descriptor, mediaType='application/vnd.oci.image.index.v1+json'))]):
            self.rows = rows
            self.refused()
        self.rows = [item]
        for key in ('Descriptor', 'Id', 'RepoDigests', 'Config', 'RootFS'):
            with self.subTest(key=key):
                self.build()
                del self.selected[key]
                self.refused()

    def test_conflicting_target_or_descriptor_never_returns_an_id(self):
        for change in (dict(Os='windows'), dict(Variant='v3'), dict(Architecture='arm64'), dict(RepoDigests=[]),
                       dict(Id=self.config['digest']), dict(Config=dict(Env=['changed'])),
                       dict(Config=dict(self.options, Cmd=['unexpected'])),
                       dict(RootFS=dict(Type='layers', Layers=['sha256:'+'2'*64]))):
            self.build()
            self.selected.update(change)
            self.direct = deepcopy(self.selected)
            self.refused()
        for change in (dict(size=True), dict(size=1 << 30), dict(digest=self.config['digest']),
                       dict(annotations={'config.digest': 'sha256:'+'a'*64}), dict(urls=['PRIVATE_VALUE']),
                       dict(platform=dict(os='linux', architecture='arm64'))):
            self.build()
            for item in (self.rows[0], self.selected, self.direct):
                item['Descriptor'].update(change)
            self.refused()
        self.build()
        self.direct['Config']['Entrypoint'] = ['different']
        self.refused()

    def test_require_available_direct_manifest(self):
        for value in (None, [], [{}, {}]):
            self.build()
            self.rows[0]['Manifests'] = value
            self.refused()
        for change in (dict(Available=False), dict(Available=1), dict(Kind='attestation'),
                       dict(ID=self.config['digest']), dict(AttestationData={}),
                       dict(ImageData=dict(Platform=dict(os='linux', architecture='arm64'))),
                       dict(Descriptor=dict(self.descriptor, size=1))):
            self.build()
            self.rows[0]['Manifests'][0].update(change)
            self.refused()

    def test_explicit_empty_entrypoint_accepts_wire_null_only(self):
        self.options['Entrypoint'] = []
        self.config = self.blob('config.v1+json', self.settings)
        self.descriptor = self.blob('manifest.v1+json', dict(self.document, config=self.config))
        self.build()
        for row in (self.selected, self.direct):
            row['Config']['Entrypoint'] = None
        self.assertEqual(self.check(), {'mysql':self.digest})
        for row in (self.selected, self.direct):
            del row['Config']['Entrypoint']
        self.refused()
        for row in (self.selected, self.direct):
            row['Config']['Entrypoint'] = ['/different']
        self.refused()
        for row in (self.selected, self.direct):
            row['Config']['Entrypoint'] = None
            row['Config']['Cmd'] = ['unexpected']
        self.refused()

    def test_manifest_config_must_match_independent_pin_and_platform(self):
        self.reviewed['mysql']['configDigest'] = 'sha256:'+'4'*64
        self.refused()
        for change in (dict(os='windows'), dict(architecture='arm64'), dict(variant='v3'),
                       dict(rootfs=dict(type='layers', diff_ids=[]))):
            self.config = self.blob('config.v1+json', dict(self.settings, **change))
            self.descriptor = self.blob('manifest.v1+json', dict(self.document, config=self.config))
            self.build()
            self.refused()

    def test_rediscovery_rejects_drift_and_redacts_failures(self):
        for target in ('inspect', 'inventory', 'review'):
            self.build()

            def mutate(suffix):
                if len(self.calls) == 3:
                    if target == 'inspect':
                        self.selected['Comment'] = self.direct['Comment'] = 'PRIVATE_VALUE'
                    elif target == 'inventory':
                        self.rows[0]['RepoTags'] = ['changed:latest']
                    else:
                        self.reviewed['mysql']['reference'] = 'other@' + self.digest
                return self.get(suffix)

            self.refused(get=mutate)
        self.build()
        self.refused(daemon=[(1, {}), (2, {})])
        self.refused(daemon=[(1, dict(inode=1)), (1, dict(inode=2))])
        self.refused(get=OSError('PRIVATE_VALUE'))

    def test_explicit_platform_api_get_only_without_daemon_fallback(self):
        requests = []

        def send(raw):
            method, uri, _ = raw.split(b'\r\n', 1)[0].decode().split()
            self.assertEqual(method, 'GET')
            self.assertNotIn(b'Authorization', raw)
            self.assertTrue(uri.startswith('/v1.49/images/'))
            requests.append(uri.removeprefix('/v1.49/images/'))

        def response(*_):
            raw = V.canonical(self.get(requests[-1]))
            return io.BytesIO(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ' +
                              str(len(raw)).encode() + b'\r\n\r\n' + raw)

        with patch.object(M, 'daemon', return_value=(17, {})), patch.object(M.socket, 'socket') as sock, \
                patch.object(M.socket, 'AF_UNIX', 1, create=True), patch.object(M, '_blob', side_effect=self.read), \
                patch.object(M, '_store', return_value=nullcontext(19)):
            sock.return_value.sendall.side_effect = send
            sock.return_value.makefile.side_effect = response
            self.assertEqual(M.resolve('/synthetic', self.reviewed), {'mysql': self.digest})
            sock.return_value.connect.assert_called_once_with('/run/docker.sock')
        self.assertEqual(len(requests), 6)
        self.assertEqual(M._QUERY, '/json?platform=%7B%22architecture%22%3A%22amd64%22%2C%22os%22%3A%22linux%22%7D')

    @unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
    def test_real_blob_bytes_and_fd_safety(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run')) as folder:
            data = Path(folder)
            store = data.joinpath(*M._CONTENT)
            store.mkdir(parents=True, mode=0o700)
            for digest, raw in self.payload.items():
                path = store/digest[7:]
                path.write_bytes(raw)
                path.chmod(0o600)
            with patch.object(M, 'daemon', return_value=(1, {})), patch.object(M._ConcreteDocker, 'open'), \
                    patch.object(M._ConcreteDocker, 'get', side_effect=self.get) as read:
                self.assertEqual(M.resolve(data, self.reviewed), {'mysql': self.digest})
                alias = data/'alias'
                alias.symlink_to(data/'containerd', target_is_directory=True)
                for root in (str(data)+'/../'+data.name, alias):
                    with self.assertRaises(M.O.Refused):
                        M.resolve(root, self.reviewed)
                for digest, raw in self.payload.items():
                    path = store/digest[7:]
                    hard = data/'hard'
                    hard.hardlink_to(path)
                    with self.assertRaises(M.O.Refused):
                        M.resolve(data, self.reviewed)
                    hard.unlink()
                    path.rename(hard)
                    path.symlink_to(hard)
                    with self.assertRaises(M.O.Refused):
                        M.resolve(data, self.reviewed)
                    path.unlink()
                    hard.rename(path)
                    path.write_bytes(b'!' + raw[1:])
                    with self.assertRaises(M.O.Refused):
                        M.resolve(data, self.reviewed)
                    path.write_bytes(raw)
                self.build()

                def replace(suffix):
                    if len(self.calls) == 3:
                        path = store/self.digest[7:]
                        path.rename(data/'original')
                        path.write_bytes(self.payload[self.digest])
                        path.chmod(0o600)
                    return self.get(suffix)

                read.side_effect = replace
                with self.assertRaises(M.O.Refused):
                    M.resolve(data, self.reviewed)


@unittest.skipUnless(sys.platform == 'linux', 'Protected Linux paths required')
class Offline(unittest.TestCase):
    def setUp(self):
        base = '/run' if os.geteuid() == 0 else str(Path.home())
        temp = tempfile.TemporaryDirectory(prefix='owner-images-', dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', base))
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.addCleanup(F.writable, self.root)
        self.lock = self.root / M.LOCK
        self.lock.write_bytes(V.canonical(IMAGES))
        self.digest = O.sha(self.lock.read_bytes())

    def run_cli(self, *args, status=0):
        proc = subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), 'check', *args],
                              capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        self.assertEqual(proc.returncode, status, proc.stderr)
        self.assertNotIn(b'PRIVATE_VALUE', proc.stdout + proc.stderr)
        if status != 2:
            self.assertEqual(proc.stderr, b'')
            return json.loads(proc.stdout)

    def test_pinned_lock_cli_read_only_and_refuses_tampering(self):
        args = ['--lock', self.lock, '--lock-sha256', self.digest]
        before = F.snapshot(self.root)
        report = self.run_cli(*args)
        self.assertEqual(before, F.snapshot(self.root))
        self.assertEqual(report['lockSha256'], self.digest)
        self.assertEqual(report['status'], 'pinned')
        self.assertEqual(report['monitoringProfile'], 'full')
        self.assertEqual((len(report['services']), len(report['images'])), (15, 17))
        self.assertEqual(report, self.run_cli(*args, '--profile', 'full'))
        self.run_cli(*args, '--profile', 'core', status=1)
        self.assertFalse(report['inventoryVerified'] or report['liveRequested'])
        self.run_cli('--lock', self.lock, status=2)
        self.run_cli(*args, '--lock-sha256', self.digest, status=2)
        symlink = self.root / 'link'
        symlink.symlink_to(self.lock)
        self.run_cli('--lock', symlink, '--lock-sha256', self.digest, status=1)
        self.lock.write_bytes(b'{"PRIVATE_VALUE":1,"PRIVATE_VALUE":2}')
        refused = self.run_cli(*args, status=1)
        self.assertEqual(refused['actions'], [M.GUIDANCE['pin']])
        self.run_cli('--lock', self.lock, '--lock-sha256', O.sha(self.lock.read_bytes()), status=1)

    def test_standalone_core_lock_needs_explicit_profile_and_correct_digest(self):
        raw = F.fixture_configs(profile='core')[M.LOCK]
        self.lock.write_bytes(raw)
        args = ['--lock', self.lock, '--lock-sha256', O.sha(raw)]
        for flags in ([], ['--profile', 'full']):
            report = self.run_cli(*args, *flags, status=1)
            self.assertFalse(report['lockVerified'])
            self.assertEqual(report['services']['grafana']['status'], 'missing')
        self.run_cli(*args, '--profile', 'core', '--profile=core', status=2)
        self.run_cli(*args, '--profile', 'automatic', status=2)
        report = self.run_cli(*args, '--profile', 'core')
        self.assertEqual((report['monitoringProfile'], report['status']), ('core', 'pinned'))
        self.assertEqual((len(report['services']), len(report['images'])), (14, 16))
        refused = self.run_cli('--lock', self.lock, '--lock-sha256', self.digest, '--profile', 'core', status=1)
        self.assertEqual(refused['actions'], [M.GUIDANCE['pin']])

    def test_staged_core_derives_its_profile_and_keeps_mirror_and_compose_checks(self):
        F.Tests.setUpClass()
        files = {**F.Tests.files, M.COMPOSE: (ROOT / M.COMPOSE).read_bytes()}
        stage, bundle = self.root / 'stage', self.root / 'bundle'
        bundle.mkdir(mode=0o700)
        contents = F.platform_fixture(files, {path: '100644' for path in files}, profile='core')
        digest = F.emit(bundle, contents)
        O.stage(bundle, stage, digest)
        args = ['--destination', stage, '--release-sha256', digest]
        report = self.run_cli(*args)
        self.assertEqual(report['monitoringProfile'], 'core')
        self.assertEqual(report['services'].keys(), M.SERVICES.keys() - {'grafana'})
        self.assertEqual(report['images'].keys(), (M.I.KEYS - {'grafana'}) | {'base_node', 'base_python'})
        self.assertEqual(report['lockSha256'], O.sha(contents[M.LOCK]))
        for profile in ('core', 'full'):
            self.run_cli(*args, '--profile', profile, status=2)
        os.chmod(stage / 'source' / M.COMPOSE, 0o600)
        self.run_cli(*args, status=1)

    def test_real_staged_source_recheck_and_mirror_coverage(self):
        F.Tests.setUpClass()
        files = {**F.Tests.files, M.COMPOSE: (ROOT / M.COMPOSE).read_bytes()}
        bundle = self.root / 'bundle'
        bundle.mkdir(mode=0o700)
        contents = F.platform_fixture(files, {path: '100644' for path in files})
        runtime = json.loads(contents['runtime-manifest.json'])
        mirrors = json.loads(contents['approved-mirrors.json'])
        extra = F.reference('another-node-base')
        target = 'registry:5000/base/node@' + extra.split('@')[1]
        runtime['templates']['node-worker'].update(toolchainImage=extra, runtimeImage=target)
        mirrors.append(dict(sourceImage=extra, targetImage=target))
        contents['runtime-manifest.json'] = V.canonical(runtime)
        contents['approved-mirrors.json'] = V.canonical(mirrors)
        digest = F.emit(bundle, contents)
        stage = self.root / 'stage'
        O.stage(bundle, stage, digest)
        args = ['--destination', stage, '--release-sha256', digest]
        before = F.snapshot(self.root)
        result = self.run_cli(*args)
        self.assertEqual(result['releaseSha256'], digest)
        self.assertEqual(result['images'].keys(), M.I.KEYS | {'base_node', 'base_node_2', 'base_python'})
        self.assertEqual(before, F.snapshot(self.root))
        self.run_cli(*args, '--lock-sha256', '1'*64, status=1)
        os.chmod(stage / 'source' / M.COMPOSE, 0o600)
        self.run_cli(*args, status=1)


if __name__ == '__main__':
    unittest.main()
