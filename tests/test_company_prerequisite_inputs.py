"""Protected external prerequisite integration, with synthetic data only."""
import ast
from contextlib import contextmanager, ExitStack
import copy
import io
import json
from pathlib import Path, PurePosixPath
import stat
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('external_inputs_fixture', ROOT / 'tests/test_company_prerequisite_runtime.py')
F, P, R = T.F, T.P, T.R
I = load('external_inputs', ROOT / 'deploy/installer/company_prerequisite_inputs.py')
B = load('external_inputs_builder', ROOT / 'deploy/installer/build-package.py')
W = load('external_inputs_worker', ROOT / 'deploy/installer/company_install.py')


class Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = T.Tests()
        self.fixture.setUp()
        self.backend = P.sha((ROOT / B.TRUSTED['company_prerequisite_runtime.py']).read_bytes())
        self.fixture.value['backendSha256'] = self.backend
        self.profile = P.canonical(self.fixture.value)
        self.fixture.snapshot['profileSha256'] = P.sha(self.profile)
        self.snapshot = P.canonical(self.fixture.snapshot)
        self.inputs = dict(profile=self.profile, snapshot=self.snapshot,
            expected_profile_sha256=P.sha(self.profile), expected_snapshot_sha256=P.sha(self.snapshot),
            expected_platform=dict(F.PLATFORM))
        self.metadata = I.prepare(self.profile, self.snapshot, **self.expected(),
            prerequisites=P, runtime=R, now=F.NOW)
        self.request = dict(schemaVersion=1, mode='foundation-only', operationId='1'*32,
            releaseSha256='b'*64, bundleRoot='/opt/autosoft-company/incoming/r1/release',
            sourceRoot='/opt/autosoft-company/incoming/r1/source', keyPath='/opt/autosoft-company/bootstrap/company.pem',
            dataDir='/srv/test-foundation', backingFile='/var/lib/test-foundation.luks', capacityGiB=32,
            runscVersion='20261001.0', runscSha512='c'*128)
        self.request_sha = P.sha(W.canonical(self.request))
        self.worker_bytes = b'synthetic separately authenticated worker'
        self.worker_sha = P.sha(self.worker_bytes)
        self.parent = types.SimpleNamespace(stage='prerequisites', request=self.request_sha,
            action=I.action(self.metadata, **self.action_args()), validate=lambda: None)
        self.parent_checks, self.parent_closes, self.fail_authority = 0, 0, False
        for kind, raw in (('profile', self.profile), ('snapshot', self.snapshot)):
            self.fixture.fs.add(self.data_path(kind), raw, stat.S_IFREG | 0o400)

    def expected(self):
        return dict(expected_profile_sha256=P.sha(self.profile), expected_snapshot_sha256=P.sha(self.snapshot),
            expected_platform=dict(F.PLATFORM), expected_backend_sha256=self.backend)

    def action_args(self):
        return dict(request_sha256=self.request_sha, worker_sha256=self.worker_sha,
                    expected_backend_sha256=self.backend, prerequisites=P)

    def data_path(self, kind):
        return I.DIRECTORY + '/' + I.filename(kind, self.metadata[kind]['sha256'])

    def parent_check(self):
        self.parent_checks += 1
        if self.fail_authority:
            raise ValueError('synthetic lost parent')

    @contextmanager
    def hold_parent(self, value):
        self.assertIs(value, self.parent)
        try:
            yield types.SimpleNamespace(check=self.parent_check)
        finally:
            self.parent_closes += 1

    def readback_args(self):
        return dict(metadata=self.metadata, **self.action_args(), parent_input=self.parent,
            parent_module=types.SimpleNamespace(hold_parent=self.hold_parent), runtime=R,
            station=self.fixture.station, platform_observer=self.fixture.platform, clock=lambda: F.NOW)

    @contextmanager
    def filesystem(self):
        with patch.object(R, 'os', self.fixture.fs), patch.object(I, 'station_read', self.fixture.fs.pread):
            yield

    def tearDown(self):
        self.fixture.tearDown()

    def test_company_engine_cannot_emit_without_profile_and_legacy_options_stay_optional(self):
        opts = types.SimpleNamespace(engine_catalog=None, prerequisite_platform=None,
            prerequisite_profile=None, prerequisite_profile_sha256=None,
            prerequisite_snapshot=None, prerequisite_snapshot_sha256=None)
        self.assertIsNone(B.prerequisite_options(opts))
        opts.engine_catalog = '/review/engine.json'
        with self.assertRaisesRegex(ValueError, '--prerequisite-profile'):
            B.prerequisite_options(opts)
        host = types.SimpleNamespace(name='posix', geteuid=lambda:0, getegid=lambda:0)
        with patch.object(B, 'os', host), patch.object(B, 'assemble') as assemble:
            with self.assertRaisesRegex(ValueError, 'requires a prerequisite profile'):
                B.emit(ROOT, '/review/output', 'a'*64, host_catalogs={'engine':b'fixture'})
        assemble.assert_not_called()

    def test_separate_emitted_data_exact_metadata_and_no_input_default(self):
        empty = B.assemble(ROOT, 'a'*64, reader=lambda p: p.read_bytes())
        self.assertEqual(set(empty), {'company-install.sh', 'company_install.py'})
        artifacts = B.assemble(ROOT, 'a'*64, reader=lambda p: p.read_bytes(),
                               prerequisite_inputs=self.inputs, now=F.NOW)
        tree = ast.parse(artifacts['company_install.py'])
        metadata = ast.literal_eval(next(n.value for n in tree.body if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == 'PREREQUISITE_INPUTS' for t in n.targets)))
        self.assertEqual(metadata, self.metadata)
        self.assertEqual(len(artifacts), 4)
        for kind, raw in (('profile', self.profile), ('snapshot', self.snapshot)):
            self.assertEqual(artifacts[I.filename(kind, metadata[kind]['sha256'])], raw)
            self.assertNotIn(raw, artifacts['company_install.py'])
        self.assertLessEqual(len(artifacts['company_install.py']), 524288)
        self.assertIn(P.sha(artifacts['company_install.py']).encode(), artifacts['company-install.sh'])

    def test_producer_rejects_wrong_independent_data_or_backend_or_platform(self):
        for key, value in (('expected_profile_sha256', '0'*64), ('expected_snapshot_sha256', '0'*64),
                           ('expected_platform', dict(F.PLATFORM, versionId='10.2'))):
            inputs = dict(self.inputs, **{key: value})
            with self.assertRaises(ValueError):
                B.assemble(ROOT, 'a'*64, reader=lambda p: p.read_bytes(), prerequisite_inputs=inputs, now=F.NOW)
        with self.assertRaises(ValueError):
            I.bind_bytes(self.metadata, self.profile, self.snapshot, expected_backend_sha256='0'*64,
                         prerequisites=P, runtime=R, now=F.NOW)

    def test_producer_refuses_transaction_or_expired_evidence(self):
        value = F.alias_fixture()
        value['backendSha256'] = self.backend
        raw = P.canonical(value)
        inputs = dict(self.inputs, profile=raw, expected_profile_sha256=P.sha(raw))
        with self.assertRaises(ValueError):
            B.assemble(ROOT, 'a'*64, reader=lambda p: p.read_bytes(), prerequisite_inputs=inputs, now=F.NOW)
        with self.assertRaises(ValueError):
            B.assemble(ROOT, 'a'*64, reader=lambda p: p.read_bytes(), prerequisite_inputs=self.inputs, now=F.NOW+90000)

    def test_producer_reads_only_independent_exact_external_inputs(self):
        paths = {'profile': (ROOT/'tests/test_company_prerequisites.py', P.sha(self.profile)),
                 'snapshot': (ROOT/'tests/test_company_prerequisite_runtime.py', P.sha(self.snapshot))}
        seen = []
        def reader(path, maximum):
            seen.append((path, maximum))
            return self.profile if path == paths['profile'][0] else self.snapshot
        result = B.read_prerequisites(ROOT/'deploy/installer', paths, 'rocky:10.3:x86_64', reader=reader)
        self.assertEqual(result, self.inputs)
        self.assertEqual([row[1] for row in seen], [2*1024**2, 16384])
        for source, data, platform in ((ROOT, paths, 'rocky:10.3:x86_64'),
            (ROOT/'deploy/installer', paths, 'attacker:10.3:x86_64'),
            (ROOT/'deploy/installer', dict(paths, profile=(paths['profile'][0], 'e'*64)), 'rocky:10.3:x86_64')):
            with self.assertRaises(ValueError):
                B.read_prerequisites(source, data, platform, reader=reader)

    def test_changed_claim_cannot_confirm_even_when_current_readback_succeeds(self):
        with self.filesystem():
            first = I.readback(**self.readback_args())
            first['completionRecorded'] = True
            with self.assertRaises(ValueError):
                I.verify_previous(first, **self.readback_args())
        self.assertEqual(self.parent_closes, 2)

    def test_metadata_cannot_supply_path_or_backend_module(self):
        for extra in ('path', 'module', 'qualificationEvidenceVerified'):
            value = dict(self.metadata, **{extra: True})
            with self.assertRaises(ValueError):
                I.action(value, **self.action_args())
        with self.assertRaises(ValueError):
            I.action(None, **self.action_args())

    def test_versioned_action_binds_worker_request_data_and_platform(self):
        action = I.action(self.metadata, **self.action_args())
        for key in ('request_sha256', 'worker_sha256'):
            self.assertNotEqual(action, I.action(self.metadata, **dict(self.action_args(), **{key: 'e'*64})))
        for key in ('profile', 'snapshot'):
            value = copy.deepcopy(self.metadata)
            value[key]['sha256'] = 'e'*64
            self.assertNotEqual(action, I.action(value, **self.action_args()))
        value = copy.deepcopy(self.metadata)
        value['platform']['versionId'] = '10.2'
        self.assertNotEqual(action, I.action(value, **self.action_args()))

    def test_full_readback_closes_all_and_does_not_confirm(self):
        with self.filesystem():
            result = I.readback(**self.readback_args())
        self.assertEqual(result['action'], self.parent.action)
        self.assertEqual(result['scope'], I.OBSERVATION_SCOPE)
        self.assertGreater(self.parent_checks, 10)
        self.assertEqual(self.parent_closes, 1)
        self.assertFalse(result['independentConfirmationRecorded'])
        self.assertFalse(result['completionRecorded'])
        self.assertFalse(result['applyAuthorized'])

    def test_parent_action_stage_and_request_are_exact(self):
        for field, wrong in (('stage', 'foundation'), ('request', '0'*64), ('action', '0'*64)):
            original = getattr(self.parent, field)
            setattr(self.parent, field, wrong)
            with self.filesystem(), self.assertRaises(ValueError):
                I.readback(**self.readback_args())
            setattr(self.parent, field, original)
        self.assertEqual(self.parent_checks, 0)

    def test_unprotected_or_changed_external_data_is_rejected(self):
        node = self.fixture.fs.nodes[self.data_path('profile')]
        node['info'].st_mode = stat.S_IFREG | 0o600
        with self.filesystem(), self.assertRaises(ValueError):
            I.readback(**self.readback_args())
        node['info'].st_mode = stat.S_IFREG | 0o400
        node['data'] = b'!' + node['data'][1:]
        with self.filesystem(), self.assertRaises(ValueError):
            I.readback(**self.readback_args())

    def test_external_file_drift_during_database_observation_is_rejected(self):
        def mutate(path):
            if path == R.DATABASE + '/rpmdb.sqlite':
                self.fixture.fs.nodes[self.data_path('profile')]['info'].st_ctime_ns += 1
        self.fixture.fs.after_read = mutate
        with self.filesystem(), self.assertRaises(ValueError):
            I.readback(**self.readback_args())

    def test_authority_loss_prevents_success_and_closes_parent(self):
        self.fail_authority = True
        with self.filesystem(), self.assertRaises(ValueError):
            I.readback(**self.readback_args())
        self.assertEqual(self.parent_closes, 1)

    def test_verification_rereads_current_host_instead_of_accepting_assertion(self):
        with self.filesystem():
            first = I.readback(**self.readback_args())
            verified = I.verify_previous(first, **self.readback_args())
            self.assertFalse(verified['completionRecorded'])
            self.assertEqual(self.parent_closes, 2)
            self.fixture.fs.nodes[R.DATABASE + '/rpmdb.sqlite']['data'] = b'x'*len(self.fixture.fs.nodes[R.DATABASE + '/rpmdb.sqlite']['data'])
            with self.assertRaises(ValueError):
                I.verify_previous(first, **self.readback_args())

    def worker_main(self, mode, request=None, metadata=True, digest=False):
        raw = W.canonical(self.request if request is None else request)
        output = io.StringIO()
        modules = {'company_prerequisites.py': P, 'company_prerequisite_runtime.py': R,
            'company_prerequisite_inputs.py': I, 'company_native_station.py': self.fixture.station,
            'company_host_package_runtime.py': types.SimpleNamespace(held_platform=self.fixture.platform),
            'installer_parent.py': types.SimpleNamespace(hold_parent=self.hold_parent,
                ParentInput=types.SimpleNamespace(from_argv=lambda _: self.parent))}
        state = types.SimpleNamespace(read=lambda path, *_: self.worker_bytes if str(path) == W.__file__ else raw)
        argv = [mode, '--request', '/protected/request.json', '--worker-sha', self.worker_sha]
        if digest:
            argv += ['--prerequisite-digest']
        if mode == '--prerequisite-readback':
            argv += ['--parent', '1', '2', '3', 'session', self.request_sha, 'prerequisites', self.parent.action]
        actual_readback = I.readback
        with ExitStack() as stack:
            for target, name, value in ((W, 'os', types.SimpleNamespace(name='posix', geteuid=lambda: 0, getegid=lambda: 0)),
                (W, 'sys', types.SimpleNamespace(flags=types.SimpleNamespace(isolated=1), dont_write_bytecode=True, stdout=output)),
                (W, 'NativeState', lambda: state), (W, 'load_trusted', lambda: modules),
                (W, 'BASE', PurePosixPath('/opt/autosoft-company')),
                (W, 'COMPANY_FINGERPRINT', 'a'*64), (W, 'PREREQUISITE_INPUTS', self.metadata if metadata else None),
                (W, 'TRUSTED_CODE', {'company_prerequisite_runtime.py': {'sha256': self.backend}}),
                (I, 'readback', lambda *a, **kw: actual_readback(*a, **kw, clock=lambda: F.NOW))):
                stack.enter_context(patch.object(target, name, value))
            stack.enter_context(self.filesystem())
            # print() uses the interpreter's stdout rather than W.sys.
            import contextlib
            stack.enter_context(contextlib.redirect_stdout(output))
            W.main(argv)
        return output.getvalue()

    def test_integrated_worker_action_and_readback_use_embedded_collaborators(self):
        self.assertEqual(self.worker_main('--prerequisite-action').strip(), self.parent.action)
        result = json.loads(self.worker_main('--prerequisite-readback'))
        self.assertEqual(result['action'], self.parent.action)
        self.assertFalse(result['completionRecorded'])

    def test_digest_mode_performs_fresh_full_readback_and_is_readback_only(self):
        first = self.worker_main('--prerequisite-readback')
        self.assertEqual(self.worker_main('--prerequisite-readback', digest=True), P.sha(first.encode())+'\n')
        self.assertEqual(self.parent_closes, 2)
        with self.assertRaises(W.FoundationUnavailable):
            self.worker_main('--prerequisite-action', digest=True)

    def test_integrated_worker_without_optional_metadata_is_blocked(self):
        for mode in ('--prerequisite-action', '--prerequisite-readback'):
            with self.assertRaises(W.FoundationUnavailable):
                self.worker_main(mode, metadata=False)
        self.assertEqual(self.parent_checks, 0)

    def test_request_cannot_select_input_digests_paths_or_collaborators(self):
        for field in ('prerequisiteProfile', 'backendSha256', 'expectedSnapshotSha256', 'station'):
            with self.assertRaises(W.FoundationUnavailable):
                self.worker_main('--prerequisite-action', dict(self.request, **{field: 'attacker-selected'}))
        self.assertEqual(self.parent_checks, 0)


if __name__ == '__main__':
    unittest.main()
