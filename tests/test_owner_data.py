"""Synthetic pre-start service volumes. No Docker, mounts, network or live credentials."""
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


D, P, V = (load('owner_' + name) for name in ('data', 'projection', 'vault'))
if sys.platform == 'linux':
    S = load('owner_registry_storage')
    M = load('owner_engine_install')
ENGINE = SimpleNamespace(encode=lambda x: (json.dumps(x, sort_keys=True, separators=(',', ':')) + '\n').encode())
ACL = b'user default reset off\n'


def proposal(profile, issued=1, boot='b'*64):
    return dict(scope='OWNER_DATA_PREPARATION', action='prepare-data', monitoringProfile=profile,
                startsServices=False, deletesData=False, issuedAt=issued, bootSha256=boot,
                layout=D.inventory(profile), releaseSha256='a'*64)


class Policy(unittest.TestCase):
    def test_exact_compose_mounts_without_existing_inputs_or_runtime(self):
        source = (ROOT / 'deploy/compose.yaml').read_text(encoding='utf8')
        roots = set(re.findall(r'^\s*- \$\{DATA_DIR:\?\}/([^/:\s]+)[^\n]*:', source, re.M))
        full = D.inventory('full')
        self.assertEqual(D.REGISTRY, 'registry/docker')
        self.assertEqual(set(full), (roots - P.ROOTS - {'runtime'}) | {'redis/users.acl', D.REGISTRY})
        core = D.inventory('core')
        self.assertEqual(set(full) - set(core), {'grafana'})
        self.assertEqual((len(core), len(full)), (20, 21))  # directories plus the Redis file
        expected = {
            0: 'registry registry/docker acme security security-cache imports',
            999: 'mysql mysql-keyring redis redis/users.acl rabbitmq',
            10001: 'platform workspaces caddy caddy-admin caddy-config loki logs otel-offsets',
            65534: 'prometheus', 472: 'grafana'}
        for uid, names in expected.items():
            for name in names.split():
                mode = {'redis/users.acl':'0600', 'logs':'0750', 'otel-offsets':'0750',
                        'imports':'0755', 'security-cache':'0755'}.get(name, '0700')
                self.assertEqual(full[name], dict(uid=uid, gid=uid, mode=mode))
        for bad in (None, '', 'FULL', 'partial', True, []):
            with self.assertRaises(ValueError):
                D.inventory(bad)

    def test_wrong_approval_never_reaches_storage(self):
        base = proposal('core')
        altered = dict(base['layout'], registry=dict(uid=False, gid=0, mode='0700'))
        previous = {k:v for k,v in base['layout'].items() if k != D.REGISTRY}
        public = {**base['layout'], D.REGISTRY:dict(uid=0, gid=0, mode='0755')}
        vault = Mock()
        for changes in (dict(action='stage-inputs'), dict(scope='OWNER_SETTINGS_ONLY'),
                        dict(monitoringProfile='full'), dict(layout=altered), dict(layout=D.inventory('full')),
                        dict(layout=previous), dict(layout=public),
                        dict(startsServices=True), dict(deletesData=0), dict(issuedAt=True), dict(bootSha256='x')):
            with self.assertRaises(ValueError):
                D.stage(None, vault, P, 'core', ACL, ENGINE.encode(dict(base, **changes)), Mock())
        vault._directory.assert_not_called()

    def test_presence_requires_all_paths_and_matching_profile(self):
        complete = set(D.inventory('core')) - {D.SEED, D.REGISTRY} | {D.INTENT, D.READY}
        self.assertFalse(any('/' in name for name in complete))
        def present(names, profile='core'):
            with patch.object(os, 'scandir') as scan:
                scan.return_value.__enter__.return_value = [SimpleNamespace(name=name) for name in names]
                return D.presence(None, profile)
        self.assertFalse(present(P.ROOTS | {'runtime', 'journal'}))
        self.assertTrue(present(complete))
        self.assertTrue(present(complete | {'grafana'}, 'full'))
        for names in (complete | {'grafana'}, {'grafana'}, {'redis'}, *(complete - {n} for n in complete)):
            with self.assertRaises(ValueError):
                present(names)

    def test_completion_binds_approval_inputs_and_inode_evidence(self):
        inputs = b'fixture'
        raw = ENGINE.encode(proposal('core'))
        check = D._completion(P, raw, inputs, {'redis': (1, 2)})
        self.assertEqual(len(check), 65)
        self.assertNotEqual(check, D._completion(P, raw, b'other', {'redis': (1, 2)}))
        self.assertNotEqual(check, D._completion(P, raw + b' ', inputs, {'redis': (1, 2)}))
        self.assertNotEqual(check, D._completion(P, raw, inputs, {'redis': (3, 2)}))


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Root Linux descriptor checks')
class Storage(unittest.TestCase):
    def fixture(self, profile='core'):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run'))))
        self.path = self.root / V.FILENAME
        self.path.write_bytes(b'protected-fixture')
        self.profile = profile
        self.approved = ENGINE.encode(proposal(profile))
        self.guard = Mock()
        inputs = dict(scope='OWNER_STAGE_INPUTS', action='stage-inputs', monitoringProfile=profile)
        P.stage(self.path, V, {**dict.fromkeys(P.ROOTS, 0), 'config/redis':999},
                {'config/redis/users.acl': (ACL, 999, 0o600)}, ENGINE.encode(inputs), Mock())

    def stage(self):
        D.stage(self.path, V, P, self.profile, ACL, self.approved, self.guard)

    def verify(self):
        D.verify(self.path, V, P, ENGINE, self.profile, ACL,
                 lambda issued, boot: proposal(self.profile, issued, boot))

    def test_private_modes_and_repeatable_verification_for_both_profiles(self):
        for profile in ('core', 'full'):
            self.fixture(profile)
            (self.root/'runtime/builds').mkdir(parents=True)
            self.assertFalse(D.presence(self.root, profile))
            self.stage()
            self.assertEqual(self.guard.call_count, 2)
            self.assertTrue(D.presence(self.root, profile))
            self.assertEqual(list((self.root/'registry').iterdir()), [self.root/D.REGISTRY])
            self.assertEqual(list((self.root/D.REGISTRY).iterdir()), [])
            for name, row in D.inventory(profile).items():
                info = (self.root/name).lstat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)),
                                 (row['uid'], row['gid'], int(row['mode'], 8)))
            before = {p:p.stat().st_ctime_ns for p in self.root.rglob('*')}
            self.verify()
            self.verify()
            with self.assertRaises(ValueError):
                self.stage()
            self.assertEqual(before, {p:p.stat().st_ctime_ns for p in self.root.rglob('*')})
            self.assertEqual((self.root/D.SEED).read_bytes(), ACL)
            self.assertFalse(os.path.samefile(self.root/D.SEED, self.root/'config/redis/users.acl'))
            for marker in (D.INTENT, D.READY):
                self.assertNotIn(ACL, (self.root/marker).read_bytes())

    def test_existing_link_or_occupied_target_and_stale_seed_block_before_intent(self):
        self.fixture()
        (self.root/'redis').symlink_to(self.root/'config/redis')
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual((self.root/D.SEED).read_bytes(), ACL)
        self.assertFalse((self.root/D.INTENT).exists())
        self.fixture()
        (self.root/'config/redis/users.acl').write_bytes(b'different')
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.root/D.INTENT).exists())

    def test_registry_child_identity_bound_independently_of_parent(self):
        self.fixture()
        with patch.object(D, '_completion', wraps=D._completion) as finish:
            self.stage()
        identities = finish.call_args.args[-1]
        for name in ('registry', D.REGISTRY):
            st = (self.root/name).stat()
            self.assertEqual(tuple(identities[name]), (st.st_ino, st.st_ctime_ns))
        self.verify()

    def test_presence_is_top_level_but_verification_requires_exact_private_empty_registry(self):
        for change in ('missing', 'replace', 'link', 'owner', 'group', 'mode', 'file', 'subdir', 'sibling'):
            with self.subTest(change=change):
                self.fixture()
                self.stage()
                child = self.root/D.REGISTRY
                if change in ('missing', 'replace', 'link'):
                    child.rename(self.root/'original')
                    if change == 'replace':
                        child.mkdir(mode=0o700)
                    elif change == 'link':
                        child.symlink_to(self.root/'original')
                elif change == 'owner':
                    os.chown(child, 10001, 0)
                elif change == 'group':
                    os.chown(child, 0, 10001)
                elif change == 'mode':
                    child.chmod(0o755)
                elif change == 'file':
                    (child/'existing').write_bytes(b'preserve')
                elif change == 'subdir':
                    (child/'registry/v2').mkdir(parents=True)
                else:
                    (child.parent/'extra').mkdir()
                self.assertTrue(D.presence(self.root, self.profile))
                before = {p:p.lstat().st_ctime_ns for p in self.root.rglob('*')}
                with self.assertRaises((ValueError, OSError)):
                    self.verify()
                with self.assertRaises(ValueError):
                    self.stage()
                self.assertEqual(before, {p:p.lstat().st_ctime_ns for p in self.root.rglob('*')})
                self.assertEqual((self.root/D.SEED).read_bytes(), ACL)

    def test_interruption_creating_registry_child_never_repairs_on_rerun(self):
        self.fixture()
        mkdir = os.mkdir
        def interrupted(name, *args, **kwargs):
            if os.fspath(name) == 'docker':
                raise OSError('simulated interruption during registry placement')
            return mkdir(name, *args, **kwargs)
        with patch.object(os, 'mkdir', interrupted), self.assertRaises((OSError, ValueError)):
            self.stage()
        self.assertTrue((self.root/'registry').is_dir())
        self.assertFalse((self.root/D.REGISTRY).exists())
        self.assertEqual((self.root/D.INTENT).read_bytes(), self.approved)
        self.assertFalse((self.root/D.READY).exists())
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.root/D.REGISTRY).exists())
        self.assertFalse((self.root/D.READY).exists())

    def test_expired_review_capacity_and_interrupted_creation(self):
        self.fixture()
        with patch.object(os, 'fstatvfs', return_value=Mock(f_bsize=4096, f_frsize=4096, f_bavail=0, f_favail=0)):
            with self.assertRaises(ValueError):
                self.stage()
        self.guard.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.root/D.INTENT).exists())
        self.guard.side_effect = [None, ValueError()]
        with self.assertRaises(ValueError):
            self.stage()
        self.assertTrue((self.root/D.INTENT).is_file())
        self.assertFalse((self.root/D.READY).exists())
        with self.assertRaises(ValueError):
            self.stage()
        self.assertEqual((self.root/D.SEED).read_bytes(), ACL)

    def test_nonempty_or_replaced_directories_and_changed_acl_are_never_adopted(self):
        for change in ('nonempty', 'replace', 'acl', 'permissions', 'linked', 'receipt'):
            with self.subTest(change=change):
                self.fixture()
                self.stage()
                mysql = self.root/'mysql'
                if change == 'nonempty':
                    (mysql/'existing').write_bytes(b'preserve')
                elif change == 'replace':
                    mysql.rename(self.root/'original')
                    mysql.mkdir(mode=0o700)
                    os.chown(mysql, 999, 999)
                elif change == 'acl':
                    (self.root/D.SEED).write_bytes(b'live ACL')
                elif change == 'permissions':
                    mysql.chmod(0o755)
                elif change == 'linked':
                    os.link(self.root/D.SEED, self.root/'alias')
                else:
                    (self.root/D.READY).write_bytes(P._completion(self.approved))
                before = {p:p.stat().st_ctime_ns for p in self.root.rglob('*')}
                with self.assertRaises(ValueError):
                    self.verify()
                with self.assertRaises(ValueError):
                    self.stage()
                self.assertEqual(before, {p:p.stat().st_ctime_ns for p in self.root.rglob('*')})

    def seed_fixture(self, profile='core'):
        self.fixture(profile)
        self.stage()
        self.broker = self.root/'owner-broker.ready'
        self.broker.write_bytes(b'c'*64+b'\n')
        self.broker.chmod(0o600)
        self.docker = self.root/D.REGISTRY
        self.intent, self.ready = self.root/S.INTENT, self.root/S.READY
        # A tiny OCI image with one empty tar layer. No executable payload.
        def descriptor(kind, raw):
            return dict(mediaType='application/vnd.oci.image.'+kind, size=len(raw), digest='sha256:'+M.sha(raw))
        layer = bytes(1024)
        ld = descriptor('layer.v1.tar', layer)
        config = M.encode(dict(os='linux', architecture='amd64', rootfs=dict(type='layers', diff_ids=[ld['digest']])))
        cd = descriptor('config.v1+json', config)
        manifest = M.encode(dict(schemaVersion=2, mediaType='application/vnd.oci.image.manifest.v1+json',
                                 config=cd, layers=[ld]))
        blobs = tuple((d['digest'], d['size']) for d in (cd, ld))
        target = 'registry:5000/base/node@sha256:'+M.sha(manifest)
        self.expected = {target:SimpleNamespace(manifest=manifest, blobs=blobs)}
        self.args = (self.path, V, P, D, M, profile, ACL, lambda issued, boot: proposal(profile, issued, boot),
                     self.expected)
        self.seed_guard = Mock(return_value=None)
        self.transfer = Mock(side_effect=lambda: self.populate(manifest, config, layer))
        self.plan = S.prepare_seed(*self.args)
        self.approval = M.encode(self.plan)

    def populate(self, manifest, config, layer):
        self.assertEqual(self.intent.read_bytes(), self.approval)
        self.assertFalse(self.ready.exists())
        v2 = self.docker/'registry/v2'
        repo = v2/'repositories/base/node'
        def write(path, raw):
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open('xb') as f:
                f.write(raw)
            path.chmod(0o600)
        for raw in (manifest, config, layer):
            h = M.sha(raw)
            self.blob = v2/'blobs/sha256'/h[:2]/h/'data'
            write(self.blob, raw)
            if raw != manifest:
                write(repo/'_layers/sha256'/h/'link', ('sha256:'+h).encode())
        h = M.sha(manifest)
        tags = repo/'_manifests/tags'/('approved-'+h)
        self.current = tags/'current/link'
        for path in (repo/'_manifests/revisions/sha256'/h/'link', self.current, tags/'index/sha256'/h/'link'):
            write(path, ('sha256:'+h).encode())
        for path in self.docker.rglob('*'):
            if path.is_dir():
                path.chmod(0o700)

    def seed(self):
        return S.seed(*self.args, self.approval, self.seed_guard, self.transfer)

    def recheck(self):
        return S.verify_seed(*self.args, self.seed_guard)

    def snapshot(self):
        return {p:(p.lstat().st_ino, p.lstat().st_ctime_ns) for p in self.root.rglob('*')}

    def test_seed_markers_alone_block_legacy_preparation_even_if_empty(self):
        for marker in (S.INTENT, S.READY):
            with self.subTest(marker=marker):
                self.seed_fixture()
                path = self.root/marker
                path.write_bytes(b'd'*64+b'\n')
                path.chmod(0o600)
                before = self.snapshot()
                for check in (lambda: D.presence(self.root, self.profile), self.verify, self.stage,
                              lambda: S.prepare_seed(*self.args), self.seed, self.recheck):
                    with self.assertRaises((ValueError, OSError)):
                        check()
                self.transfer.assert_not_called()
                self.assertEqual(before, self.snapshot())

    def test_seed_approval_expiry_and_guard_block_before_first_write(self):
        self.seed_fixture()
        before = self.snapshot()
        for bad in (dict(self.plan, action='other'), dict(self.plan, bootSha256='0'*64)):
            with self.assertRaises(ValueError):
                S.seed(*self.args, M.encode(bad), self.seed_guard, self.transfer)
        with patch('time.time', return_value=self.plan['expiresAt']), self.assertRaises(ValueError):
            self.seed()
        self.seed_guard.return_value = False
        with self.assertRaises(ValueError):
            self.seed()
        self.seed_guard.side_effect = ValueError('review changed')
        with self.assertRaises(ValueError):
            self.seed()
        self.transfer.assert_not_called()
        self.assertEqual(before, self.snapshot())
        self.verify()

    def test_interrupted_transfer_never_retries_even_when_empty(self):
        for populated in (False, True):
            with self.subTest(populated=populated):
                self.seed_fixture()
                populate = self.transfer.side_effect
                def interrupt():
                    self.assertTrue(self.intent.is_file())
                    if populated:
                        populate()
                    raise ValueError('simulated interrupted receiver')
                self.transfer.side_effect = interrupt
                with self.assertRaises(ValueError):
                    self.seed()
                self.assertTrue(self.intent.is_file())
                self.assertFalse(self.ready.exists())
                self.assertEqual(any(self.docker.iterdir()), populated)
                before = self.snapshot()
                for check in (lambda: S.prepare_seed(*self.args), self.seed, self.recheck, self.verify):
                    with self.assertRaises((ValueError, OSError)):
                        check()
                self.transfer.assert_called_once_with()
                self.assertEqual(before, self.snapshot())

    def test_failed_or_relabelled_receiver_cannot_complete(self):
        for failure in ('parent', 'uncertain', 'flush'):
            with self.subTest(failure=failure):
                self.seed_fixture()
                populate = self.transfer.side_effect

                def altered():
                    populate()
                    if failure == 'parent':
                        parent = self.docker.parent
                        # Even a transient change that restores mode 0700 changes ctime.
                        parent.chmod(0o750)
                        parent.chmod(0o700)
                    elif failure == 'uncertain':
                        return False

                self.transfer.side_effect = altered
                sync = os.fsync

                def flush(fd):
                    if failure == 'flush' and hasattr(self, 'blob') and os.fstat(fd).st_ino == self.blob.stat().st_ino:
                        raise OSError('injected flush failure')
                    sync(fd)

                with patch.object(os, 'fsync', flush), self.assertRaises((ValueError, OSError)):
                    self.seed()
                self.assertTrue(self.intent.is_file())
                self.assertTrue(self.blob.is_file())
                self.assertFalse(self.ready.exists())
                with self.assertRaises(ValueError):
                    self.seed()
                self.transfer.assert_called_once_with()

    def test_stopped_registry_rechecks_are_read_only(self):
        for profile in ('core', 'full'):
            with self.subTest(profile=profile):
                self.seed_fixture(profile)
                original = {p:p.read_bytes() for p in (self.path, self.root/D.READY, self.root/D.SEED, self.broker)}
                proof = self.seed()
                self.assertEqual(proof['imagesVerified'], 1)
                self.assertGreater(proof['filesVerified'], 0)
                for marker in (self.intent, self.ready):
                    self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)
                self.assertEqual(original, {p:p.read_bytes() for p in original})
                before = self.snapshot()
                self.seed_guard.reset_mock()
                self.assertEqual(self.recheck(), proof)
                self.seed_guard.assert_called_with()
                self.assertEqual(self.recheck(), proof)
                with self.assertRaises(ValueError):
                    self.verify()
                with self.assertRaises(ValueError):
                    self.seed()
                self.transfer.assert_called_once_with()
                self.assertEqual(before, self.snapshot())

    def test_seed_requires_original_receipts_acl_and_directory_identity(self):
        for change in ('broker', 'data', 'acl', 'child', 'intent', 'ready'):
            with self.subTest(change=change):
                self.seed_fixture()
                self.seed()
                if change == 'child':
                    old = self.root/'saved'
                    self.docker.rename(old)
                    self.docker.mkdir(mode=0o700)
                    (old/'registry').rename(self.docker/'registry')
                else:
                    path = {'broker':self.broker, 'data':self.root/D.READY, 'acl':self.root/D.SEED,
                            'intent':self.intent, 'ready':self.ready}[change]
                    path.write_bytes(b'e'*64+b'\n')
                before = self.snapshot()
                with self.assertRaises((ValueError, OSError)):
                    self.recheck()
                self.assertEqual(before, self.snapshot())
                self.transfer.assert_called_once_with()

    def test_seed_rejects_changed_expected_target_missing_blob_wrong_file_and_link(self):
        for change in ('target', 'missing', 'corrupt', 'extra', 'symlink'):
            with self.subTest(change=change):
                self.seed_fixture()
                self.seed()
                if change == 'target':
                    target, image = self.expected.popitem()
                    self.expected[target.replace('node', 'python')] = image
                elif change == 'missing':
                    self.blob.rename(self.root/'saved')
                elif change == 'corrupt':
                    self.blob.write_bytes(b'x'*1024)
                elif change == 'extra':
                    (self.docker/'unapproved').write_bytes(b'preserve')
                else:
                    self.current.rename(self.root/'saved')
                    self.current.symlink_to(self.root/'saved')
                before = self.snapshot()
                with self.assertRaises((ValueError, OSError)):
                    self.recheck()
                self.assertEqual(before, self.snapshot())
                self.transfer.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
