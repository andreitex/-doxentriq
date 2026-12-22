"""Use real OpenSSL with synthetic release data and temporary keys in protected Linux tmpfs."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


C = load('certificates', 'scripts/owner_certificates.py')
F = load('source_fixtures', 'tests/test_owner_source.py')
IMAGES = SimpleNamespace(O=F.O)
PRIVATE = dict(certificate_mode='selfsigned', admin_origin='https://admin.example.test',
               apps_base_url='https://apps.example.test', auth_origin='https://auth.apps.example.test')
DNS = dict(PRIVATE, certificate_mode='route53')
INTERNAL = {'mysql', 'redis', 'rabbitmq', 'keycloak', 'registry', 'control', 'broker',
            'packager', 'prometheus', 'loki', 'otel'}


def source(profile):
    return SimpleNamespace(release=F.fixture_configs(profile))


class Policy(unittest.TestCase):
    def test_export_accepts_only_one_canonical_matching_public_root(self):
        der = b'inert test bytes'
        root = ssl.DER_cert_to_PEM_cert(der)
        bundle = {C.CA+'.crt':root, C.CA+'.key':'private', C.FRONT+'.crt':'other'}
        report = dict(caSha256=hashlib.sha256(der).hexdigest(), privateEdgePrepared=True)
        with patch.object(C, 'openssl', return_value=der) as decode:
            self.assertEqual(C.public_ca(bundle, report), root.encode('ascii'))
            decode.assert_called_once_with('x509', '-outform', 'DER', raw=root.encode('ascii'))
            for bad in (dict(report, caSha256='0'*64), dict(report, privateEdgePrepared=False)):
                with self.assertRaises(ValueError):
                    C.public_ca(bundle, bad)
            for invalid in (root + root, root + 'private', root.replace('-----END', '\n-----END')):
                with self.assertRaises(ValueError):
                    C.public_ca({**bundle, C.CA+'.crt':invalid}, report)

    def test_exact_profiles_and_public_names(self):
        private = C.policy(PRIVATE, 'core')
        self.assertEqual(private['internalServices'], sorted(INTERNAL))
        self.assertEqual(private['privateEdgeNames'], [
            'admin.example.test', 'apps.example.test', 'auth.apps.example.test', '*.apps.example.test'])
        for mode in ('route53', 'gcloud', 'cpanel'):
            plan = C.policy(dict(DNS, certificate_mode=mode), 'full')
            self.assertEqual(plan['internalServices'], sorted(INTERNAL | {'grafana'}))
            self.assertEqual(plan['privateEdgeNames'], [])
            self.assertTrue(plan['createPrivateCA'] and plan['createApplicationIssuer'])
            self.assertFalse(plan['publicCertificateRequested'])
            self.assertNotIn(C.FRONT, C.paths(plan))

    def test_unknown_profile_mode_or_injected_names(self):
        with self.assertRaises(ValueError):
            C.policy(PRIVATE, 'unknown')
        for change in (dict(certificate_mode='unknown'), dict(admin_origin='https://host/path'),
                       dict(auth_origin='https://host,DNS:other'), dict(apps_base_url='https://*.apps.test')):
            with self.assertRaises(ValueError):
                C.policy(dict(PRIVATE, **change), 'core')


@unittest.skipUnless(sys.platform == 'linux' and os.geteuid() == 0, 'Linux root fixture required')
class Enrollment(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if subprocess.check_output(['/usr/bin/stat', '-f', '-c', '%T', '/run']).strip() != b'tmpfs':
            raise RuntimeError('The certificate fixture requires tmpfs at /run.')
        cls.enterClassContext(patch.dict(os.environ, {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': '/'}, clear=True))
        cls.root = Path(cls.enterClassContext(tempfile.TemporaryDirectory(dir='/run', prefix='owner-pki-')))
        info = cls.root.lstat()
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 0, 0o700):
            raise RuntimeError('Private fixture directory required.')
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            cls.core = C.issue(cls.root, PRIVATE, source('core'), IMAGES)
            cls.full = C.issue(cls.root, DNS, source('full'), IMAGES)
        if out.getvalue() or err.getvalue() or any(cls.root.iterdir()):
            raise AssertionError('Issuance must leave no diagnostics or temporary files.')

    def test_real_private_edge_and_internal_only_chains(self):
        for bundle, settings, profile in ((self.core, PRIVATE, 'core'), (self.full, DNS, 'full')):
            with self.subTest(profile=profile):
                ca = ssl.PEM_cert_to_DER_cert(bundle['tls/ca.crt'])
                with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                    report = C.verify(bundle, settings, profile)
                self.assertFalse(out.getvalue() or err.getvalue())
                self.assertTrue(report == dict(caSha256=hashlib.sha256(ca).hexdigest(),
                    verifiedPairs=14, privateEdgePrepared=profile == 'core',
                    publicCertificateRequested=False, minimumValidityDays=7))
                self.assertEqual('public-tls/server.key' in bundle, profile == 'core')
                self.assertEqual('tls/grafana/grafana.crt' in bundle, profile == 'full')
                if profile == 'core':
                    self.assertTrue(C.public_ca(bundle, report) == ssl.DER_cert_to_PEM_cert(ca).encode('ascii'))
                    with self.assertRaises(ValueError):
                        C.public_ca(self.full, report)
                else:
                    with self.assertRaises(ValueError):
                        C.public_ca(bundle, report)
                self.assertFalse(any(self.root.iterdir()))

    def test_wrong_profile_mode_or_edge_name(self):
        for settings, profile in ((PRIVATE, 'full'), (DNS, 'core'),
                                  (dict(PRIVATE, admin_origin='https://another.example.test'), 'core')):
            with self.assertRaises(ValueError):
                C.verify(self.core, settings, profile)

    def test_missing_unknown_or_malformed_members(self):
        missing = dict(self.core)
        del missing['tls/mysql/mysql.key']
        for changed in (missing, {**self.core, 'tls/unrecognized.key': 'unknown'},
                        {**self.core, 'tls/ca.crt': self.core['tls/ca.crt'] * 2},
                        {**self.core, 'tls/ca.key': 'x' * 16385}):
            with self.assertRaises(ValueError):
                C.verify(changed, PRIVATE, 'core')

    def test_wrong_key_duplicate_pair_and_swapped_service_names(self):
        first, second = 'tls/broker/broker', 'tls/control/control'
        swapped = dict(self.core)
        for ext in ('.key', '.crt'):
            swapped[first + ext], swapped[second + ext] = self.core[second + ext], self.core[first + ext]
        duplicated = dict(self.core)
        leaf_as_ca = dict(self.core)
        for ext in ('.key', '.crt'):
            duplicated[C.ISSUER + ext] = self.core[C.CA + ext]
            leaf_as_ca[C.CA + ext] = self.core[first + ext]
        for changed in (swapped, duplicated, leaf_as_ca, {**self.core, 'tls/ca.key': self.full['tls/ca.key']}):
            with self.assertRaises(ValueError):
                C.verify(changed, PRIVATE, 'core')

    def test_matching_foreign_pairs_cannot_cross_installations(self):
        for name in (C.CA, C.ISSUER, 'tls/broker/broker'):
            mixed = {**self.core, **{name + ext: self.full[name + ext] for ext in ('.key', '.crt')}}
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                C.verify(mixed, PRIVATE, 'core')

    def test_correctly_signed_ca_about_to_expire_is_rejected(self):
        with os.fdopen(os.memfd_create('fixture-ca'), 'w+b') as key:
            key.write(self.core['tls/ca.key'].encode('ascii'))
            key.flush()
            short = C.openssl('x509', '-days', '14', '-signkey', '/proc/self/fd/' + str(key.fileno()),
                              raw=self.core['tls/ca.crt'].encode('ascii'), fds=(key.fileno(),))
        with self.assertRaises(subprocess.CalledProcessError) as failure:
            C.verify({**self.core, 'tls/ca.crt': short.decode('ascii')}, PRIVATE, 'core')
        self.assertIn('-checkend', failure.exception.cmd)
        self.assertIn('2592000', failure.exception.cmd)

    def test_refuse_unprotected_workspace_and_inconsistent_release_before_generation(self):
        loose = self.root / 'loose'
        loose.mkdir()
        self.addCleanup(loose.rmdir)
        loose.chmod(0o750)
        link = self.root / 'link'
        link.symlink_to(self.root)
        self.addCleanup(link.unlink)
        mixed = source('core')
        mixed.release['images.lock.json'] = F.fixture_configs('full')['images.lock.json']
        with patch.object(F.O.BOOT, 'certificates', side_effect=AssertionError('unexpected key creation')):
            for path in (loose, link):
                with self.assertRaises(ValueError):
                    C.issue(path, PRIVATE, source('core'), IMAGES)
            with self.assertRaises(ValueError):
                C.issue(self.root, PRIVATE, mixed, IMAGES)

    def test_interrupted_issuance_cleans_the_private_workspace(self):
        def stop(workspace, *args, **kwargs):
            self.assertEqual(workspace.parent, self.root)
            self.assertEqual(stat.S_IMODE(workspace.stat().st_mode), 0o700)
            (workspace / 'tls' / 'partial.key').write_text('inert')
            raise OSError('fixture interruption')
        with patch.object(F.O.BOOT, 'certificates', stop), self.assertRaises(OSError):
            C.issue(self.root, PRIVATE, source('core'), IMAGES)
        self.assertFalse(any(self.root.iterdir()))


if __name__ == '__main__':
    unittest.main()
