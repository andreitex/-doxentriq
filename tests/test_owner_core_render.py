"""Exercise the renderer using temporary files, synthetic keys and no native commands."""
from contextlib import redirect_stdout
from datetime import datetime, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('owner_render_fixture', ROOT/'tests/test_owner_source.py')
F = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(F)
B = F.O.BOOT
INPUTS = importlib.util.spec_from_file_location('owner_service_inputs', ROOT/'scripts/owner_service_inputs.py')
C = importlib.util.module_from_spec(INPUTS)
INPUTS.loader.exec_module(C)
SERVICES = {'mysql', 'redis', 'rabbitmq', 'keycloak', 'registry', 'control', 'broker',
            'packager', 'prometheus', 'loki', 'otel'}
GRAFANA = ('grafana', 'tls/grafana', 'secrets/grafana', 'config/grafana-datasources.yml')


class Fixture:
    DEVNULL = subprocess.DEVNULL
    source = ROOT
    copyfile = staticmethod(shutil.copyfile)

    def __init__(self, path, profile):
        self.data = path
        self.process = self
        self.owners = {}
        self.commands = []
        self.docker = []
        self.os = SimpleNamespace(chmod=os.chmod, chown=self.chown, stat=self.socket_stat)
        path.mkdir()
        for directory in ('config', 'secrets/platform', 'secrets/registry', 'secrets/runtime',
                          'secrets/keycloak', 'secrets/packager', 'secrets/mysql', 'secrets/dns', 'tls',
                          'public-tls', 'platform', 'workspaces', 'runtime', 'mysql', 'mysql-keyring',
                          'redis', 'rabbitmq', 'registry', 'caddy', 'caddy-config', 'caddy-admin',
                          'acme', 'prometheus', 'loki', 'logs/platform', 'security', 'security-cache',
                          'backups', 'restores'):
            (path/directory).mkdir(parents=True, mode=0o700)
        if profile == 'full':
            for directory in ('grafana', 'secrets/grafana'):
                (path/directory).mkdir(mode=0o700)
        self.cfg = dict(certificate_mode='selfsigned', sso='none', admin_origin='https://admin.example.test',
                        apps_base_url='https://apps.example.test', auth_origin='https://auth.apps.example.test',
                        owner_subject='3fd89527-801e-42d7-8b96-b5d37aa1247a', job_budget_usd='2',
                        monthly_budget_usd='30', app_network_pool='10.98.0.0/16')
        self.write(path/'config/installation.json', self.cfg)
        self.write(path/'config/models.json', dict(schemaVersion=1, pricesVerifiedAt=datetime.now(timezone.utc).isoformat(),
                                                   models=[dict(qualified=True, tier='strong')]))
        for name, raw in F.fixture_configs(profile).items():
            (path/'config'/name).write_bytes(raw)

    def chown(self, path, uid, gid):
        assert path.exists()
        self.owners[path.relative_to(self.data).as_posix()] = (uid, gid)

    @staticmethod
    def socket_stat(path):
        assert path == '/var/run/docker.sock'
        return SimpleNamespace(st_gid=991)

    def write(self, path, value, mode=0o600, uid=None):
        assert path.is_relative_to(self.data)
        path.write_text(value if isinstance(value, str) else json.dumps(value))
        path.chmod(mode)
        if uid is not None:
            self.chown(path, uid, uid)

    def secret(self, path):
        if not path.exists():
            self.write(path, 'synthetic-only')
        return path.read_text()

    def run(self, args, **kwargs):
        self.commands.append(args)
        if args[0] == 'htpasswd':
            assert args == ['htpasswd', '-iBn', 'platform']
            return SimpleNamespace(stdout='platform:synthetic\n')
        assert args[0] == 'openssl'
        for flag in ('-keyout', '-out'):
            if flag in args:
                self.write(Path(args[args.index(flag)+1]), 'synthetic fixture\n')
        return SimpleNamespace(returncode=0, stdout='CA:TRUE Certificate Sign')

    def check_output(self, args, **kwargs):
        self.docker.append((args, kwargs))
        return json.dumps({'apps': {'http': {'servers': {'srv0': {'routes': [{}]}}}}})

    def render(self, **options):
        def layout(path):
            assert path == self.data
            return dict(scope='RUNTIME_PLACEMENT_ONLY', status='verified', changed=False, backupReady=False)

        original = Path.lstat

        def lstat(path, *args, **kwargs):
            if path == self.data/'otel-offsets' and 'otel-offsets' in self.owners:
                return SimpleNamespace(st_uid=10001, st_gid=10001, st_mode=stat.S_IFDIR | 0o750)
            return original(path, *args, **kwargs)

        with patch.object(Path, 'lstat', lstat), redirect_stdout(io.StringIO()):
            B.render(self.data, ROOT, render_io=self, verify_layout=layout, **options)

    def verify(self, *, command=None, **options):
        commands = []
        original = Path.stat

        def read_stat(path, *args, **kwargs):
            result = original(path, *args, **kwargs)
            if os.name == 'nt' and (self.data/'secrets') in path.parents:
                return SimpleNamespace(st_mode=result.st_mode & ~0o077)
            return result

        with patch.object(Path, 'stat', read_stat), redirect_stdout(io.StringIO()):
            B.verify_data(self.data, command=commands.append if command is None else command, **options)
        return commands


class CoreRender(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected process')))
        fake = SimpleNamespace(token_bytes=lambda n: b'X'*n, token_urlsafe=lambda n: 'fixture-only')
        self.enterContext(patch.object(B, 'secrets', fake))

    def assert_tls(self, fixture, services, **kwargs):
        actual = fixture.verify(**kwargs)
        self.assertEqual(len(actual), 2*(len(services)+1))
        for service in services:
            cert = fixture.data/'tls'/service/(service+'.crt')
            self.assertTrue(cert.is_file())
            checks = [args[1] for args in actual if args[-1] == str(cert)]
            self.assertEqual(checks, ['verify', 'x509'])
        self.assertEqual(fixture.owners['tls/prometheus/prometheus.key'], (65534, 65534))
        self.assertEqual(fixture.owners['tls/otel/otel.key'], (10001, 10001))
        self.assertEqual(fixture.owners['tls/keycloak/keycloak.key'], (1000, 1000))
        self.assertEqual(fixture.owners['secrets/metrics/metrics-token'], (65534, 65534))
        if os.name == 'posix':
            for service in services:
                self.assertEqual(stat.S_IMODE((fixture.data/'tls'/service/(service+'.key')).stat().st_mode), 0o600)

    def test_sealed_input_set_covers_both_render_profiles_without_new_credentials(self):
        for profile in ('core', 'full'):
            fixture = Fixture(self.root/profile, profile)
            # Use deterministic test data only. This renderer is a fixture, not a deployment.
            with patch.object(C.secrets, 'token_bytes', side_effect=[bytes([i])+b'x'*31 for i in range(25)]):
                primary = C.make(profile)
            for name, value in primary.items():
                target = fixture.data/name
                target.parent.mkdir(mode=0o700, exist_ok=True)
                fixture.write(target, value)

            def existing(path):
                name = path.relative_to(fixture.data).as_posix()
                self.assertIn(name, set(primary))
                return path.read_text()

            def salt(size):
                self.assertEqual(size, 4)  # Only the RabbitMQ password hashes need fresh salts.
                return b'salt'

            random = SimpleNamespace(token_bytes=salt)
            with patch.object(fixture, 'secret', existing), patch.object(B, 'secrets', random):
                fixture.render(community_core=profile == 'core')
            for name, value in primary.items():
                self.assertTrue((fixture.data/name).read_text() == value, name)
            for name, origin in C.COPIES.items():
                self.assertTrue((fixture.data/name).read_text() == primary[origin], name)
            self.assertEqual((fixture.data/'secrets/grafana').exists(), profile == 'full')

    def test_explicit_core_rerender_retains_keys_and_denies_dashboard(self):
        f = Fixture(self.root/'core', 'core')
        f.render(community_core=True)
        self.assert_tls(f, SERVICES, community_core=True)
        caddy = (f.data/'config/Caddyfile').read_text()
        self.assertIn('handle /telemetry/grafana* {\n    respond 403\n  }', caddy)
        self.assertIn('@console path /admin* /metrics /health* /telemetry/grafana*', caddy)
        self.assertNotIn('grafana:3000', caddy)
        self.assertNotIn('forward_auth', caddy)
        self.assertIn('reverse_proxy https://control:3000', caddy)
        self.assertIn('reverse_proxy https://keycloak:8443', caddy)
        env = (f.data/'config/compose.env').read_text()
        self.assertNotIn('GRAFANA_IMAGE', env)
        for name in ('LOKI', 'PROMETHEUS', 'OTEL'):
            self.assertIn(name+'_IMAGE=', env)
        args, kwargs = f.docker[0]
        self.assertEqual(args[:4], ['/usr/bin/docker', '--host=unix:///run/docker.sock',
                                    '--config=/etc/autosoft/engine/client', 'run'])
        self.assertTrue({'--pull=never', '--runtime=runsc', '--network=none', '--cap-drop=ALL',
                         '--user=10001:10001', '--read-only', '--security-opt=no-new-privileges'} <= set(args))
        self.assertFalse(any(arg.startswith('--cap-add') for arg in args))
        self.assertEqual(args[-5:], ['--entrypoint=/usr/bin/caddy', F.reference('caddy'),
                                     'adapt', '--config', '/etc/caddy/Caddyfile'])
        self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
        self.assertEqual(kwargs['timeout'], 60)
        self.assertEqual(json.loads((f.data/'config/caddy.json').read_text())['apps']['http']['servers']
                         ['apps']['routes'][0]['@id'], 'autosoft-protected-0')
        f.write(f.data/'secrets/owner-password', 'preserve-synthetic')
        f.commands.clear()
        f.render(community_core=True)
        self.assertFalse(any('-keyout' in args for args in f.commands))
        self.assertEqual((f.data/'secrets/owner-password').read_text(), 'preserve-synthetic')
        self.assertFalse(any('grafana' in p.name for p in f.data.rglob('*')))
        self.assertFalse(any('grafana' in path for path in f.owners))

    def test_default_preserves_full_dashboard_outputs_and_tls(self):
        f = Fixture(self.root/'full', 'full')
        f.render()
        self.assert_tls(f, SERVICES | {'grafana'})
        for path in GRAFANA:
            self.assertTrue((f.data/path).exists())
        self.assertEqual(f.owners['grafana'], (472, 472))
        self.assertEqual(f.owners['secrets/grafana/grafana-password'], (472, 472))
        self.assertEqual(f.owners['tls/grafana/grafana.key'], (472, 472))
        self.assertIn('GRAFANA_IMAGE='+F.reference('grafana'), (f.data/'config/compose.env').read_text())
        datasource = (f.data/'config/grafana-datasources.yml').read_text()
        self.assertNotIn('${AUTOSOFT_CA_PEM}', datasource)
        self.assertIn('synthetic fixture', datasource)
        caddy = (f.data/'config/Caddyfile').read_text()
        self.assertIn('forward_auth https://control:3000', caddy)
        self.assertIn('reverse_proxy https://grafana:3000', caddy)
        self.assertNotIn('/health* /telemetry/grafana*', caddy)
        self.assertIn('--cap-add=NET_BIND_SERVICE', f.docker[0][0])

    def assert_rejected(self, f, value=True):
        for action in (lambda: f.render(community_core=value),
                       lambda: B.certificates(f.data, f.cfg, render_io=f, community_core=value),
                       lambda: f.verify(community_core=value)):
            with self.assertRaises(ValueError):
                action()
        self.assertFalse(f.commands or f.docker or f.owners)
        self.assertFalse((f.data/'otel-offsets').exists())

    def test_profile_lock_service_and_capture_checks_precede_writes(self):
        f = Fixture(self.root/'core', 'core')
        for value in (1, 'core', None):
            self.assert_rejected(f, value)
        with patch.object(B, '__company_captured_dependencies__', {}, create=True):
            self.assert_rejected(f)
        for name, change in (
            ('runtime-manifest.json', lambda d: d.pop('monitoringProfile')),
            ('runtime-manifest.json', lambda d: d.update(monitoringProfile='unknown')),
            ('runtime-manifest.json', lambda d: d['serviceImages'].update(grafana=F.reference('grafana'))),
            ('runtime-manifest.json', lambda d: d['serviceImages'].update(loki=F.reference('other'))),
            ('images.lock.json', lambda d: d.update(grafana=F.reference('grafana'))),
            ('images.lock.json', lambda d: d.pop('prometheus')),
            ('images.lock.json', lambda d: d.update(caddy='caddy:latest')),
            ('approved-mirrors.json', lambda d: d.clear()),
        ):
            target = f.data/'config'/name
            raw = target.read_bytes()
            obj = json.loads(raw)
            change(obj)
            target.write_bytes(F.V.canonical(obj))
            self.assert_rejected(f)
            target.write_bytes(raw)
        self.assert_rejected(Fixture(self.root/'full', 'full'))

    def test_stale_data_is_never_reused_or_removed(self):
        f = Fixture(self.root/'core', 'core')
        for name in GRAFANA:
            path = f.data/name
            path.write_bytes(b'preserve')
            self.assert_rejected(f)
            self.assertEqual(path.read_bytes(), b'preserve')
            path.unlink()
        for name, raw in (('compose.env', b'GRAFANA_IMAGE=old\n'),
                          ('Caddyfile', b'reverse_proxy https://grafana:3000'),
                          ('caddy.json', b'{"dial":"grafana:3000"}')):
            path = f.data/'config'/name
            path.write_bytes(raw)
            self.assert_rejected(f)
            self.assertEqual(path.read_bytes(), raw)
            path.unlink()
        if os.name == 'posix':
            lock = f.data/'config/images.lock.json'
            alias = f.data/'external'
            os.link(lock, alias)
            self.assert_rejected(f)
            alias.unlink()
            lock.rename(alias)
            lock.symlink_to(alias)
            self.assert_rejected(f)
            lock.unlink()
            alias.rename(lock)
            (f.data/'tls/grafana').symlink_to('absent')
            self.assert_rejected(f)

    def test_verification_does_not_infer_core_from_missing_data(self):
        f = Fixture(self.root/'core', 'core')
        f.render(community_core=True)
        attempted = []
        def enforce(args):
            attempted.append(Path(args[-1]))
            if not attempted[-1].is_file():
                raise ValueError('Missing certificate')
        with self.assertRaisesRegex(ValueError, 'Missing certificate'):
            f.verify(command=enforce)
        self.assertEqual(attempted[-1], f.data/'tls/grafana/grafana.crt')


if __name__ == '__main__':
    unittest.main()
