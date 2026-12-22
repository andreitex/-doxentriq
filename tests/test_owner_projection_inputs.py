"""Service input projection only. No service processes, files or real certificates."""
import base64
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
from types import MappingProxyType
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(Path(name).stem, ROOT / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


P = load('scripts/owner_projection_inputs.py')
IO = load('scripts/owner_projection.py')
REALM = load('scripts/bootstrap.py').realm
C = load('scripts/owner_certificates.py')
S = load('scripts/owner_service_inputs.py')
Q = load('tests/test_owner_inputs.py')
F = load('tests/test_owner_source.py')
ACME = load('deploy/installer/company_acme_lifecycle.py')
SOURCE = MappingProxyType({name: (ROOT / name).read_bytes() for name in (
    'deploy/config/mysql.cnf', 'deploy/config/redis.conf', 'deploy/config/rabbitmq.conf', 'scripts/keycloak-start.sh',
    'deploy/config/prometheus.yml', 'deploy/config/prometheus-web.yml', 'deploy/config/squid.conf',
    'deploy/config/loki.yml', 'deploy/config/otel.yml', 'deploy/config/grafana-datasources.yml')})


class ModelPrices(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads((ROOT/'models/catalog.json').read_bytes())
        self.catalog['pricesVerifiedAt'] = '2026-01-01T00:00:00Z'
        self.epoch = 1767225600

    def status(self, seconds=0, keys=None):
        return P.catalog_status(json.dumps(self.catalog).encode(), keys or {}, self.epoch+seconds)

    def test_expiry_clock_and_configured_strong_provider(self):
        for seconds, expected in ((-61, False), (-60, True), (31*86400, True), (31*86400+1, False)):
            self.assertIs(self.status(seconds)['current'], expected)
        self.assertFalse(self.status()['strongProviderConfigured'])
        row = next(m for m in self.catalog['models'] if m['tier'] == 'strong' and m['qualified'])
        supplied = {row['provider']+'_key': Q.KEY}
        self.assertTrue(self.status(keys=supplied)['strongProviderConfigured'])
        for model in self.catalog['models']:
            model['qualified'] = False
        self.assertFalse(self.status(keys=supplied)['strongProviderConfigured'])

    def test_invalid_budget_rows_and_extra_properties_fail(self):
        first = self.catalog['models'][0]
        for change in (dict(qualified=1), dict(outputUsdPerMillion=-1), dict(maxInputTokens=90001),
                       dict(cacheWriteUsdPerMillion=True), dict(inputUsdPerMillion=float('inf')),
                       dict(cachedInputUsdPerMillion=-1), dict(provider='custom'), dict(extra=True)):
            self.catalog['models'][0] = dict(first, **change)
            with self.subTest(field=next(iter(change))), self.assertRaises(ValueError):
                self.status()
        self.catalog['models'][0] = first
        self.catalog['models'].append(first)
        with self.assertRaises(ValueError):
            self.status()


def fixture(profile='core', mode='selfsigned', sso='none', smtp=None):
    tenant = '11111111-2222-4333-a444-555555555555'
    config = dict(admin_origin=Q.SIMPLE[0], apps_base_url=Q.SIMPLE[1], auth_origin='https://auth.apps.fixture.internal',
                  app_network_pool=Q.POOL, backup_directory='', job_budget_usd='2', monthly_budget_usd='30',
                  certificate_mode=mode, acme_email='' if mode == 'selfsigned' else 'ops@example.test',
                  timezone='UTC', sso=sso, microsoft_tenant='', google_domain='', notification_email='')
    secrets = {
        'openai_key': Q.KEY,
        'anthropic_key': '',
    }
    if mode == 'route53':
        secrets.update(aws_access_key_id='A'*20, aws_secret_access_key='B'*40,
                       aws_region='eu-west-1', aws_hosted_zone_id='Z1234567890')
    if mode == 'cpanel':
        secrets.update(cpanel_base_url='https://whm.example.test:2087', cpanel_username='root', cpanel_token=Q.KEY)
    if mode == 'gcloud':
        secrets['gcloud_service_account'] = Q.account()
    if sso != 'none':
        config['sso_scopes'] = 'openid profile email'
    if sso in ('microsoft', 'both'):
        config.update(microsoft_tenant=tenant, microsoft_client_id=tenant)
        secrets['microsoft_client_secret'] = Q.KEY + 'ms'
    if sso in ('google', 'both'):
        config.update(google_domain='example.test', google_client_id='1234567890-abcdefghijkl.apps.googleusercontent.com')
        secrets['google_client_secret'] = Q.KEY + 'go'
    if smtp is not None:
        config.update(notification_email='ops@example.test', smtp_host='smtp.example.test',
                      smtp_port=587, smtp_sender='reports@example.test')
        secrets.update(smtp_username=smtp, smtp_password=Q.KEY + '  mail' if smtp else '')
    Q.inputs.validate(config, secrets, Q.Quota)
    tls = {name + ext: 'inert ' + name + ext + '\n'
           for name in C.paths(C.policy(config, profile)) for ext in ('.key', '.crt')}
    tls['tls/ca.crt'] = '-----BEGIN CERTIFICATE-----\nSU5FUlQ=\n-----END CERTIFICATE-----\n'
    saved = dict(binding=dict(monitoringProfile=profile, installationId=tenant), settings=config, secrets=secrets,
                 ownerSubject='22222222-2222-4222-8222-222222222222', tls=tls, serviceCredentials=S.make(profile))
    saved['registryVerifier'] = 'platform:$2y$12$' + 'x'*53 + '\n'
    saved['nonce'] = bytes(range(32)).hex()
    release = F.fixture_configs(profile)
    release['approved-mirrors.json'] += b'\n'
    release['platform-sources.tar.gz'] = b'never projected'
    return saved, MappingProxyType(release)


class Projection(unittest.TestCase):
    def reject(self, saved, release):
        with self.assertRaises(ValueError) as error:
            P.files(saved, release, S, C, SOURCE, REALM)
        self.assertEqual(str(error.exception), 'Service inputs do not match the reviewed installation.')
        self.assertIsNone(error.exception.__context__)

    def test_exact_files_ownership_and_modes(self):
        for profile in ('core', 'full'):
            saved, release = fixture(profile)
            rows = P.files(saved, release, S, C, SOURCE, REALM)
            owners = P.directories(profile)
            groups = {
                0: 'config secrets tls tls/registry secrets/registry secrets/dns secrets/notifications',
                999: 'tls/mysql tls/redis tls/rabbitmq secrets/mysql config/redis', 1000: 'tls/keycloak secrets/keycloak',
                10001: ('public-tls tls/control tls/broker tls/packager tls/loki tls/otel secrets/platform '
                        'secrets/control secrets/runtime secrets/packager'),
                65534: 'tls/prometheus secrets/metrics'}
            if profile == 'full':
                groups[472] = 'tls/grafana secrets/grafana'
            self.assertEqual(owners, {name: uid for uid, paths in groups.items() for name in paths.split()})
            config = {'config/' + name for name in ('installation.json', 'images.lock.json', 'runtime-manifest.json',
                                                    'approved-mirrors.json')}
            expected = (config | saved['tls'].keys() | saved['serviceCredentials'].keys()
                        | {'secrets/platform/openai-key', 'secrets/platform/anthropic-key', 'secrets/dns.env'})
            consumers = {'secrets/' + path for path in (
                'runtime/broker-token', 'packager/broker-token', 'runtime/publication-proof-key',
                'metrics/metrics-token', 'platform/redis-url', 'platform/rabbitmq-url',
                'mysql/client.cnf', 'mysql/backup.cnf', 'runtime/config.json', 'runtime/registry.json',
                'packager/registry.json', 'registry/htpasswd')}
            chains = {folder + '/ca.crt' for folder in owners if folder.startswith('tls/')}
            static = {'config/' + name for name in ('mysql.cnf', 'mysqld.my', 'component_keyring_file.cnf',
                                                    'rabbitmq.conf', 'redis/redis.conf', 'keycloak-start.sh',
                                                    'squid.conf', 'prometheus.yml', 'prometheus-web.yml',
                                                    'otel.yml', 'loki.yml', 'caddy.json')}
            if profile == 'full':
                static.add('config/grafana-datasources.yml')
            restricted = {'config/rabbitmq-definitions.json', 'config/mysql-init.sql', 'config/redis/users.acl'}
            catalog = 'config/filesystem-sources.json'
            self.assertEqual(set(rows), expected | consumers | chains | static | restricted | {'config/realm.json', catalog})
            self.assertEqual(json.loads(rows[catalog][0]), dict(schemaVersion=1, sources=[]))
            self.assertEqual(IO.inventory(owners, rows)[catalog], dict(uid=0, gid=10001, mode='0640'))
            self.assertEqual(len(chains), 11 if profile == 'core' else 12)
            for dest in chains:
                self.assertTrue(rows[dest][0] == rows['tls/ca.crt'][0])
            self.assertTrue(all(rows['tls/ca.key'][0] not in item[0] for key, item in rows.items()
                                if key != 'tls/ca.key'))
            for path, (raw, uid, mode) in rows.items():
                self.assertIs(type(raw), bytes)
                self.assertEqual(uid, 1000 if path == 'config/realm.json' else 999 if path in restricted
                                 else owners[path.rsplit('/', 1)[0]])
                public = (path in static or path.startswith('tls/') and path.endswith('.crt')
                          or path in ('config/images.lock.json', 'config/runtime-manifest.json'))
                self.assertEqual(mode, 0o644 if public else 0o640 if path == catalog else 0o600)
            for path, value in {**saved['serviceCredentials'], **saved['tls']}.items():
                self.assertTrue(rows[path][0] == value.encode('ascii'))
            for name in ('images.lock.json', 'runtime-manifest.json', 'approved-mirrors.json'):
                self.assertEqual(rows['config/' + name][0], release[name])
            self.assertTrue(rows['secrets/platform/openai-key'][0] == Q.KEY.encode('ascii'))
            self.assertEqual(rows['secrets/platform/anthropic-key'][0], b'')
            self.assertEqual(rows['secrets/dns.env'][0], b'\n')
            self.assertEqual(json.loads(rows['config/installation.json'][0]), dict(saved['settings'],
                             installation_id=saved['binding']['installationId'], owner_subject=saved['ownerSubject'],
                             company_registry=''))

    def test_clients_derive_only_from_the_original_sealed_service_credentials(self):
        for profile in ('core', 'full'):
            saved, release = fixture(profile)
            rows = P.files(saved, release, S, C, SOURCE, REALM)
            def raw(key):
                return rows['secrets/' + key][0]
            for dest, source in S.COPIES.items():
                self.assertTrue(rows[dest][0] == rows[source][0])
            self.assertTrue(raw('platform/redis-url') ==
                            b'rediss://platform:' + raw('platform/redis-password') + b'@redis:6379')
            self.assertTrue(raw('platform/rabbitmq-url') ==
                            b'amqps://platform:' + raw('platform/rabbitmq-password') + b'@rabbitmq:5671/platform')
            self.assertTrue(raw('mysql/client.cnf') == b'[client]\nuser=root\npassword=' +
                            raw('mysql/mysql-root') + b'\nprotocol=socket\nssl-mode=DISABLED\n')
            self.assertTrue(raw('mysql/backup.cnf') == b'[client]\nuser=backup\npassword=' +
                            raw('mysql/mysql-backup') + b'\nhost=mysql\nprotocol=TCP\nssl-mode=VERIFY_IDENTITY\n'
                            b'ssl-ca=/etc/autosoft/tls/ca.crt\n')
            login = json.loads(raw('runtime/registry.json'))
            self.assertTrue(login == dict(username='platform', password=raw('runtime/registry-password').decode()))
            self.assertTrue(raw('packager/registry.json') == raw('runtime/registry.json'))
            client = json.loads(raw('runtime/config.json'))
            self.assertEqual(list(client), ['auths'])
            self.assertEqual(list(client['auths']), ['registry:5000'])
            auth = client['auths']['registry:5000']['auth']
            self.assertTrue(base64.b64decode(auth, validate=True) == b'platform:' + raw('runtime/registry-password'))
            locations = {path: row[0].count(raw('owner-password')) for path, row in rows.items()
                         if raw('owner-password') in row[0]}
            self.assertEqual(locations, {'secrets/owner-password': 1, 'config/realm.json': 1})

    def test_queue_hashes_vhost_and_permissions_are_bound_to_the_saved_inputs(self):
        saved, release = fixture()
        def queue():
            return json.loads(P.files(saved, release, S, C, SOURCE, REALM)['config/rabbitmq-definitions.json'][0])
        first = queue()
        self.assertEqual(first['vhosts'], [dict(name='platform')])
        self.assertEqual(first['permissions'], [
            dict(user=name, vhost='platform', read='.*', write='.*', configure='.*')
            for name in ('platform', 'provisioner')])
        self.assertEqual([(u['name'], u['tags']) for u in first['users']],
                         [('platform', ''), ('provisioner', 'administrator')])
        for i, key in enumerate(('secrets/platform/rabbitmq-password', 'secrets/runtime/rabbitmq-admin')):
            user = first['users'][i]
            self.assertEqual(user['hashing_algorithm'], 'rabbit_password_hashing_sha256')
            password = saved['serviceCredentials'][key].encode()
            raw = base64.b64decode(user['password_hash'], validate=True)
            self.assertEqual(raw[:4], bytes(range(i * 4, i * 4 + 4)))
            self.assertTrue(raw[4:] == hashlib.sha256(raw[:4] + password).digest())
            self.assertNotIn(password, json.dumps(first).encode())
        self.assertTrue(first == queue())
        saved['nonce'] = bytes(reversed(range(32))).hex()
        self.assertTrue(first['users'] != queue()['users'])
        for nonce in (None, '', 'f' * 63, 'Z' * 64):
            self.reject(dict(saved, nonce=nonce), release)

    def test_queue_requires_password_authentication_over_tls(self):
        path = 'deploy/config/rabbitmq.conf'
        raw = SOURCE[path]
        for profile in ('core', 'full'):
            saved, release = fixture(profile)
            rows = P.files(saved, release, S, C, SOURCE, REALM)
            conf = rows['config/rabbitmq.conf'][0]
            self.assertEqual(conf, raw)
            options = [line.strip() for line in conf.splitlines() if not line.lstrip().startswith(b'#')]
            self.assertEqual([x for x in options if x.startswith(b'auth_mechanisms')],
                             [b'auth_mechanisms.1 = PLAIN'])
            self.assertIn(b'listeners.tcp = none', options)
            self.assertIn(b'listeners.ssl.default = 5671', options)
            for changed in (raw.replace(b'auth_mechanisms.1 = PLAIN\n', b''),
                            raw + b'auth_mechanisms.2 = ANONYMOUS\n',
                            raw.replace(b'listeners.tcp = none', b'listeners.tcp.default = 5672')):
                with self.assertRaises(ValueError):
                    P.files(saved, release, S, C, {**SOURCE, path: changed}, REALM)

    def test_server_inputs_require_exact_reviewed_bytes(self):
        saved, release = fixture()
        expected = {key: key for key in ('mysql.cnf', 'rabbitmq.conf', 'prometheus.yml', 'prometheus-web.yml',
                                         'squid.conf', 'loki.yml', 'otel.yml')}
        expected['redis.conf'] = 'redis/redis.conf'
        rows = P.files(saved, release, S, C, SOURCE, REALM)
        for key, path in expected.items():
            src = 'deploy/config/' + key
            self.assertEqual(rows['config/' + path][0], SOURCE[src])
            missing = dict(SOURCE)
            del missing[src]
            for bad in (missing, {**SOURCE, src: SOURCE[src] + b'\n'}, {**SOURCE, src: Q.KEY.encode()}):
                with self.assertRaises(ValueError) as err:
                    P.files(saved, release, S, C, bad, REALM)
                self.assertIsNone(err.exception.__context__)
                self.assertNotIn(Q.KEY, str(err.exception))

    def test_proxy_only_tunnels_to_exact_registry_names_on_port_443(self):
        for profile in ('core', 'full'):
            saved, release = fixture(profile)
            rows = P.files(saved, release, S, C, SOURCE, REALM)
            raw, uid, mode = rows['config/squid.conf']
            self.assertEqual((uid, mode), (0, 0o644))
            hosts = json.loads(F.fixture_configs(profile)['runtime-manifest.json'])['allowedPackageHosts']
            self.assertEqual(raw.decode('ascii').splitlines(), [
                'http_port 3128', 'acl package_registry dstdomain -n ' + ' '.join(hosts),
                'acl ssl_ports port 443', 'acl connect method CONNECT',
                'http_access allow connect ssl_ports package_registry', 'http_access deny all',
                'cache deny all', 'access_log none', 'cache_log /dev/stderr',
                'pid_filename /tmp/squid.pid', 'shutdown_lifetime 1 seconds'])
            for bad in (raw.replace(b'dstdomain -n ', b'dstdomain '),
                        raw.replace(b'allow connect ssl_ports ', b'allow ')):
                source = {**SOURCE, 'deploy/config/squid.conf': bad}
                with self.assertRaises(ValueError):
                    P.files(saved, release, S, C, source, REALM)

    def test_dashboard_template_uses_only_verified_public_trust(self):
        source = 'deploy/config/grafana-datasources.yml'
        target = 'config/grafana-datasources.yml'
        saved, release = fixture('full')
        raw, uid, mode = P.files(saved, release, S, C, SOURCE, REALM)[target]
        self.assertEqual((uid, mode), (0, 0o644))
        quoted = b'|\n' + b'\n'.join(b'        ' + line for line in saved['tls']['tls/ca.crt'].encode().splitlines())
        self.assertEqual(raw.count(quoted), 2)
        self.assertEqual(raw.replace(quoted, b'${AUTOSOFT_CA_PEM}'), SOURCE[source])
        self.assertEqual(raw.count(b'tlsSkipVerify: false'), 2)
        self.assertNotIn(saved['tls']['tls/ca.key'].encode(), raw)
        missing = dict(SOURCE)
        del missing[source]
        for bad in (missing, {**SOURCE, source: SOURCE[source] + b'\n'}):
            with self.assertRaises(ValueError):
                P.files(saved, release, S, C, bad, REALM)
        saved['tls']['tls/ca.crt'] += 'additional: field\n'
        self.reject(saved, release)
        core, release = fixture()
        self.assertNotIn(target, P.files(core, release, S, C, missing, REALM))

    def test_caddy_protected_routes_portal_and_tls(self):
        for profile in ('core', 'full'):
            saved, release = fixture(profile)
            rows = P.files(saved, release, S, C, SOURCE, REALM)
            config = json.loads(rows['config/caddy.json'][0])
            self.assertEqual(config['admin'], dict(listen='unix//run/caddy/admin.sock'))
            self.assertEqual(config['apps']['tls'], dict(certificates=dict(load_files=[
                dict(certificate='/etc/autosoft/public-tls/server.crt', key='/etc/autosoft/public-tls/server.key')])))
            servers = config['apps']['http']['servers']
            self.assertEqual(list(servers), ['apps'])
            server = servers['apps']
            self.assertEqual(server['listen'], [':443'])
            self.assertEqual(server['automatic_https'], dict(disable=True))
            self.assertEqual(server['tls_connection_policies'], [{}])
            self.assertIs(server['strict_sni_host'], True)
            hosts = ['admin.fixture.internal', 'auth.apps.fixture.internal', 'apps.fixture.internal', '*.apps.fixture.internal']
            self.assertEqual(len(server['routes']), 4)
            sites = []
            for index, route in enumerate(server['routes']):
                self.assertEqual(route['@id'], f'autosoft-protected-{index}')
                self.assertEqual(route['match'], [dict(host=[hosts[index]])])
                self.assertTrue(route['terminal'])
                handler, = route['handle']
                self.assertEqual(handler['handler'], 'subroute')
                sites.append(handler['routes'])
            admin, auth, portal, wildcard = sites
            for site, protected, upstream in (
                    (admin, {'/metrics*', '/internal', '/internal/*'}, 'control:3000'),
                    (auth, {'/admin*', '/metrics*', '/health*', '/telemetry/grafana*'}, 'keycloak:8443')):
                deny, = [r for r in site if any('/metrics*' in m.get('path', []) for m in r.get('match', []))]
                self.assertEqual(set(deny['match'][0]['path']), protected)
                self.assertTrue(deny['terminal'])
                self.assertEqual(deny['handle'], [dict(handler='static_response', status_code=403)])
                self.assertEqual(site[-1]['handle'][0]['upstreams'], [dict(dial=upstream)])
                self.assertLess(site.index(deny), len(site)-1)
            self.assertIn('Strict-Transport-Security', admin[0]['handle'][0]['response']['set'])
            self.assertEqual(len(portal), 3)
            for rule, method, allowed in (
                    (portal[0], 'GET', ['/', '/invite', '/api/public/v1/apps', '/portal-assets/*']),
                    (portal[1], 'POST', ['/api/public/v1/invitations/inspect', '/api/public/v1/invitations/accept'])):
                self.assertEqual(rule['match'], [dict(method=[method], path=allowed)])
                self.assertTrue(rule['terminal'])
                proxy, = rule['handle']
                self.assertEqual(proxy['upstreams'], [dict(dial='control:3000')])
                self.assertEqual(proxy['headers']['request'], {'set': {'Host': ['{http.request.host}']},
                                                               'delete': ['Authorization', 'Cookie']})
            self.assertEqual(wildcard, [portal[-1]])
            self.assertEqual(wildcard[0]['handle'], [dict(handler='static_response', status_code=404,
                                                            body='Application is not published')])
            for site in sites:
                for rule in site:
                    for handler in rule['handle']:
                        if handler['handler'] != 'reverse_proxy':
                            continue
                        host = handler['upstreams'][0]['dial'].split(':')[0]
                        self.assertEqual(handler['transport'], dict(protocol='http', tls=dict(
                            server_name=host, ca=dict(provider='file', pem_files=['/etc/autosoft/ca.crt']))))

    def test_dashboard_requires_authenticated_subject_and_strips_caller_headers(self):
        for profile in ('core', 'full'):
            saved, release = fixture(profile)
            raw = P.files(saved, release, S, C, SOURCE, REALM)['config/caddy.json'][0]
            routes = json.loads(raw)['apps']['http']['servers']['apps']['routes']
            admin = routes[0]['handle'][0]['routes']
            rule = admin[-2]
            self.assertEqual(rule['match'], [dict(path=['/telemetry/grafana*'])])
            self.assertTrue(rule['terminal'])
            if profile == 'core':
                self.assertNotIn(b'grafana:3000', raw)
                self.assertNotIn(b'/api/auth/check', raw)
                self.assertEqual(rule['handle'], [dict(handler='static_response', status_code=403)])
                continue
            scrub, check, grafana = rule['handle']
            self.assertTrue({'X-Autosoft-Preview-Host', 'X-Auth-User', 'X-Auth-Role'} <= set(scrub['request']['delete']))
            self.assertEqual(check['rewrite'], dict(method='GET', uri='/api/auth/check'))
            self.assertEqual(check['upstreams'], [dict(dial='control:3000')])
            response, = check['handle_response']
            self.assertEqual(response['match'], dict(status_code=[2], headers={'X-Auth-User': ['*']}))
            self.assertEqual(response['routes'][0]['handle'][0]['request']['set'],
                             {'X-Auth-User': ['{http.reverse_proxy.header.X-Auth-User}']})
            self.assertEqual(grafana['upstreams'], [dict(dial='grafana:3000')])
            self.assertEqual(grafana['headers']['request']['delete'], ['Authorization', 'Cookie'])

    def test_registry_has_one_private_record_and_rejects_other_accounts(self):
        saved, release = fixture()
        name = 'secrets/registry/htpasswd'
        raw, uid, mode = P.files(saved, release, S, C, SOURCE, REALM)[name]
        self.assertEqual((uid, mode), (0, 0o600))
        self.assertTrue(raw == saved['registryVerifier'].encode('ascii'))
        self.assertNotIn(saved['serviceCredentials']['secrets/runtime/registry-password'].encode(), raw)
        for value in (None, '', raw, raw.decode()*2, raw.decode().replace('$12$', '$05$'),
                      raw.decode().replace('platform:', 'other:'), raw.decode() + '\\n'):
            self.reject({**saved, 'registryVerifier': value}, release)

    def test_installer_realm_import_uses_only_enrolled_secrets(self):
        for sso in ('none', 'google', 'microsoft', 'both'):
            saved, release = fixture(sso=sso)
            rows = P.files(saved, release, S, C, SOURCE, REALM)
            raw, uid, mode = rows['config/realm.json']
            self.assertEqual((uid, mode), (1000, 0o600))
            self.assertEqual(rows['config/keycloak-start.sh'], (SOURCE['scripts/keycloak-start.sh'], 0, 0o644))
            data = json.loads(raw)
            self.assertFalse(data['registrationAllowed'])
            user, = [u for u in data['users'] if u.get('username') == 'owner']
            self.assertEqual(user['id'], saved['ownerSubject'])
            self.assertIs(user['enabled'], True)
            self.assertFalse(user.get('federationLink') or user.get('federatedIdentities'))
            self.assertFalse(user.get('serviceAccountClientId') or user.get('clientRoles'))
            self.assertCountEqual(user['realmRoles'], ['platform-owner', 'platform-admin'])
            self.assertEqual(set(user['requiredActions']), {'UPDATE_PASSWORD','CONFIGURE_TOTP','CONFIGURE_RECOVERY_AUTHN_CODES'})
            cred, = user['credentials']
            self.assertTrue(cred['temporary'] and cred['value'] == saved['serviceCredentials']['secrets/owner-password'])
            clients = {c['clientId']: c for c in data['clients']}
            self.assertEqual(set(clients), {'autosoft-admin', 'platform-provisioner'})
            admin = clients['autosoft-admin']
            self.assertEqual(admin['redirectUris'], [saved['settings']['admin_origin'] + '/auth/callback'])
            self.assertEqual(admin['attributes']['pkce.code.challenge.method'], 'S256')
            self.assertTrue(admin['secret'] == saved['serviceCredentials']['secrets/platform/oidc-client'])
            self.assertIs(admin['standardFlowEnabled'], True)
            self.assertIs(admin['serviceAccountsEnabled'], False)
            for key in ('defaultClientScopes', 'optionalClientScopes'):
                self.assertNotIn('kc-admin-api', admin.get(key, []))
            for key in ('defaultDefaultClientScopes', 'defaultOptionalClientScopes'):
                self.assertNotIn('kc-admin-api', data.get(key, []))
            provisioner = clients['platform-provisioner']
            self.assertIs(provisioner['publicClient'], False)
            self.assertIs(provisioner['standardFlowEnabled'], False)
            self.assertIs(provisioner['directAccessGrantsEnabled'], False)
            self.assertIs(provisioner['serviceAccountsEnabled'], True)
            self.assertCountEqual(provisioner['defaultClientScopes'], ['basic', 'roles', 'kc-admin-api'])
            self.assertTrue(provisioner['secret'] == saved['serviceCredentials']['secrets/runtime/keycloak-platform-client'])
            account, = [u for u in data['users'] if u.get('serviceAccountClientId') == 'platform-provisioner']
            self.assertEqual(account['clientRoles'], {'realm-management': ['manage-clients']})
            self.assertFalse(account.get('realmRoles'))
            self.assertEqual({i['alias'] for i in data['identityProviders']},
                             {p for p in ('google','microsoft') if sso in (p, 'both')})
            for item in data['identityProviders']:
                self.assertTrue(item['config']['clientSecret'] == saved['secrets'][item['alias'] + '_client_secret'])
                unsafe = deepcopy(saved)
                unsafe['secrets'][item['alias'] + '_client_secret'] += '${EXAMPLE}'
                self.reject(unsafe, release)
        with self.assertRaises(ValueError):
            P.files(saved, release, S, C, {**SOURCE,'scripts/keycloak-start.sh':b'changed'}, REALM)

    def test_mysql_initialization_only_uses_sealed_sql_accounts(self):
        saved, release = fixture()
        rows = P.files(saved, release, S, C, SOURCE, REALM)
        self.assertEqual(json.loads(rows['config/mysqld.my'][0]), {'components': 'file://component_keyring_file'})
        self.assertEqual(json.loads(rows['config/component_keyring_file.cnf'][0]),
                         {'path': '/var/lib/mysql-keyring/keyring', 'read_only': False})
        sql = rows['config/mysql-init.sql'][0].decode('ascii')
        self.assertTrue(sql.startswith("ALTER TABLESPACE mysql ENCRYPTION='Y';\n"))
        self.assertEqual(sql.count('DEFAULT ENCRYPTION='), 2)
        self.assertEqual(sql.count('CREATE USER \''), 4)
        self.assertEqual(sql.count('REQUIRE SSL;'), 4)
        self.assertNotIn('DROP ', sql.upper())
        self.assertNotIn('IF NOT EXISTS', sql)
        self.assertEqual(sql.count('WITH GRANT OPTION'), 1)
        self.assertIn("ON `app\\_%`.* TO 'provisioner'@'%' WITH GRANT OPTION;", sql)
        self.assertIn("GRANT CREATE USER ON *.* TO 'provisioner'@'%';", sql)
        self.assertIn("GRANT RELOAD, REPLICATION CLIENT ON *.* TO 'backup'@'%';", sql)
        expected = {'secrets/' + path for path in ('platform/mysql-platform', 'runtime/mysql-provisioner',
                                                   'mysql/mysql-backup', 'keycloak/mysql-password')}
        for path, text in saved['serviceCredentials'].items():
            self.assertTrue((text in sql) == (path in expected))
        primary = dict(saved['serviceCredentials'])
        primary['secrets/mysql/mysql-backup'] = "'" + 'x'*42
        with self.assertRaises(ValueError):
            P._mysql_init(primary)

    def test_redis_acl_limits_progress_and_provisioning_independently(self):
        saved, release = fixture()
        rows = P.files(saved, release, S, C, SOURCE, REALM)
        acl = rows['config/redis/users.acl'][0].decode('ascii')
        default, platform, provisioner = acl.splitlines()
        self.assertEqual(default, 'user default reset off')
        for line, name, key in ((platform, 'platform', 'platform/redis-password'),
                                (provisioner, 'provisioner', 'runtime/redis-admin')):
            value = saved['serviceCredentials']['secrets/' + key]
            self.assertTrue(value not in acl)
            self.assertTrue(line.split()[:5] == ['user', name, 'reset', 'on',
                                                '#' + hashlib.sha256(value.encode()).hexdigest()])
        self.assertEqual(set(platform.split()[5:]), {
            '~platform:*', 'resetchannels', '&platform:events', '+ping', '+hello', '+quit', '+info',
            '+client|setinfo', '+client|setname', '+get', '+set', '+del', '+publish', '+subscribe', '+unsubscribe'})
        self.assertEqual(set(provisioner.split()[5:]), {'+ping', '+acl|setuser', '+acl|save'})
        self.assertIn(b'aclfile /data/users.acl\n', rows['config/redis/redis.conf'][0])

    def test_dns_roundtrip_with_acme_reader_and_no_unissued_certificates(self):
        for mode in ('route53', 'cpanel', 'gcloud'):
            saved, release = fixture(mode=mode)
            rows = P.files(saved, release, S, C, SOURCE, REALM)
            self.assertFalse(any(path.startswith('public-tls/') for path in rows))
            env = ACME.credentials(mode, rows['secrets/dns.env'][0])
            if mode == 'gcloud':
                account = saved['secrets']['gcloud_service_account']
                self.assertTrue(json.loads(rows['secrets/dns/gcloud.json'][0]) == account)
                self.assertEqual(rows['secrets/dns/gcloud.json'][1:], (0, 0o600))
                self.assertEqual(env, dict(GCE_PROJECT=account['project_id'],
                                           GCE_SERVICE_ACCOUNT_FILE='/run/secrets/gcloud.json'))
            else:
                self.assertNotIn('secrets/dns/gcloud.json', rows)
                if mode == 'cpanel':
                    self.assertEqual(env.pop('CPANEL_MODE'), 'whm')
                self.assertTrue(all(saved['secrets'][key.lower()] == value for key, value in env.items()))

    def test_sso_smtp_and_empty_relay_password(self):
        for sso, smtp in (('both', 'reports'), ('google', ''), ('microsoft', None)):
            saved, release = fixture(sso=sso, smtp=smtp)
            rows = P.files(saved, release, S, C, SOURCE, REALM)
            cfg = json.loads(rows['config/installation.json'][0])
            self.assertNotIn(Q.KEY, json.dumps(cfg))
            self.assertEqual(cfg.get('smtp_username'), smtp)
            for provider in ('google', 'microsoft'):
                path = 'secrets/keycloak/' + provider + '-client-secret'
                self.assertEqual(path in rows, sso in (provider, 'both'))
                if path in rows:
                    self.assertEqual(rows[path][1:], (1000, 0o600))
                    self.assertTrue(rows[path][0] == saved['secrets'][provider + '_client_secret'].encode())
            password = 'secrets/notifications/smtp-password'
            self.assertEqual(password in rows, smtp is not None)
            if smtp is not None:
                self.assertEqual(rows[password][1:], (0, 0o600))
                self.assertTrue(rows[password][0] == saved['secrets']['smtp_password'].encode())

    def test_unexpected_and_missing_inputs_refused(self):
        saved, release = fixture()
        for key, extra in (('tls', '../' + Q.KEY), ('tls', 'tls/mysql/ca.crt'), ('tls', 'tls/grafana/grafana.key'),
                           ('serviceCredentials', 'secrets/packager/broker-token'), ('secrets', 'smtp_username')):
            self.reject({**saved, key: {**saved[key], extra: Q.KEY}}, release)
            partial = deepcopy(saved)
            partial[key].pop(next(iter(partial[key])))
            self.reject(partial, release)
        self.reject(saved, fixture('full')[1])
        self.reject(fixture('full')[0], release)
        for profile in ('unknown', None, True):
            with self.assertRaises(ValueError):
                P.directories(profile)
        for name in ('images.lock.json', 'approved-mirrors.json', 'runtime-manifest.json'):
            self.reject(saved, {k: v for k, v in release.items() if k != name})

    def test_quiet_repeatable_mapping_and_dns_injection_rejection(self):
        saved, release = fixture(mode='cpanel')
        initial = deepcopy(saved)
        for target in ('builtins.open', 'os.open', 'subprocess.Popen'):
            self.enterContext(patch(target, side_effect=AssertionError('unexpected side effect')))
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertTrue(P.files(saved, release, S, C, SOURCE, REALM) == P.files(saved, release, S, C, SOURCE, REALM))
            self.assertTrue(saved == initial)
            for suffix in ("'", '"', '$', '`', '\\', '\nLEGO_CA=bad', '\x00', 'é'):
                saved['secrets']['cpanel_token'] = Q.KEY + suffix
                self.reject(saved, release)
        self.assertFalse(out.getvalue() or err.getvalue())


if __name__ == '__main__':
    unittest.main()
