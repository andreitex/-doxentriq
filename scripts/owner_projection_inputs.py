"""Map a verified owner record to service inputs, entirely in memory.

The caller authenticates the binding and release, validates the questionnaire
and verifies the certificate pairs before calling. The returned bytes contain
credentials. Never put them in diagnostics, reports or approval prompts.
"""
import base64
from datetime import datetime
import hashlib
import json
import math
import re


_TLS = dict(mysql=999, redis=999, rabbitmq=999, keycloak=1000, registry=0, control=10001,
            broker=10001, packager=10001, prometheus=65534, loki=10001, otel=10001)
_SECRETS = dict(platform=10001, control=10001, runtime=10001, packager=10001, mysql=999,
                keycloak=1000, metrics=65534, registry=0, dns=0, notifications=0)
_RELEASE = {'images.lock.json': 0o644, 'runtime-manifest.json': 0o644, 'approved-mirrors.json': 0o600}
_DNS = {'selfsigned': (), 'route53': ('aws_access_key_id', 'aws_secret_access_key', 'aws_region',
                                     'aws_hosted_zone_id'),
        'gcloud': ('gcloud_service_account',), 'cpanel': ('cpanel_base_url', 'cpanel_username', 'cpanel_token')}


def catalog_status(raw, supplied, now):
    """Validate a separately authenticated public price file without contacting a provider."""
    _require(type(raw) is bytes and 0 < len(raw) <= 65536)
    def unique(pairs):
        result = dict(pairs)
        _require(len(result) == len(pairs))
        return result
    data = json.loads(raw.decode('ascii'), object_pairs_hook=unique)
    _require(type(data) is dict and data.keys() == {'schemaVersion','pricesVerifiedAt','sources','models'}
             and type(data['schemaVersion']) is int and data['schemaVersion'] == 1
             and type(data['sources']) is list and 1 <= len(data['sources']) <= 64
             and all(type(url) is str and re.fullmatch(
                 r'https://(?:developers\.openai\.com|platform\.claude\.com)/[a-zA-Z0-9._/-]+', url)
                 for url in data['sources']))
    stamp = data['pricesVerifiedAt']
    _require(type(stamp) is str and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z', stamp))
    age = now - datetime.strptime(stamp, '%Y-%m-%dT%H:%M:%S%z').timestamp()
    _require(type(data['models']) is list and 1 <= len(data['models']) <= 64)
    seen, strong = set(), False
    rates = {'inputUsdPerMillion','outputUsdPerMillion','cacheWriteUsdPerMillion','cachedInputUsdPerMillion'}
    for row in data['models']:
        _require(type(row) is dict and row.keys() == rates | {'id','provider','qualified','effort','tier',
                                                             'maxInputTokens','maxOutputTokens'})
        provider, model = row['provider'], row['id']
        _require(provider in ('openai','anthropic') and type(model) is str
                 and re.fullmatch(r'[a-z0-9.-]{1,100}', model) and model not in seen
                 and type(row['qualified']) is bool and row['tier'] in ('economy','balanced','strong')
                 and row['effort'] in ('low','medium','high')
                 and type(row['maxInputTokens']) is int and 0 < row['maxInputTokens'] <= 90000
                 and type(row['maxOutputTokens']) is int and 0 < row['maxOutputTokens'] <= 32768)
        seen.add(model)
        for field in rates:
            rate = row[field]
            _require(type(rate) in (float, int) and math.isfinite(rate)
                     and (rate >= 0 if field == 'cachedInputUsdPerMillion' else rate > 0))
        if row['qualified'] and row['tier'] == 'strong' and supplied.get(provider + '_key'):
            strong = True
    return dict(pricesVerifiedAt=stamp, current=-60 <= age <= 31*86400, strongProviderConfigured=strong)


def directories(profile):
    """Relative paths to final UID and GID. All directories must be mode 0700."""
    if type(profile) is not str or profile not in ('core', 'full'):
        raise ValueError('Unknown monitoring profile.')
    result = {'config': 0, 'config/redis': 999, 'secrets': 0, 'tls': 0, 'public-tls': 10001}
    result.update({'secrets/' + name: uid for name, uid in _SECRETS.items()})
    result.update({'tls/' + name: uid for name, uid in _TLS.items()})
    if profile == 'full':
        result['tls/grafana'] = result['secrets/grafana'] = 472
    return result


def _require(ok):
    if not ok:
        raise ValueError


def _json(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('ascii')


def _provider_files(config, secrets, add):
    mode, sso = config['certificate_mode'], config['sso']
    _require(sso in ('none', 'google', 'microsoft', 'both'))
    providers = [provider for provider in ('google', 'microsoft') if sso in (provider, 'both')]
    required = {'openai_key', 'anthropic_key', *_DNS[mode]}
    required.update(provider + '_client_secret' for provider in providers)
    if config['notification_email']:
        required.update(('smtp_username', 'smtp_password'))
    _require(type(secrets) is dict and secrets.keys() == required)
    for model in ('openai', 'anthropic'):
        add('secrets/platform/' + model + '-key', secrets[model + '_key'].encode('ascii'))
    for provider in providers:
        add('secrets/keycloak/' + provider + '-client-secret', secrets[provider + '_client_secret'].encode('ascii'))
    if config['notification_email']:
        config['smtp_username'] = secrets['smtp_username']
        add('secrets/notifications/smtp-password', secrets['smtp_password'].encode('ascii'))

    if mode == 'gcloud':
        account = secrets['gcloud_service_account']
        env = dict(GCE_PROJECT=account['project_id'], GCE_SERVICE_ACCOUNT_FILE='/run/secrets/gcloud.json')
        add('secrets/dns/gcloud.json', _json(account))
    else:
        env = {'CPANEL_MODE': 'whm'} if mode == 'cpanel' else {}
        env.update({key.upper(): secrets[key] for key in _DNS[mode]})
    # Match the ACME reader's literal dotenv syntax. Do not escape or expand
    # values, introduce hooks, or interpret alternate credential file paths.
    for value in env.values():
        _require(type(value) is str and value and value.isascii() and value.isprintable()
                 and not any(c in value for c in ("'", '"', '$', '`', '\\')))
    add('secrets/dns.env', ('\n'.join(f"{key}='{value}'" for key, value in env.items()) + '\n').encode('ascii'))


def _clients(primary, copies, add):
    # All values below have already been validated as independent 32-byte
    # credentials. Third-party passwords must never be embedded in these formats.
    for target, source in copies.items():
        add(target, primary[source].encode('ascii'))
    redis = primary['secrets/platform/redis-password']
    amqp = primary['secrets/platform/rabbitmq-password']
    add('secrets/platform/redis-url', f'rediss://platform:{redis}@redis:6379'.encode('ascii'))
    add('secrets/platform/rabbitmq-url', f'amqps://platform:{amqp}@rabbitmq:5671/platform'.encode('ascii'))

    root = primary['secrets/mysql/mysql-root']
    backup = primary['secrets/mysql/mysql-backup']
    # Root uses only the local socket. The backup connection must verify the server.
    add('secrets/mysql/client.cnf', (
        f'[client]\nuser=root\npassword={root}\nprotocol=socket\nssl-mode=DISABLED\n').encode('ascii'))
    add('secrets/mysql/backup.cnf', (
        f'[client]\nuser=backup\npassword={backup}\nhost=mysql\nprotocol=TCP\n'
        'ssl-mode=VERIFY_IDENTITY\nssl-ca=/etc/autosoft/tls/ca.crt\n').encode('ascii'))

    password = primary['secrets/runtime/registry-password']
    login = _json(dict(username='platform', password=password))
    add('secrets/runtime/registry.json', login)
    add('secrets/packager/registry.json', login)
    auth = base64.b64encode(('platform:' + password).encode('ascii')).decode('ascii')
    add('secrets/runtime/config.json', _json({'auths': {'registry:5000': {'auth': auth}}}))


def _queue(primary, nonce):
    # Use disjoint four-byte salts from the original random installation nonce.
    # A retry checks the identical hashes, without inventing new credentials.
    _require(type(nonce) is str and re.fullmatch('[a-f0-9]{64}', nonce))
    salts = bytes.fromhex(nonce)
    users, permissions = [], []
    for name, key, tag, salt in (
            ('platform', 'platform/rabbitmq-password', '', salts[:4]),
            ('provisioner', 'runtime/rabbitmq-admin', 'administrator', salts[4:8])):
        salted = salt + primary['secrets/' + key].encode('ascii')
        encoded = base64.b64encode(salt + hashlib.sha256(salted).digest()).decode('ascii')
        users.append(dict(name=name, password_hash=encoded,
                          hashing_algorithm='rabbit_password_hashing_sha256', tags=tag))
        permissions.append(dict(user=name, vhost='platform', configure='.*', write='.*', read='.*'))
    return _json(dict(users=users, permissions=permissions, vhosts=[dict(name='platform')]))


def _mysql_init(primary):
    # For the MySQL image's empty-datadir hook only. A partial database
    # requires recovery. Never replay these statements as a repair step.
    lines = ["ALTER TABLESPACE mysql ENCRYPTION='Y';",
             "CREATE DATABASE platform DEFAULT ENCRYPTION='Y';",
             "CREATE DATABASE keycloak DEFAULT ENCRYPTION='Y';"]
    for user, source in (
            ('platform', 'platform/mysql-platform'), ('keycloak', 'keycloak/mysql-password'),
            ('provisioner', 'runtime/mysql-provisioner'), ('backup', 'mysql/mysql-backup')):
        password = primary['secrets/' + source]
        _require(re.fullmatch('[A-Za-z0-9_-]{43}', password))
        lines.append(f"CREATE USER '{user}'@'%' IDENTIFIED BY '{password}' REQUIRE SSL;")
    lines.extend(["GRANT ALL ON platform.* TO 'platform'@'%';",
                  "GRANT ALL ON keycloak.* TO 'keycloak'@'%';",
                  "GRANT CREATE USER ON *.* TO 'provisioner'@'%';",
                  "GRANT CREATE, ALTER, INDEX, SELECT, INSERT, UPDATE, DELETE, REFERENCES "
                  "ON `app\\_%`.* TO 'provisioner'@'%' WITH GRANT OPTION;",
                  "GRANT RELOAD, REPLICATION CLIENT ON *.* TO 'backup'@'%';"])
    return ('\n'.join(lines) + '\n').encode('ascii')


def _redis_acl(primary):
    def password(key):
        return '#' + hashlib.sha256(primary['secrets/' + key].encode('ascii')).hexdigest()
    # The control plane only needs its cache and progress notifications.
    # This is the initial ACL, never an update to a live /data/users.acl.
    rows = ['user default reset off',
            'user platform reset on ' + password('platform/redis-password') +
            ' ~platform:* resetchannels &platform:events +ping +hello +quit +info +client|setinfo +client|setname'
            ' +get +set +del +publish +subscribe +unsubscribe',
            'user provisioner reset on ' + password('runtime/redis-admin') + ' +ping +acl|setuser +acl|save']
    return ('\n'.join(rows) + '\n').encode('ascii')


# Installer-owned allowlist for server configuration. Input bytes must come
# from the approved release and match this installer's exact reviewed files.
_SERVER_FILES = {
    'mysql.cnf': ('mysql.cnf', 'e5fe1428dd5a6a7e7589c25e216bb03cb781df12532334cd454d3739447d1368'),
    'redis.conf': ('redis/redis.conf', '3eb392eeac03602a83143626f4f897933e88256dc40b7debc17f9584f2b85665'),
    'rabbitmq.conf': ('rabbitmq.conf', '9d602dbabf4a610a8e65316261aff92527584a34e2a53105cb718c8385c2bad4'),
    'squid.conf': ('squid.conf', '6bf78aa12f4191fd0a127ffc72540b23c5875a0025b38043477312081bbc233b'),
    'prometheus.yml': ('prometheus.yml', 'f1df25e544a1936ac22c75bcf317b49e2b4ec01fdbb29215e0d53184dd957a33'),
    'prometheus-web.yml': ('prometheus-web.yml', '8376f414a3ef0f6bf2975d319774e2f192cbcb4ed4030a08d578b530332fd382'),
    'loki.yml': ('loki.yml', '715172124c3f195252ebfa568b330ee5289b421909f37e626aea646ccdfd2131'),
    'otel.yml': ('otel.yml', 'c67aa46e5d78c12b711949c48dbe70c06a0c01b4f9cc84cdc273bfba5797f6c3'),
}


def _servers(primary, source, nonce, add):
    for name, (destination, pin) in _SERVER_FILES.items():
        raw = source['deploy/config/' + name]
        _require(type(raw) is bytes and hashlib.sha256(raw).hexdigest() == pin)
        add('config/' + destination, raw, 0o644)
    add('config/mysqld.my', _json({'components': 'file://component_keyring_file'}), 0o644)
    add('config/component_keyring_file.cnf', _json(
        {'path': '/var/lib/mysql-keyring/keyring', 'read_only': False}), 0o644)
    add('config/mysql-init.sql', _mysql_init(primary))
    add('config/redis/users.acl', _redis_acl(primary))
    add('config/rabbitmq-definitions.json', _queue(primary, nonce))
    add('config/filesystem-sources.json', _json(dict(schemaVersion=1, sources=[])), 0o640)


def _dashboard(source, ca, add):
    template = source['deploy/config/grafana-datasources.yml']
    _require(type(template) is bytes and hashlib.sha256(template).hexdigest() ==
             '61ae0decbbe03acb21e779106e207bb4e1d128d2db54bb10d81231e6c88e0b8f')
    # Only the verified public installation CA belongs in the two YAML literals.
    marker = b'${AUTOSOFT_CA_PEM}'
    _require(template.count(marker) == 2)
    literal = b'|\n' + b'\n'.join(b'        ' + line for line in ca.splitlines())
    add('config/grafana-datasources.yml', template.replace(marker, literal), 0o644)


def _proxy(service, port, *, anonymous=False):
    headers = {'set': {'Host': ['{http.request.host}']}}
    if anonymous:
        headers['delete'] = ['Authorization', 'Cookie']
    return dict(handler='reverse_proxy', upstreams=[dict(dial=f'{service}:{port}')],
                headers=dict(request=headers), transport=dict(protocol='http', tls=dict(
                    server_name=service, ca=dict(provider='file', pem_files=['/etc/autosoft/ca.crt']))))


def _dashboard_handlers():
    # Do not let a client assert its own identity, use a preview session to
    # authenticate, or pass platform cookies on to Grafana. Only a successful
    # check with an authenticated subject can continue to the second upstream.
    scrub = dict(handler='headers', request=dict(delete=[
        'X-Auth-User', 'X-Auth-Email', 'X-Auth-Role', 'X-Auth-Roles', 'X-Platform-Owner', 'X-Autosoft-Preview-Host']))
    subject = dict(handler='headers', request={'set': {'X-Auth-User': ['{http.reverse_proxy.header.X-Auth-User}']}})
    check = _proxy('control', 3000)
    check['rewrite'] = dict(method='GET', uri='/api/auth/check')
    check['handle_response'] = [dict(match=dict(status_code=[2], headers={'X-Auth-User': ['*']}),
                                     routes=[dict(handle=[subject])])]
    return [scrub, check, _proxy('grafana', 3000, anonymous=True)]


def _caddy(config, profile):
    """Initial native Caddy configuration. No adaptation process or untrusted directives."""
    def hostname(field):
        origin = config[field]
        _require(type(origin) is str and re.fullmatch(r'https://[a-z0-9.-]{1,253}', origin))
        return origin[8:]

    admin, apps, auth = (hostname(field) for field in ('admin_origin', 'apps_base_url', 'auth_origin'))
    _require(auth == 'auth.' + apps and admin != apps and not admin.endswith('.' + apps))
    forbidden = dict(handler='static_response', status_code=403)
    unpublished = dict(handler='static_response', status_code=404, body='Application is not published')

    def paths(names, handlers, method=None):
        match = dict(path=names)
        if method:
            match['method'] = [method]
        return dict(match=[match], handle=handlers, terminal=True)

    routes = []

    def site(host, rules):
        # The broker prepends published app routes by ID to this exact server.
        routes.append({'@id': 'autosoft-protected-' + str(len(routes)), 'match': [dict(host=[host])],
                       'handle': [dict(handler='subroute', routes=rules)], 'terminal': True})

    security = dict(handler='headers', response={'set': {'Strict-Transport-Security': ['max-age=31536000'],
                   'X-Content-Type-Options': ['nosniff'], 'Referrer-Policy': ['same-origin']}})
    site(admin, [
        dict(handle=[security]),
        paths(['/metrics*', '/internal', '/internal/*'], [forbidden]),
        paths(['/telemetry/grafana*'], _dashboard_handlers() if profile == 'full' else [forbidden]),
        dict(handle=[_proxy('control', 3000)])])
    site(auth, [
        paths(['/admin*', '/metrics*', '/health*', '/telemetry/grafana*'], [forbidden]),
        dict(handle=[_proxy('keycloak', 8443)])])
    site(apps, [
        paths(['/', '/invite', '/api/public/v1/apps', '/portal-assets/*'],
              [_proxy('control', 3000, anonymous=True)], 'GET'),
        paths(['/api/public/v1/invitations/inspect', '/api/public/v1/invitations/accept'],
              [_proxy('control', 3000, anonymous=True)], 'POST'),
        dict(handle=[unpublished])])
    site('*.' + apps, [dict(handle=[unpublished])])
    server = dict(listen=[':443'], automatic_https=dict(disable=True), tls_connection_policies=[{}],
                  strict_sni_host=True, routes=routes)
    pair = dict(certificate='/etc/autosoft/public-tls/server.crt', key='/etc/autosoft/public-tls/server.key')
    return _json(dict(admin=dict(listen='unix//run/caddy/admin.sock'), apps=dict(
        http=dict(servers=dict(apps=server)), tls=dict(certificates=dict(load_files=[pair])))))


def _realm(config, primary, source, result, add, realm):
    # The realm renderer is the installer's captured helper, never bundle code.
    # Provide only its exact in-memory input paths. No ambient filesystem reads.
    class Provider:
        def __init__(self, path):
            self.path = path

        def read_text(self):
            return result[self.path][0].decode('ascii')

    class Inputs:
        def __truediv__(self, path):
            if path == 'config/realm.json':
                return path
            _require(path in ('secrets/keycloak/google-client-secret',
                              'secrets/keycloak/microsoft-client-secret'))
            return Provider(path)

    def store(path, value, uid):
        _require(path == 'config/realm.json' and uid == 1000 and value['realm'] == 'platform')
        raw = _json(value)
        _require(b'${' not in raw)
        add(path, raw)

    realm(Inputs(), config, primary['secrets/platform/oidc-client'],
          primary['secrets/owner-password'], primary['secrets/runtime/keycloak-platform-client'], writer=store)
    _require('config/realm.json' in result)
    startup = source['scripts/keycloak-start.sh']
    _require(type(startup) is bytes and hashlib.sha256(startup).hexdigest() ==
             'c72f16462895741ac72a0c294d23b3186b077ec9b580ec04fa2866c18e3ed417')
    add('config/keycloak-start.sh', startup, 0o644)


def _files(saved, release, credentials, certificates, source, realm):
    profile = saved['binding']['monitoringProfile']
    owners = directories(profile)
    primary = saved['serviceCredentials']
    credentials.validate(primary, profile)
    settings, tls = saved['settings'], saved['tls']
    policy = certificates.policy(settings, profile)
    pairs = certificates.paths(policy)
    expected = {base + suffix for base in pairs for suffix in ('.crt', '.key')}
    _require(type(tls) is dict and tls.keys() == expected)
    result = {}

    def add(path, raw, mode=0o600):
        parent, name = path.rsplit('/', 1)
        _require(parent in owners and name not in ('', '.', '..') and '\\' not in name
                 and path not in result and type(raw) is bytes)
        # These individual bind mounts contain secrets or password hashes.
        uid = 999 if path in ('config/mysql-init.sql', 'config/rabbitmq-definitions.json') else owners[parent]
        if path == 'config/realm.json':
            uid = 1000
        result[path] = raw, uid, mode

    # Preserve the reviewed bytes, including whitespace. Never stage a file
    # whose destination is chosen by the release.
    for name, mode in _RELEASE.items():
        _require(release[name])
        add('config/' + name, release[name], mode)
    runtime = json.loads(release['runtime-manifest.json'])
    _require(type(runtime) is dict and (runtime.get('monitoringProfile') == 'core' if profile == 'core'
                                       else 'monitoringProfile' not in runtime))
    config = dict(settings, installation_id=saved['binding']['installationId'],
                  owner_subject=saved['ownerSubject'], company_registry='')
    _provider_files(config, saved['secrets'], add)
    add('config/installation.json', _json(config))
    for path in sorted(primary):
        add(path, primary[path].encode('ascii'))
    _clients(primary, credentials.COPIES, add)
    _servers(primary, source, saved['nonce'], add)
    if profile == 'full':
        _dashboard(source, certificates.pem(tls['tls/ca.crt'], 'CERTIFICATE'), add)
    add('config/caddy.json', _caddy(config, profile), 0o644)
    add('secrets/registry/htpasswd', credentials.registry_line(saved['registryVerifier']))
    _realm(config, primary, source, result, add, realm)
    for path in sorted(expected):
        _require(type(tls[path]) is str and 0 < len(tls[path]) <= 16384)
        public = path.startswith('tls/') and path.endswith('.crt')
        add(path, tls[path].encode('ascii'), 0o644 if public else 0o600)
    # Each internal service sees only its own TLS directory. Copy public
    # trust into that bind mount, never the CA signing key or issuer key.
    for service in policy['internalServices']:
        add('tls/' + service + '/ca.crt', result['tls/ca.crt'][0], 0o644)
    return result


def files(saved, release, credentials, certificates, source, realm):
    """Map relative paths to (bytes, UID, mode). The broker catalog has a dedicated read group."""
    try:
        return _files(saved, release, credentials, certificates, source, realm)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        pass
    raise ValueError('Service inputs do not match the reviewed installation.')
