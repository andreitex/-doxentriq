"""Resolve the reviewed community service graph without running or creating containers."""
import hashlib
import io
import ipaddress
from pathlib import Path
import posixpath
import re
import stat
import subprocess
import sys
import uuid

# Deliberately pin the entire template. A changed indentation or sibling service
# is a new template review, never a request to drop an arbitrary YAML block.
TEMPLATE = '423727467a187dfc7f5e882862e8d58d7bf05705834cfb4c193bd5385b38645e'
# Match the owners of the private service directories and projected keys.
OWNER_USERS = {'prometheus': '65534:65534', 'loki': '10001:10001'}
EXPECTED_USERS = {
    'mysql': '999:999', 'redis': '999:999', 'rabbitmq': '999:999', 'broker': '10001:10001',
    'packager': '10001:10001', 'caddy': '10001:10001', 'otel': '10001:10001',
    **OWNER_USERS,
}
# Independent review of the active service graph. Maintenance profiles have
# their own entry points and must never appear in this deployment.
SERVICE_NETWORKS = {
    'mysql': {'database'},
    'redis': {'cache'},
    'rabbitmq': {'queue', 'observability'},
    'keycloak': {'database', 'identity', 'outbound'},
    'registry': {'artifact', 'ingress'},
    'control': {'edge', 'database', 'cache', 'queue', 'identity', 'runtime', 'observability', 'outbound'},
    'worker': {'database', 'cache', 'queue', 'identity', 'runtime', 'observability', 'outbound'},
    'broker': {'runtime', 'artifact', 'edge', 'database', 'cache', 'queue', 'dependency'},
    'packager': {'runtime', 'artifact'},
    'dependency-proxy': {'dependency', 'outbound'},
    'caddy': {'edge', 'identity', 'runtime', 'observability', 'ingress'},
    'prometheus': {'observability'},
    'loki': {'observability'},
    'grafana': {'observability'},
    'otel': {'observability'},
}
NETWORK_OVERRIDES = {
    'network_mode', 'container_name', 'domainname', 'extra_hosts', 'dns', 'dns_search', 'dns_opt',
    'links', 'external_links', 'mac_address', 'sysctls', 'privileged', 'devices', 'pid', 'ipc',
    'uts', 'userns_mode', 'volumes_from', 'configs', 'secrets',
}
RESOLVER_PATHS = {'/', '/etc', '/etc/hosts', '/etc/hostname', '/etc/resolv.conf', '/etc/nsswitch.conf',
                  '/etc/host.conf', '/etc/gai.conf'}
RESOLVER_ENV = {'RES_OPTIONS', 'LOCALDOMAIN', 'HOSTALIASES', 'ALL_PROXY', 'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY'}
CLI = ('/usr/bin/docker', '--host=unix:///run/docker.sock', '--config=/etc/autosoft/engine/client',
       'compose', '--project-name', 'autosoft', '--project-directory', '/', '--env-file', '/dev/null',
       '--file', '-')
PUBLIC_PORTS = (80, 443)
REGISTRY_PORT = 5000
REGISTRY_ADDRESS = '127.0.0.1'
TCP_TABLE_LIMIT = 8 * 1024**2


class ListenerError(ValueError):
    """Public IT guidance. Never include a raw socket record or process details."""


def _listener_conflicts(raw, ipv6):
    """Parse Linux procfs TCP rows. Addresses are native-endian 32-bit words."""
    if type(raw) is not bytes or not 0 < len(raw) <= TCP_TABLE_LIMIT or not raw.endswith(b'\n'):
        raise ValueError
    table = io.BytesIO(raw)
    first = table.readline(1024)
    if not first.endswith(b'\n'):
        raise ValueError
    header = first.split()
    remote = b'remote_address' if ipv6 else b'rem_address'
    if header != [b'sl', b'local_address', remote, b'st', b'tx_queue', b'rx_queue', b'tr',
                  b'tm->when', b'retrnsmt', b'uid', b'timeout', b'inode']:
        raise ValueError
    endpoint = re.compile(rb'([0-9a-fA-F]{32}):([0-9a-fA-F]{4})' if ipv6 else
                          rb'([0-9a-fA-F]{8}):([0-9a-fA-F]{4})')
    conflicts = set()
    for line in table:
        if len(line) > 1024:
            raise ValueError
        fields = line.split()
        if (len(fields) < 10 or not re.fullmatch(rb'[0-9]+:', fields[0])
                or not re.fullmatch(rb'0[1-9a-dA-D]', fields[3])
                or not re.fullmatch(rb'[a-fA-F0-9]{8}:[a-fA-F0-9]{8}', fields[4])
                or not re.fullmatch(rb'[a-fA-F0-9]{2}:[a-fA-F0-9]{8,16}', fields[5])
                or not re.fullmatch(rb'[a-fA-F0-9]{8}', fields[6])
                or not all(v.isdigit() for v in fields[7:10])):
            raise ValueError
        local, peer = endpoint.fullmatch(fields[1]), endpoint.fullmatch(fields[2])
        if not local or not peer:
            raise ValueError
        if fields[3].upper() != b'0A':  # TCP_LISTEN only. An outbound connection is not a listener.
            continue
        port = int(local[2], 16)
        if not port or int(peer[1], 16) or int(peer[2], 16):
            raise ValueError
        if port in PUBLIC_PORTS:
            conflicts.add(port)
        elif port == REGISTRY_PORT:
            words = local[1]
            address = ipaddress.ip_address(b''.join(int(words[i:i+8], 16).to_bytes(4, sys.byteorder)
                                                    for i in range(0, len(words), 8)))
            if ipv6 and address.ipv4_mapped is not None:
                address = address.ipv4_mapped
            # procfs cannot distinguish an IPv6-only wildcard from a dual-stack
            # listener. Require IT review instead of assuming IPv4 is available.
            if address.is_unspecified or str(address) == REGISTRY_ADDRESS:
                conflicts.add(port)
    return conflicts


def check_listeners():
    """Check the current host namespace, without binding ports or contacting services.

    Both profiles publish the same endpoints. This is a point-in-time conflict
    check, not a reservation. Recheck immediately before a future activation.
    """
    conflicts = set()
    try:
        if sys.platform != 'linux' or not Path('/proc/self/ns/net').samefile('/proc/1/ns/net'):
            raise ValueError
        for ipv6, path in ((False, '/proc/self/net/tcp'), (True, '/proc/self/net/tcp6')):
            with Path(path).open('rb') as table:
                conflicts.update(_listener_conflicts(table.read(TCP_TABLE_LIMIT + 1), ipv6))
    except (OSError, ValueError):
        raise ListenerError('Cannot verify TCP listeners. Ask IT to check the host network namespace '
                            'and both IPv4 and IPv6 socket tables before continuing.') from None
    if conflicts:
        labels = [str(port) if port in PUBLIC_PORTS else f'{REGISTRY_ADDRESS}:{port}'
                  for port in sorted(conflicts)]
        raise ListenerError('Existing TCP listeners may conflict with ' + ', '.join(labels) +
                            '. Ask IT to resolve the conflict and retry. No services were stopped.')


def require(value):
    if not value:
        raise ValueError('The selected installation profile or service graph failed verification.')


def compose(raw, profile):
    require(type(raw) is bytes and hashlib.sha256(raw).hexdigest() == TEMPLATE)
    require(profile in ('core', 'full'))
    if profile == 'full':
        return raw
    first = raw.index(b'\n  grafana:\n')
    end = raw.index(b'\n  otel:\n', first)
    selected = raw[:first] + raw[end:]
    require(b'grafana' not in selected.lower())
    return selected


def identity_host(settings):
    """Keep the browser issuer unchanged inside control and worker."""
    host = settings['auth_origin'].removeprefix('https://')
    label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
    require(len(host) <= 253 and settings['auth_origin'] == 'https://' + host
            and re.fullmatch(r'auth\.' + label + r'(?:\.' + label + ')+', host)
            and settings['apps_base_url'] == 'https://' + host[5:])
    return host


def deployment_document(raw, profile):
    """Pin storage owners, registry shutdown behavior and the private issuer.

    The proxy terminates browser TLS on 443. Directing issuer requests at
    Keycloak's internal 8443 listener would break hostname and port checks.
    No host DNS changes or installation-specific IP addresses are needed.
    """
    selected = compose(raw, profile)
    # Give the registry time to finish in-flight requests on SIGTERM.
    # Leave room for shutdown within the engine's default stop timeout.
    registry = b'      REGISTRY_STORAGE_DELETE_ENABLED: "false"\n'
    require(selected.count(registry) == 1 and b'REGISTRY_HTTP_DRAINTIMEOUT' not in selected)
    selected = selected.replace(registry, registry + b'      REGISTRY_HTTP_DRAINTIMEOUT: "5s"\n')
    for service, user in OWNER_USERS.items():
        anchor = (f'\n  {service}:\n    <<: *service\n    image: ${{{service.upper()}_IMAGE:?}}\n').encode()
        require(selected.count(anchor) == 1)
        selected = selected.replace(anchor, anchor + f'    user: "{user}"\n'.encode())
    original = b'    networks: [edge, identity, runtime, observability, ingress]\n'
    require(selected.count(original) == 1)
    return selected.replace(original, b'''    networks:
      edge: {}
      identity:
        aliases: ["${AUTH_HOST:?}"]
      runtime: {}
      observability: {}
      ingress: {}
''')


def environment(root, settings, subject, locked, gid):
    require(type(gid) is int and gid > 0 and str(uuid.UUID(subject)) == subject)
    # Allowlist the public fields. Never pass the questionnaire, DNS environment
    # or inherited shell variables to a Compose subprocess.
    values = dict(PATH='/usr/bin:/bin', HOME='/', LANG='C', LC_ALL='C',
                  COMPOSE_DISABLE_ENV_FILE='1', DOCKER_CLI_HINTS='false',
                  DATA_DIR=str(root), DOCKER_GID=str(gid), OWNER_SUBJECT=subject,
                  ADMIN_ORIGIN=settings['admin_origin'], APPS_BASE_URL=settings['apps_base_url'],
                  AUTH_ORIGIN=settings['auth_origin'], AUTH_HOST=identity_host(settings),
                  OIDC_ISSUER=settings['auth_origin']+'/realms/platform',
                  APP_NETWORK_POOL=settings['app_network_pool'], APP_DIRECTORY_AUTHORIZATION_ENABLED='0',
                  JOB_BUDGET_USD=settings['job_budget_usd'], MONTHLY_BUDGET_USD=settings['monthly_budget_usd'])
    values.update({k.upper()+'_IMAGE': v for k,v in locked.items()})
    return values


def validate(model, services, lock):
    require(model['name'] == 'autosoft' and set(model['services']) == set(services))
    expected = {'caddy': {('', port, port) for port in PUBLIC_PORTS},
                'registry': {(REGISTRY_ADDRESS, REGISTRY_PORT, REGISTRY_PORT)}}
    for name, row in model['services'].items():
        require(row['image'] == lock[services[name]] and not row.get('privileged') and
                not row.get('build') and not row.get('network_mode') and not row.get('profiles'))
        if name == 'redis':
            require(row.get('user') == '999:999' and row.get('entrypoint') == ['/bin/sh']
                    and row.get('command') == ['-ec',
                        'umask 077 && exec /usr/local/bin/redis-server /etc/autosoft/redis/redis.conf'])
        ports = row.get('ports', [])
        require(type(ports) is list)
        published = set()
        for port in ports:
            require(type(port) is dict and port.get('protocol') == 'tcp'
                    and type(port.get('host_ip', '')) is str and type(port.get('target')) is int
                    and type(port.get('published')) in (str, int)
                    and re.fullmatch(r'[1-9][0-9]{0,4}', str(port['published'])))
            published.add((port.get('host_ip', ''), int(port['published']), port['target']))
        require(published == expected.get(name, set()) and len(published) == len(ports))
        sockets = [v for v in row.get('volumes', []) if
                   any(v.get(k, '').endswith('/docker.sock') for k in ('source', 'target'))]
        if name == 'broker':
            require(len(sockets) == 1 and sockets[0].get('type') == 'bind'
                    and sockets[0]['source'] == sockets[0]['target'] == '/var/run/docker.sock')
        else:
            require(not sockets)
        require(row['logging']['driver'] == 'journald' and not row.get('env_file'))
    require(model['services']['caddy']['restart'] == 'no')
    for network in ('observability', 'database', 'queue', 'cache', 'identity', 'artifact', 'runtime'):
        require(model['networks'][network]['internal'] is True)


def _check_resolver(row):
    require(not NETWORK_OVERRIDES.intersection(row) and row.get('runtime', 'runc') == 'runc')
    env = row.get('environment', {})
    require(type(env) is dict and all(type(key) is str and key.upper() not in RESOLVER_ENV for key in env))
    # A bind or tmpfs over the resolver can bypass the approved Docker DNS.
    volumes, tmpfs = row.get('volumes', []), row.get('tmpfs', [])
    require(type(volumes) is list and all(type(v) is dict for v in volumes)
            and type(tmpfs) is list and all(type(t) is str for t in tmpfs))
    for target in [v.get('target') for v in volumes] + [t.partition(':')[0] for t in tmpfs]:
        require(type(target) is str and target.startswith('/')
                and posixpath.normpath('/' + target.lstrip('/')) not in RESOLVER_PATHS)


def verify_discovery(model, host):
    """Verify the exact bridges, endpoint options, DNS identity and account overrides."""
    require(type(model) is dict and model.get('name') == 'autosoft' and type(host) is str)
    services, networks = model.get('services'), model.get('networks')
    # validate() separately binds the optional Grafana service to the approved profile.
    require(type(services) is dict and services.keys() | {'grafana'} == SERVICE_NETWORKS.keys()
            and all(type(row) is dict for row in services.values()))
    require({name: row['user'] for name, row in services.items() if 'user' in row} == EXPECTED_USERS)
    require(type(networks) is dict and networks.keys() == set().union(*SERVICE_NETWORKS.values()))
    for name, spec in networks.items():
        require(type(spec) is dict and spec.keys() <= {'name', 'driver', 'internal', 'external', 'ipam'}
                and spec.get('name') == 'autosoft_' + name and spec.get('driver', 'bridge') == 'bridge'
                and spec.get('internal', False) is (name not in ('outbound', 'ingress'))
                and spec.get('external', False) is False and spec.get('ipam', {}) == {})
    for service, row in services.items():
        _check_resolver(row)
        require(row.get('hostname') == 'rabbitmq' if service == 'rabbitmq' else 'hostname' not in row)
        require(row.get('cap_add', []) == (['NET_BIND_SERVICE'] if service == 'caddy' else []))
        if service in ('broker', 'dependency-proxy', 'packager', 'caddy', 'control', 'worker'):
            require(row.get('cap_drop') == ['ALL'])
        attached = row.get('networks')
        require(type(attached) is dict and attached.keys() == SERVICE_NETWORKS[service])
        for network, endpoint in attached.items():
            if (service, network) == ('caddy', 'identity'):
                require(endpoint == {'aliases': [host]})
            else:
                # Compose renders short-form attachments as null and empty mappings as {}.
                require(endpoint is None or endpoint == {})
    broker = services['broker'].get('environment', {})
    require(broker.get('DEPENDENCY_NETWORK') == 'autosoft_dependency'
            and broker.get('DEPENDENCY_PROXY_URL') == 'http://dependency-proxy:3128')
    registry = services['registry']
    require('stop_signal' not in registry and 'stop_grace_period' not in registry
            and registry.get('environment') == {
                'REGISTRY_AUTH': 'htpasswd',
                'REGISTRY_AUTH_HTPASSWD_PATH': '/run/secrets/htpasswd',
                'REGISTRY_AUTH_HTPASSWD_REALM': 'Autosoft',
                'REGISTRY_HTTP_ADDR': '0.0.0.0:5000',
                'REGISTRY_HTTP_TLS_CERTIFICATE': '/etc/autosoft/tls/registry.crt',
                'REGISTRY_HTTP_TLS_KEY': '/etc/autosoft/tls/registry.key',
                'REGISTRY_HTTP_DRAINTIMEOUT': '5s',
                'REGISTRY_STORAGE_DELETE_ENABLED': 'false',
            })
    issuer = 'https://' + host
    identity_host(dict(auth_origin=issuer, apps_base_url='https://' + host.removeprefix('auth.')))
    for name in ('control', 'worker'):
        require(services[name].get('environment', {}).get('OIDC_ISSUER') == issuer + '/realms/platform')
    keycloak = services['keycloak'].get('environment', {})
    require(keycloak.get('KC_HOSTNAME') == issuer and keycloak.get('KC_HOSTNAME_STRICT') == 'true')


def plan(root, settings, subject, source, images, lock_fd):
    api = images.O
    profile = api.profile(source.release)
    services = api.services(profile)
    api.check_images(source.release)
    locked = images.V.decode(source.release[images.LOCK], images.V.CONFIG_LIMIT)
    document = deployment_document(source.files[images.COMPOSE], profile)
    check_listeners()
    info = Path('/run/docker.sock').lstat()
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o007)
    env = environment(root, settings, subject, locked, info.st_gid)
    result = subprocess.run([*CLI,'config','--format','json','--no-env-resolution'], input=document,
                            cwd='/', env=env, pass_fds=(lock_fd,), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=60)
    model = images.V.decode(result.stdout, 2*1024**2)
    validate(model, services, locked)
    verify_discovery(model, env['AUTH_HOST'])
    return dict(monitoringProfile=profile, composeSha256=api.sha(document),
                identityAlias=env['AUTH_HOST'],
                modelSha256=api.sha(images.V.canonical(model)), services=sorted(services),
                publicPorts=list(PUBLIC_PORTS), registryLoopbackPort=REGISTRY_PORT)
