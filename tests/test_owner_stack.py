"""Verify the community graph against the recorded Compose model without a live daemon."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import stat
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('owner_stack')
I = load('owner_images') if sys.platform == 'linux' else None
PINS = {'prometheus': '65534:65534', 'loki': '10001:10001'}


def private_model():
    model = json.loads((ROOT/'tests/fixtures/company_public_compose_model.json').read_bytes())['model']
    services = model['services']
    for service, user in PINS.items():
        services[service]['user'] = user
    services['caddy']['networks']['identity'] = {'aliases': ['auth.apps.example.test']}
    services['registry']['environment']['REGISTRY_HTTP_DRAINTIMEOUT'] = '5s'
    services['keycloak']['environment']['KC_HOSTNAME'] = 'https://auth.apps.example.test'
    for name in ('control', 'worker'):
        services[name]['environment']['OIDC_ISSUER'] = 'https://auth.apps.example.test/realms/platform'
    return model


class Selection(unittest.TestCase):
    def test_registry_rejects_shutdown_auth_tls_and_deletion_drift(self):
        raw = (ROOT/'deploy/compose.yaml').read_bytes()
        for profile in ('core', 'full'):
            doc = S.deployment_document(raw, profile)
            self.assertEqual(doc.count(b'REGISTRY_HTTP_DRAINTIMEOUT'), 1)
            registry = doc.split(b'\n  registry:\n')[1].split(b'\n\n')[0]
            self.assertIn(b'      REGISTRY_HTTP_DRAINTIMEOUT: "5s"\n', registry)
            model = private_model()
            if profile == 'core':
                model['services'].pop('grafana')
            service = model['services']['registry']
            host = 'auth.apps.example.test'
            S.verify_discovery(model, host)
            for drift in ({'stop_signal':'SIGKILL'}, {'stop_grace_period':'1s'}):
                with patch.dict(service, drift), self.assertRaises(ValueError):
                    S.verify_discovery(model, host)
            for name in tuple(service['environment']):
                with patch.dict(service['environment'], {name:'other'}), self.assertRaises(ValueError):
                    S.verify_discovery(model, host)
            service['environment'].pop('REGISTRY_HTTP_DRAINTIMEOUT')
            with self.assertRaises(ValueError):
                S.verify_discovery(model, host)

    def test_only_monitoring_users_are_added_and_redis_user_is_preserved(self):
        raw = (ROOT/'deploy/compose.yaml').read_bytes()
        for profile in ('core', 'full'):
            original = S.compose(raw, profile)
            doc = S.deployment_document(raw, profile)
            for content in (original, doc):
                redis = content.split(b'\n  redis:\n')[1].split(b'\n\n')[0]
                self.assertEqual(redis.count(b'user: "999:999"'), 1)
                self.assertIn(b'umask 077 && exec /usr/local/bin/redis-server', redis)
            for name, user in PINS.items():
                start = b'\n  ' + name.encode() + b':\n'
                block = original.split(start)[1].split(b'\n\n')[0]
                anchor = start + b'\n'.join(block.splitlines()[:2]) + b'\n'
                pinned = anchor + f'    user: "{user}"\n'.encode()
                self.assertEqual(doc.count(pinned), 1)
                doc = doc.replace(pinned, anchor)
            self.assertEqual([row for row in doc.splitlines() if row.strip().startswith(b'user:')],
                             [row for row in original.splitlines() if row.strip().startswith(b'user:')])
        for name in PINS:
            start = b'\n  ' + name.encode() + b':\n'
            for changed in (raw.replace(start, b'\n  other:\n'), raw + start + raw.split(start)[1].split(b'\n\n')[0]):
                with patch.object(S, 'compose', return_value=changed), self.assertRaises(ValueError):
                    S.deployment_document(raw, 'full')

    def test_identity_alias_is_private_and_never_uses_an_arbitrary_origin(self):
        cfg = dict(apps_base_url='https://apps.example.test', auth_origin='https://auth.apps.example.test')
        self.assertEqual(S.identity_host(cfg), 'auth.apps.example.test')
        for origin in ('https://admin.example.test', 'https://auth.apps.example.test:443',
                       'http://auth.apps.example.test', 'https://auth.apps.example.test/'):
            with self.assertRaises(ValueError):
                S.identity_host(dict(cfg, auth_origin=origin))
        for profile in ('core','full'):
            doc = S.deployment_document((ROOT/'deploy/compose.yaml').read_bytes(), profile)
            self.assertEqual(doc.count(b'aliases: ["${AUTH_HOST:?}"]'), 1)
            self.assertNotIn(b'extra_hosts:', doc)

    def test_only_reviewed_block_is_removed(self):
        raw = (ROOT/'deploy/compose.yaml').read_bytes()
        self.assertEqual(S.compose(raw, 'full'), raw)
        core = S.compose(raw, 'core')
        self.assertNotIn(b'grafana', core.lower())
        for service in ('prometheus', 'loki', 'otel'):
            self.assertIn(b'\n  ' + service.encode() + b':\n', core)
        for data, name in [(raw+b' ', 'core'), (core, 'core'), (raw, 'missing'),
                           (raw.replace(b'  loki:',b'  extra:'), 'full')]:
            with self.assertRaises(ValueError):
                S.compose(data, name)


class Listeners(unittest.TestCase):
    V4 = b'  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
    V6 = V4.replace(b'rem_address', b'remote_address')

    @staticmethod
    def row(address, port, state='0A', peer=None):
        remote = peer or '0'*len(address) + ':0000'
        return (f'   0: {address}:{port:04X} {remote} {state} 00000000:00000000 00:00000000 '
                '00000000  1234  0  223344  1 0000000000000000 100 0 0 10 0\n').encode()

    def setUp(self):
        self.enterContext(patch.object(S.sys, 'platform', 'linux'))
        self.enterContext(patch.object(S.sys, 'byteorder', 'little'))
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected command')))
        self.enterContext(patch('socket.socket', side_effect=AssertionError('unexpected socket')))
        self.namespace = self.enterContext(patch.object(Path, 'samefile', return_value=True))
        self.tables = {'/proc/self/net/tcp': self.V4, '/proc/self/net/tcp6': self.V6}
        def read(path, mode):
            self.assertEqual(mode, 'rb')
            value = self.tables[path.as_posix()]
            if isinstance(value, OSError):
                raise value
            return io.BytesIO(value)
        self.reader = self.enterContext(patch.object(Path, 'open', autospec=True, side_effect=read))

    def test_both_inventories_are_required_and_checked_afresh(self):
        self.assertIsNone(S.check_listeners())
        self.assertEqual(self.reader.call_count, 2)
        self.tables['/proc/self/net/tcp6'] += self.row('0'*32, 443)
        with self.assertRaisesRegex(S.ListenerError, '443'):
            S.check_listeners()
        self.assertEqual(self.reader.call_count, 4)

    def test_wildcard_public_ports_conflict_on_any_host_address(self):
        for addr in ('00000000', '0100007F', '010200C0', '0'*32, '0'*24+'01000000',
                     'B80D0120'+'0'*24, '0'*16+'FFFF0000'+'0100007F'):
            for port in (80, 443):
                with self.subTest(addr=addr, port=port):
                    ipv6 = len(addr)==32
                    table = (self.V6 if ipv6 else self.V4) + self.row(addr, port)
                    self.assertEqual(S._listener_conflicts(table, ipv6), {port})

    def test_registry_exact_loopback_and_overlapping_wildcards(self):
        for addr in ('0100007F', '0'*8, '0'*32, '0'*16+'FFFF0000'+'0100007F', '0'*16+'FFFF0000'+'0'*8):
            with self.subTest(addr=addr):
                ipv6 = len(addr)==32
                table = (self.V6 if ipv6 else self.V4) + self.row(addr, 5000)
                self.assertEqual(S._listener_conflicts(table, ipv6), {5000})
        for addr in ('0200007F', '010200C0', '0'*24+'01000000', 'B80D0120'+'0'*24,
                     '0'*16+'FFFF0000'+'010200C0'):
            with self.subTest(addr=addr):
                ipv6 = len(addr)==32
                table = (self.V6 if ipv6 else self.V4) + self.row(addr, 5000)
                self.assertEqual(S._listener_conflicts(table, ipv6), set())

    def test_unrelated_listeners_and_non_listening_connections_are_ignored(self):
        self.tables['/proc/self/net/tcp'] += (self.row('00000000', 22)
            + self.row('0100007F', 443, '01', '010200C0:0050')
            + self.row('0100007F', 5000, '06', '010200C0:0050'))
        self.tables['/proc/self/net/tcp6'] += self.row('0'*32, 8443)
        self.assertIsNone(S.check_listeners())

    def test_messages_include_only_the_planned_conflicting_endpoints(self):
        self.tables['/proc/self/net/tcp'] += self.row('010200C0', 443) + self.row('0100007F', 5000)
        self.tables['/proc/self/net/tcp6'] += self.row('0'*32, 80) + self.row('0'*32, 443)
        with self.assertRaises(S.ListenerError) as caught:
            S.check_listeners()
        message = str(caught.exception)
        self.assertIn('80, 443, 127.0.0.1:5000', message)
        for private in ('010200C0', '192.0.2.1', '1234', '223344'):
            self.assertNotIn(private, message)

    def test_incomplete_or_unavailable_inventory_blocks_with_no_raw_errors(self):
        row = self.row('0100007F', 5000)
        invalid = [b'', b'unknown header\n', self.V6, self.V4 + row[:-1], self.V4+b'partial\n',
                   self.V4 + row.replace(b'0100007F', b'0000000000000000000000000100007F'),
                   self.V4 + row.replace(b'1388', b'13XY'), self.V4 + row.replace(b'0A ', b'ZZ '),
                   self.V4 + row.replace(b'1388', b'0000'), self.V4 + row.replace(b'1234', b'private-detail'),
                   self.V4 + self.row('0100007F', 5000, peer='010200C0:0050'),
                   self.V4 + row + b'x'*1024 + b'\n', PermissionError('private-detail')]
        for i, raw in enumerate(invalid):
            self.tables['/proc/self/net/tcp'] = raw
            with self.subTest(case=i), self.assertRaisesRegex(S.ListenerError, 'Cannot verify') as caught:
                S.check_listeners()
            self.assertNotIn('private-detail', str(caught.exception))
        self.tables['/proc/self/net/tcp'] = self.V4
        self.tables['/proc/self/net/tcp6'] = FileNotFoundError('private-detail')
        with self.assertRaisesRegex(S.ListenerError, 'IPv6'):
            S.check_listeners()
        self.tables['/proc/self/net/tcp6'] = self.V6
        with patch.object(S, 'TCP_TABLE_LIMIT', len(self.V4)-1), self.assertRaises(S.ListenerError):
            S.check_listeners()
        self.namespace.return_value = False
        self.reader.reset_mock()
        with self.assertRaisesRegex(S.ListenerError, 'namespace'):
            S.check_listeners()
        self.reader.assert_not_called()


class Discovery(unittest.TestCase):
    def test_exact_membership_for_every_active_service_and_bridge(self):
        host = 'auth.apps.example.test'
        captured = json.loads((ROOT/'tests/fixtures/company_public_compose_model.json').read_bytes())
        self.assertEqual(captured['inputs']['composeSourceSha256'], S.TEMPLATE)
        model = private_model()
        services, networks = model['services'], model['networks']
        self.assertEqual(len(networks), 11)
        self.assertEqual({name for name, row in networks.items() if not row.get('internal')},
                         {'ingress', 'outbound'})
        self.assertEqual({name for name, row in services.items() if 'dependency' in row['networks']},
                         {'broker', 'dependency-proxy'})
        for profile in ('full', 'core'):
            if profile == 'core':
                services.pop('grafana')
            S.verify_discovery(model, host)
            for name, row in services.items():
                # Remove each required attachment or introduce a previously isolated bridge.
                for network in networks:
                    attached = dict(row['networks'])
                    if network in attached:
                        del attached[network]
                    else:
                        attached[network] = None
                    changed = dict(services, **{name: dict(row, networks=attached)})
                    with self.subTest(profile=profile, service=name, network=network), self.assertRaises(ValueError):
                        S.verify_discovery(dict(model, services=changed), host)
                if name != 'grafana':
                    changed = dict(services)
                    del changed[name]
                    with self.assertRaises(ValueError):
                        S.verify_discovery(dict(model, services=changed), host)
            with self.assertRaises(ValueError):
                S.verify_discovery(dict(model, services=dict(services, scanner=services['worker'])), host)

    def test_only_named_private_bridges_and_default_ipam(self):
        host = 'auth.apps.example.test'
        model = private_model()
        networks = model['networks']
        for name, spec in networks.items():
            for change in (dict(name='other_' + name), dict(internal=not spec.get('internal', False)),
                           dict(internal=int(spec.get('internal', False))), dict(external=True),
                           dict(driver='host'), dict(driver_opts={'mode':'bridge'}), dict(attachable=True),
                           dict(ipam={'config':[{'subnet':'192.0.2.0/24'}]}), dict(enable_ipv6=True)):
                altered = dict(networks, **{name:dict(spec, **change)})
                with self.subTest(network=name, option=change), self.assertRaises(ValueError):
                    S.verify_discovery(dict(model, networks=altered), host)
        for altered in ({}, dict(networks, default={}), dict(networks, identity=None)):
            with self.assertRaises(ValueError):
                S.verify_discovery(dict(model, networks=altered), host)
        with self.assertRaises(ValueError):
            S.verify_discovery(dict(model, name='other'), host)
        for spec in networks.values():
            spec.pop('ipam')
            spec.update(driver='bridge', external=False)
        for name in ('ingress', 'outbound'):
            networks[name]['internal'] = False
        S.verify_discovery(model, host)

    def test_only_the_gateway_has_the_one_approved_identity_alias(self):
        host = 'auth.apps.example.test'
        model = private_model()
        gateway = model['services']['caddy']['networks']
        for name in gateway.keys() - {'identity'}:
            gateway[name] = {}
        S.verify_discovery(model, host)
        for service, network in (('caddy','identity'), ('caddy','edge'), ('dependency-proxy','dependency'),
                                 ('worker','cache'), ('mysql','database'), ('broker','dependency')):
            for change in (dict(aliases=[host,host]), dict(aliases=['dependency-proxy']),
                           dict(ipv4_address='192.0.2.1'), dict(mac_address='02:00:00:00:00:01'),
                           dict(gw_priority=1), dict(driver_opts={'name':'other'}), dict(link_local_ips=[])):
                row = model['services'][service]['networks']
                option = {**(row[network] or {}), **change}
                with self.subTest(service=service, network=network, change=change), \
                        patch.dict(row, {network:option}), self.assertRaises(ValueError):
                    S.verify_discovery(model, host)

    def test_no_resolver_overrides_host_namespaces_or_alternative_proxy(self):
        host = 'auth.apps.example.test'
        model = private_model()
        row = model['services']['dependency-proxy']
        for change in (dict(dns_opt=['rotate']), dict(dns_search=['other.test']), dict(extra_hosts={}),
                       dict(hostname=host), dict(container_name='broker'), dict(domainname='apps.example.test'),
                       dict(network_mode='host'), dict(network_mode='service:broker'), dict(privileged=True),
                       dict(pid='host'), dict(uts='host'), dict(cap_add=['NET_ADMIN']), dict(cap_drop=[]),
                       dict(links=['broker']), dict(environment={'https_proxy':'http://other:3128'}),
                       dict(external_links=['other']), dict(sysctls={'net.ipv4.ip_forward':'1'}),
                       dict(environment={'HOSTALIASES':'/tmp/aliases'}), dict(volumes_from=['control']),
                       dict(volumes=[dict(target='/etc/../etc/resolv.conf')]), dict(tmpfs=['/etc:size=2m']),
                       dict(volumes=[dict(target='//etc/hosts')]), dict(networks=['dependency','outbound'])):
            with self.subTest(change=change), patch.dict(row, change), self.assertRaises(ValueError):
                S.verify_discovery(model, host)
        with patch.dict(model['services']['rabbitmq'], hostname='other'), self.assertRaises(ValueError):
            S.verify_discovery(model, host)
        for name, key, wrong in [('broker','DEPENDENCY_NETWORK','autosoft_outbound'),
                                 ('broker','DEPENDENCY_PROXY_URL','http://other:3128'),
                                 ('keycloak','KC_HOSTNAME_STRICT','false')]:
            env = model['services'][name]['environment']
            with self.subTest(field=key), patch.dict(env, {key:wrong}), self.assertRaises(ValueError):
                S.verify_discovery(model, host)

    def test_exact_resolved_users_are_required_for_both_profiles(self):
        host = 'auth.apps.example.test'
        model = private_model()
        for profile in ('full', 'core'):
            if profile == 'core':
                model['services'].pop('grafana')
            S.verify_discovery(model, host)
            for name, row in model['services'].items():
                for override in ([None, '0:0', '999', '999:1000', 999] if 'user' in row else ['0:0']):
                    changed = copy.deepcopy(model)
                    if override is None:
                        changed['services'][name].pop('user')
                    else:
                        changed['services'][name]['user'] = override
                    with self.subTest(profile=profile, name=name, override=override), self.assertRaises(ValueError):
                        S.verify_discovery(changed, host)

    def test_discovery_rejects_alias_collisions_and_custom_dns(self):
        model = private_model()
        host = 'auth.apps.example.test'
        S.verify_discovery(model, host)
        for service, key, value in [
                ('control','dns',['8.8.8.8']), ('worker','extra_hosts',['mysql=127.0.0.1']),
                ('worker','environment',{'OIDC_ISSUER': 'https://other.invalid'}),
                ('keycloak','environment',{'KC_HOSTNAME': 'https://other.invalid'}),
                ('caddy','networks',{'identity': None}), ('keycloak','runtime','runsc'),
                ('broker','networks',{'identity': None}),
                ('worker','networks',{'identity': {'aliases': [host]}})]:
            row = copy.deepcopy(model)
            row['services'][service][key] = value
            with self.subTest(service=service, key=key), self.assertRaises(ValueError):
                S.verify_discovery(row, host)


@unittest.skipUnless(sys.platform == 'linux','Linux installer only')
class Stack(unittest.TestCase):
    def setUp(self):
        self.model = json.loads((ROOT/'tests/fixtures/company_public_compose_model.json').read_bytes())['model']
        self.keys = I.O.services('full')
        self.images = {key:self.model['services'][service]['image'] for service,key in self.keys.items()}

    def test_grafana_is_an_explicit_release_choice(self):
        S.validate(self.model,self.keys,self.images)
        services = I.O.services('core')
        with self.assertRaises(ValueError):
            S.validate(self.model,services,self.images)
        self.model['services'].pop('grafana')
        self.images.pop('grafana')
        S.validate(self.model,services,self.images)
        with self.assertRaises(ValueError):
            S.validate(self.model,self.keys,self.images)

    def test_preserve_private_endpoints_and_public_port_contract(self):
        cases = [('mysql',dict(ports=[dict(published='3306',target=3306,protocol='tcp')])),
                 ('registry',dict(ports=[dict(published='5000',target=5000,protocol='tcp')])),
                 ('caddy',dict(restart='always')), ('worker',dict(image=self.images['loki'])),
                 ('redis',dict(privileged=True)), ('loki',dict(network_mode='host')),
                 ('redis',dict(command=['redis-server'])), ('redis',dict(entrypoint=None)),
                 ('redis',dict(user='0:0')),
                 ('worker',dict(volumes=[dict(type='bind',source='/run/docker.sock',target='/victim')])),
                 ('broker',dict(volumes=[])), ('control',dict(build='untrusted'))]
        for name, changes in cases:
            row = copy.deepcopy(self.model)
            row['services'][name].update(changes)
            with self.subTest(service=name), self.assertRaises(ValueError):
                S.validate(row,self.keys,self.images)
        self.model['networks']['observability']['internal'] = False
        with self.assertRaises(ValueError):
            S.validate(self.model,self.keys,self.images)

    def test_listener_inventory_never_justifies_other_or_ambiguous_mappings(self):
        for changes in (dict(published=5000.5), dict(published='05000'), dict(published=' 5000'),
                        dict(published='5000-5010'), dict(protocol='udp'), dict(target=5000.4),
                        dict(host_ip='::1'), dict(host_ip='0.0.0.0'), dict(host_ip=None)):
            model = copy.deepcopy(self.model)
            model['services']['registry']['ports'][0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                S.validate(model,self.keys,self.images)

    def test_compose_uses_public_fields_and_never_asks_to_create(self):
        self.model = private_model()
        cfg = dict(admin_origin='https://admin.example.test',apps_base_url='https://apps.example.test',
                   auth_origin='https://auth.apps.example.test',job_budget_usd='2',monthly_budget_usd='30',
                   app_network_pool='10.156.0.0/20',smtp_password='private-marker')
        profile = 'core'
        self.model['services'].pop('grafana')
        self.images.pop('grafana')
        source = SimpleNamespace(files={I.COMPOSE:(ROOT/I.COMPOSE).read_bytes()},
                                 release={I.LOCK:I.V.canonical(self.images)})
        info = SimpleNamespace(st_mode=stat.S_IFSOCK|0o660, st_uid=0, st_gid=995)
        with patch.object(I.O,'check_images') as check, patch.object(I.O,'profile',return_value=profile), \
                patch.object(Path,'lstat',return_value=info), \
                patch.object(S,'check_listeners') as listeners, \
                patch.object(subprocess,'run',return_value=SimpleNamespace(stdout=I.V.canonical(self.model))) as run:
            result = S.plan('/srv/doxentriq',cfg,'7bad14ed-d89e-48a5-b319-be844c3ab42d',source,I,88)
        listeners.assert_called_once_with()
        check.assert_called_once_with(source.release)
        self.assertEqual(len(result['services']),14)
        cmd, = run.call_args.args
        self.assertEqual(cmd[-4:], ['config','--format','json','--no-env-resolution'])
        args = run.call_args.kwargs
        self.assertNotIn('private-marker', str(args))
        self.assertEqual(args['env']['AUTH_HOST'], 'auth.apps.example.test')
        self.assertEqual(result['identityAlias'], 'auth.apps.example.test')
        self.assertNotIn('GRAFANA_IMAGE',args['env'])
        self.assertNotIn(b'grafana',args['input'])
        self.assertEqual(args['pass_fds'],(88,))
        self.assertTrue(args['check'])

    def test_live_core_and_full_preflight_refuse_conflicts_before_compose(self):
        source = SimpleNamespace(files={I.COMPOSE:(ROOT/I.COMPOSE).read_bytes()},
                                 release={I.LOCK:I.V.canonical(self.images)})
        for profile in ('core','full'):
            with self.subTest(profile=profile), patch.object(I.O,'check_images'), \
                 patch.object(I.O,'profile',return_value=profile), \
                 patch.object(S,'check_listeners', side_effect=S.ListenerError('occupied')), \
                 patch.object(subprocess,'run',side_effect=AssertionError('unexpected process')), \
                 self.assertRaisesRegex(S.ListenerError, 'occupied'):
                S.plan('/srv/doxentriq', {}, None, source, I, 88)


if __name__ == '__main__':
    unittest.main()
