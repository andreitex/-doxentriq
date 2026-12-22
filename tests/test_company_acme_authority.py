"""Inactive ACME input contract only; no provider, daemon or filesystem effects."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('acme_inputs',ROOT/'deploy/installer/company_acme_authority.py');A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)
def fixture(provider='route53'):
    ref='registry.example/lego@sha256:'+'a'*64
    cfg=dict(certificate_mode=provider,acme_email='operator@example.com',admin_origin='https://admin.example.com',
        apps_base_url='https://apps.example.com',auth_origin='https://auth.example.com')
    records=[dict(path=A.DNS_ENV,bytes=100,sha256='b'*64,mode=0o600,uid=0,gid=0)]
    if provider=='gcloud':records.append(dict(path=A.GOOGLE_KEY,bytes=1000,sha256='c'*64,mode=0o600,uid=0,gid=0))
    return dict(release_sha256='d'*64,signed_files={'deploy/compose.yaml':(ROOT/'deploy/compose.yaml').read_bytes()},
        signed_configs={'images.lock.json':A.canonical({'lego':ref})},installation_raw=A.canonical(cfg),dns_records=records,
        image_observation=dict(Id='sha256:'+'e'*64,Os='linux',Architecture='amd64',RepoDigests=[ref],Config={'Entrypoint':['/usr/bin/lego'],'User':'10001'}),
        phase='initial-issuance',network_observation=dict(Id='f'*64,Name='bridge',Scope='local',Driver='bridge',Internal=False,
            Attachable=False,Ingress=False,EnableIPv6=False,IPAM=dict(Driver='default',Options=None,Config=[dict(Subnet='172.17.0.0/16',Gateway='172.17.0.1')]),
            Options={'com.docker.network.bridge.default_bridge':'true','com.docker.network.bridge.name':'docker0',
                'com.docker.network.bridge.enable_ip_masquerade':'true','com.docker.network.bridge.enable_icc':'true'},Labels={},Containers={}))


class Contract(unittest.TestCase):
    def test_exact_inputs_roundtrip_without_granting_authority(self):
        for provider in A.PROVIDERS:
            args=fixture(provider);value=A.derive(**args);self.assertEqual(A.decode(A.canonical(value)),value)
            self.assertFalse(value['authorizationIssued']);self.assertFalse(value['nativeProfileQualified']);self.assertFalse(value['producerActionBound'])
            self.assertNotIn('secret',json.dumps(value).lower().replace('secrets/dns',''))
    def test_mutable_image_or_unobserved_digest_refused(self):
        args=fixture();args['signed_configs']['images.lock.json']=A.canonical({'lego':'registry.example/lego:latest'})
        with self.assertRaises(ValueError):A.derive(**args)
        args=fixture();args['image_observation']['RepoDigests']=[]
        with self.assertRaises(ValueError):A.derive(**args)
    def test_company_compose_drift_is_not_accepted_as_new_policy(self):
        args=fixture();args['signed_files']['deploy/compose.yaml']+=b'\n# changed\n'
        with self.assertRaises(ValueError):A.derive(**args)
    def test_dns_paths_and_owners_are_provider_specific(self):
        for mutation in(lambda v:v.update(path='/etc/passwd'),lambda v:v.update(uid=10001),lambda v:v.update(mode=0o644),lambda v:v.update(bytes=True)):
            args=fixture();mutation(args['dns_records'][0])
            with self.assertRaises(ValueError):A.derive(**args)
        args=fixture('gcloud');args['dns_records'].pop()
        with self.assertRaises(ValueError):A.derive(**args)
    def test_domain_and_provider_changes_require_a_new_binding(self):
        with_userinfo = 'https://' + 'operator:synthetic' + '@admin.example.com'
        for mode,url in(('other','https://admin.example.com'),('route53',with_userinfo),('route53','http://admin.example.com'),('route53','https://admin.example.com/path')):
            args=fixture();cfg=json.loads(args['installation_raw']);cfg.update(certificate_mode=mode,admin_origin=url);args['installation_raw']=A.canonical(cfg)
            with self.assertRaises(ValueError):A.derive(**args)
    def test_profile_cannot_enable_pull_socket_or_more_resources(self):
        for name,val in(('pullAllowed',True),('daemonSocketAllowed',True),('memoryBytes',2**30),('restartPolicy','always')):
            value=A.derive(**fixture());value['profile'][name]=val
            with self.assertRaises(ValueError):A.decode(A.canonical(value))
    def test_ip_origins_and_overlong_wildcard_are_refused_before_any_effect(self):
        names=['https://192.0.2.4','https://[2001:db8::1]','https://localhost',
            'https://' + '.'.join(['a'*63,'b'*63,'c'*63,'d'*61])]
        self.assertEqual(len(names[-1].removeprefix('https://')),253)
        for origin in names:
            args=fixture();cfg=json.loads(args['installation_raw']);cfg['apps_base_url']=origin;args['installation_raw']=A.canonical(cfg)
            with self.assertRaises(ValueError):A.derive(**args)
    def test_caller_cannot_promote_data_to_authority(self):
        for key in('authorizationIssued','nativeProfileQualified','producerActionBound'):
            value=A.derive(**fixture());value[key]=True
            with self.assertRaises(ValueError):A.decode(A.canonical(value))
    def test_initial_and_renewal_networks_cannot_authorize_each_other(self):
        args=fixture();initial=A.derive(**args);args['phase']='renewal'
        with self.assertRaises(ValueError):A.derive(**args)
        args['network_observation'].update(Name='autosoft_outbound',Options={},Labels={
            'com.docker.compose.project':'autosoft','com.docker.compose.network':'outbound'})
        renewal=A.derive(**args);self.assertNotEqual(A.sha(A.canonical(initial)),A.sha(A.canonical(renewal)))
        args['phase']='initial-issuance'
        with self.assertRaises(ValueError):A.derive(**args)
    def test_host_shared_or_unknown_initial_bridge_refused(self):
        for key,value in(('Driver','host'),('Name','host'),('Scope','swarm'),('Internal',True),('Attachable',True),
                ('Containers',{'1'*64:{'Name':'other'}}),('Labels',{'unexpected':'label'})):
            args=fixture();args['network_observation'][key]=value
            with self.assertRaises(ValueError):A.derive(**args)
        args=fixture();args['network_observation']['IPAM']['Config'][0]['Gateway']='192.0.2.1'
        with self.assertRaises(ValueError):A.derive(**args)
    def test_maximum_valid_wildcard_identifier(self):
        args=fixture();cfg=json.loads(args['installation_raw'])
        host='.'.join(['a'*63,'b'*63,'c'*63,'d'*59]);self.assertEqual(len(host),251)
        cfg['apps_base_url']='https://'+host;args['installation_raw']=A.canonical(cfg)
        self.assertEqual(len(A.derive(**args)['configuration']['domains'][-1]),253)
    def test_duplicate_unknown_and_noncanonical_records_refused(self):
        value=A.derive(**fixture());raw=A.canonical(value)
        with self.assertRaises(ValueError):A.decode(raw.replace(b'"schemaVersion":1',b'"schemaVersion":1,"schemaVersion":1'))
        with self.assertRaises(ValueError):A.decode(json.dumps(value).encode())
        value['command']='arbitrary';
        with self.assertRaises(ValueError):A.decode(A.canonical(value))
    def test_projection_does_not_change_held_inputs(self):
        args=fixture();saved=copy.deepcopy(args);value=A.derive(**args);value['dnsInputs'][0]['sha256']='1'*64;value['profile']['memoryBytes']=1
        self.assertEqual(args,saved);self.assertEqual(A.PROFILE['memoryBytes'],268435456)


if __name__=='__main__':unittest.main(verbosity=2)
