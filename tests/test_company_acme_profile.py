"""Pure negative Docker profile tests; no native image qualification implied."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
F=load('acme_fixture_profile','tests/test_company_acme_authority.py');A=F.A
L=load('acme_lifecycle_profile','deploy/installer/company_acme_lifecycle.py')
P=load('acme_profile','deploy/installer/company_acme_profile.py')
DATA='/srv/autosoft';OP='3'*32;EFFECT='4'*64


def fixture(provider='route53'):
    args=F.fixture(provider);contract=A.derive(**args);argv=L.arguments(contract);paths=P.paths(DATA,OP,provider)
    config=dict(Env=['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'],Labels={'vendor':'fixture'},
        Entrypoint=['/lego'],WorkingDir='/',ExposedPorts={'80/tcp':{}})
    value=dict(Id='1'*64,Name='/doxentriq-acme-'+OP,Image=contract['image']['id'],
        Config=dict(Image=contract['image']['reference'],User='10001:10001',Cmd=argv,Entrypoint=[P.ENTRYPOINT],
            Env=config['Env'],WorkingDir='/',ExposedPorts={'80/tcp':{}},
            Labels=dict(config['Labels'],**{'com.doxentriq.acme':EFFECT,'com.doxentriq.acme.phase':'initial-issuance'})),
        HostConfig=dict(Privileged=False,ReadonlyRootfs=True,NetworkMode=contract['network']['id'],Runtime='runc',
            Memory=268435456,MemorySwap=268435456,NanoCpus=1000000000,PidsLimit=64,CapDrop=['ALL'],CapAdd=[],
            SecurityOpt=['no-new-privileges'],RestartPolicy={'Name':'no','MaximumRetryCount':0},LogConfig={'Type':'none','Config':{}},IpcMode='private',
            Ulimits=[{'Name':'core','Soft':0,'Hard':0},{'Name':'nofile','Soft':256,'Hard':256}],Tmpfs=P.TMPFS,
            Binds=[src+':'+dst+(':rw'if rw else':ro')for src,dst,rw in paths]),
        Mounts=[dict(Type='bind',Source=src,Destination=dst,RW=rw)for src,dst,rw in paths],
        NetworkSettings=dict(Networks={contract['network']['name']:dict(NetworkID=contract['network']['id'])},Ports={}),
        State=dict(Status='created',Pid=0,Running=False,Paused=False,Restarting=False,OOMKilled=False,Error='',ExitCode=0))
    return contract,argv,config,value


class Profile(unittest.TestCase):
    def check(self,parts,state='created'):
        c,a,i,v=parts;return P.inspect(v,c,a,data=DATA,operation=OP,effect=EFFECT,image_config=i,state=state)
    def test_exact_profile_and_no_credential_values_in_argv(self):
        for provider in A.PROVIDERS:
            parts=fixture(provider);self.assertEqual(self.check(parts),'1'*64)
            args=P.create(parts[0],parts[1],data=DATA,operation=OP,effect=EFFECT)
            self.assertIn('--pull=never',args);self.assertNotIn('--env-file',args[:args.index(parts[0]['image']['reference'])])
            self.assertIn('--network='+'f'*64,args);self.assertNotIn('--network=host',args)
    def test_host_or_substituted_network_refused(self):
        for mode in('host','bridge','a'*64):
            p=fixture();p[3]['HostConfig']['NetworkMode']=mode
            with self.assertRaises(ValueError):self.check(p)
        p=fixture();p[3]['NetworkSettings']['Networks']['bridge']['NetworkID']='a'*64
        with self.assertRaises(ValueError):self.check(p)
    def test_privilege_and_namespace_escalation_refused(self):
        for k,v in(('Privileged',True),('PidMode','host'),('IpcMode','host'),('UsernsMode','host'),
                ('CapAdd',['SYS_ADMIN']),('SecurityOpt',['seccomp=unconfined']),('ReadonlyRootfs',False)):
            p=fixture();p[3]['HostConfig'][k]=v
            with self.assertRaises(ValueError):self.check(p)
    def test_resource_or_restart_escalation_refused(self):
        for k,v in(('Memory',0),('MemorySwap',-1),('NanoCpus',0),('PidsLimit',-1),('AutoRemove',True),
                ('RestartPolicy',{'Name':'always','MaximumRetryCount':0})):
            p=fixture();p[3]['HostConfig'][k]=v
            with self.assertRaises(ValueError):self.check(p)
    def test_socket_or_unlisted_mount_and_writable_credentials_refused(self):
        for field in('Binds','Mounts'):
            p=fixture()
            if field=='Binds':p[3]['HostConfig']['Binds'].append('/run/docker.sock:/run/docker.sock:rw')
            else:p[3]['Mounts'].append(dict(Type='bind',Source='/run/docker.sock',Destination='/run/docker.sock',RW=True))
            with self.assertRaises(ValueError):self.check(p)
        p=fixture();p[3]['Mounts'][1]['RW']=True
        with self.assertRaises(ValueError):self.check(p)
    def test_env_hooks_and_substituted_entrypoint_refused(self):
        p=fixture();p[2]['Env']=['LEGO_DEPLOY_HOOK=arbitrary'];p[3]['Config']['Env']=p[2]['Env']
        with self.assertRaises(ValueError):self.check(p)
        p=fixture();p[3]['Config']['Entrypoint']=['/bin/sh']
        with self.assertRaises(ValueError):self.check(p)
    def test_failed_or_running_container_is_not_successful_output(self):
        for change in(dict(Status='running',Pid=123,Running=True),dict(Status='exited',ExitCode=1),dict(Status='exited',OOMKilled=True)):
            p=fixture();p[3]['State'].update(change)
            with self.assertRaises(ValueError):self.check(p,'exited-successfully')
    def test_changed_phase_cannot_adopt_other_container(self):
        p=fixture();p[3]['Config']['Labels']['com.doxentriq.acme.phase']='renewal'
        with self.assertRaises(ValueError):self.check(p)
    def test_release_exposed_metadata_is_not_a_published_port(self):
        p=fixture();p[3]['NetworkSettings']['Ports']={'80/tcp':None};self.check(p)
        p[3]['NetworkSettings']['Ports']={'80/tcp':[{'HostIp':'0.0.0.0','HostPort':'80'}]}
        with self.assertRaises(ValueError):self.check(p)
        p=fixture();p[3]['HostConfig']['PortBindings']={'80/tcp':[{'HostPort':'80'}]}
        with self.assertRaises(ValueError):self.check(p)
    def test_development_dockerfile_layout_cannot_replace_release_layout(self):
        p=fixture();p[2]['Entrypoint']=['/usr/bin/lego'];p[3]['Config']['Entrypoint']=['/usr/bin/lego']
        with self.assertRaises(ValueError):self.check(p)


if __name__=='__main__':unittest.main(verbosity=2)
