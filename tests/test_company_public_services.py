"""Finite service-state adversaries and real producer wiring; no native effects."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m
F=load('public_private_fixture','tests/infrastructure_component_fixture.py')
P=F.P;U=load('public_policy_test','deploy/installer/company_public_policy.py')
C=load('public_commands_test','deploy/installer/company_public_commands.py').public_commands(P,U)
W=load('public_worker_test','deploy/installer/company_public_worker.py')
PR=load('public_probe_test','deploy/installer/company_public_probe.py')
G=load('public_guided_fixture','tests/test_company_guided_package.py')
CFG=dict(F.CFG,admin_origin='https://admin.example.invalid',apps_base_url='https://apps.example.invalid',
    owner_subject='00000000-0000-4000-8000-000000000001',job_budget_usd=1,monthly_budget_usd=30)
IMAGES={**F.IMAGES,**{name:'registry.example.invalid/infra/'+name+'@sha256:'+F.identifier('image'+name)
    for name in('platform','runtime','dependency_proxy','otel','prometheus','loki','grafana','caddy')}}


def model():
    value=F.model();value['services'].update(U.expected_services(F.DATA,CFG,IMAGES,995))
    value['networks']={n:dict(name='autosoft_'+n,internal=v,ipam={})for n,v in U.NETWORKS.items()}
    return value


def prior():
    return dict(toolContext=P.tool_context(F.TOOLS),containerIds={n:F.identifier('container'+n)for n in U.PRIVATE},
        networkIds={n:F.identifier('net'+n)for n in P.NETWORKS},modelSha256=P.digest(F.model()),daemonId='synthetic-daemon',
        imageIds={n:'sha256:'+F.identifier('local'+n)for n in U.PRIVATE},configHashes={n:F.identifier('config'+n)for n in U.PRIVATE})


class IO(F.IO):
    deadline=1000
    def begin_labels(self,enabled,plan):self.record('create-intent',{});self.transition=True
    def finish_labels(self,rows):self.transition=False;self.record('labels-verified',{})


class Transport(F.FakeTransport):
    def __init__(self,io):
        super().__init__(io);self.created=True;self.public_created=False;self.running=set(U.PRIVATE)
        self.candidate=model();self.socket=(0,0,0,0,995);self.changed_private=False;self.unknown_start=None
        self.unready=None;self.fail_before_caddy=False
    def image(self,name):
        if name in U.PRIVATE:return super().image(name)
        return dict(Id='sha256:'+F.identifier('local'+U.IMAGE_KEYS.get(name,name)),Os='linux',Architecture='amd64',
            RepoDigests=[IMAGES[U.IMAGE_KEYS.get(name,name)]],Config=dict(User='10001:10001',Env=['PATH=/usr/bin'],
                Entrypoint=['entrypoint'],Cmd=['serve'],WorkingDir='',Volumes={}))
    def container(self,name):
        if name in U.PRIVATE:
            row=super().container(name)
            if self.changed_private and name=='mysql':row['Id']=F.identifier('replaced-mysql')
            return row
        spec=self.candidate['services'][name];image=self.image(name)['Config'];cid=F.identifier('container'+name)
        env={'PATH':'/usr/bin',**spec.get('environment',{})};entry=spec.get('entrypoint');command=spec.get('command')
        cfg=dict(Image=spec['image'],User=spec.get('user',image['User']),Entrypoint=entry if entry is not None else image['Entrypoint'],
            Cmd=command if command is not None or entry is not None else image['Cmd'],WorkingDir='',Env=[k+'='+v for k,v in env.items()],
            Tty=False,OpenStdin=False,Labels={'com.docker.compose.project':'autosoft','com.docker.compose.service':name,
                'com.docker.compose.container-number':'1','com.docker.compose.oneoff':'False',
                'com.docker.compose.config-hash':F.identifier('config'+name),'io.autosoft.managed':'true'})
        if name=='worker':
            h=spec['healthcheck'];cfg['Healthcheck']=dict(Test=h['test'],Interval=10*10**9,Timeout=3*10**9,Retries=3,StartPeriod=60*10**9)
        live=name in self.running
        return dict(Id=cid,Name='/autosoft-'+name+'-1',Image=self.image(name)['Id'],Config=cfg,
            HostConfig=dict(Privileged=False,ReadonlyRootfs=spec.get('read_only',False),Memory=int(spec['mem_limit']),
                CapAdd=spec.get('cap_add'),CapDrop=spec.get('cap_drop'),GroupAdd=spec.get('group_add'),
                Tmpfs={v.split(':',1)[0]:v.split(':',1)[1]for v in spec.get('tmpfs',[])},
                SecurityOpt=['no-new-privileges:true'],RestartPolicy=dict(Name=spec['restart'],MaximumRetryCount=0),
                LogConfig=dict(Type='journald',Config={'tag':'autosoft/{{.Name}}'}),
                PortBindings={str(v['target'])+'/tcp':[dict(HostIp='',HostPort=v['published'])]for v in spec.get('ports',[])},
                PublishAllPorts=False,NetworkMode='autosoft_'+next(iter(spec['networks']))),
            Mounts=[dict(Type='bind',Source=m['source'],Destination=m['target'],RW=not m.get('read_only',False))for m in spec['volumes']],
            NetworkSettings=dict(Networks={'autosoft_'+n:dict(NetworkID=F.identifier('net'+n)if live else'',Aliases=[name],
                IPAddress='172.31.0.2'if live else'')for n in spec['networks']}),
            State=dict(Status='running'if live else'created',Running=live,Pid=123 if live else 0,
                Health={'Status':'healthy'}if name=='worker'else{}),MountLabel='')
    def run(self,tool,args,*,timeout=30):
        self.calls.append((tool,list(args)));value=None
        if tool=='compose':
            command=args[args.index('--progress')+2:]
            if command[:3]==['config','--format','json']:value=self.candidate
            elif command[:2]==['config','--hash']:
                return SimpleNamespace(returncode=0,stdout=(command[2]+' '+F.identifier('config'+command[2])+'\n').encode())
            elif command[0]=='create':
                self.public_created=True
                if self.failure=='unknown-create':raise TimeoutError('synthetic unknown create')
                return SimpleNamespace(returncode=0,stdout=b'')
            else:raise AssertionError(command)
        else:
            self.assert_host(args);command=args[2:]
            names=U.PRIVATE+(U.SERVICES if self.public_created else())
            if command[0]=='info':value=dict(ID='synthetic-daemon',DockerRootDir=F.DATA+'/docker',LoggingDriver='journald',Plugins={'Log':['journald']})
            elif command[:2]==['container','ls']:
                return SimpleNamespace(returncode=0,stdout=('\n'.join(self.container(n)['Id']for n in names)+'\n').encode())
            elif command[:2]==['container','inspect']:
                name=next(n for n in names if self.container(n)['Id']==command[2]);value=[self.container(name)]
            elif command[:2]==['image','inspect']:
                name=next(n for n in U.PRIVATE+U.SERVICES if IMAGES[U.IMAGE_KEYS.get(n,n)]==command[2]);value=[self.image(name)]
            elif command[:2]==['network','ls']:
                nets=P.NETWORKS if not self.public_created else U.NETWORKS
                return SimpleNamespace(returncode=0,stdout=b'\n'.join(json.dumps(dict(Name=n,ID=F.identifier('net'+n.removeprefix('autosoft_')))).encode()
                    for n in('bridge','host','none',*('autosoft_'+n for n in nets))))
            elif command[:2]==['network','inspect']:
                name=next(n for n in('bridge','host','none',*U.NETWORKS)if F.identifier('net'+n)==command[2]);builtin=name not in U.NETWORKS
                value=[dict(Id=command[2],Name=name if builtin else'autosoft_'+name,Driver={'host':'host','none':'null'}.get(name,'bridge'),
                    Internal=U.NETWORKS.get(name,False),Scope='local',Ingress=False,
                    Labels={}if builtin else{'com.docker.compose.project':'autosoft','com.docker.compose.network':name},
                    Containers={F.identifier('container'+n):{}for n in self.running if name in self.candidate['services'][n]['networks']})]
            elif command[:2]==['container','start']:
                name=next(n for n in U.SERVICES if F.identifier('container'+n)==command[2]);self.running.add(name)
                if name==self.unknown_start:raise TimeoutError('synthetic uncertain start')
                if name=='worker'and self.fail_before_caddy:self.unready='broker'
                return SimpleNamespace(returncode=0,stdout=(command[2]+'\n').encode())
            else:raise AssertionError(command)
        return SimpleNamespace(returncode=0,stdout=json.dumps(value).encode())


class Probe:
    def __init__(self,transport):self.transport=transport
    def ready(self,name,row,*,deadline):return name!=self.transport.unready


def controller():
    io=IO();transport=Transport(io);probe=Probe(transport)
    command=C(io,transport,probe,data=F.DATA,source=F.SOURCE,cfg=CFG,images=IMAGES,
        compose_source=(ROOT/'deploy/compose.yaml').read_bytes(),tool_binding=F.TOOLS,private=prior(),clock=lambda:0,sleep=lambda _:None)
    return command,transport,io


class Contracts(unittest.TestCase):
    def measured_model(self):
        value=json.loads((ROOT/'tests/fixtures/company_public_compose_model.json').read_bytes());i=value['inputs']
        self.assertEqual(i['composeSourceSha256'],hashlib.sha256(F.SOURCE_BYTES).hexdigest())
        return value['model'],dict(private_policy=P,data=i['data'],cfg=i['cfg'],images=i['images'],
            docker_gid=i['dockerGid'],compose_source=F.SOURCE_BYTES)
    def test_native_compose_model_keeps_ingress_stopped_until_explicit_start(self):
        current,options=self.measured_model()
        plan=U.validate_model(current,**options)
        self.assertEqual(len(plan['services']),15)
        self.assertEqual(len(current['networks']),11)
        self.assertEqual(current['services']['caddy']['restart'],'no')
        self.assertEqual({name for name,row in plan['services'].items()if row['restart']!='unless-stopped'},{'caddy'})
        self.assertEqual(plan['services']['worker']['healthcheck']['start_period'],'1m0s')
        self.assertEqual(plan['services']['broker']['stop_grace_period'],'1m0s')
    def test_native_compose_model_requires_rabbitmq_storage_identity(self):
        current,options=self.measured_model()
        self.assertEqual(current['services']['rabbitmq']['user'],'999:999')
        for account in (None,'','0:0','100:101','999:1000','999'):
            with self.subTest(account=account):
                changed=copy.deepcopy(current)
                service=changed['services']['rabbitmq']
                if account is None:del service['user']
                else:service['user']=account
                with self.assertRaises(ValueError):
                    U.validate_model(changed,**options)
    def test_native_compose_model_rejects_old_restart_policy_and_readiness_drift(self):
        current,options=self.measured_model()
        changed=copy.deepcopy(current);changed['services']['caddy']['restart']='unless-stopped'
        with self.assertRaisesRegex(ValueError,'normalized Compose setting for caddy'):
            U.validate_model(changed,**options)
        changed=copy.deepcopy(current);changed['services']['worker']['healthcheck']['start_period']='0s'
        with self.assertRaises(ValueError):
            U.validate_model(changed,**options)
    def test_restart_policy_drift_blocks_creation_confirmation_and_all_starts(self):
        for service,policy,retries in (('caddy','unless-stopped',0),('caddy','always',0),('caddy','on-failure',3),
                                        ('caddy','no',False),('control','no',0)):
            with self.subTest(service=service,policy=policy,retries=retries):
                c,t,io=controller();c.preflight();container=t.container
                def drift(name):
                    row=container(name)
                    if name==service:row['HostConfig']['RestartPolicy']=dict(Name=policy,MaximumRetryCount=retries)
                    return row
                t.container=drift
                with self.assertRaises(ValueError):c.create()
                self.assertEqual(t.running,set(U.PRIVATE))
                self.assertFalse(any(args[2:4]==['container','start']for _,args in t.calls))
    def test_fixed_model_rejects_host_network_privilege_extra_bind_and_public_db(self):
        for change in('privilege','host-network','extra-bind','database-port','extra-service','mutable-image'):
            value=model()
            if change=='privilege':value['services']['broker']['privileged']=True
            elif change=='host-network':value['services']['control']['network_mode']='host'
            elif change=='extra-bind':value['services']['broker']['volumes'].append(dict(type='bind',source='/',target='/host'))
            elif change=='database-port':value['services']['mysql']['ports']=[dict(target=3306,published='3306')]
            elif change=='extra-service':value['services']['evil']={}
            else:value['services']['control']['image']='latest'
            with self.subTest(change=change),self.assertRaises(ValueError):
                U.validate_model(value,private_policy=P,data=F.DATA,cfg=CFG,images=IMAGES,docker_gid=995,compose_source=F.SOURCE_BYTES)
    def test_stale_private_id_refuses_before_mutation(self):
        c,t,io=controller();t.changed_private=True
        with self.assertRaises(ValueError):c.preflight()
        self.assertFalse(any('create'in a or 'start'in a for _,a in t.calls));self.assertEqual(io.events,[])
    def test_only_new_exact_ids_start_and_caddy_is_last(self):
        c,t,io=controller();c.preflight();c.create();result=c.start()
        starts=[a[-1]for tool,a in t.calls if tool=='docker'and a[2:4]==['container','start']]
        self.assertEqual(starts,[F.identifier('container'+n)for n in U.SERVICES])
        creates=[a[a.index('--progress')+2:]for tool,a in t.calls if tool=='compose'and 'create'in a]
        self.assertEqual(creates,[['create','--no-deps','--no-build','--pull','never','--no-recreate',*U.SERVICES]])
        self.assertEqual({n:result['containerIds'][n]for n in U.PRIVATE},prior()['containerIds'])
        self.assertFalse(result['installationComplete']);self.assertFalse(result['operationalTimersEnabled'])
    def test_unknown_create_cannot_be_replayed_or_started(self):
        c,t,io=controller();c.preflight();t.failure='unknown-create'
        with self.assertRaises(TimeoutError):c.create()
        count=len(t.calls)
        for method in(c.create,c.start,c.preflight):
            with self.assertRaises(ValueError):method()
        self.assertEqual(count,len(t.calls))
    def test_unknown_start_does_not_repeat_or_reach_caddy(self):
        c,t,io=controller();c.preflight();c.create();t.unknown_start='packager'
        with self.assertRaises(TimeoutError):c.start()
        count=len(t.calls)
        with self.assertRaises(ValueError):c.start()
        self.assertEqual(count,len(t.calls));self.assertNotIn('caddy',t.running)
    def test_lost_dependency_before_ingress_blocks_caddy(self):
        c,t,io=controller();c.preflight();c.create();t.fail_before_caddy=True
        with self.assertRaises(ValueError):c.start()
        self.assertNotIn('caddy',t.running)
    def test_readiness_deadline_stops_partial_start_without_restart(self):
        c,t,io=controller();now=[0.0];c.clock=lambda:now[0]
        c.sleep=lambda delay:now.__setitem__(0,now[0]+delay)
        c.preflight();c.create();t.unready='dependency-proxy'
        with self.assertRaisesRegex(ValueError,'timed out'):c.start()
        starts=[a for tool,a in t.calls if tool=='docker'and a[2:4]==['container','start']]
        self.assertEqual(len(starts),1);self.assertEqual(now[0],180)
        self.assertNotIn('caddy',t.running)
        with self.assertRaises(ValueError):c.start()
    def test_independent_observation_rejects_replaced_recorded_id(self):
        c,t,io=controller();c.preflight();c.create();result=c.start()
        fresh=C(io,t,Probe(t),data=F.DATA,source=F.SOURCE,cfg=CFG,images=IMAGES,compose_source=F.SOURCE_BYTES,
            tool_binding=F.TOOLS,private=prior(),clock=lambda:0)
        result['containerIds']['caddy']=F.identifier('replacement')
        with self.assertRaises(ValueError):fresh.observe(result)
        self.assertEqual(len([1 for tool,a in t.calls if tool=='compose'and 'create'in a]),1)
    def test_observation_does_not_create_start_or_enable(self):
        c,t,io=controller();c.preflight();c.create();result=c.start();t.calls.clear()
        fresh=C(io,t,Probe(t),data=F.DATA,source=F.SOURCE,cfg=CFG,images=IMAGES,compose_source=F.SOURCE_BYTES,
            tool_binding=F.TOOLS,private=prior(),clock=lambda:0)
        self.assertEqual(fresh.observe(result),result)
        self.assertFalse(any(any(v in a for v in('create','start','stop','rm','enable'))for _,a in t.calls))
    def test_worker_running_without_positive_health_is_not_ready(self):
        c,t,io=controller();c.preflight();c.create();t.running.add('worker');row=t.container('worker');row['State']['Health']={'Status':'starting'}
        self.assertFalse(c._ready('worker',row))
        row['State']['Health']={'Status':'unhealthy'}
        with self.assertRaises(ValueError):c._ready('worker',row)
    def test_quota_label_transition_cannot_hide_process_or_socket_replacement(self):
        saved=dict(pid=123,state={'MainPID':'123'},socketIdentity=list(range(9)),directoryIdentity=list(range(9)),publicStartupAllowed=False)
        current=copy.deepcopy(saved);current['socketIdentity'][8]+=1
        W.quota_service_binding(SimpleNamespace(require=U.require),saved,current)
        for key in('pid','socketIdentity'):
            other=copy.deepcopy(current)
            if key=='pid':other[key]=124
            else:other[key][1]+=1
            with self.assertRaises(ValueError):W.quota_service_binding(SimpleNamespace(require=U.require),saved,other)


class Producer(unittest.TestCase):
    def test_public_mode_is_company_selected_and_keeps_default_private(self):
        outputs={}
        for enabled in(False,True):
            with G.clean_modules():outputs[enabled]=G.B.assemble(ROOT,'a'*64,reader=G.reader,host_catalogs={'engine':G.catalog()},public_services=enabled)
        self.assertEqual(set(outputs[False]),set(outputs[True]))
        for enabled,records in outputs.items():
            tree=ast.parse(records['company-native-retention.py'])
            values={n.targets[0].id:ast.literal_eval(n.value)for n in tree.body if isinstance(n,ast.Assign)and isinstance(n.targets[0],ast.Name)and n.targets[0].id=='PUBLIC_SERVICES_ENABLED'}
            self.assertIs(values['PUBLIC_SERVICES_ENABLED'],enabled)
            guided=records['company-guided-private.sh'];companion=records['company-private-quota.sh']
            self.assertIn(b'--install-services'if enabled else b'--install-private',guided)
            self.assertNotIn(b'--install-private'if enabled else b'--install-services',guided)
            self.assertEqual(companion.count(b'install_lock_complete "$session"'),1)
            if enabled:
                self.assertIn(b'--recover-public-services',companion)
                self.assertIn(b'stages=8\\n',guided);self.assertNotIn(b'stages=7\\n',guided)
                self.assertLess(companion.index(b'_ci_step company-private-quota'),companion.index(b'_ci_step company-public-services'))
                self.assertLess(companion.index(b'_ci_step company-public-services'),companion.index(b'install_lock_complete "$session"'))
            else:self.assertNotIn(b'activate-public-services',companion)
            self.assertLessEqual(len(companion),32768);self.assertLessEqual(len(records['company-native-retention.py']),2*1024**2)
            self.assertNotIn(b'systemctl enable',companion);self.assertNotIn(b'installation.complete',companion)


class ProbeContracts(unittest.TestCase):
    def fixture(self):
        io=SimpleNamespace(check=lambda:None)
        helper=SimpleNamespace(Readiness=lambda *a,**k:None)
        probe=PR.readiness(P,helper)(io,None,CFG,clock=lambda:0)
        row={'NetworkSettings':{'Networks':{'autosoft_observability':{'IPAddress':'172.20.1.2'},
            'autosoft_dependency':{'IPAddress':'172.20.2.2'}}}}
        return probe,row
    def test_otel_probe_does_not_consume_unbounded_metrics(self):
        probe,row=self.fixture()
        with mock.patch.object(probe,'_http',return_value=(200,b''))as request:
            self.assertTrue(probe.ready('otel',row,deadline=8))
        self.assertEqual(request.call_args.kwargs,{'max_body':0})
        self.assertEqual(request.call_args.args[:4],('172.20.1.2',8889,'otel','/metrics'))
    def test_proxy_probe_requires_local_deny_without_external_lookup(self):
        probe,row=self.fixture()
        with mock.patch.object(probe,'_http',return_value=(403,b''))as request:
            self.assertTrue(probe.ready('dependency-proxy',row,deadline=8))
        self.assertEqual(request.call_args.kwargs,{'tls':False,'method':'CONNECT'})
        self.assertEqual(request.call_args.args[:4],('172.20.2.2',3128,'denied.invalid:444','denied.invalid:444'))
        with mock.patch.object(probe,'_http',return_value=(200,b'')),self.assertRaises(ValueError):
            probe.ready('dependency-proxy',row,deadline=8)
    def test_caddy_uses_only_loopback_and_exact_configured_names(self):
        probe,row=self.fixture();results=[(200,b'{"status":"ready","storage":"mysql","auth":"oidc"}'),
            (403,b''),(200,json.dumps({'issuer':CFG['auth_origin']+'/realms/platform'}).encode()),(200,b'apps')]
        with mock.patch.object(probe,'_http',side_effect=results)as request:
            self.assertTrue(probe.ready('caddy',row,deadline=8))
        self.assertEqual(len(request.call_args_list),4)
        self.assertTrue(all(call.args[:2]==('127.0.0.1',443)and call.kwargs=={'public':True}for call in request.call_args_list))
        self.assertEqual([call.args[2]for call in request.call_args_list],['admin.example.invalid','admin.example.invalid','auth.example.invalid','apps.example.invalid'])


if __name__=='__main__':unittest.main(verbosity=2)
