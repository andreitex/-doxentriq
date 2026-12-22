"""Finite boot effects against recorded IDs; no Docker or host calls."""
import copy
from contextlib import redirect_stderr
import importlib.util
from io import StringIO
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name):
    p=ROOT/'deploy/installer'/(name+'.py');s=importlib.util.spec_from_file_location('boot_test_'+name,p)
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
B=load('company_boot_runtime')


def fixture():
    rows={};networks={n:format(i+30,'064x')for i,n in enumerate(('edge','database','cache','queue','identity','runtime','artifact','observability','outbound','ingress','dependency'))}
    for i,name in enumerate(B.ORDER):
        rows[name]=dict(Id=format(i+1,'064x'),Image='sha256:'+format(i+101,'064x'),
            Config={'Image':'registry.example/image@sha256:'+format(i+101,'064x'),'Labels':{'com.docker.compose.project':'autosoft','com.docker.compose.service':name}},
            HostConfig={'ReadonlyRootfs':True,'RestartPolicy':dict(Name='no'if name=='caddy'else'unless-stopped',MaximumRetryCount=0)},
            Mounts=[],NetworkSettings={'Networks':{'autosoft_edge':{'NetworkID':networks['edge'],'IPAddress':'10.0.0.2'}}},
            State={'Status':'exited','Running':False,'Dead':False,'Restarting':False,'StartedAt':'0001-01-01T00:00:00Z','Pid':0})
    value=dict(schemaVersion=1,dataDir='/srv/data',installRoot='/srv/data/company/host-releases/install-'+'a'*32,releaseSha256='b'*64,daemonId='test-daemon',
        containers={n:dict(id=r['Id'],imageId=r['Image'],stamp=B.stamp(r))for n,r in rows.items()},networkIds=networks,
        modules={n:dict(bytes=100,sha256='c'*64)for n in B.MODULES},
        tools={'docker':dict(path='/usr/bin/docker',bytes=100,sha256='d'*64),'compose':dict(path='/usr/libexec/docker/cli-plugins/docker-compose',bytes=100,sha256='e'*64)},
        inputs={n:dict(bytes=32,sha256='f'*64)for n in B.READS},
        configuration={'admin_origin':'https://admin.example','auth_origin':'https://auth.example','apps_base_url':'https://apps.example'})
    return value,rows


class Harness:
    def __init__(self):self.value,self.rows=fixture();self.effects=[];self.failure=None;self.unready=None;self.time=0;self.extra=None
    def check(self):pass
    def clock(self):self.time+=.00001;return self.time
    def sleep(self,n):self.time+=n
    def ready(self,name,row,deadline):return row['State']['Status']=='running'and name!=self.unready
    def run(self,tool,args,timeout):
        assert tool=='docker'and args[:2]==['--host','unix:///run/docker.sock'];args=args[2:]
        if args[:2]==['info','--format']:out={'ID':'test-daemon','DockerRootDir':'/srv/data/docker'}
        elif args[:2]==['container','ls']:
            ids=[r['Id']for r in self.rows.values()]+([self.extra]if self.extra else[])
            return SimpleNamespace(returncode=0,stdout=('\n'.join(ids)+'\n').encode())
        elif args[:2]==['container','inspect']:out=[next(r for r in self.rows.values()if r['Id']==args[2])]
        elif args[:2]==['image','inspect']:out=[{'Id':args[2]}]
        elif args[:2]in (['container','start'],['container','stop']):
            assert args[:2]==['container','start']and len(args)==3 or args[:4]==['container','stop','--time','20']and len(args)==5
            row=next(r for r in self.rows.values()if r['Id']==args[-1]);name=row['Config']['Labels']['com.docker.compose.service'];self.effects.append((args[1],name))
            if self.failure==name:raise TimeoutError('uncertain native command')
            row['State']['Status']='running'if args[1]=='start'else'exited';row['State']['Running']=args[1]=='start'
            row['State']['Restarting']=False
            if args[1]=='start':row['State'].update(StartedAt='2026-01-02T03:04:05.123Z',Pid=101)
            else:row['State']['Pid']=0
            return SimpleNamespace(returncode=0,stdout=(row['Id']+'\n').encode())
        else:raise AssertionError('undeclared effect '+repr(args))
        return SimpleNamespace(returncode=0,stdout=json.dumps(out).encode())
    def operate(self,mode='boot-start'):return B.operate(mode,self.value,self,self,self,clock=self.clock,sleep=self.sleep)


class Runtime(unittest.TestCase):
    def failed_boot(self,h,*,original=None,confirmed=False):
        output=StringIO()
        with redirect_stderr(output),self.assertRaises(ValueError)as raised:h.operate()
        if original is not None:self.assertIs(raised.exception,original)
        details=output.getvalue()+' '.join(getattr(raised.exception,'__notes__',[]))
        self.assertIn('confirmed stopped'if confirmed else'HTTPS may still be public',details)
    def test_failed_listener_tls_or_final_dependency_probe_closes_only_new_ingress(self):
        for failed in ('caddy','worker'):
            h=Harness();failure=ValueError('fixture readiness rejected')
            def reject(name,row,deadline):
                if name==failed and h.rows['caddy']['State']['Running']:raise failure
                return True
            h.ready=reject
            with self.subTest(failed=failed):
                self.failed_boot(h,original=failure,confirmed=True)
                self.assertEqual(h.effects,[('start',n)for n in B.ORDER]+[('stop','caddy')])
                self.assertFalse(h.rows['caddy']['State']['Running'])
    def test_ingress_timeout_has_one_bounded_shutdown(self):
        h=Harness();h.unready='caddy'
        self.failed_boot(h,confirmed=True)
        self.assertEqual(h.effects[-2:],[('start','caddy'),('stop','caddy')])
        self.assertLess(h.time,200)
    def test_listener_started_during_final_dependency_probe_is_not_adopted(self):
        h=Harness()
        for name in B.ORDER[:-1]:h.rows[name]['State'].update(Status='running',Running=True)
        workers=[]
        def intervene(name,row,deadline):
            if name=='worker':
                workers.append(name)
                if len(workers)==2:h.rows['caddy']['State'].update(Status='running',Running=True)
            return True
        h.ready=intervene
        with self.assertRaises(ValueError):h.operate()
        self.assertEqual(h.effects,[])
    def test_already_running_listener_failing_tls_is_never_stopped(self):
        h=Harness();h.unready='caddy'
        for row in h.rows.values():row['State'].update(Status='running',Running=True)
        with self.assertRaises(ValueError):h.operate()
        self.assertEqual(h.effects,[])
    def test_uncertain_ingress_start_has_no_cleanup_or_replay(self):
        for reply in ('timeout','wrong-id'):
            h=Harness();native=h.run
            def uncertain(tool,args,timeout):
                result=native(tool,args,timeout)
                if h.effects[-1:]==[('start','caddy')]:
                    if reply=='timeout':raise TimeoutError('no acknowledgement')
                    result.stdout=b'wrong-id\n'
                return result
            h.run=uncertain
            output=StringIO()
            with self.subTest(reply=reply),redirect_stderr(output),self.assertRaises(TimeoutError if reply=='timeout'else ValueError)as raised:
                h.operate()
            details=output.getvalue()+' '.join(getattr(raised.exception,'__notes__',[]))
            self.assertIn('HTTPS may still be public',details)
            self.assertNotIn('confirmed stopped',details)
            self.assertTrue(h.rows['caddy']['State']['Running'])
            self.assertEqual(h.effects,[('start',n)for n in B.ORDER])
    def test_cleanup_refuses_changed_binding_or_another_run_of_the_same_id(self):
        for change in ('id','image','policy','pid','started','extra','held'):
            h=Harness();failure=ValueError('fixture TLS failure')
            def reject(name,row,deadline):
                if name!='caddy':return True
                actual=h.rows['caddy']
                if change=='id':actual['Id']='f'*64
                elif change=='image':actual['Image']='sha256:'+'f'*64
                elif change=='policy':actual['HostConfig']['Privileged']=True
                elif change=='pid':actual['State']['Pid']+=1
                elif change=='started':actual['State']['StartedAt']='2026-01-02T04:04:05Z'
                elif change=='extra':h.extra='f'*64
                else:
                    def refused():raise ValueError('held authority lost')
                    h.check=refused
                raise failure
            h.ready=reject
            with self.subTest(change=change):
                self.failed_boot(h,original=failure)
                self.assertEqual(h.effects,[('start',n)for n in B.ORDER])
    def test_cleanup_rechecks_process_after_last_inventory_read(self):
        h=Harness();failure=ValueError('fixture TLS failure');native=h.run
        def intervene(tool,args,timeout):
            result=native(tool,args,timeout)
            if args[2:]==['image','inspect',h.rows['caddy']['Image']]:
                h.rows['caddy']['State']['Pid']+=1
            return result
        def reject(name,row,deadline):
            if name!='caddy':return True
            h.run=intervene
            raise failure
        h.ready=reject
        self.failed_boot(h,original=failure)
        self.assertEqual(h.effects,[('start',n)for n in B.ORDER])
    def test_cleanup_never_retries_uncertain_stop_or_assumes_success_without_readback(self):
        for condition in ('timeout','still-running','already-exited'):
            h=Harness();failure=ValueError('fixture TLS failure');native=h.run
            def reject(name,row,deadline):
                if name!='caddy':return True
                if condition=='timeout':h.failure='caddy'
                if condition=='already-exited':h.rows['caddy']['State'].update(Status='exited',Running=False,Pid=0)
                raise failure
            def run(tool,args,timeout):
                result=native(tool,args,timeout)
                if condition=='still-running'and args[2:4]==['container','stop']:
                    h.rows['caddy']['State'].update(Status='running',Running=True,Pid=101)
                return result
            h.ready=reject;h.run=run
            with self.subTest(condition=condition):
                self.failed_boot(h,original=failure,confirmed=condition=='already-exited')
                self.assertEqual(h.effects,[('start',n)for n in B.ORDER]+([]if condition=='already-exited'else[('stop','caddy')]))
    def test_boot_binding_refuses_a_late_change_to_the_listener_policy(self):
        value,rows=fixture()
        component=dict(containerIds={n:r['Id']for n,r in rows.items()},imageIds={n:r['Image']for n,r in rows.items()},
            networkIds=value['networkIds'],daemonId=value['daemonId'])
        def bind():
            return B.binding(None,component,rows,data=value['dataDir'],root=value['installRoot'],release=value['releaseSha256'],
                cfg=value['configuration'],tool_pins=value['tools'],source_files={'deploy/installer/'+f:b'fixture'for f in B.MODULES.values()},
                io=SimpleNamespace(read=lambda name:b'test input'))
        self.assertEqual(bind()['containers'],value['containers'])
        rows['caddy']['HostConfig']['RestartPolicy']['Name']='unless-stopped'
        with self.assertRaises(ValueError):bind()
    def test_unsafe_recorded_ingress_policy_blocks_start_but_preserves_exact_stop(self):
        for policy in ('unless-stopped','always','on-failure',None):
            with self.subTest(policy=policy):
                h=Harness();row=h.rows['caddy']
                if policy is None:del row['HostConfig']['RestartPolicy']
                else:row['HostConfig']['RestartPolicy']['Name']=policy
                # Even a matching retained stamp must not grant unsafe startup.
                h.value['containers']['caddy']['stamp']=B.stamp(row)
                with self.assertRaises(ValueError):h.operate()
                self.assertEqual(h.effects,[])
                row['State'].update(Status='running',Running=True)
                h.operate('boot-stop');self.assertEqual(h.effects,[('stop','caddy')])
    def test_live_ingress_refuses_repair_of_partial_or_unhealthy_dependencies(self):
        for partial in (True,False):
            h=Harness()
            for name,row in h.rows.items():
                if not partial or name!='worker':row['State'].update(Status='running',Running=True)
            if not partial:h.unready='worker'
            with self.assertRaises(ValueError):h.operate()
            self.assertEqual(h.effects,[])
    def test_repeated_fully_healthy_start_only_checks_readiness(self):
        h=Harness()
        for row in h.rows.values():row['State'].update(Status='running',Running=True)
        result=h.operate();self.assertEqual(h.effects,[])
        self.assertFalse(result['gracefulOrderVerified'])
    def test_restored_dependencies_are_probed_without_restarting_them(self):
        for failing in (False,True):
            h=Harness()
            for name in B.ORDER[:-1]:h.rows[name]['State'].update(Status='running',Running=True)
            if failing:
                h.unready='worker'
                with self.assertRaises(ValueError):h.operate()
                self.assertEqual(h.effects,[])
            else:
                h.operate();self.assertEqual(h.effects,[('start','caddy')])
    def test_ingress_appearing_during_dependency_start_blocks_further_effects(self):
        h=Harness();ready=h.ready
        def unexpected_ingress(name,row,deadline):
            if name=='mysql':h.rows['caddy']['State'].update(Status='running',Running=True)
            return ready(name,row,deadline)
        h.ready=unexpected_ingress
        with self.assertRaises(ValueError):h.operate()
        self.assertEqual(h.effects,[('start','mysql')])
    def test_exact_order_and_caddy_last_without_creating_containers(self):
        h=Harness();r=h.operate();self.assertEqual(h.effects,[('start',n)for n in B.ORDER]);self.assertFalse(r['created']);self.assertFalse(r['abnormalBootIngressIsolation'])
    def test_graceful_stop_is_exact_reverse_set(self):
        h=Harness()
        for r in h.rows.values():r['State']['Status']='running'
        h.operate('boot-stop');self.assertEqual(h.effects,[('stop',n)for n in reversed(B.ORDER)])
    def test_recorded_restart_loop_can_be_stopped_but_not_started(self):
        h=Harness()
        for r in h.rows.values():r['State']['Status']='running'
        h.rows['worker']['State'].update(Status='restarting',Restarting=True)
        with self.assertRaises(ValueError):h.operate()
        self.assertEqual(h.effects,[])
        h.operate('boot-stop');self.assertEqual(h.effects[:2],[('stop','caddy'),('stop','worker')])
    def test_created_and_already_stopped_containers_need_no_stop_effect(self):
        h=Harness();h.rows['worker']['State']['Status']='created'
        h.operate('boot-stop');self.assertEqual(h.effects,[])
        self.assertEqual(h.rows['worker']['State']['Status'],'created')
    def test_missing_platform_service_refuses_before_mutation(self):
        h=Harness();h.rows.pop('control')
        with self.assertRaises(ValueError):h.operate()
        self.assertEqual(h.effects,[])
    def test_replaced_id_or_image_or_host_permissions_refuse(self):
        for field in ('Id','Image','HostConfig'):
            h=Harness();h.rows['control'][field]='f'*64 if field!='HostConfig'else{'Privileged':True}
            with self.assertRaises((ValueError,StopIteration)):h.operate()
            self.assertEqual(h.effects,[])
    def test_additional_platform_container_refused(self):
        h=Harness();h.extra='f'*64
        with self.assertRaises(ValueError):h.operate()
        self.assertEqual(h.effects,[])
    def test_worker_unready_prevents_caddy_start(self):
        h=Harness();h.unready='worker'
        with self.assertRaises(ValueError):h.operate()
        self.assertNotIn(('start','caddy'),h.effects);self.assertEqual(h.effects[-1],('start','worker'))
    def test_uncertain_start_never_retries_or_continues(self):
        h=Harness();h.failure='broker'
        with self.assertRaises(TimeoutError):h.operate()
        self.assertEqual(h.effects.count(('start','broker')),1);self.assertNotIn(('start','control'),h.effects)
    def test_network_identity_changes_refuse_but_ips_can_change(self):
        h=Harness();h.rows['control']['NetworkSettings']['Networks']['autosoft_edge']['NetworkID']='f'*64
        with self.assertRaises(ValueError):h.operate()
        h=Harness();h.rows['control']['NetworkSettings']['Networks']['autosoft_edge']['IPAddress']='10.0.0.5';h.operate()
    def test_unknown_fields_and_command_injection_refused(self):
        for mutate in (lambda v:v.update(extra='unexpected'),lambda v:v.update(installRoot='/srv/data\nExecStart=/bin/false'),
                       lambda v:v['configuration'].update(admin_origin='https://admin.example\nother'),lambda v:v['containers']['caddy'].update(extra=True)):
            v,_=fixture();mutate(v)
            with self.assertRaises(ValueError):B.unit(v)
    def test_unit_has_only_fixed_effects_and_dependencies(self):
        v,_=fixture();raw=B.unit(v)
        self.assertEqual(raw.count(b'ExecStart='),1);self.assertEqual(raw.count(b'ExecStop='),1)
        self.assertIn(b'boot-start\n',raw);self.assertIn(b'boot-stop\n',raw);self.assertNotIn(b'timer',raw)
        self.assertIn(b'Requires=docker.service autosoft-quota.service srv-data-runtime-builds.mount\n',raw)

if __name__=='__main__':unittest.main(verbosity=2)
