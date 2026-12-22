"""Finite command effects with simulated daemon replies; no native operations."""
import copy
import importlib.util
from pathlib import Path
from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
F=load('acme_commands_fixture','tests/test_company_acme_profile.py')
C=load('acme_commands','deploy/installer/company_acme_commands.py')
S=load('acme_storage_commands','deploy/installer/company_acme_storage.py')

class Transport:
    def __init__(self):self.calls=[];self.answers=[];self.selinux=False
    def check(self):pass
    def run(self,name,args,timeout):
        self.calls.append((name,args,timeout))
        answer=self.answers.pop(0)
        if isinstance(answer,BaseException):raise answer
        return SimpleNamespace(returncode=0,stdout=answer,stderr=b'')

class Commands(unittest.TestCase):
    def setup_case(self):
        contract,argv,config,value=F.fixture();contract['image']['configSha256']=F.A.sha(F.A.canonical(config))
        network=F.F.fixture()['network_observation'];transport=Transport()
        @contextmanager
        def abort():yield transport
        obj=C.Commands(transport=transport,host=SimpleNamespace(check=lambda:None),authority=F.A,profile=F.P,
            storage=S,contract=contract,image_config=config,network=network,data=F.DATA,operation=F.OP,argv=argv,
            check_authority=lambda:None,abort_transport=abort,clock=lambda:100,pause=lambda _:None)
        return obj,transport,contract,value,network
    def test_exact_image_and_network_admission_precedes_create(self):
        obj,t,c,row,network=self.setup_case()
        image=dict(Id=c['image']['id'],Os='linux',Architecture='amd64',Config=obj.image_config,RepoDigests=[c['image']['reference']])
        t.answers=[F.A.canonical([network]),F.A.canonical([image]),b'',F.A.canonical([network]),b'1'*64+b'\n']
        obj.admit(c,F.EFFECT)
        identifier=obj.create(c,{'path':obj.path+'/mount/state','backingBytes':S.SIZE},F.EFFECT)
        self.assertEqual(identifier,'1'*64);self.assertEqual(t.calls[-1][1][2:4],['container','create'])
        self.assertIn('--pull=never',t.calls[-1][1])
        with self.assertRaises(ValueError):obj.create(c,{'path':obj.path+'/mount/state','backingBytes':S.SIZE},F.EFFECT)
        self.assertEqual(len(t.calls),5)
    def test_existing_name_or_wrong_image_refuses_create(self):
        for wrong in ('image','name'):
            obj,t,c,row,n=self.setup_case();image=dict(Id=c['image']['id'],Os='linux',Architecture='amd64',Config=obj.image_config,RepoDigests=[c['image']['reference']])
            if wrong=='image':image['Id']='sha256:'+'0'*64
            t.answers=[F.A.canonical([n]),F.A.canonical([image]),b'1'*64+b'\n']
            with self.assertRaises(ValueError):obj.admit(c,F.EFFECT)
            self.assertFalse(any('create'in args for _,args,_ in t.calls))
    def test_network_change_or_other_new_endpoint_is_not_adopted(self):
        for change in ('endpoint','subnet','id'):
            obj,t,c,row,n=self.setup_case();changed=copy.deepcopy(n)
            if change=='endpoint':changed['Containers']['2'*64]={'Name':'other'}
            elif change=='subnet':changed['IPAM']['Config'][0]['Subnet']='172.19.0.0/16'
            else:changed['Id']='0'*64
            t.answers=[F.A.canonical([changed])]
            with self.assertRaises(ValueError):obj._network()
    def test_only_exact_owned_endpoint_is_tolerated(self):
        obj,t,c,row,n=self.setup_case();obj.identifier='1'*64
        changed=copy.deepcopy(n);changed['Containers'][obj.identifier]={'Name':'doxentriq-acme-'+F.OP}
        t.answers=[F.A.canonical([changed])];obj._network();self.assertEqual(obj.network,n)
        changed['Containers'][obj.identifier]['Name']='unrelated';t.answers=[F.A.canonical([changed])]
        with self.assertRaises(ValueError):obj._network()
    def test_ambiguous_start_is_spent_and_cannot_replay(self):
        obj,t,c,row,n=self.setup_case();obj.identifier='1'*64;obj.effect=F.EFFECT;t.answers=[TimeoutError('lost result')]
        with self.assertRaises(TimeoutError):obj.start_once(obj.identifier,maximum_seconds=600)
        with self.assertRaises(ValueError):obj.start_once(obj.identifier,maximum_seconds=600)
        self.assertEqual(len(t.calls),1);self.assertTrue(obj.started)
    def test_stopped_readback_is_required_before_remove(self):
        obj,t,c,row,n=self.setup_case();obj.identifier='1'*64;obj.effect=F.EFFECT
        row['State'].update(Status='running',Pid=22,Running=True);t.answers=[F.A.canonical([row])]
        with self.assertRaises(ValueError):obj.remove_stopped(obj.identifier,c,None,F.EFFECT)
        self.assertEqual(len(t.calls),1)
    def test_abort_stops_only_exact_profile_and_retains_container(self):
        obj,t,c,row,n=self.setup_case();obj.identifier='1'*64;obj.effect=F.EFFECT;obj.started=True
        running=copy.deepcopy(row);running['State'].update(Status='running',Pid=22,Running=True)
        row['State']['Status']='exited'
        t.answers=[F.A.canonical([running]),b'1'*64+b'\n',F.A.canonical([row])]
        self.assertTrue(obj.stop_owned_on_failure(obj.identifier,c,F.EFFECT))
        self.assertEqual(t.calls[1][1][-4:],['stop','--timeout','5',obj.identifier])
        self.assertFalse(any('rm'in args for _,args,_ in t.calls))
    def test_storage_order_is_finite_and_lost_effect_cannot_replay(self):
        obj,t,c,row,n=self.setup_case();obj.effect=F.EFFECT
        args=['--find','--show','--nooverlap','--sizelimit',str(S.SIZE),'--',obj.path+'/state.xfs']
        t.answers=[TimeoutError('lost loop')]
        with self.assertRaises(TimeoutError):obj.run_storage('losetup',args,30)
        with self.assertRaises(ValueError):obj.run_storage('losetup',args,30)
        self.assertEqual(obj.storage_step,'uncertain');self.assertEqual(len(t.calls),1)
    def test_unmount_cannot_precede_exact_container_removal(self):
        obj,t,c,row,n=self.setup_case();obj.effect=F.EFFECT;obj.storage_step='mounted'
        with self.assertRaises(ValueError):obj.run_storage('umount',['--',obj.path+'/mount'],30)
        self.assertEqual(t.calls,[])
    def test_duplicate_json_keys_and_nonfinite_data_refused(self):
        for raw in (b'{"Id":"one","Id":"two"}',b'{"value":NaN}'):
            with self.assertRaises(ValueError):C.object_data(raw)
    def test_package_only_transport_subclass_has_five_exact_roles(self):
        tools=load('acme_commands_tools','deploy/installer/company_acme_tools.py')
        base=SimpleNamespace(NativeTransport=type('Base',(),{}))
        selected=C.transport_class(base,tools)
        self.assertEqual(selected.allowed,{'docker':{'/usr/bin/docker'},'mount':{'/usr/bin/mount'},
            'umount':{'/usr/bin/umount'},'losetup':{'/usr/sbin/losetup'},'mkfs.xfs':{'/usr/sbin/mkfs.xfs'}})
    def test_storage_close_releases_loop_descriptor_before_absence_proof(self):
        events=[];w=S.Workspace.__new__(S.Workspace)
        w.mounted=True;w.exported={'one':{'sha256':'a'}};w.export_ready=True;w.mount={'same':True};w.path='/owned'
        w.loop='/dev/loop7';w.loopfd=77;w.file_identity=(1,2);w.directory=88;w.backing=99
        w.check=lambda:None;w.loop_proof=lambda:None;w._refresh=lambda:None;w.record=lambda *args:None
        def absent(*args):events.append('absent');self.assertIsNone(w.loopfd);return True
        w.native=SimpleNamespace(mount_proof=lambda *a:w.mount,run_storage=lambda *a:events.append(a[0]),
            mount_absent=lambda *a:True,loop_absent=absent)
        with mock.patch.object(S.os,'close',lambda fd:events.append(('close',fd))),mock.patch.object(S.os,'fsync',lambda fd:None),mock.patch.object(S.os,'unlink',lambda *a,**k:None):
            w.close_success(w.exported)
        self.assertLess(events.index(('close',77)),events.index('absent'));self.assertTrue(w.closed)
    def test_storage_failed_absence_retains_backing_image(self):
        w=S.Workspace.__new__(S.Workspace);w.mounted=True;w.exported={'one':{}};w.export_ready=True;w.mount={};w.path='/owned'
        w.loop='/dev/loop7';w.loopfd=77;w.file_identity=(1,2);w.directory=88;w.backing=99
        w.check=lambda:None;w.loop_proof=lambda:None;w.record=lambda *args:None
        w.native=SimpleNamespace(mount_proof=lambda *a:w.mount,run_storage=lambda *a:None,mount_absent=lambda *a:True,loop_absent=lambda *a:False)
        with mock.patch.object(S.os,'close'),mock.patch.object(S.os,'unlink')as unlink:
            with self.assertRaises(ValueError):w.close_success(w.exported)
            unlink.assert_not_called();self.assertEqual(w.backing,99)

if __name__=='__main__':unittest.main(verbosity=2)
