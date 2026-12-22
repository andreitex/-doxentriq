"""Finite renewal authority tests; no host files, native programs or sockets."""
import base64
import ast
from contextlib import contextmanager
import copy
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec)
    if sys.platform=='win32':
        with patch.dict(sys.modules,{'fcntl':SimpleNamespace()}):spec.loader.exec_module(module)
    else:spec.loader.exec_module(module)
    return module
R=load('refresh_contract',ROOT/'scripts/boot_binding_refresh.py')
T=load('boot_fixture',ROOT/'tests/test_company_boot_runtime.py');B=T.B


class Contract(unittest.TestCase):
    def test_complete_template_is_required_not_only_binding_comment(self):
        value,_=T.fixture();raw=B.unit(value)
        self.assertEqual(R.parse_unit(raw,value['dataDir'],value['installRoot']),value)
        for altered in(raw.replace(b'boot-start',b'start'),raw+b'ExecStart=/bin/true\n',raw.replace(b'RemainAfterExit=yes',b'RemainAfterExit=no')):
            with self.assertRaises(ValueError):R.parse_unit(altered,value['dataDir'],value['installRoot'])
    def test_duplicate_json_and_noncanonical_binding_refused(self):
        value,_=T.fixture();raw=B.unit(value);_,tail=raw.split(b'\n',1)
        for captured in(json.dumps(value).encode(),B.canonical(value).replace(b'"schemaVersion":1',b'"schemaVersion":1,"schemaVersion":1')):
            with self.assertRaises(ValueError):R.parse_unit(R.MARKER+base64.b64encode(captured)+b'\n'+tail,value['dataDir'],value['installRoot'])
    def test_only_certificate_pin_changes_and_original_is_preserved(self):
        value,_=T.fixture();saved=copy.deepcopy(value);new=R.candidate(B,value,b'renewed public certificate')
        self.assertEqual(value,saved);new['inputs'][R.PUBLIC]=saved['inputs'][R.PUBLIC];self.assertEqual(new,saved)
        for invalid in(b'',b'x'*65537,'certificate'):
            with self.assertRaises(ValueError):R.candidate(B,value,invalid)
    def test_unknown_authority_fields_are_not_adopted(self):
        value,_=T.fixture();value['extra']='new authority'
        with self.assertRaises(ValueError):R.candidate(B,value,b'new')
    def test_owner_policy_is_exact_rendered_path_not_generic_service_uid(self):
        self.assertEqual(R.ownership('/srv/data','/srv/data/public-tls/server.crt'),(10001,0o600))
        self.assertEqual(R.ownership('/srv/data','/srv/data/tls/mysql/mysql.key'),(999,0o600))
        self.assertEqual(R.ownership('/srv/data','/srv/data/tls/prometheus/prometheus.crt'),(65534,0o644))
        for path in('/srv/data/tls/mysql/other.key','/srv/data/public-tls/unlisted','/other/tls/mysql/mysql.key'):
            self.assertEqual(R.ownership('/srv/data',path),(0,None))
    def test_guarded_acme_refuses_before_lock_journal_or_tools(self):
        for mode in('route53','gcloud','cpanel'):
            renewal=R.Renewal.__new__(R.Renewal);renewal.cfg={'certificate_mode':mode}
            renewal.old=T.fixture()[0]
            renewal.lock=lambda:self.fail('preflight must not acquire effect lock')
            with self.assertRaisesRegex(ValueError,'no certificate changes'):renewal.begin()
    def test_malformed_existing_unit_never_enters_legacy_renewal(self):
        reader=SimpleNamespace(read=lambda *a:b'[Service]\nExecStart=/unexpected\n',close=lambda:None)
        with patch.object(R.os,'geteuid',return_value=0,create=True),patch.object(R.os.path,'lexists',side_effect=lambda p:p==R.UNIT),patch.object(R,'Held',return_value=reader):
            with self.assertRaises(ValueError):
                with R.certificate_renewal('/srv/data','/srv/install',{}):self.fail('legacy fallback entered')
    def test_missing_or_exact_legacy_unit_requires_a_legacy_installation(self):
        for recorded,layout in ((False,False),(False,True),(True,False),(True,True)):
            root=T.fixture()[0]['installRoot'] if recorded else '/srv/install'
            raw=('[Unit]\nDescription=Doxentriq platform\n'
                 'Requires=docker.service autosoft-quota.service srv-data-runtime-builds.mount\n'
                 'After=docker.service network-online.target autosoft-quota.service srv-data-runtime-builds.mount\n'
                 'RequiresMountsFor=/srv/data\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
                 f'ExecStart=/bin/bash {root}/scripts/autosoft.sh start\n'
                 f'ExecStop=/bin/bash {root}/scripts/autosoft.sh stop\n'
                 'TimeoutStartSec=600\n[Install]\nWantedBy=multi-user.target\n').encode()
            reader=SimpleNamespace(read=lambda *a:raw,close=lambda:None)
            for exists in (False,True):
                def present(path):
                    if path==R.UNIT:return exists
                    self.assertEqual(path,Path('/srv/data/company/host-releases'))
                    return layout
                with self.subTest(recorded=recorded,layout=layout,exists=exists), \
                     patch.object(R.os,'geteuid',return_value=0,create=True), \
                     patch.object(R.os.path,'lexists',side_effect=present),patch.object(R,'Held',return_value=reader):
                    if recorded or layout:
                        with self.assertRaises(ValueError):
                            with R.certificate_renewal('/srv/data',root,{}):self.fail('legacy fallback entered')
                    else:
                        with R.certificate_renewal('/srv/data',root,{}) as result:self.assertIsNone(result)
    def test_boot_stop_needs_no_readiness_inputs_or_probe(self):
        value,_=T.fixture();calls=[]
        @contextmanager
        def environment(v,read,check,*,readiness):
            calls.append(readiness);yield object(),object(),None
        with patch.object(B,'environment',environment),patch.object(B,'operate',return_value={'stopped':True})as operate:
            self.assertEqual(B.entry('boot-stop',value,lambda *_:self.fail('readiness read'),lambda:None),{'stopped':True})
            self.assertEqual(calls,[False]);self.assertIsNone(operate.call_args.args[-1])
    def test_pending_marker_blocks_start_before_transport_but_not_stop(self):
        value,_=T.fixture()
        with patch.object(B.os.path,'lexists',return_value=True),patch.object(B,'environment',side_effect=AssertionError('transport must not open')):
            with self.assertRaises(ValueError):B.entry('boot-start',value,None,None)
    def test_stop_still_refuses_changed_container_authority(self):
        h=T.Harness();h.rows['control']['HostConfig']['Privileged']=True
        with self.assertRaises(ValueError):h.operate('boot-stop')
        self.assertEqual(h.effects,[])


class Finish(unittest.TestCase):
    def fixture(self):
        old,rows=T.fixture();events=[];certificate=b'new certificate'
        for row in rows.values():row['State']['Status']='running'
        renewal=R.Renewal.__new__(R.Renewal);renewal.old=old;renewal.old_raw=B.unit(old);renewal.acme=None
        renewal.data=old['dataDir'];renewal.operation='operation-'+'a'*32;renewal.finished=False;renewal.ledger=7
        renewal.held=SimpleNamespace(read=lambda path,maximum:certificate if path.endswith('.crt')else b'private key')
        renewal.check=lambda:events.append('check');renewal.trust=lambda:b'private CA'
        @contextmanager
        def environment(*a,**kw):yield None,None,SimpleNamespace(ready=lambda *a,**kw:True)
        renewal.runtime=SimpleNamespace(validate=B.validate,unit=B.unit,environment=environment,observe=lambda *a,**kw:rows,ORDER=B.ORDER)
        renewal.write=lambda name,value:events.append((name,value))
        def lock():renewal.locked=True;events.append('lock')
        def unlock():renewal.locked=False;events.append('unlock')
        renewal.lock=lock;renewal.unlock=unlock
        renewal.replace_unit=lambda raw:events.append(('replace',raw))
        renewal.systemctl=lambda args:b'LoadState=loaded\nNeedDaemonReload=no\nFragmentPath=/etc/systemd/system/autosoft.service\nDropInPaths=\n'if args[0]=='show'else b''
        return renewal,events
    def test_actual_verification_precedes_only_unit_change_and_confirmation(self):
        renewal,events=self.fixture()
        with patch.object(R,'verify_certificate',side_effect=lambda *a:events.append('certificate-verified')or {'certificateSha256':'a'*64}),patch.object(R.os,'unlink')as unlink,patch.object(R.os,'fsync'):
            renewal.finish()
        self.assertTrue(renewal.finished);self.assertLess(events.index('certificate-verified'),next(i for i,e in enumerate(events)if isinstance(e,tuple)and e[0]=='replace'))
        self.assertLess(events.index('lock'),events.index('certificate-verified'));self.assertEqual(events[-1],'unlock')
        self.assertEqual(unlink.call_args.args,('pending.json',));self.assertEqual(unlink.call_args.kwargs,{'dir_fd':7})
        complete=next(e[1]for e in events if isinstance(e,tuple)and e[0]=='complete.json');self.assertFalse(complete['sourceAuthorityChanged'])
        self.assertNotIn('private key',str(events));self.assertNotIn('private CA',str(events))
    def test_bad_key_trust_or_tls_prevents_unit_replacement(self):
        renewal,events=self.fixture()
        with patch.object(R,'verify_certificate',side_effect=ValueError('bad TLS')),patch.object(R.os,'unlink')as unlink:
            with self.assertRaises(ValueError):renewal.finish()
        self.assertFalse(any(isinstance(e,tuple)and e[0]=='replace'for e in events));unlink.assert_not_called()


    def test_guarded_path_never_uses_legacy_run_compose_or_live_input_paths(self):
        tree=ast.parse((ROOT/'scripts/maintenance.py').read_bytes())
        original=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='Maintenance')
        methods=[n for n in original.body if isinstance(n,ast.FunctionDef)and n.name in('_certificates','renew_leaf')]
        source=ast.Module(body=[ast.ClassDef(name='Fixture',bases=[],keywords=[],body=methods,decorator_list=[])],type_ignores=[])
        scope={'subprocess':SimpleNamespace(run=lambda *a,**kw:self.fail('legacy subprocess')),'run':lambda *a,**kw:self.fail('legacy run')}
        exec(compile(ast.fix_missing_locations(source),'<exact maintenance methods>','exec'),scope)
        instance=scope['Fixture']();instance.data=Path('/srv/data');instance.cfg={'certificate_mode':'selfsigned'}
        instance.compose=lambda *a:self.fail('legacy compose');events=[]
        refresh=SimpleNamespace(expiring=lambda path:True,renew_leaf=lambda name:events.append(('leaf',name)),
            renew_public_selfsigned=lambda:events.append(('public',)),restart=lambda names:events.append(('restart',names)))
        with patch.dict(sys.modules,{'bootstrap':SimpleNamespace()}),patch('builtins.print'):
            instance._certificates('renew',refresh=refresh)
        self.assertEqual(len([e for e in events if e[0]=='leaf']),12)
        self.assertEqual(events[-1],('restart',[*R.LEAF_OWNERS,'caddy']))
    def test_unready_existing_service_prevents_unit_replacement(self):
        renewal,events=self.fixture()
        @contextmanager
        def environment(*a,**kw):yield None,None,SimpleNamespace(ready=lambda name,*a,**kw:name!='worker')
        renewal.runtime.environment=environment
        with patch.object(R,'verify_certificate',return_value={}),patch.object(R.os,'unlink')as unlink:
            with self.assertRaises(ValueError):renewal.finish()
        self.assertFalse(any(isinstance(e,tuple)and e[0]=='replace'for e in events));unlink.assert_not_called()
    def test_reload_failure_keeps_pending_and_never_replays_effect(self):
        renewal,events=self.fixture();renewal.systemctl=lambda args:(_ for _ in()).throw(OSError('uncertain reload'))
        with patch.object(R,'verify_certificate',return_value={}),patch.object(R.os,'unlink')as unlink:
            with self.assertRaises(OSError):renewal.finish()
        self.assertEqual(sum(isinstance(e,tuple)and e[0]=='replace'for e in events),1);self.assertFalse(renewal.finished);unlink.assert_not_called()
        self.assertEqual(events[-1],'unlock')
    def test_changed_authority_after_verify_prevents_commit(self):
        renewal,events=self.fixture();renewal.lock=lambda:(_ for _ in()).throw(ValueError('unit changed'))
        with patch.object(R,'verify_certificate',return_value={}),patch.object(R.os,'unlink')as unlink:
            with self.assertRaises(ValueError):renewal.finish()
        self.assertFalse(any(isinstance(e,tuple)and e[0]=='replace'for e in events));unlink.assert_not_called()
    def test_uncertain_recorded_restart_is_not_replayed_or_followed(self):
        renewal,events=self.fixture();renewal.sequence=0;calls=[]
        renewal.runtime.docker=lambda *a,**kw:calls.append(a[2])or(_ for _ in()).throw(TimeoutError('uncertain restart'))
        with self.assertRaises(TimeoutError):renewal.restart(['control','caddy'])
        self.assertEqual(calls,[['container','restart','--time','20',renewal.old['containers']['control']['id']]])
        self.assertEqual(sum(isinstance(e,tuple)and e[0].endswith('restart-intent.json')for e in events),1)
        self.assertFalse(any(isinstance(e,tuple)and e[0].endswith('restart-returned.json')for e in events))
        self.assertEqual(events[0],'lock');self.assertEqual(events[-1],'unlock')


if __name__=='__main__':unittest.main(verbosity=2)
