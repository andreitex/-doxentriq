"""Synthetic service handshakes only. No Docker executable, server, or installation needed."""
from contextlib import nullcontext, redirect_stdout, redirect_stderr
import base64
import importlib.util
import io
import os
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('owner_service_health', ROOT/'scripts/owner_service_health.py')
H = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(H)

CID = 'a'*64
IP = '172.24.0.5'
PASSWORD = base64.urlsafe_b64encode(bytes(range(32))).rstrip(b'=')
CA = b'synthetic installation CA'
MYSQL = b'platform@%\tplatform\nSsl_version\tTLSv1.3\n'
SECURE = b'1\t1\t1\t1\t1\t1\t1\n2\n1\n2\n1\n'
PING = b'-NOAUTH Authentication required.\r\n+OK\r\n+PONG\r\n'
REDIS = (PING + b'$125\r\n# Modules\r\nmodule:name=vectorset,ver=1,api=1,filters=0,usedby=[],using=[],'
         b'options=[handle-io-errors|handle-repl-async-load]\r\n\r\n')


def frame(method, body=b''):
    return struct.pack('!BHIHH', 1, 0, len(body)+4, 10, method) + body + b'\xce'


def amqp(mechanisms=b'PLAIN AMQPLAIN'):
    start = b'\x00\x09' + struct.pack('!II', 0, len(mechanisms)) + mechanisms + b'\0\0\0\x05en_US'
    return frame(10, start) + frame(30, struct.pack('!HIH', 128, 131072, 60)) + frame(41,b'\0') + frame(51)


class Health(unittest.TestCase):
    def setUp(self):
        if not hasattr(os, 'O_DIRECTORY'):
            self.enterContext(patch.object(os, 'O_DIRECTORY', 0, create=True))
        self.path = ROOT/'synthetic-volume/owner-configuration.cred'
        fd, writer = os.pipe()
        self.addCleanup(os.close, fd)
        self.addCleanup(os.close, writer)
        self.host = SimpleNamespace(lock_fd=fd, state={'proposal':{'data_dir':str(self.path.parent)}})
        self.engine = SimpleNamespace(HOST=SimpleNamespace(lstat=lambda:os.fstat(fd)), ENV={'LANG':'C'})
        self.runtime = SimpleNamespace(_DOCKER=('/usr/bin/docker','--host=unix:///run/docker.sock',
                                               '--config=/etc/autosoft/engine/client'), _output=Mock())
        self.inventory = SimpleNamespace(daemon=Mock(return_value=(12, {'inode':3})))
        self.guard = Mock(return_value=None)
        self.client = SimpleNamespace(check=Mock(return_value=IP))
        self.vault = SimpleNamespace(_directory=lambda p:nullcontext((p.parent,fd)), _mount=Mock())
        self.projection = SimpleNamespace(_open=Mock(side_effect=lambda *a:nullcontext(fd)), _identity=Mock(),
            _read=Mock(side_effect=lambda d,name,*a:CA if name=='ca.crt' else PASSWORD))
        self.socket = self.enterContext(patch.object(H.socket,'socket'))
        self.sock = self.socket.return_value
        self.sock.__enter__.return_value = self.sock
        self.context = self.enterContext(patch.object(H.ssl,'SSLContext'))
        self.ctx = self.context.return_value
        self.secure = self.ctx.wrap_socket.return_value.__enter__.return_value
        self.process = self.enterContext(patch.object(H.subprocess,'Popen'))
        self.probe = H.bind(self.path, self.vault, self.projection, self.client, self.host, self.engine,
                            self.inventory, self.guard, runtime=self.runtime)

    def serve(self, raw):
        incoming = io.BytesIO(raw)
        self.secure.recv.side_effect = lambda size:incoming.read(min(size,3))

    def refused(self, role='redis', cid=CID):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output), self.assertRaises(ValueError) as failed:
            self.probe(role, cid)
        self.assertEqual(output.getvalue(), '')
        self.assertIsNone(failed.exception.__context__)
        self.assertNotIn(PASSWORD.decode(), str(failed.exception))
        self.assertNotIn('synthetic', str(failed.exception))

    def check_tls(self, role, port):
        self.sock.connect.assert_called_once_with((IP, port))
        self.context.assert_called_once_with(H.ssl.PROTOCOL_TLS_CLIENT)
        self.assertEqual(self.ctx.minimum_version, H.ssl.TLSVersion.TLSv1_2)
        self.assertIs(self.ctx.hostname_checks_common_name, False)
        self.ctx.load_verify_locations.assert_called_once_with(cadata=CA.decode())
        self.ctx.wrap_socket.assert_called_once_with(self.sock, server_hostname=role)
        self.process.assert_not_called()
        self.client.check.assert_called_with(role, CID, running=True)

    def test_redis_first_listener_retry_then_verified_auth_ping_and_builtin_only(self):
        refused = MagicMock()
        refused.connect.side_effect = ConnectionRefusedError()
        self.socket.side_effect = [refused, self.sock]
        self.serve(REDIS)
        with patch.object(H.time,'sleep') as sleep:
            self.assertIsNone(self.probe('redis',CID))
        refused.close.assert_called_once()
        sleep.assert_called_once()
        self.check_tls('redis', 6379)
        calls = [c.args[0] for c in self.secure.sendall.call_args_list]
        self.assertEqual([x.split(b'\r\n')[2] for x in calls], [b'PING', b'AUTH', b'PING', b'INFO'])
        self.assertTrue(calls[3].endswith(b'$7\r\nmodules\r\n'))
        self.assertIn(b'platform\r\n$43\r\n' + PASSWORD, calls[1])
        self.assertEqual([c.args[1:4] for c in self.projection._read.call_args_list],
                         [('ca.crt',0,0o644),('redis-password',10001,0o600)]*2)

    def test_broker_authenticates_to_platform_and_never_opens_a_channel(self):
        self.serve(amqp())
        self.assertIsNone(self.probe('rabbitmq', CID))
        self.check_tls('rabbitmq',5671)
        hello, *frames = [c.args[0] for c in self.secure.sendall.call_args_list]
        self.assertEqual(hello, b'AMQP\0\0\x09\x01')
        self.assertEqual([struct.unpack('!HH',f[7:11]) for f in frames], [(10,k) for k in (11,31,40,50)])
        self.assertIn(b'\0platform\0'+PASSWORD,frames[0])
        self.assertEqual(frames[2][11:-1], b'\x08platform\0\0')

    def test_long_startup_rechecks_address_and_credentials_before_authentication(self):
        self.sock.connect.side_effect = ConnectionRefusedError()
        with patch.object(H, '_RECHECK', 0), patch.object(H.time, 'sleep'):
            self.client.check.side_effect = [IP, IP, '172.24.0.6']
            self.refused()
            self.client.check.side_effect = None
            other = base64.urlsafe_b64encode(bytes(reversed(range(32)))).rstrip(b'=')
            self.projection._read.side_effect = [CA, PASSWORD, CA, other]
            self.refused()
        self.assertEqual(self.socket.call_count, 2)
        self.ctx.wrap_socket.assert_not_called()
        self.secure.sendall.assert_not_called()

    def test_no_retry_after_auth_or_protocol_error(self):
        for role, raw in [('redis', b'+PONG\r\n'), ('redis', b'-NOAUTH required\r\n-ERR synthetic\r\n'),
                          ('redis', PING + b'$24\r\n# Modules\r\nmodule:name=x\r\n'),
                          ('redis', PING + b'$11\r\n# Modules\r\n\r\n'),
                          ('redis', REDIS.replace(b'ver=1', b'ver=2')),
                          ('redis', REDIS.replace(b'vectorset', b'untrusted')),
                          ('redis', REDIS.replace(b'$125', b'$140')[:-2] + b'module:name=x\r\n\r\n'),
                          ('redis', REDIS[:-2] + b'xx'),
                          ('redis', PING + b'$11\r\n# Modules\r\nxx'),
                          ('redis', b'x'*513), ('rabbitmq', amqp(b'PLAIN ANONYMOUS')),
                          ('rabbitmq', amqp()[:-1]), ('rabbitmq', struct.pack('!BHI',1,0,131073))]:
            self.socket.reset_mock()
            self.serve(raw)
            self.refused(role)
            self.assertEqual(self.socket.call_count,1)

    def test_mysql_socket_privilege_check_and_verified_platform_tls_with_stdin_only(self):
        inputs = []
        def execute(args, **options):
            source = options['stdin']
            inputs.append(os.read(source, 128) if source != H.subprocess.DEVNULL else None)
        self.process.side_effect = execute
        self.runtime._output.side_effect = [MYSQL, SECURE]
        self.assertIsNone(self.probe('mysql', CID))
        self.sock.connect.assert_called_once_with((IP,3306))
        self.assertEqual(inputs, [PASSWORD+b'\n',None])
        app, root = self.process.call_args_list
        self.assertIn('--ssl-mode=VERIFY_IDENTITY',app.args[0])
        self.assertIn('--ssl-ca=/etc/autosoft/tls/ca.crt',app.args[0])
        self.assertIn('--password',app.args[0])
        self.assertIn('--defaults-extra-file=/run/secrets/client.cnf',root.args[0])
        for call in (app,root):
            self.assertEqual(call.args[0][:4], [*self.runtime._DOCKER,'exec'])
            self.assertEqual(call.args[0][call.args[0].index(CID)+1], 'mysql')
            self.assertNotIn(PASSWORD.decode(),repr(call))
            self.assertIs(call.kwargs['shell'], False)
            self.assertEqual(call.kwargs['env'], self.engine.ENV)
            self.assertEqual(call.kwargs['pass_fds'], (self.host.lock_fd,))
            self.assertEqual(call.kwargs['stderr'], H.subprocess.DEVNULL)
            sql = call.args[0][-1].removeprefix('--execute=')
            self.assertTrue(all(x.strip().startswith(('SELECT ','SHOW ')) for x in sql.split(';') if x.strip()))
        self.assertTrue(all(c.args[1] == 1024 for c in self.runtime._output.call_args_list))

    def test_mysql_rejects_missing_encryption_tls_user_or_keyring(self):
        for bad in (MYSQL.replace(b'1.3',b'1.1'), MYSQL.replace(b'platform@%',b'other@%')):
            self.runtime._output.side_effect = [bad]
            self.refused('mysql')
        for i in range(len(SECURE)):
            if SECURE[i:i+1] in (b'1', b'2'):
                self.runtime._output.side_effect = [MYSQL,SECURE[:i]+b'0'+SECURE[i+1:]]
                self.refused('mysql')

    def test_unsafe_targets_untrusted_credentials_and_failed_guard_never_connect(self):
        for role, cid in [('unknown',CID),('mysql','--all'),('redis','0'*64)]:
            self.refused(role,cid)
        for ip in ('localhost','::1','127.0.0.1','169.254.169.254','203.0.113.1'):
            self.client.check.return_value = ip
            self.refused()
        self.client.check.return_value = IP
        self.projection._read.side_effect = [CA,CA,b'untrusted\ninput']
        self.refused('mysql')
        self.guard.side_effect = ValueError('synthetic '+PASSWORD.decode())
        self.refused()
        self.socket.assert_not_called()
        self.process.assert_not_called()

    def test_cert_failure_deadline_and_identity_drift_stop_before_password(self):
        with patch.object(H,'_LIMIT',0):
            self.refused()
        self.inventory.daemon.side_effect = [(12,{}),(13,{})]
        self.refused()
        self.inventory.daemon.side_effect = None
        self.socket.assert_not_called()
        self.ctx.wrap_socket.side_effect = H.ssl.SSLCertVerificationError('synthetic')
        self.refused()
        self.assertEqual(self.socket.call_count,1)
        self.secure.sendall.assert_not_called()


if __name__ == '__main__':
    unittest.main()
