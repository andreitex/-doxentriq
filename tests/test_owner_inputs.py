"""Offline tests for protected owner input collection. No real credentials or services."""
from contextlib import redirect_stderr, redirect_stdout
import copy
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
import warnings


HERE = Path(__file__).resolve().parent
MODULE = (HERE.parent / 'scripts' if HERE.name == 'tests' else HERE) / 'owner_inputs.py'
spec = importlib.util.spec_from_file_location('owner_inputs', MODULE)
inputs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inputs)
KEY = 'dummy-' + 'x' * 24
POOL = '10.214.0.0/20'
SIMPLE = ['https://admin.fixture.internal', 'https://apps.fixture.internal', '', '', '',
          '2', '30', '', POOL, '', '']


class Quota:
    @staticmethod
    def app_network_pool(text):
        if text != POOL:
            raise ValueError('bad network value ' + text)
        return ipaddress.ip_network(text)


class TTY(io.StringIO):
    def isatty(self):
        return True


def account():
    return dict(type='service_account', project_id='dummy-project', private_key_id='1' * 40,
                private_key='-----BEGIN ' + 'PRIVATE KEY-----\n' + ('A' * 64 + '\n') * 24 +
                            '-----END ' + 'PRIVATE KEY-----\n',
                client_email='fixture@dummy-project.iam.gserviceaccount.com', client_id='123456789012345678901',
                auth_uri='https://accounts.google.com/o/oauth2/auth', token_uri='https://oauth2.googleapis.com/token',
                auth_provider_x509_cert_url='https://www.googleapis.com/oauth2/v1/certs',
                client_x509_cert_url='https://www.googleapis.com/robot/v1/metadata/x509/fixture%40dummy-project.iam.gserviceaccount.com',
                universe_domain='googleapis.com')


class Questionnaire(unittest.TestCase):
    def collect(self, answers=SIMPLE, hidden=(KEY, '')):
        dst = TTY()
        with patch.object(sys, 'stdin', TTY('\n'.join(answers) + '\n')), redirect_stderr(dst), \
                redirect_stdout(io.StringIO()) as out, patch.object(inputs.getpass, 'getpass', side_effect=hidden) as get:
            result = inputs.collect(Quota)
            self.assertEqual(get.call_count, len(hidden))
            self.assertEqual(out.getvalue(), '')
            self.assertNotIn(KEY, dst.getvalue())
        self.assertNotIn(KEY, json.dumps(result[0]))
        inputs.validate(*json.loads(json.dumps(result)), Quota)
        return result

    def reject(self, result, index, **changes):
        amended = copy.deepcopy(result)
        amended[index].update(changes)
        with self.assertRaises(ValueError) as error:
            inputs.validate(*amended, Quota)
        self.assertNotIn(KEY, str(error.exception))

    def test_minimal_roundtrip_and_retry(self):
        settings, secrets = self.collect()
        self.assertEqual(settings['auth_origin'], 'https://auth.apps.fixture.internal')
        self.assertEqual(settings['monthly_budget_usd'], '30')
        self.assertEqual(set(secrets), {'openai_key', 'anthropic_key'})
        self.assertEqual(secrets['openai_key'], KEY)
        self.assertEqual(secrets['anthropic_key'], '')
        self.assertEqual(self.collect(['https://' + KEY + '@invalid.invalid', *SIMPLE], ('', '', KEY, '')),
                         (settings, secrets))
        self.assertEqual(self.collect(['https://ADMIN.fixture.internal:443/', *SIMPLE[1:]], ('', KEY))[0], settings)

    def test_strict_settings(self):
        result = self.collect()
        for key, values in {
            'admin_origin':['https://apps.fixture.internal', 'https://admin.apps.fixture.internal',
                            'http://example.test', 'https://bad-.test', 'https://127.0.0.1',
                            'https://admin.test:5678', 'https://a.example?x=1', 'https://example.test\n'],
            'auth_origin':['https://apps.fixture.internal', 'https://auth.other.internal',
                           'https://auth.foo.apps.fixture.internal', 'https://x@auth.apps.fixture.internal'],
            'sso':['invalid', 'microsoft', 'both'], 'certificate_mode':['acme', 'gcloud'],
            'timezone':['../UTC','Etc/Unreal'], 'backup_directory':['../archive', '/mnt/../etc', '/', '/mnt/a//b'],
            'job_budget_usd':['NaN', '1e100', '0', '-0.01', '0.0000001', '31', 2, True, None, {}],
            'monthly_budget_usd':['1','1_000','Infinity'], 'app_network_pool':['10.0.0.0/8',KEY],
            'notification_email':['foo@example', 'bad\r\nBCC: x@y.z'],
            'openai_key':[KEY], 'unknown':[False],
        }.items():
            for value in values:
                with self.subTest(field=key):
                    self.reject(result, 0, **{key:value})
        for bad in ('', '1', KEY + '\n', 'x'*4096, None, [], {}, 1):
            self.reject(result, 1, openai_key=bad)
        self.reject(result, 1, smtp_username=KEY)
        for pos, part in enumerate(result):
            for name in part:
                altered = copy.deepcopy(result)
                del altered[pos][name]
                with self.assertRaises(ValueError):
                    inputs.validate(*altered, Quota)

    def test_reserved_identity_and_private_ca_common_name(self):
        limit = 'https://' + 'a' * 52 + '.example.com'
        longer = 'https://' + 'b' * 53 + '.example.com'
        self.assertEqual(len(limit[8:]), 64)
        result = self.collect([limit, *SIMPLE[1:]])
        self.reject(result, 0, admin_origin=longer)
        for label in ('app', 'preview', 'login'):
            self.reject(result, 0, auth_origin='https://' + label + '.apps.fixture.internal')
        retried = self.collect([longer, SIMPLE[1], 'https://preview.apps.fixture.internal', '', '',
                                limit, *SIMPLE[4:]])
        self.assertEqual(result, retried)
        public = self.collect([longer, *SIMPLE[1:3], 'gcloud', 'ops@example.test', *SIMPLE[4:]],
                              [json.dumps(account()), KEY, ''])
        self.assertEqual(public[0]['admin_origin'], longer)

    def test_sso_smtp_and_route53(self):
        tenant = '11111111-2222-4333-a444-555555555555'
        values = [*SIMPLE[:3], 'route53', 'ops@example.test', 'both', tenant, tenant,
                  'example.test', '1234567890-abcdefghijkl.apps.googleusercontent.com', '2.50',
                  '30', 'UTC', POOL, '/mnt/archive', 'ops@example.test', 'smtp.example.test',
                  '', 'reports@example.test']
        hidden = ['A'*20,'B'*40,'eu-west-1','Z1234567890',KEY,KEY,KEY,KEY,KEY,'']
        result = self.collect(values, hidden)
        self.assertEqual(result[0]['smtp_port'], 587)
        self.assertEqual(result[0]['sso_scopes'], 'openid profile email')
        for change in (dict(microsoft_tenant='common'), dict(google_domain='*.customer.test'),
                       dict(google_client_id='invalid'), dict(sso_scopes='openid mail.read'),
                       dict(smtp_port=True), dict(smtp_port=65536), dict(smtp_host='x/path')):
            self.reject(result, 0, **change)
        for name in ('google_client_secret', 'microsoft_client_secret'):
            self.reject(result, 1, **{name: KEY + '${EXAMPLE}'})
            inputs.validate(result[0], {**result[1], name: KEY + '$literal'}, Quota)
        for name in ('google_client_secret','microsoft_client_secret','aws_secret_access_key','smtp_password'):
            self.reject(result, 1, **{name:''})

    def test_smtp_password_retry_preserves_internal_spaces_without_echo(self):
        answers = [*SIMPLE[:-1], 'ops@example.test', 'smtp.example.test', '', 'reports@example.test']
        password = KEY + '  example'
        hidden = ['reports', ' ' + KEY, KEY + ' ', password, KEY, '']
        with patch.object(sys, 'stdin', TTY('\n'.join(answers) + '\n')), redirect_stderr(TTY()) as dst, \
                redirect_stdout(io.StringIO()) as out, patch.object(inputs.getpass, 'getpass', side_effect=hidden):
            settings, secrets = inputs.collect(Quota)
        self.assertEqual(dst.getvalue().count('without leading or trailing spaces'), 2)
        self.assertNotIn(KEY, dst.getvalue())
        self.assertEqual(out.getvalue(), '')
        self.assertTrue(secrets['smtp_password'] == password)
        inputs.validate(settings, secrets, Quota)

    def test_saved_smtp_password_bounds_and_whitespace(self):
        answers = [*SIMPLE[:-1], 'ops@example.test', 'smtp.example.test', '', 'reports@example.test']
        result = self.collect(answers, ['reports', 'x', KEY, ''])
        inputs.validate(result[0], {**result[1], 'smtp_password':'x' * 2048}, Quota)
        for bad in ('', ' ', ' ' + KEY, KEY + ' ', '\t' + KEY, KEY + '\n', 'x' * 2049):
            self.reject(result, 1, smtp_password=bad)

    def test_google_dns_strict_objects(self):
        values = [*SIMPLE[:3], 'gcloud', 'ops@example.test', *SIMPLE[4:]]
        encoded = json.dumps(account())
        result = self.collect(values, ['x'*3901, '{"type":"a","type":"b"}', encoded, KEY, ''])
        self.assertEqual(result[1]['gcloud_service_account'], account())
        for field in ('auth_uri','token_uri','auth_provider_x509_cert_url','client_x509_cert_url',
                      'universe_domain','credential_source','private_key','client_email','project_id'):
            self.reject(result, 1, gcloud_service_account={**account(), field:'https://example.test/' + KEY})
        self.reject(result, 1, gcloud_service_account=json.dumps(account()))

    def test_explicit_limits_and_protected_failures(self):
        settings, _ = self.collect([*SIMPLE[:5], '', '1.50', '', '1', '25', *SIMPLE[7:]])
        self.assertEqual((settings['job_budget_usd'], settings['monthly_budget_usd']), ('1.50', '25'))
        for malformed in (None, [], 'invalid', 3):
            with self.assertRaises(ValueError):
                inputs.validate(settings, malformed, Quota)
        values = [*SIMPLE[:3], 'gcloud', 'ops@example.test']
        with patch.object(sys, 'stdin', TTY('\n'.join(values)+'\n')), redirect_stderr(TTY()) as dst, \
                redirect_stdout(io.StringIO()) as out, patch.object(inputs.getpass, 'getpass',
                    side_effect=['{"token_uri":"' + KEY + '"}', EOFError]), self.assertRaises(EOFError):
            inputs.collect(Quota)
        self.assertIn('Credential format not accepted.', dst.getvalue())
        self.assertNotIn(KEY, dst.getvalue())
        self.assertEqual(out.getvalue(), '')

    def test_whm_and_relay(self):
        values = [*SIMPLE[:3], 'cpanel', 'ops@example.test', *SIMPLE[4:-1],
                  'ops@example.test', 'smtp.example.test', '587', 'no-reply@example.test']
        result = self.collect(values, ['https://whm.example.test:2087','root',KEY,'','',KEY])
        self.reject(result, 1, smtp_password=KEY)
        for unsafe in ("'", '"', '$', '`', '\\'):
            self.reject(result, 1, cpanel_token=KEY + unsafe)
        retried = self.collect(values, ['https://whm.example.test:2087','root',KEY + '$',KEY,'','',KEY])
        self.assertEqual(result, retried)
        for bad in ('http://whm.example.test', 'https://user@whm.example.test', 'https://whm.example.test/a',
                    'https://whm.example.test:2087:443'):
            self.reject(result, 1, cpanel_base_url=bad)

    def test_terminal_failure_is_closed(self):
        with patch.object(sys, 'stdin', io.StringIO()), self.assertRaises(ValueError):
            inputs.collect(Quota)
        def insecure(*args, **kwargs):
            warnings.warn(KEY, inputs.getpass.GetPassWarning)
            raise AssertionError('insecure fallback')
        with patch.object(sys, 'stdin', TTY('\n'.join(SIMPLE)+'\n')), redirect_stderr(TTY()) as dst, \
                patch.object(inputs.getpass, 'getpass', side_effect=insecure), self.assertRaises(ValueError) as error:
            inputs.collect(Quota)
        self.assertNotIn(KEY, str(error.exception) + dst.getvalue())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux installer terminal')
    def test_real_pty_without_controlling_terminal(self):
        import pty
        import select
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        code = ("import runpy,sys,ipaddress; m=runpy.run_path(sys.argv[1]); "
                "q=type('Q',(),{'app_network_pool':ipaddress.ip_network}); "
                "pair=m['collect'](q); m['validate'](*pair,q); print('ok')")
        with subprocess.Popen([sys.executable,'-I','-B','-S','-c',code,str(MODULE)], stdin=slave,
                              stdout=subprocess.PIPE, stderr=slave, start_new_session=True) as child:
            try:
                transcript = b''
                for line in [*SIMPLE,KEY,'']:
                    prompt = b''
                    while not prompt.endswith(b': '):
                        self.assertTrue(select.select([master],[],[],3)[0])
                        prompt += os.read(master,4096)
                        self.assertLess(len(prompt),8192)
                    transcript += prompt
                    os.write(master,(line+'\n').encode())
                stdout,_ = child.communicate(timeout=5)
                while select.select([master],[],[],0)[0]:
                    transcript += os.read(master,4096)
                self.assertEqual(child.returncode,0)
                self.assertEqual(stdout,b'ok\n')
                self.assertNotIn(KEY.encode(),transcript)
            finally:
                if child.poll() is None:
                    child.kill()


if __name__ == '__main__':
    unittest.main()
