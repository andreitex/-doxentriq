"""Exercise service credentials with no credential files, processes or accounts."""
import base64
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'owner_service_inputs.py'
SPEC = importlib.util.spec_from_file_location('owner_service_inputs', SCRIPT)
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)

OWNER = 'secrets/owner-password'
ADMIN = 'secrets/runtime/redis-admin'
KEY = 'secrets/platform/secret-key'
GRAFANA = 'secrets/grafana/grafana-password'


class Credentials(unittest.TestCase):
    def test_registry_generation_is_bounded_and_keeps_the_password_off_the_command_line(self):
        primary = S.make('core')
        password = primary['secrets/runtime/registry-password']
        line = 'platform:$2y$12$' + 'x'*53 + '\n'
        for suffix in ('', '\n'):
            response = S.subprocess.CompletedProcess([], 0, (line + suffix).encode())
            with patch.object(S.subprocess, 'run', return_value=response) as run, \
                    patch.object(S, 'registry_check') as verify:
                self.assertEqual(S.registry_verifier(primary), line)
            verify.assert_called_once_with(primary, line)
            args, options = run.call_args
            self.assertEqual(args[0], ['/usr/bin/htpasswd', '-iBn', '-C', '12', 'platform'])
            self.assertTrue(options.pop('input') == password.encode() + b'\n')
            self.assertTrue(password not in repr((args, options)))
            self.assertEqual(options['stderr'], S.subprocess.DEVNULL)
            self.assertEqual(options['timeout'], 15)

    def test_registry_tool_error_does_not_disclose_its_output(self):
        primary = S.make('full')
        response = S.subprocess.CompletedProcess([], 1, b'private diagnostic')
        with patch.object(S.subprocess, 'run', return_value=response):
            with self.assertRaises(ValueError) as err:
                S.registry_verifier(primary)
        self.assertIsNone(err.exception.__context__)
        self.assertNotIn('private diagnostic', str(err.exception))

    def rejected(self, data, profile='core'):
        with self.assertRaises(ValueError) as error:
            S.validate(data, profile)
        self.assertTrue(str(error.exception) == 'Service credentials do not match the reviewed installation profile.')
        self.assertTrue(error.exception.__context__ is None)

    def test_exact_bootstrap_inputs_and_consumers(self):
        primary = {
            'mysql': 'mysql-root mysql-backup',
            'keycloak': 'bootstrap-password mysql-password',
            'platform': 'oidc-client secret-key mysql-platform publication-proof-key broker-token redis-password rabbitmq-password',
            'control': 'metrics-token report-token',
            'runtime': ('keycloak-client keycloak-platform-client keycloak-directory-reader quota-token '
                        'redis-admin rabbitmq-admin mysql-provisioner registry-password vault-key'),
        }
        expected = {f'secrets/{role}/{key}' for role, keys in primary.items() for key in keys.split()}
        expected.update((OWNER, 'secrets/backup-key'))
        self.assertEqual(set(S.make('core')), expected)
        self.assertEqual(set(S.make('full')), expected | {GRAFANA})
        self.assertEqual(dict(S.COPIES), {
            'secrets/runtime/broker-token': 'secrets/platform/broker-token',
            'secrets/packager/broker-token': 'secrets/platform/broker-token',
            'secrets/runtime/publication-proof-key': 'secrets/platform/publication-proof-key',
            'secrets/metrics/metrics-token': 'secrets/control/metrics-token',
        })
        self.assertTrue(set(S.COPIES).isdisjoint(expected) and set(S.COPIES.values()) <= expected)

    def test_independent_bytes_and_canonical_json_roundtrip(self):
        seen = set()
        for profile in ('core', 'full', 'core'):
            data = S.make(profile)
            self.assertIsNone(S.validate(json.loads(json.dumps(data)), profile))
            for name, value in data.items():
                if name in (KEY, 'secrets/runtime/vault-key', 'secrets/platform/publication-proof-key'):
                    raw = base64.b64decode(value, validate=True)
                    self.assertTrue(base64.b64encode(raw).decode() == value)
                else:
                    prefix = 'Aa1!' if name == OWNER else ''
                    raw = base64.urlsafe_b64decode(value[len(prefix):] + '=')
                    self.assertTrue(prefix + base64.urlsafe_b64encode(raw).decode().rstrip('=') == value)
                self.assertTrue(len(raw) == 32 and raw not in seen)
                seen.add(raw)

    def test_no_extra_or_missing_fields_in_either_profile(self):
        for profile in ('core', 'full'):
            data = S.make(profile)
            self.rejected(data, 'core' if profile == 'full' else 'full')
            for k in data:
                self.rejected({n: v for n, v in data.items() if n != k}, profile)
            for k in (*S.COPIES, 'secrets/platform/openai-key', 'secrets/owner-bootstrap.txt', 'tls/ca.key',
                      '../owner-password', 'secrets/owner-password-2', 'untrusted-input'):
                self.rejected({**data, k: 'unexpected'}, profile)
        for profile in ('', 'FULL', 'core ', None, True, []):
            with self.assertRaises(ValueError):
                S.make(profile)
            self.rejected(data, profile)
        for bad in (None, [], tuple(data.items()), dict.fromkeys(data)):
            self.rejected(bad, 'full')

    def test_malformed_noncanonical_or_reused_values(self):
        data = S.make('core')
        for name in (OWNER, KEY, ADMIN):
            for value in (None, False, [], {}, '', 'x'*4096, data[name] + '\n',
                          data[name][:-1], '!' + data[name][1:], 'é' + data[name][1:]):
                self.rejected({**data, name: value})
        alt = bytes(range(224, 256))
        token = base64.urlsafe_b64encode(alt).decode().rstrip('=')
        padded = base64.b64encode(alt).decode()
        for key, value in ((KEY, padded[:-2] + '9='), (KEY, token + '='), (ADMIN, padded[:-1]),
                           (ADMIN, 'A'*43), (OWNER, 'Bb2!' + token), (ADMIN, data['secrets/platform/redis-password']),
                           (OWNER, 'Aa1!' + data[ADMIN])):
            self.rejected({**data, key: value})
        self.rejected({**data, ADMIN: token, KEY: padded})

    def test_duplicate_randomness_is_not_published(self):
        with patch.object(S.secrets, 'token_bytes', return_value=bytes(range(32))):
            with self.assertRaises(ValueError):
                S.make('full')

    def test_quiet_in_memory_operations(self):
        for target in ('builtins.open', 'os.open', 'subprocess.Popen'):
            self.enterContext(patch(target, side_effect=AssertionError('unexpected side effect')))
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            data = S.make('core')
            S.validate(data, 'core')
            self.rejected({**data, ADMIN: 'invalid!' * 5})
        self.assertFalse(out.getvalue() or err.getvalue())


if __name__ == '__main__':
    unittest.main()
