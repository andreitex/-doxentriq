"""Synthetic Redis ACL SAVE readback. No Redis server, files or live credentials."""
import hashlib
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


validate = load('owner_redis_acl').validate
PRIMARY = {'secrets/platform/redis-password': 'synthetic-platform-only',
           'secrets/runtime/redis-admin': 'synthetic-provisioner-only'}
SEED = load('owner_projection_inputs')._redis_acl(PRIMARY)
PLATFORM, PROVISIONER = (sha(value.encode()) for value in PRIMARY.values())
APP = {'Docs_0-A': sha(b'synthetic-app-only')}
COMMANDS = ' +client|setinfo +client|setname +get +set +del +publish +subscribe +unsubscribe'
BASE = ('user default off sanitize-payload resetchannels -@all',
        f'user platform on sanitize-payload #{PLATFORM} ~platform:* resetchannels &platform:events'
        ' -@all +ping +hello +quit +info' + COMMANDS,
        f'user provisioner on sanitize-payload #{PROVISIONER} resetchannels -@all +ping +acl|setuser +acl|save')


def saved(approved=APP):
    rows = list(BASE)
    for resource, digest in approved.items():
        name = 'app_' + sha(resource.encode())[:24]
        pattern = 'app:' + resource + ':*'
        rows.append(f'user {name} on sanitize-payload #{digest} ~{pattern} resetchannels &{pattern}'
                    ' -@all +ping +hello +quit' + COMMANDS)
    return ('\n'.join(rows) + '\n').encode()


class RedisACL(unittest.TestCase):
    def refuse(self, raw, approved=APP, seed=SEED):
        with self.assertRaises(ValueError) as error:
            validate(seed, raw, approved)
        for value in (*PRIMARY.values(), PLATFORM, PROVISIONER, *APP.values(), 'synthetic-private'):
            self.assertNotIn(value, str(error.exception))

    def test_exact_bytes_and_arbitrary_principal_order(self):
        for approved in (APP, {**APP, 'docs_0-A': sha(b'case'), '0': sha(b'short'), 'a'*88: sha(b'long')}):
            raw = saved(approved)
            for value in (raw, b''.join(reversed(raw.splitlines(keepends=True)))):
                self.assertEqual(validate(SEED, value, approved), sha(value))

    def test_authority_matches_all_and_only_approved_apps(self):
        self.refuse(saved({}), {})
        self.refuse(saved({}))
        self.refuse(saved({**APP, 'other': sha(b'other')}))
        self.refuse(saved(), {'Docs_0-A': sha(b'other')})
        self.refuse(saved(), {'docs_0-A': APP['Docs_0-A']})
        for resource in ('', '-x', '_x', 'a'*89, 'x:y', 'x*', 'a b', 'x\n', 'x\u00e9'):
            approved = {resource: APP['Docs_0-A']}
            self.refuse(saved(approved), approved)

    def test_zero_repeated_and_malformed_digests_even_when_rows_match(self):
        for digest in ('0'*64, PLATFORM, PROVISIONER, APP['Docs_0-A'], 'f'*63, 'F'*64, 'g'*64):
            approved = {**APP, 'second': digest}
            self.refuse(saved(approved), approved)
        for digest in ('0'*64, PLATFORM, APP['Docs_0-A']):
            def changed(raw):
                return raw.replace(PROVISIONER.encode(), digest.encode())
            self.refuse(changed(saved()), seed=changed(SEED))

    def test_acl_is_bound_to_exact_seed(self):
        for seed in (SEED.rstrip(), SEED + b'\n', SEED.replace(b'off', b'on'),
                     SEED.replace(b'+ping +hello', b'+hello +ping'),
                     SEED.replace(PLATFORM.encode(), sha(b'changed').encode()),
                     SEED.replace(b'+acl|save', b'+acl')):
            self.refuse(saved(), seed=seed)

    def test_strict_row_boundaries_and_unique_users(self):
        raw = saved()
        lines = raw.splitlines(keepends=True)
        for line in lines:
            self.refuse(raw + line)
            self.refuse(raw.replace(line, b''))
        for value in (raw[:-1], raw + b'\n', raw.replace(b'\n', b'\r\n'), raw + b'\xff',
                      raw + b'user synthetic-private off\n', raw.replace(b'user ', b'user  ', 1)):
            self.refuse(value)

    def test_each_policy_and_app_namespace_is_exact(self):
        raw = saved()
        for old, new in ((b'default off', b'default on'), (b'sanitize-payload', b'skip-sanitize-payload'),
                         (b'~platform:*', b'~*'), (b'&platform:events', b'&platform:*'),
                         (b'+info', b'+info +config'), (b'+acl|setuser', b'+acl'),
                         (b'+acl|save', b'+acl|save +ping'), (b'app_', b'app_1'),
                         (b'~app:Docs_0-A:*', b'~app:*'), (b'&app:Docs_0-A:*', b'&app:other:*'),
                         (b'+quit +client', b'+quit +info +client'), (b'+quit +client', b'+client'),
                         (b'+quit +client|setinfo', b'+client|setinfo +quit'),
                         (b'#' + APP['Docs_0-A'].encode(), b'>synthetic-private')):
            self.assertIn(old, raw)
            self.refuse(raw.replace(old, new, 1))


if __name__ == '__main__':
    unittest.main()
