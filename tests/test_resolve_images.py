"""Image resolver contracts with fixture metadata only. Never invoke Docker."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[1]
SCRIPT = ROOT/'scripts/resolve-images.py'


def module(name):
    spec = importlib.util.spec_from_file_location('fixture', ROOT/'scripts'/(name+'.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


M = module('resolve-images')
DIGEST = 'sha256:'+'1'*64
ID = 'sha256:'+'2'*64
MYSQL = 'docker.io/library/mysql@'+DIGEST
UPSTREAM = {name: 'example.invalid/'+name+'@'+DIGEST for name in sorted(M.UPSTREAM)}


def metadata(**changes):
    row = dict(Id=ID, Os='linux', Architecture='amd64', RepoTags=['mysql:8.4.2'],
               RepoDigests=['other.example/mysql@'+DIGEST, 'mysql@'+DIGEST])
    row.update(changes)
    return json.dumps([row]).encode()


class Resolver(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.input, self.output = self.work/'input.json', self.work/'images.lock.json'
        self.child = self.enterContext(patch.object(M.subprocess,'Popen',side_effect=AssertionError('live child')))
        self.pull = self.enterContext(patch.object(M.subprocess,'run'))
        self.inspect = self.enterContext(patch.object(M.subprocess,'check_output',return_value=metadata()))
        self.enterContext(redirect_stderr(io.StringIO()))
        self.enterContext(redirect_stdout(io.StringIO()))

    def tearDown(self):
        self.child.assert_not_called()

    def reviewed(self, raw):
        self.input.write_bytes(raw)
        return ['--reviewed-upstream',str(self.input),'--reviewed-sha256',hashlib.sha256(raw).hexdigest(),
                '--output',str(self.output)]

    def test_selects_requested_repository_and_separately_inspects_immutable_reference(self):
        self.assertEqual(M.resolve({'mysql':'index.docker.io/mysql:8.4.2'}, False), {'mysql':MYSQL})
        self.assertEqual(self.pull.call_args.args[0],
                         ['docker','pull','--platform=linux/amd64','--','docker.io/library/mysql:8.4.2'])
        self.assertEqual([call.args[0] for call in self.inspect.call_args_list], [
            ['docker','image','inspect','--platform=linux/amd64','--',ref]
            for ref in ('docker.io/library/mysql:8.4.2',MYSQL)])
        self.assertTrue(self.pull.call_args.kwargs['check'])

    def test_hub_aliases_are_one_identity_and_registry_ports_remain_distinct(self):
        aliases = ['mysql','library/mysql','docker.io/mysql','docker.io/library/mysql','index.docker.io/library/mysql']
        self.inspect.return_value = metadata(RepoDigests=[name+'@'+DIGEST for name in aliases])
        for name in aliases:
            self.assertEqual(M.resolve({'mysql':name+'@'+DIGEST}, False), {'mysql':MYSQL})
        external = 'registry:5000/base_def/node@'+DIGEST
        self.assertEqual(M.pin(external), external)
        with self.assertRaises(ValueError):
            M.resolve({'mysql':'docker.io:5000/library/mysql@'+DIGEST}, False)

    def test_no_digest_or_more_than_one_digest_for_the_repository_is_unsafe(self):
        for digests in (None, [], ['other.example/mysql@'+DIGEST], [MYSQL, 'mysql@sha256:'+'3'*64],
                        [MYSQL, 42], [MYSQL,'not-a-pin']):
            self.inspect.return_value = metadata(RepoDigests=digests)
            with self.subTest(digests=digests), self.assertRaises(ValueError):
                M.resolve({'mysql':'mysql:8.4.2'}, False)

    def test_rejects_retagging_missing_platform_wrong_identity_and_malformed_inspection(self):
        for row in (metadata(RepoTags=None), metadata(RepoTags=['mysql:8.4.3']), metadata(Os='windows'),
                    metadata(Architecture=None), metadata(Architecture='arm64'), metadata(Variant='v3'),
                    metadata(Id=None), metadata(Id='sha256:'+'0'*64), b'[]', b'[{},{}]',
                    metadata().replace(b'"Os":',b'"Os":"windows","Os":')):
            self.inspect.return_value = row
            with self.subTest(row=row), self.assertRaises(ValueError):
                M.resolve({'mysql':'mysql:8.4.2'}, False)
        for second in (metadata(Id='sha256:'+'4'*64), metadata(Architecture='arm64'),
                       metadata(RepoDigests=['mysql@sha256:'+'4'*64])):
            self.inspect.side_effect = [metadata(), second]
            with self.subTest(second=second), self.assertRaises(ValueError):
                M.resolve({'mysql':'mysql:8.4.2'}, False)
        self.inspect.side_effect = None
        self.inspect.return_value = metadata()
        with self.assertRaises(ValueError):
            M.resolve({'mysql':'mysql@sha256:'+'5'*64}, False)

    def test_bad_last_source_never_reaches_docker(self):
        for ref in (None, 'mysql', 'mysql:stable', 'mysql:nightly', 'mysql:latest', 'mysql:-1',
                    'mysql:v1 --help', '--version:1', 'https://repo/image:1', 'sha256:'+'a'*64,
                    'bad:0/mysql:1', 'bad:65536/mysql:1', 'repo///image:2', '../mysql:2', 'mysql:2@'+DIGEST,
                    'mysql@sha256:'+'0'*64, 'mysql@sha256:'+'a'*63, MYSQL+' ', 'a'*256+':1'):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                M.resolve({'mysql':'mysql:8.4.2','node':ref}, False)
        self.pull.assert_not_called()
        self.inspect.assert_not_called()

    def test_stable_rewritten_file_and_descriptor_only_change(self):
        from types import SimpleNamespace
        self.input.write_bytes(b'old')
        self.input.write_bytes(b'replacement\r\n')
        self.assertEqual(M.read(str(self.input)), b'replacement\r\n')
        original = os.fstat
        captures = []
        def changed(fd):
            info = original(fd)
            captures.append(info)
            if len(captures) == 1:
                return info
            attrs = {key:getattr(info,key) for key in ('st_dev','st_ino','st_size','st_mode','st_mtime_ns','st_nlink')}
            return SimpleNamespace(**attrs, st_ctime_ns=info.st_ctime_ns+1)
        with patch.object(os, 'fstat', side_effect=changed), self.assertRaisesRegex(ValueError, 'changed during capture'):
            M.read(str(self.input))

    def test_reviewed_lock_is_an_exclusive_private_exact_copy_without_external_actions(self):
        self.assertEqual(len(UPSTREAM),14)
        raw = json.dumps(UPSTREAM,indent=3).encode()+b'\n'
        args = self.reviewed(raw)
        M.main(args+['--upstream-only'])
        self.assertEqual(self.output.read_bytes(),raw)
        if os.name == 'posix':
            self.assertEqual(stat.S_IMODE(self.output.stat().st_mode),0o600)
        with self.assertRaises(ValueError):
            M.main(args)
        self.pull.assert_not_called()
        self.inspect.assert_not_called()

    def test_core_lock_requires_an_explicit_profile_in_both_entry_points(self):
        complete = {name:'fixture.invalid/'+name+'@'+DIGEST for name in M.KEYS | M.OPTIONAL_KEYS}
        core = {name:ref for name,ref in complete.items() if name != 'grafana'}
        self.assertIn('grafana', M.UPSTREAM)
        self.assertEqual(M.KEYS, M.UPSTREAM | M.BUILT)
        self.assertEqual(M.validate(complete), complete)
        self.assertEqual(M.validate(core, profile='core'), core)
        for images, profile in [(complete,'core'), (core,'full'), (core,'typo'),
                                ({k:v for k,v in core.items() if k != 'loki'},'core')]:
            with self.subTest(profile=profile), self.assertRaises(ValueError):
                M.validate(images, profile=profile)
        self.input.write_bytes(json.dumps(core).encode())
        args = ['--validate',str(self.input)]
        with self.assertRaises(ValueError):
            M.main(args)
        M.main(args+['--profile','core'])
        with self.assertRaises(SystemExit):
            M.main(args+['--profile','full','--profile','core'])
        self.pull.assert_not_called()
        self.inspect.assert_not_called()

    def test_core_reviewed_lock_preserves_every_pin(self):
        core = {name:ref for name,ref in UPSTREAM.items() if name != 'grafana'}
        with self.assertRaises(ValueError):
            M.main(self.reviewed(json.dumps(UPSTREAM).encode())+['--profile','core'])
        raw = json.dumps(core, indent=1).encode()
        args = self.reviewed(raw)
        with self.assertRaises(ValueError):
            M.main(args)
        M.main(args+['--profile','core'])
        self.assertEqual(self.output.read_bytes(), raw)
        self.pull.assert_not_called()
        self.inspect.assert_not_called()

    def test_core_resolution_requires_the_exact_set_before_pulls(self):
        core = {name:ref for name,ref in UPSTREAM.items() if name != 'grafana'}
        args = ['--sources',str(self.input),'--upstream-only','--output',str(self.output)]
        for data, opts in ((core, []), (UPSTREAM, ['--profile','core']),
                           ({k:v for k,v in core.items() if k!='trivy'}, ['--profile','core'])):
            self.input.write_bytes(json.dumps(data).encode())
            with self.assertRaises(ValueError):
                M.main(args+opts)
        self.pull.assert_not_called()
        self.inspect.side_effect = lambda argv,**kw: metadata(RepoDigests=[argv[-1]])
        self.input.write_bytes(json.dumps(core).encode())
        M.main(args+['--profile','core'])
        self.assertEqual(json.loads(self.output.read_bytes()), core)
        self.assertEqual(self.pull.call_count, 13)
        self.assertEqual(self.inspect.call_count, 26)

    def test_core_catalog_never_queries_grafana_releases(self):
        refresh = module('refresh-sources')
        with patch.object(refresh,'download',side_effect=AssertionError('network')), \
                patch.object(refresh,'official_tag',return_value='1.2.3'), \
                patch.object(refresh,'github_tag',return_value='v1.2.3') as release:
            refresh.main(['--profile','core','--output',str(self.output)])
            self.assertEqual(set(json.loads(self.output.read_bytes())), M.UPSTREAM - {'grafana'})
            self.assertNotIn('grafana/grafana', [call.args[0] for call in release.call_args_list])
            self.assertEqual(set(refresh.sources()), M.UPSTREAM)
            release.assert_any_call('grafana/grafana')
            with self.assertRaises(ValueError):
                refresh.sources(profile='lite')
            with self.assertRaises(SystemExit):
                refresh.main(['--profile','full','--profile','core','--output',str(self.output)])

    def test_reviewed_lock_rejects_missing_extra_duplicate_and_bad_images(self):
        raw = json.dumps(UPSTREAM).encode()
        for value in (dict(UPSTREAM,mysql='mysql:8.4.2'), dict(UPSTREAM,node='registry:99000/node@'+DIGEST),
                      dict(UPSTREAM,platform=MYSQL), dict(UPSTREAM,samba_connector=MYSQL),
                      {k:v for k,v in UPSTREAM.items() if k!='redis'}, [], None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                M.main(self.reviewed(json.dumps(value).encode()))
        for value in (raw[:-1]+b',"node":"'+MYSQL.encode()+b'"}', b' '*65537, b'not-json'):
            with self.assertRaises(ValueError):
                M.main(self.reviewed(value))
        args = self.reviewed(raw)
        self.input.write_bytes(raw+b'\n')
        with self.assertRaisesRegex(ValueError,'digest differs'):
            M.main(args)
        self.assertFalse(self.output.exists())
        self.pull.assert_not_called()
        self.inspect.assert_not_called()

    def test_invalid_cli_combinations_and_paths_fail_before_docker(self):
        raw = json.dumps(UPSTREAM).encode()
        review = self.reviewed(raw)
        sources = ['--sources',str(self.input),'--upstream-only']
        target = ['--output',str(self.output)]
        for args in (sources, sources+target+['--platform','mysql:1'], sources+target+target,
                     sources+target+['--upstream-only'], sources+target+['--reviewed-sha256','a'*64],
                     review+['--sources',str(self.input)], review+['--runtime',MYSQL],
                     ['--validate',str(self.input)]+target, sources+['--output',str(self.input)],
                     sources+['--output',str(self.work/'missing'/'file')],
                     sources+['--output',str(self.work/'..'/'outside')],
                     sources+['--output=--version'], sources+['--output',str(self.output)+'/']):
            with self.subTest(args=args), self.assertRaises((ValueError,SystemExit)):
                M.main(args)
        self.assertFalse(self.output.exists())
        self.pull.assert_not_called()
        self.inspect.assert_not_called()

    @unittest.skipUnless(os.name=='posix','Checks Linux link policy')
    def test_linked_inputs_outputs_and_parents_are_refused(self):
        args = self.reviewed(json.dumps(UPSTREAM).encode())
        alias = self.work/'alias'
        alias.symlink_to(self.work)
        self.output.symlink_to(self.work/'absent')
        with self.assertRaises(ValueError):
            M.main(args)
        self.output.unlink()
        with self.assertRaises(ValueError):
            M.main(args[:-1]+[str(alias/self.output.name)])
        for link in (os.link, os.symlink):
            source = self.work/'source'
            link(self.input,source)
            with self.assertRaises(ValueError):
                M.main([args[0],str(source),*args[2:]])
            source.unlink()
        self.assertFalse(self.output.exists())

    def test_exclusive_publication_never_truncates_a_late_writer(self):
        args = self.reviewed(json.dumps(UPSTREAM).encode())
        link = os.link
        def arrived(*values, **options):
            self.output.write_bytes(b'other writer')
            return link(*values,**options)
        with patch.object(os,'link',side_effect=arrived), self.assertRaises(FileExistsError):
            M.main(args)
        self.assertEqual(self.output.read_bytes(),b'other writer')
        self.assertEqual(set(self.work.iterdir()),{self.input,self.output})

    def test_release_verifier_can_compile_the_exact_resolver_without_importing_siblings(self):
        verifier = module('verify-release')
        resolver = verifier.verified_resolver(SCRIPT.read_bytes())
        lock = {key:'example/'+key+'@'+DIGEST for key in M.KEYS|M.OPTIONAL_KEYS}
        self.assertEqual(resolver.validate(lock), lock)
        with self.assertRaises(ValueError):
            resolver.validate(dict(lock,node='example/node:3@'+DIGEST))
        self.pull.assert_not_called()
        self.inspect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
