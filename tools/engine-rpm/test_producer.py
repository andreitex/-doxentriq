import copy
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest

MODULE = Path(__file__).with_name('producer.py')
spec = importlib.util.spec_from_file_location('rpm_producer', MODULE)
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
elf_fixture_path = Path(__file__).resolve().parents[2] / 'tests/fixture_company_private_elf.py'
spec2 = importlib.util.spec_from_file_location('producer_elf_fixture', elf_fixture_path)
F = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(F)


def fixture():
    result = dict(schemaVersion=2, scope='COMPANY_ENGINE_RPM_PAYLOAD',
                  platform=dict(osId='rocky', versionId='10.2', architecture='x86_64'),
                  revision=1, sourceDateEpoch=1793923200, packages=[])
    for role in p.ROLES:
        files = []
        for path in p.files_for(role):
            raw = payload(path)
            files.append(dict(path=path, mode=0o755 if path in p.EXECUTABLES[role] else 0o644,
                              bytes=len(raw), sha256=p.sha(raw)))
        item = dict(role=role, upstreamVersion='1.2.3', licenseExpression='Apache-2.0 AND MIT',
                    files=files, linkage=F.linkage() if role == 'containerd' else None)
        item.update({key: p.sha((role + key).encode()) for key in p.EVIDENCE})
        result['packages'].append(item)
    return result


def payload(path):
    return ('INERT TEST DATA, NEVER EXECUTE\n' + path + '\n' + 'x' * 128).encode()


def decode(value):
    raw = p.canonical(value)
    return p.decode(raw, p.sha(raw))


class Contract(unittest.TestCase):
    def test_cli_requires_unambiguous_arguments(self):
        args = ['--manifest', 'review.json', '--sha256', '1' * 64, '--inputs', 'input', '--output', 'output']
        for invalid in [args[:2] + args[4:], args + ['--sha256', '2' * 64],
                        args + ['--output', 'other'], args + ['--sign']]:
            with self.subTest(arguments=invalid), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                p.main(invalid)
            self.assertEqual(exc.exception.code, 2)

    def test_schema2_recipe_and_inventory_bytes(self):
        value = fixture()
        raw = p.canonical(value) + b''.join(p.spec(value, role) + p.payload_inventory(value, role)
                                            for role in p.ROLES)
        self.assertEqual(p.sha(raw), '560324c28acc58d6d340a24e36a0cd0fcf9a3420a37b531a8c9feecbdc790fd2')

    def test_only_exact_private_soname_is_filtered_after_rpm_macro_expansion(self):
        for role in p.ROLES:
            spec = p.spec(fixture(), role).decode()
            rules = [x.split(' ', 2)[2] for x in spec.splitlines() if x.startswith('%global __requires_exclude ')]
            self.assertEqual(len(rules), int(role == 'containerd'))
            if not rules:
                continue
            # RPM consumes escaped parentheses on expansion.
            self.assertNotIn('\\', rules[0])
            self.assertIsNotNone(re.match(rules[0], 'libseccomp.so.2()(64bit)'))
            for other in ['libseccomp.so.3()(64bit)', 'libseccomp.so.2()(32bit)', 'libseccomp.so.2(ABI)(64bit)',
                          'libseccomp.so.2()(64bit) extra', 'libc.so.6()(64bit)', 'libseccomp.so.2x()(64bit)']:
                self.assertIsNone(re.match(rules[0], other))

    def test_loader_soname_is_retained_in_exact_package_inventory(self):
        value = fixture()
        item = next(x for x in value['packages'] if x['role'] == 'containerd')
        needed = ['ld-linux-x86-64.so.2', 'libc.so.6', 'libgcc_s.so.1', 'libm.so.6', 'libresolv.so.2', 'libseccomp.so.2']
        item['linkage']['runc']['needed'] = needed
        actual = decode(value)
        self.assertEqual(json.loads(p.payload_inventory(actual, 'containerd'))['linkage']['runc']['needed'], needed)
        for wrong in ('/lib64/ld-linux-x86-64.so.2', 'ld-linux-x86-64.so.3', 'ld-linux-aarch64.so.1'):
            changed = copy.deepcopy(value)
            changed['packages'][2]['linkage']['runc']['needed'] = sorted([wrong, *needed[1:]])
            with self.subTest(needed=wrong), self.assertRaises(ValueError):
                decode(changed)

    def test_specs_have_no_service_actions_plugins_or_implicit_payload_globs(self):
        value = decode(fixture())
        for role in p.ROLES:
            raw = p.spec(value, role).decode()
            for forbidden in ('%post', '%preun', '%postun', '%trigger', '%check', 'systemctl', 'semodule',
                              'Recommends:', 'Suggests:', 'Obsoletes:', 'Provides:', '*'):
                self.assertNotIn(forbidden, raw)
            self.assertIn('AutoReqProv: yes', raw)
            self.assertIn('%global __os_install_post %{nil}', raw)
            self.assertEqual(raw.count('install -D '), len(p.files_for(role)))
            self.assertEqual(raw.count('%attr('), len(p.files_for(role)))

    def test_independent_digest_and_duplicate_keys(self):
        raw = p.canonical(fixture())
        with self.assertRaises(ValueError):
            p.decode(raw, 'f' * 64)
        duplicate = raw.replace(b'"schemaVersion":2', b'"schemaVersion":2,"schemaVersion":2')
        with self.assertRaises(ValueError):
            p.decode(duplicate, p.sha(duplicate))

    def test_path_mode_size_and_extra_executable_refused(self):
        for change in (dict(path='/usr/bin/../bin/dockerd'), dict(path='/usr/bin/ctr'),
                       dict(mode=0o4755), dict(bytes=True), dict(bytes=2**40), dict(sha256='0' * 64)):
            with self.subTest(change=change):
                value = fixture()
                value['packages'][0]['files'][0].update(change)
                with self.assertRaises(ValueError):
                    decode(value)
        value = fixture()
        value['packages'][0]['files'].append(copy.deepcopy(value['packages'][0]['files'][0]))
        with self.assertRaises(ValueError):
            decode(value)

    def test_spec_and_shell_injection_refused(self):
        for key, malicious in (('upstreamVersion', '1.2.3\n%post\ntouch /tmp/bad'),
                               ('licenseExpression', 'MIT\n%post'), ('licenseExpression', '%(id)'),
                               ('licenseExpression', 'MIT`id`'), ('licenseExpression', 'MIT$(id)')):
            value = fixture()
            value['packages'][0][key] = malicious
            with self.assertRaises(ValueError):
                decode(value)

    def test_no_implicit_debian_or_other_arch_support(self):
        for changes in (dict(osId='debian'), dict(architecture='aarch64'), dict(versionId='8.10'),
                        dict(versionId='10.2\n%post')):
            value = fixture()
            value['platform'].update(changes)
            with self.assertRaises(ValueError):
                decode(value)

    def test_cross_package_dependencies_are_exact_company_versions(self):
        value = fixture()
        value['packages'][1]['upstreamVersion'] = '29.9.3'
        value['packages'][2]['upstreamVersion'] = '2.4.2'
        raw = p.spec(decode(value), 'engine').decode()
        self.assertIn('Requires: doxentriq-cli(x86-64) = 29.9.3-1.doxentriq.1.el10', raw)
        self.assertIn('Requires: doxentriq-containerd(x86-64) = 2.4.2-1.doxentriq.1.el10', raw)
        self.assertNotIn('Requires: docker-ce', raw)
        self.assertIn('Conflicts: docker-ce', raw)

    def test_support_and_license_evidence_cannot_be_omitted(self):
        value = fixture()
        del value['packages'][0]['licenseReviewSha256']
        with self.assertRaises(ValueError):
            decode(value)
        value = fixture()
        value['packages'][0]['files'] = [r for r in value['packages'][0]['files'] if 'selinux' not in r['path']]
        with self.assertRaises(ValueError):
            decode(value)

    def test_installed_inventory_binds_full_payload_and_package_identity(self):
        value = decode(fixture())
        inventory = json.loads(p.payload_inventory(value, 'engine'))
        self.assertEqual(inventory['package'], dict(role='engine', name='doxentriq-engine',
            version='1.2.3-1.doxentriq.1.el10', architecture='x86_64'))
        self.assertEqual([f['path'] for f in inventory['files']], p.files_for('engine'))
        self.assertTrue(all(f['uid'] == f['gid'] == 0 and f['type'] == 'file' for f in inventory['files']))
        self.assertEqual(p.canonical(inventory), p.payload_inventory(value, 'engine'))


@unittest.skipUnless(sys.platform.startswith('linux'), 'Native no-follow filesystem test requires Linux')
class NativeStaging(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='doxentriq-rpm-stage-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.input = self.root / 'input'
        self.input.mkdir(mode=0o700)
        self.output = self.root / 'output'
        self.value = fixture()
        self.manifest = self.root / 'manifest.json'
        self.manifest.write_bytes(p.canonical(self.value))
        for item in self.value['packages']:
            for row in item['files']:
                path = self.input / row['path'].lstrip('/')
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload(row['path']))
                path.chmod(row['mode'])

    def stage(self):
        raw = p.canonical(self.value)
        return p.stage(raw, p.sha(raw), input_root=self.input, output_root=self.output)

    def cli(self, *, manifest=None, inputs=None, output=None, digest=None, success=False):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = p.main(['--manifest', str(manifest or self.manifest),
                             '--sha256', digest or p.sha(p.canonical(self.value)),
                             '--inputs', str(inputs or self.input), '--output', str(output or self.output)])
        if success:
            self.assertEqual(status, 0, stderr.getvalue())
            self.assertEqual(stderr.getvalue(), '')
            return json.loads(stdout.getvalue())
        self.assertEqual(status, 1)
        self.assertEqual(stdout.getvalue(), '')
        self.assertIn('RPM staging stopped', stderr.getvalue())

    def test_cli_writes_exact_sources_and_refuses_reuse(self):
        result = self.cli(success=True)
        self.assertEqual(result['manifestSha256'], p.sha(self.manifest.read_bytes()))
        for flag in ('rpmbuildExecuted', 'payloadExecuted', 'packagesSigned', 'packagesInstalled', 'qualified'):
            self.assertIs(result[flag], False)
        for role in p.ROLES:
            spec = self.output / 'SPECS' / (p.NAMES[role] + '.spec')
            self.assertEqual(spec.read_bytes(), p.spec(self.value, role))
        self.cli()
        self.assertEqual((self.output / 'payload-manifest.json').read_bytes(), self.manifest.read_bytes())

    def test_cli_refuses_wrong_digest_and_bad_manifest_before_staging(self):
        self.cli(digest='f' * 64)
        for raw in (b'', b'[' * 5000, b'x' * 65537, b'\xff', b'{"a":1,"a":2}'):
            self.manifest.write_bytes(raw)
            self.cli(digest=p.sha(raw))
        self.assertFalse(self.output.exists())

    def test_cli_refuses_manifest_link_and_fifo(self):
        link = self.root / 'manifest-link'
        link.symlink_to(self.manifest)
        self.cli(manifest=link)
        fifo = self.root / 'manifest-fifo'
        os.mkfifo(fifo)
        self.cli(manifest=fifo)
        hard = self.root / 'manifest-hardlink'
        os.link(self.manifest, hard)
        self.cli(manifest=hard)
        self.assertFalse(self.output.exists())

    def test_cli_refuses_linked_parents_and_unsafe_output_parent(self):
        link = self.root / 'linked'
        link.symlink_to(self.root)
        self.cli(manifest=link / self.manifest.name)
        self.cli(inputs=link / self.input.name)
        self.cli(output=link / self.output.name)
        self.cli(output=self.input / '..' / self.output.name)
        self.assertFalse(self.output.exists())
        shared = self.root / 'shared'
        shared.mkdir()
        shared.chmod(0o777)
        self.cli(output=shared / 'new')
        self.assertFalse((shared / 'new').exists())

    def test_actual_staging_inventory_matches_exact_bytes_and_modes(self):
        result = self.stage()
        self.assertFalse(result['qualified'])
        self.assertFalse(result['rpmbuildExecuted'])
        expected = {'payload-manifest.json'}
        for item in self.value['packages']:
            role = item['role']
            expected.add('SPECS/' + p.NAMES[role] + '.spec')
            expected.add('INVENTORIES/' + p.NAMES[role] + '.payload.json')
            inventory = self.output / 'INVENTORIES' / (p.NAMES[role] + '.payload.json')
            self.assertEqual(inventory.read_bytes(), p.payload_inventory(self.value, role))
            for row in item['files']:
                relative = 'SOURCES/' + p.NAMES[role] + row['path']
                expected.add(relative)
                path = self.output / relative
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), row['sha256'])
                self.assertEqual(path.stat().st_mode & 0o7777, row['mode'])
                self.assertEqual(path.stat().st_mtime_ns, self.value['sourceDateEpoch'] * 1000000000)
        observed = {f.relative_to(self.output).as_posix() for f in self.output.rglob('*') if f.is_file()}
        self.assertEqual(expected, observed)

    def test_changed_bytes_cannot_produce_complete_manifest(self):
        path = self.input / 'usr/bin/dockerd'
        path.write_bytes(b'Z' * path.stat().st_size)
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.output / 'payload-manifest.json').exists())

    def test_symlink_file_and_directory_and_hardlink_are_refused(self):
        path = self.input / 'usr/bin/docker-proxy'
        original = self.root / 'original'
        path.rename(original)
        path.symlink_to(original)
        with self.assertRaises((ValueError, OSError)):
            self.stage()
        self.output = self.root / 'output2'
        path.unlink()
        os.link(original, path)
        with self.assertRaises(ValueError):
            self.stage()
        self.output = self.root / 'output3'
        path.unlink()
        original.rename(path)
        bin_dir = self.input / 'usr/bin'
        real_dir = self.root / 'real-bin'
        bin_dir.rename(real_dir)
        bin_dir.symlink_to(real_dir)
        with self.assertRaises((ValueError, OSError)):
            self.stage()

    def test_existing_partial_output_never_adopted_or_overwritten(self):
        self.output.mkdir()
        sentinel = self.output / 'sentinel'
        sentinel.write_bytes(b'preserve')
        with self.assertRaises(FileExistsError):
            self.stage()
        self.assertEqual(sentinel.read_bytes(), b'preserve')

    def test_extra_input_executable_never_shipped(self):
        (self.input / 'usr/bin/buildx').write_bytes(b'unrequested')
        self.stage()
        self.assertFalse(any(path.name == 'buildx' for path in self.output.rglob('*')))


if __name__ == '__main__':
    unittest.main(verbosity=2)
