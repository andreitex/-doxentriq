"""Synthetic offline assembly. None of the transport members is executable code."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT/'scripts/owner_engine_pack.py'


def load(path):
    spec = importlib.util.spec_from_file_location('fixture_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PACK = load(SCRIPT)
E, P = PACK.ENGINE, PACK.PRODUCER
ARCHIVE = load(ROOT/'tests/test_owner_engine.py')
PAIR = load(ROOT/'tests/fixture_company_private_elf.py')


@unittest.skipUnless(sys.platform == 'linux', 'Linux regular file and directory checks')
class Assembler(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.inputs = self.root/'inputs'
        self.inventories = self.root/'INVENTORIES'
        self.out = self.root/'bundle'
        self.gvisor = self.root/'gvisor.tar.zstd'
        self.gvisor.write_bytes(ARCHIVE.compress(ARCHIVE.pack(ARCHIVE.runtime())))
        self.inventories.mkdir()
        self.pins = {}
        self.paths = {}
        packages = []
        for role in P.ROLES:
            rows = []
            for name in P.files_for(role):
                binary = name in P.EXECUTABLES[role]
                mode = 0o755 if binary else 0o644
                if name in ('/usr/bin/runc', P.LIBRARY):
                    raw = PAIR.elf('runc' if binary else 'library',
                                   versions=[('libc.so.6', ['GLIBC_2.34', 'GLIBC_2.2.5'])])
                else:
                    raw = ARCHIVE.elf() if binary else b'inert support file\n'
                source = self.inputs/name[1:]
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_bytes(raw)
                source.chmod(mode)
                self.paths[name] = source
                rows.append(dict(path=name, bytes=len(raw), sha256=PACK.sha(raw), mode=mode))
            self.refresh_source(role, rows)
            linkage = PAIR.linkage() if role == 'containerd' else None
            packages.append(dict(role=role, upstreamVersion='1.2.3', licenseExpression='MIT',
                                 files=rows, linkage=linkage, **{key: 'a'*64 for key in P.EVIDENCE}))
        source = dict(scope='COMPANY_ENGINE_RPM_PAYLOAD', schemaVersion=2, revision=2, sourceDateEpoch=1700000000,
                      platform=dict(osId='rocky', versionId='10.3', architecture='x86_64'), packages=packages)
        for role in P.ROLES:
            raw = P.payload_inventory(source, role)
            self.inventory(role).write_bytes(raw)
            self.pins[role] = PACK.sha(raw)
        self.args = dict(tree=str(self.inputs), inventories=str(self.inventories), output=str(self.out),
                         gvisor=str(self.gvisor), gvisor_pin=PACK.sha(self.gvisor.read_bytes()), pins=self.pins,
                         target='debian:12')

    def inventory(self, role):
        return self.inventories/(P.NAMES[role]+'.payload.json')

    def source_name(self, role):
        return '/usr/share/licenses/' + P.NAMES[role] + '/SOURCE.json'

    def replace_payload(self, rows, name, raw):
        self.paths[name].write_bytes(raw)
        row = next(item for item in rows if item['path'] == name)
        row.update(bytes=len(raw), sha256=PACK.sha(raw))

    def refresh_source(self, role, rows):
        # Deliberately reverse the file order and include extra review metadata.
        files = [dict(role=role, destination=row['path'], sourceSha256=row['sha256'],
                      sourceBytes=row['bytes'], measuredVersion=None if row['path'] == P.LIBRARY else 'fixture')
                 for row in reversed(rows) if row['path'] in P.EXECUTABLES[role] or row['path'] == P.LIBRARY]
        archive = next(row for row in rows if row['path'].endswith('/LICENSES.tar.gz'))
        source = dict(package=P.NAMES[role], version='1.2.3', inputs=dict(role=role, files=files),
                      review=dict(archiveSha256=archive['sha256'], fixture=True), synthetic=True)
        self.replace_payload(rows, self.source_name(role), E.canonical(source))

    def repin(self, role, changes, *, refresh=False):
        inventory = self.inventory(role)
        data = json.loads(inventory.read_bytes())
        for name, raw in changes.items():
            self.replace_payload(data['files'], name, raw)
        if refresh:
            self.refresh_source(role, data['files'])
        content = E.canonical(data)
        inventory.write_bytes(content)
        self.pins[role] = PACK.sha(content)

    def cli(self, *extra, code=0):
        args = [sys.executable, '-I', '-B', str(SCRIPT), '--target', self.args['target'],
                '--inputs', str(self.inputs), '--inventories', str(self.inventories),
                '--output', str(self.out), '--gvisor', str(self.gvisor), '--gvisor-sha256', self.args['gvisor_pin']]
        for role in P.ROLES:
            args.extend(['--'+role+'-sha256', self.pins[role]])
        result = subprocess.run([*args, *extra], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        self.assertEqual(code, result.returncode, result)
        if code:
            self.assertEqual(b'', result.stdout)
            self.assertTrue(result.stderr)
            return result.stderr
        return json.loads(result.stdout)

    def test_independent_public_round_trip_and_reproducibility(self):
        previous = None
        for platform in ('debian:12', 'debian:13', 'rocky:9.9', 'rocky:10.3'):
            self.args['target'] = platform
            self.out = self.root/platform.replace(':', '-')
            result = self.cli()
            self.assertEqual({'manifest.json', 'engine.tar'}, set(os.listdir(self.out)))
            self.assertEqual(0o700, stat.S_IMODE(self.out.stat().st_mode))
            for child in self.out.iterdir():
                self.assertEqual(0o600, stat.S_IMODE(child.stat().st_mode))
            self.assertTrue(result['independentReviewRequired'])
            self.assertEqual(result['inventorySha256'], self.pins)
            verified = E.verify(str(self.out/'engine.tar'), E.target(platform), str(self.out/'manifest.json'),
                                result['manifestSha256'])
            self.assertEqual(27, verified['engineFiles'])
            self.assertEqual(9, verified['gvisorFiles'])
            self.assertTrue(verified['integrityVerified'])
            self.assertFalse(any(verified[name] for name in ('healthArchivePresent', 'installed', 'servicesStarted',
                                                             'signatureVerified', 'productionAuthorized')))
            current = (self.out/'engine.tar').read_bytes()
            if previous is not None:
                self.assertEqual(current, previous)
            previous = current

    def test_producer_layout_is_explicit(self):
        for role in P.ROLES:
            for name in P.files_for(role):
                target = self.inputs/P.NAMES[role]/name[1:]
                target.parent.mkdir(parents=True, exist_ok=True)
                self.paths[name].rename(target)
        self.cli(code=1)
        self.assertFalse(self.out.exists())
        self.assertEqual(27, self.cli('--layout', 'sources')['engineFiles'])


    def refuse(self, **args):
        with self.assertRaises((ValueError, OSError)):
            PACK.assemble(**dict(self.args, **args))
        self.assertFalse(self.out.exists())

    def test_pins_are_mandatory_and_independent(self):
        for role in P.ROLES:
            self.refuse(pins=dict(self.pins, **{role: 'b'*64}))
        for invalid in ['', '0'*64, 'f'*64, self.args['gvisor_pin'].upper()]:
            self.refuse(gvisor_pin=invalid)
        self.cli('--engine-sha256', self.pins['engine'], code=2)
        self.cli('--target', 'rocky:10.3', code=2)
        self.refuse(target='rocky:10')

    def test_inventory_format_must_match_even_when_repinned(self):
        inventory = self.inventory('engine')
        raw = inventory.read_bytes()
        for malformed in (raw[:-1], b'{"scope":"unexpected",'+raw[1:], raw+b'\n'):
            inventory.write_bytes(malformed)
            self.pins['engine'] = PACK.sha(malformed)
            self.refuse()
        for key, value in [('path', '/usr/../unexpected'), ('mode', 0o4755), ('uid', False),
                           ('type', 'symlink'), ('bytes', 1024**3), ('sha256', '0'*64)]:
            data = json.loads(raw)
            data['files'][0][key] = value
            content = E.canonical(data)
            inventory.write_bytes(content)
            self.pins['engine'] = PACK.sha(content)
            self.refuse()

    def test_mixed_build_revisions_and_wrong_roles_refused(self):
        inventory = self.inventory('compose')
        raw = inventory.read_bytes()
        for key, invalid in [('role', 'cli'), ('name', 'other'), ('architecture', 'arm64'),
                             ('version', '1.2.3-1.doxentriq.3.el10'), ('version', '1.2.3-1.doxentriq.2.el9')]:
            data = json.loads(raw)
            data['package'][key] = invalid
            content = E.canonical(data)
            inventory.write_bytes(content)
            self.pins['compose'] = PACK.sha(content)
            self.refuse()

    def test_affected_library_refused_before_any_output(self):
        digest = PACK.sha(self.paths[P.LIBRARY].read_bytes())
        with patch.object(E, 'BLOCKED_LIBSECCOMP_SHA256', digest), self.assertRaisesRegex(E.Refused, 'libseccomp'):
            PACK.assemble(**self.args)
        self.assertFalse(self.out.exists())

    def test_private_library_must_match_expected_elf_dependencies(self):
        inventory = self.inventory('containerd')
        data = json.loads(inventory.read_bytes())
        data['linkage']['runc']['needed'] = ['libc.so.6', 'libm.so.6', 'libseccomp.so.2']
        raw = E.canonical(data)
        inventory.write_bytes(raw)
        self.pins['containerd'] = PACK.sha(raw)
        self.refuse()

    def reject_source(self, role, source):
        raw = source if isinstance(source, bytes) else E.canonical(source)
        self.repin(role, {self.source_name(role): raw})
        self.refuse()

    def test_repinned_source_binds_package_version_and_archive(self):
        role = 'compose'
        valid = json.loads(self.paths[self.source_name(role)].read_bytes())
        for label, change in (
                ('swapped', self.paths[self.source_name('cli')].read_bytes()),
                ('package', dict(valid, package=P.NAMES['cli'])),
                ('version', dict(valid, version='1.2.4')),
                ('role', dict(valid, inputs=dict(valid['inputs'], role='cli'))),
                ('archive', dict(valid, review=dict(archiveSha256='b'*64)))):
            with self.subTest(field=label):
                self.reject_source(role, change)

    def test_repinned_source_needs_each_binary_and_private_library_once(self):
        for role in P.ROLES:
            valid = json.loads(self.paths[self.source_name(role)].read_bytes())
            files = valid['inputs']['files']
            cases = [('missing-' + row['destination'], files[:i] + files[i+1:]) for i, row in enumerate(files)]
            cases.append(('extra', files + [files[0]]))
            if len(files) > 1:
                cases.append(('duplicate', files[:-1] + [files[0]]))
            for label, changed in cases:
                with self.subTest(role=role, case=label):
                    self.reject_source(role, dict(valid, inputs=dict(role=role, files=changed)))
            # Restore this package, so no earlier failure masks the next role.
            self.repin(role, {self.source_name(role): E.canonical(valid)})

    def test_repinned_source_rows_bind_each_role_path_digest_size_and_version(self):
        role = 'containerd'
        raw = self.paths[self.source_name(role)].read_bytes()
        for item in json.loads(raw)['inputs']['files']:
            name = item['destination']
            invalid = [('role', 'engine'), ('destination', '/usr/bin/docker'), ('sourceSha256', 'd'*64),
                       ('sourceBytes', item['sourceBytes'] + 1), ('sourceBytes', float(item['sourceBytes'])),
                       ('sourceBytes', True), ('sourceSha256', []), ('destination', {}), ('measuredVersion', 1)]
            if name != P.LIBRARY:
                invalid.extend([('measuredVersion', None), ('measuredVersion', '')])
            for key, value in invalid:
                with self.subTest(destination=name, field=key, value=value):
                    source = json.loads(raw)
                    row = next(f for f in source['inputs']['files'] if f['destination'] == name)
                    row[key] = value
                    self.reject_source(role, source)

    def test_repinned_source_requires_ascii_json_and_typed_records(self):
        role = 'cli'
        valid = json.loads(self.paths[self.source_name(role)].read_bytes())
        malformed = (
            b'{', b'[]', b'{"note":"\xc3\xa9",' + E.canonical(valid)[1:],
            dict(valid, package=[]), dict(valid, version=123), dict(valid, review=None),
            dict(valid, review=dict(archiveSha256=12)), dict(valid, inputs=[]),
            dict(valid, inputs=dict(role=role, files={})), dict(valid, inputs=dict(role=role, files=[None])))
        for index, source in enumerate(malformed):
            with self.subTest(case=index):
                self.reject_source(role, source)

    def test_repinned_changed_binary_or_archive_needs_matching_source(self):
        role = 'engine'
        for name in (P.EXECUTABLES[role][0], '/usr/share/licenses/' + P.NAMES[role] + '/LICENSES.tar.gz'):
            original = self.paths[name].read_bytes()
            with self.subTest(member=name):
                self.repin(role, {name: original[:-1]+b'X'})
                self.refuse()
                self.repin(role, {name: original})

    def repin_pair(self, runc, library):
        self.repin('containerd', {'/usr/bin/runc': runc, P.LIBRARY: library}, refresh=True)

    def test_target_baseline_applies_before_output_even_when_repinned(self):
        for component in ('runc', 'private libseccomp'):
            runc = 'GLIBC_2.38' if component == 'runc' else 'GLIBC_2.34'
            library = 'GLIBC_2.38' if component != 'runc' else 'GLIBC_2.34'
            self.repin_pair(PAIR.elf('runc', versions=[('libc.so.6', [runc])]),
                            PAIR.elf('library', versions=[('libc.so.6', [library])]))
            diagnostic = self.cli(code=1)
            self.assertIn(f'{component} requires GLIBC_2.38'.encode(), diagnostic)
            self.assertIn(b'The target baseline is GLIBC_2.36', diagnostic)
            self.assertFalse(self.out.exists())
            for platform, limit in [('debian:12', '2.36'), ('rocky:9.4', '2.34')]:
                with self.subTest(component=component, platform=platform), self.assertRaisesRegex(
                        E.Refused, component + ' requires GLIBC_2.38.*baseline is GLIBC_' + limit):
                    PACK.assemble(**dict(self.args, target=platform))
                self.assertFalse(self.out.exists())
            for platform in ('debian:13', 'rocky:10.2'):
                path = self.root/(component + '-' + platform.replace(':', '-'))
                result = PACK.assemble(**dict(self.args, target=platform, output=str(path)))
                self.assertTrue(result['integrityVerified'])
                self.assertFalse(result['installed'])

    def test_exact_target_boundaries_and_malformed_metadata(self):
        library = self.paths[P.LIBRARY].read_bytes()
        for platform, minor in [('rocky:9.9', 34), ('rocky:10.3', 39), ('debian:12', 36), ('debian:13', 41)]:
            path = self.root/platform.replace(':', '-')
            self.repin_pair(PAIR.elf('runc', versions=[('libc.so.6', [f'GLIBC_2.{minor}'])]), library)
            self.assertTrue(PACK.assemble(**dict(self.args, target=platform, output=str(path)))['integrityVerified'])
            self.repin_pair(PAIR.elf('runc', versions=[('libc.so.6', [f'GLIBC_2.{minor+1}'])]), library)
            self.refuse(target=platform)
        self.repin_pair(PAIR.elf('runc'), library)
        self.refuse()
        self.repin_pair(PAIR.elf('runc', versions=[('libc.so.6', ['GLIBC_2.34'])]),
                        PAIR.tag_change(library, 0x6fffffff, new_value=2))
        self.refuse()

    def test_payload_byte_or_mode_drift_blocks_assembly(self):
        path = self.paths['/usr/bin/docker']
        path.chmod(0o644)
        self.refuse()
        path.chmod(0o755)
        path.write_bytes(path.read_bytes()[:-1]+b'X')
        self.refuse()

    def test_runtime_requires_valid_compression_and_complete_layout(self):
        for raw in [b'bad', ARCHIVE.compress(ARCHIVE.pack(ARCHIVE.runtime()[:-1]))]:
            self.gvisor.write_bytes(raw)
            self.refuse(gvisor_pin=PACK.sha(raw))

    def test_inventory_files_are_a_closed_set(self):
        extra = self.inventories/'unapproved'
        extra.touch()
        self.refuse()
        extra.unlink()
        self.inventory('cli').unlink()
        self.refuse()

    def test_links_and_hardlinks_are_refused_for_all_input_types(self):
        extra = self.root/'alias'
        for path in (self.gvisor, self.inventory('cli'), self.paths['/usr/bin/docker']):
            extra.hardlink_to(path)
            self.refuse()
            extra.unlink()
            path.rename(extra)
            path.symlink_to(extra)
            self.refuse()
            path.unlink()
            extra.rename(path)

    def test_ancestor_links_parent_references_and_nested_output_refused(self):
        alias = self.root/'alias'
        alias.symlink_to(self.inputs, target_is_directory=True)
        self.refuse(tree=str(alias))
        self.refuse(tree=str(self.inputs)+'/../inputs')
        self.refuse(output=str(alias/'new'))
        self.refuse(output=str(self.inputs/'new'))
        self.assertFalse((self.inputs/'new').exists())

    def test_no_overwrites_or_adoption_of_old_output(self):
        result = PACK.assemble(**self.args)
        manifest = self.out/'manifest.json'
        old = manifest.read_bytes()
        self.cli(code=1)
        self.assertEqual(PACK.sha(old), result['manifestSha256'])
        self.assertEqual(old, manifest.read_bytes())
        self.out = self.root/'alias'
        self.out.symlink_to(manifest.parent, target_is_directory=True)
        self.cli(code=1)
        self.assertEqual(old, manifest.read_bytes())

    def test_input_replacement_before_return_fails_and_preserves_output(self):
        emit = PACK.emit

        def replaced(*args):
            result = emit(*args)
            self.gvisor.rename(self.root/'retained')
            self.gvisor.write_bytes((self.root/'retained').read_bytes())
            return result

        with patch.object(PACK, 'emit', side_effect=replaced), self.assertRaisesRegex(ValueError, 'changed'):
            PACK.assemble(**self.args)
        self.assertTrue(self.out.is_dir())
        with self.assertRaises(FileExistsError):
            PACK.assemble(**self.args)

    def test_failed_public_readback_leaves_files_for_inspection(self):
        with patch.object(E, 'verify', side_effect=ValueError('bad readback')), self.assertRaisesRegex(ValueError, 'bad readback'):
            PACK.assemble(**self.args)
        self.assertEqual({'manifest.json', 'engine.tar'}, set(os.listdir(self.out)))

    def test_no_process_or_payload_execution_and_no_unrequested_members(self):
        (self.inputs/'unrelated').write_text('not a member')
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected process')):
            result = PACK.assemble(**self.args)
        self.assertEqual(27, result['engineFiles'])


if __name__ == '__main__':
    unittest.main()
