"""Exercise the build coordinator with inert files and simulated RPM results."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('build', Path(__file__).with_name('build.py'))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
examples = builder.sibling('test_producer')
producer = builder.producer


@unittest.skipUnless(sys.platform == 'linux', 'Linux RPM builder')
class Coordinator(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.base = Path(private.name)
        self.output = self.base / 'new'
        self.manifest = examples.fixture()
        raw = producer.canonical(self.manifest)
        self.pin = hashlib.sha256(raw).hexdigest()
        self.source = self.base / 'manifest.json'
        self.source.write_bytes(raw)
        self.inputs = self.base / 'inputs'
        for item in self.manifest['packages']:
            for row in item['files']:
                file = self.inputs / row['path'][1:]
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_bytes(examples.payload(row['path']))
                file.chmod(row['mode'])
        self.report = dict(payloadComparisonComplete=True, headersOnly=False,
                           inventorySha256={}, packages={})
        for role in producer.ROLES:
            data = producer.payload_inventory(self.manifest, role)
            self.report['inventorySha256'][role] = hashlib.sha256(data).hexdigest()
            self.report['packages'][role] = dict(
                rpmSha256=hashlib.sha256(role.encode()).hexdigest(),
                payloadFilesChecked=len(producer.files_for(role)),
                build=dict(epoch=self.manifest['sourceDateEpoch'], compression='zstd'))

    def simulate(self, second):
        with patch.object(builder, 'build_one') as build, \
                patch.object(builder.verifier, 'verify', side_effect=[self.report, second]):
            result = builder.build(self.source, self.pin, self.inputs, self.output)
        self.assertEqual(build.call_count, 8)
        return result

    def test_no_root(self):
        with patch.object(os, 'geteuid', return_value=0), self.assertRaises(ValueError):
            builder.build(self.source, self.pin, self.inputs, self.output)
        self.assertFalse(self.output.exists())

    def test_paths_and_fixed_commands(self):
        for unsafe in ['name with space', '$(pwd)', 'name%{lua}', 'foo/../x', 'line\nbreak']:
            with self.assertRaises(ValueError):
                builder.output_path(self.base / unsafe)
        alias = self.base / 'alias'
        alias.symlink_to(self.inputs)
        with self.assertRaises(ValueError):
            builder.output_path(alias / 'x')
        args = builder.command(self.output, self.output / 'first', 'cli')
        self.assertEqual(args[:2], ['/usr/bin/rpmbuild', '-bb'])
        self.assertIn('use_source_date_epoch_as_buildtime 1', args)
        self.assertIn('clamp_mtime_to_source_date_epoch 1', args)
        with self.assertRaises(ValueError):
            builder.command(self.output, self.output / 'first', '../other')

    def test_incomplete_or_substituted_result(self):
        for variant in ['headers', 'inventory', 'truncated', 'date']:
            bad = copy.deepcopy(self.report)
            if variant == 'headers':
                bad['headersOnly'] = True
            elif variant == 'inventory':
                bad['inventorySha256']['cli'] = 'f' * 64
            elif variant == 'truncated':
                bad['packages']['cli']['payloadFilesChecked'] -= 1
            else:
                bad['packages']['engine']['build']['epoch'] += 1
            with self.assertRaises(ValueError):
                builder.check_run(bad, self.manifest)

    def test_substituted_recipe_never_runs(self):
        producer.stage(self.source.read_bytes(), self.pin, input_root=self.inputs, output_root=self.output)
        (self.output / 'SPECS/doxentriq-engine.spec').write_bytes(b'changed')
        with patch.object(builder.subprocess, 'Popen') as launch, self.assertRaises(ValueError):
            builder.build_one(self.output, self.output / 'first', self.manifest, 'engine')
        launch.assert_not_called()

    @unittest.skipIf(getattr(os, 'geteuid', lambda: 0)() == 0, 'Use an unprivileged builder account')
    def test_no_report_after_mismatch(self):
        second = copy.deepcopy(self.report)
        second['packages']['engine']['rpmSha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.simulate(second)
        self.assertTrue((self.output / 'second').is_dir())
        self.assertFalse((self.output / 'comparison.json').exists())

    @unittest.skipIf(getattr(os, 'geteuid', lambda: 0)() == 0, 'Use an unprivileged builder account')
    def test_completed_output_cannot_be_reused(self):
        result = self.simulate(copy.deepcopy(self.report))
        self.assertFalse(result['qualified'])
        self.assertTrue(result['byteIdentical'])
        report = self.output / 'comparison.json'
        self.assertEqual(json.loads(report.read_bytes()), result)
        with self.assertRaises(FileExistsError):
            self.simulate(self.report)
        self.assertEqual(json.loads(report.read_bytes()), result)


if __name__ == '__main__':
    unittest.main()
