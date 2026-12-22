"""Closed company source registry checks; no package or profile is issued."""
import ast
import base64
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
NAMES = ('company_prerequisites.py', 'company_prerequisite_runtime.py', 'company_prerequisite_inputs.py')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('prerequisite_package_builder', ROOT / 'deploy/installer/build-package.py')
W = load('prerequisite_package_worker', ROOT / 'deploy/installer/company_install.py')


def capture(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                base64=base64.b64encode(raw).decode('ascii'))


def inert_registry():
    # Other trusted modules are pure stand-ins, so Windows can exercise the
    # registry without importing Linux-only native code or observing a host.
    result = {name: capture(b'FIXTURE_ONLY = True\n') for name in B.TRUSTED}
    for name in NAMES:
        result[name] = capture((ROOT / B.TRUSTED[name]).read_bytes())
    return result


class Tests(unittest.TestCase):
    def test_emitted_worker_binds_exact_maintained_modules_and_size_cap(self):
        artifacts = B.assemble(ROOT, 'f' * 64, reader=lambda path: path.read_bytes())
        worker = artifacts['company_install.py']
        tree = ast.parse(worker)
        records = ast.literal_eval(next(row.value for row in tree.body
            if isinstance(row, ast.Assign) and any(isinstance(target, ast.Name)
            and target.id == 'TRUSTED_CODE' for target in row.targets)))
        self.assertEqual(set(records), set(B.TRUSTED))
        for name in NAMES:
            self.assertEqual(records[name], capture((ROOT / B.TRUSTED[name]).read_bytes()))
        self.assertLessEqual(len(worker), 524288)
        self.assertLessEqual(len(artifacts['company-install.sh']), 32768)
        self.assertIn(hashlib.sha256(worker).hexdigest().encode('ascii'), artifacts['company-install.sh'])

    def test_exact_registry_loads_prerequisite_definitions_without_admission(self):
        modules = W.load_trusted(inert_registry())
        self.assertEqual(set(modules), set(B.TRUSTED))
        self.assertTrue(callable(modules[NAMES[0]].bind))
        self.assertTrue(callable(modules[NAMES[1]].readback))
        self.assertFalse(hasattr(modules[NAMES[1]], 'QUALIFIED_PROFILE'))

    def test_missing_required_module_and_extra_source_are_refused(self):
        for name in NAMES:
            records = inert_registry()
            del records[name]
            with self.assertRaises(W.FoundationUnavailable):
                W.load_trusted(records)
        records = inert_registry()
        records['unreviewed_backend.py'] = capture(b'raise AssertionError("executed")\n')
        with self.assertRaises(W.FoundationUnavailable):
            W.load_trusted(records)

    def test_prerequisite_bytes_are_checked_before_that_module_executes(self):
        for name in NAMES:
            records = inert_registry()
            records[name]['base64'] = base64.b64encode(b'raise AssertionError("executed")\n').decode('ascii')
            with self.assertRaises(W.FoundationUnavailable):
                W.load_trusted(records)

    def test_prerequisite_hash_or_size_tampering_is_refused(self):
        for name in NAMES:
            for field, value in (('sha256', '0' * 64), ('bytes', 0)):
                records = inert_registry()
                records[name][field] = value
                with self.assertRaises(W.FoundationUnavailable):
                    W.load_trusted(records)


if __name__ == '__main__':
    unittest.main()
