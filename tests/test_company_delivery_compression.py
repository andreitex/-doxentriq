"""Bounded delivery decoding and actual producer/legacy compatibility; no host effects."""
import ast
import base64
from contextlib import contextmanager
import copy
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import zlib

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT/'deploy/installer'/file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('compressed_delivery_builder', 'build-native-retention-package.py')
W = load('compressed_delivery_worker', 'company_native_retention.py')


@contextmanager
def isolated_modules():
    before = set(sys.modules)
    try:
        yield
    finally:
        for name in set(sys.modules)-before:
            sys.modules.pop(name, None)


class Delivery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with isolated_modules():
            cls.worker = B.assemble(ROOT, 'a'*64, reader=lambda p, n: p.read_bytes())
        cls.package = next(ast.literal_eval(n.value) for n in ast.parse(cls.worker).body
                           if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                           and n.targets[0].id == 'PACKAGE')
        cls.pin = cls.package['authentication']['delivery_pin']
        cls.delivery = W.decode_delivery(cls.package['delivery'], cls.pin, compressed=True)

    @unittest.skipUnless(sys.platform == 'linux', 'the actual native modules require Linux')
    def test_real_producer_and_loader_preserve_original_authenticated_delivery(self):
        self.assertEqual(self.package['schemaVersion'], 3)
        self.assertEqual(B.pin(self.delivery), self.pin)
        version2 = copy.deepcopy(self.package)
        version2['schemaVersion'] = 2
        version2['programs'] = {name: B.encoded(W.decode_program(row, compressed_allowed=True))
                                for name, row in version2['programs'].items()}
        legacy = copy.deepcopy(version2)
        del legacy['schemaVersion']
        legacy['delivery'] = base64.b64encode(self.delivery).decode('ascii')
        for package in (self.package, version2, legacy):
            with self.subTest(version=package.get('schemaVersion', 'legacy')), isolated_modules():
                modules, raw, auth = W.load_package(package)
                self.assertEqual(raw, self.delivery)
                self.assertEqual(auth['delivery_pin'], self.pin)
                self.assertEqual(set(modules), set(B.PROGRAMS))
                # The original validator checks the complete decoded contract.
                modules['delivery'].validate_delivery(raw, delivery_pin=auth['delivery_pin'],
                    launch_pins=auth['launch_pins'], package_pins=auth['package_pins'],
                    operational_catalog=auth['operational_catalog'], fingerprint=auth['fingerprint'],
                    full_package_pin=auth['full_package_pin'])

    def test_actual_worker_recovers_capacity_without_raising_limits(self):
        encoded_before = len(base64.b64encode(self.delivery))
        encoded_after = len(self.package['delivery']['base64'])
        self.assertGreater(encoded_before-encoded_after, 500_000)
        self.assertLess(len(self.worker), 1536*1024)
        self.assertEqual(B.MAX_WORKER, 2*1024**2)
        self.assertEqual(W.MAX_DELIVERY, 1024**2)

    def test_truncated_concatenated_trailing_and_corrupt_streams_refuse_before_exec(self):
        packed = zlib.compress(self.delivery)
        for changed in (packed[:-1], packed+zlib.compress(b'another'), packed+b'trailing', b'not zlib'):
            value = copy.deepcopy(self.package)
            value['delivery'] = dict(encoding='zlib-base64', **B.encoded(changed))
            with self.subTest(bytes=len(changed)), patch.object(W, 'ModuleType', side_effect=AssertionError('premature execution')):
                with self.assertRaises(ValueError):
                    W.load_package(value)

    def test_compressed_bytes_digest_and_decoded_pin_are_both_required(self):
        for field in ('packed-sha', 'packed-length', 'decoded-sha', 'decoded-length'):
            value = copy.deepcopy(self.package)
            if field == 'packed-sha': value['delivery']['sha256'] = '0'*64
            elif field == 'packed-length': value['delivery']['bytes'] += 1
            elif field == 'decoded-sha': value['authentication']['delivery_pin']['sha256'] = '0'*64
            else: value['authentication']['delivery_pin']['bytes'] -= 1
            with self.subTest(field=field), patch.object(W, 'ModuleType', side_effect=AssertionError('premature execution')):
                with self.assertRaises(ValueError): W.load_package(value)

    def test_expansion_bomb_stops_at_declared_decoded_bound(self):
        packed = zlib.compress(b'x'*(8*W.MAX_DELIVERY))
        value = dict(encoding='zlib-base64', **B.encoded(packed))
        with self.assertRaises(ValueError):
            W.decode_delivery(value, B.pin(b'x'), compressed=True)

    def test_encoded_limit_is_checked_before_allocating_decoded_bytes(self):
        value = dict(encoding='zlib-base64', bytes=1, sha256='0'*64, base64='A'*8)
        with patch.object(W.base64, 'b64decode', side_effect=AssertionError('oversized decode')):
            with self.assertRaises(ValueError): W.decode_delivery(value, B.pin(b'x'), compressed=True)
            with self.assertRaises(ValueError): W.decode_delivery('A'*8, B.pin(b'x'), compressed=False)

    def test_full_decoded_boundary_accepts_incompressible_content(self):
        raw = hashlib.shake_256(b'deterministic boundary fixture').digest(W.MAX_DELIVERY)
        self.assertEqual(W.decode_delivery(B.compressed_delivery(raw), B.pin(raw), compressed=True), raw)
        for raw in (b'', b'x'*(W.MAX_DELIVERY+1)):
            with self.assertRaises(ValueError): B.compressed_delivery(raw)

    def test_unknown_version_shape_encoding_and_invalid_pin_refused(self):
        changes = (
            lambda p: p.update(schemaVersion=4),
            lambda p: p.update(schemaVersion=True),
            lambda p: p.update(extra='unexpected'),
            lambda p: p['delivery'].update(encoding='gzip-base64'),
            lambda p: p['delivery'].update(extra=True),
            lambda p: p['authentication']['delivery_pin'].update(bytes=True),
            lambda p: p['authentication']['delivery_pin'].update(bytes=W.MAX_DELIVERY+1),
            lambda p: p['delivery'].update(bytes=W.MAX_PACKED_DELIVERY+1),
        )
        for change in changes:
            value = copy.deepcopy(self.package); change(value)
            with self.subTest(change=changes.index(change)), patch.object(W, 'ModuleType', side_effect=AssertionError('premature execution')):
                with self.assertRaises(ValueError): W.load_package(value)

    def test_compressed_program_preserves_exact_source_and_legacy_rows(self):
        for name, row in self.package['programs'].items():
            raw = (ROOT/B.PROGRAMS[name]).read_bytes()
            self.assertEqual(W.decode_program(row, compressed_allowed=True), raw)
            self.assertEqual({k: row[k] for k in ('bytes', 'sha256')}, B.pin(raw))
            self.assertEqual('payload' in row, name.startswith('acme_'))
            self.assertEqual(W.decode_program(B.encoded(raw), compressed_allowed=False), raw)

    def test_compressed_program_tampering_refused_before_any_execution(self):
        original = b'harmless = True\n'
        packed = zlib.compress(original)
        cases = [B.compressed_program(original)]
        cases[0]['sha256'] = '0'*64
        for bad in (packed[:-1], packed+zlib.compress(b'more'), packed+b'trailing', b'not zlib'):
            cases.append(dict(**B.pin(original), encoding='zlib-base64', payload=B.encoded(bad)))
        for field in ('bytes', 'sha256'):
            row = B.compressed_program(original)
            row['payload'][field] = row['payload'][field]+1 if field == 'bytes' else '0'*64
            cases.append(row)
        for row in cases:
            value = copy.deepcopy(self.package)
            # Last capture must fail before even the first program can execute.
            value['programs'][next(reversed(value['programs']))] = row
            with self.subTest(row=row), patch.object(W, 'ModuleType', side_effect=AssertionError('premature execution')):
                with self.assertRaises(ValueError): W.load_package(value)

    def test_program_caps_apply_before_base64_or_expansion(self):
        row = dict(bytes=1, sha256='0'*64, base64='A'*8)
        with patch.object(W.base64, 'b64decode', side_effect=AssertionError('oversized decode')):
            with self.assertRaises(ValueError): W.decode_program(row, compressed_allowed=False)
            compressed = dict(**B.pin(b'x'), encoding='zlib-base64', payload=row)
            with self.assertRaises(ValueError): W.decode_program(compressed, compressed_allowed=True)
        bomb = dict(**B.pin(b'x'), encoding='zlib-base64', payload=B.encoded(zlib.compress(b'x'*(8*W.MAX_PROGRAM))))
        with self.assertRaises(ValueError): W.decode_program(bomb, compressed_allowed=True)

    def test_program_boundary_and_invalid_shapes(self):
        raw = hashlib.shake_256(b'incompressible program boundary').digest(W.MAX_PROGRAM)
        self.assertEqual(W.decode_program(B.compressed_program(raw), compressed_allowed=True), raw)
        for raw in (b'', b'x'*(W.MAX_PROGRAM+1)):
            with self.assertRaises(ValueError): B.compressed_program(raw)
        valid = B.compressed_program(b'x')
        changes = (
            lambda r: r.update(bytes=True), lambda r: r.update(bytes=W.MAX_PROGRAM+1),
            lambda r: r.update(encoding='gzip-base64'), lambda r: r.update(extra=True),
            lambda r: r['payload'].update(bytes=True), lambda r: r['payload'].update(extra=True),
            lambda r: r['payload'].update(bytes=W.MAX_PROGRAM+1025),
        )
        for change in changes:
            row = copy.deepcopy(valid); change(row)
            with self.assertRaises(ValueError): W.decode_program(row, compressed_allowed=True)

    def test_old_schemas_do_not_silently_accept_new_program_encoding(self):
        for version in ('legacy', 2):
            value = copy.deepcopy(self.package)
            if version == 'legacy':
                del value['schemaVersion']
                value['delivery'] = base64.b64encode(self.delivery).decode('ascii')
            else: value['schemaVersion'] = version
            with self.subTest(version=version), patch.object(W, 'ModuleType', side_effect=AssertionError('premature execution')):
                with self.assertRaises(ValueError): W.load_package(value)

    def test_program_set_rejected_before_decoding_untrusted_captures(self):
        for change in ('extra', 'missing', 'wrong-type'):
            value = copy.deepcopy(self.package)
            if change == 'extra': value['programs']['arbitrary'] = B.encoded(b'x')
            elif change == 'missing': del value['programs']['station']
            else: value['programs'] = []
            with self.subTest(change=change), patch.object(W, 'decode_program', side_effect=AssertionError('premature decoding')):
                with self.assertRaises(ValueError): W.load_package(value)


if __name__ == '__main__':
    unittest.main(verbosity=2)
