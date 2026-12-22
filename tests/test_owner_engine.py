"""Offline owner engine transport tests. Synthetic ELF headers, no host actions."""
import copy
import ctypes
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT/'scripts/owner_engine.py'


def load(path):
    spec = importlib.util.spec_from_file_location('fixture_' + path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


E = load(SCRIPT)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def elf():
    header = bytearray(128)
    header[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQ', header, 16, 3, 62, 1, 0, 64)
    struct.pack_into('<HHH', header, 52, 64, 56, 1)
    return bytes(header)


def pack(entries, fmt=tarfile.USTAR_FORMAT):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=fmt) as tar:
        for entry in entries:
            if isinstance(entry, tarfile.TarInfo):
                tar.addfile(entry)
                continue
            path, raw, mode = entry
            member = tarfile.TarInfo(path)
            member.mode = mode
            if raw is None:
                member.type = tarfile.DIRTYPE
                tar.addfile(member)
            else:
                member.size = len(raw)
                tar.addfile(member, io.BytesIO(raw))
    return buf.getvalue()


def compress(data):
    lib = ctypes.CDLL('libzstd.so.1')
    f = lib.ZSTD_compress
    f.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
    f.restype = ctypes.c_size_t
    out = ctypes.create_string_buffer(2*len(data)+1024)
    size = f(out, len(out), data, len(data), 3)
    if size > len(out):
        raise AssertionError('Fixture compression failed')
    return out.raw[:size]


def runtime(layout=E.LAYOUTS[-1]):
    dirs = [('gvisor-bin', None, 0o755)] if layout != set(E.PRIMARY) else []
    return dirs + [(path, elf(), 0o755) for path in sorted(layout)]


def probe():
    return [('.', None, 0o755), ('fixture', b'unchanged', 0o444), ('health', elf(), 0o555)]


class LibraryPolicy(unittest.TestCase):
    def test_exact_affected_digest_and_destination(self):
        digest = '0b6fa97c5d7a662a2e1133c9ed67a85fd5dc73813439dcb2cd31d98c3be3b5eb'
        row = dict(path='/' + E.LIBRARY, sha256=digest)
        with self.assertRaisesRegex(E.Refused, 'libseccomp.*reviewed engine rebuild'):
            E.check_library([row])
        E.check_library([dict(row, sha256=digest[:-1] + 'a'), dict(row, path='/usr/bin/runc')])


@unittest.skipUnless(sys.platform == 'linux', 'Native Linux reader')
class Inspection(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = str(self.root/'engine.tar')
        self.manifest = str(self.root/'proposed.json')
        self.target = E.target('rocky:10.3')
        self.rows = [(name, elf(), 0o755) for name in sorted(E.EXECUTABLES)]
        self.rows += [(name, elf() if name == E.LIBRARY else b'data', 0o644) for name in sorted(E.SUPPORT)]
        self.gz = compress(pack(runtime()))
        self.rows.append((E.RUNTIMES[0], self.gz, 0o600))
        self.write()

    def write(self, rows=None):
        Path(self.bundle).write_bytes(pack(self.rows if rows is None else rows))

    def approve(self, value=None):
        raw = E.canonical(E.plan(self.bundle, self.target) if value is None else value)
        Path(self.manifest).write_bytes(raw)
        return sha(raw)

    def verify(self, pin):
        return E.verify(self.bundle, self.target, self.manifest, pin)

    def cli(self, *args, status=0):
        result = subprocess.run([sys.executable, '-I', '-B', SCRIPT, *args], stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=15)
        self.assertEqual(status, result.returncode, result)
        if status:
            self.assertEqual(b'', result.stdout)
            self.assertTrue(result.stderr)
        return result.stdout

    def test_cli_complete_private_probe_layout(self):
        rows = self.rows[:-1] + [(E.PROBE, pack(probe()), 0o600), (E.RUNTIMES[1], self.gz, 0o600)]
        Path(self.bundle).write_bytes(pack(rows, tarfile.PAX_FORMAT))
        args = ['--bundle', self.bundle, '--target', 'rocky:10.3']
        raw = self.cli('plan', *args)
        Path(self.manifest).write_bytes(raw)
        result = json.loads(self.cli('verify', *args, '--manifest', self.manifest, '--manifest-sha256', sha(raw)))
        self.assertEqual(27, result['engineFiles'])
        self.assertEqual(9, result['gvisorFiles'])
        self.assertTrue(result['healthArchivePresent'] and result['integrityVerified'])
        for key in ('signatureVerified', 'productionAuthorized', 'installed', 'servicesStarted'):
            self.assertFalse(result[key])
        self.assertEqual({'engine.tar', 'proposed.json'}, {p.name for p in self.root.iterdir()})

    def test_supported_targets_and_exact_set(self):
        producer = load(ROOT/'tools/engine-rpm/producer.py')
        expected = {name for role in producer.ROLES for name in producer.files_for(role)}
        self.assertEqual(27, len(expected))
        for platform in ['debian:12', 'debian:13', 'rocky:9.9', 'rocky:10.3']:
            self.target = E.target(platform)
            self.assertTrue(self.verify(self.approve())['integrityVerified'])
            self.assertEqual({r['path'] for r in json.loads(Path(self.manifest).read_bytes())['files']}, expected)

    def test_all_supported_runtime_layouts(self):
        for layout in E.LAYOUTS:
            self.rows[-1] = (E.RUNTIMES[0], compress(pack(runtime(layout))), 0o600)
            self.write()
            self.assertEqual(len(layout), self.verify(self.approve())['gvisorFiles'])


    def test_explicit_target_pin_and_no_duplicate_options(self):
        pin = self.approve()
        for bad in ['0'*64, 'f'*64, pin.upper(), '']:
            with self.assertRaises(E.Refused):
                self.verify(bad)
        with self.assertRaises(E.Refused):
            E.verify(self.bundle, E.target('debian:12'), self.manifest, pin)
        for target in ['rocky:9', 'rocky:9.3', 'rocky:10', 'rocky:10.0', 'debian:14', 'ubuntu:24']:
            with self.assertRaises(E.Refused):
                E.target(target)
        self.cli('plan', '--target', 'debian:13', '--bundle', self.bundle, '--bundle', self.bundle, status=2)
        self.cli('verify', '--target', 'debian:13', '--bundle', self.bundle, '--manifest', self.manifest, status=2)
        self.cli('install', status=2)

    def test_affected_library_measured_even_with_rewritten_manifest_and_fresh_pin(self):
        approved = E.plan(self.bundle, self.target)
        original = self.approve(approved)
        library = next(row for row in approved['files'] if row['path'] == '/' + E.LIBRARY)
        library['sha256'] = sha(b'claimed replacement')
        with patch.object(E, 'BLOCKED_LIBSECCOMP_SHA256', sha(elf())):
            with self.assertRaisesRegex(E.Refused, 'libseccomp'):
                E.plan(self.bundle, self.target)
            with self.assertRaisesRegex(E.Refused, 'libseccomp'):
                self.verify(original)
            with self.assertRaisesRegex(E.Refused, 'libseccomp'):
                self.verify(self.approve(approved))

    def test_manifest_digest_checked_before_bundle_and_bundle_before_inspection(self):
        pin = self.approve()
        with patch.object(E, 'inspect_bundle', side_effect=AssertionError('unexpected parser call')):
            changed = bytearray(Path(self.bundle).read_bytes())
            changed[768] ^= 1
            Path(self.bundle).write_bytes(changed)
            with self.assertRaisesRegex(E.Refused, 'Bundle digest'):
                self.verify(pin)
            Path(self.manifest).write_bytes(b'changed')
            with self.assertRaisesRegex(E.Refused, 'Manifest digest'):
                self.verify(pin)

    def test_even_a_pinned_manifest_must_match_every_actual_file_and_field(self):
        original = E.plan(self.bundle, self.target)
        for index in range(27):
            changed = copy.deepcopy(original)
            changed['files'][index]['sha256'] = 'c'*64
            with self.assertRaises(E.Refused):
                self.verify(self.approve(changed))
        for index in range(len(original['gvisor']['files'])):
            changed = copy.deepcopy(original)
            changed['gvisor']['files'][index]['bytes'] += 1
            with self.assertRaises(E.Refused):
                self.verify(self.approve(changed))
        for changed in [dict(original, installed=True), dict(original, schemaVersion=True),
                        dict(original, scope='OTHER'), dict(original, files=original['files'][:-1]),
                        dict(original, gvisor=dict(original['gvisor'], sha512='a'*128))]:
            with self.assertRaises(E.Refused):
                self.verify(self.approve(changed))
        raw = E.canonical(original)
        for malformed in [raw.rstrip(), b'{"scope":"OTHER",' + raw[1:], b'[]\n', b' '*65537]:
            Path(self.manifest).write_bytes(malformed)
            with self.assertRaises(E.Refused):
                self.verify(sha(malformed))

    def test_reject_missing_duplicate_or_extra_engine_files_and_runtime_aliases(self):
        for index in range(len(self.rows)):
            self.write(self.rows[:index]+self.rows[index+1:])
            with self.assertRaises(E.Refused):
                E.plan(self.bundle, self.target)
        for row in [self.rows[0], ('/usr/bin/dockerd', elf(), 0o755), ('usr/../extra', elf(), 0o755),
                    ('usr/bin/helper', elf(), 0o755), ('usr', None, 0o755), (E.RUNTIMES[1], self.gz, 0o600)]:
            self.write(self.rows + [row])
            with self.assertRaises(E.Refused):
                E.plan(self.bundle, self.target)

    def test_modes_types_links_hidden_metadata_and_architecture(self):
        name = self.rows[0][0]
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.BLKTYPE, tarfile.DIRTYPE,
                     tarfile.XHDTYPE, tarfile.GNUTYPE_LONGNAME):
            entry = tarfile.TarInfo(name)
            entry.type = kind
            entry.mode = 0o755
            self.write([entry] + self.rows[1:])
            with self.assertRaises(E.Refused):
                E.plan(self.bundle, self.target)
        wrong = bytearray(elf())
        wrong[18] = 183
        for payload, mode in [(elf(), 0o777), (elf(), 0o4755), (b'#!/bin/sh\n', 0o755),
                              (bytes(wrong), 0o755), (b'', 0o755)]:
            self.write([(name, payload, mode)] + self.rows[1:])
            with self.assertRaises(E.Refused):
                E.plan(self.bundle, self.target)

    def test_archive_padding_and_truncation(self):
        raw = pack(self.rows)
        for bad in [raw[:512], raw[:-1], raw + raw, raw + b'X'*512, raw[:640]+b'X'+raw[641:]]:
            Path(self.bundle).write_bytes(bad)
            with self.assertRaises(E.Refused):
                E.plan(self.bundle, self.target)

    def test_reject_malformed_compression_and_partial_runtime_sets(self):
        items = runtime()
        for bad in [b'broken', self.gz[:-1], self.gz + self.gz, self.gz + b'trailing',
                    compress(pack(items[1:])), compress(pack(items + items[-1:])),
                    compress(pack(items[:2]+items[3:])), compress(pack(runtime() + [('extra', elf(), 0o755)])),
                    compress(pack([(name, data, 0o4777) for name, data, mode in items]))]:
            self.write(self.rows[:-1]+[(E.RUNTIMES[0], bad, 0o600)])
            with self.assertRaises(E.Refused):
                E.plan(self.bundle, self.target)

    def test_optional_health_archive_has_a_closed_layout(self):
        for invalid in [probe()[:-1], probe()[1:], probe()+[('../extra', b'unknown', 0o755)],
                        probe()[:-1]+[('health', b'script', 0o555)]]:
            self.write(self.rows[:-1]+[(E.PROBE, pack(invalid), 0o600), (E.RUNTIMES[1], self.gz, 0o600)])
            with self.assertRaises(E.Refused):
                E.plan(self.bundle, self.target)

    def test_refuse_links_noncanonical_paths_and_late_replacement(self):
        original = Path(self.bundle)
        alias = self.root/'link.tar'
        alias.symlink_to(original)
        for path in [str(alias), './engine.tar', str(self.root)+'/../engine.tar', str(self.root)]:
            with self.assertRaises(E.Refused):
                E.plan(path, self.target)
        hard = self.root/'hard.tar'
        hard.hardlink_to(original)
        with self.assertRaises(E.Refused):
            E.plan(self.bundle, self.target)
        hard.unlink()
        pin = self.approve()
        inspect = E.inspect_bundle

        def late_change(*args):
            result = inspect(*args)
            original.rename(self.root/'retained')
            self.write()
            return result

        with patch.object(E, 'inspect_bundle', side_effect=late_change), self.assertRaisesRegex(E.Refused, 'changed'):
            self.verify(pin)

    def test_no_archive_member_is_executed_or_extracted(self):
        before = Path(self.bundle).read_bytes()
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected process')), \
                patch.object(tarfile.TarFile, 'extractall', side_effect=AssertionError('unexpected extraction')):
            self.verify(self.approve())
        self.assertEqual(before, Path(self.bundle).read_bytes())
        self.assertEqual({'engine.tar', 'proposed.json'}, {p.name for p in self.root.iterdir()})


if __name__ == '__main__':
    unittest.main()
