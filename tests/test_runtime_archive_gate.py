"""Pre-extraction archive admission; payloads are synthetic and never executed."""
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('runtime_archive_layout', ROOT/'scripts/runtime_layout.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)


def rows(layout=3):
    result = [(name, b'inert ' + name.encode()) for name in sorted(B.RUNTIME_ARCHIVE_LAYOUTS[layout])]
    if layout:
        result.insert(0, ('gvisor-bin', None))
    return result


def encoded(records, *, prefix='', mode=0o755, file_type=tarfile.REGTYPE):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, body in records:
            member = tarfile.TarInfo(prefix + name)
            member.mode = mode
            member.type = tarfile.DIRTYPE if body is None else file_type
            if body is not None:
                member.size = len(body)
            archive.addfile(member, None if body is None else io.BytesIO(body))
    return stream.getvalue()


def decode(raw, *, short=False):
    source = io.BytesIO(raw)
    return B._runtime_archive_stream(lambda size: source.read(min(size, 17) if short else size))


class PortableTests(unittest.TestCase):
    def test_exact_supported_layouts_with_optional_dot_prefix(self):
        for layout in range(4):
            for prefix in ('', './'):
                with self.subTest(layout=layout, prefix=prefix):
                    self.assertEqual(decode(encoded(rows(layout), prefix=prefix)), sorted(B.RUNTIME_ARCHIVE_LAYOUTS[layout]))

    def test_short_reads_and_complete_stream(self):
        self.assertEqual(decode(encoded(rows()), short=True), sorted(B.RUNTIME_ARCHIVE_LAYOUTS[-1]))

    def test_bootstrap_shapes_match_post_install_identity_contract(self):
        spec = importlib.util.spec_from_file_location('runtime_archive_worker', ROOT/'deploy/installer/company_install.py')
        worker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(worker)
        actual = [(), worker.RUNTIME_SIDECAR_FILES, worker.RUNTIME_CURRENT_SIDECAR_FILES, worker.RUNTIME_NETGOFER_SIDECAR_FILES]
        self.assertEqual(B.RUNTIME_ARCHIVE_LAYOUTS, tuple(frozenset(worker.RUNTIME_PRIMARY_FILES + extra) for extra in actual))

    def test_missing_previous_companion_is_rejected(self):
        for missing in B.RUNTIME_ARCHIVE_CURRENT:
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                decode(encoded([(name, raw) for name, raw in rows() if name != missing]))

    def test_directory_must_be_present_exactly_once_and_cannot_stand_alone(self):
        for records in (rows()[1:], rows() + [('gvisor-bin', None)], rows(0) + [('gvisor-bin', None)]):
            with self.assertRaises(ValueError):
                decode(encoded(records))

    def test_duplicate_normalized_names_are_rejected(self):
        with self.assertRaises(ValueError):
            decode(encoded(rows(0) + [('./runsc', b'duplicate')]))

    def test_unlisted_absolute_traversal_and_nested_names_are_rejected(self):
        for name in ('/runsc', '../runsc', '././runsc', 'gvisor-bin/../runsc',
                     'gvisor-bin/extra', 'gvisor-bin/sub/runsc', 'gvisor-bin\\runsc'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                decode(encoded([(name, b'inert'), *rows(0)[1:]]))

    def test_symlinks_hardlinks_devices_and_sparse_are_rejected(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE,
                     tarfile.FIFOTYPE, tarfile.GNUTYPE_SPARSE):
            member = tarfile.TarInfo('runsc'); member.mode = 0o755; member.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                member.linkname = 'elsewhere'
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                decode(member.tobuf() + bytes(1024))

    def test_pax_and_gnu_metadata_are_not_hidden(self):
        for kind in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK):
            member = tarfile.TarInfo('metadata'); member.mode = 0o755; member.type = kind
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                decode(member.tobuf() + encoded(rows(0)))

    def test_privileged_and_non_executable_modes_are_rejected(self):
        for mode in (0o4755, 0o2755, 0o777, 0o644):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                decode(encoded(rows(0), mode=mode))

    def test_nonempty_directory_and_empty_file_are_rejected(self):
        member = tarfile.TarInfo('gvisor-bin'); member.type = tarfile.DIRTYPE; member.mode = 0o755; member.size = 1
        for raw in (member.tobuf() + bytes(1024), encoded([('runsc', b''), *rows(0)[1:]])):
            with self.assertRaises(ValueError):
                decode(raw)

    def test_declared_file_and_aggregate_caps_apply_before_payload_read(self):
        member = tarfile.TarInfo('runsc'); member.mode = 0o755; member.size = B.RUNTIME_ARCHIVE_FILE_LIMIT + 1
        with self.assertRaisesRegex(ValueError, 'file or size'):
            decode(member.tobuf())
        first = rows(0)[0]
        with mock.patch.object(B, 'RUNTIME_ARCHIVE_PAYLOAD_LIMIT', len(first[1])), self.assertRaisesRegex(ValueError, 'file or size'):
            decode(encoded(rows(0)))

    def test_total_expansion_is_bounded_even_for_zero_tail(self):
        raw = encoded(rows(0))
        with mock.patch.object(B, 'RUNTIME_ARCHIVE_STREAM_LIMIT', len(raw) - 1), self.assertRaisesRegex(ValueError, 'expansion'):
            decode(raw)

    def test_bad_checksum_and_truncated_header_payload_or_terminator(self):
        raw = encoded(rows(0))
        for value in (b'X' + raw[1:], raw[:511], raw[:520], raw[:2048], raw[:2560]):
            with self.assertRaises(ValueError):
                decode(value)

    def test_file_padding_must_be_zero(self):
        raw = bytearray(encoded(rows(0)))
        raw[512 + len(rows(0)[0][1])] = 1
        with self.assertRaisesRegex(ValueError, 'file padding'):
            decode(bytes(raw))

    def test_second_archive_trailing_data_or_unaligned_tail_are_rejected(self):
        raw = encoded(rows(0))
        for value in (raw + raw, raw + b'payload', raw + bytes(1)):
            with self.assertRaises(ValueError):
                decode(value)

    def test_no_archive_payload_is_extracted(self):
        with mock.patch.object(tarfile.TarFile, 'extract', side_effect=AssertionError('extract forbidden')), \
             mock.patch.object(tarfile.TarFile, 'extractall', side_effect=AssertionError('extract forbidden')):
            decode(encoded(rows()))


@unittest.skipUnless(sys.platform == 'linux', 'requires Linux pipe readiness and no-follow descriptors')
class NativeDecoderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.archive = self.folder/'archive.zstd'
        self.archive.write_bytes(b'opaque compressed input fixture')
        self.decoded = self.folder/'decoded.tar'
        self.decoded.write_bytes(encoded(rows()))
        self.children = []

    def child(self, code):
        original = subprocess.Popen
        def start(argv, **kwargs):
            self.assertEqual(argv, ['/usr/bin/zstd', '-dc'])
            self.assertEqual(kwargs['env'], {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'LANG': 'C'})
            self.assertEqual(kwargs['cwd'], '/')
            # Only the test substitutes the decoder. No fixture payload is run.
            process = original([sys.executable, '-I', '-B', '-c', code, str(self.decoded)], **kwargs)
            self.children.append(process)
            return process
        return mock.patch.object(B.subprocess, 'Popen', side_effect=start)

    def assert_reaped(self):
        self.assertEqual(len(self.children), 1)
        self.assertIsNotNone(self.children[0].returncode)
        self.assertTrue(self.children[0].stdout.closed)
        with self.assertRaises(ChildProcessError):
            os.waitpid(self.children[0].pid, os.WNOHANG)

    def test_full_pipe_decode_then_zero_exit(self):
        with self.child('import pathlib,sys;sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())'):
            self.assertEqual(B.validate_runtime_archive(self.archive), sorted(B.RUNTIME_ARCHIVE_LAYOUTS[-1]))
        self.assert_reaped()

    def test_bad_compressed_digest_refused_before_decoder_start(self):
        digest = hashlib.sha512(self.archive.read_bytes()).hexdigest()
        self.archive.write_bytes(b'X' + self.archive.read_bytes()[1:])
        with mock.patch.object(B.subprocess, 'Popen', side_effect=AssertionError('spawn forbidden')) as start:
            with self.assertRaises(ValueError):
                B.validate_runtime_archive(self.archive, expected_sha512=digest)
        start.assert_not_called()

    def test_pinned_input_is_sealed_and_returns_exact_payloads(self):
        compressed = self.archive.read_bytes()
        digest = hashlib.sha512(compressed).hexdigest()
        records = rows()
        records[-1] = ('runsc', bytes(range(256)) * 257 + b'\x00')
        self.decoded.write_bytes(encoded(records, prefix='./'))
        code = '\n'.join((
            'import fcntl, pathlib, sys',
            'required = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL',
            'assert fcntl.fcntl(sys.stdin.fileno(), fcntl.F_GET_SEALS) & required == required',
            f'assert sys.stdin.buffer.read() == {compressed!r}',
            'sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes())',
        ))
        with self.child(code):
            payloads = B.validate_runtime_archive(self.archive, expected_sha512=digest)
        self.assert_reaped()
        self.assertEqual(payloads, {name: body for name, body in records if body is not None})
        self.assertTrue(all(isinstance(body, bytes) for body in payloads.values()))

    def test_runtime_placement_writes_and_labels_all_payloads(self):
        directory = self.folder/'runtime'
        directory.mkdir()
        payloads = dict(rows()[1:])
        with mock.patch.object(B, '_runtime_directory', return_value=None) as validate, \
             mock.patch.object(B, '_runtime_labels') as labels:
            self.assertEqual(B._place_runtime_files(directory, payloads), sorted(payloads))
        validate.assert_any_call(directory)
        labels.assert_called_once()
        self.assertTrue({directory/name for name in payloads} <= set(map(Path, labels.call_args.args[0])))
        for name, body in payloads.items():
            path = directory/name
            info = path.lstat()
            self.assertTrue(stat.S_ISREG(info.st_mode))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o755)
            self.assertEqual(path.read_bytes(), body)

    def test_runtime_placement_refuses_conflicts_before_writing(self):
        for layout, conflict in ((3, 'runsc'), (3, 'containerd-shim-runsc-v1'),
                                 (3, 'gvisor-bin'), (0, 'gvisor-bin')):
            with self.subTest(layout=layout, conflict=conflict):
                directory = self.folder/f'runtime-{layout}-{conflict}'
                directory.mkdir()
                existing = directory/conflict
                if conflict == 'gvisor-bin':
                    existing.mkdir()
                    existing = existing/'preserve'
                existing.write_bytes(b'existing')
                before = set(directory.rglob('*'))
                payloads = {name: body for name, body in rows(layout) if body is not None}
                with mock.patch.object(B, '_runtime_directory', return_value=None), \
                     mock.patch.object(B, '_runtime_labels') as labels:
                    with self.assertRaises(ValueError):
                        B._place_runtime_files(directory, payloads)
                labels.assert_not_called()
                self.assertEqual(set(directory.rglob('*')), before)
                self.assertEqual(existing.read_bytes(), b'existing')

    def test_runtime_placement_rechecks_bytes_after_labeling(self):
        directory = self.folder/'runtime'
        directory.mkdir()
        payloads = dict(rows()[1:])
        def change_file(paths):
            path = directory/'gvisor-bin/runsc-netgofer'
            self.assertEqual(path.read_bytes(), payloads['gvisor-bin/runsc-netgofer'])
            path.write_bytes(b'X' + path.read_bytes()[1:])
        with mock.patch.object(B, '_runtime_directory', return_value=None), \
             mock.patch.object(B, '_runtime_labels', side_effect=change_file) as labels:
            with self.assertRaises(ValueError):
                B._place_runtime_files(directory, payloads)
        labels.assert_called_once()

    def test_complete_tar_with_failed_decoder_is_rejected_and_reaped(self):
        with self.child('import pathlib,sys;sys.stdout.buffer.write(pathlib.Path(sys.argv[1]).read_bytes());sys.exit(1)'):
            with self.assertRaisesRegex(ValueError, 'zstd'):
                B.validate_runtime_archive(self.archive)
        self.assert_reaped()

    def test_stalled_decoder_is_killed_and_reaped(self):
        with self.child('import time;time.sleep(30)'), mock.patch.object(B, 'RUNTIME_ARCHIVE_SECONDS', 0.2):
            started = time.monotonic()
            with self.assertRaises(TimeoutError):
                B.validate_runtime_archive(self.archive)
            self.assertLess(time.monotonic() - started, 5)
        self.assert_reaped()

    def test_invalid_tar_kills_live_decoder_before_it_can_stall(self):
        with self.child('import sys,time;sys.stdout.buffer.write(b"X"*512);sys.stdout.buffer.flush();time.sleep(30)'):
            with self.assertRaises(ValueError):
                B.validate_runtime_archive(self.archive)
        self.assert_reaped()

    def test_input_symlink_and_oversize_refused_before_spawn(self):
        link = self.folder/'linked'; link.symlink_to(self.archive)
        with mock.patch.object(B.subprocess, 'Popen', side_effect=AssertionError('spawn forbidden')):
            with self.assertRaises(OSError): B.validate_runtime_archive(link)
            with mock.patch.object(B, 'RUNTIME_ARCHIVE_COMPRESSED_LIMIT', 1), self.assertRaises(ValueError):
                B.validate_runtime_archive(self.archive)

    def test_actual_zstd_checksum_failure_is_rejected(self):
        self.assertTrue(Path('/usr/bin/zstd').is_file(), 'native test environment needs zstd')
        raw = subprocess.check_output(['/usr/bin/zstd', '-q', '-c', str(self.decoded)], timeout=5)
        self.archive.write_bytes(raw)
        self.assertEqual(B.validate_runtime_archive(self.archive), sorted(B.RUNTIME_ARCHIVE_LAYOUTS[-1]))
        self.archive.write_bytes(raw[:-1])
        with self.assertRaises(ValueError): B.validate_runtime_archive(self.archive)


if __name__ == '__main__':
    unittest.main()
