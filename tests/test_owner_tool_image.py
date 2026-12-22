"""Verify OCI metadata using inert ELF headers and a public certificate from the OS trust store."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1]/'scripts/owner_tool_image.py'
SPEC = importlib.util.spec_from_file_location('owner_tool_image', SCRIPT)
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def header():
    # Only metadata for exercising the reader. No executable instructions.
    raw = bytearray(128)
    raw[:7] = b'\x7fELF\x02\x01\x01'
    struct.pack_into('<HHIQQQIHHH', raw, 16, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 1)
    struct.pack_into('<IIQQQQQQ', raw, 64, 1, 5, 0, 0x401000, 0, len(raw), len(raw), 4096)
    return bytes(raw)


@unittest.skipUnless(sys.platform == 'linux', 'Linux file protection required')
class ToolImage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root/'image'
        self.binary = self.root/'input'
        self.binary.write_bytes(header())
        self.binary.chmod(0o600)
        self.der = ssl.create_default_context().get_ca_certs(binary_form=True)[0]
        self.pem = ssl.DER_cert_to_PEM_cert(self.der).encode('ascii')
        self.ca = self.root/'ca.pem'
        self.ca.write_bytes(self.pem)
        self.args = dict(binary=str(self.binary), binary_sha256=digest(header()), ca_bundle=str(self.ca),
                         ca_sha256=digest(self.pem), output=str(self.out), tool='trivy')

    def blob(self, row, media):
        self.assertEqual('application/vnd.oci.image.'+media, row['mediaType'])
        raw = (self.out/'blobs'/'sha256'/row['digest'][7:]).read_bytes()
        self.assertEqual('sha256:'+digest(raw), row['digest'])
        self.assertEqual(len(raw), row['size'])
        return raw

    def cli(self, *extra, code=0):
        args = [sys.executable, '-I', '-B', str(SCRIPT)]
        for key, value in self.args.items():
            args.extend(['--'+key.replace('_', '-'), value])
        result = subprocess.run([*args, *extra], stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        self.assertEqual(code, result.returncode, result)
        if code:
            self.assertTrue(result.stderr)
            self.assertFalse(result.stdout)
        else:
            return json.loads(result.stdout)

    def test_exact_oci_chain_only_public_certificates_and_one_tool(self):
        for tool in ('lego', 'trivy'):
            self.out = self.root/tool
            self.args.update(output=str(self.out), tool=tool)
            receipt = self.cli()
            self.assertFalse(any(receipt[k] for k in ('productionAuthorized', 'securityQualified', 'payloadExecuted', 'pushed')))
            self.assertEqual(0o700, stat.S_IMODE(self.out.stat().st_mode))
            self.assertEqual({'oci-layout', 'index.json', 'blobs'}, set(os.listdir(self.out)))
            self.assertEqual({'imageLayoutVersion': '1.0.0'}, json.loads((self.out/'oci-layout').read_bytes()))
            index = json.loads((self.out/'index.json').read_bytes())
            self.assertEqual(2, index['schemaVersion'])
            selected, = index['manifests']
            self.assertEqual({'os': 'linux', 'architecture': 'amd64'}, selected['platform'])
            self.assertEqual(receipt['manifestDigest'], selected['digest'])
            manifest = json.loads(self.blob(selected, 'manifest.v1+json'))
            self.assertEqual(2, manifest['schemaVersion'])
            config = json.loads(self.blob(manifest['config'], 'config.v1+json'))
            self.assertEqual(receipt['configDigest'], manifest['config']['digest'])
            self.assertEqual(('linux', 'amd64'), (config['os'], config['architecture']))
            runtime = config['config']
            endpoint = '/usr/local/bin/'+tool
            self.assertEqual({'User', 'Entrypoint', 'WorkingDir', 'Env'}, set(runtime))
            self.assertEqual('65534:65534', runtime['User'])
            self.assertEqual([endpoint], runtime['Entrypoint'])
            self.assertEqual('/', runtime['WorkingDir'])
            self.assertIn('SSL_CERT_FILE='+TOOL.CA, runtime['Env'])
            row, = manifest['layers']
            self.assertEqual(receipt['layerDigest'], row['digest'])
            self.assertEqual(dict(type='layers', diff_ids=[row['digest']]), config['rootfs'])
            self.assertEqual(3, len(os.listdir(self.out/'blobs'/'sha256')))
            layer = self.blob(row, 'layer.v1.tar')
            with tarfile.open(fileobj=io.BytesIO(layer), mode='r:') as tar:
                self.assertEqual({'etc', 'etc/ssl', 'etc/ssl/certs', 'tmp', 'usr', 'usr/local', 'usr/local/bin',
                                  endpoint[1:], TOOL.CA[1:]}, set(tar.getnames()))
                self.assertEqual(9, len(tar.getnames()))
                for info in tar:
                    self.assertTrue(info.isdir() or info.isreg())
                    self.assertEqual(0, info.mtime)
                    self.assertEqual((65534, 65534) if info.name == 'tmp' else (0, 0), (info.uid, info.gid))
                    if info.isreg():
                        binary = info.name == endpoint[1:]
                        self.assertEqual(0o555 if binary else 0o444, info.mode)
                        self.assertEqual(header() if binary else self.pem, tar.extractfile(info).read())

    def test_repeated_builds_independent_of_host_paths_and_timestamps(self):
        receipt = TOOL.assemble(**self.args)
        os.utime(self.binary, (1700000000, 1700000000))
        other = self.root/'another'
        with patch.object(subprocess, 'Popen', side_effect=AssertionError('unexpected process')):
            self.assertEqual(receipt, TOOL.assemble(**dict(self.args, output=str(other))))
        for path in self.out.rglob('*'):
            if path.is_file():
                self.assertEqual(path.read_bytes(), (other/path.relative_to(self.out)).read_bytes())

    def test_tool_names_and_pins_are_explicit(self):
        self.cli('--tool', 'lego', code=2)
        for override in [dict(tool='../bin/sh'), dict(tool='other'), dict(binary_sha256='0'*64),
                         dict(ca_sha256='a'*64), dict(binary_sha256='no digest')]:
            with self.assertRaises(ValueError):
                TOOL.assemble(**dict(self.args, **override))
        self.assertFalse(self.out.exists())

    def test_refuse_dynamic_interpreted_malformed_wrong_architecture_or_writable_code(self):
        for offset, fmt, value in [(18, 'H', 183), (16, 'H', 1), (64, 'I', 2), (64, 'I', 3),
                                   (68, 'I', 7), (56, 'H', 129), (24, 'Q', 0), (96, 'Q', 8192)]:
            raw = bytearray(header())
            struct.pack_into('<'+fmt, raw, offset, value)
            self.binary.write_bytes(raw)
            with self.assertRaises(ValueError):
                TOOL.assemble(**dict(self.args, binary_sha256=digest(raw)))
        self.assertFalse(self.out.exists())

    def test_reject_private_material_noncertificates_and_appended_bytes_even_if_pinned(self):
        marker = b'-----BEGIN '+b'PRIVATE KEY-----\ninvalid\n'
        for raw in [marker+self.pem, self.pem+marker, b'# unknown data\n'+self.pem, self.pem*2, b'data',
                    ssl.DER_cert_to_PEM_cert(self.der+b'garbage').encode('ascii')]:
            self.ca.write_bytes(raw)
            with self.assertRaises((ValueError, ssl.SSLError)):
                TOOL.assemble(**dict(self.args, ca_sha256=digest(raw)))
        self.assertFalse(self.out.exists())

    def test_reject_linked_inputs_traversal_and_linked_output_parent(self):
        extra = self.root/'extra'
        for path in (self.ca, self.binary):
            extra.hardlink_to(path)
            self.cli(code=1)
            extra.unlink()
            path.rename(extra)
            path.symlink_to(extra)
            self.cli(code=1)
            path.unlink()
            extra.rename(path)
        extra.symlink_to(self.root, target_is_directory=True)
        for output in (str(extra/'another'), str(self.root)+'/x/../image'):
            with self.assertRaises((OSError, ValueError)):
                TOOL.assemble(**dict(self.args, output=output))
        self.assertFalse(self.out.exists())

    def test_existing_or_interrupted_output_is_never_reused(self):
        with patch.object(os, 'fsync', side_effect=OSError('synthetic failure')), self.assertRaises(OSError):
            TOOL.assemble(**self.args)
        sentinel = self.out/'keep'
        sentinel.write_bytes(b'preserve')
        self.cli(code=1)
        self.assertEqual(b'preserve', sentinel.read_bytes())
        self.assertEqual(['keep'], os.listdir(self.out))


if __name__ == '__main__':
    unittest.main()
