"""Deterministic RPM comparison fixtures. No RPM installation or network required."""
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
EPOCH = 1780000000
VERSION = '29.9.3-1.doxentriq.231.el10'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


r = module('rpmcheck', HERE / 'verify.py')


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def fixture(role):
    name = 'doxentriq-' + role
    package = dict(role=role, name=name, version=VERSION, architecture='x86_64')
    license_files = tuple('/usr/share/licenses/' + name + '/' + p for p in ('LICENSES.tar.gz', 'NOTICE', 'SOURCE.json'))
    rows, data = [], []
    for i, path in enumerate(sorted(r.BINS[role] + r.SUPPORT[role] + license_files)):
        text = b'fixture' * (11 + i)
        data.append(text)
        rows.append(dict(path=path, sha256=hashlib.sha256(text).hexdigest(), bytes=len(text),
                         mode=0o755 if path in r.BINS[role] else 0o644, uid=0, gid=0, type='file'))
    linkage = None
    if role == 'containerd':
        linkage = dict(schemaVersion=1, scope='COMPANY_PRIVATE_SECCOMP_ELF_CONTRACT',
                       runc=dict(path='/usr/bin/runc', interpreter='/lib64/ld-linux-x86-64.so.2',
                                 runpath='/usr/lib64/doxentriq-runtime', needed=['libc.so.6', 'libseccomp.so.2']),
                       library=dict(path='/usr/lib64/doxentriq-runtime/libseccomp.so.2',
                                    needed=['libc.so.6'], soname='libseccomp.so.2'))
    value = dict(scope='COMPANY_ENGINE_PACKAGE_PAYLOAD', schemaVersion=2,
                 package=package, files=rows, linkage=linkage)
    return value, data


manifest, data = fixture('cli')
raw = canonical(manifest)
name = manifest['package']['name']
files = manifest['files']
times = {p['path']: EPOCH for p in files}
header = (name + '\t0:' + VERSION + '\tx86_64\t8\n' + ''.join(
    f"{p['path']}\t{p['bytes']}\t{p['sha256']}\t10{p['mode']:04o}\troot\troot\t\t{0 if i == 0 else 128}\t1\t{i+1}\n"
    for i, p in enumerate(files))).encode()
build = (f'{EPOCH}\tbuild.test\tcpio\tzstd\t7\n' + ''.join(f'{path}\t{EPOCH}\n' for path in times)).encode()


def newc(path, raw, inode, mode, nlink=1):
    dest = path.encode() + b'\0'
    fields = (inode, mode, 0, 0, nlink, EPOCH, len(raw), 0, 1, 0, 0, len(dest), 0)
    prefix = b'070701' + ''.join(f'{n:08x}' for n in fields).encode()
    return prefix + dest + bytes((-(len(dest) + 110)) % 4) + raw + bytes((-len(raw)) % 4)


def stream(change=None):
    items = [dict(path='.' + q['path'], raw=b, inode=i+1, mode=0o100000 | q['mode'])
             for i, (b, q) in enumerate(zip(data, files))]
    if change:
        items[0].update(change)
    return b''.join(newc(**row) for row in items) + newc('TRAILER!!!', b'', 0, 0)


def answers():
    return {
        ('--queryformat', r.HEADER): header,
        ('--queryformat', r.BUILD): build,
        ('--queryformat', r.ACTIVATION): b'',
        ('--scripts',): b'', ('--triggers',): b'', ('--filetriggers',): b'', ('--obsoletes',): b'',
        ('--requires',): b'rpmlib(FileDigests) <= 4.6.0-1\n',
        ('--provides',): f'{name} = {VERSION}\n{name}(x86-64) = {VERSION}\n'.encode(),
        ('--conflicts',): ('\n'.join(sorted(r.CONFLICTS)) + '\n').encode(),
    }


class Compare(unittest.TestCase):
    def test_exact_installer_format(self):
        body = (REPO / 'scripts/install.sh').read_text(encoding='utf-8')
        self.assertIn("rpm -qp --queryformat '" + r.HEADER + "' -- \"$archive\"", body)
        self.assertIn('for tag in ' + ' '.join(r.CHANNELS) + '; do', body)
        self.assertEqual(len(r.CHANNELS), len(set(r.CHANNELS)))
        for tag in r.CHANNELS:
            self.assertIn('%|' + tag + '?{' + tag + '\\n}:{}|', r.ACTIVATION)

    def test_installer_contracts(self):
        deploy = REPO / 'deploy/installer'
        native = module('native', deploy / 'company_engine_native.py')
        catalog = module('catalog', deploy / 'company_engine_packages.py')
        self.assertEqual(r.ROLES, catalog.ROLES)
        self.assertEqual(r.RUNC_NEEDED, native.RUNC_NEEDED)
        paths = []
        for role in r.ROLES:
            value = fixture(role)[0]
            paths.extend(x['path'] for x in value['files'])
            with self.subTest(role=role):
                self.assertEqual(r.inventory(canonical(value), role), value)
                self.assertEqual(native.payload_paths(value['package'], catalog), [x['path'] for x in value['files']])
                self.assertEqual(set(catalog.EXECUTABLES[role]), set(r.BINS[role]))
        self.assertEqual(len(set(paths)), 27)

    def test_inventory(self):
        self.assertEqual(r.inventory(raw, 'cli'), manifest)
        for bad in [raw + b'\n', raw.replace(b'/usr/bin/docker', b'/wrong'),
                    raw.replace(b'"uid":0', b'"uid":true'), raw.replace(b'"mode":493', b'"mode":420'),
                    b'{"files":[],' + raw[1:], b'{' * 70000, b'[]\n', b'null\n',
                    raw.replace(b'"linkage":null', b'"linkage":{}'), raw.replace(b'"version":', b'"odd":')]:
            with self.assertRaises(ValueError):
                r.inventory(bad, 'cli')
        with self.assertRaises(ValueError):
            r.inventory(raw, 'engine')

    def test_linkage(self):
        good = fixture('containerd')[0]
        for field in [dict(runpath='/usr/lib64'), dict(needed=['libc.so.6']), dict(extra=1),
                      dict(needed=['libc.so.6', 'libseccomp.so.2', 'other.so'])]:
            bad = copy.deepcopy(good)
            bad['linkage']['runc'].update(field)
            with self.assertRaises(ValueError):
                r.inventory(canonical(bad), 'containerd')

    def test_header(self):
        r.header(header, manifest)
        for bad in [header.replace(b'\t8\n', b'\t1\n'), header.replace(b'100755', b'020755'),
                    header.replace(b'\t128\t', b'\t0\t'), header.replace(b'root\troot', b'root\tfalse'),
                    header.replace(b'\t1\t2\n', b'\t01\t01\n'), header + b'\n', header.replace(b'\n', b'\r\n')]:
            with self.assertRaises(ValueError):
                r.header(bad, manifest)

    def test_build(self):
        self.assertEqual(r.build_header(build, manifest, EPOCH)[0], times)
        with self.assertRaises(ValueError):
            r.build_header(build, manifest, EPOCH + 1)
        with self.assertRaises(ValueError):
            r.build_header(build.replace(b'cpio', b'tar'), manifest, EPOCH)
        with self.assertRaises(ValueError):
            r.build_header(build.replace(b'/usr/bin/docker', b'/foo'), manifest, EPOCH)

    def test_reject_activation_headers(self):
        for key in [('--queryformat', r.ACTIVATION), ('--scripts',), ('--triggers',), ('--filetriggers',),
                    ('--obsoletes',)]:
            responses = answers()
            responses[key] = b'SYSUSERS\n'
            with self.assertRaises(ValueError):
                r.inspect_headers(lambda *args: responses[args], {'cli': manifest}, 'cli', EPOCH)

    def test_dependencies(self):
        manifests = {role: fixture(role)[0] for role in r.ROLES}
        provides = [name + ' = ' + VERSION, name + '(x86-64) = ' + VERSION]
        conflicts = list(r.CONFLICTS)
        r.dependencies('cli', manifests, [], provides, conflicts)
        for v in ('libseccomp.so.2()(64bit)', 'doxentriq-engine', 'unrelated-package'):
            with self.assertRaises(ValueError):
                r.dependencies('cli', manifests, [v], provides, conflicts)
        with self.assertRaises(ValueError):
            r.dependencies('cli', manifests, [], provides, conflicts[1:])
        with self.assertRaises(ValueError):
            r.dependencies('cli', manifests, [], provides + ['alias'], conflicts)
        needs = ['container-selinux', 'systemd', '(iptables-nft or iptables)', 'nftables', 'tar', 'xz',
                 'doxentriq-cli(x86-64) = ' + VERSION, 'doxentriq-containerd(x86-64) = ' + VERSION]
        engine = [p.replace('-cli', '-engine') for p in provides]
        r.dependencies('engine', manifests, needs + ['libc.so.6(GLIBC_2.34)(64bit)'], engine, conflicts)
        for i in range(len(needs)):
            with self.assertRaises(ValueError):
                r.dependencies('engine', manifests, needs[:i] + needs[i+1:], engine, conflicts)

    def test_cpio(self):
        self.assertEqual(r.cpio(io.BytesIO(stream()), files, times), 4)
        for change in [{'path': '../etc/passwd'}, {'path': '.' + files[1]['path']}, {'raw': b'substitute'},
                       {'raw': b'x'*len(data[0])}, {'mode': 0o120777}, {'nlink': 2}, {'inode': 2}]:
            with self.assertRaises(ValueError):
                r.cpio(io.BytesIO(stream(change)), files, times)
        for bad in [stream()[:72], stream()[:-5], stream() + b'file', stream() + bytes(512), stream()[1:]]:
            with self.assertRaises(ValueError):
                r.cpio(io.BytesIO(bad), files, times)


@unittest.skipUnless(sys.platform == 'linux', 'Linux file descriptors and anonymous pipes')
class Linux(unittest.TestCase):
    def test_limits(self):
        with open(os.devnull, 'rb') as f:
            def run(code, timeout=5):
                return r.command([sys.executable, '-I', '-B', '-c', code], f.fileno(), r.bounded, timeout)
            self.assertEqual(run('print("ok")'), b'ok\n')
            with self.assertRaisesRegex(ValueError, 'diagnostics'):
                run('import sys; sys.stderr.write("warning")')
            with self.assertRaisesRegex(ValueError, 'oversize'):
                run('print("x"*70000)')
            with self.assertRaisesRegex(ValueError, 'timed out'):
                run('import time; time.sleep(3)', 0.1)
            with self.assertRaisesRegex(ValueError, 'failed'):
                run('raise SystemExit(4)')

    def test_link_and_change_refusal(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            path = root / 'source'
            path.write_bytes(b'original')
            (root / 'alias').symlink_to(path)
            (root / 'dir').symlink_to(root)
            with self.assertRaises(OSError), r.directory(root / 'dir'):
                pass
            with r.directory(root) as fd:
                with self.assertRaises(ValueError), r.hold(fd, 'alias', 1, 1024):
                    pass
                with self.assertRaises(ValueError), r.hold(fd, 'source', 1, 1024):
                    path.write_bytes(b'changed')

    def test_report_and_membership(self):
        with tempfile.TemporaryDirectory() as t:
            first, second = Path(t) / 'inventories', Path(t) / 'rpms'
            first.mkdir()
            second.mkdir()
            for role in r.ROLES:
                (first / f'doxentriq-{role}.payload.json').write_bytes(canonical(fixture(role)[0]))
                (second / f'doxentriq-{role}.rpm').write_bytes(bytes(16384))
            with patch.object(r, 'verify_rpm', return_value={}):
                result = r.verify(first, second, headers_only=True)
                self.assertFalse(result['payloadComparisonComplete'])
                self.assertFalse(result['eligible'])
                self.assertFalse(result['signaturesVerified'])
                (second / 'extra.rpm').touch()
                with self.assertRaises(ValueError):
                    r.verify(first, second)

    def test_rpm_comparison(self):
        with tempfile.TemporaryFile() as f:
            f.write(bytes(16384))
            f.seek(0)
            responses = answers()

            def fake(argv, fd, consume, **kwargs):
                self.assertEqual(fd, f.fileno())
                data = stream() if argv[0].endswith('rpm2cpio') else responses[tuple(argv[2:-2])]
                return consume(io.BytesIO(data))

            with patch.object(r, 'command', side_effect=fake):
                result = r.verify_rpm(f, 'cli', {'cli': manifest}, EPOCH, False)
            self.assertEqual(result['payloadFilesChecked'], 4)


if __name__ == '__main__':
    unittest.main()
