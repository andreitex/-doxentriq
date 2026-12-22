"""Linux first-stage authentication. Only the isolated fixture can place files."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/verify-bootstrap.sh'
COMMAND = ['/bin/bash', '--noprofile', '--norc', '-p', str(SCRIPT)]
RUNTIME = 'doxentriq-runtime-bootstrap.sh'
PLACER = 'doxentriq-place-guided.sh'
ENV = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', LANG='C', HOME='/', TZ='UTC')
LINUX = sys.platform == 'linux'
PRIVILEGED = LINUX and os.getuid() == os.geteuid() == os.getegid() == 0


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def command(*args, expected=0, env=ENV, prefix=COMMAND):
    result = subprocess.run([*prefix, *args], env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, text=True, timeout=60)
    if result.returncode != expected:
        raise AssertionError((result.returncode, result.stdout, result.stderr))
    return result.stdout + result.stderr


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tests' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(LINUX, 'Bash on Linux required')
class Interface(unittest.TestCase):
    def test_help_requires_no_files_or_privileges(self):
        self.assertIn('Authenticate this launcher', command('--help'))

    def test_explicit_closed_action_and_arguments(self):
        for args, code in [((), 64), (('--status',), 64), (('--install',), 64),
                           (('--place',), 74), (('--install-runtime', 'x', 'y', 'z'), 74)]:
            with self.subTest(args=args):
                command(*args, expected=code)

    def test_requires_privileged_bash_option_before_any_delivery_read(self):
        output = command('--runtime-status', '/missing', 'a'*64, prefix=['/bin/bash', str(SCRIPT)], expected=74)
        self.assertIn('/bin/bash -p', output)


@unittest.skipUnless(PRIVILEGED, 'Native Linux root required')
class Authentication(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='verify-bootstrap-', dir='/run')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.runtime = self.root / RUNTIME
        self.raw = b'_rb_entry() { printf "fixture-executed\\n"; }\n_rb_entry "$@"\n'
        self.runtime.write_bytes(self.raw)
        self.runtime.chmod(0o400)

    def rejected(self, reason, *, path=None, pin=None):
        output = command('--runtime-status', path or self.root, pin or digest(self.raw), expected=74)
        self.assertIn(reason, output)
        self.assertNotIn('fixture-executed', output)

    def test_exact_capture_and_arguments_with_clean_environment(self):
        # A long entry exercises the path used by actual generated scripts.
        payload = b'$(false)\n\\literal\n' + b'x'*16384 + b'\n\n'
        raw = b"payload='" + payload + b"'\n" + b'''\
_rb_entry() {
  [[ $0 == /proc/self/fd/3 && ! -v TAINT && ! -v BASH_ENV && $HOME == / ]] || exit 52
  printf '%s-%s\\n' "$#" "$*"
  printf '%s' "$payload" | /usr/bin/sha256sum
}
_rb_entry "$@"
'''
        self.runtime.write_bytes(raw)
        poison = self.root / 'do-not-source'
        poison.write_text('exit 51\n')
        env = dict(ENV, TAINT='inherited', BASH_ENV=str(poison))
        for action, expected in [('--runtime-status', '1---status'), ('--install-runtime', '0-')]:
            output = command(action, self.root, digest(raw), env=env)
            self.assertEqual(output.splitlines(), [expected, digest(payload) + '  -'])

    def test_tampering_never_executes(self):
        self.runtime.write_bytes(self.raw.replace(b'printf', b'printf  '))
        self.rejected('approved digest')

    def test_pin_must_be_an_independent_digest(self):
        for pin in ('0'*64, 'A'*64, 'f'*63, 'f'*65, 'f'*64+'\n', 'x', './receipt.sha256'):
            with self.subTest(pin=pin):
                self.rejected('independent lowercase', pin=pin)

    def test_traversal_and_ambiguous_names(self):
        for path in ('relative', '/', str(self.root) + '/', str(self.root) + '/..',
                     str(self.root) + '//child', str(self.root) + '/./child', '/run/some thing', '/run/$((1))'):
            with self.subTest(path=path):
                self.rejected('simple absolute path', path=path)

    def test_directory_must_be_protected(self):
        self.root.chmod(0o755)
        self.rejected('0700')
        self.root.chmod(0o770)
        self.rejected('group or public write')

    def test_ancestor_and_entry_symlinks_refused(self):
        link = self.root / 'directory'
        link.symlink_to(self.root, target_is_directory=True)
        self.rejected('missing or linked', path=link)
        actual = self.runtime.rename(self.root / 'original')
        self.runtime.symlink_to(actual)
        self.rejected('missing or linked')

    def test_hardlink_refused(self):
        os.link(self.runtime, self.root / 'another')
        self.rejected('single root-owned')

    def test_mode_and_owner_must_match(self):
        self.runtime.chmod(0o600)
        self.rejected('permissions 0400')
        self.runtime.chmod(0o400)
        os.chown(self.runtime, 65534, 65534)
        self.rejected('root-owned')

    def test_nonregular_entry_refused(self):
        self.runtime.rename(self.root / 'original')
        os.mkfifo(self.runtime, 0o400)
        self.rejected('missing or linked')

    def test_empty_oversize_nul_or_truncated_approved_input_refused(self):
        for raw, reason in [(b'', 'empty'), (b'x'*65537, 'too large'),
                            (b'\0'+self.raw, 'invalid bytes'), (self.raw[:-1], 'truncated')]:
            with self.subTest(reason=reason):
                self.runtime.write_bytes(raw)
                self.rejected(reason, pin=digest(raw))

    def test_wrong_bootstrap_role_refused(self):
        raw = b'company_place_guided_entry "$@"\n'
        self.runtime.write_bytes(raw)
        self.rejected('not a runtime bootstrap', pin=digest(raw))

    def test_receipt_must_match_before_dispatch(self):
        raw = b"BP_RECEIPT='" + b'a'*64 + b"'\n" + b'company_place_guided_entry "$@"\n'
        path = self.root / PLACER
        path.write_bytes(raw)
        path.chmod(0o400)
        output = command('--place', self.root, digest(raw), self.root, 'b'*64, expected=74)
        self.assertIn('receipt does not match', output)

    def test_real_runtime_status_and_v2_placement_in_private_namespace(self):
        parent = str(os.stat('/proc/self/ns/mnt').st_ino)
        result = subprocess.run(['/usr/bin/unshare', '--mount', '--propagation', 'private', '--net',
                                 '/usr/bin/python3', '-I', '-B', str(Path(__file__).resolve()),
                                 '--fixture', parent, str(self.root)], env=ENV,
                                capture_output=True, text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Checked 13 files and an unchanged retry', result.stdout)


def native_fixture(parent, path):
    root = Path(path)
    if (not PRIVILEGED or root.parent != Path('/run') or root.resolve() != root
            or not root.name.startswith('verify-bootstrap-')):
        raise RuntimeError('Private mount namespace and test root required')
    caller = Path('/proc') / str(os.getppid()) / 'ns'
    current = Path('/proc/self/ns')
    if (str((caller / 'mnt').stat().st_ino) != parent
            or any((current / kind).samefile(caller / kind) for kind in ('mnt', 'net'))
            or (current / 'mnt').samefile('/proc/1/ns/mnt')
            or any(' shared:' in line.split(' - ', 1)[0] for line in Path('/proc/self/mountinfo').read_text().splitlines())):
        raise RuntimeError('Private mount namespace and test root required')
    guided = load('test_company_guided_prerequisites')
    intake = load('test_company_request_intake')
    runtime = load('test_company_runtime_bootstrap')
    fixture = guided.T.Tests()
    fixture.setUp()
    try:
        records = guided.records(fixture, defaults=intake.DEFAULTS, key=intake.PUBLIC,
                                 fingerprint=intake.FINGERPRINT)
    finally:
        fixture.tearDown()
    producer = guided.G.B
    placement = producer.placement(ROOT, records, reader=guided.G.reader)
    delivery, package, early = root / 'delivery', root / 'placer', root / 'early'
    receipt = producer.emit(delivery, records)['guided-delivery.txt']['sha256']
    placer_hash = producer.emit(package, placement)[PLACER]['sha256']
    early_hash = producer.emit(early, runtime.emitted())[RUNTIME]['sha256']
    # Hide live destinations, journal and evidence. No RPM operation is run.
    for directory in ['/opt', '/var/lib', '/etc']:
        subprocess.run(['/usr/bin/mount', '-t', 'tmpfs', '-o', 'size=16M,mode=755,nosuid,nodev',
                        'tmpfs', directory], check=True, timeout=10)
    test = unittest.TestCase()
    test.assertIn('no attempt is recorded', command('--runtime-status', early, early_hash))
    args = [package, placer_hash, delivery, receipt]
    base = Path('/opt/autosoft-company')
    test.assertIn('has not been placed', command('--placement-status', *args))
    test.assertFalse(base.exists())
    test.assertIn('placed and verified', command('--place', *args))
    test.assertEqual(len(records), 13)
    for name, raw in records.items():
        test.assertEqual((base / 'bootstrap' / name).read_bytes(), raw)
    before = guided.snapshot(base)
    test.assertIn('verified', command('--placement-status', *args))
    test.assertIn('no files were copied', command('--place', *args))
    test.assertEqual(before, guided.snapshot(base))
    (delivery / 'company-guided-private.sh').write_bytes(b'changed')
    test.assertIn('bootstrap_file_profile', command('--place', *args, expected=74))
    test.assertEqual(before, guided.snapshot(base))
    print('Checked 13 files and an unchanged retry')


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--fixture':
        native_fixture(sys.argv[2], sys.argv[3])
    else:
        unittest.main(verbosity=2)
