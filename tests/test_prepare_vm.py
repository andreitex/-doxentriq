"""Exercise guided preparation without running any host modification command."""
import json
import shlex
from pathlib import Path
import subprocess
import sys
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/prepare-vm.sh'
PIN = 'a' * 64
PLAN = dict(scope='OWNER_FRESH_STORAGE_ONLY', effects={'startsServices': False},
            issuedAt=1780000000, approvalSha256=PIN)


@unittest.skipUnless(sys.platform == 'linux', 'Linux IT command')
class Guide(unittest.TestCase):
    def shell(self, body, answers='', expected=0):
        helpers, marker, end = SCRIPT.read_text().rpartition('\nmain "$@"')
        self.assertTrue(marker and not end.strip())
        result = subprocess.run(['/bin/bash', '-p', '-c', helpers + '\n' + body],
                                input=answers, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, expected, result)
        return result.stdout + result.stderr

    def test_usage_and_no_unattended_approval(self):
        for args, code in (([], 0), (['--guided', '--yes'], 64), (['--guided'], 1),
                           (['--engine'], 64), (['--engine', '--yes'], 64), (['--engine', 'activate'], 64),
                           (['--engine','recover','--manifest-sha256',PIN], 1),
                           (['--engine','guided'], 1), (['--platform','guided'], 1),
                           (['--platform','start'], 64), (['--platform'], 64)):
            result = subprocess.run(['/bin/bash', '-p', SCRIPT, *args], input='INSTALL\nCREATE\n',
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, code)
            self.assertNotIn('Downloading', result.stdout)
            if not args:
                self.assertIn('--engine guided', result.stdout)
                self.assertIn('--engine recover', result.stdout)
                self.assertIn('--platform guided', result.stdout)
                self.assertIn('--platform prepare-broker --release-sha256 HEX', result.stdout)
                self.assertIn('--platform export-ca', result.stdout)

    def test_broker_requires_an_exact_release_argument_and_interactive_review(self):
        release = ['--release-sha256', PIN]
        for args, code in (([], 64), (['--release-sha256', 'bad'], 64), (['--release', PIN], 64),
                           ([*release, '--yes'], 64), ([*release, *release], 64), (release, 1)):
            with self.subTest(args=args):
                result = subprocess.run(['/bin/bash', '-p', SCRIPT, '--platform', 'prepare-broker', *args],
                                        input='yes\n', capture_output=True, text=True, timeout=10)
                self.assertEqual((result.returncode, result.stdout), (code, ''))
                if code == 1:
                    self.assertRegex(result.stderr, 'interactive terminal|sudo /bin/bash -p')

    def test_export_invalid_arguments_cannot_fill_a_redirected_certificate_file(self):
        for args in ([], ['--help'], ['--release-sha256','bad'], ['--release-sha256',PIN,'--help']):
            result = subprocess.run(['/bin/bash', '-p', SCRIPT, '--platform', 'export-ca', *args],
                                    input='', capture_output=True, text=True, timeout=10)
            self.assertEqual((result.returncode, result.stdout), (64, ''))
            self.assertIn('export-ca', result.stderr)

    def packages(self, rows, answers, expected):
        return self.shell('''
packages() {
  case "$1" in
    --status) [[ ${installed:-no} == yes ]] || return 3 ;;
    --plan) printf '%s\\n' "'''+rows+'''" ;;
    --install) installed=yes; echo "committed $2" ;;
    *) exit 88 ;;
  esac
}
package_step --guided
''', answers, expected)

    def test_package_acceptance_is_bound(self):
        line = 'Approval SHA256 ' + PIN
        self.assertIn('committed ' + PIN, self.packages(line, 'INSTALL\n', 0))
        for answer in ('', '\n', 'CREATE\n', 'yes\n'):
            self.assertNotIn('committed', self.packages(line, answer, 2))

    def test_missing_and_duplicate_package_digest(self):
        line = 'Approval SHA256 ' + PIN
        for rows in ('', 'Approval SHA256 invalid', line + '\n' + line):
            self.assertNotIn('committed', self.packages(rows, 'INSTALL\n', 1))

    def test_offline_status_never_requests_a_plan(self):
        result = self.shell('packages() { echo "$1"; return 3; }\npackage_step --status', expected=3)
        self.assertEqual(result.strip(), '--status')

    def test_package_failure_stops_before_prompt(self):
        result = self.shell('packages() { return 74; }\npackage_step --guided', 'INSTALL\n', 1)
        self.assertNotIn('Type INSTALL', result)

    def volume(self, plan, answers, expected):
        return self.shell('''
engine_python() { python3 "$@"; }
storage() {
  case "$1" in
    plan) echo ''' + shlex.quote(json.dumps(plan)) + ''' ;;
    prepare) echo "prepared $*" ;;
    status) echo '{"state":"ready"}' ;;
    *) exit 88 ;;
  esac
}
storage_step
''', answers, expected)

    def test_storage_acceptance_passes_exact_geometry_and_hash(self):
        out = self.volume(PLAN, '/srv/apps\n/data/a.luks\n61\nCREATE\n', 0)
        self.assertIn('prepared prepare --data-dir /srv/apps --backing-file /data/a.luks '
                      '--capacity-gib 61 --issued-at 1780000000 --approve ' + PIN, out)
        self.assertIn('verified', out)

    def test_storage_confirmation_is_independent(self):
        for answer in ('', 'INSTALL', 'yes'):
            out = self.volume(PLAN, '\n\n\n' + answer + '\n', 2)
            self.assertIn('/var/lib/doxentriq.luks', out)
            self.assertNotIn('prepared prepare', out)

    def test_storage_malformed_proposals(self):
        for plan in (dict(PLAN, approvalSha256='x'), dict(PLAN, scope='OTHER'),
                     dict(PLAN, effects={'startsServices': True})):
            out = self.volume(plan, '\n\n\nCREATE\n', 1)
            self.assertNotIn('prepared prepare', out)

    def test_locked_or_partial_storage_is_left_alone(self):
        for state, code in (('locked', 3), ('inspection-required', 1)):
            out = self.shell('engine_python() { python3 "$@"; }\n'
                             'storage() { echo \'' + json.dumps(dict(state=state)) + '\'; return '
                             + str(code) + '; }\nshow_storage', expected=code)
            self.assertNotIn('mounted and verified', out)
            if state == 'locked':
                self.assertIn('sudo /bin/bash -p scripts/autosoft.sh recover-mount', out)
                self.assertIn('sudo /bin/bash -p scripts/prepare-vm.sh --status', out)
            else:
                self.assertNotIn('recover-mount', out)


if __name__ == '__main__':
    unittest.main()
