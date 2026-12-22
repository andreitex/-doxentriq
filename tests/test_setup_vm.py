"""Inspect the single-session preparation handoff without invoking host installation."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1]/'scripts/setup-vm.sh'


@unittest.skipUnless(sys.platform == 'linux', 'Linux Bash required')
class Setup(unittest.TestCase):
    def setUp(self):
        self.body, main, tail = SCRIPT.read_text().rpartition('\nmain "$@"')
        self.assertTrue(main and not tail.strip())
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory(
            dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT', '/run' if os.geteuid() == 0 else None))))
        self.driver = self.base/'prepare-vm.sh'
        self.bundle = self.base/'engine file.tar'
        self.manifest = self.base/'manifest.json'
        self.delivery = self.base/'release'
        self.delivery.mkdir()
        record = self.delivery/'release.json'
        self.bundle.write_bytes(b'engine')
        self.manifest.write_bytes(b'manifest')
        record.write_bytes(b'release')
        self.pin = hashlib.sha256(record.read_bytes()).hexdigest()
        self.engine = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        self.answers = [str(self.bundle), str(self.manifest), self.engine, str(self.delivery), self.pin]
        self.driver.write_text('''set -eu
test -z "${INJECTED:-}"
printf "driver %s\\n" "$*"
if [[ $1 = --engine && $2 = guided ]];then test "$4" = "$PWD/engine file.tar";fi
if [[ -f fail && "$*" = "$(cat fail)" ]];then exit 2;fi
''')

    def check(self, code, rc, lines=(), real_paths=False):
        body = self.body + '\ndriver=$PWD/prepare-vm.sh\n'
        if not real_paths:
            body += 'check_path() { true; }\n'
        r = subprocess.run(['/bin/bash','-p','-c',body+code], input=''.join(v+'\n' for v in lines),
            env={'PATH':'/usr/bin:/bin','INJECTED':'fixture'}, text=True, capture_output=True,
            cwd=self.base, timeout=10)
        self.output, self.errors = r.stdout, r.stderr
        self.assertEqual(r.returncode, rc, r.stderr)
        self.assertNotIn('productionAuthorized": true',r.stdout)
        if code.startswith('prepare') and rc == 0:
            total = 8 if '--initialize' in code else 4
            self.assertEqual([line.split('.')[0] for line in r.stdout.splitlines() if ' of ' in line],
                             [f'{n} of {total}' for n in range(1, total+1)])
        return [v.removeprefix('driver ') for v in r.stdout.splitlines() if v.startswith('driver ')]

    def test_exact_arguments_four_separate_decisions(self):
        self.assertEqual(self.check('prepare', 0, self.answers), [
            '--guided',
            f'--engine guided --bundle {self.bundle} --manifest {self.manifest} --manifest-sha256 {self.engine}',
            f'--platform guided --release {self.delivery} --release-sha256 {self.pin}',
            f'--platform configure --release-sha256 {self.pin}'])

    def test_offline_host_check_never_calls_driver(self):
        release = self.base/'os-release'
        for os_id, version, rc in [('debian','12',0), ('debian','13',0), ('rocky','9.9',3),
                                   ('rocky','10.3',3), ('rocky','10.0',1), ('rocky','9.3',1), ('other','13',1)]:
            with self.subTest(os_id=os_id, version=version):
                release.write_text(f'ID="{os_id}"\nVERSION_ID={version}\n')
                self.assertEqual(self.check('host_check os-release x86_64 enforce',rc), [])
                if rc == 3:
                    self.assertIn('Keep SELinux enforcing', self.errors)
                if rc == 0:
                    self.assertIn('still required', self.output)
        release.write_text("ID=debian\nVERSION_ID='13'\n")
        (self.base/'enforce').write_text('0')
        self.check('host_check os-release x86_64 enforce',3)
        self.check('host_check os-release arm64 enforce',1)
        for extra in ('ID=rocky', 'VERSION_ID=13', 'ID=$(touch injected)', 'ID='):
            release.write_text(f'ID=debian\nVERSION_ID=13\n{extra}\n')
            self.check('host_check os-release x86_64 absent',1)
            self.assertFalse((self.base/'injected').exists())

    def test_rocky_scope_requires_active_enforcement_and_warns_before_setup(self):
        self.body = self.body.replace('/etc/rocky-release', './rocky-release').replace('/sys/fs/selinux/enforce','./enforce')
        (self.base/'rocky-release').touch()
        for version in ('9.9', '10.3'):
            (self.base/'os-release').write_text(f'ID=rocky\nVERSION_ID="{version}"\n')
            for value, code in [('0',3), ('1',0), ('1\n',0), ('10',3), ('',3)]:
                (self.base/'enforce').write_text(value)
                self.assertEqual(self.check('host_check os-release x86_64 enforce',code), [])
                if code == 0:
                    self.assertIn('Only approved gVisor data containers omit SELinux labels.', self.output)
                self.check('status ' + self.pin, code)
        (self.base/'linked').symlink_to(self.base/'enforce')
        (self.base/'enforce').write_text('1')
        self.check('host_check os-release x86_64 linked',3)

    def test_missing_and_wrong_pins_stop_before_host(self):
        for a in (self.answers[:-1], [*self.answers[:-1], '0'*64], [*self.answers[:-1], 'f'*64],
                  [*self.answers[:2],'x'*64,*self.answers[3:]]):
            self.assertEqual(self.check('prepare', 1, a), [])

    def test_initialization_has_three_further_reviews_and_stops_on_cancellation(self):
        private = f'--platform stage-inputs --release-sha256 {self.pin}'
        data = f'--platform prepare-data --release-sha256 {self.pin}'
        broker = f'--platform prepare-broker --release-sha256 {self.pin}'
        original = self.check('prepare --prepare', 0, self.answers)
        self.assertEqual(len(original), 4)
        extra = [private, data, broker, f'--platform service-check --release-sha256 {self.pin}']
        self.assertEqual(self.check('prepare --initialize', 0, self.answers), original + extra)
        for i, stage in enumerate(extra, start=1):
            with self.subTest(stage=stage):
                (self.base/'fail').write_text(stage)
                self.assertEqual(self.check('prepare --initialize', 2, self.answers), original + extra[:i])

    def test_runtime_refusal_preserves_setup_but_never_reports_completion(self):
        target = f'--platform service-check --release-sha256 {self.pin}'
        (self.base/'fail').write_text(target)
        self.driver.write_text(self.driver.read_text().replace('exit 2;', 'exit 1;'))
        self.assertEqual(self.check('prepare --initialize', 1, self.answers)[-1], target)
        self.assertNotIn('Preparation completed.', self.output)
        self.assertIn('Preserve the existing files', self.errors)

    def test_cancellation_prevents_later_effects(self):
        (self.base/'fail').write_text('--guided')
        self.assertEqual(self.check('prepare',2,self.answers),['--guided'])

    def test_read_only_stages(self):
        self.body = self.body.replace('/etc/rocky-release', './rocky-release').replace('/sys/fs/selinux/enforce','./enforce')
        self.assertEqual(self.check('status',3), ['--status', '--engine status'])
        self.assertEqual(self.check('status ' + self.pin,0), [
            '--status','--engine status',f'--platform status --release-sha256 {self.pin}',
            f'--platform settings-status --release-sha256 {self.pin}'])
        self.assertIn('does not check workload compatibility', self.output)
        (self.base/'rocky-release').touch()
        self.check('status ' + self.pin,3)
        self.assertNotIn('Preparation verified', self.output)
        self.assertIn('Workload startup is blocked', self.errors)

    def test_activation_check_is_ordered_read_only_and_never_grants_startup(self):
        release = self.base/'os-release'
        release.write_text('ID=debian\nVERSION_ID=13\n')
        self.body = self.body.replace('/etc/os-release', './os-release').replace('/sys/fs/selinux/enforce','./enforce')
        reports = self.base/'private reports'
        reports.mkdir()
        command = f'check_activation {self.pin} "{reports}" {self.engine}'
        calls = [f'--platform service-check --release-sha256 {self.pin}',
                 f'--platform scan-status --release-sha256 {self.pin} --evidence {reports} --evidence-sha256 {self.engine}']
        self.assertEqual(self.check(command, 3), calls)
        self.assertIn('Activation is still pending', self.errors)
        self.driver.write_text(self.driver.read_text().replace('exit 2;', 'exit 3;'))
        for i, stage in enumerate(calls):
            (self.base/'fail').write_text(stage)
            self.assertEqual(self.check(command, 3), calls[:i+1])
            self.assertNotIn('package checks passed', self.errors)
        for pin in (self.pin, self.engine):
            self.assertEqual(self.check(command.replace(pin, '0'*64), 1), [])
        self.assertEqual(self.check(command.replace(str(reports), 'relative'), 1, real_paths=True), [])
        release.write_text('ID=rocky\nVERSION_ID=9.9\n')
        self.assertEqual(self.check(command, 3), [])
        self.assertIn('Keep SELinux enforcing', self.errors)
        for count in (0, 1, 2, 4):
            self.assertEqual(self.check('main --check-activation' + ' value'*count, 64), [])

    def test_path_guard(self):
        for unsafe in ('relative','//host/f','/tmp/../foo','/tmp/./foo','/a//b','/f/','/a\\b','/a\nb'):
            self.assertEqual(self.check("check_path '"+unsafe+"' file 10",1,real_paths=True),[])
        link = self.base/'link'
        link.symlink_to(self.manifest)
        self.assertEqual(self.check('check_path "$PWD/link" file 30',1,real_paths=True),[])
        if os.geteuid() == 0:
            self.check('check_path "$PWD/manifest.json" file 10',0,real_paths=True)
            self.manifest.chmod(0o666)
            self.check('check_path "$PWD/manifest.json" file 10',1,real_paths=True)

    def test_cli_rejects_unsolicited_arguments(self):
        for args,rc in [(['--help'],0),(['--prepare','yes'],64),(['--start'],64),
                        (['--initialize','--yes'],64),(['--prepare-broker'],64),
                        (['--status',self.pin,self.pin],64)]:
            p = subprocess.run(['/bin/bash','-p',SCRIPT,*args],capture_output=True,timeout=10)
            self.assertEqual(p.returncode,rc)
            self.assertIn(b'--prepare',p.stdout)


if __name__ == '__main__':
    unittest.main()
