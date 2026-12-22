"""Real Bash soft-limit preflight; no host configuration or package actions."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
SOURCE=(ROOT/'deploy/installer/company-install.sh').read_text()
FUNCTION=SOURCE[SOURCE.index('company_prerequisite_limits() {'):SOURCE.index('\ncompany_capture_digest() {')]


class PortableTests(unittest.TestCase):
    def test_limits_precede_admission_and_only_apply_to_authenticated_inputs(self):
        entry=SOURCE[SOURCE.index('company_entry() {'):]
        call='if [[ "$prerequisite_inputs" = true ]]; then company_prerequisite_limits; fi'
        self.assertEqual(entry.count(call),1)
        self.assertLess(entry.index(call),entry.index('\n    install_lock_initialize '))
        self.assertLess(entry.index(call),entry.index('\n  install_lock_acquire '))
        self.assertEqual(SOURCE.count('@PREREQUISITE_INPUTS_AVAILABLE@'),1)


@unittest.skipUnless(sys.platform=='linux','real Linux Bash limits required')
class NativeTests(unittest.TestCase):
    def run_shell(self,before,after):
        script='set -Eeuo pipefail\n_il_fail() { printf "%s\\n" "$1" >&2; exit 74; }\n'+FUNCTION+'\n'+before+'\ncompany_prerequisite_limits\n'+after+'\n'
        result=subprocess.run(['/bin/bash','--noprofile','--norc','-c',script],stdin=subprocess.DEVNULL,capture_output=True,timeout=10,
            env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME='/',LC_ALL='C'))
        self.assertLess(len(result.stdout)+len(result.stderr),4096)
        return result

    def test_actual_low_soft_is_raised_in_original_parent_and_inherited(self):
        r=self.run_shell('ulimit -S -n 1024\nhard_before=$(ulimit -H -n)\nparent=$BASHPID',
            '[[ $BASHPID = "$parent" && $(ulimit -S -n) = 4096 && $(ulimit -H -n) = "$hard_before" ]]\n/bin/bash --noprofile --norc -c \'[[ $(ulimit -S -n) = 4096 ]]\'')
        self.assertEqual(r.returncode,0,r.stderr.decode())

    def test_actual_sufficient_soft_and_hard_are_preserved(self):
        r=self.run_shell('ulimit -S -n 4096\nsoft_before=$(ulimit -S -n)\nhard_before=$(ulimit -H -n)',
            '[[ $(ulimit -S -n) = "$soft_before" && $(ulimit -H -n) = "$hard_before" ]]')
        self.assertEqual(r.returncode,0,r.stderr.decode())

    def test_actual_insufficient_hard_refuses_before_following_effect(self):
        r=self.run_shell('ulimit -S -n 1024\nulimit -H -n 2048','printf unexpected-effect')
        self.assertEqual(r.returncode,74);self.assertEqual(r.stdout,b'');self.assertIn(b'prerequisite_nofile_hard_below_required',r.stderr)

    def test_unlimited_hard_preserves_original_hard_value(self):
        # Bash cannot raise an inherited hard limit, so this case supplies only
        # the builtin's fixed read/set interface while checking its exact calls.
        r=self.run_shell('state=1024\nbuiltin() { case "$*" in "ulimit -S -n") printf "%s\\n" "$state";; "ulimit -H -n") printf "unlimited\\n";; "ulimit -S -n 4096") state=4096;; *) return 91;; esac; }',
            '[[ $state = 4096 ]]')
        self.assertEqual(r.returncode,0,r.stderr.decode())

    def test_failed_soft_limit_change_refuses(self):
        r=self.run_shell('builtin() { case "$*" in "ulimit -S -n") printf "1024\\n";; "ulimit -H -n") printf "524288\\n";; *) return 1;; esac; }','printf unexpected-effect')
        self.assertEqual(r.returncode,74);self.assertEqual(r.stdout,b'');self.assertIn(b'prerequisite_nofile_raise',r.stderr)

    def test_changed_hard_readback_refuses(self):
        r=self.run_shell('state=0\nbuiltin() { case "$*" in "ulimit -S -n") if [[ $state = 0 ]]; then printf "1024\\n"; else printf "4096\\n"; fi;; "ulimit -H -n") if [[ $state = 0 ]]; then printf "524288\\n"; else printf "524287\\n"; fi;; "ulimit -S -n 4096") state=1;; *) return 1;; esac; }','printf unexpected-effect')
        self.assertEqual(r.returncode,74);self.assertEqual(r.stdout,b'');self.assertIn(b'prerequisite_nofile_changed',r.stderr)


if __name__=='__main__':unittest.main(verbosity=2)
