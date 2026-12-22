"""Exercise the community IT command without any host or network package operations."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'owner-prerequisites.sh'
BASH = ['/bin/bash', '--noprofile', '--norc', '-p']
ENV = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C', HOME='/')


@unittest.skipUnless(sys.platform == 'linux', 'Requires Linux Bash')
class OwnerPrerequisites(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.cwd = Path(work.name)
        self.functions, entry, tail = SCRIPT.read_text().rpartition('main "$@"')
        self.assertTrue(entry and not tail.strip())

    def shell(self, source, code=0):
        result = subprocess.run([*BASH, '-c', self.functions + '\n' + source, str(SCRIPT)],
                                env=ENV, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=15, cwd=self.cwd)
        if result.returncode != code:
            self.fail((result.returncode, result.stdout, result.stderr))
        return result.stdout + result.stderr

    def test_requires_an_explicit_action_and_approval(self):
        self.assertIn('SHA256', self.shell('main --help'))
        for command in ['', '--install', '--install latest', '--install ' + '0'*64 + ' auto', '--yes', '--plan --yes']:
            self.shell('main ' + command, 64)

    def test_distribution_roots(self):
        for family, version in [('rocky', '9.9'), ('rocky', '10.3'), ('debian', '12'), ('debian', '13')]:
            (self.cwd/'os').write_text(f'ID={family}\nVERSION_ID="{version}"\n')
            roots = self.shell('platform os; printf "%s\\n" "${roots[@]}"').splitlines()
            self.assertTrue({'xfsprogs', 'zstd', 'rsync', 'cryptsetup', 'git', 'openssl'} <= set(roots))
            self.assertEqual('python3.12' in roots, version == '9.9')
            self.assertEqual('python3.12-libs' in roots, version == '9.9')
            self.assertEqual('systemd-cryptsetup' in roots, version == '13')
            self.assertEqual('systemd-udev' in roots, family == 'rocky')
            self.assertFalse(any('docker' in name or 'containerd' in name for name in roots))
        for bad in ['ID=debian\nVERSION_ID=11', 'ID=rocky\nVERSION_ID=9.0', 'ID=rocky\nVERSION_ID=10.3\nID=rocky']:
            (self.cwd/'os').write_text(bad)
            self.shell('platform os', 74)

    def test_existing_or_active_engine_blocks(self):
        self.shell('clean(){ echo loaded; }; fresh_host', 74)
        self.shell('clean(){ if [[ $* == *LoadState* ]]; then echo not-found; else echo active; fi; }; fresh_host', 74)
        for package in ['docker-ce', 'docker.io', 'containerd.io', 'containerd', 'runc', 'runsc', 'moby-engine']:
            self.shell(f'inventory(){{ echo {package} 1 amd64; }}; observe', 74)

    def test_engine_guard_inspects_dangling_links_units_aliases_and_plugins(self):
        (self.cwd/'dangling').symlink_to('absent')
        self.shell('runtime_absent dangling', 74)
        paths = self.shell('''
clean(){ if [[ $* == *LoadState* ]]; then echo not-found; else echo inactive; fi; }
runtime_absent(){ echo "$1"; }
fresh_host''').splitlines()
        for path in ['/etc/systemd/system/docker.socket', '/run/systemd/system/containerd.service.d',
                     '/usr/lib/systemd/system/multi-user.target.wants/docker.service',
                     '/usr/local/lib/systemd/system/sockets.target.wants/docker.socket',
                     '/usr/libexec/docker', '/usr/lib64/doxentriq-runtime', '/var/lib/docker']:
            self.assertIn(path, paths)

    def test_inventory_query_requires_clean_state(self):
        self.shell('family=debian; clean(){ echo pending; }; observe', 74)
        self.shell('family=rocky; clean(){ echo malformed; }; observe', 74)
        observed = self.shell('''family=debian; roots=(git zstd curl)
clean() {
  if [[ $1 = dpkg-query ]]; then echo 'installed git 1 amd64'; echo 'config-files zstd 2 amd64'; fi
}
observe
echo "${missing[*]}"''')
        self.assertEqual('zstd curl\n', observed)
        self.assertEqual('git\n', self.shell('''family=debian; roots=(git zstd)
inventory(){ printf 'git 1 i386\\nzstd 1 all\\n'; }
observe
echo "${missing[*]}"'''))

    def test_debian_sources_are_explicit_and_vendor_scoped(self):
        (self.cwd/'debian.sources').write_text('''Types: deb
URIs: https://deb.debian.org/debian/
Suites: trixie trixie-updates trixie-backports
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: https://invalid.example/debian
Suites: trixie
Components: main
''')
        security = self.cwd/'security.list'
        security.write_text('deb https://deb.debian.org/debian-security trixie-security main\n')
        command = '''protected(){ :; }
key=/usr/share/keyrings/debian-archive-keyring.gpg
suite=trixie
debian_lines debian.sources security.list | debian_sources'''
        output = self.shell(command)
        self.assertEqual(3, output.count('signed-by=/usr/share/keyrings/debian-archive-keyring.gpg'))
        self.assertNotIn('invalid', output)
        self.assertNotIn('backports', output)
        for line in ['deb [trusted=yes] https://deb.debian.org/debian-security trixie-security main',
                     'deb https://deb.debian.org.invalid.example/debian-security trixie-security main',
                     'deb https://deb.debian.org/debian-security bookworm-security main']:
            security.write_text(line+'\n')
            self.shell(command, 74)

    def test_debian_key_alias_only_recognizes_the_transition_name(self):
        prefix = 'protected(){ :; }; debian_key "$PWD"; echo "${key##*/}"'
        self.assertEqual('debian-archive-keyring.gpg\n', self.shell(prefix))
        alias = self.cwd/'debian-archive-keyring.gpg'
        target = self.cwd/'debian-archive-keyring.pgp'
        target.write_text('fixture')
        for path in [target, target.name]:
            alias.symlink_to(path)
            self.assertEqual(target.name+'\n', self.shell(prefix))
            alias.unlink()
        alias.symlink_to('other-keyring.pgp')
        self.shell(prefix, 74)

    def test_debian_download_uses_isolated_state_without_installing(self):
        output = self.shell('''
stage=$PWD
missing=(git)
touch "$stage/sources.list"
clean(){ echo "$*"; }
debian_plan''')
        lines = output.splitlines()
        self.assertEqual(2, len(lines))
        for line in lines:
            self.assertIn(f'APT_CONFIG={self.cwd}/apt.conf', line)
            self.assertIn('Dir::Etc::sourceparts=-', line)
            self.assertIn('Acquire::AllowInsecureRepositories=false', line)
            self.assertIn('APT::Get::AllowUnauthenticated=false', line)
            self.assertIn(f'Dir::Cache::archives={self.cwd}/files', line)
        self.assertTrue(lines[0].endswith('update --error-on=any'))
        self.assertTrue(lines[1].endswith('--no-upgrade --no-remove --download-only install git'))

    ROCKY_SOLVER = '''
stage=$PWD
major=9
key=/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
missing=(git)
baseline="zstd 0:1-1 x86_64"
install(){ :; }
cp(){ :; }
clean(){
  echo "$*" >> trace
  case "$*" in
    "rpm --eval %_dbpath") echo /var/lib/rpm ;;
    "rpm --dbpath "*"-qa "*) echo "$baseline" ;;
    "rpm --dbpath "*|"rpmkeys --dbpath "*) : ;;
    "dnf --noplugins "*) return "${dnf_result:-0}" ;;
    *) refuse "Unexpected command" ;;
  esac
}
'''

    def test_rocky_download_and_key_import_stay_in_private_databases(self):
        output = self.shell(self.ROCKY_SOLVER + 'rocky_plan; cat trace')
        self.assertIn(f'rpmkeys --dbpath {self.cwd}/keydb --import /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9', output)
        self.assertIn(f'dnf --noplugins --installroot={self.cwd}/root', output)
        self.assertIn('--setopt=gpgcheck=1', output)
        self.assertIn('--disablerepo=* --enablerepo=baseos --enablerepo=appstream --downloadonly', output)

    def test_no_fallback_to_a_newer_module_build(self):
        output = self.shell(self.ROCKY_SOLVER + '''
major=10
extra_request=kernel-modules-extra-6.12.0-264.16.1.el10_3.x86_64
missing+=("$extra_request")
dnf_result=1
rocky_plan''', 74)
        requests = [line for line in (self.cwd/'trace').read_text().splitlines() if line.startswith('dnf ')]
        self.assertEqual(len(requests), 1)
        self.assertTrue(requests[0].endswith('install git kernel-modules-extra-6.12.0-264.16.1.el10_3.x86_64'))
        self.assertIn('ask IT to update the VM and reboot separately', output)

    def test_rocky_sources_use_only_approved_ids_and_vendor_key(self):
        key = '/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9'
        repo = self.cwd/'rocky.repo'
        rows = ''.join(f'''[{name.lower()}]
name=Rocky
mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo={name}-$releasever$rltype
enabled=1
gpgkey=file://{key}
gpgcheck=1
''' for name in ('BaseOS', 'AppStream', 'Extras'))
        command = f'protected(){{ :; }}; key={key}; major=9; rocky_sources rocky.repo'
        repo.write_text(rows)
        output = self.shell(command)
        self.assertEqual(2, output.count('gpgcheck=1'))
        self.assertNotIn('extras', output)
        self.assertNotIn('$rltype', output)
        self.assertIn('baseurl=https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/', output)
        direct = rows.replace('mirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=',
                              'baseurl=https://dl.rockylinux.org/pub/rocky/$releasever/').replace(
                              '-$releasever$rltype', '/$basearch/os/')
        repo.write_text(direct)
        self.assertEqual(2, self.shell(command).count('baseurl='))
        for old, new in [('enabled=1', 'enabled=0'), ('gpgcheck=1', 'gpgcheck=0'), ('Rocky-9', 'other'),
                         ('mirrors.rockylinux.org', 'mirrors.rockylinux.org.invalid.example')]:
            repo.write_text(rows.replace(old, new))
            self.shell(command, 74)

    def test_signature_is_required_even_with_a_passing_digest(self):
        check = '''family=rocky; stage=fixture
clean(){ if [[ "$1" == rpmkeys ]]; then echo "$report"; else echo "git 0:1-1 x86_64"; fi; }
identify archive.rpm'''
        self.shell('report="Header SHA256 digest: OK"\n' + check, 74)
        self.shell('report="Header V4 RSA/SHA256 Signature, key ID 123: NOKEY"\n' + check, 74)
        self.shell('report="Header V4 RSA/SHA256 Signature, key ID 123: OK\nPayload digest: BAD"\n' + check, 74)
        self.assertIn('git 0:1-1', self.shell('report="Header V4 RSA/SHA256 Signature, key ID 123: OK"\n' + check))

    # A fixture owns all package identities and all writes. Distro tools are mocked.
    FIXTURE = r'''
shopt -s nullglob
cache=$PWD
journal=$PWD/journal
family=debian
release_id=13
key="$PWD/key"
roots=(git zstd)
printf 'vendor' > "$key"
printf 'base 1 amd64\n' > installed
protected(){ [[ -e "$1" && ! -L "$1" ]] || refuse "Unsafe fixture path."; }
fresh_host(){ :; }
sources(){ echo distribution; }
inventory(){ cat installed; }
debian_plan(){
  printf 'git 1 amd64\n' > "$stage/files/git.deb"
  printf 'zstd 2 amd64\n' > "$stage/files/zstd.deb"
  printf 'dependency 2 all\n' > "$stage/files/dependency.deb"
}
clean(){
  case "$1 $2" in
    'dpkg-deb --show') cat "${@: -1}" ;;
    'dpkg --dry-run') echo test >> log ;;
    'dpkg --install') echo add >> log; shift 2; cat "$@" >> installed; sort -o installed installed ;;
    *) refuse "Unexpected command $*" ;;
  esac
}
mode=plan
observe
prepare
mode=install
'''

    def test_exact_proposal_preserves_work_and_installs_only_approved_files_once(self):
        output = self.shell(self.FIXTURE + '''
[[ ! -e "$stage/attempt" && $(cat log) == test && $(cat installed) == 'base 1 amd64' ]]
apply
[[ -f "$stage/attempt" && $(cat log) == $'test\ntest\nadd' ]]
apply''', 74)
        self.assertIn('add dependency 2 all', output)
        self.assertIn('Installed 3 additions', output)
        self.assertIn('was attempted', output)
        self.assertEqual('test\ntest\nadd\n', (self.cwd/'log').read_text())

    def test_approval_expires_and_cannot_follow_modified_inputs(self):
        for change in [
            'date(){ echo $((issued+3600)); }', 'date(){ echo $((issued-1)); }',
            'printf other > "$key"', 'sources(){ echo replacement; }',
            'echo "git 5 amd64" > "$stage/files/git.deb"',
            'echo "other 3 all" > "$stage/files/unapproved.deb"',
            'echo "zstd 3 amd64" >> "$cache/$approval.plan"',
            'ln -s "$key" "$stage/files/linked.deb"',
            'echo "extra 1 amd64" >> installed; observe',
            'fresh_host(){ refuse "engine now present"; }',
            'fresh_host(){ date(){ echo $((issued+3600)); }; }'
        ]:
            with self.subTest(change=change):
                self.shell(self.FIXTURE + change + '\napply', 74)
                self.assertNotIn('add', (self.cwd/'log').read_text())

    def test_solver_cannot_replace_upstream_packages_or_add_runtime(self):
        for row in ['base 1 amd64', 'base 2 amd64', 'git 2 amd64', 'docker-ce 1 amd64',
                    'kernel 1 amd64', 'other 1 arm64', 'containerd.io 3 amd64']:
            with self.subTest(row=row):
                self.shell(self.FIXTURE.replace('dependency 2 all', row), 74)
                self.assertFalse((self.cwd/'log').exists())

    def test_failed_install_keeps_attempt_evidence(self):
        output = self.shell(self.FIXTURE + '''
clean() {
  case "$1 $2" in
    'dpkg-deb --show') cat "${@: -1}" ;;
    'dpkg --dry-run') return 0 ;;
    'dpkg --install') return 1 ;;
    *) refuse "Unexpected command" ;;
  esac
}
apply''', 74)
        self.assertIn('Reconcile', output)
        self.assertEqual(1, len(list(self.cwd.glob('job.*/attempt'))))

    RECHECK = r'''
shopt -s nullglob
cache=$PWD
journal=$PWD/journal
protected(){ [[ -e "$1" && ! -L "$1" ]] || refuse "Unsafe fixture path."; }
platform(){ family=debian; release_id=13; roots=(git zstd); }
fresh_host(){ :; }
inventory(){ cat installed; }
clean(){ [[ "$1" == git ]] || refuse 'Unexpected fixture command.'; }
'''

    def test_receipt_requires_verified_inventory_and_survives_cache_retirement(self):
        self.shell(self.FIXTURE + 'apply')
        stage, = self.cwd.glob('job.*')
        receipt = self.cwd/'journal'/stage.name
        expected = hashlib.sha256((self.cwd/'installed').read_bytes()).hexdigest().encode()
        attempt = (receipt/'attempt').read_bytes()
        self.assertEqual(attempt, (stage/'attempt').read_bytes() + expected + b'\n')
        self.assertEqual((receipt/'confirmed').read_text(), hashlib.sha256(attempt).hexdigest() + '\n')
        self.shell(self.RECHECK + 'journal_check')
        stage.rename(self.cwd/'retired')
        self.shell(self.RECHECK + 'journal_check')
        (receipt/'confirmed').write_text('0'*64 + '\n')
        self.assertIn('IT reconciliation', self.shell(self.RECHECK + 'journal_check', 74))

    def test_incomplete_vendor_scripts_block_new_proposals_after_cache_loss(self):
        # All files were installed but the vendor command reported failure.
        failure = self.FIXTURE.replace('sort -o installed installed', 'sort -o installed installed; return 1')
        self.shell(failure + 'apply', 74)
        stage, = self.cwd.glob('job.*')
        stage.rename(self.cwd/'retired')
        self.assertTrue((self.cwd/'journal'/stage.name/'attempt').is_file())
        self.assertFalse((self.cwd/'journal'/stage.name/'confirmed').exists())
        output = self.shell(self.RECHECK + '''
platform
observe
[[ ${#missing[@]} == 0 ]]
prepare''', 74)
        self.assertIn('IT reconciliation', output)
        self.assertFalse(list(self.cwd.glob('job.*')))
        self.assertEqual((self.cwd/'log').read_text().count('add'), 1)

    def test_bad_inventory_after_native_success_leaves_no_confirmation(self):
        drift = self.FIXTURE.replace('sort -o installed installed', 'echo "extra 1 amd64" >> installed; sort -o installed installed')
        self.assertIn('inventory differs', self.shell(drift + 'apply', 74))
        self.assertFalse(list(self.cwd.glob('journal/job.*/confirmed')))
        self.shell(self.RECHECK + 'journal_check', 74)

    def test_preexisting_unconfirmed_records_block_approval_for_another_job(self):
        self.assertIn('IT reconciliation', self.shell(self.FIXTURE + '''
mkdir -p "$journal/job.0000000000"
apply''', 74))
        self.assertEqual((self.cwd/'log').read_text(), 'test\n')
        self.assertFalse(list(self.cwd.glob('job.*/attempt')))

    def test_status_refuses_legacy_unconfirmed_cache_without_modifying_it(self):
        stage = self.cwd/'job.0000000000'
        stage.mkdir()
        marker = stage/'attempt'
        marker.write_text('a'*64 + '\n')
        (self.cwd/'installed').write_text('git 1 amd64\nzstd 2 amd64\n')
        action = 'main --status' if os.geteuid() == 0 else 'platform; observe; journal_check'
        out = self.shell(self.RECHECK + action, 74)
        self.assertIn('IT reconciliation', out)
        self.assertNotIn('All requested packages are present', out)
        self.assertEqual(marker.read_text(), 'a'*64 + '\n')
        self.assertFalse((self.cwd/'journal').exists())

    def test_journal_sync_error_prevents_native_changes(self):
        output = self.shell(self.FIXTURE + 'sync(){ return 1; }; apply', 1)
        self.assertIn('stopped during install', output)
        self.assertNotIn('add', (self.cwd/'log').read_text())
        self.assertFalse(list(self.cwd.glob('job.*/attempt')))
        self.shell(self.RECHECK + 'journal_check', 74)

    ROCKY10 = r'''
shopt -s nullglob
cache=$PWD
journal=$PWD/journal
family=rocky
release_id=10.3
major=10
key="$PWD/key"
roots=(git)
running=6.12.0-264.16.1.el10_3.x86_64
echo test > "$key"
cat > installed <<'EOF'
git 0:2-1 x86_64
kernel-core 0:6.12.0-264.16.1.el10_3 x86_64
kernel-core 0:6.12.0-264.21.1.el10_3 x86_64
kernel-modules-extra 0:6.12.0-264.11.1.el10_3 x86_64
EOF
protected(){ [[ -e "$1" && ! -L "$1" ]] || refuse "Unsafe fixture path."; }
fresh_host(){ :; }
sources(){ echo distribution; }
inventory(){ cat installed; }
identify(){ cat "$1"; }
rocky_plan(){
  echo "kernel-modules-extra 0:6.12.0-264.16.1.el10_3 x86_64" > "$stage/files/extra.rpm"
  echo "kernel-modules 0:6.12.0-264.16.1.el10_3 x86_64" > "$stage/files/modules.rpm"
}
clean(){
  case "$*" in
    "uname -r") echo "$running" ;;
    "modinfo -k $running -F filename xt_addrtype")
       [[ -f module-present ]] || return 1
       echo "/lib/modules/$running/kernel/net/netfilter/xt_addrtype.ko.xz" ;;
    "modinfo -k $running -F vermagic xt_addrtype") echo "$running SMP preempt" ;;
    "rpm --install --test "*) : ;;
    "rpm --install "*)
       shift 2; cat "$@" >> installed; sort -o installed installed
       touch module-present ;;
    *) refuse "Unexpected command $*" ;;
  esac
}
mode=plan
'''

    def test_rocky10_extra_modules_are_exact_and_additive(self):
        output = self.shell(self.ROCKY10 + '''
observe
echo "request=${missing[*]}"
prepare
mode=install
observe
apply
echo "remaining=${#missing[@]}"
cat installed''')
        self.assertIn('request=kernel-modules-extra-6.12.0-264.16.1.el10_3.x86_64\n', output)
        self.assertIn('runningKernel=6.12.0-264.16.1.el10_3.x86_64', output)
        self.assertIn('Installed 2 additions', output)
        self.assertIn('remaining=0', output)
        self.assertIn('kernel-modules-extra 0:6.12.0-264.11.1.el10_3 x86_64', output)

    def test_module_already_available_or_another_platform_no_request(self):
        output = self.shell(self.ROCKY10 + '''
touch module-present
observe
echo "${#missing[@]}"
clean(){ refuse "Unexpected kernel probe"; }
major=9
observe
echo "${#missing[@]}"
family=debian
major=13
roots=()
observe
echo "${#missing[@]}"''')
        self.assertEqual('0\n0\n0\n', output)

    def test_rocky10_disallows_other_builds_kernel_changes_replacement_and_epoch_drift(self):
        original = 'kernel-modules 0:6.12.0-264.16.1.el10_3 x86_64'
        for altered in [original.replace('264.16.1', '264.21.1'), original.replace(' 0:', ' 1:'),
                        original.replace('x86_64', 'noarch'), original.replace('kernel-modules', 'kernel-core'),
                        original.replace('kernel-modules', 'kernel'), original.replace('kernel-modules', 'kernel-devel')]:
            with self.subTest(altered=altered):
                self.shell(self.ROCKY10.replace(original, altered) + 'observe; prepare', 74)
        self.shell(self.ROCKY10 + f'echo "{original}" >> installed; observe; prepare', 74)
        self.shell(self.ROCKY10 + 'touch module-present; observe; prepare', 74)

    def test_rocky10_rechecks_running_kernel_and_module_after_install(self):
        self.shell(self.ROCKY10 + '''
observe; prepare
running=6.12.0-264.21.1.el10_3.x86_64
mode=install; observe; apply''', 74)
        self.assertFalse((self.cwd/'module-present').exists())
        self.assertFalse(list(self.cwd.glob('job.*/attempt')))
        output = self.shell(self.ROCKY10.replace('touch module-present', ':') + '''
observe; prepare
mode=install; observe; apply''', 74)
        self.assertIn('installed but xt_addrtype is unavailable', output)
        self.assertEqual(1, len(list(self.cwd.glob('job.*/attempt'))))

    def test_rocky10_unknown_kernel_missing_inspection_or_wrong_module_block(self):
        self.shell(self.ROCKY10 + 'running=6.12.0-1.el10_3.x86_64; observe', 74)
        self.shell(self.ROCKY10.replace('|| return 1', '|| return 127') + 'observe', 74)
        for before, after in [('echo "$running SMP', 'echo "other SMP'), ('/lib/modules/$running/', '/lib/modules/bad/')]:
            self.shell(self.ROCKY10.replace(before, after) + 'touch module-present; observe', 74)

    def test_rpm_transaction_is_offline_and_add_only(self):
        output = self.shell('''family=rocky
files=(one.rpm two.rpm)
clean(){ echo "$*"; }
transaction test
transaction add''')
        self.assertEqual(['rpm --install --test one.rpm two.rpm', 'rpm --install one.rpm two.rpm'],
                         output.splitlines())


if __name__ == '__main__':
    unittest.main()
