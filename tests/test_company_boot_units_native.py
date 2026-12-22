"""Protected fixture unit/link effects; never invoke host systemd or Docker."""
from contextlib import contextmanager,ExitStack
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
def load(name):
    s=importlib.util.spec_from_file_location('boot_native_'+name,ROOT/'deploy/installer'/(name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
U=load('company_quota_units');W=load('company_boot_worker');B=load('company_boot_runtime')


@contextmanager
def fixture():
    base=Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT']);assert base.is_absolute()and base.resolve()==base
    for path in(base,*base.parents):
        s=path.lstat();assert stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and not s.st_mode&0o022
    with tempfile.TemporaryDirectory(prefix='boot-units-',dir=base)as name,ExitStack()as stack:
        root=Path(name);system=root/'system';system.mkdir(mode=0o755);os.chmod(system,0o755)
        drop=system/'docker.service.d';drop.mkdir(mode=0o755);os.chmod(drop,0o755)
        paths={'UNIT':str(system/'autosoft-quota.service'),'DROPIN':str(drop/'autosoft-quota.conf'),'BUILDS':str(drop/'autosoft-builds.conf')}
        for key,value in paths.items():stack.enter_context(patch.object(U,key,value))
        stack.enter_context(patch.object(W,'SYSTEM',str(system)));stack.enter_context(patch.object(W,'UNIT',str(system/'autosoft.service')))
        expected={paths['UNIT']:b'known quota unit\n',paths['DROPIN']:b'known quota dependency\n'}
        builds=b'known existing mount dependency\n';mount=B.mount_name('/srv/data');mount_raw=B.build_mount_unit('/srv/data')
        for path,raw in dict(expected,**{paths['BUILDS']:builds,str(system/mount):mount_raw}).items():Path(path).write_bytes(raw);os.chmod(path,0o644)
        def create(enabled=False):return W.units_class(U)(expected,authority=lambda:None,builds_raw=builds,boot_raw=b'fixed boot unit\n',mount=mount,mount_raw=mount_raw,enabled=enabled)
        yield system,expected,mount,create


@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'protected Linux root fixture required')
class Units(unittest.TestCase):
    def test_exact_unit_and_three_links_with_strict_umask(self):
        prior=os.umask(0o077)
        try:
            with fixture()as(system,expected,mount,create):
                original={p:Path(p).read_bytes()for p in expected}
                with create()as units:
                    before=units.observation();units.install();self.assertEqual(units.observation(),before)
                    result=units.boot_observation();self.assertEqual(set(result['links']),{'autosoft.service','autosoft-quota.service',mount})
                with create(True)as units:self.assertEqual(units.boot_observation(),result)
                self.assertEqual({p:Path(p).read_bytes()for p in expected},original)
                self.assertEqual(stat.S_IMODE((system/'multi-user.target.wants').stat().st_mode),0o755)
        finally:os.umask(prior)
    def test_existing_platform_unit_never_adopted(self):
        with fixture()as(system,_,_,create):
            (system/'autosoft.service').write_bytes(b'fixed boot unit\n');os.chmod(system/'autosoft.service',0o644)
            with self.assertRaises(ValueError):create()
    def test_existing_expected_mount_link_is_retained(self):
        with fixture()as(system,_,mount,create):
            wants=system/'multi-user.target.wants';wants.mkdir();(wants/mount).symlink_to('../'+mount);before=(wants/mount).lstat()
            with create()as units:units.install();units.boot_observation()
            self.assertEqual(U.identity((wants/mount).lstat()),U.identity(before))
    def test_malicious_link_and_directory_symlink_refused(self):
        for directory in(False,True):
            with fixture()as(system,_,mount,create):
                wants=system/'multi-user.target.wants'
                if directory:wants.symlink_to(system,target_is_directory=True)
                else:wants.mkdir();(wants/mount).symlink_to('/etc/passwd')
                with self.assertRaises((ValueError,OSError)):create()
                self.assertFalse((system/'autosoft.service').exists())
    def test_interrupted_link_install_preserves_exact_partial_and_cannot_replay(self):
        with fixture()as(system,_,mount,create):
            native=os.symlink
            def interrupted(target,path,**kw):
                if path=='autosoft-quota.service':raise OSError('synthetic interruption')
                return native(target,path,**kw)
            with create()as units:
                with patch.object(os,'symlink',side_effect=interrupted),self.assertRaises(OSError):units.install()
            self.assertTrue((system/'autosoft.service').is_file());self.assertTrue((system/'multi-user.target.wants/autosoft.service').is_symlink())
            with self.assertRaises(ValueError):create()
            with self.assertRaises(ValueError):create(True)
    def test_replaced_quota_or_changed_existing_mount_refused(self):
        for change in('quota','mount'):
            with fixture()as(system,expected,mount,create):
                units=create()
                try:
                    path=Path(next(iter(expected)))if change=='quota'else system/mount
                    path.write_bytes(b'changed\n')
                    with self.assertRaises(ValueError):units.check()
                finally:units.close(check=False)
    def test_unrelated_systemd_entry_during_effect_is_refused(self):
        with fixture()as(system,_,_,create):
            units=create()
            try:
                (system/'unexpected.service').write_bytes(b'foreign\n')
                with self.assertRaises(ValueError):units.install()
                self.assertFalse((system/'autosoft.service').exists())
            finally:units.close(check=False)


@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'protected Linux root fixture required')
class ShellDispatch(unittest.TestCase):
    def invoke(self,mode=None,*args,company=False,layout=False,boot_status=0,rows=None,docker_status=0):
        # Run the actual shell case selection with explicit fixture storage
        # and a nonexecuting Python boundary. A stale pricing/TLS fresh-start
        # policy is fatal if accidentally reached; no host library is loaded.
        with tempfile.TemporaryDirectory(prefix='boot-dispatch-',dir=os.environ['DOXENTRIQ_NATIVE_TEST_ROOT'])as name:
            scripts=Path(name)/'scripts';scripts.mkdir(mode=0o700)
            if layout:(scripts/'data/company/host-releases').mkdir(parents=True)
            (scripts/'autosoft.sh').write_bytes((ROOT/'scripts/autosoft.sh').read_bytes())
            (scripts/'lib.sh').write_bytes(b'''require_root() { :; }
die() { exit 90; }
assert_encrypted() { printf 'ENCRYPTED\\n'; }
load_installation() {
  DATA_DIR="$SCRIPT_DIR/data"; INSTALL_ROOT=/fixture/root
  if [[ "$FIXTURE_COMPANY" = yes ]]; then INSTALL_ROOT="$DATA_DIR/company/host-releases/install-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; fi
  printf 'LOADED\\n'; assert_encrypted
}
verify_runtime_storage() { printf 'STORAGE\\n'; }
validate_startup() { printf 'STALE_PRICE_OR_FRESH_CERTIFICATE_POLICY\\n'; return 91; }
compose() { printf 'COMPOSE %s\\n' "$*"; }
docker() {
  [[ $# = 9 && "$1 $2 $3 $4 $5 $6 $7 $8" = '--host unix:///run/docker.sock container ls --all --filter label=com.docker.compose.project=autosoft --format' ]] || return 96
  [[ "$9" = '{{json (.Label "com.docker.compose.service")}} {{.State}} {{.Status}}' ]] || return 97
  printf '%s\\n' "$FIXTURE_ROWS"
  printf 'PRIVATE_DAEMON_DIAGNOSTIC\\n' >&2
  return "$FIXTURE_DOCKER_RESULT"
}
df() { printf 'DISK\\n'; }
systemctl() { [[ "$*" = 'list-timers autosoft-* --no-pager' ]] || return 98; printf 'TIMERS\\n'; }
python3() { printf 'EXACT_BOOT_ADAPTER_BOUNDARY %s\\n' "$4"; /bin/cat >/dev/null; return "$FIXTURE_RESULT"; }
''')
            env=dict(PATH='/usr/bin:/bin',HOME='/',LC_ALL='C',FIXTURE_COMPANY='yes'if company else'no',FIXTURE_RESULT=str(boot_status),
                     FIXTURE_ROWS='\n'.join(rows or []),FIXTURE_DOCKER_RESULT=str(docker_status))
            command=['/bin/bash','--noprofile','--norc',str(scripts/'autosoft.sh')]
            if mode is not None:command.append(mode)
            return subprocess.run([*command,*args],env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
    def status(self,mode,rows,expected,**options):
        result=self.invoke(mode,rows=rows,**options)
        self.assertEqual(result.returncode,expected,result.stderr.decode())
        self.assertTrue(result.stdout.startswith(b'LOADED\nENCRYPTED\nSTORAGE\n'))
        self.assertTrue(result.stdout.endswith(b'DISK\nTIMERS\n'))
        for token in (b'PRIVATE_',b'EXACT_BOOT_ADAPTER_BOUNDARY',b'COMPOSE',b'STALE_PRICE_OR_FRESH_CERTIFICATE_POLICY'):
            self.assertNotIn(token,result.stdout+result.stderr)
        return result.stdout,result.stderr
    def test_explicit_and_default_status_include_stopped_ingress_without_recovery(self):
        rows=[f'"{name}" running Up an hour' for name in B.ORDER]
        for mode in ('status',None):
            for company in (True,False):
                with self.subTest(mode=mode,company=company):
                    out,err=self.status(mode,rows,0,company=company)
                    self.assertEqual(out.count(b' running\n'),len(B.ORDER))
                    self.assertIn(b'HTTPS reachability is not tested',out)
                    self.assertEqual(err,b'')
                    out,err=self.status(mode,rows[:-1]+['"caddy" exited Exited (1) PRIVATE_DETAILS'],1,company=company)
                    self.assertRegex(out,rb'caddy +exited\n')
                    self.assertIn(b'Caddy is stopped',err)
                    self.assertIn(b'installed start command',err)
    def test_status_distinguishes_uncertain_inventory_from_a_confirmed_stop(self):
        rows=[f'"{name}" running Up an hour' for name in B.ORDER]
        for inventory,expected in ((rows[:-1],rb'caddy +missing'),(rows+['"caddy" exited Exited'],rb'caddy +ambiguous'),
                (rows+['"PRIVATE_SERVICE" running Up'],rb'caddy +running'),
                ([rows[0]+' (unhealthy)',*rows[1:]],rb'mysql +unhealthy'),
                ([rows[0]+' (health: starting)',*rows[1:-1],'"caddy" exited Exited'],rb'mysql +starting'),
                (rows[:-1]+['"caddy" exited Exited','PRIVATE_BAD_ROW'],rb'caddy +exited'),
                (rows[:-1]+['"caddy" restarting Restarting'],rb'caddy +restarting')):
            with self.subTest(expected=expected):
                out,err=self.status('status',inventory,1,company=True)
                self.assertRegex(out,expected)
                self.assertIn(b'incomplete or degraded',err)
                self.assertNotIn(b'start command',err)
        out,err=self.status(None,rows,1,company=True,docker_status=3)
        self.assertNotIn(b'running',out)
        self.assertIn(b'Cannot check container status',err)
    def test_retained_start_and_stop_do_not_require_fresh_ai_prices(self):
        for mode in('boot-start','boot-stop'):
            result=self.invoke(mode);self.assertEqual(result.returncode,0,result.stderr.decode())
            self.assertEqual(result.stdout,b'LOADED\nENCRYPTED\nSTORAGE\nEXACT_BOOT_ADAPTER_BOUNDARY '+mode.encode()+b'\n')
    def test_company_aliases_require_the_exact_boot_path_even_with_partial_metadata(self):
        for mode in ('start','stop'):
            for company,layout in ((True,True),(True,False),(False,True)):
                for status in (0,92):
                    with self.subTest(mode=mode,company=company,layout=layout,status=status):
                        result=self.invoke(mode,company=company,layout=layout,boot_status=status)
                        self.assertEqual(result.returncode,status,result.stderr.decode())
                        self.assertEqual(result.stdout,b'LOADED\nENCRYPTED\nSTORAGE\nEXACT_BOOT_ADAPTER_BOUNDARY boot-'+mode.encode()+b'\n')
    def test_company_aliases_do_not_discard_extra_options(self):
        for mode in ('start','stop'):
            result=self.invoke(mode,'--force',company=True)
            self.assertEqual(result.returncode,90)
            self.assertEqual(result.stdout,b'LOADED\nENCRYPTED\n')
    def test_legacy_stop_still_uses_compose(self):
        result=self.invoke('stop')
        self.assertEqual(result.returncode,0,result.stderr.decode())
        self.assertEqual(result.stdout,b'LOADED\nENCRYPTED\nCOMPOSE stop\n')
    def test_ordinary_start_preserves_fresh_policy_rejection(self):
        result=self.invoke('start');self.assertEqual(result.returncode,91)
        self.assertIn(b'STALE_PRICE_OR_FRESH_CERTIFICATE_POLICY',result.stdout)
        self.assertNotIn(b'EXACT_BOOT_ADAPTER_BOUNDARY',result.stdout)

if __name__=='__main__':unittest.main(verbosity=2)
