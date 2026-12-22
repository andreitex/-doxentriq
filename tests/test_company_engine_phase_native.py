"""Original Bash phase in private mount namespace; all package/service/policy effects are stubs.

Actual protected archive hashing and Bash ordering run. The phase payload callback is
explicitly synthetic; independent native FD payload coverage is in test_company_engine_native.
"""
import hashlib,importlib.util,json,os,shlex,stat,subprocess,sys,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
ROOT=Path(__file__).resolve().parents[1]
def module(path):
    spec=importlib.util.spec_from_file_location(path.stem,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

STUBS=r'''
die() { printf '%s\n' "$*" >&2; exit 74; }
event() { printf '%s\n' "$*" >> "$FIXTURE/events"; }
company_context() { ID=rocky; VERSION_ID=10.2; if [[ "$CASE" = debian ]]; then ID=debian; VERSION_ID=13; fi; }
systemctl() {
  event systemctl
  [[ "$CASE" != unit-error ]] || return 1
  case "$2" in
    --property=LoadState) if [[ "$CASE" = masked ]]; then echo masked; else echo not-found; fi ;;
    --property=ActiveState) if [[ "$CASE" = starting ]]; then echo activating; else echo inactive; fi ;;
    *) die unexpected-systemctl ;;
  esac
}
prepare_runtime_gate() {
  event gate
  local unit file
  for unit in docker.service docker.socket containerd.service; do
    file="/etc/systemd/system/$unit.d/autosoft-bootstrap.conf"
    mkdir -p "${file%/*}"
    printf '[Unit]\nConditionPathExists=/etc/autosoft/runtime-bootstrap.ready\n' > "$file"
    chmod 0644 "$file"
  done
  if [[ "$CASE" = late-conflict ]]; then mkdir -p /etc/docker; touch /etc/docker/daemon.json~; fi
}
stop_gated_runtime_units() { event stopped; }
dnf() { if [[ "$*" = *localpkg_gpgcheck* ]]; then event company-install; else event distro-prerequisites; fi; }
rpm() {
  if [[ "$1" = -q ]]; then return 1; fi
  if [[ "$1" = -qp && "$2" = --queryformat ]]; then
    if [[ "$3" = *'PREUNTRANS?'* ]]; then event forbidden-metadata; if [[ "$CASE" = hidden-script ]]; then printf 'TRANSFILETRIGGERSCRIPTPROG\n'; fi; return 0; fi
    event payload-inventory
    local file=${*: -1} name=''; name=${file##*/}; name=${name%.rpm}
    cat "$FIXTURE/$name.metadata"
    if [[ "$CASE" = extra-file ]]; then printf '/etc/foreign\t12\t%s\t100644\troot\troot\t\t0\n' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; fi
    return 0
  fi
  if [[ "$1" = -qp ]]; then event script-inventory; if [[ "$CASE" = scripts ]]; then printf 'postinstall script\n'; fi; return 0; fi
  if [[ "$1" = --import ]]; then event global-key-import; return 0; fi
  if [[ "$3" = --initdb ]]; then event private-db; return 0; fi
  if [[ "$3" = --import ]]; then event private-key-import; return 0; fi
  if [[ "$3" = --checksig ]]; then event signature; if [[ "$CASE" = signature ]]; then printf 'RSA Signature: NOKEY\n'; else printf 'RSA/SHA256 Signature: OK\n'; fi; return 0; fi
  die unexpected-rpm
}
gpg() { event fingerprint; printf 'pub:::::::::\n'; if [[ "$CASE" = wrong-key ]]; then printf 'fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:\n'; else printf 'fpr:::::::::%s:\n' "$DOXENTRIQ_ENGINE_KEY_FINGERPRINT"; fi; }
getent() {
  case "$1" in
    group) if [[ "$CASE" = member ]]; then printf 'docker:x:987:alice\n'; elif [[ -e "$FIXTURE/group" ]]; then printf 'docker:x:987:\n'; else return 2; fi ;;
    passwd) printf 'root:x:0:0:root:/root:/bin/bash\n' ;;
    gshadow) printf 'docker:!::\n' ;;
    *) die unexpected-getent ;;
  esac
}
groupadd() { [[ "$*" = '--system docker' ]] || die unexpected-groupadd; event group-created; : > "$FIXTURE/group"; }
company_engine_payload_check() { event payload; [[ "$CASE" != payload ]] || die changed-installed-payload; }
getenforce() { printf 'Enforcing\n'; }
semodule() {
  if [[ "$1" = -i ]]; then event "policy:$2"; [[ "$CASE" != policy ]] || return 1
  elif [[ "$1" = -lfull ]]; then printf '400 docker-af-alg-deny cil\n400 docker-af-vsock-deny cil\n'
  else die unexpected-semodule; fi
}
restorecon() { event relabel; }
matchpathcon() { event labels-verified; }
'''
def child(base,case):
    assert os.geteuid()==0 and Path(base).is_absolute()
    root=Path(base)
    if os.readlink('/proc/self/ns/mnt')==(root/'parent-namespace').read_text():
        raise RuntimeError('A private test mount namespace is required')
    for name,target in [('etc','/etc'),('opt','/opt'),('run','/run'),('var','/var')]:
        subprocess.run(['/usr/bin/mount','--bind',str(root/name),target],check=True,timeout=10)
    # A developer machine may already have the Docker Desktop CLI or system
    # packages. Only the child sees the synthetic fresh engine paths. Keep the
    # real shell, Python interpreter and the utilities used by the stubs.
    # Hosted runners can have a writable /usr/share. The installer checks
    # every ancestor, so isolate the parent as well as the payload paths.
    for subdir in ('local','libexec','lib/systemd/system','share'):
        target=Path('/usr')/subdir
        if target.is_dir() and not target.is_symlink():
            folder=root/'usr'/subdir
            folder.mkdir(parents=True)
            if subdir=='share':
                folder.chmod(0o775 if case=='unsafe-share' else 0o755)
            subprocess.run(['/usr/bin/mount','--bind',str(folder),str(target)],check=True,timeout=10)
    previous=root/'original-bin';previous.mkdir()
    subprocess.run(['/usr/bin/mount','--bind','/usr/bin',str(previous)],check=True,timeout=10)
    tools=root/'tools';tools.mkdir()
    for name in ('bash','python3','stat','find','sha256sum','mkdir','mktemp','chmod','install','cat',
                 'grep','awk','touch','dirname','head','cut','tr','sed',Path('/usr/bin/awk').resolve().name):
        if not (tools/name).is_symlink():(tools/name).symlink_to(previous/name)
    subprocess.run(['/usr/bin/mount','--bind',str(tools),'/usr/bin'],check=True,timeout=10)
    script=(ROOT/'scripts/install.sh').read_text()
    # Keep original function bodies; override only trusted-effect collaborators.
    definitions=script[script.index('company_engine_archive_check() {'):script.index('company_storage_phase() {')]
    shared=(ROOT/'scripts/lib.sh').read_text()
    runtime=shared[shared.index('engine_python_path() {'):shared.index('require_host_capacity() {')]
    release=root/'os-release'
    release.write_text('ID=rocky\nVERSION_ID="10.2"\n')
    definitions=runtime.replace('/usr/lib/os-release',shlex.quote(str(release)))+'\n'+definitions
    request=json.loads((root/'request.json').read_text())
    program='set -Eeuo pipefail\numask 077\n'+definitions+'\n'+STUBS+'\n'
    program+='FIXTURE='+shlex.quote(str(root))+'\nCASE='+shlex.quote(case)+'\n'
    program+='DOXENTRIQ_NOOP_PREREQUISITE_ACTION='+'a'*64+'\nDOXENTRIQ_NOOP_PREREQUISITE_OBSERVATION='+'b'*64+'\n'
    rows=[row for manifest in request['manifests'] for row in manifest['files']]
    program+='DOXENTRIQ_ENGINE_KEY_FINGERPRINT='+shlex.quote(request['fingerprint'])+'\nDOXENTRIQ_ENGINE_MANIFESTS='+shlex.quote(json.dumps(request['manifests']))+'\nDOXENTRIQ_ENGINE_PAYLOAD='+shlex.quote(json.dumps(rows))+'\ncompany_packages_v2_phase "$@"\n'
    result=subprocess.run(['/bin/bash','--noprofile','--norc','-c',program,'fixture',*(['context']*7),*request['args']],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'},timeout=20)
    print(json.dumps(dict(exitCode=result.returncode,stdout=result.stdout.decode(),stderr=result.stderr.decode(),events=(root/'events').read_text().splitlines() if (root/'events').exists() else [])))
    return 0

class FreshPathsTests(unittest.TestCase):
    """Run the actual preflight on a synthetic root, including dangling links."""
    def setUp(self):
        source=(ROOT/'scripts/install.sh').read_text()
        body=source.split("<<'DOXENTRIQ_FRESH_ENGINE'\n",1)[1].split('\nfresh(json.loads',1)[0]
        ns={}
        exec(compile(body,'<engine preflight>','exec'),ns)
        catalog=module(ROOT/'deploy/installer/company_engine_packages.py')
        native=module(ROOT/'deploy/installer/company_engine_native.py')
        self.rows=[dict(path=p) for role in catalog.ROLES for p in native.payload_paths(
            dict(role=role,name=catalog.NAMES[role]),catalog)]
        self.root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.links=set()
        def local(p):return self.root/str(p).lstrip('/')
        def metadata(p):
            entry=local(p)
            mode=stat.S_IFLNK if str(p) in self.links else (stat.S_IFDIR|0o755 if entry.is_dir() else stat.S_IFREG|0o644)
            return SimpleNamespace(st_mode=mode,st_uid=0,st_gid=0,st_nlink=entry.lstat().st_nlink)
        ns['os']=SimpleNamespace(lstat=metadata,scandir=lambda p:os.scandir(local(p)),
            open=lambda p,flags:os.open(local(p),os.O_RDONLY|getattr(os,'O_BINARY',0)),read=os.read,close=os.close,
            O_RDONLY=os.O_RDONLY,O_NONBLOCK=0,O_NOFOLLOW=0)
        self.fresh=ns['fresh']

    def test_empty_clean_directories_and_only_exact_new_gates(self):
        self.fresh(self.rows,'initial')
        for name in ('etc/docker','etc/containerd','etc/autosoft','var/lib/docker','var/lib/containerd',
                     'etc/systemd/system/docker.socket.d','usr/bin','usr/local/bin','usr/lib64/doxentriq-runtime'):
            (self.root/name).mkdir(parents=True)
        self.fresh(self.rows,'initial')
        with self.assertRaises(SystemExit):self.fresh(self.rows,'gated')
        for unit in ('docker.service','docker.socket','containerd.service'):
            gate=self.root/'etc/systemd/system'/(unit+'.d')/'autosoft-bootstrap.conf'
            gate.parent.mkdir(parents=True,exist_ok=True)
            gate.write_bytes(b'[Unit]\nConditionPathExists=/etc/autosoft/runtime-bootstrap.ready\n')
        self.fresh(self.rows,'gated')
        with self.assertRaises(SystemExit):self.fresh(self.rows,'initial')
        gate.write_bytes(b'[Unit]\n')
        with self.assertRaises(SystemExit):self.fresh(self.rows,'gated')

    def test_collisions_preserved_even_if_not_owned_by_rpm(self):
        for path in [row['path'] for row in self.rows]+[
            '/etc/docker/daemon.json','/etc/docker/daemon.json~','/etc/containerd/config.toml',
            '/etc/autosoft/containerd.config.before','/etc/autosoft/runtime-storage.configured',
            '/etc/autosoft/runtime-bootstrap.ready','/var/lib/docker/.owned','/run/docker.sock',
            '/etc/systemd/system/docker.service','/run/systemd/system/docker.socket.d/custom.conf',
            '/etc/systemd/system/multi-user.target.wants/containerd.service','/usr/local/bin/runsc',
            '/usr/local/bin/gvisor-bin','/usr/local/bin/containerd-shim-runsc-v1']:
            with self.subTest(path=path):
                p=self.root/path[1:];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b'preserve')
                with self.assertRaises(SystemExit):self.fresh(self.rows,'initial')
                self.assertEqual(p.read_bytes(),b'preserve')
                p.unlink()
                self.fresh(self.rows,'initial')

    def test_linked_parents_and_dangling_data_directories_refused(self):
        for path in ('/var/lib/docker','/var/lib/containerd','/etc/docker','/usr/lib64','/usr/local/bin'):
            with self.subTest(path=path):
                (self.root/path[1:]).mkdir(parents=True,exist_ok=True)
                self.links.add(path)
                with self.assertRaises(SystemExit):self.fresh(self.rows,'initial')
                self.links.clear()
                self.fresh(self.rows,'initial')


@unittest.skipUnless(sys.platform=='linux' and getattr(os,'geteuid',lambda:-1)()==0,'Linux root mount namespace fixture')
class PhaseTests(unittest.TestCase):
    def phase(self,case):
        with tempfile.TemporaryDirectory(prefix='doxentriq-engine-phase-',dir=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT','/root')) as directory:
            root=Path(directory);root.chmod(0o700)
            (root/'parent-namespace').write_text(os.readlink('/proc/self/ns/mnt'))
            for name in ('etc','opt','run','var'):(root/name).mkdir(mode=0o755)
            (root/'etc/alternatives').mkdir();(root/'etc/alternatives/awk').symlink_to(Path('/usr/bin/awk').resolve())
            if case=='dangling':
                (root/'var/lib').mkdir();(root/'var/lib/docker').symlink_to('/missing')
            F=module(ROOT/'tests/test_company_engine_native.py')
            f=F.fixture();p,_=F.bound(f)
            for item in p['artifacts']:
                path=root/item['path'].lstrip('/');path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);path.write_bytes(f.archives[item['filename']]);path.chmod(0o400)
            if case=='tamper':(root/p['artifacts'][0]['path'].lstrip('/')).write_bytes(b'tampered archive')
            manifests=[json.loads(f.manifests[item['name']]) for item in p['source']['packages']]
            for manifest in manifests:
                item=manifest['package'];rows=manifest['files'];raw=item['name']+'\t0:'+item['version']+'\t'+item['architecture']+'\t8\n'
                raw+=''.join(row['path']+'\t'+str(row['bytes'])+'\t'+row['sha256']+'\t'+format(0o100000|row['mode'],'o')+'\troot\troot\t\t'+('128' if row['path'].startswith('/usr/share/licenses/') else '0')+'\t1\t'+str(index+1)+'\n' for index,row in enumerate(rows))
                if case=='hardlink':raw=raw.replace('\t1\t2\n','\t1\t1\n')
                if case=='ghost':raw=raw.replace('\t\t0\t','\t\t64\t')
                if case=='symlink':raw=raw.replace('\t100755\t','\t120777\t')
                (root/(item['name']+'.metadata')).write_text(raw)
            (root/'request.json').write_text(json.dumps(dict(args=list(p['shellArguments']),fingerprint=p['source']['packageSigningKey']['fingerprint'],manifests=manifests)))
            before=Path('/proc/self/mountinfo').read_bytes()
            result=subprocess.run(['/usr/bin/unshare','--mount','--propagation','private','/usr/bin/python3','-I','-B',str(Path(__file__).resolve()),'--child',str(root),case],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','HOME':'/root','LC_ALL':'C'},timeout=40)
            self.assertEqual(result.returncode,0,result.stderr.decode());self.assertEqual(Path('/proc/self/mountinfo').read_bytes(),before)
            return json.loads(result.stdout)
    def test_writable_share_parent_stops_before_package_install(self):
        r=self.phase('unsafe-share')
        self.assertNotEqual(r['exitCode'],0)
        self.assertIn('Existing or unsafe runtime path: /usr/share.',r['stderr'])
        self.assertNotIn('distro-prerequisites',r['events'])
        self.assertNotIn('company-install',r['events'])

    def test_success_checks_payload_before_exact_policies_and_keeps_runtime_gated(self):
        r=self.phase('success');self.assertEqual(r['exitCode'],0,r['stderr']);events=r['events']
        self.assertLess(events.index('fingerprint'),events.index('private-key-import'));self.assertLess(events.index('signature'),events.index('global-key-import'));self.assertLess(events.index('company-install'),events.index('payload'))
        policies=[x for x in events if x.startswith('policy:')];self.assertEqual(policies,['policy:/usr/share/doxentriq-engine/selinux/docker-af-alg-deny.cil','policy:/usr/share/doxentriq-engine/selinux/docker-af-vsock-deny.cil'])
        self.assertEqual(events.count('payload-inventory'),4);self.assertLess(events.index('payload-inventory'),events.index('global-key-import'))
        self.assertLess(events.index('payload'),events.index(policies[0]));self.assertEqual(events.count('payload'),2);self.assertEqual(events[-1],'stopped');self.assertIn('labels-verified',events)
    def test_wrong_key_stops_before_any_rpm_key_import_or_company_install(self):
        r=self.phase('wrong-key');self.assertNotEqual(r['exitCode'],0);self.assertIn('fingerprint',r['events']);self.assertNotIn('distro-prerequisites',r['events']);self.assertNotIn('private-db',r['events']);self.assertNotIn('global-key-import',r['events']);self.assertNotIn('company-install',r['events'])
    def test_runtime_conflicts_block_before_gate(self):
        for case in ('masked','starting','unit-error','dangling'):
            with self.subTest(case=case):
                r=self.phase(case);self.assertNotEqual(r['exitCode'],0);self.assertNotIn('gate',r['events'])
                self.assertNotIn('global-key-import',r['events']);self.assertNotIn('company-install',r['events'])
    def test_change_during_verification_blocks_before_key_import(self):
        r=self.phase('late-conflict');self.assertNotEqual(r['exitCode'],0);self.assertIn('signature',r['events'])
        self.assertNotIn('global-key-import',r['events']);self.assertNotIn('company-install',r['events'])
    def test_altered_archive_stops_before_gate_or_prerequisites(self):
        r=self.phase('tamper');self.assertNotEqual(r['exitCode'],0);self.assertEqual(r['events'],[])
    def test_existing_member_is_not_cleared_or_adopted(self):
        r=self.phase('member');self.assertNotEqual(r['exitCode'],0);self.assertNotIn('gate',r['events']);self.assertNotIn('group-created',r['events'])
    def test_company_debian_stops_before_all_stubs(self):
        r=self.phase('debian');self.assertNotEqual(r['exitCode'],0);self.assertEqual(r['events'],[])
    def test_unsigned_package_or_script_inventory_blocks_install(self):
        for case in ('signature','scripts'):
            r=self.phase(case);self.assertNotEqual(r['exitCode'],0);self.assertIn('signature',r['events']);self.assertNotIn('global-key-import',r['events']);self.assertNotIn('company-install',r['events'])
    def test_extra_rpm_file_blocks_before_global_import_or_install(self):
        r=self.phase('extra-file');self.assertNotEqual(r['exitCode'],0);self.assertIn('payload-inventory',r['events']);self.assertNotIn('global-key-import',r['events']);self.assertNotIn('company-install',r['events'])
    def test_undeclared_transaction_script_program_blocks_install(self):
        r=self.phase('hidden-script');self.assertNotEqual(r['exitCode'],0);self.assertIn('forbidden-metadata',r['events']);self.assertNotIn('payload-inventory',r['events']);self.assertNotIn('global-key-import',r['events'])
    def test_header_hardlink_ghost_and_symlink_are_rejected_before_install(self):
        for case in ('hardlink','ghost','symlink'):
            r=self.phase(case);self.assertNotEqual(r['exitCode'],0);self.assertIn('payload-inventory',r['events']);self.assertNotIn('global-key-import',r['events']);self.assertNotIn('company-install',r['events'])
    def test_payload_mismatch_never_loads_policy(self):
        r=self.phase('payload');self.assertNotEqual(r['exitCode'],0);self.assertIn('company-install',r['events']);self.assertFalse(any(x.startswith('policy:') for x in r['events']))
    def test_policy_failure_never_reaches_success_or_relabels(self):
        r=self.phase('policy');self.assertNotEqual(r['exitCode'],0);self.assertNotIn('relabel',r['events']);self.assertNotIn('stopped',r['events']);self.assertIn('policy:/usr/share/doxentriq-engine/selinux/docker-af-alg-deny.cil',r['events'])
if __name__=='__main__':
    if len(sys.argv)==4 and sys.argv[1]=='--child':sys.exit(child(sys.argv[2],sys.argv[3]))
    unittest.main(verbosity=2)
