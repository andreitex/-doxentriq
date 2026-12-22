"""Additive runtime producer contracts and isolated Bash phase fixtures.

Native fixtures execute only controlled commands in a fresh test directory;
they do not read a live RPMDB, import a host key or install a package.
"""
import copy
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value


B = load('runtime_bootstrap', ROOT/'deploy/installer/company_runtime_bootstrap.py')
G = load('guided_runtime_producer', ROOT/'deploy/installer/build-guided-private-package.py')
NOW = 1800000000
FINGERPRINT = 'a' * 64


def package(name, version='1', arch='x86_64'):
    return dict(name=name, epoch=0, version=version, release='1.el10_3', architecture=arch)


def fixture():
    rows = [package('rpm'), package('rpm-libs'), package('python3', '3.12.13')]
    rows += [package(n, '10.3', 'noarch') for n in ('rocky-release', 'rocky-repos', 'rocky-gpg-keys')]
    rows.sort(key=B.identity)
    added = package('openssl', '3.5.5')
    final = sorted(rows + [added], key=B.identity)
    tool = lambda path, owner: dict(path=path, bytes=10, sha256='b'*64, package=owner)
    database = [dict(name=n, bytes=10 if n=='rpmdb.sqlite' else 0,
                     sha256='c'*64 if n=='rpmdb.sqlite' else B.EMPTY) for n in B.DATABASE_FILES]
    value = dict(schemaVersion=1, scope='COMPANY_ADDITIVE_ROCKY_RUNTIME_BOOTSTRAP',
        companyFingerprint=FINGERPRINT, platform=dict(osId='rocky',versionId='10.3',architecture='x86_64'),
        evidence={**{name:'d'*64 for name in B.EVIDENCE},'metadataRetrievedAt':NOW-100,
                  'qualifiedAt':NOW-50,'validUntil':NOW+600},
        baseline=dict(osReleaseSha256='e'*64, packages=rows, databaseFiles=database,
            tools=[tool('/usr/bin/rpm', package('rpm')),tool('/usr/bin/rpmkeys',package('rpm'))], vendorKeyPresent=False),
        finalPackages=final, artifacts=[dict(package=added,bytes=100,sha256='f'*64)],
        vendorKey=dict(bytes=100,sha256='1'*64,version='6fedfc85',release='682ae1a9',rpmDescriptionSha256='2'*64),
        finalTools=[tool('/usr/bin/openssl',added),tool('/usr/bin/python3.12',package('python3','3.12.13'))],
        finalAliases=[dict(path='/usr/bin/python3',target='python3.12')])
    return json.loads(json.dumps(value))


def rocky9_fixture(*, before=('python3','openssl')):
    value = fixture()
    value['platform']['versionId'] = '9.9'
    baseline = value['baseline']
    baseline['databaseFiles'] = [r for r in baseline['databaseFiles'] if r['name'] in B.ROCKY9_DATABASE_FILES]
    def pkg(name, version='1', architecture='x86_64'):
        return dict(package(name, version, architecture), release='1.el9_9')
    tools = {'/usr/bin/openssl': pkg('openssl','3.5.5'),
             '/usr/bin/python3.12': pkg('python3.12','3.12.16'), '/usr/bin/python3.9': pkg('python3','3.9.25')}
    baseline['packages'] = [pkg('rpm'), pkg('rpm-libs')]
    baseline['packages'].extend(pkg(n, '9.9', 'noarch') for n in ('rocky-release','rocky-repos','rocky-gpg-keys'))
    additions = []
    for row in [*tools.values(), pkg('python3.12-libs','3.12.16')]:
        (baseline['packages'] if row['name'] in before else additions).append(row)
    baseline['packages'].sort(key=B.identity)
    value['finalPackages'] = sorted(baseline['packages'] + additions, key=B.identity)
    value['artifacts'] = [dict(package=row, bytes=100, sha256=B.sha(row['name'].encode()))
                          for row in sorted(additions, key=B.identity)]
    for row in baseline['tools']:
        row['package'] = pkg('rpm')
    value['finalTools'] = [dict(path=p, package=row, bytes=10, sha256=B.sha(p.encode())) for p,row in tools.items()]
    value['finalAliases'][0]['target'] = 'python3.9'
    return json.loads(json.dumps(value))


def decode(value, **kwargs):
    raw=B.canonical(value)
    return B.decode(raw, expected_sha256=B.sha(raw),company_fingerprint=FINGERPRINT,now=NOW,**kwargs)


def emitted(value=None):
    value=fixture() if value is None else value;raw=B.canonical(value)
    return G.runtime_bootstrap(ROOT,FINGERPRINT,raw,B.sha(raw),reader=lambda p,n:p.read_bytes(),now=NOW)


class ContractTests(unittest.TestCase):
    def test_rocky9_keeps_system_alias_and_binds_side_by_side_runtime(self):
        for before in ((), ('python3',), ('python3','openssl'), ('python3','python3.12','python3.12-libs')):
            value = rocky9_fixture(before=before)
            self.assertEqual(decode(value),value)
            raw = emitted(value)['doxentriq-runtime-bootstrap.sh']
            self.assertIn(b'RB_VERSION=9.9\nRB_DATABASE=/var/lib/rpm\nRB_DATABASE_COUNT=4\n', raw)
            self.assertIn(b'RB_ALIAS=python3.9\n',raw)
            self.assertNotIn(b'@RUNTIME_',raw)
            self.assertLessEqual(len(raw), B.MAX_ENTRY)
            prior = raw.split(b'_rb_prior_tools() {',1)[1].split(b'\n}',1)[0]
            for row in value['finalTools']:
                action = b'_rb_tool ' if row['package']['name'] in before else b'_rb_absent '
                self.assertIn(action + row['path'].encode(), prior)
            self.assertIn(b'_rb_python_alias' if 'python3' in before else b'_rb_absent /usr/bin/python3',prior)
        default = emitted()['doxentriq-runtime-bootstrap.sh']
        self.assertIn(b'RB_VERSION=10.3\nRB_DATABASE=/usr/lib/sysimage/rpm\nRB_DATABASE_COUNT=5\n',default)
        self.assertIn(b'RB_ALIAS=python3.12\n',default)

    def test_rocky9_cannot_switch_package_owners_database_or_target(self):
        for change in ('alias', 'lib', 'missing', 'surplus','default','owner','release','unknown','database','zero'):
            value = rocky9_fixture()
            if change == 'alias':
                value['finalAliases'][0]['target'] = 'python3.12'
            elif change == 'lib':
                for rows in (value['finalPackages'], [r['package'] for r in value['artifacts']]):
                    next(r for r in rows if r['name']=='python3.12-libs')['release'] = '2.el9_9'
            elif change == 'missing':
                value['finalTools'].pop()
            elif change == 'surplus':
                value['finalTools'].append(value['finalTools'][0])
            elif change == 'default':
                value['finalTools'][2]['path'] = '/usr/bin/python3'
            elif change == 'owner':
                value['finalTools'][1]['package'] = value['finalTools'][2]['package']
            elif change == 'release':
                value['platform']['versionId'] = '10.3'
            elif change == 'unknown':
                value['platform']['versionId'] = '9.3'
            elif change == 'database':
                value['baseline']['databaseFiles'] = fixture()['baseline']['databaseFiles']
            else:
                value['evidence']['recovery'] = '0'*64
            with self.subTest(change=change), self.assertRaises(ValueError):
                decode(value)

    def test_bootstrap_refuses_a_second_addition_when_all_runtimes_present(self):
        with self.assertRaisesRegex(ValueError, 'missing Python'):
            decode(rocky9_fixture(before=('python3','openssl','python3.12','python3.12-libs')))

    def test_exact_additive_openssl_on_python_baseline(self):
        value=fixture();self.assertEqual(decode(value),value)
        self.assertEqual(len(value['finalPackages']),len(value['baseline']['packages'])+1)

    def test_replacement_and_removal_refused(self):
        for action in ('replace','remove'):
            value=fixture();row=next(r for r in value['finalPackages'] if r['name']=='rpm')
            if action=='replace':row['release']='2.el10_3'
            else:value['finalPackages'].remove(row)
            with self.subTest(action=action),self.assertRaisesRegex(ValueError,'only add'):
                decode(value)

    def test_protected_platform_additions_refused(self):
        for name in ('kernel-core','systemd-udev','glibc-langpack-en','dnf','rocky-release','rpm-sign-libs'):
            value=fixture();row=package(name)
            value['finalPackages'].append(row);value['finalPackages'].sort(key=B.identity)
            value['artifacts'].append(dict(package=row,bytes=1,sha256='1'*64));value['artifacts'].sort(key=lambda r:B.identity(r['package']))
            with self.subTest(name=name),self.assertRaises(ValueError):decode(value)

    def test_expired_future_and_uncaptured_metadata_refused(self):
        for key,time in (('validUntil',NOW),('qualifiedAt',NOW+1),('metadataRetrievedAt',NOW-86401)):
            value=fixture();value['evidence'][key]=time
            with self.subTest(key=key),self.assertRaisesRegex(ValueError,'expired'):decode(value)

    def test_independent_authority_and_canonical_data(self):
        raw=B.canonical(fixture())
        for digest,fingerprint,data in (('0'*64,FINGERPRINT,raw),(B.sha(raw),'0'*64,raw),
                                      (B.sha(raw+b' '),FINGERPRINT,raw+b' ')):
            with self.subTest(digest=digest),self.assertRaises(ValueError):
                B.decode(data,expected_sha256=digest,company_fingerprint=fingerprint,now=NOW)

    def test_exact_payload_projection_and_limits(self):
        value=fixture();value['artifacts'][0]['bytes']=B.MAX_RPM_BYTES+1
        with self.assertRaisesRegex(ValueError,'Bounded RPM'):decode(value)
        value=fixture();value['artifacts'][0]['package']['name']='other'
        with self.assertRaisesRegex(ValueError,'closure'):decode(value)

    def test_complete_stable_database_required(self):
        for kind in ('missing','wal','empty-main','extra'):
            value=fixture();rows=value['baseline']['databaseFiles']
            if kind=='missing':rows.pop()
            elif kind=='wal':rows[-1].update(bytes=1,sha256='a'*64)
            elif kind=='empty-main':rows[2].update(bytes=0,sha256=B.EMPTY)
            else:rows.append(dict(name='rpmdb.sqlite-journal',bytes=0,sha256=B.EMPTY))
            with self.subTest(kind=kind),self.assertRaises(ValueError):decode(value)

    def test_literal_alias_and_physical_tool_owner(self):
        value=fixture();value['finalAliases'][0]['target']='../../tmp/python'
        with self.assertRaisesRegex(ValueError,'alias'):decode(value)
        value=fixture();value['finalTools'][1]['package']=package('absent')
        with self.assertRaisesRegex(ValueError,'owner'):decode(value)

    def test_rocky_version_and_inventory_release_match(self):
        value=fixture();value['platform']['versionId']='10.2'
        with self.assertRaises(ValueError):decode(value)
        value=fixture()
        for rows in (value['baseline']['packages'],value['finalPackages']):
            for row in rows:
                if row['name']=='rocky-release':row['version']='10.2'
        with self.assertRaisesRegex(ValueError,'release packages'):decode(value)

    def test_known_key_is_explicit_auxiliary_inventory(self):
        value=fixture();without=B.inventory_bytes(value['baseline']['packages'],None)
        withkey=B.inventory_bytes(value['baseline']['packages'],value['vendorKey'])
        self.assertEqual(len(withkey.splitlines()),len(without.splitlines())+1)
        self.assertIn(b'gpg-pubkey\t0\t6fedfc85\t682ae1a9\t(none)\n',withkey)

    def test_existing_guided_producer_emits_separate_closed_phase(self):
        records=emitted();self.assertEqual(set(records),{'doxentriq-runtime-bootstrap.sh'})
        raw=records['doxentriq-runtime-bootstrap.sh'];self.assertLessEqual(len(raw),B.MAX_ENTRY)
        lock=(ROOT/'scripts/install-lock.sh').read_bytes();self.assertIn(lock,raw)
        self.assertNotIn(b'@RUNTIME_',raw);self.assertNotIn(b'@EMBED_',raw)
        for bad in (b'--nodeps',b'--noscripts',b'--replacepkgs',b'--replacefiles',b'--oldpackage',b'dnf install',b'apt-get'):
            self.assertNotIn(bad,raw)
        self.assertIn(b'bootstrap-key',raw);self.assertIn(b'bootstrap-packages',raw)
        self.assertIn(b'fresh authenticated prerequisite profile',raw)

    def test_packet_location_matches_emitted_entry_and_leaves_guided_destination_fresh(self):
        raw=B.canonical(fixture())
        digest=B.sha(raw)
        entry=emitted()
        output=io.StringIO()
        with tempfile.TemporaryDirectory() as folder:
            plan=Path(folder).resolve()/'plan.json'
            plan.write_bytes(raw)
            host=SimpleNamespace(name='posix',geteuid=lambda:0,getegid=lambda:0)
            with patch.object(G,'os',host), \
                 patch.object(G,'protected_read',return_value=raw), \
                 patch.object(G,'runtime_bootstrap',return_value=entry), \
                 patch.object(G,'emit',return_value={k:G.pin(v) for k,v in entry.items()}),redirect_stdout(output):
                G.main([str(ROOT),str(plan.parent/'output'),'--fingerprint',FINGERPRINT,
                        '--runtime-bootstrap-plan',str(plan),'--runtime-bootstrap-plan-sha256',digest])
        packet=json.loads(output.getvalue())['packetPath']
        self.assertEqual(packet,'/opt/doxentriq-runtime-bootstrap/'+digest)
        self.assertIn(('RB_PACKET='+packet.replace(digest,'$RB_PLAN')+'\n').encode(),entry['doxentriq-runtime-bootstrap.sh'])
        self.assertIn(b'BP_BASE=/opt/autosoft-company\n',(ROOT/'deploy/installer/company-place-guided.sh').read_bytes())

    def test_producer_detects_source_change(self):
        value=fixture();raw=B.canonical(value);seen={}
        def reader(path,maximum):
            count=seen.get(path,0);seen[path]=count+1
            data=path.read_bytes()
            return data+b'\n' if count and path.name=='company-runtime-bootstrap.sh' else data
        with self.assertRaisesRegex(ValueError,'source changed'):
            G.runtime_bootstrap(ROOT,FINGERPRINT,raw,B.sha(raw),reader=reader,now=NOW)


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'isolated Linux root fixture required')
class NativePhaseTests(unittest.TestCase):
    def run_case(self, body, *, value=None):
        base=os.environ.get('DOXENTRIQ_NATIVE_TEST_ROOT','/srv')
        parent=Path(base)
        self.assertTrue(parent.is_absolute() and parent.resolve()==parent)
        for p in (parent,*parent.parents):
            st=p.lstat();self.assertTrue(p.is_dir() and not p.is_symlink() and st.st_uid==st.st_gid==0 and not st.st_mode&0o022)
        with tempfile.TemporaryDirectory(prefix='runtime-bootstrap-',dir=parent) as directory:
            root=Path(directory);root.chmod(0o700)
            raw=emitted(value)['doxentriq-runtime-bootstrap.sh']
            self.assertTrue(raw.endswith(b'_rb_entry "$@"\n'))
            script=raw[:-len(b'_rb_entry "$@"\n')]+b'\n'+body.encode()
            path=root/'fixture.sh';path.write_bytes(script);path.chmod(0o400)
            env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LC_ALL='C',LANG='C',HOME='/',TZ='UTC',FIXTURE=str(root))
            process=subprocess.run(['/bin/bash','--noprofile','--norc',str(path)],env=env,cwd='/',stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            evidence={p.relative_to(root).as_posix():p.read_bytes() for p in root.rglob('*') if p.is_file() and p!=path}
            return process,evidence

    def test_shell_syntax(self):
        process,_=self.run_case(':\n')
        self.assertEqual(process.returncode,0,process.stderr)

    def test_rocky9_real_manifest_requires_all_four_and_only_four_database_members(self):
        body = r'''
RB_DATABASE=$FIXTURE/db
mkdir -m 0700 "$RB_DATABASE"
printf 'fake' > "$RB_DATABASE/rpmdb.sqlite"
for name in .rpm.lock rpmdb.sqlite-shm rpmdb.sqlite-wal; do : > "$RB_DATABASE/$name"; done
'''
        for change in ('', 'missing', 'touch "$RB_DATABASE/.rpmdbdirsymlink_created"',
                       'printf uncommitted > "$RB_DATABASE/rpmdb.sqlite-wal"'):
            setup = body.replace(' rpmdb.sqlite-shm ', ' ') if change == 'missing' else body + change
            process,_ = self.run_case(setup + '\n_rb_db_manifest\n',value=rocky9_fixture())
            with self.subTest(change=change):
                self.assertEqual(process.returncode,74 if change else 0,process.stderr)
                if not change:
                    self.assertEqual(len(process.stdout.splitlines()),4)

    def test_compiled_os_target_checked_even_when_file_matches_digest(self):
        for text,valid in [('ID=rocky\nVERSION_ID="9.9"',True), ('ID=rocky\nVERSION_ID=10.3',False),
                           ('ID=rocky\nVERSION_ID=9.9\nID=rocky',False), ('ID=debian\nVERSION_ID=9.9',False)]:
            value=rocky9_fixture()
            value['baseline']['osReleaseSha256']=B.sha(text.encode())
            body="printf '%s' '"+text+"' > \"$FIXTURE/os-release\"\n_rb_release \"$FIXTURE/os-release\"\n"
            process,_=self.run_case(body,value=value)
            with self.subTest(text=text):
                self.assertEqual(process.returncode,0 if valid else 74,process.stderr)

    def test_occupied_runtime_destinations_refused_even_for_dangling_links(self):
        for body in ('printf original > "$FIXTURE/tool"','ln -s ./absent "$FIXTURE/tool"'):
            process,_=self.run_case(body+'\n_rb_absent "$FIXTURE/tool"\n',value=rocky9_fixture())
            self.assertEqual(process.returncode,74)
            self.assertIn(b'bootstrap_existing_runtime_path',process.stderr)

    def test_signature_requires_a_positive_native_result(self):
        positive = 'Header V4 RSA/SHA256 Signature, key ID 12345678: OK'
        for output,valid in [(positive,True), ('Payload SHA256 digest: OK',False),
                             (positive+'\nRSA Signature: NOT OK',False), ('RSA Signature: NOKEY',False),
                             ('RSA Signature: BAD',False)]:
            body = "printf '%s\\n' '"+output+"' > \"$FIXTURE/query\"\n_rb_signature \"$FIXTURE/query\"\n"
            process,_ = self.run_case(body,value=rocky9_fixture())
            with self.subTest(output=output):
                self.assertEqual(process.returncode,0 if valid else 74,process.stderr)

    def test_actual_parent_separate_key_and_package_stages(self):
        body='''
RB_WORK=$FIXTURE
_rb_time(){ :; }; _rb_packet(){ :; }; _rb_base_tools(){ :; }
install_lock_initialize "$FIXTURE/admission"
install_lock_acquire "$FIXTURE/admission" "$RB_PLAN" 1
_rb_mutation bootstrap-key "$RB_PLAN" /usr/bin/printf key-effect
[[ $(cat "$FIXTURE/bootstrap-key.stdout") = key-effect ]]
install_lock_confirm_stage "$IL_SESSION" bootstrap-key "$RB_PLAN" "$RB_AFTER_KEY"
_rb_mutation bootstrap-packages "$RB_FINAL" /usr/bin/printf package-effect
[[ $(cat "$FIXTURE/bootstrap-packages.stdout") = package-effect ]]
install_lock_confirm_stage "$IL_SESSION" bootstrap-packages "$RB_FINAL" "$RB_FINAL"
install_lock_complete "$IL_SESSION" "$RB_FINAL"
install_lock_release
'''
        process,evidence=self.run_case(body);self.assertEqual(process.returncode,0,process.stderr)
        names=list(evidence);self.assertEqual(sum(p.endswith('/bootstrap-key.intent') for p in names),1)
        self.assertEqual(sum(p.endswith('/bootstrap-packages.confirmed') for p in names),1)
        self.assertEqual(sum(p.endswith('/complete') for p in names),1)

    def test_failed_key_cannot_admit_packages_or_replay(self):
        body='''
RB_WORK=$FIXTURE
_rb_time(){ :; }; _rb_packet(){ :; }; _rb_base_tools(){ :; }
install_lock_initialize "$FIXTURE/admission"
install_lock_acquire "$FIXTURE/admission" "$RB_PLAN" 1
_rb_mutation bootstrap-key "$RB_PLAN" /usr/bin/false
_rb_mutation bootstrap-packages "$RB_FINAL" /usr/bin/printf forbidden
'''
        process,evidence=self.run_case(body);self.assertNotEqual(process.returncode,0)
        self.assertEqual(sum(p.endswith('/bootstrap-key.intent') for p in evidence),1)
        self.assertFalse(any(p.endswith('/bootstrap-key.confirmed') or p.endswith('/bootstrap-packages.intent') for p in evidence))

    def test_unconfirmed_success_cannot_replay_new_session(self):
        body='''
RB_WORK=$FIXTURE
_rb_time(){ :; }; _rb_packet(){ :; }; _rb_base_tools(){ :; }
install_lock_initialize "$FIXTURE/admission"
install_lock_acquire "$FIXTURE/admission" "$RB_PLAN" 1
_rb_mutation bootstrap-packages "$RB_FINAL" /usr/bin/true
install_lock_release
install_lock_acquire "$FIXTURE/admission" "$RB_PLAN" 1
'''
        process,evidence=self.run_case(body);self.assertNotEqual(process.returncode,0)
        self.assertIn(b'unresolved_stage',process.stderr)
        self.assertEqual(sum(p.endswith('/bootstrap-packages.intent') for p in evidence),1)

    def test_changed_packet_bytes_block_before_effect(self):
        body='''
RB_PACKET=$FIXTURE/packet; mkdir -m700 "$RB_PACKET"
printf data > "$RB_PACKET/00.rpm"; chmod 400 "$RB_PACKET/00.rpm"
_rb_packet_file 00.rpm 4 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
printf forbidden > "$FIXTURE/effect"
'''
        process,evidence=self.run_case(body);self.assertNotEqual(process.returncode,0)
        self.assertIn(b'bootstrap_packet_changed',process.stderr);self.assertNotIn('effect',evidence)

    def test_symlink_packet_refused(self):
        body='''
RB_PACKET=$FIXTURE/packet; mkdir -m700 "$RB_PACKET"
printf data > "$FIXTURE/other"; chmod 400 "$FIXTURE/other"
ln -s ../other "$RB_PACKET/00.rpm"
_rb_packet_file 00.rpm 4 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
'''
        process,_=self.run_case(body);self.assertNotEqual(process.returncode,0)
        self.assertIn(b'bootstrap_regular_file_required',process.stderr)

    def test_spent_packet_refuses_before_new_admission_session(self):
        body='''
RB_WORK=$FIXTURE/spent; mkdir -m700 "$RB_WORK"
_rb_time(){ :; }; _rb_packet(){ :; }; _rb_base_tools(){ :; }
_rb_release(){ :; }
install_lock_initialize(){ printf forbidden > "$FIXTURE/initialized"; }
install_lock_acquire(){ printf forbidden > "$FIXTURE/acquired"; exit 99; }
_rb_main
'''
        process,evidence=self.run_case(body);self.assertEqual(process.returncode,74,process.stderr)
        self.assertIn(b'bootstrap_spent_packet_requires_reconciliation',process.stderr)
        self.assertNotIn('initialized',evidence);self.assertNotIn('acquired',evidence)

    def test_status_absent_journal_is_read_only(self):
        process,evidence=self.run_case('''
RB_ADMISSION=$FIXTURE/absent; RB_WORK=$FIXTURE/absent-work
_rb_run(){ exit 99; }; _rb_time(){ exit 99; }
_rb_entry --status
''')
        self.assertEqual(process.returncode,0,process.stderr)
        self.assertIn(b'no attempt is recorded',process.stdout);self.assertEqual(evidence,{})

    def test_status_orphaned_evidence_is_unknown_without_mutation(self):
        process,evidence=self.run_case('''
RB_ADMISSION=$FIXTURE/absent; RB_WORK=$FIXTURE/work; mkdir -m700 "$RB_WORK"
_rb_run(){ exit 99; }; _rb_time(){ exit 99; }
_rb_entry --status
''')
        self.assertEqual(process.returncode,0,process.stderr)
        self.assertIn(b'Recorded status: unknown',process.stdout);self.assertEqual(evidence,{})

    def test_status_complete_uses_original_confirmed_records_not_freshness(self):
        process,evidence=self.run_case('''
RB_ADMISSION=$FIXTURE/admission; RB_WORK=$FIXTURE; RB_PRIOR_KEY=true
_rb_time(){ :; }; _rb_packet(){ :; }; _rb_base_tools(){ :; }
install_lock_initialize "$RB_ADMISSION"
install_lock_acquire "$RB_ADMISSION" "$RB_PLAN" 1
action=$(_il_hash "runtime-bootstrap-packages-v1:$RB_PLAN"); action=${action%% *}
outcome=$(_il_hash "runtime-bootstrap-observed-v1:$RB_PLAN:$RB_FINAL"); outcome=${outcome%% *}
_rb_mutation bootstrap-packages "$action" /usr/bin/true
install_lock_confirm_stage "$IL_SESSION" bootstrap-packages "$action" "$outcome"
install_lock_complete "$IL_SESSION" "$outcome"
install_lock_release
before=$(find "$RB_ADMISSION" -type f -exec sha256sum '{}' + | sort)
_rb_run(){ exit 99; }; _rb_time(){ exit 99; }
_rb_entry --status
[[ $(find "$RB_ADMISSION" -type f -exec sha256sum '{}' + | sort) = "$before" ]]
''')
        self.assertEqual(process.returncode,0,process.stderr)
        self.assertIn(b'confirmed completion record',process.stdout)
        self.assertIn(b'Current package state was not checked',process.stdout)
        self.assertEqual(sum(p.endswith('/complete') for p in evidence),1)

    def test_status_unconfirmed_packages_does_not_confirm_or_resume(self):
        process,evidence=self.run_case('''
RB_ADMISSION=$FIXTURE/admission; RB_WORK=$FIXTURE; RB_PRIOR_KEY=true
_rb_time(){ :; }; _rb_packet(){ :; }; _rb_base_tools(){ :; }
install_lock_initialize "$RB_ADMISSION"
install_lock_acquire "$RB_ADMISSION" "$RB_PLAN" 1
action=$(_il_hash "runtime-bootstrap-packages-v1:$RB_PLAN"); action=${action%% *}
_rb_mutation bootstrap-packages "$action" /usr/bin/true
install_lock_release
before=$(find "$RB_ADMISSION" -type f -exec sha256sum '{}' + | sort)
_rb_run(){ exit 99; }; _rb_time(){ exit 99; }
_rb_entry --status
[[ $(find "$RB_ADMISSION" -type f -exec sha256sum '{}' + | sort) = "$before" ]]
''')
        self.assertEqual(process.returncode,0,process.stderr)
        self.assertIn(b'Package installation has an unconfirmed outcome',process.stdout)
        self.assertFalse(any(p.endswith('.confirmed') or p.endswith('/complete') for p in evidence))

    def test_status_malformed_journal_reports_unknown(self):
        process,evidence=self.run_case('''
RB_ADMISSION=$FIXTURE/admission; RB_WORK=$FIXTURE
install_lock_initialize "$RB_ADMISSION"
install_lock_acquire "$RB_ADMISSION" "$RB_PLAN" 1
directory="$RB_ADMISSION/sessions/$IL_SESSION"
install_lock_release
printf malformed > "$directory/intent"
_rb_run(){ exit 99; }; _rb_time(){ exit 99; }
_rb_entry --status
''')
        self.assertEqual(process.returncode,74,process.stderr)
        self.assertIn(b'Recorded status: unknown',process.stdout)
        self.assertIn(b'no action was taken',process.stdout)
        self.assertFalse(any(p.endswith('.confirmed') or p.endswith('/complete') for p in evidence))

    def test_status_unconfirmed_key_is_separate_from_package_installation(self):
        process,evidence=self.run_case('''
RB_ADMISSION=$FIXTURE/admission; RB_WORK=$FIXTURE
_rb_time(){ :; }; _rb_packet(){ :; }; _rb_base_tools(){ :; }
install_lock_initialize "$RB_ADMISSION"
install_lock_acquire "$RB_ADMISSION" "$RB_PLAN" 1
action=$(_il_hash "runtime-bootstrap-key-v1:$RB_PLAN"); action=${action%% *}
_rb_mutation bootstrap-key "$action" /usr/bin/true
install_lock_release
_rb_run(){ exit 99; }; _rb_time(){ exit 99; }
_rb_entry --status
''')
        self.assertEqual(process.returncode,0,process.stderr)
        self.assertIn(b'Vendor-key import has an unconfirmed outcome',process.stdout)
        self.assertFalse(any('bootstrap-packages' in p or p.endswith('.confirmed') for p in evidence))


if __name__=='__main__':unittest.main()
