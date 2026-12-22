"""Prerequisite data/projection tests; no qualified profile or native apply.

The synthetic RPM comparator is deliberately supplied by the trusted fixture,
not the document. Real execution must use authenticated native RPM behavior.
"""
import ast
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'deploy/installer/company_prerequisites.py'
spec = importlib.util.spec_from_file_location('prerequisite_data_fixture', SOURCE)
P = importlib.util.module_from_spec(spec)
spec.loader.exec_module(P)
NOW = 1800000120
PLATFORM = dict(osId='rocky', versionId='10.3', architecture='x86_64')


def identity(name, version='1', release='1', architecture='x86_64'):
    return dict(name=name, epoch=0, version=version, release=release, architecture=architecture)


def compare(after, before):
    left = (after['epoch'], int(after['version']), int(after['release']))
    right = (before['epoch'], int(before['version']), int(before['release']))
    return (left > right) - (left < right)


def tool(path, package):
    return dict(path=path, bytes=4096, sha256=P.sha(path.encode()), mode=0o755, package=package)


def fixture():
    retained = {name: identity(name) for name in ('ca-certificates', 'curl', 'python3', 'util-linux')}
    baseline = list(retained.values()) + [identity(name, PLATFORM['versionId'], architecture='noarch') for name in P.RELEASE_PACKAGES]
    # Multiple existing install-only kernel versions must both survive.
    baseline += [identity('kernel-core', '6.12', '1'), identity('kernel-core', '6.12', '2')]
    baseline.sort(key=P.package_identity)
    final = {P.package_identity(row): copy.deepcopy(row) for row in baseline}
    changes, artifacts, roots = [], [], []
    for name in P.ROOTS:
        after = identity(name, '2' if name == 'curl' else '1')
        roots.append(after)
        if name in retained and name != 'curl':
            continue
        before = copy.deepcopy(retained.get(name))
        if before:
            del final[P.package_identity(before)]
        final[P.package_identity(after)] = after
        digest = P.sha(('synthetic RPM ' + name).encode())
        changes.append(dict(before=before, after=after, artifactSha256=digest))
        artifact = dict(package=after, filename=digest + '.rpm', bytes=4096, sha256=digest)
        artifact.update({key: P.sha(('synthetic evidence ' + key + name).encode()) for key in P.ARTIFACT_EVIDENCE_FIELDS})
        artifacts.append(artifact)
    changes.sort(key=lambda row: (row['after']['name'], row['after']['architecture']))
    artifacts.sort(key=lambda row: P.package_identity(row['package']))
    evidence = {key: P.sha(('synthetic report ' + key).encode()) for key in P.EVIDENCE_FIELDS}
    evidence.update(metadataRetrievedAt=NOW - 120, qualifiedAt=NOW - 60, validUntil=NOW + 3600)
    return dict(schemaVersion=1, scope='COMPANY_PREREQUISITE_PROFILE_DATA', platform=dict(PLATFORM),
                backendSha256='1' * 64, baseline=dict(osReleaseSha256='2' * 64, rpmDatabaseSha256='3' * 64,
                    packages=baseline, tools=[tool('/usr/bin/python3', retained['python3'])]),
                changes=changes, finalPackages=sorted(final.values(), key=P.package_identity),
                finalTools=[tool('/usr/bin/openssl', identity('openssl')), tool('/usr/bin/python3', identity('python3'))],
                roots=roots, artifacts=artifacts, evidence=evidence)


def decode(value, **kwargs):
    raw = P.canonical(value)
    return P.decode(raw, expected_profile_sha256=P.sha(raw), expected_platform=PLATFORM, now=NOW, compare_evr=compare, **kwargs)


def bound(value):
    raw = P.canonical(value)
    return P.bind(raw, expected_profile_sha256=P.sha(raw), expected_platform=PLATFORM, now=NOW, compare_evr=compare)


def observations(value, phase):
    return dict(observed_platform=dict(value['platform']), os_release_sha256=value['baseline']['osReleaseSha256'],
                observed_packages=copy.deepcopy(value['baseline']['packages'] if phase == 'baseline' else value['finalPackages']),
                observed_tools=copy.deepcopy(value['baseline']['tools'] if phase == 'baseline' else value['finalTools']),
                phase=phase, now=NOW,
                rpm_database_sha256=value['baseline']['rpmDatabaseSha256'] if phase == 'baseline' else None)


def alias_fixture():
    value = fixture()
    value['schemaVersion'] = 2
    for tools in (value['baseline']['tools'], value['finalTools']):
        row = next(row for row in tools if row['path'] == '/usr/bin/python3')
        row.update(tool('/usr/bin/python3.12', row['package']))
    alias = dict(path='/usr/bin/python3', target='python3.12', package=identity('python3'))
    value['baseline']['toolAliases'] = [copy.deepcopy(alias)]
    value['finalToolAliases'] = [copy.deepcopy(alias)]
    return value


def alias_observations(value, phase):
    observed = observations(value, phase)
    observed['observed_tool_aliases'] = copy.deepcopy(value['baseline']['toolAliases'] if phase == 'baseline' else value['finalToolAliases'])
    return observed


def mount_fixture():
    value = alias_fixture(); value['schemaVersion'] = 3
    for rows in (value['baseline']['packages'], value['finalPackages']):
        rows.append(identity('util-linux-core')); rows.sort(key=P.package_identity)
    for rows in (value['baseline']['tools'], value['finalTools']):
        for path in ('/usr/bin/mount', '/usr/bin/umount'):
            rows.append(dict(tool(path, identity('util-linux-core')), mode=0o4755))
        rows.sort(key=lambda row: row['path'])
    return value


class PrerequisiteDataTests(unittest.TestCase):
    def test_schema3_exact_vendor_mount_permissions_are_preserved(self):
        value = mount_fixture(); self.assertEqual(decode(value), value)
        binding = bound(value)
        for phase in ('baseline', 'final'):
            observed = alias_observations(value, phase)
            result = P.verify_readback(binding, **observed)
            self.assertFalse(result['applyAuthorized'])
            self.assertEqual(result['toolsSha256'], P.sha(P.canonical(observed['observed_tools'])))
            self.assertIn('toolAliasesSha256', result)

    def test_legacy_schemas_do_not_gain_mount_setuid_permission(self):
        for version in (1, 2):
            value = mount_fixture(); value['schemaVersion'] = version
            if version == 1:
                del value['finalToolAliases']; del value['baseline']['toolAliases']
            with self.subTest(version=version), self.assertRaises(ValueError): decode(value)

    def test_schema3_setuid_is_only_for_exact_two_paths_and_vendor_owner(self):
        for path, owner, architecture in (('/usr/bin/openssl', 'util-linux-core', 'x86_64'),
                ('/usr/sbin/mount', 'util-linux-core', 'x86_64'), ('/usr/bin/mount', 'util-linux', 'x86_64'),
                ('/usr/bin/mount', 'util-linux-core', 'noarch')):
            value = mount_fixture(); row = value['finalTools'][0]
            row.update(path=path, package=identity(owner, architecture=architecture))
            value['finalTools'].sort(key=lambda row: row['path'])
            with self.subTest(path=path, owner=owner, architecture=architecture), self.assertRaises(ValueError): decode(value)

    def test_schema3_other_special_or_writable_modes_are_refused(self):
        for mode in (0o6755, 0o2755, 0o4775, 0o4750, 0o1755, True):
            value = mount_fixture(); value['finalTools'][0]['mode'] = mode
            with self.subTest(mode=mode), self.assertRaises(ValueError): decode(value)

    def test_schema3_readback_cannot_strip_setuid_or_replace_tool_bytes(self):
        value = mount_fixture(); binding = bound(value)
        for key, changed in (('mode', 0o755), ('sha256', 'e' * 64)):
            observed = alias_observations(value, 'final'); observed['observed_tools'][0][key] = changed
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'Current tool identity differs'):
                P.verify_readback(binding, **observed)

    def test_schema3_still_requires_independent_profile_and_complete_evidence(self):
        value = mount_fixture(); raw = P.canonical(value)
        with self.assertRaisesRegex(ValueError, 'Independent profile digest'):
            P.decode(raw, expected_profile_sha256='f' * 64, expected_platform=PLATFORM, now=NOW, compare_evr=compare)
        for field in ('qualificationReportSha256', 'payloadInventorySha256'):
            changed = copy.deepcopy(value); changed['evidence'][field] = '0' * 64
            with self.subTest(field=field), self.assertRaises(ValueError): decode(changed)

    def test_complete_projection_preserves_all_baseline_packages_and_kernel_versions(self):
        value = fixture()
        result = decode(value)
        self.assertEqual(len(result['roots']), 23)
        self.assertEqual(len(result['finalPackages']), len(value['baseline']['packages']) + 19)
        self.assertEqual([row['release'] for row in result['finalPackages'] if row['name'] == 'kernel-core'], ['1', '2'])
        self.assertEqual(len(result['artifacts']), len(result['changes']))

    def test_wrong_digest_and_self_added_authority_flags_are_refused(self):
        value = fixture()
        raw = P.canonical(value)
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            P.decode(raw, expected_profile_sha256='f' * 64, expected_platform=PLATFORM, now=NOW, compare_evr=compare)
        for field in ('applyAuthorized', 'securityQualified', 'packagesInstalled'):
            candidate = copy.deepcopy(value)
            candidate[field] = True
            with self.assertRaises(ValueError):
                decode(candidate)

    def test_duplicate_json_keys_noncanonical_and_oversized_bytes_are_refused(self):
        raw = P.canonical(fixture())
        variants = [raw.replace(b'"schemaVersion":1', b'"schemaVersion":1,"schemaVersion":1'),
                    json.dumps(fixture()).encode(), raw[:-1], b' ' * (P.MAX_BYTES + 1)]
        for candidate in variants:
            with self.subTest(bytes=len(candidate)), self.assertRaises(ValueError):
                P.decode(candidate, expected_profile_sha256=P.sha(candidate), expected_platform=PLATFORM, now=NOW, compare_evr=compare)

    def test_true_is_not_an_epoch_schema_version_size_or_timestamp(self):
        for field in ('schema', 'epoch', 'size', 'time'):
            value = fixture()
            if field == 'schema': value['schemaVersion'] = True
            elif field == 'epoch': value['baseline']['packages'][0]['epoch'] = True
            elif field == 'size': value['artifacts'][0]['bytes'] = True
            else: value['evidence']['qualifiedAt'] = True
            with self.subTest(field=field), self.assertRaises(ValueError):
                decode(value)

    def test_platform_minor_shift_or_unsupported_architecture_is_refused(self):
        for target in ({'osId': 'rocky', 'versionId': '10.2', 'architecture': 'x86_64'},
                       {'osId': 'debian', 'versionId': '13', 'architecture': 'x86_64'},
                       {'osId': 'rocky', 'versionId': '10.2', 'architecture': 'aarch64'}):
            value = fixture(); value['platform'] = target
            with self.assertRaises(ValueError):
                decode(value)

    def test_release_package_identity_cannot_disagree_with_independent_platform(self):
        for section in ('baseline', 'final'):
            value = fixture()
            rows = value['baseline']['packages'] if section == 'baseline' else value['finalPackages']
            next(row for row in rows if row['name'] == 'rocky-release')['version'] = '10.2'
            rows.sort(key=P.package_identity)
            with self.subTest(section=section), self.assertRaisesRegex(ValueError, 'silently change'):
                decode(value)

    def test_historical_minor_can_be_decoded_only_with_matching_external_policy(self):
        value = fixture(); value['platform']['versionId'] = '10.2'
        for rows in (value['baseline']['packages'], value['finalPackages']):
            for row in rows:
                if row['name'] in P.RELEASE_PACKAGES: row['version'] = '10.2'
        raw = P.canonical(value)
        with self.assertRaisesRegex(ValueError, 'Independent exact platform differs'):
            P.decode(raw, expected_profile_sha256=P.sha(raw), expected_platform=PLATFORM, now=NOW, compare_evr=compare)
        binding = P.bind(raw, expected_profile_sha256=P.sha(raw), expected_platform=value['platform'], now=NOW, compare_evr=compare)
        self.assertIs(binding['qualificationEvidenceVerified'], False)
        self.assertIs(binding['applyAuthorized'], False)

    def test_old_metadata_future_qualification_expiry_and_long_validity_are_refused(self):
        mutations = [dict(metadataRetrievedAt=NOW - 86401), dict(qualifiedAt=NOW + 1),
                     dict(validUntil=NOW), dict(validUntil=NOW + 86401),
                     dict(metadataRetrievedAt=NOW - 1)]
        for change in mutations:
            value = fixture(); value['evidence'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                decode(value)

    def test_date_renewal_does_not_repair_an_independent_digest(self):
        value = fixture(); raw = P.canonical(value); original_digest = P.sha(raw)
        value['evidence'].update(metadataRetrievedAt=NOW - 20, qualifiedAt=NOW - 10, validUntil=NOW + 7200)
        with self.assertRaisesRegex(ValueError, 'digest mismatch'):
            P.decode(P.canonical(value), expected_profile_sha256=original_digest, expected_platform=PLATFORM, now=NOW, compare_evr=compare)

    def test_removal_and_unlisted_extra_final_package_are_refused(self):
        for extra in (False, True):
            value = fixture()
            if extra: value['finalPackages'].append(identity('unreviewed-agent'))
            else: value['finalPackages'] = [row for row in value['finalPackages'] if row['name'] != 'kernel-core']
            value['finalPackages'].sort(key=P.package_identity)
            with self.assertRaisesRegex(ValueError, 'preserve every retained'):
                decode(value)

    def test_disguised_replacement_is_refused(self):
        value = fixture(); next(row for row in value['changes'] if row['after']['name'] == 'curl')['before'] = None
        with self.assertRaisesRegex(ValueError, 'disguised as a new addition'):
            decode(value)

    def test_downgrade_uses_trusted_comparator_and_invalid_comparator_results_refuse(self):
        raw = P.canonical(fixture())
        for result in (-1, 0, True, 2, None):
            with self.subTest(result=result), self.assertRaisesRegex(ValueError, 'Downgrades and reinstalls'):
                P.decode(raw, expected_profile_sha256=P.sha(raw), expected_platform=PLATFORM, now=NOW, compare_evr=lambda _a, _b: result)
        with self.assertRaisesRegex(ValueError, 'RPM EVR comparator'):
            P.decode(raw, expected_profile_sha256=P.sha(raw), expected_platform=PLATFORM, now=NOW, compare_evr=None)

    def test_kernel_updates_are_not_prerequisite_operations(self):
        value = fixture()
        value['changes'].append(dict(before=None, after=identity('kernel-core', '7'), artifactSha256='a' * 64))
        value['changes'].sort(key=lambda row: (row['after']['name'], row['after']['architecture']))
        with self.assertRaisesRegex(ValueError, 'Kernel changes'):
            decode(value)

    def test_missing_duplicate_or_wrong_root_coverage_is_refused(self):
        for change in ('missing', 'duplicate', 'wrong'):
            value = fixture()
            if change == 'missing': value['roots'].pop()
            elif change == 'duplicate': value['roots'][-1] = value['roots'][0]
            else: value['roots'][0]['version'] = '999'
            with self.subTest(change=change), self.assertRaises(ValueError):
                decode(value)

    def test_each_changed_package_has_exactly_one_content_addressed_artifact(self):
        for change in ('missing', 'extra', 'digest', 'filename', 'identity', 'evidence'):
            value = fixture()
            if change == 'missing': value['artifacts'].pop()
            elif change == 'extra': value['artifacts'].append(copy.deepcopy(value['artifacts'][0]))
            elif change == 'digest': value['artifacts'][0]['sha256'] = 'a' * 64
            elif change == 'filename': value['artifacts'][0]['filename'] = '../untrusted.rpm'
            elif change == 'identity': value['artifacts'][0]['package'] = identity('unlisted')
            else: value['artifacts'][0]['signatureEvidenceSha256'] = '0' * 64
            with self.subTest(change=change), self.assertRaises(ValueError):
                decode(value)

    def test_tool_paths_owners_and_permissions_are_finite(self):
        for change in ('traversal', 'owner', 'mode', 'duplicate', 'missing-intake'):
            value = fixture()
            if change == 'traversal': value['finalTools'][0]['path'] = '/usr/bin/../sbin/helper'
            elif change == 'owner': value['finalTools'][0]['package'] = identity('unlisted')
            elif change == 'mode': value['finalTools'][0]['mode'] = 0o4755
            elif change == 'duplicate': value['finalTools'].append(copy.deepcopy(value['finalTools'][0]))
            else: value['finalTools'].pop(0)
            with self.subTest(change=change), self.assertRaises(ValueError):
                decode(value)

    def test_binding_is_deeply_immutable_and_grants_no_execution_or_qualification(self):
        binding = bound(fixture())
        for flag in ('artifactSignaturesVerified', 'qualificationEvidenceVerified', 'applyAuthorized', 'packagesInstalled'):
            self.assertIs(binding[flag], False)
        with self.assertRaises(TypeError): binding['profile']['baseline']['packages'][0]['version'] = '999'
        with self.assertRaises(TypeError): binding['applyAuthorized'] = True

    def test_baseline_and_final_readbacks_match_but_do_not_record_completion(self):
        value = fixture(); binding = bound(value)
        for phase in ('baseline', 'final'):
            result = P.verify_readback(binding, **observations(value, phase))
            self.assertEqual(result['phase'], phase)
            self.assertIs(result['applyAuthorized'], False)
            self.assertIs(result['completionRecorded'], False)

    def test_baseline_database_and_complete_current_packages_are_required(self):
        value = fixture(); binding = bound(value)
        for change in ('database', 'package', 'platform', 'release', 'tool'):
            observed = observations(value, 'baseline')
            if change == 'database': observed['rpm_database_sha256'] = 'f' * 64
            elif change == 'package': observed['observed_packages'].pop()
            elif change == 'platform': observed['observed_platform']['versionId'] = '10.2'
            elif change == 'release': observed['os_release_sha256'] = 'a' * 64
            else: observed['observed_tools'][0]['sha256'] = 'b' * 64
            with self.subTest(change=change), self.assertRaises(ValueError):
                P.verify_readback(binding, **observed)

    def test_current_final_observation_not_old_success_or_receipt_is_required(self):
        value = fixture(); binding = bound(value)
        observed = observations(value, 'baseline'); observed.update(phase='final', rpm_database_sha256=None)
        with self.assertRaisesRegex(ValueError, 'package inventory differs'):
            P.verify_readback(binding, **observed)
        observed = observations(value, 'final'); observed['now'] = NOW + 3600
        with self.assertRaisesRegex(ValueError, 'expired prerequisite evidence'):
            P.verify_readback(binding, **observed)
        observed = observations(value, 'final'); observed['rpm_database_sha256'] = '3' * 64
        with self.assertRaisesRegex(ValueError, 'claimed frozen RPM database'):
            P.verify_readback(binding, **observed)

    def test_data_module_has_no_process_network_file_or_import_time_effects(self):
        tree = ast.parse(SOURCE.read_bytes())
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        self.assertEqual(imports, {'hashlib', 'json', 're'})
        calls = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse({'open', 'exec', 'eval', '__import__', 'compile'} & calls)
        self.assertFalse(any(isinstance(node, ast.Expr) and isinstance(node.value, ast.Call) for node in tree.body))

    def test_schema2_alias_binds_literal_target_and_separate_executable(self):
        value = alias_fixture()
        self.assertEqual(decode(value), value)
        binding = bound(value)
        for phase in ('baseline', 'final'):
            observed = alias_observations(value, phase)
            result = P.verify_readback(binding, **observed)
            self.assertEqual(result['toolAliasesSha256'], P.sha(P.canonical(observed['observed_tool_aliases'])))
            self.assertFalse(result['applyAuthorized'])
            self.assertFalse(result['completionRecorded'])
        with self.assertRaises(TypeError):
            binding['profile']['finalToolAliases'][0]['target'] = 'python3.13'

    def test_schema2_alias_target_must_be_literal_single_same_directory_name(self):
        for target in ('', '.', '..', '../bin/python3.12', '/usr/bin/python3.12', 'dir/python3.12',
                       'python3.12\x00', 'python3.12\n', 'python3.12 ', 'x' * 129, True):
            value = alias_fixture(); value['finalToolAliases'][0]['target'] = target
            with self.subTest(target=target), self.assertRaises(ValueError):
                decode(value)

    def test_schema2_alias_missing_target_chain_and_path_collision_refused(self):
        for change in ('missing', 'chain', 'self', 'collision', 'traversal'):
            value = alias_fixture(); alias = value['finalToolAliases'][0]
            if change == 'missing': alias['target'] = 'unlisted'
            elif change == 'chain':
                alias['target'] = 'python-link'
                value['finalToolAliases'].insert(0, dict(alias, path='/usr/bin/python-link', target='python3.12'))
            elif change == 'self': alias['target'] = 'python3'
            elif change == 'collision': alias['path'] = '/usr/bin/python3.12'
            else: alias['path'] = '/usr/bin/../bin/python3'
            with self.subTest(change=change), self.assertRaises(ValueError):
                decode(value)

    def test_schema2_alias_duplicates_fields_owners_and_bounds_refused(self):
        for change in ('duplicate', 'extra', 'owner', 'null', 'too-many'):
            value = alias_fixture(); alias = value['finalToolAliases'][0]
            if change == 'duplicate': value['finalToolAliases'].append(copy.deepcopy(alias))
            elif change == 'extra': alias['verified'] = True
            elif change == 'owner': alias['package'] = identity('unlisted')
            elif change == 'null': value['finalToolAliases'] = None
            else: value['finalToolAliases'] = [copy.deepcopy(alias) for _ in range(129)]
            with self.subTest(change=change), self.assertRaises(ValueError):
                decode(value)

    def test_schema2_requires_both_alias_inventories_and_required_commands(self):
        for change in ('baseline', 'final', 'missing-intake'):
            value = alias_fixture()
            if change == 'baseline': del value['baseline']['toolAliases']
            elif change == 'final': del value['finalToolAliases']
            else: value['finalToolAliases'] = []
            with self.subTest(change=change), self.assertRaises(ValueError):
                decode(value)

    def test_schema2_explicit_empty_aliases_preserve_regular_command_support(self):
        value = fixture(); value.update(schemaVersion=2, finalToolAliases=[])
        value['baseline']['toolAliases'] = []
        binding = bound(value)
        for phase in ('baseline', 'final'):
            self.assertFalse(P.verify_readback(binding, **alias_observations(value, phase))['applyAuthorized'])

    def test_schema2_readback_requires_current_alias_and_target_bytes(self):
        value = alias_fixture(); binding = bound(value)
        for phase in ('baseline', 'final'):
            for change in ('missing', 'unobserved', 'target', 'owner', 'executable'):
                observed = alias_observations(value, phase)
                if change == 'missing': observed['observed_tool_aliases'] = []
                elif change == 'unobserved': del observed['observed_tool_aliases']
                elif change == 'target': observed['observed_tool_aliases'][0]['target'] = 'python3.13'
                elif change == 'owner': observed['observed_tool_aliases'][0]['package'] = identity('unlisted')
                else: observed['observed_tools'][-1]['sha256'] = 'f' * 64
                with self.subTest(phase=phase, change=change), self.assertRaises(ValueError):
                    P.verify_readback(binding, **observed)

    def test_schema2_alias_retarget_to_another_measured_tool_still_refused(self):
        value = alias_fixture()
        value['finalTools'].append(tool('/usr/bin/python3.13', identity('python3')))
        binding = bound(value); observed = alias_observations(value, 'final')
        observed['observed_tool_aliases'][0]['target'] = 'python3.13'
        with self.assertRaisesRegex(ValueError, 'Current tool alias identity differs'):
            P.verify_readback(binding, **observed)

    def test_schema1_cannot_claim_or_ignore_alias_evidence(self):
        value = fixture(); binding = bound(value)
        self.assertNotIn('toolAliasesSha256', P.verify_readback(binding, **observations(value, 'final')))
        with self.assertRaisesRegex(ValueError, 'Schema 1 cannot attest'):
            P.verify_readback(binding, **observations(value, 'final'), observed_tool_aliases=[])
        value['finalToolAliases'] = []
        with self.assertRaises(ValueError): decode(value)
        value = fixture(); value['baseline']['toolAliases'] = []
        with self.assertRaises(ValueError): decode(value)

    def test_schema2_noop_profile_preserves_aliases_without_package_changes(self):
        value = alias_fixture()
        value['baseline']['packages'] = copy.deepcopy(value['finalPackages'])
        value['baseline']['tools'] = copy.deepcopy(value['finalTools'])
        value['changes'] = []; value['artifacts'] = []
        binding = bound(value)
        self.assertEqual(binding['profile']['changes'], ())
        self.assertFalse(P.verify_readback(binding, **alias_observations(value, 'final'))['applyAuthorized'])


if __name__ == '__main__':
    unittest.main()
