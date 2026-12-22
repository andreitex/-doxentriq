"""Synthetic existing-profile projections; no qualified tool data is issued."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
F=load('acme_tool_external_fixture','tests/test_company_prerequisite_inputs.py')
T=load('acme_tool_projection','deploy/installer/company_acme_tools.py')

class Tools(unittest.TestCase):
    def setUp(self):
        self.fixture=F.Tests();self.fixture.setUp();self.addCleanup(self.fixture.tearDown)
        self.value=copy.deepcopy(self.fixture.fixture.value)
    def inputs(self,*,tools=True):
        if tools:
            self.value['schemaVersion']=3
            owner=F.F.identity('util-linux-core')
            for rows in (self.value['baseline']['packages'],self.value['finalPackages']):
                rows.append(owner.copy());rows.sort(key=F.P.package_identity)
            for role,(path,package,mode)in T.ROLES.items():
                self.value['finalTools'].append(dict(F.F.tool(path,F.F.identity(package)),mode=mode))
            self.value['finalTools'].sort(key=lambda row:row['path'])
            self.value['baseline']['tools']=copy.deepcopy(self.value['finalTools'])
        raw=F.P.canonical(self.value);snapshot=copy.deepcopy(self.fixture.fixture.snapshot)
        snapshot['profileSha256']=F.P.sha(raw)
        snapshot['packagesSha256']=F.P.sha(F.P.canonical(self.value['baseline']['packages']))
        companion=F.P.canonical(snapshot)
        return dict(profile=raw,snapshot=companion,expected_profile_sha256=F.P.sha(raw),
            expected_snapshot_sha256=F.P.sha(companion),expected_platform=F.F.PLATFORM.copy())
    def project(self,inputs):
        return T.prepare(inputs,prerequisites=F.P,runtime=F.R,external_inputs=F.I,
            backend_sha256=self.fixture.backend,now=F.F.NOW)
    def test_complete_existing_profile_yields_only_four_exact_roles(self):
        inputs=self.inputs();value=self.project(inputs)
        self.assertEqual(value['profileSha256'],inputs['expected_profile_sha256'])
        self.assertEqual(set(value['tools']),set(T.ROLES))
        self.assertEqual(value['tools']['mount']['mode'],0o4755)
        self.assertFalse(value['nativeProfileQualified']);self.assertFalse(value['packageActionsAuthorized'])
    def test_missing_or_old_two_tool_profile_does_not_infer_installed_tools(self):
        self.assertIsNone(self.project(None));self.assertIsNone(self.project(self.inputs(tools=False)))
    def test_independent_profile_companion_or_backend_substitution_refused(self):
        inputs=self.inputs()
        for field in ('expected_profile_sha256','expected_snapshot_sha256'):
            changed=copy.deepcopy(inputs);changed[field]='a'*64
            with self.subTest(field=field),self.assertRaises(ValueError):self.project(changed)
        with self.assertRaises(ValueError):
            T.prepare(inputs,prerequisites=F.P,runtime=F.R,external_inputs=F.I,backend_sha256='a'*64,now=F.F.NOW)
    def test_non_noop_profile_cannot_authorize_storage_tools(self):
        self.value=F.F.mount_fixture();self.value['backendSha256']=self.fixture.backend
        inputs=self.inputs(tools=False)
        with self.assertRaisesRegex(ValueError,'no-op prerequisites'):self.project(inputs)
    def test_projection_cannot_change_tool_path_owner_mode_or_authority(self):
        value=self.project(self.inputs())
        for change in ('path','owner','mode','authority'):
            bad=copy.deepcopy(value)
            if change=='path':bad['tools']['mount']['path']='/usr/sbin/mount'
            elif change=='owner':bad['tools']['mount']['package']['name']='util-linux'
            elif change=='mode':bad['tools']['mount']['mode']=0o755
            else:bad['nativeProfileQualified']=True
            with self.subTest(change=change),self.assertRaises(ValueError):T.validate(bad,now=F.F.NOW)
    def test_original_expiry_is_not_renewed_by_projection(self):
        value=self.project(self.inputs());self.assertEqual(value['evidence'],self.value['evidence'])
        with self.assertRaises(ValueError):T.validate(value,now=value['evidence']['validUntil'])

if __name__=='__main__':unittest.main()
