"""Malformed ELF refusal tests operate on inert synthetic data only."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
E=load('company_private_elf',ROOT/'deploy/installer/company_engine_elf.py')
F=load('company_private_elf_fixture',ROOT/'tests/fixture_company_private_elf.py')


class ElfContract(unittest.TestCase):
    def verify(self,runc=None,library=None,expected=None):
        return E.verify_pair(F.elf('runc') if runc is None else runc,F.elf('library') if library is None else library,F.linkage() if expected is None else expected)

    def test_exact_pair_data_only(self):
        result=self.verify()
        self.assertFalse(result['payloadExecuted']);self.assertFalse(result['abiQualified'])
        self.assertEqual(result['runc']['runpath'],'/usr/lib64/doxentriq-runtime')
        self.assertEqual(result['library']['soname'],'libseccomp.so.2')

    def test_target_check_walks_all_needed_providers_and_keeps_report_unchanged(self):
        expected = F.linkage()
        needed = sorted([*expected['runc']['needed'], 'ld-linux-x86-64.so.2', 'libgcc_s.so.1'])
        expected['runc']['needed'] = needed
        raw = F.elf('runc', needed=needed, versions=[
            ('ld-linux-x86-64.so.2', ['GLIBC_2.3']),
            ('libgcc_s.so.1', ['GCC_4.2.0', 'GCC_3.3', 'GCC_3.0']),
            ('libc.so.6', ['GLIBC_2.28', 'GLIBC_2.38', 'GLIBC_2.3.2', 'GLIBC_2.2.5'])])
        library = F.elf('library', versions=[('libc.so.6', ['GLIBC_2.34'])])
        ordinary = self.verify(raw, library, expected)
        self.assertEqual(ordinary, E.verify_pair(raw, library, expected, glibc_baseline=(2, 38)))
        with self.assertRaisesRegex(E.GlibcMismatch, 'runc requires GLIBC_2.38'):
            E.verify_pair(raw, library, expected, glibc_baseline=(2, 36))

    def test_version_table_required_only_for_targeted_check(self):
        self.verify()
        old = F.elf('library')
        new = F.elf('runc', versions=[('libc.so.6', ['GLIBC_2.34'])])
        with self.assertRaisesRegex(ValueError, 'missing version'):
            E.verify_pair(new, old, F.linkage(), glibc_baseline=(2, 34))
        library = F.elf('library', versions=[('libc.so.6', ['GLIBC_2.34.1'])])
        with self.assertRaisesRegex(E.GlibcMismatch, 'private libseccomp requires GLIBC_2.34.1'):
            E.verify_pair(new, library, F.linkage(), glibc_baseline=(2, 34))

    def test_target_check_rejects_malformed_version_tables(self):
        expected = F.linkage()
        needed = sorted([*expected['runc']['needed'], 'libm.so.6'])
        expected['runc']['needed'] = needed
        library = F.elf('library', versions=[('libc.so.6', ['GLIBC_2.2.5'])])
        raw = F.elf('runc', needed=needed, versions=[
            ('libc.so.6', ['GLIBC_2.2.5', 'GLIBC_2.34']), ('libm.so.6', ['GLIBC_2.30'])])
        def verify(pair):
            return E.verify_pair(pair, library, expected, glibc_baseline=(2, 36))
        verify(raw)
        for tag, value in ((0x6ffffffe, 0x400fff), (0x6ffffffe, 0x400801),
                           (0x6fffffff, 0), (0x6fffffff, 1), (0x6fffffff, 2**64 - 1)):
            with self.subTest(tag=tag, value=value), self.assertRaises(ValueError):
                verify(F.tag_change(raw, tag, new_value=value))
        for tag in (0x6ffffffe, 0x6fffffff, 0x6ffffff0):
            with self.subTest(missing=tag), self.assertRaisesRegex(ValueError, 'missing version'):
                verify(F.tag_change(raw, tag, new_tag=24))
        for offset, fmt, value in (
                (0,'H',2), (2,'H',0), (2,'H',65535), (4,'I',2**32-1), (8,'I',0), (8,'I',15),
                (8,'I',2048), (8,'I',2**32-1), (12,'I',0), (12,'I',32), (12,'I',2**32-1),
                (16,'I',0), (20,'H',1), (22,'H',0), (24,'I',2**32-1), (28,'I',0), (28,'I',17),
                (28,'I',2**32-1), (38,'H',2), (44,'I',16), (52,'I',1), (60,'I',32)):
            altered = bytearray(raw)
            struct.pack_into('<'+fmt, altered, 2048+offset, value)
            with self.subTest(offset=offset, value=value), self.assertRaises(ValueError):
                verify(bytes(altered))
        for names in (['GLIBC_PRIVATE'], ['GLIBC_2.034'], ['GLIBC_2.34x'], ['GCC_3.0'],
                      ['GLIBC_2.34', 'GLIBC_2.34']):
            with self.subTest(names=names), self.assertRaises(ValueError):
                verify(F.elf('runc', needed=needed, versions=[('libc.so.6', names)]))

    def test_expected_dependencies_are_not_inferred(self):
        for needed in (['libc.so.6'],['libc.so.6','libevil.so.1','libseccomp.so.2'],['libc.so.6','libseccomp.so.2','libseccomp.so.2']):
            value=F.linkage();value['runc']['needed']=needed
            with self.assertRaises(ValueError):self.verify(expected=value)
        value=F.linkage();value['runc']['needed']=['libc.so.6','libm.so.6','libseccomp.so.2']
        with self.assertRaisesRegex(ValueError,'NEEDED'):self.verify(expected=value)

    def test_library_contract_cannot_add_runtime_dependencies(self):
        value=F.linkage();value['library']['needed']=['libc.so.6','libm.so.6']
        with self.assertRaises(ValueError):self.verify(expected=value)

    def test_loader_soname_requires_exact_authenticated_dependency_set(self):
        expected=F.linkage()
        needed=['ld-linux-x86-64.so.2','libc.so.6','libgcc_s.so.1','libm.so.6','libresolv.so.2','libseccomp.so.2']
        expected['runc']['needed']=needed
        raw=F.elf('runc',needed=needed)
        result=self.verify(runc=raw,expected=expected)
        self.assertEqual(result['runc']['needed'],needed)
        self.assertEqual(result['runc']['interpreter'],'/lib64/ld-linux-x86-64.so.2')
        self.assertFalse(result['abiQualified']);self.assertFalse(result['securityQualified'])
        with self.assertRaisesRegex(ValueError,'NEEDED'):self.verify(runc=raw)
        with self.assertRaisesRegex(ValueError,'NEEDED'):self.verify(expected=expected)

    def test_loader_soname_does_not_allow_paths_alternates_or_library_dependency(self):
        for name in ('/lib64/ld-linux-x86-64.so.2','ld-linux-x86-64.so.3','ld-linux-aarch64.so.1','../ld-linux-x86-64.so.2'):
            expected=F.linkage();expected['runc']['needed']=sorted([*expected['runc']['needed'],name])
            with self.subTest(name=name),self.assertRaises(ValueError):
                self.verify(runc=F.elf('runc',needed=expected['runc']['needed']),expected=expected)
        expected=F.linkage();expected['library']['needed']=['ld-linux-x86-64.so.2','libc.so.6']
        with self.assertRaises(ValueError):
            self.verify(library=F.elf('library',needed=expected['library']['needed']),expected=expected)

    def test_header_and_table_offsets(self):
        for offset,fmt,value in ((18,'H',183),(32,'Q',2**64-1),(54,'H',55),(56,'H',65535),(40,'Q',4000),(20,'I',2)):
            raw=bytearray(F.elf('runc'));struct.pack_into('<'+fmt,raw,offset,value)
            with self.subTest(offset=offset),self.assertRaises(ValueError):self.verify(runc=bytes(raw))
        for raw in (b'',b'\x7fELF',F.elf('runc')[:-1]):
            with self.assertRaises(ValueError):self.verify(runc=raw)

    def test_malformed_dynamic_offsets_strings_and_duplicates(self):
        for tag,value in ((5,2**64-1),(10,2**32),(1,2**32),(11,23)):
            raw=F.tag_change(F.elf('runc'),tag,new_value=value)
            with self.subTest(tag=tag),self.assertRaises(ValueError):self.verify(runc=raw)
        raw=F.tag_change(F.elf('runc'),11,new_tag=10)
        with self.assertRaises(ValueError):self.verify(runc=raw)

    def test_loader_audit_filter_rpath_and_unknown_tags(self):
        for tag in (15,22,0x6ffffefb,0x6ffffefc,0x7fffffff,0x7ffffffd,123456):
            raw=F.tag_change(F.elf('runc'),29,new_tag=tag)
            with self.subTest(tag=tag),self.assertRaises(ValueError):self.verify(runc=raw)

    def test_no_execstack_writable_code_or_missing_relro(self):
        for offset,value in ((64+2*56+4,7),(64+4,7),(64+3*56,0)):
            raw=bytearray(F.elf('runc'));struct.pack_into('<I',raw,offset,value)
            with self.assertRaises(ValueError):self.verify(runc=bytes(raw))

    def test_exact_interpreter_soname_runpath(self):
        for before,after in ((b'/lib64/ld-linux-x86-64.so.2',b'/tmpxx/ld-linux-x86-64.so.2'),(b'/usr/lib64/doxentriq-runtime',b'$ORIGIN/xx/doxentriq-runtime')):
            self.assertEqual(len(before),len(after))
            with self.assertRaises(ValueError):self.verify(runc=F.elf('runc').replace(before,after))
        with self.assertRaises(ValueError):self.verify(library=F.elf('library').replace(b'libseccomp.so.2',b'libseccomp.so.3'))
        with self.assertRaises(ValueError):self.verify(library=F.tag_change(F.elf('library'),14,new_tag=29))

    def test_now_binding_and_unsupported_flags(self):
        for value in (0,4,0x80000000):
            with self.assertRaises(ValueError):self.verify(runc=F.tag_change(F.elf('runc'),30,new_value=value))

    def test_nested_contract_extra_or_wrong_types(self):
        for mutate in (lambda x:x.update(schemaVersion=True),lambda x:x['runc'].update(extra='x'),
                       lambda x:x['runc'].update(runpath='/usr/lib64'),lambda x:x['library'].update(path='/usr/lib64/libseccomp.so.2')):
            value=F.linkage();mutate(value)
            with self.assertRaises(ValueError):self.verify(expected=value)


if __name__=='__main__':unittest.main(verbosity=2)
