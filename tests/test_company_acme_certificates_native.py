"""Isolated fixture PKI and in-memory TLS; no DNS, network, Docker or host edits."""
import importlib.util
import os
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('acme_certificates',ROOT/'deploy/installer/company_acme_certificates.py');C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)
DOMAINS=['admin.example.com','apps.example.com','auth.example.com','*.apps.example.com']


@unittest.skipUnless(sys.platform=='linux'and getattr(os,'geteuid',lambda:-1)()==0,'protected Linux root/OpenSSL fixture required')
class Certificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base=Path(os.environ['DOXENTRIQ_NATIVE_TEST_ROOT']);assert base.is_absolute()and base.resolve()==base
        for path in(base,*base.parents):
            value=path.lstat();assert stat.S_ISDIR(value.st_mode)and value.st_uid==value.st_gid==0 and not value.st_mode&0o022
        cls.temp=tempfile.TemporaryDirectory(prefix='acme-offline-pki-',dir=base);cls.root=Path(cls.temp.name)
        cls.addClassCleanup(cls.temp.cleanup)
        def openssl(args):
            result=subprocess.run(['/usr/bin/openssl',*args],cwd=cls.root,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
            if result.returncode or len(result.stdout)+len(result.stderr)>65536:raise AssertionError('bounded fixture OpenSSL failed')
        openssl(['req','-x509','-newkey','rsa:2048','-nodes','-days','45','-subj','/CN=ACME Fixture CA',
            '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout','ca.key','-out','ca.crt'])
        openssl(['req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=admin.example.com','-keyout','leaf.key','-out','leaf.csr'])
        for i,(name,days,domains)in enumerate((('valid',30,DOMAINS),('short',1,DOMAINS),('narrow',30,DOMAINS[:3]),
                ('extra',30,DOMAINS+['other.example.com']))):
            text='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName='+','.join('DNS:'+v for v in domains)+'\n'
            (cls.root/(name+'.cnf')).write_text(text)
            openssl(['x509','-req','-in','leaf.csr','-CA','ca.crt','-CAkey','ca.key','-set_serial',str(10+i),
                '-days',str(days),'-extfile',name+'.cnf','-out',name+'.crt'])
        cls.key=(cls.root/'leaf.key').read_bytes();cls.trust=(cls.root/'ca.crt').read_bytes();cls.certificate=(cls.root/'valid.crt').read_bytes()
    def verify(self,**changes):
        args=dict(certificate=self.certificate,key=self.key,trust=self.trust,domains=DOMAINS);args.update(changes)
        return C.verify(**args)
    def test_exact_key_chain_and_all_four_names_without_any_socket(self):
        import socket
        with mock.patch.object(socket,'socket',side_effect=AssertionError('network is forbidden')):
            proof=self.verify()
        self.assertTrue(proof['offlineChainVerified']);self.assertFalse(proof['liveEndpointVerified'])
        self.assertEqual(proof['certificateSha256'],C.sha(self.certificate));self.assertEqual(proof['domains'],DOMAINS)
    def test_wrong_key_fails_before_publication(self):
        with self.assertRaises(ssl.SSLError):self.verify(key=(self.root/'ca.key').read_bytes())
    def test_wrong_trust_cannot_accept_leaf_as_its_own_authority(self):
        with self.assertRaises(ssl.SSLError):self.verify(trust=self.certificate)
    def test_missing_extra_names_and_short_expiry_refused(self):
        for name in('short','narrow','extra'):
            with self.assertRaises((ValueError,ssl.SSLError)):self.verify(certificate=(self.root/(name+'.crt')).read_bytes())
    def test_renewal_must_retain_exact_key_bytes(self):
        self.assertTrue(self.verify(existing_key=self.key)['keyRetained'])
        with self.assertRaises(ValueError):self.verify(existing_key=self.key+b'\n')
    def test_captured_descriptor_is_sealed_and_path_changes_are_irrelevant(self):
        path=self.root/'replaced.crt';path.write_bytes(self.certificate);captured=path.read_bytes();path.write_bytes(b'changed path')
        with C.captured(captured,'test-acme-seal')as name:
            fd=int(name.rsplit('/',1)[1])
            with self.assertRaises(OSError):os.pwrite(fd,b'change',0)
            self.assertEqual(os.pread(fd,len(captured),0),captured)
        self.assertTrue(self.verify(certificate=captured)['offlineChainVerified'])
    def test_extra_non_certificate_pem_and_huge_capture_refused(self):
        for data in(self.certificate+b'arbitrary trailing bytes',self.certificate+self.key,b'x'*(C.MAX_CERT+1)):
            with self.assertRaises(ValueError):C.certificate_blocks(data)


if __name__=='__main__':unittest.main(verbosity=2)
