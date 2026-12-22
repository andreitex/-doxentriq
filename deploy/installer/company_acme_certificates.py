"""Verify captured ACME leaf bytes before publishing either public TLS file.

This performs an in-memory TLS handshake against explicitly captured trust,
not an external connection, default CA search, credential path or certificate
process. Linux sealed descriptors supply the server's captured key and chain.
It does not prove that the live Caddy endpoint subsequently served this leaf.
"""
from contextlib import contextmanager
import hashlib
import os
import re
import ssl
import time

MAX_CERT=65536
MAX_KEY=16384
MAX_TRUST=2*1024**2


def require(value):
    if not value:raise ValueError('ACME certificate verification failed before publication')


def sha(raw):return hashlib.sha256(raw).hexdigest()


def certificate_blocks(raw):
    require(type(raw)is bytes and 0<len(raw)<=MAX_CERT)
    pattern=rb'-----BEGIN CERTIFICATE-----\s*[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----'
    blocks=re.findall(pattern,raw)
    require(1<=len(blocks)<=8 and not re.sub(pattern,b'',raw).strip())
    return blocks


@contextmanager
def captured(raw,name):
    import fcntl
    require(os.name=='posix' and type(raw)is bytes and 0<len(raw)<=MAX_CERT)
    fd=os.memfd_create(name,os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        view=memoryview(raw)
        while view:
            count=os.write(fd,view);require(count>0);view=view[count:]
        mask=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,mask)
        require(fcntl.fcntl(fd,fcntl.F_GET_SEALS)==mask)
        yield '/proc/self/fd/'+str(fd)
    finally:os.close(fd)


def handshake(server_context,client_context,hostname,*,clock=time.monotonic):
    sin,sout,cin,cout=(ssl.MemoryBIO()for _ in range(4))
    server=server_context.wrap_bio(sin,sout,server_side=True)
    client=client_context.wrap_bio(cin,cout,server_hostname=hostname)
    done=[False,False];total=0;deadline=clock()+5
    for _ in range(64):
        require(clock()<deadline)
        for i,peer in enumerate((client,server)):
            if not done[i]:
                try:peer.do_handshake();done[i]=True
                except ssl.SSLWantReadError:pass
        for source,target in ((cout,sin),(sout,cin)):
            require(source.pending<=262144-total)
            raw=source.read();total+=len(raw);require(total<=262144)
            if raw:target.write(raw)
        if all(done):return client.getpeercert(),client.getpeercert(binary_form=True)
    raise ValueError('Bounded in-memory ACME verification did not finish')


def verify(certificate,key,trust,domains,*,existing_key=None,now=time.time,clock=time.monotonic):
    blocks=certificate_blocks(certificate)
    require(type(key)is bytes and 0<len(key)<=MAX_KEY and type(trust)is bytes and 0<len(trust)<=MAX_TRUST)
    require(type(domains)is list and len(domains)==4 and len(set(domains))==4
        and all(type(name)is str and 0<len(name)<=253 and name.isascii()for name in domains)
        and domains[3]=='*.'+domains[1] and all('*'not in name for name in domains[:3]))
    if existing_key is not None:
        require(type(existing_key)is bytes and key==existing_key)
    expected=ssl.PEM_cert_to_DER_cert(blocks[0].decode('ascii'))
    server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.minimum_version=ssl.TLSVersion.TLSv1_2
    def no_password():raise ValueError('Encrypted ACME leaf keys are unsupported')
    with captured(certificate,'doxentriq-acme-chain')as certpath,captured(key,'doxentriq-acme-key')as keypath:
        server.load_cert_chain(certpath,keypath,password=no_password)
    client=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);client.minimum_version=ssl.TLSVersion.TLSv1_2
    client.hostname_checks_common_name=False;client.verify_flags|=ssl.VERIFY_X509_STRICT
    client.load_verify_locations(cadata=trust.decode('ascii'))
    expiry=None
    for host in domains[:3]+['a.'+domains[1]]:
        peer,der=handshake(server,client,host,clock=clock)
        require(der==expected and set(peer.get('subjectAltName',()))=={('DNS',name)for name in domains})
        observed=ssl.cert_time_to_seconds(peer['notAfter'])
        require(observed>=now()+604800 and(expiry is None or expiry==observed));expiry=observed
    return dict(certificateSha256=sha(certificate),keySha256=sha(key),leafDerSha256=sha(expected),
        trustSha256=sha(trust),domains=list(domains),notAfterEpoch=expiry,minimumRemainingSeconds=604800,
        keyMatches=True,keyRetained=existing_key is not None,offlineChainVerified=True,liveEndpointVerified=False)
