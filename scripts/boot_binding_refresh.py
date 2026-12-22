"""One protected public-certificate pin transition after real renewal.

This is maintenance of an already authenticated installation, not an installer,
arbitrary unit editor, recovery command or new source/tool authority. An
unfinished operation blocks another renewal and boot-start; exact boot-stop
remains independent of mutable certificate/password readiness inputs.
"""
import base64
from contextlib import contextmanager, ExitStack
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import signal
import socket
import ssl
import stat
import subprocess
import time
from types import ModuleType, SimpleNamespace
from urllib.parse import urlsplit
import uuid

UNIT='/etc/systemd/system/autosoft.service'
MARKER=b'# DOXENTRIQ_BOOT_BINDING='
PUBLIC='public-tls/server.crt'
KEY='public-tls/server.key'
FIELDS=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
RESTARTS={'mysql','redis','rabbitmq','keycloak','registry','control','broker','packager','prometheus','loki','grafana','otel','caddy'}
LEAF_OWNERS={'mysql':999,'redis':999,'rabbitmq':999,'keycloak':1000,'registry':0,'control':10001,
    'broker':10001,'packager':10001,'prometheus':65534,'loki':10001,'grafana':472,'otel':10001}


def ownership(data,path,*,directory=False):
    """Only exact paths emitted by bootstrap.certificates may be service-owned."""
    if path in(data+'/public-tls',data+'/secrets/runtime')and directory:return 10001,0o700
    if not directory and path in tuple(data+'/'+n for n in(PUBLIC,KEY,'secrets/runtime/redis-admin','secrets/runtime/registry-password')):
        return 10001,0o600
    if not directory and path==data+'/tls/ca.key':return 0,0o600
    for service,uid in LEAF_OWNERS.items():
        base=data+'/tls/'+service
        if directory and path==base:return uid,0o700
        if not directory and path==base+'/'+service+'.key':return uid,0o600
        if not directory and path==base+'/'+service+'.crt':return uid,0o644
    return 0,None


def require(value):
    if not value:raise ValueError('Certificate boot binding is unconfirmed; preserve the renewal record for IT reconciliation')


def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(s):return tuple(getattr(s,k)for k in FIELDS)
def canonical(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')
def pairs(rows):
    result={}
    for k,v in rows:require(k not in result);result[k]=v
    return result


def parse_unit(raw,data,root):
    """Authenticate the entire fixed template before loading its runtime helper."""
    require(type(raw)is bytes and 0<len(raw)<=32768 and raw.count(MARKER)==1)
    first,tail=raw.split(b'\n',1);require(first.startswith(MARKER))
    captured=base64.b64decode(first[len(MARKER):],validate=True);require(0<len(captured)<=16384)
    value=json.loads(captured,object_pairs_hook=pairs);require(canonical(value)==captured)
    require(value['dataDir']==str(data)and value['installRoot']==str(root))
    for path in(str(data),str(root)):
        require(re.fullmatch(r'/[A-Za-z0-9_./-]+',path)and all(p not in('','.','..')for p in path.split('/')[1:]))
    mount=(str(data)+'/runtime/builds').lstrip('/').replace('-',r'\x2d').replace('/','-')
    if mount.startswith('.'):mount=r'\x2e'+mount[1:]
    mount+='.mount'
    expected=('[Unit]\nDescription=Doxentriq retained platform boot orchestration\n'
        'Requires=docker.service autosoft-quota.service '+mount+'\n'
        'After=docker.service network-online.target autosoft-quota.service '+mount+'\n'
        'RequiresMountsFor='+str(data)+'\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'ExecStart=/bin/bash '+str(root)+'/scripts/autosoft.sh boot-start\n'
        'ExecStop=/bin/bash '+str(root)+'/scripts/autosoft.sh boot-stop\n'
        'TimeoutStartSec=1800\nTimeoutStopSec=600\n[Install]\nWantedBy=multi-user.target\n').encode('ascii')
    require(tail==expected and re.fullmatch('[a-f0-9]{64}',value['releaseSha256']))
    pin=value['modules']['runtime'];require(set(pin)=={'bytes','sha256'}and type(pin['bytes'])is int
        and 0<pin['bytes']<=131072 and re.fullmatch('[a-f0-9]{64}',pin['sha256']))
    return value


def candidate(runtime,old,certificate):
    runtime.validate(old);require(type(certificate)is bytes and 0<len(certificate)<=65536)
    new=copy.deepcopy(old);new['inputs'][PUBLIC]={'bytes':len(certificate),'sha256':sha(certificate)}
    runtime.validate(new)
    return new


def completed_record(reader,folder,operation):
    """Completion never overrides an uncertainty record, including failed fsync."""
    allowed={'original-unit.txt','intent.json','verification.json','replacement-intent.json','complete.json',
        'public-extensions.cnf','public.csr','public.crt','public-previous.crt','certificate-replacement-intent.json'}
    for service in LEAF_OWNERS:
        allowed.update({service+'-previous.crt',service+'-extensions.cnf',service+'.csr',service+'.crt',service+'-replacement-intent.json'})
    for number in range(1,len(RESTARTS)+1):
        allowed.update({f'{number:03d}-restart-intent.json',f'{number:03d}-restart-returned.json'})
    names=set();child=False
    with os.scandir(folder)as entries:
        for entry in entries:
            if entry.name=='acme':
                require(not child and entry.is_dir(follow_symlinks=False));child=True;continue
            require(len(names)<128 and entry.name in allowed and entry.is_file(follow_symlinks=False));names.add(entry.name)
    require({'original-unit.txt','intent.json','verification.json','replacement-intent.json','complete.json'}<=names)
    value=json.loads(reader.read(Path(folder)/'complete.json',65536),object_pairs_hook=pairs)
    require(value['status']=='CERTIFICATE_BOOT_BINDING_REFRESH_CONFIRMED'and value['operation']==operation)
    require(child is ('acmeCursor'in value))
    if child:
        unit=reader.read(Path(folder)/'original-unit.txt',32768)
        require(unit.startswith(MARKER)and unit.count(MARKER)==1)
        raw=base64.b64decode(unit.split(b'\n',1)[0][len(MARKER):],validate=True);old=json.loads(raw,object_pairs_hook=pairs)
        old=parse_unit(unit,old['dataDir'],old['installRoot']);require(old['schemaVersion']==2)
        helper=renewal_module(old,reader.read)
        # Per-record reader: status/begin must not consume one handle per history item.
        helper.child_records(Path(folder)/'acme',value,read=reader.read)
    return value

def renewal_module(value,read):
    require(value['schemaVersion']==2);row=value['acme']['modules']['acme_renewal']
    raw=read(value['dataDir']+'/company/source-releases/'+value['releaseSha256']+'/source/deploy/installer/company_acme_renewal.py',131072)
    require({'bytes':len(raw),'sha256':sha(raw)}==row)
    module=ModuleType('authenticated_acme_renewal');exec(compile(raw,'<authenticated retained renewal>','exec'),module.__dict__);return module


class Held:
    """Exact known service-owned data leaves; all source/system paths stay root-owned."""
    def __init__(self,data):self.data=str(data);self.parents=[];self.files={};self.deadline=time.monotonic()+1800

    def read(self,path,maximum):
        path=str(path)
        if path in self.files:
            self.check();raw=self.files[path][3];require(len(raw)<=maximum);return raw
        require(0<maximum<=16*1024**2 and len(self.files)<64 and path.startswith('/'))
        fd=None;current=PurePosixPath('/')
        for part in PurePosixPath(path).parts[:-1]:
            current=current/part;parent=fd
            fd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            before=identity(os.fstat(fd));self.parents.append((parent,part,fd,before[:5]))
            uid,mode=ownership(self.data,str(current),directory=True)
            require(before[3:5]==(uid,uid)and not before[2]&0o022)
            if mode is not None:require(stat.S_IMODE(before[2])==mode)
        parent=fd;name=PurePosixPath(path).name
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
        before=identity(os.fstat(fd));self.files[path]=(parent,name,fd,b'',before)
        uid,mode=ownership(self.data,path)
        require(stat.S_ISREG(before[2])and before[3:6]==(uid,uid,1)and not before[2]&0o022 and 0<before[6]<=maximum)
        if mode is not None:require(stat.S_IMODE(before[2])==mode)
        raw=os.pread(fd,before[6]+1,0);require(len(raw)==before[6])
        self.files[path]=(parent,name,fd,raw,before);self.check();return raw

    def check(self):
        require(time.monotonic()<self.deadline and not os.path.lexists(UNIT+'.d'))
        for parent,name,fd,before in self.parents:
            require(identity(os.fstat(fd))[:5]==before==identity(os.stat(name,dir_fd=parent,follow_symlinks=False))[:5])
        for parent,name,fd,raw,before in self.files.values():
            require(identity(os.fstat(fd))==before==identity(os.stat(name,dir_fd=parent,follow_symlinks=False))
                and os.pread(fd,len(raw)+1,0)==raw)

    def close(self):
        errors=[]
        for fd in [r[2]for r in self.files.values()]+[r[2]for r in reversed(self.parents)]:
            try:os.close(fd)
            except BaseException as e:errors.append(e)
        self.files={};self.parents=[]
        if errors:raise errors[0]


def sealed(raw,name):
    fd=os.memfd_create(name,os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        view=memoryview(raw)
        while view:n=os.write(fd,view);require(n>0);view=view[n:]
        seals=fcntl.F_SEAL_SEAL|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_WRITE
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals);require(fcntl.fcntl(fd,fcntl.F_GET_SEALS)==seals)
        return fd
    except BaseException:os.close(fd);raise


@contextmanager
def captured_arguments(args,inputs):
    """The child inherits sealed snapshots, never a service-owned input path."""
    require(type(inputs)is dict and len(inputs)<=8 and all(re.fullmatch('[a-z_]+',name)for name in inputs))
    require({a[1:]for a in args if a.startswith('@')}==set(inputs))
    with ExitStack()as stack:
        descriptors={}
        for name,raw in inputs.items():
            require(type(raw)is bytes and 0<len(raw)<=65536)
            fd=sealed(raw,'doxentriq-renewal-'+name);stack.callback(os.close,fd);descriptors[name]=fd
        yield [('/proc/self/fd/'+str(descriptors[a[1:]]))if a.startswith('@')else a for a in args],tuple(descriptors.values())


def verify_key_match(certificate,key):
    """OpenSSL verifies a captured pair without exposing the key in receipts."""
    require(all(type(v)is bytes and 0<len(v)<=2*1024**2 for v in(certificate,key)))
    certfd=keyfd=None
    try:
        certfd=sealed(certificate,'doxentriq-renewed-public-cert');keyfd=sealed(key,'doxentriq-renewed-public-key')
        match=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        def no_password():raise ValueError('Encrypted renewal key is unsupported')
        match.load_cert_chain('/proc/self/fd/'+str(certfd),'/proc/self/fd/'+str(keyfd),password=no_password)
    finally:
        if keyfd is not None:os.close(keyfd)
        if certfd is not None:os.close(certfd)


def verify_certificate(certificate,key,ca,configuration,*,connect=socket.create_connection,now=time.time):
    """Match the key, then verify every actual local TLS peer with explicit CA bytes."""
    require(type(ca)is bytes and 0<len(ca)<=2*1024**2);verify_key_match(certificate,key)
    blocks=re.findall(rb'-----BEGIN CERTIFICATE-----\s*[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----',certificate)
    require(0<len(blocks)<=8)
    expected=ssl.PEM_cert_to_DER_cert(blocks[0].decode('ascii'))
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name=False;context.verify_flags|=ssl.VERIFY_X509_STRICT
    context.load_verify_locations(cadata=ca.decode('ascii'))
    hosts=[urlsplit(configuration[k]).hostname for k in('admin_origin','auth_origin','apps_base_url')]
    hosts.append('doxentriq-renewal-probe.'+hosts[-1]);expiry=None
    for host in hosts:
        require(host and len(host)<=253)
        with connect(('127.0.0.1',443),timeout=3)as raw:
            with context.wrap_socket(raw,server_hostname=host)as peer:
                require(peer.getpeercert(binary_form=True)==expected)
                require(('DNS','*.'+hosts[2])in peer.getpeercert().get('subjectAltName',()))
                observed=ssl.cert_time_to_seconds(peer.getpeercert()['notAfter'])
                require(observed>now()+86400 and(expiry is None or expiry==observed));expiry=observed
    return dict(certificateSha256=sha(certificate),leafDerSha256=sha(expected),trustSha256=sha(ca),
        configuredNamesVerified=True,keyMatches=True,notAfterEpoch=expiry,minimumRemainingSeconds=86400)


class Renewal:
    def __init__(self,data,root,cfg):
        self.data,self.root,self.cfg=str(data),str(root),cfg
        self.held=Held(data);self.operation=None;self.sequence=0;self.ledger=None;self.directory=None
        self.pending=None;self.changed=False;self.finished=False;self.locked=False
        self.acme=None;self.acme_reader=Held(self.data)
        self.old_raw=self.held.read(UNIT,32768);require(stat.S_IMODE(self.held.files[UNIT][4][2])==0o644)
        self.old=parse_unit(self.old_raw,data,root);self.system=self.held.files[UNIT][0]
        source=self.data+'/company/source-releases/'+self.old['releaseSha256']+'/source/deploy/installer/company_boot_runtime.py'
        raw=self.held.read(source,131072);require({'bytes':len(raw),'sha256':sha(raw)}==self.old['modules']['runtime'])
        self.runtime=ModuleType('authenticated_renewal_boot_runtime');exec(compile(raw,'<authenticated boot runtime>','exec'),self.runtime.__dict__)
        require(self.runtime.unit(self.old)==self.old_raw)
        config=self.held.read(self.data+'/config/installation.json',65536)
        require(json.loads(config,object_pairs_hook=pairs)==cfg and {k:cfg[k]for k in self.old['configuration']}==self.old['configuration'])
        require(cfg['certificate_mode']in('selfsigned','route53','gcloud','cpanel'))
        self.config_sha=sha(config)

    def lock(self):
        require(not self.locked);fcntl.flock(self.system,fcntl.LOCK_EX|fcntl.LOCK_NB);self.locked=True;self.held.check()

    def unlock(self):
        if self.locked:fcntl.flock(self.system,fcntl.LOCK_UN);self.locked=False

    def write(self,name,value,raw=False):
        body=value if raw else canonical(value);require(len(body)<=65536 and re.fullmatch('[a-z0-9.-]+',name))
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.directory)
        try:
            offset=0
            while offset<len(body):n=os.write(fd,body[offset:]);require(n>0);offset+=n
            os.fchmod(fd,0o600);os.fsync(fd)
        finally:os.close(fd)
        os.fsync(self.directory)

    def begin(self):
        # A bounded CLI timeout alone cannot reconcile a daemon-owned Lego
        # container. Do not enter the legacy ACME effect path under this gate.
        if self.cfg['certificate_mode']!='selfsigned':
            if self.old['schemaVersion']!=2:
                raise ValueError('This retained installation has no guarded ACME binding; no certificate changes were requested')
            helper=renewal_module(self.old,self.held.read)
            helper.require_native_qualification()
            self.acme=helper.Retained(self)
        else:require(self.old['schemaVersion']==1)
        self.lock()
        try:
            for path in('/usr/bin/systemctl','/usr/bin/openssl'):
                self.held.read(path,16*1024**2);require(stat.S_IMODE(self.held.files[path][4][2])&0o111)
            for name,pin in self.old['inputs'].items():
                reader=self.held if name!=PUBLIC else Held(self.data)
                try:raw=reader.read(self.data+'/'+name,65536);require({'bytes':len(raw),'sha256':sha(raw)}==pin)
                finally:
                    if reader is not self.held:reader.close()
            with self.runtime.environment(self.old,self.held.read,self.held.check,readiness=False)as(io,t,_):
                rows=self.runtime.observe(self.old,io,t,deadline=time.monotonic()+60)
                require(all(r['State']['Status']=='running'for r in rows.values()))
            company=Path(self.data)/'company';s=company.lstat();require(stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and not s.st_mode&0o022)
            ledger=company/'boot-certificate-refresh'
            if not os.path.lexists(ledger):ledger.mkdir(mode=0o700)
            s=ledger.lstat();require(stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o700)
            self.ledger=os.open(ledger,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            names=os.listdir(self.ledger);require(len(names)<4096 and 'pending.json'not in names)
            # Every previous operation must have its durable terminal receipt.
            for name in names:
                require(re.fullmatch('operation-[a-f0-9]{32}',name))
                p=ledger/name;info=p.lstat();require(stat.S_ISDIR(info.st_mode)and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700)
                previous=Held(self.data)
                try:
                    completed_record(previous,p,name)
                finally:previous.close()
            self.operation='operation-'+uuid.uuid4().hex;os.mkdir(self.operation,0o700,dir_fd=self.ledger)
            self.directory=os.open(self.operation,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.ledger)
            os.fchmod(self.directory,0o700);os.fsync(self.ledger)
            self.write('original-unit.txt',self.old_raw,raw=True)
            self.write('intent.json',dict(scope='PUBLIC_CERTIFICATE_PIN_ONLY',operation=self.operation,oldUnitSha256=sha(self.old_raw),
                oldCertificate=self.old['inputs'][PUBLIC],configurationSha256=self.config_sha,automaticReplayAllowed=False))
            body=canonical(dict(operation=self.operation,oldUnitSha256=sha(self.old_raw)))
            fd=os.open('pending.json',os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.ledger)
            self.pending=(fd,None,body)
            require(os.write(fd,body)==len(body));os.fchmod(fd,0o600);os.fsync(fd);os.fsync(self.ledger)
            self.pending=(fd,identity(os.fstat(fd)),body);self.check()
        finally:self.unlock()

    def check(self):
        self.held.check();require(self.pending is not None)
        if getattr(self,'acme_reader',None)is not None:self.acme_reader.check()
        fd,before,body=self.pending
        require(identity(os.fstat(fd))==before==identity(os.stat('pending.json',dir_fd=self.ledger,follow_symlinks=False))and os.pread(fd,len(body)+1,0)==body)

    def restart(self,names):
        require(type(names)is list and len(names)==len(set(names))and set(names)<=RESTARTS)
        self.lock()
        try:
            with self.runtime.environment(self.old,self.held.read,self.check,readiness=False)as(io,t,_):
                for name in names:
                    rows=self.runtime.observe(self.old,io,t,deadline=time.monotonic()+60)
                    require(all(r['State']['Status']=='running'for r in rows.values()))
                    self.sequence+=1;identifier=self.old['containers'][name]['id']
                    self.write(f'{self.sequence:03d}-restart-intent.json',dict(service=name,containerId=identifier,automaticRetryAllowed=False))
                    answer=self.runtime.docker(io,t,['container','restart','--time','20',identifier],time.monotonic()+45,timeout=40)
                    require(answer.decode().strip()==identifier)
                    self.runtime.observe(self.old,io,t,deadline=time.monotonic()+60)
                    self.write(f'{self.sequence:03d}-restart-returned.json',dict(service=name,containerId=identifier))
        finally:self.unlock()

    def trust(self):
        if self.cfg['certificate_mode']=='selfsigned':return self.held.read(self.data+'/tls/ca.crt',65536)
        # Explicit distro trust captures, never SSL_CERT_FILE/DIR or a caller path.
        for path in('/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem','/etc/ssl/certs/ca-certificates.crt'):
            if os.path.lexists(path):return self.held.read(path,2*1024**2)
        raise ValueError('The protected distro CA bundle is unavailable')

    def openssl(self,args,*,check=True,inputs=None):
        require(type(args)is list and args and args[0]in('x509','req','verify','pkey')and all(type(a)is str and '\x00'not in a for a in args))
        with captured_arguments(args,inputs or{})as(argv,descriptors):
            result=self.execute('/usr/bin/openssl',argv,45,descriptors=descriptors)
        if check:require(result.returncode==0)
        return result

    def expiring(self,path):
        reader=Held(self.data)
        try:certificate=reader.read(path,65536)
        finally:reader.close()
        answer=self.openssl(['x509','-checkend','2592000','-noout','-in','@certificate'],check=False,inputs={'certificate':certificate})
        require(answer.returncode in(0,1)and not answer.stderr)
        return answer.returncode==1

    def renew_public_selfsigned(self):
        """Keep the existing key; create and verify one leaf in the owned record directory."""
        require(self.cfg['certificate_mode']=='selfsigned');self.check()
        key=self.held.read(self.data+'/'+KEY,65536)
        ca=self.held.read(self.data+'/tls/ca.crt',65536)
        ca_key=self.held.read(self.data+'/tls/ca.key',65536)
        operation=Path(self.data)/'company/boot-certificate-refresh'/self.operation
        hosts=[urlsplit(self.old['configuration'][k]).hostname for k in('admin_origin','apps_base_url','auth_origin')]
        names=hosts+['*.'+hosts[1]];require(all(re.fullmatch(r'[A-Za-z0-9.*-]+',n)for n in names))
        extensions=('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
            'subjectAltName='+','.join('DNS:'+n for n in names)+'\nextendedKeyUsage=serverAuth\n')
        extensions=extensions.encode('ascii');self.write('public-extensions.cnf',extensions,raw=True)
        self.openssl(['req','-new','-key','@key','-subj','/CN='+hosts[0],'-out',str(operation/'public.csr')],inputs={'key':key})
        csr=self.held.read(operation/'public.csr',65536)
        self.openssl(['x509','-req','-in','@csr','-CA','@ca','-CAkey','@ca_key',
            '-set_serial','0x'+uuid.uuid4().hex,'-days','365','-extfile','@extensions','-out',str(operation/'public.crt')],
            inputs={'csr':csr,'ca':ca,'ca_key':ca_key,'extensions':extensions})
        fresh=self.held.read(operation/'public.crt',65536)
        for host in hosts+['doxentriq-renewal-probe.'+hosts[1]]:
            self.openssl(['verify','-x509_strict','-purpose','sslserver','-verify_hostname',host,'-CAfile','@ca','@certificate'],inputs={'ca':ca,'certificate':fresh})
        verify_key_match(fresh,key)
        reader=Held(self.data)
        try:
            old=reader.read(self.data+'/'+PUBLIC,65536);require({'bytes':len(old),'sha256':sha(old)}==self.old['inputs'][PUBLIC])
            self.write('public-previous.crt',old,raw=True)
            parent=reader.files[self.data+'/'+PUBLIC][0];leaf='server.crt.renew-'+self.operation.removeprefix('operation-')
            self.write('certificate-replacement-intent.json',dict(oldCertificate=self.old['inputs'][PUBLIC],newCertificate={'bytes':len(fresh),'sha256':sha(fresh)},keyRotated=False))
            fd=os.open(leaf,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
            try:
                offset=0
                while offset<len(fresh):n=os.write(fd,fresh[offset:]);require(n>0);offset+=n
                os.fchown(fd,10001,10001);os.fchmod(fd,0o600);os.fsync(fd);require(os.pread(fd,len(fresh)+1,0)==fresh)
                reader.check();self.check();os.replace(leaf,'server.crt',src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
            finally:os.close(fd)
        finally:reader.close()
        require(self.held.read(self.data+'/'+PUBLIC,65536)==fresh)

    def renew_public_acme(self):
        require(self.acme is not None and self.cfg['certificate_mode']!='selfsigned')
        return self.acme.renew()

    def publish_public_acme(self,certificate,key,proof):
        """The DNS child cannot resurrect a platform stopped during its order."""
        require(type(certificate)is bytes and 0<len(certificate)<=65536 and type(key)is bytes and 0<len(key)<=65536)
        require(self.acme is not None and key==self.acme.key and proof['keyRetained']is True
            and proof['certificateSha256']==sha(certificate)and proof['keySha256']==sha(key))
        self.lock()
        try:
            with self.runtime.environment(self.old,self.held.read,self.check,readiness=False)as(io,t,_):
                rows=self.runtime.observe(self.old,io,t,deadline=time.monotonic()+60)
                require(all(r['State']['Status']=='running'for r in rows.values()))
            reader=Held(self.data)
            try:
                old=reader.read(self.data+'/'+PUBLIC,65536)
                require(old==self.acme.certificate and {'bytes':len(old),'sha256':sha(old)}==self.old['inputs'][PUBLIC])
                require(self.held.read(self.data+'/'+KEY,65536)==key);self.write('public-previous.crt',old,raw=True)
                self.write('certificate-replacement-intent.json',dict(oldCertificate=self.old['inputs'][PUBLIC],
                    newCertificate={'bytes':len(certificate),'sha256':sha(certificate)},keyRotated=False))
                parent=reader.files[self.data+'/'+PUBLIC][0];leaf='server.crt.renew-'+self.operation.removeprefix('operation-')
                fd=os.open(leaf,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
                try:
                    offset=0
                    while offset<len(certificate):n=os.write(fd,certificate[offset:]);require(n>0);offset+=n
                    os.fchown(fd,10001,10001);os.fchmod(fd,0o600);os.fsync(fd);require(os.pread(fd,len(certificate)+1,0)==certificate)
                    reader.check();self.check();os.replace(leaf,'server.crt',src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
                finally:os.close(fd)
            finally:reader.close()
            require(self.held.read(self.data+'/'+PUBLIC,65536)==certificate)
        finally:self.unlock()

    def renew_leaf(self,service):
        """Stage one named leaf before replacing it; retain its existing key."""
        require(service in LEAF_OWNERS);self.check()
        ca=self.held.read(self.data+'/tls/ca.crt',65536);ca_key=self.held.read(self.data+'/tls/ca.key',65536)
        path=self.data+'/tls/'+service+'/'+service;reader=Held(self.data)
        try:
            key=reader.read(path+'.key',65536);old=reader.read(path+'.crt',65536)
            operation=Path(self.data)/'company/boot-certificate-refresh'/self.operation
            self.write(service+'-previous.crt',old,raw=True)
            extensions=('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
                'subjectAltName=DNS:'+service+'\nextendedKeyUsage=serverAuth\n').encode('ascii')
            self.write(service+'-extensions.cnf',extensions,raw=True)
            csr=operation/(service+'.csr');fresh_path=operation/(service+'.crt')
            self.openssl(['req','-new','-key','@key','-subj','/CN='+service,'-out',str(csr)],inputs={'key':key})
            reader.check()
            captured_csr=self.held.read(csr,65536)
            self.openssl(['x509','-req','-in','@csr','-CA','@ca','-CAkey','@ca_key',
                '-set_serial','0x'+uuid.uuid4().hex,'-days','365','-extfile','@extensions','-out',str(fresh_path)],
                inputs={'csr':captured_csr,'ca':ca,'ca_key':ca_key,'extensions':extensions})
            fresh=self.held.read(fresh_path,65536)
            self.openssl(['verify','-x509_strict','-purpose','sslserver','-verify_hostname',service,'-CAfile','@ca','@certificate'],inputs={'ca':ca,'certificate':fresh})
            verify_key_match(fresh,key);reader.check();self.check()
            self.write(service+'-replacement-intent.json',dict(service=service,oldCertificateSha256=sha(old),newCertificateSha256=sha(fresh),keyRotated=False))
            parent=reader.files[path+'.crt'][0];name=service+'.crt.renew-'+self.operation.removeprefix('operation-')
            fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
            try:
                offset=0
                while offset<len(fresh):n=os.write(fd,fresh[offset:]);require(n>0);offset+=n
                os.fchown(fd,LEAF_OWNERS[service],LEAF_OWNERS[service]);os.fchmod(fd,0o644);os.fsync(fd)
                require(os.pread(fd,len(fresh)+1,0)==fresh);reader.check();self.check()
                os.replace(name,service+'.crt',src_dir_fd=parent,dst_dir_fd=parent);os.fsync(parent)
            finally:os.close(fd)
        finally:reader.close()
        observed=Held(self.data)
        try:require(observed.read(path+'.crt',65536)==fresh and observed.read(path+'.key',65536)==key)
        finally:observed.close()

    def finish(self):
        # A concurrent boot-stop cannot be overtaken by a healthy confirmation.
        self.lock()
        try:self.finish_locked()
        finally:self.unlock()

    def finish_locked(self):
        require(self.locked)
        self.check();certificate=self.held.read(self.data+'/'+PUBLIC,65536);key=self.held.read(self.data+'/'+KEY,65536)
        new=candidate(self.runtime,self.old,certificate)
        if self.acme is not None and self.acme.state is not None:
            helper=renewal_module(self.old,self.held.read)
            self.acme.confirm(certificate)
            new=helper.advance(self.old,state=self.acme.state,certificate=certificate);self.runtime.validate(new)
        proof=verify_certificate(certificate,key,self.trust(),new['configuration'])
        with self.runtime.environment(new,self.held.read,self.check)as(io,t,probe):
            rows=self.runtime.observe(new,io,t,deadline=time.monotonic()+60)
            require(all(r['State']['Status']=='running'for r in rows.values()))
            for name in self.runtime.ORDER:require(probe.ready(name,rows[name],deadline=time.monotonic()+8))
            self.runtime.observe(new,io,t,deadline=time.monotonic()+60)
        self.write('verification.json',dict(certificate=proof,allRetainedContainersVerified=True,localReadinessVerified=True))
        new_raw=self.runtime.unit(new)
        self.check();self.write('replacement-intent.json',dict(oldUnitSha256=sha(self.old_raw),newUnitSha256=sha(new_raw),
                oldCertificate=self.old['inputs'][PUBLIC],newCertificate=new['inputs'][PUBLIC],automaticRetryAllowed=False))
        if new_raw!=self.old_raw:self.replace_unit(new_raw)
        self.systemctl(['daemon-reload'])
        observed=self.systemctl(['show','--no-pager','--property=LoadState,NeedDaemonReload,FragmentPath,DropInPaths','autosoft.service'])
        fields=pairs(line.split('=',1)for line in observed.decode('utf-8').splitlines())
        require(fields==dict(LoadState='loaded',NeedDaemonReload='no',FragmentPath=UNIT,DropInPaths=''))
        complete=dict(status='CERTIFICATE_BOOT_BINDING_REFRESH_CONFIRMED',operation=self.operation,
                oldUnitSha256=sha(self.old_raw),newUnitSha256=sha(new_raw),certificate=proof,containerAuthorityChanged=False,
                sourceAuthorityChanged=False,credentialsRotated=False,externalReachabilityTested=False)
        if self.acme is not None and self.acme.state is not None:complete['acmeCursor']=self.acme.state
        self.check();self.write('complete.json',complete)
        self.check();os.unlink('pending.json',dir_fd=self.ledger);os.fsync(self.ledger);self.finished=True

    def replace_unit(self,new_raw):
        require(self.locked and not self.changed);self.check()
        name='autosoft.service.refresh-'+self.operation.removeprefix('operation-')
        fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.system)
        try:
            offset=0
            while offset<len(new_raw):n=os.write(fd,new_raw[offset:]);require(n>0);offset+=n
            os.fchmod(fd,0o644);os.fsync(fd);require(os.pread(fd,len(new_raw)+1,0)==new_raw)
            self.check();self.changed=True
            os.replace(name,'autosoft.service',src_dir_fd=self.system,dst_dir_fd=self.system);os.fsync(self.system)
        finally:os.close(fd)
        parent,leaf,old_fd,_,_=self.held.files.pop(UNIT);os.close(old_fd)
        require(self.held.read(UNIT,32768)==new_raw)

    def systemctl(self,args):
        require(args==['daemon-reload']or args==['show','--no-pager','--property=LoadState,NeedDaemonReload,FragmentPath,DropInPaths','autosoft.service'])
        result=self.execute('/usr/bin/systemctl',args,20);require(result.returncode==0 and not result.stderr);return result.stdout

    def execute(self,tool,args,seconds,*,descriptors=()):
        require(tool in('/usr/bin/systemctl','/usr/bin/openssl')and seconds in(20,45))
        require(type(descriptors)is tuple and len(descriptors)<=8 and all(type(fd)is int and fd>=0 for fd in descriptors))
        self.held.read(tool,16*1024**2);fd=self.held.files[tool][2]
        require(stat.S_IMODE(self.held.files[tool][4][2])&0o111)
        self.check();p=subprocess.Popen(['/proc/self/fd/'+str(fd),*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
            pass_fds=(fd,*descriptors),start_new_session=True,env=dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin',HOME='/',LC_ALL='C'),cwd='/')
        out=bytearray();err=bytearray();deadline=time.monotonic()+seconds
        try:
            with selectors.DefaultSelector()as selector:
                for stream,target in((p.stdout,out),(p.stderr,err)):os.set_blocking(stream.fileno(),False);selector.register(stream,selectors.EVENT_READ,target)
                while selector.get_map():
                    require(time.monotonic()<deadline);self.check()
                    for event,_ in selector.select(.1):
                        part=os.read(event.fileobj.fileno(),65536)
                        if part:event.data.extend(part);require(len(out)+len(err)<=65536)
                        else:selector.unregister(event.fileobj);event.fileobj.close()
                while os.waitid(os.P_PID,p.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)is None:
                    require(time.monotonic()<deadline);self.check();time.sleep(.01)
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            code=p.wait(timeout=2);self.check();return SimpleNamespace(returncode=code,stdout=bytes(out),stderr=bytes(err))
        finally:
            if p.returncode is None:
                try:os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                p.wait(timeout=2)
            for stream in(p.stdout,p.stderr):
                if not stream.closed:stream.close()

    def failed(self):
        if self.directory is not None:
            self.write('failed.json',dict(operation=self.operation,status='RENEWAL_REQUIRES_IT_RECONCILIATION',
                unitReplacementAttempted=self.changed,automaticReplayAllowed=False,
                shutdownStillRequiresExactRetainedSourceToolsAndContainers=True))

    def close(self):
        errors=[]
        try:self.unlock()
        except BaseException as e:errors.append(e)
        for fd in([self.pending[0]]if self.pending else[])+[v for v in(self.directory,self.ledger)if v is not None]:
            try:os.close(fd)
            except BaseException as e:errors.append(e)
        try:self.held.close()
        except BaseException as e:errors.append(e)
        if getattr(self,'acme_reader',None)is not None:
            try:self.acme_reader.close()
            except BaseException as e:errors.append(e)
        if errors:raise errors[0]


@contextmanager
def certificate_renewal(data,root,cfg):
    """Legacy remains separate; malformed or partial guarded units never bypass."""
    require(os.geteuid()==0)
    # The company installer obtains initial certificates through its own
    # renderer. A missing or replaced unit never authorizes legacy renewal.
    company = ('/company/host-releases/' in Path(root).as_posix()+'/' or
               os.path.lexists(Path(data)/'company/host-releases'))
    if not os.path.lexists(UNIT):
        require(not company)
        yield None;return
    inspection=Held(data)
    try:raw=inspection.read(UNIT,32768)
    finally:inspection.close()
    if MARKER not in raw:
        require(not company)
        # Do not adopt an arbitrary system unit as legacy authority.
        mount=(str(data)+'/runtime/builds').lstrip('/').replace('-',r'\x2d').replace('/','-')
        if mount.startswith('.'):mount=r'\x2e'+mount[1:]
        mount+='.mount'
        expected=('[Unit]\nDescription=Doxentriq platform\nRequires=docker.service autosoft-quota.service '+mount+
            '\nAfter=docker.service network-online.target autosoft-quota.service '+mount+'\nRequiresMountsFor='+str(data)+
            '\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/bash '+str(root)+
            '/scripts/autosoft.sh start\nExecStop=/bin/bash '+str(root)+
            '/scripts/autosoft.sh stop\nTimeoutStartSec=600\n[Install]\nWantedBy=multi-user.target\n').encode('ascii')
        require(raw==expected)
        yield None;return
    renewal=None;error=None
    try:
        renewal=Renewal.__new__(Renewal)
        renewal.__init__(data,root,cfg);renewal.begin();yield renewal;renewal.finish()
    except BaseException as e:
        error=e
        if renewal is not None and getattr(renewal,'directory',None)is not None:
            try:renewal.failed()
            except BaseException:pass
        raise
    finally:
        if renewal is not None:
            try:renewal.close()
            except BaseException:
                if error is None:raise


def status(data,root):
    """Report protected records only, without modifying or resuming anything."""
    result=dict(status='UNKNOWN',runtimeVerified=False,resumeAuthorized=False,
        detail='Ask IT to reconcile the protected renewal records before another renewal or boot start.')
    reader=Held(data)
    try:
        require(os.geteuid()==0)
        raw=reader.read(UNIT,32768);parse_unit(raw,data,root)
        ledger=Path(data)/'company/boot-certificate-refresh'
        if not os.path.lexists(ledger):
            result.update(status='NO_REFRESH_RECORD',detail='No guarded renewal is recorded. This does not verify the current certificates or services.')
            return result
        info=ledger.lstat();require(stat.S_ISDIR(info.st_mode)and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700)
        names=[]
        with os.scandir(ledger)as entries:
            for entry in entries:
                require(len(names)<4096);names.append(entry.name)
        require(all(n=='pending.json'or re.fullmatch('operation-[a-f0-9]{32}',n)for n in names))
        if 'pending.json'in names:
            pending=json.loads(reader.read(ledger/'pending.json',65536),object_pairs_hook=pairs)
            require(set(pending)=={'operation','oldUnitSha256'}and pending['operation']in names
                and re.fullmatch('[a-f0-9]{64}',pending['oldUnitSha256']))
            result.update(status='RECONCILIATION_REQUIRED',detail='A certificate renewal is unfinished. Boot start is blocked. IT must compare the saved unit, certificate verification and restart records; do not delete the marker or repeat renewal. Exact retained boot stop remains available.')
        else:
            for name in names:
                previous=Held(data)
                try:
                    completed_record(previous,ledger/name,name)
                finally:previous.close()
            result.update(status='CONFIRMED_RECORDS',completedOperations=len(names),
                detail='Recorded renewals completed. Current certificate validity, reachability and service health have not been checked by this status command.')
        reader.check()
    except (ValueError,OSError,KeyError,TypeError):pass
    finally:reader.close()
    return result


if __name__=='__main__':
    import sys
    require(len(sys.argv)==4 and sys.argv[1]=='--status')
    print(json.dumps(status(sys.argv[2],sys.argv[3]),sort_keys=True))
