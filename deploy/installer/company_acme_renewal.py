"""Retained ACME adapter selected only by an exact company boot binding.

The live qualification gate remains closed. A saved receipt, expired installer
profile or caller-supplied digest cannot enable a DNS operation.
"""
from contextlib import ExitStack,contextmanager
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import time
from types import ModuleType

SCOPE='COMPANY_RETAINED_ACME_V1'
PUBLIC='public-tls/server.crt'
KEY='public-tls/server.key'
MODULES={name:'deploy/installer/company_'+name+'.py'for name in(
    'acme_authority','acme_certificates','acme_lifecycle','acme_storage','acme_profile',
    'acme_tools','acme_commands','acme_io','acme_renewal','infrastructure_host','infrastructure_transport')}
MODULES['station']='deploy/installer/company_native_station.py'
MODULES['storage_guard']='scripts/storage-guard.sh'
TRUST='/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem'

def require(value):
    if not value:raise ValueError('Retained ACME state is unconfirmed; preserve the renewal operation for IT reconciliation')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def canonical(v):return(json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')
def pairs(rows):
    value={}
    for k,v in rows:require(k not in value);value[k]=v
    return value
def digest(v):require(type(v)is str and re.fullmatch('[a-f0-9]{64}',v));return v
def operation(v):require(type(v)is str and re.fullmatch('[a-f0-9]{32}',v));return v
def pin(raw):return dict(bytes=len(raw),sha256=sha(raw))
def decode(raw,maximum=131072):
    require(type(raw)is bytes and 0<len(raw)<=maximum)
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:require(False))

def require_native_qualification():
    raise ValueError('Guarded ACME renewal awaits qualified Lego and storage lifecycle evidence; no certificate changes were requested')

def cursor(value):
    require(type(value)is dict and set(value)=={'operation','phase','resultSha256','stateSha256','actionSha256'})
    operation(value['operation']);require(value['phase']in('initial-issuance','renewal'))
    for name in('resultSha256','stateSha256','actionSha256'):digest(value[name])
    return value

def validate(value,modules,*,boot=None):
    require(type(value)is dict and set(value)=={'schemaVersion','scope','initialReceiptSha256','contract','toolInputs',
        'modules','mountSource','cursor','keySha256'})
    require(type(value['schemaVersion'])is int and value['schemaVersion']==1 and value['scope']==SCOPE)
    digest(value['initialReceiptSha256']);digest(value['keySha256']);cursor(value['cursor'])
    A,T=modules['acme_authority'],modules['acme_tools'];A.validate(value['contract']);T.validate(value['toolInputs'])
    require(value['contract']['phase']=='initial-issuance'and value['mountSource']=='/dev/mapper/autosoft-data')
    require(type(value['modules'])is dict and set(value['modules'])==set(MODULES))
    for row in value['modules'].values():
        require(type(row)is dict and set(row)=={'bytes','sha256'}and type(row['bytes'])is int and 0<row['bytes']<=131072);digest(row['sha256'])
    if boot is not None:
        require(value['contract']['source']['releaseSha256']==boot['releaseSha256'])
        require(value['contract']['configuration']['origins']==boot['configuration'])
    require(len(canonical(value))<=8192);return value

def record_path(data,state):
    cursor(state);op=state['operation']
    if state['phase']=='initial-issuance':return '/opt/autosoft-company/evidence/'+op+'/company-render/acme'
    return data+'/company/boot-certificate-refresh/operation-'+op+'/acme'

def result_cursor(op,result):
    require(result['status']=='ACME_OUTPUT_VERIFIED'and result['nativeResourcesClosed']is True)
    return cursor(dict(operation=operation(op),phase=result['phase'],resultSha256=sha(canonical(result)),
        stateSha256=result['stateSha256'],actionSha256=result['actionSha256']))

def state_capture(S,L,*,data,state,contract,key,certificate):
    """Capture only the cursor's fixed export; no newest-directory adoption."""
    records=record_path(data,state)
    require(not os.path.lexists(records+'/uncertain.json')and not os.path.lexists(data+'/acme/op-'+state['operation']+'/state.xfs'))
    result=decode(S.read_protected(records+'/complete.json',131072))
    require(result_cursor(state['operation'],result)==state)
    verified=decode(S.read_protected(records+'/verified-output.json',131072))
    require(verified['state']['sha256']==state['stateSha256']and verified['certificate']==result['certificate'])
    base=Path(data)/'acme'/('op-'+state['operation'])/'export';files={};directories={};total=0;started=time.monotonic()
    def identity(s):return tuple(getattr(s,k)for k in('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
    for parent in(base,*base.parents):
        s=parent.lstat();require(stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and not s.st_mode&0o022)
    for parent,dirs,names in os.walk(base,followlinks=False):
        require(time.monotonic()-started<15 and len(directories)<512)
        p=Path(parent);s=p.lstat();require(stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and not s.st_mode&0o022)
        require(len(p.relative_to(base).parts)<=16);directories[p]=(identity(s),sorted(dirs+names))
        for name in dirs:require(not (p/name).is_symlink())
        for name in names:
            path=p/name;relative=path.relative_to(base).as_posix();require(len(files)<L.MAX_STATE_FILES)
            with S.held_file(path,min(1048576,L.MAX_STATE_BYTES-total))as(fd,info,check):
                require(stat.S_IMODE(info['st_mode'])==0o400)
                raw=os.pread(fd,info['st_size']+1,0);require(len(raw)==info['st_size']);check()
            total+=len(raw);files[relative]=raw
    for path,(old,names)in directories.items():require(identity(path.lstat())==old and sorted(os.listdir(path))==names)
    census,crt,retained=L.state(files,dict(contract,phase='renewal'),prior_key=key)
    require(census==verified['state']and crt==certificate and retained==key)
    require(result['certificate']['certificateSha256']==sha(crt)and result['certificate']['keySha256']==sha(key))
    return files

def produce(modules,*,source_files,data,operation_id,parent_action,receipt_raw,tool_inputs,mount_source,key,certificate):
    """Called in the same parent's verified public/boot scope, never by a CLI."""
    receipt=decode(receipt_raw);A=modules['acme_authority'];T=modules['acme_tools'];L=modules['acme_lifecycle']
    require(set(receipt)=={'scope','contract','result','toolInputsSha256','engineToolContext'}and receipt['scope']=='COMPANY_INITIAL_ACME_RENDER_V1')
    T.validate(tool_inputs,now=int(time.time()));require(receipt['toolInputsSha256']==sha(T.canonical(tool_inputs)))
    contract=A.validate(receipt['contract']);require(contract['phase']=='initial-issuance')
    result=receipt['result'];require(result['phase']=='initial-issuance'and result['inputSha256']==sha(A.canonical(contract)))
    require(result['actionSha256']==L.action(contract,parent_action=parent_action,operation=operation_id))
    state=result_cursor(operation_id,result)
    state_capture(modules['station'],L,data=data,state=state,contract=contract,key=key,certificate=certificate)
    value=dict(schemaVersion=1,scope=SCOPE,initialReceiptSha256=sha(receipt_raw),contract=contract,
        toolInputs=copy.deepcopy(tool_inputs),modules={n:pin(source_files[p])for n,p in MODULES.items()},
        mountSource=mount_source,cursor=state,keySha256=sha(key))
    return validate(value,modules)

def load(boot,read):
    require(boot['schemaVersion']==2);capsule=boot['acme'];loaded={};source=boot['dataDir']+'/company/source-releases/'+boot['releaseSha256']+'/source/'
    require(type(capsule)is dict and type(capsule.get('modules'))is dict and set(capsule['modules'])==set(MODULES))
    captures={}
    for name,path in MODULES.items():
        raw=read(source+path,131072);require(pin(raw)==capsule['modules'][name]);captures[name]=raw
    # Authenticate all captures before executing any of them.
    for name,raw in captures.items():
        if name in('storage_guard','acme_renewal'):continue
        m=ModuleType('retained_'+name);exec(compile(raw,'<retained '+name+'>','exec'),m.__dict__);loaded[name]=m
    validate(capsule,loaded,boot=boot);return loaded,captures

def advance(boot,*,state,certificate):
    require(boot['schemaVersion']==2);cursor(state)
    require(state['phase']=='renewal'and state['operation']!=boot['acme']['cursor']['operation'])
    changed=copy.deepcopy(boot);changed['inputs'][PUBLIC]=pin(certificate);changed['acme']['cursor']=copy.deepcopy(state)
    return changed

def child_records(folder,complete,*,read):
    """One fixed child, including uncertainty checks even after outer completion."""
    allowed={'intent.json','create-intent.json','created.json','start-intent.json','verified-output.json','complete.json',
        'storage-create-intent.json','loop-attach-intent.json','loop-attached.json','format-intent.json','mount-intent.json',
        'storage-ready.json','storage-close-intent.json','backing-unlink-intent.json','storage-closed.json'}
    folder=Path(folder);s=folder.lstat();require(stat.S_ISDIR(s.st_mode)and s.st_uid==s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o700)
    names=set()
    with os.scandir(folder)as entries:
        for entry in entries:
            info=entry.stat(follow_symlinks=False)
            require(len(names)<16 and entry.name in allowed and stat.S_ISREG(info.st_mode)
                and info.st_uid==info.st_gid==0 and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o400
                and 0<info.st_size<=131072);names.add(entry.name)
    require(names==allowed)
    result=decode(read(folder/'complete.json',131072));state=complete['acmeCursor'];cursor(state)
    require(state['phase']=='renewal'and state['operation']==complete['operation'].removeprefix('operation-')
        and result_cursor(state['operation'],result)==state)
    verified=decode(read(folder/'verified-output.json',131072));closed=decode(read(folder/'storage-closed.json',131072))
    require(verified['state']['sha256']==state['stateSha256']and verified['certificate']==result['certificate']
        and closed=={'stateExported':True,'backingRemoved':True})
    return state

class Retained:
    def __init__(self,refresh):
        self.refresh=refresh;self.boot=refresh.old;self.capsule=self.boot['acme'];self.state=None
        self.modules,self.sources=load(self.boot,refresh.acme_reader.read)
        self.key=refresh.acme_reader.read(refresh.data+'/'+KEY,65536);require(sha(self.key)==self.capsule['keySha256'])
        reader=type(refresh.held)(refresh.data)
        try:self.certificate=reader.read(refresh.data+'/'+PUBLIC,65536)
        finally:reader.close()
        require(pin(self.certificate)==self.boot['inputs'][PUBLIC])
        self.seed=state_capture(self.modules['station'],self.modules['acme_lifecycle'],data=refresh.data,
            state=self.capsule['cursor'],contract=self.capsule['contract'],key=self.key,certificate=self.certificate)
        A=self.modules['acme_authority'];self.dns={}
        for row in self.capsule['contract']['dnsInputs']:
            raw=refresh.acme_reader.read(refresh.data+'/'+row['path'],row['bytes']);require(pin(raw)=={k:row[k]for k in('bytes','sha256')})
            require(stat.S_IMODE(refresh.acme_reader.files[refresh.data+'/'+row['path']][4][2])==0o600);self.dns[row['path']]=raw
        source=refresh.data+'/company/source-releases/'+self.boot['releaseSha256']+'/source/'
        self.compose=refresh.acme_reader.read(source+'deploy/compose.yaml',131072)
        self.images=refresh.acme_reader.read(refresh.data+'/config/images.lock.json',1048576)
        self.installation=refresh.acme_reader.read(refresh.data+'/config/installation.json',65536)
        for key,raw in(('compose',self.compose),('images',self.images),('installation',self.installation)):
            require(pin(raw)==self.capsule['contract']['source'][key])
        require(A.configuration(refresh.cfg)==self.capsule['contract']['configuration'])
        initial=refresh.acme_reader.read(refresh.data+'/config/acme-issuance.json',131072)
        require(sha(initial)==self.capsule['initialReceiptSha256'])
        result=decode(self.modules['station'].read_protected(record_path(refresh.data,self.capsule['cursor'])+'/complete.json',131072))
        expiry=result['certificate']['notAfterEpoch'];require(type(expiry)in(int,float)and math.isfinite(expiry)and expiry>0)
        self.due=expiry<=time.time()+30*86400
        # A profile date is retained history, never a fresh eligibility assertion.
        self.tool_pin=sha(self.modules['acme_tools'].canonical(self.capsule['toolInputs']))
        refresh.held.check()

    @contextmanager
    def environment(self):
        r=self.refresh;m=self.modules;S,T,C,H=(m[n]for n in('station','acme_tools','acme_commands','infrastructure_host'))
        with ExitStack()as stack:
            # Retained installation history never substitutes for the current OS.
            raw=r.acme_reader.read('/usr/lib/os-release',16384);fields={}
            for line in raw.decode('utf-8').splitlines():
                if not line or line.startswith('#'):continue
                name,separator,value=line.partition('=');require(separator and name not in fields)
                if value.startswith('"'):require(value.endswith('"')and len(value)>=2);value=value[1:-1]
                fields[name]=value
            require(dict(osId=fields['ID'],versionId=fields['VERSION_ID'],architecture=os.uname().machine)==self.capsule['toolInputs']['platform'])
            host=stack.enter_context(H.HostContainment(S,data=r.data,root=r.root,mount_source=self.capsule['mountSource'],
                guard_raw=self.sources['storage_guard'],check_authority=r.check))
            class Inputs:
                def check(self):r.check()
            cls=C.retained_transport_class(m['infrastructure_transport'],T)
            def transport():return cls(Inputs(),self.boot['tools']['docker'],self.capsule['toolInputs'],expected_sha256=self.tool_pin)
            t=transport();stack.callback(t.close);t.preflight();host.verify(t)
            @contextmanager
            def abort():
                other=transport()
                try:other.preflight();host.verify(other);yield other
                finally:other.close()
            trust=r.acme_reader.read(TRUST,2*1024**2)
            yield t,host,abort,trust
            host.verify(t);r.check()

    def renew(self):
        r=self.refresh;require(r.operation is not None and self.state is None)
        if not self.due:return False
        require_native_qualification()
        m=self.modules;A=m['acme_authority'];op=r.operation.removeprefix('operation-');operation(op)
        with self.environment()as(t,host,abort,trust):
            def one(kind,value):
                answer=t.run('docker',['--host','unix:///run/docker.sock',kind,'inspect',value],timeout=30)
                require(answer.returncode==0);rows=decode(answer.stdout,1048576);require(type(rows)is list and len(rows)==1);return rows[0]
            row=one('image',self.capsule['contract']['image']['reference']);image={k:row[k]for k in('Id','Os','Architecture','RepoDigests','Config')}
            network=A.network_projection(one('network',self.boot['networkIds']['outbound']))
            require(network['Id']==self.boot['networkIds']['outbound'])
            contract=A.derive(release_sha256=self.boot['releaseSha256'],signed_files={'deploy/compose.yaml':self.compose},
                signed_configs={'images.lock.json':self.images},installation_raw=self.installation,
                dns_records=self.capsule['contract']['dnsInputs'],image_observation=image,phase='renewal',network_observation=network)
            expected=copy.deepcopy(self.capsule['contract']);expected.update(phase='renewal',network=contract['network']);require(contract==expected)
            folder=Path(r.data)/'company/boot-certificate-refresh'/r.operation/'acme'
            r.check();require(not os.path.lexists(folder));os.mkdir('acme',0o700,dir_fd=r.directory);os.fsync(r.directory)
            fd=os.open('acme',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=r.directory)
            try:
                identity=lambda info:tuple(getattr(info,n)for n in('st_dev','st_ino','st_mode','st_uid','st_gid'))
                bound=identity(os.fstat(fd));require(bound[3:]==(0,0)and stat.S_IMODE(bound[2])==0o700)
                def check():
                    r.check();require(identity(os.fstat(fd))==bound==identity(os.stat('acme',dir_fd=r.directory,follow_symlinks=False)))
                def unused():require(not os.listdir(fd)and not os.path.lexists(r.data+'/acme/op-'+op));check()
                def record(name,raw):
                    require(name in m['acme_io'].RECORDS and type(raw)is bytes and 0<len(raw)<=131072);check()
                    out=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400,dir_fd=fd)
                    try:
                        offset=0
                        while offset<len(raw):n=os.write(out,raw[offset:]);require(n>0);offset+=n
                        os.fchmod(out,0o400);os.fsync(out);require(os.pread(out,len(raw)+1,0)==raw);os.fsync(fd);check()
                    finally:os.close(out)
                parent=sha(b'company-retained-acme-renewal-v1:'+r.old_raw+b':'+r.operation.encode())
                result=m['acme_io'].execute(modules=m,contract=contract,transport=t,host=host,image_config=image['Config'],network=network,
                    data=r.data,operation=op,parent_action=parent,authority=r.check,abort_transport=abort,dns_inputs=self.dns,trust_bytes=trust,
                    record=record,assert_unused=unused,publish=lambda crt,key,proof,c:r.publish_public_acme(crt,key,proof),
                    seed=self.seed,prior_key=self.key,clock=time.monotonic,pause=time.sleep)
                self.state=result_cursor(op,result);require(self.state['phase']=='renewal');return True
            finally:os.close(fd)

    def confirm(self,certificate):
        """Fresh independent disk readback before the unit cursor can advance."""
        r=self.refresh;require(self.state is not None)
        reader=type(r.held)(r.data)
        try:
            child_records(record_path(r.data,self.state),dict(operation=r.operation,acmeCursor=self.state),read=reader.read)
            reader.check()
        finally:reader.close()
        state_capture(self.modules['station'],self.modules['acme_lifecycle'],data=r.data,state=self.state,
            contract=self.capsule['contract'],key=self.key,certificate=certificate)
        r.check()
