"""Start/stop only the exact retained platform containers at an ordinary boot.

The root-owned generated unit authenticates this code and its finite helpers.
It grants no installation, image pull, container creation, repair or update API.
Docker can restore the private dependencies independently. The public listener
must have automatic restart disabled so boot readiness controls its first start.
"""
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import time
from types import ModuleType

ORDER=('mysql','redis','rabbitmq','registry','keycloak','dependency-proxy','otel',
       'prometheus','loki','grafana','packager','broker','control','worker','caddy')
MODULES={'runtime':'company_boot_runtime.py','transport':'company_infrastructure_transport.py',
         'policy':'company_infrastructure_policy.py','private_probe':'company_infrastructure_probe.py',
         'public_probe':'company_public_probe.py'}
READS=('tls/ca.crt','public-tls/server.crt','secrets/runtime/redis-admin','secrets/runtime/registry-password')
UNIT='/etc/systemd/system/autosoft.service'
MARKER=b'# DOXENTRIQ_BOOT_BINDING='
PENDING='/company/boot-certificate-refresh/pending.json'


def require(value):
    if not value:raise ValueError('Platform boot state differs; preserve evidence and ask IT to reconcile it')


def canonical(v):return (json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n').encode('ascii')
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(v):require(type(v)is str and re.fullmatch('[a-f0-9]{64}',v)is not None);return v
def absolute(v):
    require(type(v)is str and 0<len(v)<=1024 and re.fullmatch(r'/[A-Za-z0-9_./-]+',v)is not None
        and all(p not in ('','.','..')for p in v.split('/')[1:]));return v


def validate(value):
    fields={'schemaVersion','dataDir','installRoot','releaseSha256','daemonId',
        'containers','networkIds','modules','tools','inputs','configuration'}
    require(type(value)is dict and type(value.get('schemaVersion'))is int and value['schemaVersion']in(1,2))
    require(set(value)==fields|({'acme'}if value['schemaVersion']==2 else set()))
    if value['schemaVersion']==2:
        acme=value['acme'];require(type(acme)is dict and set(acme)=={'schemaVersion','scope','initialReceiptSha256','contract',
            'toolInputs','modules','mountSource','cursor','keySha256'}and acme['scope']=='COMPANY_RETAINED_ACME_V1')
        require(type(acme['modules'])is dict and 'acme_renewal'in acme['modules'])
        row=acme['modules']['acme_renewal'];require(type(row)is dict and set(row)=={'bytes','sha256'}
            and type(row['bytes'])is int and 0<row['bytes']<=131072);digest(row['sha256'])
    data=absolute(value['dataDir']);root=absolute(value['installRoot']);digest(value['releaseSha256'])
    require(root.startswith(data+'/company/host-releases/install-')and re.fullmatch('[a-f0-9]{32}',root.rsplit('-',1)[1]))
    require(type(value['daemonId'])is str and 1<=len(value['daemonId'])<=128 and '\n'not in value['daemonId'])
    require(type(value['containers'])is dict and set(value['containers'])==set(ORDER))
    ids=[]
    for row in value['containers'].values():
        require(type(row)is dict and set(row)=={'id','imageId','stamp'})
        ids.append(digest(row['id']));digest(row['stamp']);require(re.fullmatch('sha256:[a-f0-9]{64}',row['imageId']))
    require(len(set(ids))==15 and type(value['networkIds'])is dict and set(value['networkIds'])=={
        'edge','database','cache','queue','identity','runtime','artifact','observability','outbound','ingress','dependency'})
    for key,v in value['networkIds'].items():require(re.fullmatch('[a-z]+',key));digest(v)
    require(type(value['modules'])is dict and set(value['modules'])==set(MODULES))
    require(type(value['tools'])is dict and set(value['tools'])=={'docker','compose'})
    for key,row in value['modules'].items():
        require(set(row)=={'bytes','sha256'}and type(row['bytes'])is int and 0<row['bytes']<=131072);digest(row['sha256'])
    for row in value['tools'].values():
        require(set(row)=={'path','bytes','sha256'}and type(row['bytes'])is int and 0<row['bytes']<=256*1024**2)
        absolute(row['path']);digest(row['sha256'])
    require(type(value['inputs'])is dict and set(value['inputs'])==set(READS))
    for row in value['inputs'].values():
        require(set(row)=={'bytes','sha256'}and type(row['bytes'])is int and 0<row['bytes']<=65536);digest(row['sha256'])
    cfg=value['configuration'];require(type(cfg)is dict and set(cfg)=={'admin_origin','auth_origin','apps_base_url'})
    from urllib.parse import urlsplit
    for url in cfg.values():
        require(type(url)is str and len(url)<=2048 and url.isascii()and all(ord(c)>32 for c in url));parsed=urlsplit(url)
        require(parsed.scheme=='https'and parsed.hostname and not parsed.username and not parsed.password
            and parsed.path in ('','/')and not parsed.query and not parsed.fragment and parsed.port in(None,443))
    require(len(canonical(value))<=16384);return value


def mount_name(data):
    name=(absolute(data)+'/runtime/builds').lstrip('/').replace('-',r'\x2d').replace('/','-')
    if name.startswith('.'):name=r'\x2e'+name[1:]
    return name+'.mount'


def unit(value):
    validate(value);data=value['dataDir'];root=value['installRoot'];mount=mount_name(data)
    return MARKER+base64.b64encode(canonical(value))+b'\n'+(
        '[Unit]\nDescription=Doxentriq retained platform boot orchestration\n'
        'Requires=docker.service autosoft-quota.service '+mount+'\n'
        'After=docker.service network-online.target autosoft-quota.service '+mount+'\n'
        'RequiresMountsFor='+data+'\n[Service]\nType=oneshot\nRemainAfterExit=yes\n'
        'ExecStart=/bin/bash '+root+'/scripts/autosoft.sh boot-start\n'
        'ExecStop=/bin/bash '+root+'/scripts/autosoft.sh boot-stop\n'
        'TimeoutStartSec=1800\nTimeoutStopSec=600\n[Install]\nWantedBy=multi-user.target\n').encode('ascii')


def build_mount_unit(data):
    absolute(data)
    return ('[Unit]\nDescription=Bounded ephemeral generated build workspace\nRequiresMountsFor='+data+
        '\nBefore=docker.service\n[Mount]\nWhat=tmpfs\nWhere='+data+'/runtime/builds\nType=tmpfs\n'
        'Options=size=2G,mode=0700,uid=10001,gid=10001,nosuid,nodev\n[Install]\nWantedBy=multi-user.target\n').encode('ascii')


def stamp(row):
    """Immutable container inputs; IP addresses/PIDs/health legitimately change."""
    value={key:row[key]for key in('Config','HostConfig','Mounts')}
    value['networks']={name:r['NetworkID']for name,r in row['NetworkSettings']['Networks'].items()}
    return sha(canonical(value))


def require_guarded_ingress(row):
    restart=row['HostConfig'].get('RestartPolicy')
    require(restart==dict(Name='no',MaximumRetryCount=0)and type(restart['MaximumRetryCount'])is int)


def binding(P,component,rows,*,data,root,release,cfg,tool_pins,source_files,io,acme=None):
    require(set(rows)==set(ORDER)and set(component['containerIds'])==set(ORDER))
    require_guarded_ingress(rows['caddy'])
    modules={}
    for name,file in MODULES.items():
        raw=source_files['deploy/installer/'+file];modules[name]=dict(bytes=len(raw),sha256=sha(raw))
    inputs={}
    for name in READS:
        raw=io.read(name);inputs[name]=dict(bytes=len(raw),sha256=sha(raw))
    containers={name:dict(id=component['containerIds'][name],imageId=component['imageIds'][name],stamp=stamp(rows[name]))for name in ORDER}
    require(all(rows[n]['Id']==containers[n]['id']and rows[n]['Image']==containers[n]['imageId']for n in ORDER))
    value=dict(schemaVersion=1,dataDir=data,installRoot=root,releaseSha256=release,daemonId=component['daemonId'],
        containers=containers,networkIds=component['networkIds'],modules=modules,tools=tool_pins,inputs=inputs,
        configuration={n:cfg[n]for n in('admin_origin','auth_origin','apps_base_url')})
    if acme is not None:value.update(schemaVersion=2,acme=acme)
    return validate(value)


def docker(io,transport,args,deadline,timeout=30,clock=time.monotonic):
    io.check();require(clock()<deadline)
    result=transport.run('docker',['--host','unix:///run/docker.sock',*args],timeout=min(timeout,max(.001,deadline-clock())))
    require(result.returncode==0);io.check();return result.stdout


def observe(value,io,transport,*,mode='boot-start',deadline,clock=time.monotonic):
    """Read exact retained identities without starting or stopping anything."""
    validate(value);require(mode in('boot-start','boot-stop'))
    def one(kind,key):
        rows=json.loads(docker(io,transport,[kind,'inspect',key],deadline,clock=clock));require(type(rows)is list and len(rows)==1);return rows[0]
    info=json.loads(docker(io,transport,['info','--format','{{json .}}'],deadline,clock=clock))
    require(info['ID']==value['daemonId']and info['DockerRootDir']==value['dataDir']+'/docker')
    ids=docker(io,transport,['container','ls','--all','--no-trunc','--quiet','--filter','label=com.docker.compose.project=autosoft'],deadline,clock=clock).decode().splitlines()
    require(len(ids)==15 and set(ids)=={r['id']for r in value['containers'].values()});rows={}
    for name in ORDER:
        expected=value['containers'][name];row=one('container',expected['id']);labels=row['Config']['Labels']
        require(row['Id']==expected['id']and row['Image']==expected['imageId']and stamp(row)==expected['stamp']
            and labels['com.docker.compose.project']=='autosoft'and labels['com.docker.compose.service']==name)
        allowed=('running','exited','created','restarting')if mode=='boot-stop'else('running','exited','created')
        require(row['State']['Status']in allowed and not row['State'].get('Dead')and(mode=='boot-stop'or not row['State'].get('Restarting')))
        require(one('image',expected['imageId'])['Id']==expected['imageId']);rows[name]=row
    return rows


def _ingress_run(row):
    """A retained container ID can be reused by a later start of that container."""
    require_guarded_ingress(row)
    state=row['State'];started=state.get('StartedAt');pid=state.get('Pid')
    require(state['Status']=='running'and state['Running']is True and not state.get('Restarting')
        and not state.get('Dead')and type(pid)is int and pid>0
        and type(started)is str and 0<len(started)<=64 and not started.startswith('0001-'))
    return started,pid


def _close_failed_ingress(binding,io,transport,run,deadline,clock):
    """One bounded stop, only after fresh retained-authority and run checks."""
    require(run is not None)
    value=json.loads(binding);identifier=value['containers']['caddy']['id']
    def current():
        return observe(value,io,transport,deadline=deadline,clock=clock)['caddy']
    row=current()
    if row['State']['Status']!='exited':
        require(_ingress_run(row)==run)
        # The full inventory ends with an image lookup. Check the process
        # again as the last Docker read before the only permitted stop.
        rows=json.loads(docker(io,transport,['container','inspect',identifier],deadline,clock=clock))
        require(type(rows)is list and len(rows)==1 and rows[0]['Id']==identifier
            and rows[0]['Image']==row['Image']and stamp(rows[0])==value['containers']['caddy']['stamp']
            and _ingress_run(rows[0])==run)
        reply=docker(io,transport,['container','stop','--time','20',identifier],deadline,35,clock)
        require(reply.decode().strip()==identifier)
        row=current()
    state=row['State']
    require(state['Status']=='exited'and state['Running']is False and state.get('StartedAt')==run[0])


def operate(mode,value,io,transport,probe,*,clock=time.monotonic,sleep=time.sleep):
    """Finite injected algorithm; native adapters are authenticated by entry()."""
    validate(value);require(mode in('boot-start','boot-stop'));deadline=clock()+(1700 if mode=='boot-start'else 500)
    def call(args,timeout=30):return docker(io,transport,args,deadline,timeout,clock)
    def one(kind,key):
        rows=json.loads(call([kind,'inspect',key]));require(type(rows)is list and len(rows)==1);return rows[0]
    def observed():return observe(value,io,transport,mode=mode,deadline=deadline,clock=clock)
    rows=observed();ready=[]
    if mode=='boot-start':
        require_guarded_ingress(rows['caddy'])
        # A repeated start of an already live installation must not open up
        # unhealthy services behind a listener that is already accepting traffic.
        if rows['caddy']['State']['Status']=='running':
            require(all(rows[n]['State']['Status']=='running'and
                probe.ready(n,rows[n],deadline=min(deadline,clock()+8))for n in ORDER))
            return dict(scope='EXACT_RETAINED_PLATFORM_BOOT_CONTROL',mode=mode,containers=15,created=False,pulled=False,
                gracefulOrderVerified=False,abnormalBootIngressIsolation=False)
    for name in (ORDER if mode=='boot-start'else tuple(reversed(ORDER))):
        io.check();rows=observed()
        if mode=='boot-start':
            require(rows['caddy']['State']['Status']in ('created','exited')and rows['caddy']['State']['Running']is False)
            require(all(rows[n]['State']['Status']=='running'and
                probe.ready(n,rows[n],deadline=min(deadline,clock()+8))for n in ready))
            identifier=value['containers'][name]['id'];started_ingress=False;run=None
            if name=='caddy':
                # Dependency probes take time. Do not adopt a listener started
                # by another operator while those checks were in progress.
                before=observed()['caddy']['State']
                require(before['Status']in ('created','exited')and before['Running']is False
                    and before.get('StartedAt')==rows[name]['State'].get('StartedAt'))
                binding=canonical(value)
            try:
                # Docker may already have restored a dependency. Wait for its
                # readiness without issuing a second start against that container.
                if rows[name]['State']['Status']!='running':
                    require(call(['container','start',identifier],60).decode().strip()==identifier)
                    started_ingress=name=='caddy'
                until=min(deadline,clock()+150)
                while True:
                    require(clock()<until);row=one('container',identifier)
                    require(row['Id']==identifier and row['Image']==value['containers'][name]['imageId']and stamp(row)==value['containers'][name]['stamp'])
                    if started_ingress:
                        current=_ingress_run(row)
                        require(current[0]!=before.get('StartedAt')and(run is None or run==current))
                        run=current
                    require(not row['State'].get('Dead')and(row['State'].get('Health')or{}).get('Status')!='unhealthy')
                    if row['State']['Status']=='running'and probe.ready(name,row,deadline=min(until,clock()+8)):break
                    sleep(min(1,max(0,until-clock())))
                ready.append(name)
                if started_ingress:
                    rows=observed();require(_ingress_run(rows['caddy'])==run)
                    require(all(rows[n]['State']['Status']=='running'and
                        probe.ready(n,rows[n],deadline=min(deadline,clock()+8))for n in ORDER))
            except BaseException as failure:
                if name=='caddy':
                    # A lost start reply can still mean an open listener.
                    # Only stop a process identified after an acknowledged start.
                    note='Caddy shutdown is unconfirmed. HTTPS may still be public. Ask IT to inspect the listener before retrying.'
                    if started_ingress and run is not None:
                        try:
                            # The enclosing held environment expires at 1750s.
                            _close_failed_ingress(binding,io,transport,run,min(clock()+45,deadline+45),clock)
                        except BaseException:
                            pass  # Keep the unconfirmed warning and original failure.
                        else:
                            note='The Caddy container started by this attempt is confirmed stopped.'
                    try:
                        if hasattr(failure,'add_note'):failure.add_note(note)
                        else:print(note,file=sys.stderr)
                    except Exception:pass  # Diagnostics must not replace the original failure.
                raise
        else:
            # A never-started or already stopped recorded container needs no
            # shutdown command; neither state is evidence that it once ran.
            if rows[name]['State']['Status']in('created','exited'):continue
            identifier=value['containers'][name]['id'];require(call(['container','stop','--time','20',identifier],35).decode().strip()==identifier)
            require(one('container',identifier)['State']['Status']=='exited')
    if mode=='boot-stop':require(all(r['State']['Status']in('exited','created')for r in observed().values()))
    return dict(scope='EXACT_RETAINED_PLATFORM_BOOT_CONTROL',mode=mode,containers=15,created=False,pulled=False,
        gracefulOrderVerified=True,abnormalBootIngressIsolation=False)


@contextmanager
def environment(value,read_held,check_held,*,readiness=True):
    """Only authenticated callers supply the already-held canonical binding."""
    validate(value);source=value['dataDir']+'/company/source-releases/'+value['releaseSha256']+'/source'
    loaded={}
    for name,file in MODULES.items():
        raw=read_held(source+'/deploy/installer/'+file,131072);pin=value['modules'][name]
        require(len(raw)==pin['bytes']and sha(raw)==pin['sha256'])
        if name=='runtime':continue
        mod=ModuleType('doxentriq_boot_'+name);exec(compile(raw,'<authenticated boot '+name+'>','exec'),mod.__dict__);loaded[name]=mod
    captured={}
    for name,pin in (value['inputs'].items()if readiness else()):
        raw=read_held(value['dataDir']+'/'+name,65536);require(len(raw)==pin['bytes']and sha(raw)==pin['sha256']);captured[name]=raw
    class Inputs:
        deadline=time.monotonic()+1750
        def check(self):check_held();require(time.monotonic()<self.deadline)
        def read(self,name):self.check();require(name in captured);return captured[name]
    io=Inputs();transport=loaded['transport'].NativeTransport(io,value['tools'])
    try:
        transport.preflight()
        probe=loaded['public_probe'].readiness(loaded['policy'],loaded['private_probe'])(io,transport,value['configuration'])if readiness else None
        yield io,transport,probe
        io.check()
    finally:transport.close()


def entry(mode,value,read_held,check_held):
    """Stopping needs no mutable TLS/password input; exact authority still holds."""
    require(mode in('boot-start','boot-stop'))
    if mode=='boot-start':
        child_check=None
        if value['schemaVersion']==2:
            row=value['acme']['modules']['acme_renewal']
            raw=read_held(value['dataDir']+'/company/source-releases/'+value['releaseSha256']+'/source/deploy/installer/company_acme_renewal.py',131072)
            require(dict(bytes=len(raw),sha256=sha(raw))==row)
            helper=ModuleType('boot_acme_records');exec(compile(raw,'<authenticated boot ACME records>','exec'),helper.__dict__)
            child_check=helper.child_records
        renewal_records_clear(value['dataDir'],child_check=child_check)
    with environment(value,read_held,check_held,readiness=mode=='boot-start')as(io,transport,probe):
        return operate(mode,value,io,transport,probe)


def renewal_records_clear(data,*,child_check=None):
    """A durable completion cannot hide an uncertainty marker after final fsync."""
    ledger=Path(data)/'company/boot-certificate-refresh'
    require(not os.path.lexists(str(ledger/'pending.json')))
    if not os.path.lexists(ledger):return
    for path in(ledger,*ledger.parents):
        info=path.lstat();require(stat.S_ISDIR(info.st_mode)and info.st_uid==info.st_gid==0 and not info.st_mode&0o022)
    names=[];deadline=time.monotonic()+15;total=0
    with os.scandir(ledger)as entries:
        for entry in entries:
            require(len(names)<4096 and re.fullmatch('operation-[a-f0-9]{32}',entry.name));names.append(entry.name)
    services=('mysql','redis','rabbitmq','keycloak','registry','control','broker','packager','prometheus','loki','grafana','otel')
    allowed={'original-unit.txt','intent.json','verification.json','replacement-intent.json','complete.json',
        'public-extensions.cnf','public.csr','public.crt','public-previous.crt','certificate-replacement-intent.json'}
    for service in services:allowed.update({service+'-previous.crt',service+'-extensions.cnf',service+'.csr',service+'.crt',service+'-replacement-intent.json'})
    for number in range(1,14):allowed.update({f'{number:03d}-restart-intent.json',f'{number:03d}-restart-returned.json'})
    def identity(s):return tuple(getattr(s,k)for k in('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns'))
    def pairs(rows):
        result={}
        for key,value in rows:require(key not in result);result[key]=value
        return result
    def read(path,maximum,mode=0o400):
        nonlocal total
        require(time.monotonic()<deadline);before=identity(Path(path).lstat())
        require(stat.S_ISREG(before[2])and stat.S_IMODE(before[2])==mode and before[3:6]==(0,0,1)and 0<before[6]<=maximum)
        total+=before[6];require(total<=16*1024**2)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            require(identity(os.fstat(fd))==before);raw=os.read(fd,before[6]+1)
            require(len(raw)==before[6]and identity(os.fstat(fd))==before==identity(Path(path).lstat()));return raw
        finally:os.close(fd)
    for operation in names:
        require(time.monotonic()<deadline);directory=ledger/operation;info=directory.lstat()
        require(stat.S_ISDIR(info.st_mode)and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700)
        members=set();child=False
        with os.scandir(directory)as entries:
            for entry in entries:
                if entry.name=='acme':
                    require(not child and callable(child_check)and entry.is_dir(follow_symlinks=False));child=True;continue
                require(len(members)<128 and entry.name in allowed and entry.is_file(follow_symlinks=False));members.add(entry.name)
        require({'original-unit.txt','intent.json','verification.json','replacement-intent.json','complete.json'}<=members)
        raw=read(directory/'complete.json',4096,0o600)
        complete=json.loads(raw,object_pairs_hook=pairs)
        require(complete['operation']==operation and complete['status']=='CERTIFICATE_BOOT_BINDING_REFRESH_CONFIRMED')
        require(child is ('acmeCursor'in complete))
        if child:child_check(directory/'acme',complete,read=read)
