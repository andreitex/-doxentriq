"""Initial-issuance adapter wired only from the original company render parent.

Current company releases still refuse ACME at the earlier qualification gate.
This consumer has no CLI, arbitrary callback selection, or credential path input.
It preserves the same render journal and requires independent output readback.
"""
from contextlib import ExitStack,contextmanager
import json
import os
import re
import stat
import time

TRUST='/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem'
RECEIPT='config/acme-issuance.json'

def require(value):
    if not value:raise ValueError('Initial ACME output is unconfirmed; preserve the original render operation for IT review')

def write_effect(R,path,name,raw,allowed):
    require(re.fullmatch(r'/opt/autosoft-company/evidence/[a-f0-9]{32}/company-render/acme',path)
        and name in allowed and type(raw)is bytes and 0<len(raw)<=131072)
    with R.directory(path)as(parent,check):
        fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
        try:
            offset=0
            while offset<len(raw):count=os.write(fd,raw[offset:offset+65536]);require(count>0);offset+=count
            os.fchmod(fd,0o400);os.fsync(fd);s=os.fstat(fd)
            require(stat.S_ISREG(s.st_mode)and s.st_uid==s.st_gid==0 and s.st_nlink==1
                and stat.S_IMODE(s.st_mode)==0o400 and s.st_size==len(raw)and os.pread(fd,len(raw)+1,0)==raw)
            require((s.st_dev,s.st_ino)==tuple(getattr(os.stat(name,dir_fd=parent,follow_symlinks=False),k)for k in('st_dev','st_ino')))
            os.fsync(parent);check()
        finally:
            try:os.close(fd)
            except BaseException:R.UNKNOWN.append(fd);raise

def observations(transport,A,reference):
    def command(args):
        value=transport.run('docker',['--host','unix:///run/docker.sock',*args],timeout=30)
        require(value.returncode==0 and len(value.stdout)<=1048576 and len(value.stderr)<=1048576)
        rows=json.loads(value.stdout,object_pairs_hook=A.pairs);require(type(rows)is list and len(rows)==1);return rows[0]
    image=command(['image','inspect',reference])
    image={name:image[name]for name in('Id','Os','Architecture','RepoDigests','Config')}
    network=A.network_projection(command(['network','inspect','bridge']))
    return image,network

@contextmanager
def environment(modules,*,io,held,request,proof,authority,host_tool_binding,tool_inputs):
    S,A,T,U,I,H=(modules[n]for n in('station','acme_authority','acme_tools','acme_commands','infrastructure_policy','infrastructure_host'))
    require(callable(host_tool_binding));T.validate(tool_inputs,now=int(time.time()))
    with ExitStack()as stack:
        platform,check_platform=stack.enter_context(modules['infrastructure_worker'].held_platform(modules['configuration'],S))
        require(platform==tool_inputs['platform']and platform['osId']=='rocky')
        binding=host_tool_binding(modules,platform);I.tool_context(binding)
        host=stack.enter_context(H.HostContainment(S,data=request['dataDir'],root=request['dataDir']+'/company/host-releases/install-'+request['operationId'],
            mount_source=proof['mountSource'],guard_raw=held.files['scripts/storage-guard.sh'],check_authority=authority))
        def check():authority();check_platform();io.check()
        transport_type=U.transport_class(modules['infrastructure_transport'],T)
        transport=transport_type(io,I.tool_pins(binding)['docker'],tool_inputs,now=int(time.time()));stack.callback(transport.close)
        transport.preflight();host.verify(transport)
        @contextmanager
        def abort():
            # A poisoned normal command transport is never reset or reused.
            other=transport_type(io,I.tool_pins(binding)['docker'],tool_inputs,now=int(time.time()))
            try:other.preflight();host.verify(other);yield other
            finally:other.close()
        fd,info,trust_check=stack.enter_context(S.held_file(TRUST,2*1024**2))
        trust=os.pread(fd,info['st_size']+1,0);require(len(trust)==info['st_size'])
        def all_checks():check();trust_check();host.check()
        all_checks();yield transport,host,abort,trust,all_checks,binding
        all_checks();host.verify(transport)

def issue(modules,*,io,held,request,proof,authority,host_tool_binding,tool_inputs,parent_action,records_path):
    A,R=(modules[n]for n in('acme_authority','records'))
    require(io.cfg['certificate_mode']in A.PROVIDERS and io.readonly is False)
    operation=request['operationId'];require(records_path=='/opt/autosoft-company/evidence/'+operation+'/company-render/acme')
    with environment(modules,io=io,held=held,request=request,proof=proof,authority=authority,
            host_tool_binding=host_tool_binding,tool_inputs=tool_inputs)as(transport,host,abort,trust,check,binding):
        images=json.loads(held.configs['images.lock.json'],object_pairs_hook=A.pairs)
        image,network=observations(transport,A,images['lego']);inputs={};rows=[]
        names=[A.DNS_ENV]+([A.GOOGLE_KEY]if io.cfg['certificate_mode']=='gcloud'else[])
        for name in names:
            raw=io.read(io.data/name);s=io.stat(io.data/name)
            require(stat.S_ISREG(s.st_mode)and s.st_uid==s.st_gid==0 and stat.S_IMODE(s.st_mode)==0o600)
            inputs[name]=raw;rows.append(dict(path=name,bytes=len(raw),sha256=A.sha(raw),mode=0o600,uid=0,gid=0))
        contract=A.derive(release_sha256=request['releaseSha256'],signed_files=held.files,signed_configs=held.configs,
            installation_raw=io.read(io.data/'config/installation.json'),dns_records=rows,image_observation=image,
            phase='initial-issuance',network_observation=network)
        def unused():
            with R.directory(records_path)as(fd,recheck):require(not os.listdir(fd));recheck()
            require(not os.path.lexists(request['dataDir']+'/acme/op-'+operation));check()
        def record(name,raw):write_effect(R,records_path,name,raw,modules['acme_io'].RECORDS)
        def publish(certificate,key,verification,observed):
            require(observed==contract);check()
            require(not io.exists(io.data/'public-tls/server.key')and not io.exists(io.data/'public-tls/server.crt'))
            for name,raw in(('server.key',key),('server.crt',certificate)):
                path=io.data/('public-tls/'+name);io.write_bytes(path,raw);io.chmod(path,0o600);io.chown(path,10001,10001)
            check()
        result=modules['acme_io'].execute(modules=modules,contract=contract,transport=transport,host=host,
            image_config=image['Config'],network=network,data=request['dataDir'],operation=operation,parent_action=parent_action,
            authority=check,abort_transport=abort,dns_inputs=inputs,trust_bytes=trust,record=record,assert_unused=unused,publish=publish,
            clock=time.monotonic,pause=time.sleep)
        receipt=dict(scope='COMPANY_INITIAL_ACME_RENDER_V1',contract=contract,result=result,
            toolInputsSha256=A.sha(A.canonical(tool_inputs)),engineToolContext=modules['infrastructure_policy'].tool_context(binding))
        io.write(io.data/RECEIPT,receipt,mode=0o400);check();return receipt

def verify(modules,*,io,held,request,proof,authority,host_tool_binding,tool_inputs,parent_action,records_path):
    A,S,L=(modules[n]for n in('acme_authority','station','acme_lifecycle'))
    require(io.cfg['certificate_mode']in A.PROVIDERS and io.readonly is True)
    raw=io.read(io.data/RECEIPT);receipt=json.loads(raw,object_pairs_hook=A.pairs)
    require(set(receipt)=={'scope','contract','result','toolInputsSha256','engineToolContext'}
        and receipt['scope']=='COMPANY_INITIAL_ACME_RENDER_V1'
        and receipt['toolInputsSha256']==A.sha(A.canonical(tool_inputs)))
    contract=A.validate(receipt['contract']);result=receipt['result'];operation=request['operationId']
    require(contract['phase']=='initial-issuance'and result['phase']=='initial-issuance'
        and result['status']=='ACME_OUTPUT_VERIFIED'and result['nativeResourcesClosed']is True
        and result['actionSha256']==L.action(contract,parent_action=parent_action,operation=operation))
    require(S.read_protected(records_path+'/complete.json',131072)==A.canonical(result)
        and not os.path.lexists(records_path+'/uncertain.json')and not os.path.lexists(request['dataDir']+'/acme/op-'+operation+'/state.xfs'))
    with environment(modules,io=io,held=held,request=request,proof=proof,authority=authority,
            host_tool_binding=host_tool_binding,tool_inputs=tool_inputs)as(transport,host,abort,trust,check,binding):
        require(receipt['engineToolContext']==modules['infrastructure_policy'].tool_context(binding))
        image,network=observations(transport,A,contract['image']['reference'])
        rows=[]
        for row in contract['dnsInputs']:
            captured=io.read(io.data/row['path']);rows.append(dict(row,bytes=len(captured),sha256=A.sha(captured)))
        observed=A.derive(release_sha256=request['releaseSha256'],signed_files=held.files,signed_configs=held.configs,
            installation_raw=io.read(io.data/'config/installation.json'),dns_records=rows,image_observation=image,
            phase='initial-issuance',network_observation=network)
        require(observed==contract)
        answer=transport.run('docker',['--host','unix:///run/docker.sock','container','ls','--all','--no-trunc',
            '--filter','name=^/doxentriq-acme-'+operation+'$','--format','{{.ID}}'],timeout=30)
        require(answer.returncode==0 and not answer.stdout.strip())
        verification=modules['acme_certificates'].verify(io.read(io.data/'public-tls/server.crt'),
            io.read(io.data/'public-tls/server.key'),trust,contract['configuration']['domains'])
        require(verification==result['certificate']);check()
    return receipt

def verify_public_pair(modules,io):
    """Independent PKI readback used by later retained render verifiers too."""
    A,S=(modules[n]for n in('acme_authority','station'))
    receipt=json.loads(io.read(io.data/RECEIPT),object_pairs_hook=A.pairs)
    require(set(receipt)=={'scope','contract','result','toolInputsSha256','engineToolContext'}
        and receipt['scope']=='COMPANY_INITIAL_ACME_RENDER_V1')
    contract=A.validate(receipt['contract'])
    require(contract['phase']=='initial-issuance'and contract['configuration']==A.configuration(io.cfg)
        and contract['source']['installation']==A.pin(io.read(io.data/'config/installation.json'),65536)
        and contract['source']['images']==A.pin(io.read(io.data/'config/images.lock.json'),1048576))
    for row in contract['dnsInputs']:
        raw=io.read(io.data/row['path']);require(len(raw)==row['bytes']and A.sha(raw)==row['sha256'])
    with S.held_file(TRUST,2*1024**2)as(fd,info,check):
        trust=os.pread(fd,info['st_size']+1,0);require(len(trust)==info['st_size'])
        observed=modules['acme_certificates'].verify(io.read(io.data/'public-tls/server.crt'),
            io.read(io.data/'public-tls/server.key'),trust,contract['configuration']['domains'])
        check();io.check();require(observed==receipt['result']['certificate'])
    require(receipt['result']['status']=='ACME_OUTPUT_VERIFIED'and receipt['result']['nativeResourcesClosed']is True)
    return observed
