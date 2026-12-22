"""Exact Docker create/readback profile for the company ACME lifecycle.

This is a fixed command contract, not evidence that a selected image/daemon has
passed native qualification. No environment credential value enters arguments
or Docker's inspectable Config.Env: Lego reads an exact readonly dotenv file.
"""
import re

ENTRYPOINT='/lego'
TMPFS={'/tmp':'rw,noexec,nosuid,nodev,size=128m,mode=1777'}


def require(value):
    if not value:raise ValueError('ACME container differs from the admitted fixed profile')


def paths(data,operation,provider):
    require(type(data)is str and re.fullmatch(r'/[A-Za-z0-9._/-]+',data)and data.rstrip('/')==data
        and all(p not in('','.','..')for p in data.split('/')[1:]) and re.fullmatch('[a-f0-9]{32}',operation))
    root=data+'/acme/op-'+operation
    rows=[(root+'/mount/state','/acme',True),(root+'/inputs/dns.env','/run/secrets/dns.env',False)]
    if provider=='gcloud':rows.append((root+'/inputs/gcloud.json','/run/secrets/gcloud.json',False))
    return rows


def create(contract,argv,*,data,operation,effect):
    require(re.fullmatch('[a-f0-9]{64}',effect))
    name='doxentriq-acme-'+operation
    args=['container','create','--pull=never','--name',name,'--label','com.doxentriq.acme='+effect,
        '--label','com.doxentriq.acme.phase='+contract['phase'],'--log-driver=none','--restart=no',
        '--read-only','--user=10001:10001','--cap-drop=ALL','--security-opt=no-new-privileges',
        '--network='+contract['network']['id'],'--runtime=runc','--memory=256m','--memory-swap=256m',
        '--cpus=1','--pids-limit=64','--ulimit=nofile=256:256','--ulimit=core=0:0',
        '--tmpfs','/tmp:'+TMPFS['/tmp'],'--entrypoint',ENTRYPOINT]
    for source,target,writable in paths(data,operation,contract['configuration']['provider']):
        args+=['--volume',source+':'+target+(':rw'if writable else':ro')]
    return args+[contract['image']['reference'],*argv]


def inspect(value,contract,argv,*,data,operation,effect,image_config,state):
    require(type(value)is dict and re.fullmatch('[a-f0-9]{64}',value.get('Id',''))
        and value['Name']=='/doxentriq-acme-'+operation and value['Image']==contract['image']['id'])
    c,h,s=value['Config'],value['HostConfig'],value['State']
    require(c['Image']==contract['image']['reference']and c['User']=='10001:10001'and c['Cmd']==argv
        and c['Entrypoint']==[ENTRYPOINT]and not c.get('Tty')and not c.get('OpenStdin')and not c.get('StdinOnce'))
    # Image config is independently hash-bound by the input contract. A provider
    # credential or LEGO_* hook cannot be smuggled through an image environment.
    env=image_config.get('Env')or[]
    require(type(env)is list and all(type(v)is str and re.fullmatch(r'PATH=[A-Za-z0-9_/:.-]+',v)for v in env)
        and len(env)<=1 and(c.get('Env')or[])==env)
    # The release image declares EXPOSE 80; it is metadata, never a published
    # host port. Keep it exact while rejecting any actual port binding below.
    require(image_config.get('Entrypoint')==[ENTRYPOINT]and image_config.get('WorkingDir')=='/'
        and image_config.get('ExposedPorts')=={'80/tcp':{}})
    require(not c.get('Volumes')and c.get('ExposedPorts')==image_config['ExposedPorts']
        and c.get('WorkingDir')=='/'and not c.get('Healthcheck'))
    labels=dict(image_config.get('Labels')or{});labels.update({'com.doxentriq.acme':effect,'com.doxentriq.acme.phase':contract['phase']})
    require(c.get('Labels')==labels)
    require(h['Privileged']is False and h['ReadonlyRootfs']is True and h['NetworkMode']==contract['network']['id']
        and h['Runtime']=='runc'and h['Memory']==h['MemorySwap']==268435456 and h['NanoCpus']==1000000000 and h['PidsLimit']==64
        and h['CapDrop']==['ALL']and not h.get('CapAdd')and h['SecurityOpt']==['no-new-privileges']
        and h['RestartPolicy']=={'Name':'no','MaximumRetryCount':0}and h['LogConfig']=={'Type':'none','Config':{}})
    for name in('PidMode','UTSMode','UsernsMode','CgroupnsMode'):
        require(h.get(name)not in('host','container')and not str(h.get(name,'')).startswith('container:'))
    require(h.get('IpcMode')in('private','')and not h.get('AutoRemove')and not h.get('PublishAllPorts'))
    for name in('PortBindings','Devices','DeviceRequests','DeviceCgroupRules','VolumesFrom','Links','ExtraHosts','Dns',
            'DnsOptions','DnsSearch','GroupAdd','Sysctls','StorageOpt','LxcConf'):
        require(not h.get(name))
    require(not h.get('OomKillDisable')and h.get('OomScoreAdj',0)==0 and h.get('CpuShares',0)==0
        and not h.get('CpusetCpus')and not h.get('CpusetMems'))
    require(sorted(h.get('Ulimits')or[],key=lambda r:r['Name'])==[
        {'Name':'core','Soft':0,'Hard':0},{'Name':'nofile','Soft':256,'Hard':256}])
    wanted=paths(data,operation,contract['configuration']['provider'])
    require(h['Binds']==[source+':'+target+(':rw'if writable else':ro')for source,target,writable in wanted]
        and h['Tmpfs']==TMPFS)
    binds=[v for v in value['Mounts']if v['Type']=='bind'];other=[v for v in value['Mounts']if v['Type']!='bind']
    require(len(binds)==len(wanted)and{(v['Source'],v['Destination'],v['RW'])for v in binds}==set(wanted))
    require(len(other)<=1 and all(v['Type']=='tmpfs'and v['Destination']=='/tmp'and not v.get('Source')and v['RW']is True for v in other))
    networks=value['NetworkSettings']['Networks'];require(set(networks)=={contract['network']['name']}
        and networks[contract['network']['name']]['NetworkID']==contract['network']['id']
        and value['NetworkSettings'].get('Ports')in(None,{}, {'80/tcp':None}))
    require(s['OOMKilled']is False and not s['Error'])
    if state=='created':require(s['Status']=='created'and s['Pid']==0 and s['Running']is False)
    elif state=='exited-successfully':require(s['Status']=='exited'and s['Pid']==0 and s['Running']is False and s['ExitCode']==0)
    elif state=='owned-for-stop':require(s['Status']in('created','running','exited')and s['Paused']is False and s['Restarting']is False)
    else:raise ValueError('Unknown ACME profile readback phase')
    return value['Id']
