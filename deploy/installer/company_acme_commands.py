"""Finite admitted Docker/storage command adapter for a single ACME operation.

Only the packaged producer wires the bounded pinned transport, held host
containment and data capabilities. This module has no request/CLI entry point.
It cannot qualify an image or enable the currently refused ACME renderer.
"""
import copy
import errno
import json
import os
import re
import stat
import time

LABEL=b'system_u:object_r:container_file_t:s0'

def require(value):
    if not value:raise ValueError('ACME native state is unconfirmed; preserve the operation for IT review')

def object_data(raw):
    def unique(rows):
        value={}
        for key,item in rows:require(key not in value);value[key]=item
        return value
    require(type(raw)is bytes and 0<len(raw)<=1048576)
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:require(False))

def transport_class(base,tools):
    """Use the already bounded runner, with only four fixed additional roles.

    The producer owns this subclass and its authenticated profile projection.
    No request value changes the executable set, paths, modes or subprocess API.
    """
    class AcmeTransport(base.NativeTransport):
        allowed={'docker':{'/usr/bin/docker'},**{role:{row[0]}for role,row in tools.ROLES.items()}}
        def __init__(self,io,docker_pin,tool_inputs,*,now):
            tools.validate(tool_inputs,now=now)
            self.expected_modes={'docker':0o755,**{role:row['mode']for role,row in tool_inputs['tools'].items()}}
            pins={'docker':dict(docker_pin),**{role:{k:row[k]for k in('path','bytes','sha256')}
                for role,row in tool_inputs['tools'].items()}}
            super().__init__(io,pins)
        def check(self):
            super().check()
            require(set(self.tools)==set(self.expected_modes))
            for name,(fd,before)in self.tools.items():require(stat.S_IMODE(os.fstat(fd).st_mode)==self.expected_modes[name])
    return AcmeTransport

def retained_transport_class(base,tools):
    """Installed unit authority only; original evidence dates are not renewed."""
    class RetainedTransport(base.NativeTransport):
        allowed={'docker':{'/usr/bin/docker'},**{role:{row[0]}for role,row in tools.ROLES.items()}}
        def __init__(self,io,docker_pin,tool_inputs,*,expected_sha256):
            tools.validate(tool_inputs)
            require(tools.sha(tools.canonical(tool_inputs))==expected_sha256)
            self.expected_modes={'docker':0o755,**{role:row['mode']for role,row in tool_inputs['tools'].items()}}
            super().__init__(io,{'docker':dict(docker_pin),**{role:{k:row[k]for k in('path','bytes','sha256')}
                for role,row in tool_inputs['tools'].items()}})
        def check(self):
            super().check();require(set(self.tools)==set(self.expected_modes))
            for name,(fd,before)in self.tools.items():require(stat.S_IMODE(os.fstat(fd).st_mode)==self.expected_modes[name])
    return RetainedTransport

class Commands:
    def __init__(self,*,transport,host,authority,profile,storage,contract,image_config,network,
                 data,operation,argv,check_authority,abort_transport,clock=time.monotonic,pause=time.sleep):
        authority.validate(contract);require(re.fullmatch('[a-f0-9]{32}',operation))
        require(authority.sha(authority.canonical(image_config))==contract['image']['configSha256'])
        require(authority.network(contract['phase'],network)==contract['network'])
        self.transport=transport;self.host=host;self.authority=authority;self.profile=profile;self.storage=storage
        self.contract=copy.deepcopy(contract);self.image_config=copy.deepcopy(image_config);self.network=copy.deepcopy(network)
        self.data=data;self.operation=operation;self.external_check=check_authority;self.abort_transport=abort_transport
        self.clock=clock;self.pause=pause;self.effect=None;self.identifier=None;self.started=False;self.removed=False
        self.loop=None;self.storage_step='unused';self.deadline=clock()+600
        require(type(argv)is list and 0<len(argv)<=40 and all(type(v)is str and 0<len(v)<=2048 and '\0'not in v for v in argv))
        self.path=data+'/acme/op-'+operation;self.argv=list(argv)

    def check(self):
        require(self.clock()<self.deadline);self.external_check();self.host.check();self.transport.check()

    def _docker(self,args,*,transport=None,timeout=30):
        # Failure reconciliation has its own short transport deadline; all
        # ordinary operations share the one finite lifecycle deadline.
        if transport is None:require(self.clock()<self.deadline);timeout=min(timeout,max(.001,self.deadline-self.clock()))
        self.external_check();self.host.check()
        selected=self.transport if transport is None else transport
        result=selected.run('docker',['--host','unix:///run/docker.sock',*args],timeout=timeout)
        require(result.returncode==0 and type(result.stdout)is bytes and len(result.stdout)<=1048576
            and type(result.stderr)is bytes and len(result.stderr)<=1048576)
        self.external_check();self.host.check();return result.stdout

    def _network(self):
        rows=object_data(self._docker(['network','inspect',self.contract['network']['id']]))
        require(type(rows)is list and len(rows)==1);row=rows[0]
        selected=self.authority.network_projection(row)
        expected=copy.deepcopy(self.network)
        # The dynamic endpoint created by this exact operation may be present;
        # existing endpoints and every bridge/IPAM/config field remain exact.
        current=selected['Containers'];require(type(current)is dict)
        if self.identifier in current:
            own=current.pop(self.identifier)
            require(type(own)is dict and own.get('Name')=='doxentriq-acme-'+self.operation)
        require(selected==expected)

    def admit(self,contract,effect):
        require(self.effect is None and contract==self.contract and re.fullmatch('[a-f0-9]{64}',effect))
        self.check();self.effect=effect;self._network()
        rows=object_data(self._docker(['image','inspect',contract['image']['reference']]))
        require(type(rows)is list and len(rows)==1);image=rows[0]
        require(image['Id']==contract['image']['id']and image['Os']=='linux'and image['Architecture']=='amd64'
            and image['Config']==self.image_config)
        require(type(image['RepoDigests'])is list and self.authority.reference(contract['image']['reference'])
            in[self.authority.reference(v)for v in image['RepoDigests']])
        require(self._docker(['container','ls','--all','--no-trunc','--filter',
            'name=^/doxentriq-acme-'+self.operation+'$','--format','{{.ID}}']).strip()==b'')

    def create(self,contract,storage,effect):
        require(contract==self.contract and effect==self.effect and self.identifier is None and not self.started
            and storage['path']==self.path+'/mount/state'and storage['backingBytes']==self.storage.SIZE)
        self.check();self._network()
        args=self.profile.create(contract,self.argv,data=self.data,operation=self.operation,effect=effect)
        raw=self._docker(args);require(re.fullmatch(b'[a-f0-9]{64}\n',raw))
        self.identifier=raw.decode().strip();return self.identifier

    def inspect(self,identifier,contract,storage,effect,*,state,transport=None):
        require(identifier==self.identifier and contract==self.contract and effect==self.effect and not self.removed)
        rows=object_data(self._docker(['container','inspect',identifier],transport=transport))
        require(type(rows)is list and len(rows)==1)
        self.profile.inspect(rows[0],contract,self.argv,data=self.data,operation=self.operation,
            effect=effect,image_config=self.image_config,state=state)
        return rows[0]

    def start_once(self,identifier,*,maximum_seconds):
        require(identifier==self.identifier and not self.started and maximum_seconds==600)
        self.check();self.started=True
        raw=self._docker(['container','start',identifier]);require(raw.decode().strip()==identifier)
        deadline=min(self.deadline,self.clock()+maximum_seconds)
        while True:
            require(self.clock()<deadline);self.check();self._network()
            row=self.inspect(identifier,self.contract,None,self.effect,state='owned-for-stop')
            if row['State']['Status']=='exited':
                require(row['State']['ExitCode']==0);return
            require(row['State']['Status']=='running');self.pause(min(0.25,max(0,deadline-self.clock())))

    def remove_stopped(self,identifier,contract,storage,effect):
        self.inspect(identifier,contract,storage,effect,state='exited-successfully');self._network()
        require(self._docker(['container','rm',identifier]).decode().strip()==identifier)
        require(not self._docker(['container','ls','--all','--quiet','--no-trunc','--filter','id='+identifier]).strip())
        self.removed=True;self._network()

    def stop_owned_on_failure(self,identifier,contract,effect):
        # A poisoned command transport is never reset. The trusted factory may
        # open a separate exact pinned transport for this one owned stop only.
        require(identifier==self.identifier and self.started and not self.removed)
        with self.abort_transport()as transport:
            row=self.inspect(identifier,contract,None,effect,state='owned-for-stop',transport=transport)
            if row['State']['Status']=='running':
                require(self._docker(['container','stop','--timeout','5',identifier],transport=transport,timeout=15).decode().strip()==identifier)
                row=self.inspect(identifier,contract,None,effect,state='owned-for-stop',transport=transport)
            require(row['State']['Status']in('created','exited')and row['State']['Pid']==0 and row['State']['Running']is False)
        return True

    def run_storage(self,name,args,timeout):
        require(self.effect is not None and type(timeout)is int and 0<timeout<=60);self.check()
        if self.storage_step=='unused':
            require(name=='losetup'and args==['--find','--show','--nooverlap','--sizelimit',str(self.storage.SIZE),'--',self.path+'/state.xfs'])
            next_step='attached'
        elif self.storage_step=='attached':
            require(name=='mkfs.xfs'and args==['-f','-q','-m','crc=1,finobt=1,reflink=0','-n','ftype=1',self.loop]);next_step='formatted'
        elif self.storage_step=='formatted':
            require(name=='mount'and args==['-t','xfs','-o','rw,nodev,nosuid,noexec','--',self.loop,self.path+'/mount']);next_step='mounted'
        elif self.storage_step=='mounted':
            require(self.removed and name=='umount'and args==['--',self.path+'/mount']);next_step='unmounted'
        elif self.storage_step=='unmounted':
            require(name=='losetup'and args==['--detach',self.loop]);next_step='detached'
        else:raise ValueError('ACME storage effect cannot be replayed')
        # Spend the command before invocation; even a lost result cannot replay.
        self.storage_step='uncertain'
        result=self.transport.run(name,args,timeout=timeout)
        require(result.returncode==0 and len(result.stdout)<=65536 and len(result.stderr)<=65536)
        if next_step=='attached':
            require(re.fullmatch(b'/dev/loop[0-9]{1,5}\n',result.stdout));self.loop=result.stdout.decode().strip()
        self.storage_step=next_step;self.check();return result.stdout

    def mount_proof(self,path,loop,backing_identity,size):
        require(path==self.path+'/mount'and loop==self.loop and size==self.storage.SIZE);self.check()
        pidfd,daemon_path,cmdline,executable=self.host.processes['docker.service']
        device=os.stat(path,follow_symlinks=False).st_dev
        own=self.storage.mount_record(self.host._read_kernel('/proc/self/mountinfo',8*1024**2),path,loop,device)
        daemon=self.storage.mount_record(self.host._read_kernel(daemon_path+'/mountinfo',8*1024**2),path,loop,device)
        require({k:v for k,v in own.items()if k not in('mountId','parentId')}==
                {k:v for k,v in daemon.items()if k not in('mountId','parentId')})
        self.check();return dict(worker=own,daemon=daemon,backingDevice=backing_identity[0],backingInode=backing_identity[1],bytes=size)

    def mount_absent(self,path,loop):
        require(path==self.path+'/mount'and loop==self.loop);self.check()
        daemon_path=self.host.processes['docker.service'][1]
        for table in ('/proc/self/mountinfo',daemon_path+'/mountinfo'):
            raw=self.host._read_kernel(table,8*1024**2)
            # Operation paths have the existing simple no-space data grammar.
            require(all(len(row.split())>=6 and row.split()[4]!=path for row in raw.decode('ascii').splitlines()))
        self.check();return True

    def loop_absent(self,loop,backing_identity):
        import fcntl
        require(loop==self.loop and self.storage_step=='detached');self.check()
        fd=os.open(loop,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        try:
            observed=os.fstat(fd);require(stat.S_ISBLK(observed.st_mode)and observed.st_uid==observed.st_gid==0
                and os.major(observed.st_rdev)==7 and os.minor(observed.st_rdev)==int(loop[9:]))
            try:fcntl.ioctl(fd,0x4C05,bytes(232))
            except OSError as error:require(error.errno==errno.ENXIO)
            else:raise ValueError('Loop device is still associated; retain the image')
        finally:os.close(fd)
        self.check();return True

    def label_storage(self,path):
        require(path==self.path+'/mount/state'and self.storage_step=='mounted');self.check()
        fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            root=os.fstat(fd);require(root.st_uid==root.st_gid==10001 and stat.S_IMODE(root.st_mode)==0o700)
            count=0
            for directory,dirs,files,opened in os.fwalk(path,follow_symlinks=False):
                self.check();count+=1+len(files);require(count<=512)
                current=os.fstat(opened);require(stat.S_ISDIR(current.st_mode)and current.st_dev==root.st_dev
                    and current.st_uid==current.st_gid==10001 and stat.S_IMODE(current.st_mode)==0o700)
                for name in dirs:
                    child=os.stat(name,dir_fd=opened,follow_symlinks=False)
                    require(stat.S_ISDIR(child.st_mode)and child.st_dev==root.st_dev and child.st_uid==child.st_gid==10001
                        and stat.S_IMODE(child.st_mode)==0o700)
                if self.transport.selinux:
                    os.setxattr(opened,'security.selinux',LABEL)
                    require(os.getxattr(opened,'security.selinux').rstrip(b'\0')==LABEL)
                for name in files:
                    child=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=opened)
                    try:
                        current=os.fstat(child);require(stat.S_ISREG(current.st_mode)and current.st_dev==root.st_dev
                            and current.st_uid==current.st_gid==10001 and current.st_nlink==1 and stat.S_IMODE(current.st_mode)==0o600)
                        if self.transport.selinux:
                            os.setxattr(child,'security.selinux',LABEL)
                            require(os.getxattr(child,'security.selinux').rstrip(b'\0')==LABEL)
                        os.fsync(child)
                    finally:os.close(child)
                os.fsync(opened)
        finally:os.close(fd)
        self.check()
