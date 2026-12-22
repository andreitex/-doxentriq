"""Held inputs for the one declared private-to-public service transition.

Existing private data contents are not traversed. Only company-rendered files,
the admitted fresh runtime tree and the two exact host socket locations can be
observed. Label changes are permitted only during the recorded Compose create;
service writes are admitted only after that service's durable start intent.
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import time

RUN_DIRECTORY='/run/autosoft'
RUN_ALIAS='/var/run'

MUTABLE={'dependency-proxy':(),'otel':('otel-offsets',),'prometheus':('prometheus',),'loki':('loki',),
    'grafana':('grafana',),'packager':(),'broker':('runtime','caddy-admin','workspaces'),
    'control':('platform','workspaces'),'worker':('platform','workspaces'),'caddy':('caddy','caddy-config','caddy-admin')}


def public_io(IO,P,U):
    class PublicIO:
        _attrs=staticmethod(IO.InfrastructureIO._attrs)
        _bytes=staticmethod(IO.InfrastructureIO._bytes)
        _mutable=IO.InfrastructureIO._mutable
        read=IO.InfrastructureIO.read
        inventory=IO.InfrastructureIO.inventory
        _write=IO.InfrastructureIO._write
        close=IO.InfrastructureIO.close

        def __init__(self,data,private_snapshot,render_manifest,*,check_authority,record_directory,
                     observed=None,clock=time.monotonic):
            U.require(os.name=='posix'and os.geteuid()==0 and callable(check_authority))
            self.root=str(Path(data));U.require(Path(data).is_absolute()and str(Path(data).resolve(strict=True))==self.root)
            self.authority=check_authority;self.records=record_directory;self.clock=clock;self.deadline=clock()+900
            self.manifest=render_manifest;self.nodes={};self.ancestors=[];self.failed=False;self.closed=False
            self.transition=None;self.sequence=0;self.external=[];self.label_evidence=None;self.sealed_inputs=None
            self.started=set(P.SERVICES);self.mutable={**P.MUTABLE,**MUTABLE}
            after=private_snapshot['after'] if observed is None else observed['after']
            U.require(type(after)is dict and ''in after and len(after)<=2048)
            if observed is not None:
                U.require(observed['scope']=='PUBLIC_INPUTS_AFTER_CREATE'and observed['privateSnapshotSha256']==U.digest(private_snapshot)
                    and observed['renderManifestSha256']==U.digest(render_manifest))
                self.started.update(U.SERVICES);self.label_evidence=observed['labels'];self.sealed_inputs=observed
            try:
                flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
                fd=os.open('/',flags);self.ancestors.append((Path('/'),fd,IO.identity(os.fstat(fd))));current=Path('/')
                for part in Path(data).parts[1:]:
                    current=current/part;fd=os.open(part,flags,dir_fd=fd);self.ancestors.append((current,fd,IO.identity(os.fstat(fd))))
                U.require(all(r[2][3:5]==(0,0)and not stat.S_IMODE(r[2][2])&0o022 for r in self.ancestors))
                self.device=os.fstat(fd).st_dev
                for name in sorted(after,key=lambda n:(n.count('/'),n!='',n)):
                    self._open_recorded(name,after[name])
                if observed is None:
                    # These exact existing roots were initialized/verified by
                    # the original predecessor, but are outside RenderIO's
                    # output set. No path is created or accepted from a request.
                    for name in ('runtime','security-cache'):
                        if name not in self.nodes:self._inventory(name)
                    U.require('runtime/artifacts'in self.nodes)
                    for name in ('runtime','security-cache'):
                        U.require(self.nodes[name]['directory']and self.nodes[name]['identity'][3:5]in((0,0),(10001,10001)))
                self._external()
                if observed is not None:U.require(self.external_inventory()==observed['external'])
                self.private_snapshot_sha=U.digest(private_snapshot);self.check()
            except BaseException:self.failed=True;self.close(check=False);raise

        def _open_recorded(self,name,saved):
            U.require(type(name)is str and(name==''or not name.startswith('/')and all(v not in('','.','..')for v in name.split('/'))))
            parent_name=name.rsplit('/',1)[0]if '/'in name else ''
            U.require(name==''or parent_name in self.nodes and self.nodes[parent_name]['directory'])
            parent=self.ancestors[-1][1]if name==''else self.nodes[parent_name]['fd'];leaf=Path(name).name if name else '.'
            before=os.stat(leaf,dir_fd=parent,follow_symlinks=False)
            U.require((stat.S_ISDIR if saved['directory']else stat.S_ISREG)(before.st_mode))
            fd=os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC|(os.O_DIRECTORY if saved['directory']else 0),dir_fd=parent)
            row={'fd':fd,'identity':IO.identity(os.fstat(fd)),'directory':saved['directory']};self.nodes[name]=row
            U.require(row['identity']==IO.identity(before)and(before.st_dev==self.device or name=='runtime/builds')and not stat.S_IMODE(before.st_mode)&0o022)
            row['xattrs']=self._attrs(fd)
            U.require({k:IO.sha(v)for k,v in row['xattrs'].items()}==saved['xattrs'])
            if self._mutable(name):
                U.require(row['identity'][:5]==tuple(saved['identity'][:5]));row['children']=saved['children']
                row['sha256']=saved['sha256']
            else:
                U.require(list(row['identity'])==saved['identity'])
                if row['directory']:
                    row['children']=sorted(os.listdir(fd));U.require(row['children']==saved['children'])
                else:
                    U.require(before.st_nlink==1);row['sha256']=IO.sha(self._bytes(fd));U.require(row['sha256']==saved['sha256'])

        def _inventory(self,name,*,recursive=True):
            if name!='runtime/builds':return IO.InfrastructureIO._inventory(self,name,recursive=recursive)
            if name in self.nodes:return
            # The original startup verifier independently holds and verifies
            # this one bounded tmpfs mount before and after the effect. Do not
            # traverse executable workspaces or treat it as encrypted XFS.
            parent=self.nodes['runtime']['fd'];before=os.stat('builds',dir_fd=parent,follow_symlinks=False)
            U.require((before.st_mode,before.st_uid,before.st_gid)==(stat.S_IFDIR|0o700,10001,10001))
            fd=os.open('builds',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            row={'fd':fd,'identity':IO.identity(os.fstat(fd)),'directory':True};self.nodes[name]=row
            U.require(row['identity']==IO.identity(before));row['xattrs']=self._attrs(fd)
            row['children']=sorted(os.listdir(fd));U.require(row['children']==[])
            row['recursed']=True

        def _external(self):
            # /var/run is the conventional literal alias used by the signed
            # Compose file; Docker's actual socket remains the pinned transport.
            U.require(Path(RUN_ALIAS).is_symlink()and os.readlink(RUN_ALIAS)in('/run','../run'))
            for path,mode,uid,gid in ((RUN_DIRECTORY,stat.S_IFDIR|0o750,0,10001),
                    (RUN_DIRECTORY+'/quota.sock',stat.S_IFSOCK|0o660,0,10001)):
                before=os.lstat(path);U.require((before.st_mode,before.st_uid,before.st_gid)==(mode,uid,gid))
                # O_PATH holds the socket inode without connecting to it.
                fd=os.open(path,os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC)
                row=dict(path=path,fd=fd,identity=IO.identity(os.fstat(fd)),attrs={})
                self.external.append(row)  # Own the descriptor before fallible xattr reads.
                names=os.listxattr(path,follow_symlinks=False);U.require(len(names)<=16)
                attrs={n:os.getxattr(path,n,follow_symlinks=False)for n in names};U.require(all(len(v)<=65536 for v in attrs.values()))
                row['attrs']=attrs
                U.require(IO.identity(before)==row['identity'])
            U.require(set(os.listdir(RUN_DIRECTORY))=={'quota.sock'})

        def check(self):
            IO.InfrastructureIO.check(self)
            for row in self.external:
                current=IO.identity(os.lstat(row['path']));U.require(current==IO.identity(os.fstat(row['fd'])))
                relabel=self.transition is not None and self.selinux
                U.require(current[:8]==row['identity'][:8]if relabel else current==row['identity'])
                attrs={n:os.getxattr(row['path'],n,follow_symlinks=False)for n in os.listxattr(row['path'],follow_symlinks=False)}
                U.require({k:v for k,v in attrs.items()if k!='security.selinux'}=={k:v for k,v in row['attrs'].items()if k!='security.selinux'})
                if not relabel:U.require(attrs==row['attrs'])
            U.require(set(os.listdir(RUN_DIRECTORY))=={'quota.sock'})

        def external_inventory(self):
            return {r['path']:dict(identity=list(r['identity']),xattrs={k:IO.sha(v)for k,v in r['attrs'].items()})for r in self.external}

        def begin_labels(self,enabled,plan):
            self.check();U.require(self.transition is None and self.label_evidence is None)
            self.binds=U.bindings(plan);self.selinux=enabled
            roots={s.removeprefix(self.root+'/')for rows in self.binds.values()for s,_,_,label in rows if label and s.startswith(self.root+'/')}
            U.require(all(n in self.nodes for n in roots))
            self.before=self.inventory();self.transition={n for n in self.nodes if any(n==r or n.startswith(r+'/')for r in roots)}if enabled else set()
            self.record('create-intent',dict(inputsSha256=U.digest(self.before)))

        def finish_labels(self,containers):
            self.check();U.require(self.transition is not None);expected={}
            if self.selinux:
                for service,binds in self.binds.items():
                    label=containers[service]['MountLabel'];U.require(re.fullmatch(r'system_u:object_r:container_file_t:s0:c[0-9]+,c[0-9]+',label))
                    for source,_,_,kind in binds:
                        if not kind or not source.startswith(self.root+'/'):continue
                        root=source.removeprefix(self.root+'/');wanted=label if kind=='Z'else 'system_u:object_r:container_file_t:s0'
                        for name in self.transition:
                            if name==root or name.startswith(root+'/'):
                                U.require(name not in expected or expected[name]==wanted);expected[name]=wanted
                U.require(set(expected)==self.transition)
            labels={}
            for name in self.transition:
                row=self.nodes[name];attrs=self._attrs(row['fd']);current=IO.identity(os.fstat(row['fd']))
                U.require(attrs.get('security.selinux',b'').rstrip(b'\0')==expected[name].encode()and current[:8]==row['identity'][:8])
                labels[name]=dict(before=list(row['identity']),after=list(current),label=expected[name]);row['identity']=current;row['xattrs']=attrs
            for row in self.external:
                attrs={n:os.getxattr(row['path'],n,follow_symlinks=False)for n in os.listxattr(row['path'],follow_symlinks=False)}
                if self.selinux:U.require(attrs.get('security.selinux',b'').rstrip(b'\0')==b'system_u:object_r:container_file_t:s0')
                row['identity']=IO.identity(os.lstat(row['path']));row['attrs']=attrs
            self.transition=None;self.label_evidence=labels;self.check()
            self.sealed_inputs=dict(scope='PUBLIC_INPUTS_AFTER_CREATE',before=self.before,after=self.inventory(),labels=labels,
                privateSnapshotSha256=self.private_snapshot_sha,renderManifestSha256=U.digest(self.manifest),external=self.external_inventory())
            U.require(len(U.canonical(self.sealed_inputs))<=1024**2)
            self._write('immutable-inputs.json',U.canonical(self.sealed_inputs))
            self.record('labels-verified',dict(inputsSha256=U.digest(self.sealed_inputs)))

        def start_intent(self,service,identifier):
            self.check();U.require(service in U.SERVICES and service not in self.started and self.sealed_inputs is not None)
            self.record('start-intent',dict(service=service,containerId=identifier));self.started.add(service)

        def record(self,event,values):
            U.require(event in('create-intent','created','labels-verified','start-intent','started','verified')and self.sequence<40)
            U.require(type(values)is dict and set(values)<={'service','containerId','inputsSha256','outcomeSha256'})
            for key,value in values.items():U.require(value in U.SERVICES if key=='service'else type(value)is str and re.fullmatch('[a-f0-9]{64}',value))
            self.authority();self.sequence+=1;self._write(f'{self.sequence:03}-{event}.json',U.canonical(dict(sequence=self.sequence,event=event,values=values)))

        def close(self,*,check=True):
            error=None
            try:IO.InfrastructureIO.close(self,check=check)
            except BaseException as e:error=e
            for row in self.external:
                try:os.close(row['fd'])
                except BaseException as e:error=error or e
            self.external=[]
            if error:raise error
    return PublicIO
