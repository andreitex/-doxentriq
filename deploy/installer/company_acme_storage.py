"""One fixed-size, daemon-visible XFS workspace for a qualified ACME adapter.

No caller path, shell or arbitrary mount command is accepted. The owner supplies
the already-admitted encrypted data directory and captured native tool adapter.
An incomplete setup is deliberately left recorded for explicit reconciliation.
Successful state export precedes exact unmount/detach and backing-file removal.
This source does not itself qualify XFS, loop, SELinux or daemon visibility.
"""
import hashlib
import os
import re
import stat
import struct
import time

SIZE=512*1024**2
RESERVE=2*1024**3
MAX_FILES=256
MAX_BYTES=32*1024**2
FIELDS=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')


def require(value):
    if not value:raise ValueError('ACME bounded storage is unconfirmed; preserve the recorded operation')


def ident(value):return tuple(getattr(value,k)for k in FIELDS)
def sha(raw):return hashlib.sha256(raw).hexdigest()


def relative(name):
    require(type(name)is str and 0<len(name)<=512 and name.isascii()
        and re.fullmatch(r'[A-Za-z0-9_@./-]+',name)
        and all(part not in('','.','..')for part in name.split('/')))
    return name.split('/')


def loop_status(raw,identity,number):
    require(type(raw)is bytes and len(raw)==232 and type(identity)is tuple and len(identity)==2)
    device,inode,rdevice,offset,size,observed,encryption,keysize,flags=struct.unpack_from('=QQQQQIIII',raw)
    require((device,inode)==identity and offset==0 and size==SIZE and observed==number
        and encryption==keysize==0 and flags&~8==0)
    return dict(device=device,inode=inode,bytes=size,loop=observed)


def mount_record(raw,path,loop,device):
    """Exact mountpoint readback; ancestors/binds elsewhere are not substitutes."""
    require(type(raw)is bytes and 0<len(raw)<=8*1024**2 and re.fullmatch(r'/dev/loop[0-9]{1,5}',loop))
    lines=raw.decode('ascii').splitlines();require(len(lines)<=8192);found=[]
    for line in lines:
        left,separator,right=line.partition(' - ');require(separator)
        fields=left.split();tail=right.split();require(len(fields)>=6 and len(tail)==3)
        target=fields[4]
        for encoded,decoded in(('\\040',' '),('\\011','\t'),('\\012','\n'),('\\134','\\')):target=target.replace(encoded,decoded)
        if target!=path:continue
        require(fields[2]==str(os.major(device))+':'+str(os.minor(device)) and fields[3]=='/'
            and tail[0]=='xfs' and tail[1]==loop and {'rw','nodev','nosuid','noexec'}<=set(fields[5].split(','))
            and 'rw'in tail[2].split(',') and 'ro'not in fields[5].split(','))
        found.append(dict(mountId=int(fields[0]),parentId=int(fields[1]),device=fields[2],root=fields[3],
            target=path,options=sorted(fields[5].split(',')),filesystem=tail[0],source=tail[1],superOptions=sorted(tail[2].split(','))))
    require(len(found)==1);return found[0]


class Workspace:
    """Finite effect owner; all command methods come from the packaged adapter.

    native.run_storage must use held, independently admitted tools and bounded
    process groups. native.mount_proof checks both the worker and exact daemon
    mount tables and SELinux policy; a caller-only private mount cannot pass.
    authority is the original live render parent or protected renewal lock.
    """
    def __init__(self,data,operation,*,native,authority,record,clock=time.monotonic):
        require(os.name=='posix' and os.geteuid()==0 and re.fullmatch('[a-f0-9]{32}',operation))
        self.data=str(data);require(self.data.startswith('/')and self.data.rstrip('/')==self.data)
        require(all(p not in('','.','..')for p in self.data.split('/')[1:]))
        self.operation=operation;self.native=native;self.authority=authority;self.record=record
        self.clock=clock;self.deadline=clock()+600;self.path=self.data+'/acme/op-'+operation
        self.held=[];self.directory=None;self.backing=None;self.loopfd=None;self.loop=None;self.mounted=False
        self.exported=None;self.closed=False;self.failed=False
        self.auxiliary=[];self.inputs_ready=False;self.export_ready=False

    def check(self):
        require(not self.failed and self.clock()<self.deadline);self.authority()
        for path,fd,before in self.held:
            require(ident(os.fstat(fd))==before==ident(os.stat(path,follow_symlinks=False)))
        for path,fd,before in self.auxiliary:
            require(ident(os.fstat(fd))==before==ident(os.stat(path,follow_symlinks=False)))
        if self.directory is not None:
            require(ident(os.fstat(self.directory))==self.dirid==ident(os.stat(self.path,follow_symlinks=False)))
        if self.backing is not None:
            s=os.fstat(self.backing);require(stat.S_ISREG(s.st_mode)and s.st_nlink==1 and s.st_uid==s.st_gid==0
                and stat.S_IMODE(s.st_mode)==0o600 and s.st_size==SIZE and (s.st_dev,s.st_ino)==self.file_identity)
            require(ident(os.stat('state.xfs',dir_fd=self.directory,follow_symlinks=False))==ident(s))
        if self.loopfd is not None:self.loop_proof()

    def _refresh(self):
        self.dirid=ident(os.fstat(self.directory));os.fsync(self.directory)

    def open(self,*,seed=None):
        """Called only after durable parent intent and complete free-space admission."""
        require(self.directory is None and not self.held and not self.failed and not self.closed
            and (seed is None or type(seed)is dict))
        self.authority();flags=os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW
        fd=os.open('/',flags);path=''
        try:
            for part in self.data.strip('/').split('/')+['acme']:
                s=os.fstat(fd);require(s.st_uid==s.st_gid==0 and not stat.S_IMODE(s.st_mode)&0o022)
                parent=fd;self.held.append((path or'/',parent,ident(s)));fd=None
                fd=os.open(part,flags,dir_fd=parent);path+='/'+part
            base=os.fstat(fd);require(base.st_uid==base.st_gid==0 and stat.S_IMODE(base.st_mode)==0o700)
            capacity=os.fstatvfs(fd);require(capacity.f_bavail*capacity.f_frsize>=RESERVE+SIZE+MAX_BYTES)
            require(len(os.listdir(fd))<=4096)
            self.record('storage-create-intent.json',dict(backingBytes=SIZE,maximumExportBytes=MAX_BYTES,
                operation=self.operation,automaticReplayAllowed=False))
            leaf='op-'+self.operation;os.mkdir(leaf,0o700,dir_fd=fd);os.fsync(fd)
            self.directory=os.open(leaf,flags,dir_fd=fd);self.dirid=ident(os.fstat(self.directory))
            self.held.append((path,fd,ident(os.fstat(fd))));fd=None
            self.backing=os.open('state.xfs',os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=self.directory)
            os.fchmod(self.backing,0o600);os.posix_fallocate(self.backing,0,SIZE);os.fsync(self.backing)
            self.file_identity=(os.fstat(self.backing).st_dev,os.fstat(self.backing).st_ino);self._refresh()
            os.mkdir('mount',0o700,dir_fd=self.directory);self._refresh();self.check()
            self.record('loop-attach-intent.json',dict(backingDevice=self.file_identity[0],backingInode=self.file_identity[1],backingBytes=SIZE))
            answer=self.native.run_storage('losetup',['--find','--show','--nooverlap','--sizelimit',str(SIZE),'--',self.path+'/state.xfs'],30)
            loop=answer.decode('ascii').strip();require(re.fullmatch(r'/dev/loop[0-9]{1,5}',loop));self.loop=loop
            self.loopfd=os.open(loop,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK);self.loop_proof();self.check()
            self.record('loop-attached.json',dict(loop=loop,backingDevice=self.file_identity[0],backingInode=self.file_identity[1]))
            self.record('format-intent.json',dict(loop=loop,filesystem='xfs',bytes=SIZE))
            self.native.run_storage('mkfs.xfs',['-f','-q','-m','crc=1,finobt=1,reflink=0','-n','ftype=1',loop],60)
            self.loop_proof();self.check();self.record('mount-intent.json',dict(loop=loop,flags=['nodev','nosuid','noexec']))
            self.native.run_storage('mount',['-t','xfs','-o','rw,nodev,nosuid,noexec','--',loop,self.path+'/mount'],30)
            self.mounted=True;self.mount=self.native.mount_proof(self.path+'/mount',loop,self.file_identity,SIZE)
            mountfd=os.open('mount',flags,dir_fd=self.directory)
            try:
                require(not os.listdir(mountfd));os.mkdir('state',0o700,dir_fd=mountfd)
                statefd=os.open('state',flags,dir_fd=mountfd)
                try:
                    if seed:self._seed(statefd,seed)
                    os.fchown(statefd,10001,10001);os.fchmod(statefd,0o700);os.fsync(statefd)
                finally:os.close(statefd)
                os.fsync(mountfd)
            finally:os.close(mountfd)
            self.native.label_storage(self.path+'/mount/state')
            self.check();self.record('storage-ready.json',dict(mount=self.mount,backingBytes=SIZE,seedFiles=len(seed or{})))
            return dict(path=self.path+'/mount/state',backingBytes=SIZE,loop=loop,mount=self.mount)
        except BaseException:self.failed=True;raise
        finally:
            if fd is not None:os.close(fd)

    def loop_proof(self):
        import fcntl
        require(self.loopfd is not None and self.loop is not None)
        node=os.fstat(self.loopfd);require(stat.S_ISBLK(node.st_mode)and node.st_uid==node.st_gid==0
            and os.major(node.st_rdev)==7 and os.minor(node.st_rdev)==int(self.loop[9:]))
        require(ident(os.stat(self.loop,follow_symlinks=False))==ident(node))
        raw=fcntl.ioctl(self.loopfd,0x4C05,bytes(232)) # LOOP_GET_STATUS64
        return loop_status(raw,self.file_identity,int(self.loop[9:]))

    def _seed(self,root,files):
        require(type(files)is dict and len(files)<=MAX_FILES and all(type(v)is bytes for v in files.values())
            and sum(len(v)for v in files.values())<=MAX_BYTES)
        opened=[];dirs={'':root}
        try:
            for name,raw in sorted(files.items()):
                parts=relative(name);require(type(raw)is bytes and 0<len(raw)<=1048576)
                parent=''
                for part in parts[:-1]:
                    child=(parent+'/'if parent else'')+part
                    if child not in dirs:
                        os.mkdir(part,0o700,dir_fd=dirs[parent]);n=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=dirs[parent])
                        opened.append(n);dirs[child]=n;os.fchown(n,10001,10001)
                    parent=child
                n=os.open(parts[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dirs[parent])
                try:
                    offset=0
                    while offset<len(raw):count=os.write(n,raw[offset:offset+65536]);require(count>0);offset+=count
                    os.fchown(n,10001,10001);os.fchmod(n,0o600);os.fsync(n)
                finally:os.close(n)
            for n in dirs.values():os.fsync(n)
        finally:
            for n in reversed(opened):os.close(n)

    def capture(self):
        """Only after the exact container is terminal and has no running processes."""
        self.check();require(self.mounted and self.exported is None)
        require(self.native.mount_proof(self.path+'/mount',self.loop,self.file_identity,SIZE)==self.mount)
        root=os.open(self.path+'/mount/state',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        files={};total=0;entries=0
        def walk(fd,prefix,depth):
            nonlocal total,entries
            require(depth<=12);before=ident(os.fstat(fd));names=sorted(os.listdir(fd));require(len(names)<=MAX_FILES)
            for name in names:
                self.check();relative(name);entries+=1;require(entries<=512)
                path=(prefix+'/'if prefix else'')+name;s=os.stat(name,dir_fd=fd,follow_symlinks=False)
                require(s.st_dev==os.fstat(root).st_dev and s.st_uid==s.st_gid==10001)
                if stat.S_ISDIR(s.st_mode):
                    require(stat.S_IMODE(s.st_mode)==0o700)
                    child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                    try:require(ident(os.fstat(child))==ident(s));walk(child,path,depth+1)
                    finally:os.close(child)
                else:
                    require(stat.S_ISREG(s.st_mode)and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600
                        and 0<s.st_size<=min(1048576,MAX_BYTES-total)and len(files)<MAX_FILES)
                    child=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=fd)
                    try:
                        require(ident(os.fstat(child))==ident(s));raw=bytearray()
                        while len(raw)<s.st_size:
                            self.check();part=os.read(child,min(65536,s.st_size-len(raw)));require(part);raw.extend(part)
                        require(not os.read(child,1) and ident(os.fstat(child))==ident(s)==ident(os.stat(name,dir_fd=fd,follow_symlinks=False)))
                    finally:os.close(child)
                    total+=len(raw);files[path]=bytes(raw)
            require(ident(os.fstat(fd))==before and sorted(os.listdir(fd))==names)
        try:walk(root,'',0)
        finally:os.close(root)
        require(files);self.exported={name:dict(bytes=len(raw),sha256=sha(raw))for name,raw in files.items()}
        return files

    def _copy_owned(self,leaf,files,*,uid,mode,selinux=False):
        """Copy captured bytes to one new private tree and reread every byte.

        This is neither extraction nor an arbitrary filesystem writer. Relative
        names/individual/aggregate counts are finite; callers choose only the
        two fixed operation children below. The source mapping is already in
        memory, and every new inode remains held until the owner closes.
        """
        require(leaf in('inputs','export')and type(files)is dict and 0<len(files)<=MAX_FILES
            and all(type(raw)is bytes and 0<len(raw)<=1048576 for raw in files.values())
            and sum(len(raw)for raw in files.values())<=MAX_BYTES)
        self.check();os.mkdir(leaf,0o700,dir_fd=self.directory);self._refresh()
        fd=os.open(leaf,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.directory)
        directories={'':fd};created=[]
        try:
            for name,raw in sorted(files.items()):
                self.check();parts=relative(name);require(len(parts)<=12);parent=''
                for part in parts[:-1]:
                    child=(parent+'/'if parent else'')+part
                    if child not in directories:
                        require(len(directories)+len(files)<=512)
                        os.mkdir(part,0o700,dir_fd=directories[parent])
                        directories[child]=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=directories[parent])
                    parent=child
                new=os.open(parts[-1],os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,mode,dir_fd=directories[parent])
                created.append(new);offset=0
                while offset<len(raw):count=os.write(new,raw[offset:offset+65536]);require(count>0);offset+=count
                os.fchown(new,uid,uid);os.fchmod(new,mode)
                if selinux:
                    label=b'system_u:object_r:container_file_t:s0'
                    os.setxattr(new,'security.selinux',label);require(os.getxattr(new,'security.selinux').rstrip(b'\0')==label)
                os.fsync(new);s=os.fstat(new)
                require(stat.S_ISREG(s.st_mode)and s.st_nlink==1 and s.st_uid==s.st_gid==uid
                    and stat.S_IMODE(s.st_mode)==mode and s.st_size==len(raw)and os.pread(new,len(raw)+1,0)==raw)
                require(ident(s)==ident(os.stat(parts[-1],dir_fd=directories[parent],follow_symlinks=False)))
                self.auxiliary.append((self.path+'/'+leaf+'/'+name,new,ident(s)));created.pop()
            for name,new in sorted(list(directories.items()),key=lambda row:-row[0].count('/')):
                os.fchmod(new,0o700);os.fsync(new)
                self.held.append((self.path+'/'+leaf+('/'+name if name else''),new,ident(os.fstat(new))))
                directories.pop(name)
            self._refresh();self.check()
        except BaseException:self.failed=True;raise
        finally:
            for new in created+list(directories.values()):os.close(new)

    def install_inputs(self,files,*,selinux):
        require(not self.inputs_ready and type(selinux)is bool and type(files)is dict
            and set(files)in({'dns.env'},{'dns.env','gcloud.json'})and len(files['dns.env'])<=16384)
        self._copy_owned('inputs',files,uid=10001,mode=0o400,selinux=selinux);self.inputs_ready=True

    def export_state(self,files):
        require(not self.export_ready and self.exported is not None and type(files)is dict
            and {name:dict(bytes=len(raw),sha256=sha(raw))for name,raw in files.items()}==self.exported)
        self._copy_owned('export',files,uid=0,mode=0o400);self.export_ready=True
        return dict(self.exported)

    def close_success(self,exported):
        """Export callback must have durably retained and reread the entire census."""
        self.check();require(self.mounted and self.exported is not None and self.export_ready and exported==self.exported)
        require(self.native.mount_proof(self.path+'/mount',self.loop,self.file_identity,SIZE)==self.mount)
        self.record('storage-close-intent.json',dict(loop=self.loop,exported=exported))
        self.native.run_storage('umount',['--',self.path+'/mount'],30)
        require(self.native.mount_absent(self.path+'/mount',self.loop)is True);self.mounted=False
        self.loop_proof();self.native.run_storage('losetup',['--detach',self.loop],30)
        # losetup uses lazy destruction for an open loop device. Release our
        # own held reference before checking that the exact association ended.
        # A failed close or absent proof retains the image and refuses success.
        os.close(self.loopfd);self.loopfd=None
        require(self.native.loop_absent(self.loop,self.file_identity)is True);self.check()
        # A successful bounded export is the durable state. Retain every failed
        # image, but do not accumulate a 512 MiB image for each successful check.
        self.record('backing-unlink-intent.json',dict(backingBytes=SIZE,device=self.file_identity[0],inode=self.file_identity[1]))
        os.unlink('state.xfs',dir_fd=self.directory);os.fsync(self.directory);os.close(self.backing);self.backing=None;self._refresh()
        self.record('storage-closed.json',dict(stateExported=True,backingRemoved=True));self.closed=True

    def release(self):
        # Closing descriptors is always attempted; it never detaches a loop,
        # removes a mount, deletes failed state or labels an uncertain job done.
        errors=[]
        for fd in [self.loopfd,self.backing,self.directory,*[v[1]for v in reversed(self.auxiliary)],*[v[1]for v in reversed(self.held)]]:
            if fd is not None:
                try:os.close(fd)
                except BaseException as error:errors.append(error)
        self.loopfd=self.backing=self.directory=None;self.held=[];self.auxiliary=[]
        if errors:raise errors[0]
