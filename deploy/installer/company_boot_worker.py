"""One original-parent continuation: install a fixed unit and three boot links.

No service start, restart, timer, reboot, overwrite or completion marker. A
partial installation is preserved and can only be independently inspected.
"""
from contextlib import ExitStack
import hashlib
import os
from pathlib import PurePosixPath
import stat

STAGE='company-boot-persistence'
COMMANDS=('boot-persistence-action','enable-boot-persistence','verify-boot-persistence')
SYSTEM='/etc/systemd/system'
UNIT=SYSTEM+'/autosoft.service'


def action(Q,raw,worker):return Q.sha(b'company-boot-persistence-v1:'+Q.sha(raw).encode()+b':'+worker.encode())


def units_class(U):
    class BootUnits(U.QuotaUnits):
        """Keep exact quota/build bytes while adding only the declared entries."""
        def __init__(self,expected,*,authority,builds_raw,boot_raw,mount,mount_raw,enabled=False):
            self.boot_raw=boot_raw;self.mount=mount;self.enabled=enabled;self.links={};self.wants=None
            U.require(type(boot_raw)is bytes and 0<len(boot_raw)<=32768 and type(enabled)is bool)
            super().__init__(expected,authority=authority,builds_raw=builds_raw,installed=True)
            try:
                # The existing mount is already qualified by the original
                # foundation and HostContainment. Hold its exact inode/bytes.
                path=SYSTEM+'/'+mount
                fd=self.parents[SYSTEM][0]
                f=os.open(mount,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                self.stack.callback(os.close,f);before=U.identity(os.fstat(f));raw=os.pread(f,4097,0)
                U.require(stat.S_ISREG(before[2])and before[3:6]==(0,0,1)and stat.S_IMODE(before[2])==0o644 and 0<len(raw)<=4096)
                U.require(type(mount_raw)is bytes and raw==mount_raw and before==U.identity(os.fstat(f)))
                self.mount_file=(path,f,before,raw)
                names=self.parents[SYSTEM][2]
                U.require('autosoft.service.d'not in names)
                self.expected[UNIT]=boot_raw
                if enabled:self._capture(UNIT)
                else:U.require('autosoft.service'not in names)
                if 'multi-user.target.wants'in names:self._wants()
                if enabled:U.require(self.wants is not None)
                for name in ('autosoft.service','autosoft-quota.service',mount):
                    if self.wants is not None and name in self.wants[2]:self._link(name)
                    elif enabled:U.require(False)
                # Pre-existing quota/mount enablement can be retained; the new
                # platform unit itself must never be adopted on execution.
                if not enabled:U.require('autosoft.service'not in self.links)
                self.check()
            except BaseException:self.close(check=False);raise

        def _wants(self):
            parent=self.parents[SYSTEM][0]
            fd=os.open('multi-user.target.wants',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            self.stack.callback(os.close,fd);before=U.identity(os.fstat(fd));names=set(os.listdir(fd))
            U.require(before[3:5]==(0,0)and not before[2]&0o022 and len(names)<=4096)
            self.wants=(fd,before[:5],names)

        def _link(self,name):
            fd=self.wants[0];before=U.identity(os.stat(name,dir_fd=fd,follow_symlinks=False))
            target=os.readlink(name,dir_fd=fd)
            U.require(stat.S_ISLNK(before[2])and before[3:6]==(0,0,1)
                and target in('../'+name,SYSTEM+'/'+name))
            self.links[name]=(before,target)

        def check(self):
            super().check()
            if not hasattr(self,'mount_file'):return
            path,fd,before,raw=self.mount_file
            U.require(U.identity(os.fstat(fd))==before==U.identity(os.stat(path,follow_symlinks=False))and os.pread(fd,len(raw)+1,0)==raw)
            parent=self.parents[SYSTEM][0]
            if self.wants is None:U.require('multi-user.target.wants'not in os.listdir(parent));return
            fd,before,names=self.wants
            U.require(U.identity(os.fstat(fd))[:5]==before==U.identity(os.stat('multi-user.target.wants',dir_fd=parent,follow_symlinks=False))[:5]
                and set(os.listdir(fd))==names)
            for name,(identity,target)in self.links.items():
                U.require(U.identity(os.stat(name,dir_fd=fd,follow_symlinks=False))==identity and os.readlink(name,dir_fd=fd)==target)

        def install(self):
            U.require(not self.enabled and UNIT not in self.files);self.check()
            parent,_,names=self.parents[SYSTEM];name='autosoft.service'
            fd=os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
            try:
                offset=0
                while offset<len(self.boot_raw):count=os.write(fd,self.boot_raw[offset:]);U.require(count>0);offset+=count
                os.fchmod(fd,0o644);os.fsync(fd);U.require(os.pread(fd,len(self.boot_raw)+1,0)==self.boot_raw)
            finally:os.close(fd)
            names.add(name);self._capture(UNIT);os.fsync(parent);self.check()
            if self.wants is None:
                os.mkdir('multi-user.target.wants',0o755,dir_fd=parent);names.add('multi-user.target.wants')
                fd=os.open('multi-user.target.wants',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
                try:os.fchmod(fd,0o755);os.fsync(fd)
                finally:os.close(fd)
                self._wants();os.fsync(parent);self.check()
            for name in ('autosoft.service','autosoft-quota.service',self.mount):
                self.check()
                if name in self.links:continue
                U.require(name not in self.wants[2]);os.symlink('../'+name,name,dir_fd=self.wants[0])
                self.wants[2].add(name);self._link(name);os.fsync(self.wants[0]);self.check()
            self.enabled=True;self.check()

        def observation(self):
            self.check()
            return {p:dict(sha256=hashlib.sha256(raw).hexdigest(),identity=list(self.files[p][1]))
                for p,raw in sorted(self.expected.items())if p!=UNIT}

        def boot_observation(self):
            self.check();U.require(self.enabled and len(self.links)==3)
            return dict(unitSha256=hashlib.sha256(self.boot_raw).hexdigest(),unitIdentity=list(self.files[UNIT][1]),
                links={n:dict(identity=list(row[0]),target=row[1])for n,row in sorted(self.links.items())})
    return BootUnits


def systemctl_class(H):
    class BootSystemctl(H.Systemctl):
        def __init__(self,*args):super().__init__(*args);self.reloaded=False
        def reload(self):
            H.require(not self.reloaded);self.reloaded=True
            H.require(self._execute(['/usr/bin/systemctl','daemon-reload'],30)==b'')
        def verify(self,mount):
            names=('autosoft.service','autosoft-quota.service',mount)
            H.require(self._execute(['/usr/bin/systemctl','is-enabled','--',*names],10)==b'enabled\nenabled\nenabled\n')
            fields=('LoadState','ActiveState','SubState','NeedDaemonReload','FragmentPath','DropInPaths')
            raw=self._execute(['/usr/bin/systemctl','show',*['--property='+n for n in fields],'--','autosoft.service'],10)
            rows=[s.split('=',1)for s in raw.decode('ascii').splitlines()];value=dict(rows)
            H.require(len(rows)==len(fields)and value==dict(LoadState='loaded',ActiveState='inactive',SubState='dead',
                NeedDaemonReload='no',FragmentPath=UNIT,DropInPaths=''));return value
    return BootSystemctl


def result(Q,request_raw,worker,session,public_raw,unit_observation,systemd):
    return dict(scope='PLATFORM_BOOT_PERSISTENCE_ONLY',requestSha256=Q.sha(request_raw),workerSha256=worker,
        actionSha256=action(Q,request_raw,worker),session=session,publicOutcomeSha256=Q.sha(public_raw),
        units=unit_observation,systemd=systemd,servicesRestarted=False,operationalTimersEnabled=False,
        installationComplete=False,rebootAcceptanceVerified=False,abnormalBootIngressIsolation=False)
