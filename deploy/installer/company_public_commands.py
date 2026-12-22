"""One fixed public-service transition; no restart, adoption or removal API.

Each native mutation has a durable intent supplied by the original stage IO.
An ambiguous result permanently poisons this instance. A separate instance can
only inspect the saved exact IDs, never rediscover and adopt replacement IDs.
"""
import json
import re
import time


def public_commands(P,U):
    class PublicCommands:
        def __init__(self,io,transport,probe,*,data,source,cfg,images,compose_source,tool_binding,private,
                     clock=time.monotonic,sleep=time.sleep):
            self.io,self.transport,self.probe=io,transport,probe
            self.data,self.source,self.cfg,self.images=data,source,cfg,images
            self.compose_source,self.private=compose_source,private
            self.clock,self.sleep=clock,sleep;self.phase='new';self.failed=False
            U.require(self.transport.pins==P.tool_pins(tool_binding)and private['toolContext']==P.tool_context(tool_binding))
            U.require(set(private['containerIds'])==set(U.PRIVATE)and set(private['networkIds'])==set(P.NETWORKS))
            self.ids=dict(private['containerIds']);self.network_ids=dict(private['networkIds'])
            self.hashes={};self.image_profiles={};self.ready={}
            self.prefix=['--project-name','autosoft','--project-directory',source,'--env-file',data+'/config/compose.env',
                '--file',source+'/deploy/compose.yaml','--ansi','never','--progress','plain']

        def _check(self):U.require(not self.failed);self.io.check();self.transport.check()
        def _call(self,tool,args,timeout=30):
            self._check();r=self.transport.run(tool,args,timeout=timeout)
            U.require(r.returncode==0 and type(r.stdout)is bytes and len(r.stdout)<=2*1024**2,
                'Service command outcome is unconfirmed; preserve records and do not retry')
            self._check();return r.stdout
        def _docker(self,args,timeout=30):return self._call('docker',['--host','unix:///run/docker.sock',*args],timeout)
        def _compose(self,args,timeout=30):return self._call('compose',self.prefix+args,timeout)
        def _json(self,args):return json.loads(self._docker(args))
        def _one(self,kind,key):
            rows=self._json([kind,'inspect',key]);U.require(type(rows)is list and len(rows)==1);return rows[0]
        def _daemon(self):
            row=self._json(['info','--format','{{json .}}'])
            U.require(row['ID']==self.private['daemonId']and row['DockerRootDir']==self.data+'/docker'
                and row['LoggingDriver']=='journald'and 'journald'in row['Plugins']['Log'])

        def _containers(self,*,phase):
            values=self._docker(['container','ls','--all','--no-trunc','--quiet']).decode('ascii').splitlines()
            U.require(len(values)==len(set(values))and all(re.fullmatch('[a-f0-9]{64}',v)for v in values))
            expected=set(U.PRIVATE)if phase=='prior'else set(U.PRIVATE+U.SERVICES)
            U.require(len(values)==len(expected));rows={}
            for identifier in values:
                row=self._one('container',identifier);name=(row['Config'].get('Labels')or {}).get('com.docker.compose.service')
                U.require(name in expected and name not in rows and row['Id']==identifier)
                if name in self.ids:U.require(self.ids[name]==identifier,'Previously confirmed service was replaced')
                rows[name]=row
            U.require(set(rows)==expected);return rows

        def _networks(self,*,phase,rows):
            records=[json.loads(line)for line in self._docker(['network','ls','--no-trunc','--format','{{json .}}']).splitlines()if line]
            expected=P.NETWORKS if phase=='prior'else U.NETWORKS
            names={r['Name']:r['ID']for r in records}
            U.require(len(records)==len(names)==len(expected)+3 and set(names)=={'bridge','host','none'}|{'autosoft_'+n for n in expected})
            for name,identifier in names.items():
                U.require(re.fullmatch('[a-f0-9]{64}',identifier));row=self._one('network',identifier)
                U.require(row['Id']==identifier and row['Name']==name)
                if name in('bridge','host','none'):
                    U.require(row['Driver']=={'bridge':'bridge','host':'host','none':'null'}[name]and not row.get('Containers'));continue
                logical=name.removeprefix('autosoft_')
                if logical in self.network_ids:U.require(self.network_ids[logical]==identifier,'Previously confirmed network was replaced')
                labels=row.get('Labels')or {}
                U.require(row['Driver']=='bridge'and row['Internal']is expected[logical]and row['Scope']=='local'and not row.get('Ingress')
                    and labels.get('com.docker.compose.project')=='autosoft'and labels.get('com.docker.compose.network')==logical)
                wanted={r['Id']for service,r in rows.items()if r['State']['Running']and logical in self.plan['services'][service]['networks']}
                U.require(set(row.get('Containers')or {})==wanted)
                self.network_ids[logical]=identifier

        def _inspect(self,name,row,created=False):
            kwargs=dict(plan=self.plan,image=self.image_profiles[name],network_ids=self.network_ids,
                config_hash=self.hashes[name],created=created)
            if name in U.PRIVATE:P.inspect_container(name,row,**kwargs)
            else:U.inspect_container(P,name,row,**kwargs)

        def _private_live(self,rows):
            for name in U.PRIVATE:
                self._inspect(name,rows[name])
                U.require(name not in P.HEALTH or rows[name]['State'].get('Health',{}).get('Status')=='healthy')
                U.require(self.probe.ready(name,rows[name],deadline=min(self.io.deadline,self.clock()+8)))

        def _prepare(self,phase):
            self.transport.preflight();self._daemon()
            raw=self._compose(['config','--format','json',*U.PRIVATE,*U.SERVICES])
            self.plan=U.validate_model(json.loads(raw),private_policy=P,data=self.data,cfg=self.cfg,images=self.images,
                docker_gid=self.transport.socket[4],compose_source=self.compose_source)
            U.require(self.plan['privateModelSha256']==self.private['modelSha256'],'Private service specification changed')
            for name in U.PRIVATE+U.SERVICES:
                lines=self._compose(['config','--hash',name,*U.PRIVATE,*U.SERVICES]).decode('ascii').splitlines()
                U.require(len(lines)==1);parts=lines[0].split()
                U.require(len(parts)==2 and parts[0]==name and re.fullmatch('[a-f0-9]{64}',parts[1]));self.hashes[name]=parts[1]
                key=U.IMAGE_KEYS.get(name,name);image=self._one('image',self.images[key])
                self.image_profiles[name]=(P.image_profile(name,image,self.images[key])if name in U.PRIVATE
                    else U.image_profile(P,name,image,self.images[key],self.plan))
                if name in U.PRIVATE:
                    U.require(self.hashes[name]==self.private['configHashes'][name]
                        and self.image_profiles[name]['id']==self.private['imageIds'][name])
            rows=self._containers(phase=phase);self._networks(phase=phase,rows=rows);self._private_live(rows)
            return rows

        def preflight(self):
            try:
                U.require(self.phase=='new');self._prepare('prior');self.phase='preflight'
                return dict(scope='PUBLIC_SERVICES_PREFLIGHT',modelSha256=self.plan['modelSha256'],services=list(U.SERVICES),mutated=False)
            except BaseException:self.failed=True;raise

        def create(self):
            try:
                U.require(self.phase=='preflight');self._daemon();rows=self._containers(phase='prior')
                self._networks(phase='prior',rows=rows);self._private_live(rows)
                self.io.begin_labels(self.transport.selinux,self.plan);self.phase='create-attempted'
                self._compose(['create','--no-deps','--no-build','--pull','never','--no-recreate',*U.SERVICES],180)
                rows=self._containers(phase='created')
                self.ids.update({name:rows[name]['Id']for name in U.SERVICES})
                self._networks(phase='created',rows=rows);self._private_live(rows)
                for name in U.SERVICES:
                    self._inspect(name,rows[name],created=True)
                    self.io.record('created',dict(service=name,containerId=self.ids[name]))
                self.io.finish_labels(rows);self.phase='created'
            except BaseException:self.failed=True;raise

        def _ready(self,name,row):
            self._inspect(name,row)
            status=(row['State'].get('Health')or {}).get('Status')
            U.require(status!='unhealthy','Service declared itself unhealthy; no automatic restart')
            return (status in(None,'healthy'))and self.probe.ready(name,row,deadline=min(self.io.deadline,self.clock()+8))

        def start(self):
            try:
                U.require(self.phase=='created');self.phase='starting'
                for name in U.SERVICES:
                    self._daemon();rows=self._containers(phase='created');self._networks(phase='created',rows=rows);self._private_live(rows)
                    self._inspect(name,rows[name],created=True)
                    # The external listeners are the last mutation. Every
                    # previously started service must still be ready first.
                    for prior in self.ready:U.require(self._ready(prior,rows[prior]))
                    self.io.start_intent(name,self.ids[name])
                    U.require(self._docker(['container','start',self.ids[name]],60).decode().strip()==self.ids[name])
                    deadline=min(self.io.deadline,self.clock()+180)
                    while True:
                        self._check();U.require(self.clock()<deadline,'Service readiness timed out; preserve partial startup')
                        row=self._one('container',self.ids[name])
                        if self._ready(name,row):break
                        self.sleep(min(1,max(0,deadline-self.clock())))
                    self.ready[name]=True;self.io.record('started',dict(service=name,containerId=self.ids[name]))
                self.phase='running';return self.verify()
            except BaseException:self.failed=True;raise

        def observe(self,expected):
            """Independent verification uses only the prior recorded exact IDs."""
            try:
                U.require(self.phase=='new'and set(expected['containerIds'])==set(U.PRIVATE+U.SERVICES)
                    and {n:expected['containerIds'][n]for n in U.PRIVATE}==self.private['containerIds'])
                U.require(set(expected['networkIds'])==set(U.NETWORKS)
                    and {n:expected['networkIds'][n]for n in P.NETWORKS}==self.private['networkIds'])
                self.ids=dict(expected['containerIds']);self.network_ids=dict(expected['networkIds'])
                self._prepare('running');self.phase='running';result=self.verify()
                U.require(result==expected,'Saved public-service outcome differs from independent observation');return result
            except BaseException:self.failed=True;raise

        def verify(self):
            try:
                U.require(self.phase=='running');self._daemon();rows=self._containers(phase='running')
                self._networks(phase='running',rows=rows);self._private_live(rows)
                for name in U.SERVICES:U.require(self._ready(name,rows[name]))
                self.io.check()
                return dict(scope='PUBLIC_SERVICES_RUNNING_ONLY',containerIds=dict(self.ids),networkIds=dict(self.network_ids),
                    daemonId=self.private['daemonId'],modelSha256=self.plan['modelSha256'],configHashes=dict(self.hashes),
                    imageIds={name:row['id']for name,row in self.image_profiles.items()},
                    privateOutcomeSha256=U.digest(self.private),servicesReady=True,readinessScope='VM_LOCAL',clientReachabilityVerified=False,operationalTimersEnabled=False,
                    installationComplete=False,browserMfaQualified=False,backupReady=False)
            except BaseException:self.failed=True;raise
    return PublicCommands
