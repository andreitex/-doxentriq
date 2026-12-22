"""Same-parent service activation after confirmed private quota support.

The separately gated boot continuation enables only its fixed unit and links.
No completion marker, operational timer, replay or repair is exposed here.
Independent verification reuses recorded exact container IDs.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re

STAGE='company-public-services'
COMMANDS=('public-services-action','activate-public-services','verify-public-services')


def action(Q,raw,worker):
    Q.require(type(worker)is str and re.fullmatch('[a-f0-9]{64}',worker)is not None)
    return Q.sha(b'company-public-services-v1:'+Q.sha(raw).encode()+b':'+worker.encode())


def quota_service_binding(Q,saved,current):
    """Only the exact shared SELinux bind transition may change ctime."""
    Q.require(set(saved)==set(current)=={'pid','state','socketIdentity','directoryIdentity','publicStartupAllowed'})
    Q.require(all(saved[k]==current[k]for k in('pid','state','publicStartupAllowed')))
    for key in('socketIdentity','directoryIdentity'):
        Q.require(len(saved[key])==len(current[key])==9 and saved[key][:8]==current[key][:8])


def outcome(Q,request,request_raw,worker,session,quota_raw,component,inputs_sha):
    return dict(scope='NATIVE_PUBLIC_SERVICES_RUNNING_ONLY',requestSha256=Q.sha(request_raw),
        actionSha256=action(Q,request_raw,worker),workerSha256=worker,session=session,
        releaseSha256=request['releaseSha256'],quotaOutcomeSha256=Q.sha(quota_raw),
        component=component,inputsSha256=inputs_sha,publicServicesReady=True,readinessScope='VM_LOCAL',clientReachabilityVerified=False,
        operationalTimersEnabled=False,installationComplete=False,browserMfaQualified=False,backupReady=False)


def event_records(Q,S,U,path,component,snapshot):
    """Finite closed effect evidence, never authority or an adoption API."""
    events=[('create-intent',dict(inputsSha256=U.digest(snapshot['before'])))]
    events += [('created',dict(service=n,containerId=component['containerIds'][n]))for n in U.SERVICES]
    events += [('labels-verified',dict(inputsSha256=U.digest(snapshot)))]
    for n in U.SERVICES:
        values=dict(service=n,containerId=component['containerIds'][n]);events.extend((('start-intent',values),('started',values)))
    events.append(('verified',dict(outcomeSha256=U.digest(component))))
    records={path+'/immutable-inputs.json':U.canonical(snapshot)}
    for i,(name,values)in enumerate(events,1):records[path+f'/{i:03}-{name}.json']=U.canonical(dict(sequence=i,event=name,values=values))
    Q.require(set(os.listdir(path))=={Path(p).name for p in records})
    Q.require(all(S.read_protected(p,1024**2)==raw for p,raw in records.items()))
    return records


def run(command,modules,delivery,auth,request,request_raw,worker_sha256,parent_args,*,host_tool_binding,acme_tool_inputs=None):
    Q,S,C,W,R,I,RW,Y,H,U,K,QW=(modules[n]for n in('configuration','station','cli','configuration_worker','records',
        'infrastructure_worker','render_worker','identity_worker','infrastructure_host','quota_units','quota_service','quota_worker'))
    PP,PI,PC,PR=(modules[n]for n in('public_policy','public_io','public_commands','public_probe'))
    BW,BR=(modules[n]for n in('boot_worker','boot_runtime'))
    boot=command in BW.COMMANDS;stage=BW.STAGE if boot else STAGE
    Q.require(command in COMMANDS+BW.COMMANDS);expected_action=(BW.action if boot else action)(Q,request_raw,worker_sha256)
    if command in('public-services-action','boot-persistence-action'):Q.require(parent_args is None);print(expected_action);return
    Q.require(parent_args is not None);execute=command=='activate-public-services';boot_execute=command=='enable-boot-persistence'
    data=request['dataDir'];root=data+'/company/host-releases/install-'+request['operationId']
    operation='/opt/autosoft-company/evidence/'+request['operationId'];directory=operation+'/'+STAGE
    boot_directory=operation+'/'+BW.STAGE
    result=None;collaborators=None
    with C.authenticated_cli(delivery,**auth)as controller:
        F,V,P,entry=(controller.original_modules[n]for n in('full_entry','verifier','parent','entry'))
        collaborators=S.stage_inputs(controller,request_raw,modules['crypto'])
        with ExitStack()as outer:
            observed,check_platform=outer.enter_context(I.held_platform(Q,S));binding=host_tool_binding(modules,observed)
            arguments=P.ParentInput.from_argv(parent_args)
            Q.require(arguments.stage==stage and arguments.request==Q.sha(request_raw)and arguments.action==expected_action)
            parent=outer.enter_context(P.hold_parent(arguments,system=collaborators['parent_system']))
            with V.authenticated_platform_source(request['bundleRoot'],request['keyPath'],auth['fingerprint'],expected_architecture='x86_64',
                    source_root=request['sourceRoot'],files=collaborators['files'],crypto=collaborators['crypto'],owner_uid=0,owner_gid=0)as held:
                Q.require(held.metadata['releaseSha256']==request['releaseSha256'])
                with entry.fresh_installation_modules(held)as assembly:
                    B,startup=(assembly.modules[n]for n in(QW.BOOTSTRAP,QW.STARTUP))
                    commands=B.SeedCommands(collaborators['runner_module'],collaborators['runner'])
                    inputs=modules['startup_worker'].inputs_for(modules,assembly,commands)
                    cfg=I.configuration(B,Q,S.read_protected(Path(data)/'config/installation.json',32768))
                    Q.require(cfg['company_public_fingerprint']==held.metadata['signingKeyFingerprint'])
                    for name in('approved-mirrors.json','images.lock.json','runtime-manifest.json'):
                        Q.require(S.read_protected(Path(data)/'config'/name,1024**2)==held.configs[name])
                    all_images=json.loads(held.configs['images.lock.json']);policy=modules['infrastructure_policy']
                    manifest_raw=S.read_protected(operation+'/'+RW.STAGE+'/outputs.json',131072);manifest=I.decode(Q,manifest_raw)
                    render_raw=S.read_protected(operation+'/'+RW.STAGE+'/executed.json',131072)
                    infra_dir,infrastructure,infra_raw,infra_records=Y.infrastructure_record(modules,parent,request,request_raw,worker_sha256,render_raw)
                    RW.confirmed(P,parent,I.STAGE,I.action(Q,request_raw,worker_sha256),Q.sha(infra_raw))
                    quota_dir=operation+'/'+QW.STAGE;quota_raw=S.read_protected(quota_dir+'/verified.json',131072);quota=I.decode(Q,quota_raw)
                    Q.require(S.read_protected(quota_dir+'/executed.json',131072)==quota_raw)
                    RW.confirmed(P,parent,QW.STAGE,QW.action(Q,request_raw,worker_sha256),Q.sha(quota_raw))
                    records=dict(infra_records)
                    records.update({quota_dir+'/'+name:quota_raw for name in('executed.json','verified.json')})
                    records[quota_dir+'/intent.json']=Q.canonical(dict(requestSha256=Q.sha(request_raw),
                        actionSha256=QW.action(Q,request_raw,worker_sha256),session=arguments.session,workerSha256=worker_sha256))
                    intended=Q.canonical(dict(requestSha256=Q.sha(request_raw),actionSha256=action(Q,request_raw,worker_sha256),
                        session=arguments.session,workerSha256=worker_sha256))
                    executed=None;snapshot=None
                    if execute:
                        with R.directory(operation)as(fd,check):os.mkdir(STAGE,0o700,dir_fd=fd);os.fsync(fd);check()
                        W.write(R,directory,'intent.json',intended)
                        with R.directory(directory)as(fd,check):os.mkdir('effects',0o700,dir_fd=fd);os.fsync(fd);check()
                    else:
                        Q.require(S.read_protected(directory+'/intent.json',4096)==intended)
                        executed_raw=S.read_protected(directory+'/executed.json',131072);executed=I.decode(Q,executed_raw)
                        snapshot_raw=S.read_protected(directory+'/effects/immutable-inputs.json',1024**2);snapshot=I.decode(Q,snapshot_raw)
                        Q.require(Q.sha(snapshot_raw)==executed['inputsSha256'])
                        records[directory+'/executed.json']=executed_raw
                        if boot:
                            Q.require(S.read_protected(directory+'/verified.json',131072)==executed_raw)
                            RW.confirmed(P,parent,STAGE,action(Q,request_raw,worker_sha256),Q.sha(executed_raw))
                            records[directory+'/verified.json']=executed_raw
                            boot_intent=Q.canonical(dict(requestSha256=Q.sha(request_raw),actionSha256=expected_action,
                                session=arguments.session,workerSha256=worker_sha256))
                            if boot_execute:
                                with R.directory(operation)as(fd,check):os.mkdir(BW.STAGE,0o700,dir_fd=fd);os.fsync(fd);check()
                                W.write(R,boot_directory,'intent.json',boot_intent)
                            else:
                                Q.require(S.read_protected(boot_directory+'/intent.json',4096)==boot_intent)
                                boot_saved_raw=S.read_protected(boot_directory+'/executed.json',131072);boot_saved=I.decode(Q,boot_saved_raw)
                                records[boot_directory+'/executed.json']=boot_saved_raw
                            records[boot_directory+'/intent.json']=boot_intent
                    records[directory+'/intent.json']=intended
                    def authority():parent.check();V.require_platform_source(held);F.FullEntry.recheck(entry);check_platform()
                    source_manifest=json.loads(held.configs['company-sources.json'])
                    source_files={row['path']:held.files[row['path']]for row in source_manifest['files']}
                    with ExitStack()as runtime:
                        check_source=runtime.enter_context(K.installed_sources(S,root,source_files))
                        check_records=runtime.enter_context(I.held_records(Q,S,records))
                        def base_authority():authority();check_source();check_records()
                        ctl=runtime.enter_context(K.systemctl_class(H)(S,base_authority))
                        live=K.QuotaProcess(S,H,ctl,root=root,source_files=source_files,check_authority=base_authority)
                        # PublicIO owns socket descriptors and the declared
                        # label transition. Keep the same process/source scope
                        # but do not reapply its pre-label ctime at close.
                        runtime.callback(live.close,check=False)
                        quota_service_binding(Q,quota['service'],live.observation())
                        builds=S.read_protected(U.BUILDS,4096);unit_plan=U.plan(B,data,root,builds)
                        units=runtime.enter_context(U.QuotaUnits(unit_plan,authority=base_authority,builds_raw=builds,installed=True))
                        Q.require(units.observation()==quota['installedUnits'])
                        E=modules['infrastructure_evidence'].infrastructure_evidence(modules['infrastructure_io'],policy)
                        component=infrastructure['component'];component_raw=policy.canonical(component)
                        retained=runtime.enter_context(E(data,infra_dir+'/effects',manifest,component_raw,policy.digest(component),
                            tool_binding=binding,check_authority=base_authority,records_only=True))
                        def current_authority():base_authority();retained.check();live.check_process();units.check()
                        io=PI.public_io(modules['infrastructure_io'],policy,PP)(data,retained.snapshot,manifest,
                            check_authority=current_authority,record_directory=lambda:R.directory(directory+'/effects'),observed=snapshot)
                        runtime.callback(io.close)
                        I.quiet_units(Q,commands.text,quota_check=live.check_process)
                        previous=modules['infrastructure_predecessor'].reconstruct(modules,controller,collaborators,auth,
                            request,request_raw,worker_sha256,parent,quota_check=live.check_process,public_check=io.check if not execute else None)
                        rebuilt,rebuilt_raw,render_records=I.render_predecessor(modules,parent,request,request_raw,worker_sha256,previous)
                        Q.require(rebuilt==manifest and rebuilt_raw==render_raw)
                        runtime.enter_context(I.held_records(Q,S,render_records))
                        RW.confirmed(P,parent,RW.STAGE,RW.action_for_request(modules,request,request_raw,worker_sha256),Q.sha(render_raw))
                        identity,check_identity=runtime.enter_context(modules['identity_predecessor'].confirmed_identity(modules,parent,request,
                            request_raw,worker_sha256,infra_raw,data=data,source=held.files[Y.PROVISION],ca=io.read('tls/ca.crt'),image=all_images['platform'],
                            component=component,owner_subject=cfg['owner_subject'],authority=current_authority,parent_module=P))
                        def effect_authority():current_authority();check_identity()
                        io.authority=effect_authority
                        # Reconstruct the predecessor from exact identity/unit/
                        # process evidence; a current live PID alone is not a
                        # substitute for the original confirmed quota stage.
                        Q.require(QW.outcome(Q,request,request_raw,worker_sha256,arguments.session,identity,units.observation(),
                            quota['service'],quota['priorHost'],quota['priorUnits'],quota['currentHost'])==quota)
                        with QW.storage_window(Q,assembly,startup,inputs,data,root)as proof:
                            host=runtime.enter_context(H.HostContainment(S,data=data,root=root,mount_source=proof['mountSource'],
                                guard_raw=held.files['scripts/storage-guard.sh'],check_authority=current_authority))
                            transport=modules['infrastructure_transport'].NativeTransport(io,policy.tool_pins(binding));runtime.callback(transport.close)
                            probe=PR.readiness(policy,modules['infrastructure_probe'])(io,transport,cfg)
                            controller_commands=PC.public_commands(policy,PP)(io,transport,probe,data=data,source=request['sourceRoot'],cfg=cfg,
                                images=all_images,compose_source=held.files['deploy/compose.yaml'],tool_binding=binding,private=component)
                            if execute:
                                controller_commands.preflight();host.verify(transport);Q.require(host.result==quota['currentHost'])
                                controller_commands.create();live.check_process();live._peer()
                                public_component=controller_commands.start()
                                io.record('verified',dict(outcomeSha256=PP.digest(public_component)))
                            else:
                                effects=event_records(Q,S,PP,directory+'/effects',executed['component'],snapshot)
                                # Snapshot can exceed the small generic stage
                                # record cap; its exact input digest stays held
                                # by PublicIO and is rechecked below.
                                event_values={k:v for k,v in effects.items()if not k.endswith('/immutable-inputs.json')}
                                runtime.enter_context(I.held_records(Q,S,event_values))
                                public_component=controller_commands.observe(executed['component'])
                                host.verify(transport);Q.require(host.result==quota['currentHost'])
                            check_identity();io.check();live.check_process();live._peer()
                            result=outcome(Q,request,request_raw,worker_sha256,arguments.session,quota_raw,public_component,PP.digest(io.sealed_inputs))
                            if not execute:
                                Q.require(result==executed and S.read_protected(directory+'/effects/immutable-inputs.json',1024**2)==snapshot_raw)
                            if boot:
                                # This exact public predecessor was confirmed by
                                # the same original parent. Hold its fresh full
                                # observation before installing any boot input.
                                rows=controller_commands._containers(phase='running')
                                acme=None
                                if cfg['certificate_mode']!='selfsigned':
                                    Q.require('acme_renewal'in modules and acme_tool_inputs is not None)
                                    acme=modules['acme_renewal'].produce(modules,source_files=held.files,data=data,
                                        operation_id=request['operationId'],parent_action=modules['render_worker'].action(Q,request_raw,worker_sha256,
                                            acme_inputs=io.read('config/installation.json')),receipt_raw=io.read('config/acme-issuance.json'),
                                        tool_inputs=acme_tool_inputs,mount_source=proof['mountSource'],
                                        key=io.read('public-tls/server.key'),certificate=io.read('public-tls/server.crt'))
                                boot_value=BR.binding(PP,public_component,rows,data=data,root=root,release=request['releaseSha256'],
                                    cfg=cfg,tool_pins=policy.tool_pins(binding),source_files=held.files,io=io,acme=acme)
                                boot_unit=BR.unit(boot_value);mount=BR.mount_name(data)
                                prior_units=units.observation();units.close()
                                units=runtime.enter_context(BW.units_class(U)(unit_plan,authority=base_authority,builds_raw=builds,
                                    boot_raw=boot_unit,mount=mount,mount_raw=BR.build_mount_unit(data),enabled=not boot_execute))
                                Q.require(units.observation()==prior_units)
                                with BW.systemctl_class(H)(S,effect_authority)as boot_ctl:
                                    if boot_execute:units.install();boot_ctl.reload()
                                    boot_state=boot_ctl.verify(mount)
                                Q.require(controller_commands.verify()==public_component)
                                result=BW.result(Q,request_raw,worker_sha256,arguments.session,executed_raw,units.boot_observation(),boot_state)
                                if not boot_execute:Q.require(result==boot_saved)
                            I.quiet_units(Q,commands.text,quota_check=live.check_process)
                            current_authority()
                        # The initialized storage controls are independently
                        # remeasured after services may have written their own
                        # data. Only the exact public IO replaces old emptiness.
                        Q.require(modules['infrastructure_predecessor'].reconstruct(modules,controller,collaborators,auth,request,
                            request_raw,worker_sha256,parent,quota_check=live.check_process,public_check=io.check)==previous)
                        current_authority()
                V.require_platform_source(held)
            parent.check()
        S.require_released(collaborators)
    S.require_released(collaborators);raw=Q.canonical(result)
    if boot:directory=boot_directory
    if execute or boot_execute:
        W.write(R,directory,'executed.json',raw)
        print('Boot unit enabled; no service was restarted. Independent verification is required.'if boot else'Services started. Independent verification is required; timers remain disabled.')
    else:
        W.write(R,directory,'verified.json',raw)
        marker=(('boot-persistence-verified-v1'if boot else'public-services-verified-v1')+'\nrequest='+Q.sha(request_raw)+'\nsession='+parent_args[3]+'\nstage='+stage
            +'\naction='+expected_action+'\noutcome='+Q.sha(raw)+'\n').encode()
        W.write(R,directory,'confirmation',marker,mode=0o600)
        print('Boot persistence independently verified; reboot acceptance, operational timers and complete installation remain pending.'if boot else'Local service readiness independently verified. Client access, browser MFA, backups, operational timers and reboot acceptance remain pending.')
