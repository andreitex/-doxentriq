"""Produce one authenticated-delivery package for fresh private installation.

This only assembles protected company source. It does not sign, download,
install, activate or declare qualification. Independent delivery authenticates
the emitted entry before an IT operator runs it.
"""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import stat
import time
from types import ModuleType

FIELDS=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
UNKNOWN=[]
MAX_PACKAGE=4*1024**2
MAX_GUIDED_ENTRY=40*1024


def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def protected_read(path,maximum=131072):
    path=Path(path)
    if not path.is_absolute() or UNKNOWN:raise ValueError('protected-company-source-required')
    parents={p:p.lstat()for p in path.parents};before=path.lstat()
    if any(not stat.S_ISDIR(s.st_mode)or s.st_uid!=0 or s.st_gid!=0 or s.st_mode&0o022 for s in parents.values()):raise ValueError('protected-source-ancestry')
    if not stat.S_ISREG(before.st_mode)or before.st_uid!=0 or before.st_gid!=0 or before.st_nlink!=1 or before.st_mode&0o022 or not 0<before.st_size<=maximum:raise ValueError('protected-source-file')
    identity=lambda s:tuple(getattr(s,k)for k in FIELDS)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        if identity(os.fstat(fd))!=identity(before):raise ValueError('source-replaced')
        raw=bytearray()
        while len(raw)<before.st_size:
            part=os.pread(fd,min(65536,before.st_size-len(raw)),len(raw))
            if not part:raise ValueError('source-short-read')
            raw.extend(part)
        if os.pread(fd,1,len(raw))or identity(os.fstat(fd))!=identity(before)or identity(path.lstat())!=identity(before):raise ValueError('source-changed')
        if any(identity(p.lstat())!=identity(s)for p,s in parents.items()):raise ValueError('source-ancestor-changed')
        return bytes(raw)
    finally:
        try:os.close(fd)
        except BaseException:UNKNOWN.append(fd);raise


def module(name,raw):
    value=ModuleType(name);value.__file__='<trusted guided producer '+name+'>'
    exec(compile(raw,value.__file__,'exec'),value.__dict__)
    return value


def entry(root,records,*,reader,prerequisite_files=None,public_services=False,boot_persistence=False):
    expected={'company-install.sh','company_install.py','company-native-retention.py',
              'company-prepare.sh','company-private-quota.sh','installation-status.py'}
    intake={'company-request-intake.py','guided-request-defaults.json','company-signing-public-key.pem'}
    extra={}if prerequisite_files is None else prerequisite_files
    if type(extra)is not dict or (extra and len(extra)!=2):raise ValueError('exact-guided-prerequisites-required')
    for name,row in extra.items():
        if re.fullmatch(r'prerequisites/[a-f0-9]{64}\.(?:profile|rpmdb)\.json',name)is None or type(row)is not dict or set(row)!={'bytes','sha256'}:raise ValueError('exact-guided-prerequisites-required')
        if name not in records or pin(records[name])!=row:raise ValueError('guided-prerequisite-data-changed')
    if type(records)is not dict or set(records)not in(expected|set(extra),expected|intake|set(extra)) or any(type(raw)is not bytes or not raw for raw in records.values()):raise ValueError('exact-guided-components-required')
    pins={name:pin(raw)for name,raw in sorted(records.items())}
    raw=reader(Path(root)/'deploy/installer/company-guided-private.sh',32768)
    lock=reader(Path(root)/'scripts/install-lock.sh',32768)
    for marker in(b'# @EMBED_INSTALL_LOCK@',b'# @GUIDED_PACKAGE_FILES@',b'@GUIDED_PACKAGE_SHA256@',b'@REQUEST_INTAKE_AVAILABLE@',b'@GUIDED_DELIVERY_NAMES@',b'@GUIDED_DELIVERY_VERSION@'):
        if raw.count(marker)!=1:raise ValueError('guided-template-marker')
    lines='\n'.join('  _gp_file '+name+' '+row['sha256']+' '+str(row['bytes'])for name,row in pins.items()).encode('ascii')
    package_sha=hashlib.sha256((json.dumps(pins,sort_keys=True,separators=(',',':'))+'\n').encode()).hexdigest().encode('ascii')
    raw=raw.replace(b'# @EMBED_INSTALL_LOCK@',lock).replace(b'# @GUIDED_PACKAGE_FILES@',lines).replace(b'@GUIDED_PACKAGE_SHA256@',package_sha)
    raw=raw.replace(b'@REQUEST_INTAKE_AVAILABLE@',b'true' if intake<=set(records) else b'false')
    raw=raw.replace(b'@GUIDED_DELIVERY_NAMES@',' '.join(sorted(expected|intake|{'company-guided-private.sh'}|set(extra))).encode())
    raw=raw.replace(b'@GUIDED_DELIVERY_VERSION@',b'2'if extra else b'1')
    if type(public_services)is not bool or type(boot_persistence)is not bool or boot_persistence and not public_services:raise ValueError('exact-public-service-producer-option-required')
    if public_services:
        for before,after in ((b'--install-private',b'--install-services'),(b'--private-status',b'--services-status'),
            (b'stages=7\\n',b'stages=8\\n'),
            (b'Guided private setup',b'Guided service setup'),
            (b'Uses the original foundation, preparation and private quota commands.',b'Starts public HTTPS after checking private services and quota.'),
            (b'Public startup, owner browser MFA, backups and complete installation remain pending.',b'Owner browser MFA, backups and complete installation remain pending.'),
            (b'Private setup is incomplete.',b'Service setup is incomplete.'),
            (b'continue private setup',b'continue service setup'),
            (b'retained private-stage evidence',b'retained service-stage evidence'),
            (b'--recover-private-quota',b'--recover-public-services'),
            (b'--retain-render-initialize-and-start-quota',b'--retain-render-initialize-and-start-services'),
            (b'Verifying private infrastructure, identity and quota service.',b'Verifying private identity, quota and public services.'),
            (b'Private setup finished through the independently verified child stages.',b'Service startup finished through the independently verified child stages.'),
            (b'Public services remain gated. This is not a completed platform installation.',b'Operational timers, browser MFA, backups and reboot acceptance remain pending.')):
            if before not in raw:raise ValueError('public-guided-template-boundary-changed')
            raw=raw.replace(before,after)
    if boot_persistence:
        for before,after in ((b'stages=8\\n',b'stages=9\\n'),
            (b'--recover-public-services',b'--recover-boot-persistence'),
            (b'--retain-render-initialize-and-start-services',b'--retain-render-initialize-start-and-enable-boot'),
            (b'Verifying private identity, quota and public services.',b'Verifying private identity, public services and guarded boot persistence.')):
            if before not in raw:raise ValueError('boot-guided-template-boundary-changed')
            raw=raw.replace(before,after)
    if len(raw)>MAX_GUIDED_ENTRY:raise ValueError('guided-entry-size')
    return raw


def assemble(root,fingerprint,*,reader=protected_read,host_catalogs=None,intake_defaults=None,public_key=None,prerequisite_inputs=None,runtime_artifact=None,now=None,public_services=False,boot_persistence=False):
    if type(host_catalogs)is not dict or set(host_catalogs)not in({'engine'},{'tools','packages'}):raise ValueError('qualified-host-catalogs-required')
    if (intake_defaults is None)!=(public_key is None):raise ValueError('complete-intake-delivery-inputs-required')
    root=Path(root);captures={}
    def captured(path,maximum=131072):
        path=Path(path)
        if path not in captures:captures[path]=reader(path,maximum)
        raw=captures[path]
        if type(raw)is not bytes or not 0<len(raw)<=maximum:raise ValueError('captured-source-size')
        return raw
    foundation=module('foundation',captured(root/'deploy/installer/build-package.py'))
    native=module('native',captured(root/'deploy/installer/build-native-retention-package.py'))
    records=foundation.assemble(root,fingerprint,reader=captured,host_catalogs=host_catalogs,prerequisite_inputs=prerequisite_inputs,runtime_artifact=runtime_artifact,now=now)
    contract=module('guided_delivery_contract',captured(root/'deploy/installer/company_request_intake.py'))
    own_foundation=contract.foundation_delivery_data(records['company_install.py'])
    extra=contract.prerequisite_files(own_foundation)
    external={name:records.pop(name.removeprefix('prerequisites/'))for name in extra}
    records.update(external)
    options={'engine_catalog':host_catalogs['engine']}if 'engine'in host_catalogs else dict(host_tool_catalog=host_catalogs['tools'],host_package_catalog=host_catalogs['packages'])
    worker=native.assemble(root,fingerprint,reader=captured,public_services=public_services,boot_persistence=boot_persistence,
        prerequisite_inputs=prerequisite_inputs,now=now,**options)
    records.update({'company-native-retention.py':worker,
        'company-prepare.sh':native.assemble_entry(root,worker,reader=captured,preparation=True),
        'company-private-quota.sh':native.assemble_entry(root,worker,reader=captured,boot_persistence=boot_persistence,**({'public_services':True}if public_services else{'quota':True})),
        'installation-status.py':captured(root/'scripts/installation-status.py')})
    # Bind each final child before the guided parent hashes its members.
    for name in ('company-prepare.sh','company-private-quota.sh'):
        records[name]=foundation.target_entry(records[name],own_foundation.PREREQUISITE_INPUTS,32768)
    intake=None
    if intake_defaults is not None:
        template=captured(root/'deploy/installer/company_request_intake.py')
        intake=module('request_intake',template)
        records.update({'guided-request-defaults.json':intake_defaults,'company-signing-public-key.pem':public_key,
            'company-request-intake.py':intake.build(template,records['company_install.py'],
                captured(root/'deploy/installer/company_full_cli_request.py'),intake_defaults,public_key,public_services=public_services)})
    parent=entry(root,records,reader=captured,prerequisite_files=extra,public_services=public_services,boot_persistence=boot_persistence)
    records['company-guided-private.sh']=foundation.target_entry(parent,own_foundation.PREREQUISITE_INPUTS,MAX_GUIDED_ENTRY)
    if intake is not None:records['guided-delivery.txt']=intake.delivery_receipt(records,foundation=own_foundation)
    if sum(map(len,records.values()))>MAX_PACKAGE:raise ValueError('guided-package-size')
    for path,raw in captures.items():
        if reader(path,len(raw))!=raw:raise ValueError('company-source-changed-during-assembly')
    return records


def placement(root,records,*,reader=protected_read):
    """Separate company-authenticated pre-Python placer; no candidate imports."""
    root=Path(root)
    limits={'deploy/installer/company_guided_placement.py':32768,
            'deploy/installer/company-place-guided.sh':24576,
            'deploy/installer/company_request_intake.py':131072,'scripts/install-lock.sh':32768}
    captured={name:reader(root/name,limit)for name,limit in limits.items()}
    for name,raw in captured.items():
        if type(raw)is not bytes or not 0<len(raw)<=limits[name]:raise ValueError('placement-source-size')
    producer=module('guided_placement',captured['deploy/installer/company_guided_placement.py'])
    intake=module('guided_placement_intake',captured['deploy/installer/company_request_intake.py'])
    entry=producer.build(captured['deploy/installer/company-place-guided.sh'],captured['scripts/install-lock.sh'],records,intake=intake)
    for name,raw in captured.items():
        if reader(root/name,len(raw))!=raw:raise ValueError('placement-source-changed')
    return {'doxentriq-place-guided.sh':entry}


def runtime_bootstrap(root, fingerprint, raw, expected_sha256, *, reader=protected_read, now=None):
    """Separate additive runtime phase; does not change guided v1/v2 membership."""
    path=Path(root)/'deploy/installer/company_runtime_bootstrap.py'
    source=reader(path,32768)
    producer=module('company_runtime_bootstrap_producer',source)
    records=producer.assemble(root,raw,expected_sha256=expected_sha256,
        company_fingerprint=fingerprint,reader=reader,now=int(time.time()) if now is None else now)
    if reader(path,len(source))!=source:raise ValueError('runtime-bootstrap-producer-changed')
    return records


def validate_output_destination(destination):
    """Read-only admission shared by pair preflight and each final emission."""
    if os.name!='posix'or os.geteuid()!=0 or os.getegid()!=0 or UNKNOWN:raise ValueError('company-linux-root-producer-required')
    destination=Path(destination)
    if not destination.is_absolute()or os.path.lexists(destination):raise ValueError('fresh-package-destination-required')
    for parent in destination.parents:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode)or info.st_uid!=0 or info.st_gid!=0 or info.st_mode&0o022:raise ValueError('protected-output-ancestor-required')
    return destination


def emit(destination,records):
    destination=validate_output_destination(destination)
    nested=[name for name in records if '/'in name]
    if any(re.fullmatch(r'prerequisites/[a-f0-9]{64}\.(?:profile|rpmdb)\.json',name)is None for name in nested)or len(nested)not in(0,2):raise ValueError('exact-prerequisite-output-paths-required')
    destination.mkdir(mode=0o700)
    if nested:(destination/'prerequisites').mkdir(mode=0o700)
    for name,raw in records.items():
        fd=os.open(destination/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400)
        try:
            offset=0
            while offset<len(raw):
                count=os.write(fd,raw[offset:offset+65536])
                if count<=0:raise ValueError('package-short-write')
                offset+=count
            os.fsync(fd)
        finally:
            try:os.close(fd)
            except BaseException:UNKNOWN.append(fd);raise
        if protected_read(destination/name,MAX_PACKAGE)!=raw:raise ValueError('package-readback-mismatch')
    directories=([destination/'prerequisites']if nested else[])+[destination,destination.parent]
    for directory in directories:
        fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:os.fsync(fd)
        finally:
            try:os.close(fd)
            except BaseException:UNKNOWN.append(fd);raise
    return {name:pin(raw)for name,raw in records.items()}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('root',type=Path);p.add_argument('destination',type=Path);p.add_argument('--fingerprint',required=True)
    p.add_argument('--engine-catalog',type=Path);p.add_argument('--engine-catalog-sha256')
    p.add_argument('--runtime-bootstrap-plan',type=Path,help='Independent company additive-only Rocky runtime plan; emits only the preceding runtime phase')
    p.add_argument('--runtime-bootstrap-plan-sha256')
    p.add_argument('--request-defaults',type=Path);p.add_argument('--request-defaults-sha256')
    p.add_argument('--public-key',type=Path)
    p.add_argument('--prerequisite-profile',type=Path);p.add_argument('--prerequisite-profile-sha256')
    p.add_argument('--prerequisite-snapshot',type=Path);p.add_argument('--prerequisite-snapshot-sha256')
    p.add_argument('--prerequisite-platform',help='Guided engine delivery requires this exact host (e.g. rocky:10.3:x86_64), its prerequisite profile, RPM database snapshot and both digests')
    p.add_argument('--runtime-artifact-descriptor',type=Path);p.add_argument('--runtime-artifact-descriptor-sha256')
    p.add_argument('--public-services',action='store_true',help='Explicit company delivery through public HTTPS service startup; timers and completion remain pending')
    p.add_argument('--boot-persistence',action='store_true',help='With --public-services, enable exact retained platform boot control; no reboot or completion')
    p.add_argument('--placement-destination',type=Path,help='Fresh separate directory for the independently authenticated pre-Python delivery placer')
    a=p.parse_args(argv)
    if os.name!='posix'or os.geteuid()!=0 or os.getegid()!=0:raise ValueError('company-linux-root-producer-required')
    bootstrap=(a.runtime_bootstrap_plan,a.runtime_bootstrap_plan_sha256)
    if any(value is not None for value in bootstrap):
        if a.public_services or a.boot_persistence:raise ValueError('runtime-bootstrap-cannot-enable-public-services')
        if any(value is None for value in bootstrap):raise ValueError('complete-runtime-bootstrap-inputs-required')
        if any(value is not None for value in (a.engine_catalog,a.engine_catalog_sha256,a.request_defaults,
                a.request_defaults_sha256,a.public_key,a.prerequisite_profile,a.prerequisite_profile_sha256,
                a.prerequisite_snapshot,a.prerequisite_snapshot_sha256,a.prerequisite_platform,a.placement_destination,
                a.runtime_artifact_descriptor,a.runtime_artifact_descriptor_sha256)):
            raise ValueError('runtime-bootstrap-is-a-separate-preceding-phase')
        plan=a.runtime_bootstrap_plan
        if not a.root.is_absolute()or not plan.is_absolute()or plan.resolve(strict=True)!=plan or plan.is_relative_to(a.root.resolve(strict=True)):
            raise ValueError('independent-runtime-bootstrap-plan-required')
        raw=protected_read(plan,512*1024)
        records=runtime_bootstrap(a.root,a.fingerprint,raw,a.runtime_bootstrap_plan_sha256)
        pins=emit(a.destination,records)
        print(json.dumps(dict(scope='COMPANY_ADDITIVE_RUNTIME_PHASE_ONLY',files=pins,
            packetPath='/opt/doxentriq-runtime-bootstrap/'+a.runtime_bootstrap_plan_sha256,
            qualifiedByProducer=False,freshPrerequisiteProfileRequired=True,fullInstallerAvailable=False),sort_keys=True))
        return
    if a.engine_catalog is None or a.engine_catalog_sha256 is None:raise ValueError('qualified-host-catalogs-required')
    if not a.root.is_absolute()or not a.engine_catalog.is_absolute()or a.engine_catalog.resolve(strict=True)!=a.engine_catalog or a.engine_catalog.is_relative_to(a.root.resolve(strict=True)):raise ValueError('independent-company-catalog-required')
    catalog=protected_read(a.engine_catalog,65536)
    if pin(catalog)['sha256']!=a.engine_catalog_sha256:raise ValueError('catalog-digest-mismatch')
    defaults=public_key=None
    if any(value is not None for value in(a.request_defaults,a.request_defaults_sha256,a.public_key)):
        if any(value is None for value in(a.request_defaults,a.request_defaults_sha256,a.public_key)):raise ValueError('complete-intake-delivery-inputs-required')
        defaults=protected_read(a.request_defaults,4096);public_key=protected_read(a.public_key,4096)
        if pin(defaults)['sha256']!=a.request_defaults_sha256:raise ValueError('independent-request-defaults-digest-mismatch')
    if a.placement_destination is not None:
        if defaults is None or not a.placement_destination.is_absolute()or not a.destination.is_absolute():raise ValueError('placement-requires-intake-and-absolute-outputs')
        first=a.destination.resolve();second=a.placement_destination.resolve()
        if first==second or first.is_relative_to(second)or second.is_relative_to(first):raise ValueError('separate-placement-output-required')
        if os.path.lexists(first)or os.path.lexists(second):raise ValueError('fresh-placement-outputs-required')
        # Refuse predictable second-output failures before creating either half.
        # emit repeats the same admission immediately before its own mkdir.
        validate_output_destination(a.destination)
        validate_output_destination(a.placement_destination)
    builder=module('guided_input_reader',protected_read(a.root/'deploy/installer/build-package.py'))
    inputs=builder.prerequisite_options(a,reader=protected_read)
    runtime=builder.read_runtime_artifact(a.root,a.runtime_artifact_descriptor,a.runtime_artifact_descriptor_sha256,reader=protected_read)
    records=assemble(a.root,a.fingerprint,host_catalogs={'engine':catalog},intake_defaults=defaults,public_key=public_key,prerequisite_inputs=inputs,runtime_artifact=runtime,public_services=a.public_services,boot_persistence=a.boot_persistence)
    placement_records=placement(a.root,records)if a.placement_destination is not None else None
    pins=emit(a.destination,records)
    placement_pins=emit(a.placement_destination,placement_records)if placement_records is not None else None
    result=dict(scope='COMPANY_GUIDED_PUBLIC_SERVICES_PACKAGE_ONLY'if a.public_services else'COMPANY_GUIDED_PRIVATE_PACKAGE_ONLY',files=pins,
        deliveryReceiptSha256=pins['guided-delivery.txt']['sha256'] if 'guided-delivery.txt' in pins else None,
        fullInstallerAvailable=False,publicStartupAvailable=a.public_services,
        bootPersistenceAvailable=a.boot_persistence,artifactQualificationGranted=False)
    if placement_pins is not None:result['placementFiles']=placement_pins
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':main()
