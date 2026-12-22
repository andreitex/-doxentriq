"""Emit company entry files and optional protected prerequisite data; never sign/install."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

TRUSTED = {name:'scripts/'+name for name in ('verify-release.py','installer_materialize.py','installer_parent.py')}
TRUSTED.update({name:'deploy/installer/'+name for name in ('company_native_station.py','company_host_tool_profiles.py','company_host_packages.py','company_host_package_runtime.py','company_engine_packages.py','company_engine_native.py','company_engine_elf.py','company_prerequisites.py','company_prerequisite_runtime.py','company_prerequisite_inputs.py')})
TRUSTED['company_runtime_artifact.py']='deploy/installer/company_runtime_artifact.py'
FIELDS=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
UNRELEASED=[]

def target_entry(entry, metadata, maximum):
    """Render fixed worker paths only after validation of the prerequisite target.

    The non-versioned /usr/bin/python3 on Rocky 9 is owned by the OS. Never
    change it or select another interpreter from an ambient PATH or request.
    """
    if metadata is not None and metadata['platform']['versionId'].startswith('9.'):
        path=b'/usr/bin/python3'
        if path+b' -I -B ' not in entry or re.search(rb'/usr/bin/python3(?![ ;])',entry):
            raise ValueError('unsupported-worker-interpreter-reference')
        entry=entry.replace(path,path+b'.12')
    if len(entry)>maximum:raise ValueError('target-entry-package-limit')
    return entry

def protected_read(path, maximum=131072):
    path=Path(path)
    if not path.is_absolute() or UNRELEASED:raise ValueError('package-source-unavailable')
    ancestors={parent:parent.lstat() for parent in path.parents}
    for info in ancestors.values():
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode)&0o022:
            raise ValueError('package-source-ancestry')
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0 or stat.S_IMODE(before.st_mode)&0o022 or before.st_nlink != 1 or not 0 < before.st_size <= maximum:
        raise ValueError('package-source-unavailable')
    fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_CLOEXEC',0)|getattr(os,'O_BINARY',0))
    try:
        opened=os.fstat(fd);raw=bytearray()
        while len(raw) <= maximum:
            part=os.read(fd,min(65536,maximum+1-len(raw)))
            if not part:break
            raw.extend(part)
        after=os.fstat(fd);final=path.lstat()
    finally:
        try:os.close(fd)
        except BaseException:UNRELEASED.append(fd);raise
    if any(getattr(before,k) != getattr(final,k) or getattr(opened,k) != getattr(after,k) for k in FIELDS) or any(getattr(before,k) != getattr(opened,k) for k in FIELDS if k != 'st_ctime_ns') or len(raw) != before.st_size:
        raise ValueError('package-source-changed')
    for parent,info in ancestors.items():
        if any(getattr(info,k) != getattr(parent.lstat(),k) for k in FIELDS):raise ValueError('package-source-ancestry-changed')
    return bytes(raw)

def assemble(root, fingerprint, *, reader=protected_read, host_catalogs=None, prerequisite_inputs=None, runtime_artifact=None, now=None):
    if type(fingerprint) is not str or re.fullmatch('[a-f0-9]{64}',fingerprint) is None:
        raise ValueError('independent-company-fingerprint-required')
    root=Path(root)
    rows={}
    for name in TRUSTED:
        raw=reader(root/TRUSTED[name])
        rows[name]=dict(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw),base64=base64.b64encode(raw).decode())
    worker=reader(root/'deploy/installer/company_install.py')
    marker=b'TRUSTED_CODE = {}  # @TRUSTED_CODE@'
    if worker.count(marker) != 1 or worker.count(b"COMPANY_FINGERPRINT = '@COMPANY_FINGERPRINT@'") != 1:
        raise ValueError('package-template-unavailable')
    worker=worker.replace(marker,b'TRUSTED_CODE = '+repr(rows).encode()).replace(b'@COMPANY_FINGERPRINT@',fingerprint.encode())
    catalog_marker=b'HOST_CATALOGS = None  # @COMPANY_HOST_CATALOGS@'
    if worker.count(catalog_marker)!=1:raise ValueError('host-catalog-template-unavailable')
    captured=None
    engine_platforms=None
    if host_catalogs is not None:
        if type(host_catalogs) is not dict or set(host_catalogs) not in ({'tools','packages'},{'engine'}):raise ValueError('one-independent-host-catalog-family-required')
        # The CLI protected-reader checked independent expected digests. Validate
        # both schemas and every package/tool pairing before emitting authority.
        from types import ModuleType
        loaded={}
        for name in ('company_host_tool_profiles.py','company_host_packages.py','company_engine_packages.py'):
            code=base64.b64decode(rows[name]['base64'],validate=True);mod=ModuleType('producer_'+name);exec(compile(code,name,'exec'),mod.__dict__);loaded[name]=mod
        profiles=loaded['company_host_tool_profiles.py'];packages=loaded['company_host_packages.py']
        if set(host_catalogs)=={'engine'}:
            catalog=loaded['company_engine_packages.py'].decode(host_catalogs['engine'],expected_catalog_sha256=hashlib.sha256(host_catalogs['engine']).hexdigest())
            engine_platforms=[profile['platform'] for profile in catalog['profiles']]
        else:
            tools=profiles.decode(host_catalogs['tools'],expected_catalog_sha256=hashlib.sha256(host_catalogs['tools']).hexdigest())
            catalog=packages.decode(host_catalogs['packages'],hashlib.sha256(host_catalogs['packages']).hexdigest(),profiles)
            for profile in catalog['profiles']:
                binding=profiles.bind(host_catalogs['tools'],expected_catalog_sha256=hashlib.sha256(host_catalogs['tools']).hexdigest(),observed_platform=profile['platform'])
                packages.bind(host_catalogs['packages'],expected_catalog_sha256=hashlib.sha256(host_catalogs['packages']).hexdigest(),observed_platform=profile['platform'],host_tools=binding,profiles=profiles)
        captured={name:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),base64=base64.b64encode(raw).decode()) for name,raw in host_catalogs.items()}
    worker=worker.replace(catalog_marker,b'HOST_CATALOGS = '+repr(captured).encode('ascii'))
    prerequisite_marker=b'PREREQUISITE_INPUTS = None  # @COMPANY_PREREQUISITE_INPUTS@'
    if worker.count(prerequisite_marker)!=1:raise ValueError('prerequisite-input-template-unavailable')
    metadata=None;external={}
    if prerequisite_inputs is not None:
        if type(prerequisite_inputs) is not dict or set(prerequisite_inputs)!={'profile','snapshot','expected_profile_sha256','expected_snapshot_sha256','expected_platform'}:
            raise ValueError('independent-prerequisite-inputs-required')
        from types import ModuleType
        loaded={}
        for name in ('company_prerequisites.py','company_prerequisite_runtime.py','company_prerequisite_inputs.py'):
            code=base64.b64decode(rows[name]['base64'],validate=True);mod=ModuleType('producer_'+name);exec(compile(code,name,'exec'),mod.__dict__);loaded[name]=mod
        I=loaded['company_prerequisite_inputs.py']
        metadata=I.prepare(prerequisite_inputs['profile'],prerequisite_inputs['snapshot'],
            expected_profile_sha256=prerequisite_inputs['expected_profile_sha256'],
            expected_snapshot_sha256=prerequisite_inputs['expected_snapshot_sha256'],
            expected_platform=prerequisite_inputs['expected_platform'],
            expected_backend_sha256=rows['company_prerequisite_runtime.py']['sha256'],
            prerequisites=loaded['company_prerequisites.py'],runtime=loaded['company_prerequisite_runtime.py'],
            now=int(time.time()) if now is None else now)
        external={I.filename(kind,metadata[kind]['sha256']):prerequisite_inputs[kind] for kind in ('profile','snapshot')}
    worker=worker.replace(prerequisite_marker,b'PREREQUISITE_INPUTS = '+repr(metadata).encode('ascii'))
    runtime_marker=b'RUNTIME_ARTIFACT = None  # @COMPANY_RUNTIME_ARTIFACT@'
    if worker.count(runtime_marker)!=1:raise ValueError('runtime-artifact-template-unavailable')
    runtime_metadata=None
    if runtime_artifact is not None:
        if type(runtime_artifact)is not dict or set(runtime_artifact)!={'raw','expected_sha256'}:
            raise ValueError('independent-runtime-artifact-descriptor-required')
        from types import ModuleType
        code=base64.b64decode(rows['company_runtime_artifact.py']['base64'],validate=True)
        adapter=ModuleType('producer_runtime_artifact');exec(compile(code,'company_runtime_artifact.py','exec'),adapter.__dict__)
        runtime_metadata=adapter.prepare(runtime_artifact['raw'],expected_sha256=runtime_artifact['expected_sha256'],
            now=int(time.time()) if now is None else now)
    # Bind the independently authenticated inputs before emitting either worker.
    # The native worker must still observe this exact host when it installs.
    if metadata is not None and engine_platforms is not None and metadata['platform'] not in engine_platforms:
        raise ValueError('No engine profile matches the prerequisite platform.')
    if metadata is not None and metadata['platform']['versionId'].startswith('9.') and engine_platforms is None:
        raise ValueError('Rocky 9 needs an exact company engine catalog.')
    if runtime_metadata is not None:
        target=runtime_metadata['descriptor']['platform']
        if metadata is not None and target!=metadata['platform']:
            raise ValueError('The gVisor archive and prerequisites target different platforms.')
        if engine_platforms is not None and target not in engine_platforms:
            raise ValueError('No engine profile matches the gVisor archive platform.')
    worker=worker.replace(runtime_marker,b'RUNTIME_ARTIFACT = '+repr(runtime_metadata).encode('ascii'))
    entry=reader(root/'deploy/installer/company-install.sh')
    lock=reader(root/'scripts/install-lock.sh')
    if entry.count(b'# @EMBED_INSTALL_LOCK@') != 1 or entry.count(b'@WORKER_SHA256@') != 1:
        raise ValueError('package-template-unavailable')
    if entry.count(b'@HOST_CATALOGS_AVAILABLE@')!=1:raise ValueError('host-catalog-entry-template-unavailable')
    if entry.count(b'@HOST_CATALOG_FAMILY@')!=1:raise ValueError('host-catalog-family-template-unavailable')
    if entry.count(b'@PREREQUISITE_INPUTS_AVAILABLE@')!=1:raise ValueError('prerequisite-input-entry-template-unavailable')
    entry=entry.replace(b'@PREREQUISITE_INPUTS_AVAILABLE@',b'true' if metadata is not None else b'false')
    entry=entry.replace(b'@HOST_CATALOG_FAMILY@',b'company-v2' if captured is not None and set(captured)=={'engine'} else b'vendor-v1')
    entry=entry.replace(b'@HOST_CATALOGS_AVAILABLE@',b'true' if captured is not None else b'false')
    entry=entry.replace(b'# @EMBED_INSTALL_LOCK@',lock).replace(b'@WORKER_SHA256@',hashlib.sha256(worker).hexdigest().encode())
    entry=target_entry(entry,metadata,32768)
    if len(worker) > 524288 or len(entry) > 32768:raise ValueError('package-limit')
    return {'company-install.sh':entry,'company_install.py':worker,**external}

def emit(root, destination, fingerprint, *, host_catalogs=None, prerequisite_inputs=None, runtime_artifact=None):
    if os.name != 'posix' or os.geteuid() != 0 or os.getegid() != 0 or UNRELEASED:
        raise ValueError('company-linux-root-producer-required')
    if host_catalogs and 'engine' in host_catalogs and prerequisite_inputs is None:
        raise ValueError('Company engine installation requires a prerequisite profile and RPM database snapshot.')
    records=assemble(root,fingerprint,host_catalogs=host_catalogs,prerequisite_inputs=prerequisite_inputs,runtime_artifact=runtime_artifact);destination=Path(destination)
    if not destination.is_absolute():raise ValueError('absolute-package-output-required')
    for parent in destination.parents:
        info=parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode)&0o022:
            raise ValueError('package-output-ancestry')
    parent_fd=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    opened=os.fstat(parent_fd)
    try:
        destination.mkdir(mode=0o700) # Never adopt an existing output/package.
        for name,raw in records.items():
            fd=os.open(destination/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400)
            try:
                offset=0
                while offset < len(raw):
                    count=os.write(fd,raw[offset:offset+65536])
                    if type(count) is not int or count <= 0:raise ValueError('package-short-write')
                    offset+=count
                os.fsync(fd)
            finally:
                try:os.close(fd)
                except BaseException:UNRELEASED.append(fd);raise
            limit=524288 if name=='company_install.py' else 2*1024**2 if name.endswith('.profile.json') else 32768
            if protected_read(destination/name,limit) != raw:raise ValueError('package-readback')
        directory_fd=os.open(destination,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:os.fsync(directory_fd)
        finally:
            try:os.close(directory_fd)
            except BaseException:UNRELEASED.append(directory_fd);raise
        os.fsync(parent_fd)
        if any(getattr(opened,key) != getattr(os.fstat(parent_fd),key) or getattr(opened,key) != getattr(destination.parent.lstat(),key) for key in FIELDS[:5]):
            raise ValueError('package-output-parent-replaced')
    finally:
        try:os.close(parent_fd)
        except BaseException:UNRELEASED.append(parent_fd);raise
    return {name:dict(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw)) for name,raw in records.items()}

def read_catalogs(root,paths,*,reader=protected_read):
    if not paths:return None
    if set(paths) not in ({'tools','packages'},{'engine'}):raise ValueError('one-independent-host-catalog-family-required')
    source=Path(root).resolve(strict=True);result={}
    for name,(filename,expected) in paths.items():
        p=Path(filename)
        if not p.is_absolute() or p.resolve(strict=True)!=p or p.is_relative_to(source):raise ValueError('independent-protected-host-catalog-required')
        if type(expected) is not str or re.fullmatch('[a-f0-9]{64}',expected) is None:raise ValueError('independent-host-catalog-digest-required')
        raw=reader(p,{'tools':16384,'packages':32768,'engine':65536}[name])
        if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('host-catalog-digest-mismatch')
        result[name]=raw
    return result


def read_prerequisites(root,paths,platform,*,reader=protected_read):
    if paths is None:
        if platform is not None:raise ValueError('independent-prerequisite-inputs-required')
        return None
    if type(paths) is not dict or set(paths)!={'profile','snapshot'} or type(platform) is not str or re.fullmatch(r'rocky:(?:9\.(?:[4-9]|[1-9][0-9])|10\.[1-9][0-9]?):x86_64',platform) is None:
        raise ValueError('independent-prerequisite-inputs-and-platform-required')
    source=Path(root).resolve(strict=True);result={}
    for kind,(filename,expected) in paths.items():
        p=Path(filename)
        if not p.is_absolute() or p.resolve(strict=True)!=p or p.is_relative_to(source):raise ValueError('independent-protected-prerequisite-input-required')
        if type(expected) is not str or re.fullmatch('[a-f0-9]{64}',expected) is None:raise ValueError('independent-prerequisite-digest-required')
        raw=reader(p,2*1024**2 if kind=='profile' else 16384)
        if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('prerequisite-input-digest-mismatch')
        result[kind]=raw;result['expected_'+kind+'_sha256']=expected
    os_id,version,architecture=platform.split(':')
    result['expected_platform']=dict(osId=os_id,versionId=version,architecture=architecture)
    return result


def prerequisite_options(args,*,reader=protected_read):
    """Share the exact input requirement across both company delivery CLIs."""
    supplied=(args.prerequisite_profile,args.prerequisite_profile_sha256,args.prerequisite_snapshot,
              args.prerequisite_snapshot_sha256,args.prerequisite_platform)
    if args.engine_catalog is None and all(value is None for value in supplied):
        return None
    if any(value is None for value in supplied):
        raise ValueError('Supply --prerequisite-profile, --prerequisite-profile-sha256, '
                         '--prerequisite-snapshot, --prerequisite-snapshot-sha256 and --prerequisite-platform.')
    return read_prerequisites(args.root,{'profile':(args.prerequisite_profile,args.prerequisite_profile_sha256),
        'snapshot':(args.prerequisite_snapshot,args.prerequisite_snapshot_sha256)},args.prerequisite_platform,reader=reader)


def read_runtime_artifact(root,filename,expected_sha256,*,reader=protected_read):
    if filename is None and expected_sha256 is None:return None
    if filename is None or type(expected_sha256)is not str or re.fullmatch('[a-f0-9]{64}',expected_sha256)is None:
        raise ValueError('independent-runtime-descriptor-and-digest-required')
    source=Path(root).resolve(strict=True);p=Path(filename)
    if not p.is_absolute()or p.resolve(strict=True)!=p or p.is_relative_to(source):
        raise ValueError('independent-protected-runtime-descriptor-required')
    raw=reader(p,8192)
    if hashlib.sha256(raw).hexdigest()!=expected_sha256:raise ValueError('runtime-descriptor-digest-mismatch')
    return dict(raw=raw,expected_sha256=expected_sha256)


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('root',type=Path);p.add_argument('destination',type=Path);p.add_argument('--fingerprint',required=True)
    p.add_argument('--host-tool-catalog',type=Path);p.add_argument('--host-tool-catalog-sha256')
    p.add_argument('--host-package-catalog',type=Path);p.add_argument('--host-package-catalog-sha256')
    p.add_argument('--engine-catalog',type=Path);p.add_argument('--engine-catalog-sha256')
    p.add_argument('--prerequisite-profile',type=Path);p.add_argument('--prerequisite-profile-sha256')
    p.add_argument('--prerequisite-snapshot',type=Path);p.add_argument('--prerequisite-snapshot-sha256')
    p.add_argument('--prerequisite-platform',help='Independent company target, for example rocky:10.3:x86_64')
    p.add_argument('--runtime-artifact-descriptor',type=Path);p.add_argument('--runtime-artifact-descriptor-sha256')
    a=p.parse_args();values=(a.host_tool_catalog,a.host_tool_catalog_sha256,a.host_package_catalog,a.host_package_catalog_sha256)
    if any(value is not None for value in values) and not all(value is not None for value in values):raise ValueError('both-independent-host-catalogs-and-digests-required')
    if (a.engine_catalog is None)!=(a.engine_catalog_sha256 is None):raise ValueError('independent-engine-catalog-and-digest-required')
    if a.engine_catalog is not None and any(value is not None for value in values):raise ValueError('mixed-vendor-and-company-catalogs-refused')
    catalogs=read_catalogs(a.root,{'tools':(a.host_tool_catalog,a.host_tool_catalog_sha256),'packages':(a.host_package_catalog,a.host_package_catalog_sha256)}) if all(value is not None for value in values) else None
    if a.engine_catalog is not None:catalogs=read_catalogs(a.root,{'engine':(a.engine_catalog,a.engine_catalog_sha256)})
    inputs=prerequisite_options(a)
    runtime=read_runtime_artifact(a.root,a.runtime_artifact_descriptor,a.runtime_artifact_descriptor_sha256)
    print(json.dumps(emit(a.root,a.destination,a.fingerprint,host_catalogs=catalogs,prerequisite_inputs=inputs,runtime_artifact=runtime),sort_keys=True))
